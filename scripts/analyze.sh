#!/bin/sh
set -eu

usage() {
  printf 'Usage: %s PATH_TO_PCAP\n' "$0" >&2
  exit 2
}

[ "$#" -eq 1 ] || usage
[ -f "$1" ] || { printf 'Capture not found: %s\n' "$1" >&2; exit 1; }

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
pcap_dir="$repo_dir/pcaps"
mkdir -p "$pcap_dir" "$repo_dir/data/zeek" "$repo_dir/data/suricata"

input_dir=$(CDPATH= cd -- "$(dirname -- "$1")" && pwd -P)
input_path="$input_dir/$(basename -- "$1")"
case "$input_path" in
  "$pcap_dir"/*) capture_name=$(basename -- "$input_path") ;;
  *)
    capture_name=$(basename -- "$input_path" | tr -c 'A-Za-z0-9._-' '_')
    cp "$input_path" "$pcap_dir/$capture_name"
    printf 'Copied capture into the read-only shared mount: pcaps/%s\n' "$capture_name"
    ;;
esac

case "$capture_name" in
  *.pcap|*.pcapng|*.cap|*.pcap.gz|*.pcapng.gz|*.cap.gz) ;;
  *) printf 'Unsupported capture extension: %s\n' "$capture_name" >&2; exit 1 ;;
esac

safe_name=$(printf '%s' "$capture_name" | sed 's/[^A-Za-z0-9_.-]/_/g; s/\.[^.]*$//')
run_id="${safe_name}-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$repo_dir/data/zeek/$run_id" "$repo_dir/data/suricata/$run_id"

cd "$repo_dir"
printf 'Starting OpenSearch and the log ingester...\n'
docker compose up --detach --build opensearch ingest

printf 'Running Zeek pass for %s...\n' "$capture_name"
docker compose --profile analysis run --rm \
  -e "PCAP_FILE=/pcaps/$capture_name" -e "RUN_ID=$run_id" zeek

printf 'Running Suricata + ET Open pass for %s...\n' "$capture_name"
docker compose --profile analysis run --rm --build \
  -e "PCAP_FILE=/pcaps/$capture_name" -e "RUN_ID=$run_id" suricata

printf 'Confirming that both analyzers were indexed...\n'
docker compose exec -T ingest python /app/check_index.py "$run_id"
printf 'Analysis complete. Run ID: %s\n' "$run_id"

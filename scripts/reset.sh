#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_dir"

if [ "${1:-}" != "--yes" ]; then
  printf 'This stops the stack and permanently deletes indexed data and analyzer logs.\n'
  printf 'Type reset to continue: '
  read -r answer
  [ "$answer" = "reset" ] || { printf 'Cancelled.\n'; exit 1; }
fi

docker compose --profile analysis --profile tools down --remove-orphans --volumes
for directory in "$repo_dir/data/zeek" "$repo_dir/data/suricata"; do
  if [ -d "$directory" ]; then
    find "$directory" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
  fi
done
printf 'Removed OpenSearch data and generated analyzer logs. Downloaded pcaps were kept.\n'

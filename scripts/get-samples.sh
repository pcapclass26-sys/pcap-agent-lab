#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
pcap_dir="$repo_dir/pcaps"
mkdir -p "$pcap_dir" "$repo_dir/data/zeek" "$repo_dir/data/suricata"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    printf 'Install sha256sum or shasum to verify downloads.\n' >&2
    exit 1
  fi
}

download() {
  destination=$1
  expected_sha256=$2
  url=$3
  temporary="$destination.part"

  printf 'Downloading %s\n' "$(basename "$destination")"
  curl --fail --location --silent --show-error --retry 3 --output "$temporary" "$url"
  actual_sha256=$(sha256_file "$temporary")
  if [ "$actual_sha256" != "$expected_sha256" ]; then
    rm -f "$temporary"
    printf 'Checksum mismatch for %s\n' "$url" >&2
    exit 1
  fi
  mv "$temporary" "$destination"
}

base_url='https://gitlab.com/wireshark/wireshark/-/wikis/uploads/__moin_import__/attachments/SampleCaptures'

download \
  "$pcap_dir/sample.pcap" \
  '2471b5420bdac826eecf8f61a2bbb4a3eb20dbfab7c02ff2be502f349f368214' \
  "$base_url/dhcp.pcap"
download \
  "$pcap_dir/dns.pcap" \
  '041eeb6f98bb398f1ee8b09651b5b5a84f6a62639f95bf226f9e7b77355d9f28' \
  "$base_url/dns.cap"
download \
  "$pcap_dir/http.pcap" \
  '79e0ae3b23c0de4289b4cb73901091ac0b744dc417532a84dcd3fb882eaec12e' \
  "$base_url/http_gzip.cap"

printf 'Saved three checksum-verified Wireshark samples in %s\n' "$pcap_dir"

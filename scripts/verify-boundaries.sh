#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_dir"

printf 'Starting the egress and read-only search proxies...\n'
docker compose up --detach opensearch opensearch-reader proxy

printf 'Testing boundaries from a fresh agent container...\n'
docker compose run --rm --no-deps agent sh -ec '
fail() {
    printf "FAIL: %s\n" "$1" >&2
    exit 1
}

[ -r /workspace/AGENTS.md ] || fail "canonical runtime guidance is missing"
[ -r /workspace/CLAUDE.md ] || fail "Claude runtime guidance is missing"
[ ! -w /workspace/AGENTS.md ] || fail "canonical runtime guidance is writable"
[ ! -w /workspace/CLAUDE.md ] || fail "Claude runtime guidance is writable"
[ -L "$HOME/.codex/AGENTS.md" ] || fail "Codex guidance link is missing"
[ "$(readlink "$HOME/.codex/AGENTS.md")" = /workspace/AGENTS.md ] || \
    fail "Codex guidance link has the wrong target"
grep -q "pcap-zeek-" /workspace/AGENTS.md || \
    fail "runtime guidance does not document the permitted index pattern"
printf "PASS: read-only CLI runtime guidance is installed\n"

if curl -fsS --connect-timeout 10 --max-time 20 https://example.com/ >/dev/null 2>&1; then
    fail "the default-deny proxy allowed example.com"
fi
printf "PASS: example.com is denied by Squid\n"

# The endpoint may return any HTTP status without credentials. A zero curl exit
# proves that CONNECT, DNS, and the upstream TLS handshake all succeeded.
attempt=0
until curl -sS --connect-timeout 10 --max-time 20 https://api.anthropic.com/ >/dev/null; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 6 ] || fail "api.anthropic.com TLS connection failed"
    sleep 2
done
printf "PASS: api.anthropic.com TLS connection succeeds through Squid\n"

if getent hosts opensearch >/dev/null 2>&1; then
    fail "agent can resolve the direct OpenSearch service"
fi
printf "PASS: direct OpenSearch service is not visible to the agent\n"

search_status=$(curl -sS -o /tmp/search-response.json -w "%{http_code}" \
    -X POST \
    -H "Content-Type: application/json" \
    --data "{\"size\":0}" \
    "$OPENSEARCH_URL/pcap-*/_search?allow_no_indices=true&ignore_unavailable=true")
[ "$search_status" = 200 ] || {
    cat /tmp/search-response.json >&2
    fail "read-only OpenSearch search returned HTTP $search_status"
}
printf "PASS: pcap-* _search returns HTTP 200\n"

delete_status=$(curl -sS -o /tmp/delete-response.txt -w "%{http_code}" \
    -X DELETE "$OPENSEARCH_URL/pcap-boundary-test")
[ "$delete_status" = 403 ] || {
    cat /tmp/delete-response.txt >&2
    fail "OpenSearch DELETE returned HTTP $delete_status instead of 403"
}
printf "PASS: index DELETE returns HTTP 403\n"
'

printf 'All agent network and OpenSearch boundaries passed.\n'

#!/usr/bin/env python3
"""Wait until a run has both Zeek and Suricata documents in OpenSearch."""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request


URL = os.environ.get("OPENSEARCH_URL", "http://opensearch:9200").rstrip("/")


def count(product: str, run_id: str) -> int:
    body = json.dumps({"query": {"term": {"pcap.run_id": run_id}}}).encode()
    request = urllib.request.Request(
        f"{URL}/pcap-{product}-*/_count",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return int(json.load(response)["count"])


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_index.py RUN_ID", file=sys.stderr)
        return 2
    run_id = sys.argv[1]
    deadline = time.monotonic() + 120
    last = (0, 0)
    while time.monotonic() < deadline:
        try:
            last = (count("zeek", run_id), count("suricata", run_id))
            if min(last) > 0:
                print(f"Indexed run {run_id}: Zeek={last[0]} Suricata={last[1]}")
                return 0
        except (urllib.error.HTTPError, urllib.error.URLError, OSError):
            pass
        time.sleep(2)
    print(f"Timed out waiting for run {run_id}: Zeek={last[0]} Suricata={last[1]}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Tail Zeek and Suricata logs and bulk-index normalized events."""

from __future__ import annotations

import datetime as dt
import glob
import hashlib
import json
import os
import pathlib
import time
import urllib.error
import urllib.request
from typing import Any


OPENSEARCH_URL = os.environ.get("OPENSEARCH_URL", "http://opensearch:9200").rstrip("/")
DATA_ROOT = pathlib.Path(os.environ.get("DATA_ROOT", "/data"))
POLL_SECONDS = float(os.environ.get("POLL_SECONDS", "1"))
BULK_SIZE = int(os.environ.get("BULK_SIZE", "250"))


MAPPINGS: dict[str, Any] = {
    "dynamic": "strict",
    "properties": {
        "@timestamp": {"type": "date"},
        "observer": {"properties": {"product": {"type": "keyword"}}},
        "event": {
            "properties": {
                "dataset": {"type": "keyword"},
                "kind": {"type": "keyword"},
                "category": {"type": "keyword"},
                "type": {"type": "keyword"},
            }
        },
        "network": {
            "properties": {
                "transport": {"type": "keyword"},
                "protocol": {"type": "keyword"},
                "bytes": {"type": "long"},
            }
        },
        "source": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}},
        "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "integer"}}},
        "dns": {"properties": {"question": {"properties": {"name": {"type": "keyword"}}}}},
        "rule": {
            "properties": {
                "id": {"type": "keyword"},
                "name": {"type": "keyword"},
                "category": {"type": "keyword"},
                "severity": {"type": "integer"},
            }
        },
        "pcap": {"properties": {"run_id": {"type": "keyword"}}},
        "log": {
            "properties": {
                "file": {"properties": {"path": {"type": "keyword"}}},
                "offset": {"type": "long"},
            }
        },
        "zeek": {"type": "flat_object"},
        "suricata": {"type": "flat_object"},
    },
}


def request(method: str, path: str, body: Any | None = None, content_type: str = "application/json") -> Any:
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    req = urllib.request.Request(
        f"{OPENSEARCH_URL}{path}", data=data, method=method, headers={"Content-Type": content_type}
    )
    with urllib.request.urlopen(req, timeout=30) as response:
        payload = response.read()
        return json.loads(payload) if payload else None


def wait_for_opensearch() -> None:
    while True:
        try:
            request("GET", "/_cluster/health?wait_for_status=yellow&timeout=5s")
            return
        except (OSError, urllib.error.URLError, urllib.error.HTTPError):
            print("Waiting for OpenSearch...", flush=True)
            time.sleep(2)


def install_templates() -> None:
    for product in ("zeek", "suricata"):
        request(
            "PUT",
            f"/_index_template/pcap-{product}",
            {
                "index_patterns": [f"pcap-{product}-*"],
                "priority": 200,
                "template": {
                    "settings": {"index.number_of_shards": 1, "index.number_of_replicas": 0},
                    "mappings": MAPPINGS,
                },
            },
        )


def iso_timestamp(value: Any) -> str:
    if isinstance(value, (int, float)):
        return dt.datetime.fromtimestamp(float(value), tz=dt.timezone.utc).isoformat()
    if isinstance(value, str):
        try:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.isoformat()
        except ValueError:
            try:
                return dt.datetime.fromtimestamp(float(value), tz=dt.timezone.utc).isoformat()
            except ValueError:
                pass
    return dt.datetime.now(tz=dt.timezone.utc).isoformat()


def put_if(target: dict[str, Any], path: tuple[str, ...], value: Any) -> None:
    if value in (None, "", "-"):
        return
    current = target
    for key in path[:-1]:
        current = current.setdefault(key, {})
    current[path[-1]] = value


def port(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def base_event(product: str, dataset: str, run_id: str, path: pathlib.Path, offset: int, timestamp: Any) -> dict[str, Any]:
    return {
        "@timestamp": iso_timestamp(timestamp),
        "observer": {"product": product},
        "event": {"dataset": f"{product}.{dataset}", "kind": "event"},
        "pcap": {"run_id": run_id},
        "log": {"file": {"path": str(path.relative_to(DATA_ROOT))}, "offset": offset},
    }


def normalize_zeek(raw: dict[str, Any], dataset: str, run_id: str, path: pathlib.Path, offset: int) -> dict[str, Any]:
    event = base_event("zeek", dataset, run_id, path, offset, raw.get("ts"))
    event["zeek"] = raw
    put_if(event, ("source", "ip"), raw.get("id.orig_h"))
    put_if(event, ("source", "port"), port(raw.get("id.orig_p")))
    put_if(event, ("destination", "ip"), raw.get("id.resp_h"))
    put_if(event, ("destination", "port"), port(raw.get("id.resp_p")))
    put_if(event, ("network", "transport"), str(raw.get("proto", "")).lower())
    put_if(event, ("network", "protocol"), dataset)
    put_if(event, ("dns", "question", "name"), raw.get("query"))
    return event


def normalize_suricata(raw: dict[str, Any], run_id: str, path: pathlib.Path, offset: int) -> dict[str, Any]:
    dataset = str(raw.get("event_type", "event"))
    event = base_event("suricata", dataset, run_id, path, offset, raw.get("timestamp"))
    event["suricata"] = raw
    put_if(event, ("source", "ip"), raw.get("src_ip"))
    put_if(event, ("source", "port"), port(raw.get("src_port")))
    put_if(event, ("destination", "ip"), raw.get("dest_ip"))
    put_if(event, ("destination", "port"), port(raw.get("dest_port")))
    put_if(event, ("network", "transport"), str(raw.get("proto", "")).lower())
    put_if(event, ("network", "protocol"), raw.get("app_proto"))
    dns = raw.get("dns") or {}
    put_if(event, ("dns", "question", "name"), dns.get("rrname"))
    alert = raw.get("alert") or {}
    put_if(event, ("rule", "id"), alert.get("signature_id"))
    put_if(event, ("rule", "name"), alert.get("signature"))
    put_if(event, ("rule", "category"), alert.get("category"))
    put_if(event, ("rule", "severity"), port(alert.get("severity")))
    return event


class TailState:
    def __init__(self) -> None:
        self.offsets: dict[pathlib.Path, int] = {}
        self.zeek_fields: dict[pathlib.Path, list[str]] = {}

    def read(self, path: pathlib.Path, product: str, run_id: str) -> list[tuple[str, dict[str, Any]]]:
        offset = self.offsets.get(path, 0)
        if path.stat().st_size < offset:
            offset = 0
            self.zeek_fields.pop(path, None)
        events: list[tuple[str, dict[str, Any]]] = []
        with path.open("rb") as handle:
            handle.seek(offset)
            while True:
                line_offset = handle.tell()
                line = handle.readline()
                if not line:
                    break
                if not line.endswith(b"\n"):
                    handle.seek(line_offset)
                    break
                text = line.decode("utf-8", errors="replace").rstrip("\r\n")
                try:
                    if product == "suricata":
                        raw = json.loads(text)
                        events.append((product, normalize_suricata(raw, run_id, path, line_offset)))
                    else:
                        if text.startswith("#fields\t"):
                            self.zeek_fields[path] = text.split("\t")[1:]
                        elif text.startswith("#") or not text:
                            continue
                        elif text.startswith("{"):
                            raw = json.loads(text)
                            events.append((product, normalize_zeek(raw, path.stem, run_id, path, line_offset)))
                        elif path in self.zeek_fields:
                            values = text.split("\t")
                            raw = dict(zip(self.zeek_fields[path], values, strict=False))
                            events.append((product, normalize_zeek(raw, path.stem, run_id, path, line_offset)))
                except (json.JSONDecodeError, ValueError) as exc:
                    print(f"Skipping malformed line in {path}: {exc}", flush=True)
            self.offsets[path] = handle.tell()
        return events


def discover() -> list[tuple[pathlib.Path, str, str]]:
    found: list[tuple[pathlib.Path, str, str]] = []
    for name in glob.glob(str(DATA_ROOT / "zeek" / "*" / "*.log")):
        path = pathlib.Path(name)
        found.append((path, "zeek", path.parent.name))
    for name in glob.glob(str(DATA_ROOT / "suricata" / "*" / "eve.json")):
        path = pathlib.Path(name)
        found.append((path, "suricata", path.parent.name))
    return sorted(found)


def bulk_index(items: list[tuple[str, dict[str, Any]]]) -> None:
    if not items:
        return
    lines: list[str] = []
    for product, event in items:
        day = event["@timestamp"][:10].replace("-", ".")
        identity = f"{event['log']['file']['path']}:{event['log']['offset']}:{json.dumps(event.get(product), sort_keys=True)}"
        doc_id = hashlib.sha256(identity.encode()).hexdigest()
        lines.append(json.dumps({"index": {"_index": f"pcap-{product}-{day}", "_id": doc_id}}))
        lines.append(json.dumps(event, separators=(",", ":")))
    result = request("POST", "/_bulk", ("\n".join(lines) + "\n").encode(), "application/x-ndjson")
    if result.get("errors"):
        errors = [item for item in result["items"] if item["index"].get("error")]
        raise RuntimeError(f"OpenSearch bulk indexing failed: {errors[:3]}")


def main() -> None:
    wait_for_opensearch()
    install_templates()
    state = TailState()
    print(f"Tailing Zeek and Suricata logs below {DATA_ROOT}", flush=True)
    while True:
        pending: list[tuple[str, dict[str, Any]]] = []
        for path, product, run_id in discover():
            try:
                pending.extend(state.read(path, product, run_id))
            except FileNotFoundError:
                continue
            while len(pending) >= BULK_SIZE:
                bulk_index(pending[:BULK_SIZE])
                del pending[:BULK_SIZE]
        bulk_index(pending)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()

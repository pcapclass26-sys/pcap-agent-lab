# PCAP Agent Lab

PCAP Agent Lab is a self-hosted packet-analysis classroom stack. Drop a capture into `pcaps/`, run one command, and explore Zeek and Suricata findings in a local OpenSearch dashboard. An optional toolbox container includes TShark, tcpdump, Scapy, PyShark, Claude Code, and OpenAI Codex CLI.

The analyzers and search services run without internet access. Only the interactive agent toolbox has a separate outbound network, and the only published port is OpenSearch Dashboards on `127.0.0.1:5601`.

> Only analyze captures that you are authorized to inspect. Packet captures can contain credentials, messages, names, addresses, and other sensitive data. This repository intentionally contains no captures or credentials.

## Prerequisites

Install Docker Desktop for your operating system:

- [macOS](https://docs.docker.com/desktop/setup/install/mac-install/)
- [Windows](https://docs.docker.com/desktop/setup/install/windows-install/)
- [Linux](https://docs.docker.com/desktop/setup/install/linux/)

Give Docker Desktop at least 4 GB of memory; 6 GB is more comfortable. On Linux, Docker Engine with the Compose plugin also works. You also need Git and `curl`. On Windows, run the shell commands below from WSL or Git Bash.

## Five-minute quickstart

```sh
git clone https://github.com/pcapclass26-sys/pcap-agent-lab.git
cd pcap-agent-lab

./scripts/get-samples.sh
docker compose up -d
./scripts/analyze.sh pcaps/sample.pcap
```

The first run downloads and builds several images, so it can take a few minutes. The sample script downloads three small, benign captures from the official Wireshark wiki and verifies fixed SHA-256 checksums. The binary captures stay ignored by Git.

Open [http://127.0.0.1:5601](http://127.0.0.1:5601). In Dashboards, open **Discover** and create a data view named `pcap-*` using `@timestamp` as the time field. A successful `analyze.sh` run prints the Zeek and Suricata document counts and a run ID.

Start an AI CLI in the toolbox:

```sh
docker compose run agent claude
```

For Codex, use `docker compose run agent codex`. Both CLIs require their normal hosted-service login or an API key. Copy `.env.example` to `.env` only if you want Compose to pass keys from that ignored local file. Never commit `.env`.

Stop the stack with `docker compose down`. To delete generated logs and the OpenSearch index, run `./scripts/reset.sh`.

## What each service does

| Service | Plain-language role |
| --- | --- |
| `zeek` | Reads one capture and turns network activity into structured connection, DNS, HTTP, TLS, and other logs. It is a one-shot job started by `analyze.sh`. |
| `suricata` | Reads the same capture and checks traffic against a build-time snapshot of the ET Open detection rules. It writes `eve.json` and is also a one-shot job. |
| `ingest` | Watches both analyzers' logs, normalizes useful fields, and sends batches to OpenSearch. Re-reading a log is safe because document IDs are deterministic. |
| `opensearch` | Stores and searches the normalized events. It has no host port. |
| `opensearch-dashboards` | Provides the browser UI at `127.0.0.1:5601`; it is the only service that publishes a port. |
| `agent` | Interactive toolbox with packet utilities, Python libraries, and both agent CLIs. It mounts captures read-only and may write notes or extracted artifacts only under `data/`. |

Analyzer output is grouped under `data/zeek/RUN_ID/` and `data/suricata/RUN_ID/`. OpenSearch indices use `pcap-zeek-*` and `pcap-suricata-*`. Common IP, port, protocol, DNS, alert, run, and log-location fields have explicit mappings; the complete original event is retained in a non-exploding `flat_object` field.

## Analyzing your own capture

```sh
./scripts/analyze.sh /path/to/authorized-capture.pcap
```

If the file is outside `pcaps/`, the script copies it there so Docker can mount it read-only. Accepted extensions are `.pcap`, `.pcapng`, `.cap`, and their gzip variants. Captures and all generated data are ignored by Git.

The `zeek` and `suricata` services use the Compose `analysis` profile, so `docker compose up -d` does not leave idle analyzer containers running. `analyze.sh` starts each pass, waits for it to finish, and then confirms that both products were indexed.

## Agent prompt examples

The agent starts in `/workspace/data`; captures are available read-only under `/workspace/pcaps`.

Beacon triage:

> Inspect `/workspace/pcaps/sample.pcap` with tshark and the indexed Zeek connection logs. Look for periodic outbound connections. Show the interval distribution, destinations, byte ratios, and evidence for or against beaconing. Do not contact any observed hosts.

DNS anomaly hunting:

> Analyze DNS in `/workspace/pcaps/dns.pcap`. Rank queried domains by unusual label length, entropy, query-type mix, and failure rate. Explain likely benign causes before labeling anything suspicious, and save a concise report under `/workspace/data/notes/`.

HTTP file extraction with TShark:

> Treat `/workspace/pcaps/http.pcap` as hostile. First list HTTP requests, response content types, and object sizes with tshark. Then extract HTTP objects into a new directory under `/workspace/data/extracted/` using `tshark --export-objects http,...`. Do not open or execute extracted files; report hashes and detected file types only.

Agent output can be wrong. Validate important conclusions against raw packet fields and analyzer logs.

## Security model

Captures are hostile input. A malformed packet can exercise complex native parsers, and a normal capture may contain private content. The lab therefore uses these boundaries:

- `pcaps/` is read-only in every container.
- `analysis_net` is an internal Docker network. Zeek, Suricata, ingest, OpenSearch, and Dashboards cannot reach the internet through it.
- `agent_egress` is a separate bridge joined only by the interactive agent. Hosted Claude or OpenAI API calls can leave the machine without granting outbound access to the analyzers or databases.
- No service publishes a port except Dashboards, and its mapping is forced to `127.0.0.1`.
- Containers drop Linux capabilities, set `no-new-privileges`, and use read-only root filesystems plus small temporary filesystems where their upstream images tolerate it.
- ET Open rules are downloaded while the local Suricata image is built, not while it processes a capture. External base images are pinned by immutable multi-architecture digest.
- The repository ignores captures, analyzer output, `.env`, editor state, and common build artifacts. Do not override those rules to commit lab data.

### Fully offline agent use

The agent has outbound access only for hosted LLM APIs. If you are using TShark, tcpdump, Scapy, or PyShark without a hosted agent, disable networking completely. In `docker-compose.yml`, temporarily replace the agent's `networks:` block with:

```yaml
network_mode: none
```

Then run `docker compose run --rm --no-deps agent bash`. Docker's `network_mode: none` gives the container only a loopback interface. The OpenSearch hostname will not be available in this mode, but the mounted log files remain available. Restore the two-network block before using a hosted CLI.

The commented `hermes-agent` section in `docker-compose.yml` is only an integration stub. To experiment with a self-hosted Hermes Agent later, choose and digest-pin its image and set `OLLAMA_HOST` to an external Ollama endpoint. This project does not install or implement Hermes.

## Troubleshooting

### OpenSearch exits or stays unhealthy

OpenSearch needs `vm.max_map_count=262144` on Linux. Check it with:

```sh
sysctl vm.max_map_count
sudo sysctl -w vm.max_map_count=262144
```

To make the value persistent, add `vm.max_map_count=262144` to `/etc/sysctl.conf`. With Docker Desktop on Windows/WSL, run `wsl -d docker-desktop sysctl -w vm.max_map_count=262144` from PowerShell. Also confirm Docker has at least 4 GB of memory, then inspect `docker compose logs opensearch`.

### Apple Silicon or architecture errors

All referenced upstream images are multi-architecture and should select ARM64 automatically. If an upstream package temporarily fails on ARM64, force x86-64 emulation for the affected build:

```sh
DOCKER_DEFAULT_PLATFORM=linux/amd64 docker compose build agent suricata
```

If necessary, temporarily add `platform: linux/amd64` to that service. Emulation is slower; remove the flag once the issue is resolved.

### Permission denied under `data/`

The analyzer jobs run as UID/GID 1000. On a typical Linux workstation, repair ownership with:

```sh
sudo chown -R "$(id -u):$(id -g)" data
```

If your account is not UID 1000, either create writable `data/zeek` and `data/suricata` directories for UID 1000 or change the two analyzer `user:` values to your numeric `id -u` and `id -g`. On Docker Desktop, also verify that the project directory is allowed in **Settings → Resources → File sharing**.

### No events appear in Dashboards

Run `docker compose ps`, then inspect `docker compose logs ingest`. Re-run `./scripts/analyze.sh pcaps/sample.pcap` and check its final counts. Confirm that the data view is `pcap-*` and widen the Discover time range: public samples often contain old timestamps.

### Dashboards is healthy but `127.0.0.1:5601` refuses connections

First restart or update Docker Desktop. Some Docker Desktop networking configurations do not activate a published host port for a container attached only to an internal network, even though Compose shows the correct `127.0.0.1` mapping. Do not work around this by attaching Dashboards to `agent_egress`; that would give the UI outbound internet access and weaken the lab boundary. If the issue persists, validate on Docker Engine for Linux and include `docker version`, `docker compose version`, and `docker compose ps` when asking for help.

### Resetting the lab

`./scripts/reset.sh` asks for confirmation, stops containers, deletes the OpenSearch volume, and removes generated Zeek and Suricata logs. It deliberately keeps downloaded captures. For scripts or CI, use `./scripts/reset.sh --yes`.

## License

MIT. See [LICENSE](LICENSE).

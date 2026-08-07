FROM node:22-bookworm-slim@sha256:d649c27dae7ba0137b3cef5dd75baa422c08dc3d9e3fc0c23dfb172dc3cc6436

ARG CLAUDE_CODE_VERSION=2.1.223
ARG CODEX_VERSION=0.146.1

ENV DEBIAN_FRONTEND=noninteractive \
    PATH=/opt/pcap-venv/bin:$PATH \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        jq \
        less \
        procps \
        python3 \
        python3-pip \
        python3-venv \
        tcpdump \
        tshark \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/pcap-venv \
    && /opt/pcap-venv/bin/pip install --no-cache-dir \
        pyshark==0.6 \
        scapy==2.6.1 \
    && npm install --global \
        "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
        "@openai/codex@${CODEX_VERSION}" \
    && npm cache clean --force

COPY --chown=node:node codex-config.toml /etc/pcap-agent/codex-config.toml
COPY --chown=node:node entrypoint.sh /usr/local/bin/pcap-agent-entrypoint
# Keep the canonical runtime guidance on the image's read-only root filesystem.
# Claude discovers CLAUDE.md while walking up from /workspace/data; the entrypoint
# exposes the same AGENTS.md to Codex through its ephemeral global config folder.
COPY --chown=node:node AGENTS.md CLAUDE.md /workspace/

USER node
WORKDIR /workspace/data

ENTRYPOINT ["pcap-agent-entrypoint"]
CMD ["bash"]

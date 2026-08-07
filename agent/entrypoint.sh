#!/bin/sh
set -eu

# HOME is an ephemeral tmpfs. Seed safe Codex defaults on each container run;
# credentials and other state remain writable but disappear with the container.
mkdir -p "$HOME/.codex"
if [ ! -e "$HOME/.codex/config.toml" ]; then
    cp /etc/pcap-agent/codex-config.toml "$HOME/.codex/config.toml"
fi
if [ ! -e "$HOME/.codex/AGENTS.md" ]; then
    ln -s /workspace/AGENTS.md "$HOME/.codex/AGENTS.md"
fi

exec "$@"

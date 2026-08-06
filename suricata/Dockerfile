FROM jasonish/suricata:8.0.2@sha256:8265743d05e225ed0a83c9223ec25fb2eeb019098e1f3d0c5d53a1db4d4d3559

# Fetch ET Open at build time. Runtime analysis remains on the internal-only
# network and therefore cannot silently update or exfiltrate capture data.
RUN suricata-update --no-test --no-reload \
    && test -s /var/lib/suricata/rules/suricata.rules \
    # The upstream config is mode 0600 for UID 998. Offline file analysis runs
    # as arbitrary UID 1000 with no capabilities, so make non-secret config
    # and the baked rule tree readable without granting any write access.
    && chmod -R a+rX /etc/suricata \
    && chmod 0755 /var/lib/suricata/rules

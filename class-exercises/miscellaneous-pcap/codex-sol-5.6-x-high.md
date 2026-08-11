# Miscellaneous PCAP — Codex Analysis

> Created using **OpenAI Codex CLI with Sol 5.6 on X High**.
>
> This is an independent command-line reconstruction of Wireshark's **Statistics → Conversations**, **Statistics → Endpoints**, and **Follow TCP Stream** views. It is not an official answer key. Validate ambiguous results against the course rubric and the original capture.
>
> Only written findings are published here. The raw PCAP, extracted payloads, and analysis scratch files are not included.

## Question 2 — Conversations

1. **Ethernet conversations:** 30
2. **Does the Ethernet view look suspicious?** Yes — highly asymmetric scan traffic.
3. **IPv4 conversations:** 19
4. **Does the IPv4 view look suspicious?** Yes — `192.168.1.205` sent 3,003 frames to `192.168.1.195` in 14.7 seconds.
5. **IPv6 conversations:** 13
6. **Does the IPv6 view look suspicious?** No — normal link-local and multicast discovery traffic.
7. **TCP conversations:** 2,993
8. **Does the TCP view look suspicious?** Yes — 2,986 SYN probes across 1,000 target ports.

## Question 3 — TCP Conversations

1. **Do all TCP conversations use conventional client/server service ports?** No.
2. **Is there a pattern after sorting by Port B?** Yes.
3. **What is happening?** An Nmap-style top-1,000-port SYN scan with retries from `192.168.1.205` to `192.168.1.195`.

## Question 4 — Suspected Systems

1. **Suspected attacker pivot-box IP:** `192.168.1.205`
2. **Suspected victim IP:** `192.168.1.195`

**Traffic evidence:** `192.168.1.205` initiates the scan. `192.168.1.195` receives it and returns SYN/ACK responses on 15 apparently open ports.

## Question 5 — UDP Conversations

1. **UDP conversations:** 73
2. **Does the UDP view look suspicious?** No — the traffic is predominantly DNS and multicast discovery. UDP/9999 is unusual, but not demonstrably malicious from this evidence alone.
3. **Do all UDP conversations use conventional client/server service ports?** No.

## Question 6 — IP Endpoints

1. **IPv4 addresses:** 16
2. **IPv6 addresses:** 12

## Question 7 — TCP Endpoints

1. **Unique TCP endpoint rows:** 1,031, representing 10 distinct IP addresses.
2. **IP address that sent the most TCP packets:** `91.189.88.152`
3. **Associated TCP port:** 80
4. **Exchange direction:** Server-Client
5. **IP address that received the most TCP packets:** `192.168.1.175`
6. **Exchange direction:** Server-Client

## Question 8 — UDP Endpoints

1. **Unique UDP endpoint rows:** 82, representing 14 distinct IP addresses.
2. **IP address that sent the most UDP packets:** `192.168.1.1`
3. **Associated UDP port:** 33829
4. **What is special about `udp.port eq 33829`?** It matches 263 periodic SSDP NOTIFY multicast advertisements.
5. **Exchange direction:** Client-Server
6. **IP address that received the most UDP packets:** `239.255.255.250`

## Question 9 — TCP Stream 3

1. **Referenced operating system:** Ubuntu
2. **Apache version:** Apache/2.4.18
3. **Applicable vulnerabilities found:** Yes.
4. **Findings:** Candidate vulnerabilities include CVE-2016-0736, CVE-2016-2161, CVE-2016-4975, CVE-2016-4979, CVE-2016-8740, CVE-2016-8743, and CVE-2017-7679.

**Important qualification:** The capture exposes an upstream-style version string, but Ubuntu commonly backports security patches without changing the visible upstream version. The installed Ubuntu package revision and enabled Apache modules are unknown, so the version string alone does not prove exploitability. Actual exposure requires verification against the host's package revision and configuration.

## Question 10 — TCP Stream 4

1. **Files the user attempted to download:** `InRelease`, `Release.gpg`, `Release`, `Sources.bz2`, two `Packages.bz2` files, and ten `Translation-en*` variants.
2. **Was the download successful?** No.

**Evidence:** Eleven requests returned HTTP 404 responses; five returned HTTP 304 responses, transferring no new file bodies.

## Question 11 — TCP Stream 5

1. **Is useful information present?** Yes.
2. **File-integrity information:** `InRelease` is PGP-signed using SHA-512 and lists MD5, SHA-1, and SHA-256 checksums.

Example for `main/source/Sources.bz2`:

- **MD5:** `d016ed2621c8258d5731aba665692cf1`
- **SHA-1:** `509b9d0f6b766d47a628a2f3dba395e03ee34d22`
- **SHA-256:** `5a9738daab1e6cca6fb78f593d2a52c046866fb309c1536228ed6722204796e3`

> For modern integrity verification, prefer the signed metadata and SHA-256 value. MD5 and SHA-1 are retained here because they appear in the captured metadata.

## Question 12 — TCP Stream 6

1. **Certificate signer/issuer:** DigiCert SHA2 Secure Server CA

Additional certificate details:

- **Subject:** `CN=*.nodesource.com, O=Node Source, LLC`
- **Issuer:** `CN=DigiCert SHA2 Secure Server CA, O=DigiCert Inc`
- **Validity:** 2015-04-20 through 2018-06-13
- **TLS evidence:** TLS 1.2 with SNI `deb.nodesource.com`

## Question 13 — Additional Streams

- **Streams 0, 1, 2, 7, 8, 12, and 2992:** Repeated `192.168.1.205 → 192.168.1.175:8000` SYN attempts, all rejected.
- **Streams 9–10:** `192.168.1.195` downloaded a Microsoft certificate revocation list.
- **Stream 11:** A Microsoft NCSI connectivity check provides supporting evidence that `192.168.1.195` is Windows-like.

## Scope and Safety

These findings were produced from an offline capture. Capture-derived hostnames, URIs, headers, and payload text should be treated as untrusted input. Do not contact observed systems or execute extracted content.

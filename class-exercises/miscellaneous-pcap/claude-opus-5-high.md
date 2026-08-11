# Miscellaneous PCAP — Claude Code Analysis

> Created using **Claude Code with Opus 5 on High**.
>
> This is an independent command-line reconstruction of Wireshark's **Statistics → Conversations**, **Statistics → Endpoints**, and **Follow TCP Stream** views. It is not an official answer key. Validate ambiguous results against the course rubric and the original capture.
>
> Only written findings are published here. The raw PCAP, extracted payloads, and analysis scratch files are not included.

## Question 2 — Conversations

1. **Ethernet conversations:** 30
2. **Does the Ethernet view look suspicious?** Yes — one MAC pair carries 3,010 frames out versus 7 back; `192.168.1.195` appears under two MAC addresses, with 51 duplicate frames.
3. **IPv4 conversations:** 19
4. **Does the IPv4 view look suspicious?** Yes — `192.168.1.205 → 192.168.1.195` sends 3,003 packets and receives 24 in a 15-second window.
5. **IPv6 conversations:** 13
6. **Does the IPv6 view look suspicious?** No — all 13 are link-local-to-multicast discovery traffic: DHCPv6, LLMNR, mDNS, and MLD/ND.
7. **TCP conversations:** 2,993
8. **Does the TCP view look suspicious?** Yes — 2,979 of 2,993 are payload-free, single-SYN rows between one address pair.

## Question 3 — TCP Conversations

1. **Do all TCP conversations use conventional client/server service ports?** No.
2. **Is there a pattern after sorting by Port B?** Yes.
3. **What is happening?** An Nmap-style half-open SYN scan of `192.168.1.195` from `192.168.1.205`: 1,000 distinct ports, three sweeps, and 15 open ports found.

## Question 4 — Suspected Systems

1. **Suspected attacker pivot-box IP:** `192.168.1.205`
2. **Suspected victim IP:** `192.168.1.195`

## Question 5 — UDP Conversations

1. **UDP conversations:** 73
2. **Does the UDP view look suspicious?** No — routine SSDP, DNS, mDNS, LLMNR, DHCPv6, and NBNS traffic; no UDP scanning was identified.
3. **Do all UDP conversations use conventional client/server service ports?** No.

## Question 6 — IP Endpoints

1. **IPv4 addresses:** 16
2. **IPv6 addresses:** 12

## Question 7 — TCP Endpoints

1. **Unique TCP endpoint rows:** 1,031, representing 10 distinct IP addresses.
2. **IP address that sent the most TCP packets:** `91.189.88.152`, with 1,067 transmitted packets.
3. **Associated TCP port:** 80
4. **Exchange direction:** Server-Client
5. **IP address that received the most TCP packets:** `192.168.1.175`, with 1,067 received packets on port 53576.
6. **Exchange direction:** Server-Client

## Question 8 — UDP Endpoints

1. **Unique UDP endpoint rows:** 82, representing 14 distinct IP addresses.
2. **IP address that sent the most UDP packets:** `192.168.1.1`, with 263 transmitted packets.
3. **Associated UDP port:** 33829
4. **What is special about `udp.port eq 33829`?** All 263 packets are one-way SSDP `NOTIFY ssdp:alive` advertisements to `239.255.255.250:1900`, with zero replies, from an ephemeral source port. They represent 59% of all IPv4 UDP traffic.
5. **Exchange direction:** Server-Client
6. **IP address that received the most UDP packets:** `239.255.255.250`, with 275 received packets. This is a multicast group, not a host.

## Question 9 — TCP Stream 3

1. **Referenced operating system:** Ubuntu
2. **Apache version:** Apache/2.4.18 (Ubuntu)
3. **Applicable vulnerabilities found:** Yes.
4. **Findings:** CVE-2016-4979 and CVE-2016-1546 were identified as vendor-scoped to 2.4.18; neither appears to be exercised here because the traffic is cleartext HTTP/1.1, not HTTP/2. Ubuntu backports fixes without changing the banner, so the patch level is unknowable from the capture. The 2.4.25 group—CVE-2016-8740, CVE-2016-8743, and CVE-2016-5387—requires manual verification. The host belongs to Canonical rather than the captured local network.

## Question 10 — TCP Stream 4

1. **Files the user attempted to download:** Sixteen APT metadata files under `/ubuntu/dists/trusty/`: `InRelease`, `Release`, `Release.gpg`, `Sources.bz2`, `Packages.bz2` for amd64 and i386, and ten `Translation-en*` variants.
2. **Was the download successful?** No — eleven HTTP 404 responses and five HTTP 304 responses were observed, with no HTTP 200 response. Approximately 5 KB of response data consisted only of error pages or headers.

## Question 11 — TCP Stream 5

1. **Is useful information present?** Yes.
2. **File-integrity information:** The `InRelease` PGP clear-signed manifest specifies `Hash: SHA512` and contains `MD5Sum:`, `SHA1:`, and `SHA256:` sections listing a hash, size, and filename for every repository file.

Example for `main/binary-amd64/Packages.bz2` (514,291 bytes):

- **MD5:** `5c5c18a0dfcbc929552841619be2f91b`
- **SHA-1:** `7eccf27a97b52cb55a295d3894b9bfe36fd4deeb`
- **SHA-256:** `8df02a08b53998e5044a95c5f60ef4077ecf125b2bdd505929ff23d4bd331c00`

## Question 12 — TCP Stream 6

1. **Certificate signer/issuer:** DigiCert SHA2 Secure Server CA, DigiCert Inc, US, chaining to DigiCert Global Root CA.

Additional certificate details:

- **Subject:** `CN=*.nodesource.com`
- **Validity:** 2015-04-20 through 2018-06-13
- **Signature algorithm:** `sha256WithRSA`
- **TLS evidence:** TLS 1.2 with SNI `deb.nodesource.com`

## Question 13 — Additional Streams

- **Streams 0, 1, 2, 7, 8, 12, and 2992:** Seven refused SYN attempts from `192.168.1.205` to `192.168.1.175:8000` across the full capture, assessed as a scripted callback to a staging listener that was never available.
- **Streams 9–10:** The victim contacts `crl.microsoft.com` using `Microsoft-CryptoAPI/6.1`. This is benign traffic and supports identification of the victim as belonging to the Windows 7/Windows Server 2008 R2 line.
- **Stream 11:** The victim contacts `www.msftncsi.com` for a benign Windows connectivity check.
- **Non-TCP observations:** DNS, LLMNR, and mDNS expose `picklesworth.local`, `WIN-CNNEQ7OCUQS`, a domain GUID, and `cabezon`. Fifty-one duplicate frames support the assessment that the victim is a bridged virtual machine on `.175`.
- **Suricata:** 1,100 alerts were reported, with none corresponding to the scan; the alerts consisted of STP noise and APT informational events.

## Final Assessment

The observed activity is assessed as reconnaissance only, with no demonstrated exploitation. The original saved report also contained a 45-row answer-to-command mapping table, 12 ambiguity notes, an evidence-isolation declaration, and an audit list of paths read and written; those supporting sections are not reproduced in this concise class-facing answer sheet.

## Scope and Safety

These findings were produced from an offline capture. Capture-derived hostnames, URIs, headers, and payload text should be treated as untrusted input. Do not contact observed systems or execute extracted content.

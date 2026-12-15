# Architecture

- `nmapx-core`:
  - `types.rs` / `util.rs`: scan configuration, timing templates (`T0`..`T5`), progress/cancellation (`ScanControl`), UTC formatting, PRNG.
  - `services.rs`: frequency-ordered top 1000+ TCP and 100+ UDP service database, port/protocol parsers.
  - `targets.rs` / `dns.rs`: IPv4/IPv6 CIDR & octet-range expansion, exclusions, pure-Rust DNS wire-format resolver (`PTR`, `A`, `TXT`, `CHAOS`).
  - `raw.rs` / `discovery.rs`: RFC 1071 checksums, raw TCP/ICMP/IP-proto builders (gated for root/`CAP_NET_RAW`), unprivileged `SOCK_DGRAM` ICMP Echo, `/proc/net/arp` discovery, and Linux/Android `IP_RECVERR` traceroute.
  - `scanner.rs`: bounded-concurrency async TCP connect (`-sT`), UDP (`-sU`), and raw flag probing with token-bucket rate limiting and retries.
  - `tls.rs` / `version.rs`: pure-Rust TLS ClientHello + ASN.1 DER X.509 parser and service/version probing (`-sV`).
  - `scripts.rs` / `os_detect.rs` / `command_parser.rs`: 21 built-in NSE-style scripts, multi-signal OS fingerprinting (`-O`), and full Nmap CLI command parser.
- `nmapx-output`: Normal (`-oN`), XML (`-oX`), Grepable (`-oG`), and JSON (`-oJ`/`--json`) renderers.
- `nmapx-cli`: Clap command surface with `normalize_nmap_args` for compound Nmap flags, profiles, `capabilities`, `scripts`, `--stats-every`, and Ctrl+C cancellation.
- `nmapx-android`: Panic-safe JNI bridge (`startScan`, `startCommandScan`, `pollScan`, `cancelScan`, `freeScan`, `renderReport`, `listScriptsJson`, `capabilitiesJson`, `previewCommand`, plus legacy `scanJson`).
- `apps/android`: Kotlin + Jetpack Compose Material 3 UI (`Scan`, `Results`, `History`, `Explore`).
- `xtask`: local build orchestration and archive/checksum generation.

## Safety and privilege boundaries

- Target expansion is capped at 65,536 hosts and scans are capped at 1,000,000 probe attempts; concurrency is capped at 4096.
- Raw socket scans (`-sS`, `-sN`, `-sF`, `-sX`, `-sA`, `-sW`, `-sM`, `-sO`) require root or `CAP_NET_RAW`. When unprivileged, `-sS` cleanly warns and falls back to `-sT`.
- Use only on networks you own or are explicitly authorized to assess.

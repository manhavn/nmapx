# NmapX

Cross-platform Rust network scanner and Android Jetpack Compose GUI implementing core Nmap scanning, host discovery, service/TLS/OS fingerprinting, built-in NSE-style scripts, and standard output formats.

## Quick start

```sh
mise install
mise exec -- cargo run -p nmapx -- --help
mise exec -- cargo run -p nmapx -- -sT -sV -sC -T4 -p 22,80,443 127.0.0.1
mise exec -- cargo run -p nmapx -- scan localhost -p 80 --json -
mise exec -- cargo run -p nmapx -- --profile intense 127.0.0.1
```

After manually publishing a compatible GitHub Release, the intended end-user installation is:

```sh
mise use -g github:manhavn/nmapx
nmapx --help
```

## Implemented features

- **Scan techniques**: TCP Connect (`-sT`), UDP (`-sU` with protocol-aware probes), Ping Scan (`-sn` / `-sP`), List Scan (`-sL`), and Unix raw-socket TCP/IP scans (`-sS`, `-sN`, `-sF`, `-sX`, `-sA`, `-sW`, `-sM`, `-sO`, `--scanflags`; `-sS` automatically falls back to `-sT` when unprivileged).
- **Target & port specification**: Single IPs (IPv4/IPv6), hostnames, CIDR (`/24`), octet ranges/lists/wildcards (`10.0.1,2.1-50`), `-iL`, `--exclude`, `--excludefile`, `-p` ranges, `-p-`, `-F` (top 100), `--top-ports`, `T:`/`U:` mixed protocol specs, service names (`-p http,ssh`), and `--exclude-ports`.
- **Host discovery & DNS**: `-Pn`, `-PE` (unprivileged `SOCK_DGRAM` ICMP Echo on Linux/Android), `-PP`, `-PM`, `-PS`, `-PA`, `-PU`, `-PR` (`/proc/net/arp` neighbor discovery), `-n`, `-R`, `--dns-servers`, `-4`, `-6`, and `--traceroute` (via Linux/Android `IP_RECVERR`).
- **Detection & scripting**: `-sV` service/version detection + pure-Rust TLS X.509 certificate parsing, `-O` / `--osscan-guess` OS fingerprinting, `-A` aggressive mode, and 21 built-in NSE-style scripts (`-sC`, `--script`, `--script-args`, `nmapx scripts`).
- **Timing, tuning & profiles**: `-T0`..`-T5`, `--timeout`, `--host-timeout`, `--scan-delay`, `--concurrency`, `--max-retries`, `--max-rate`, `--min-rate`, `-g`/`--source-port`, `--ttl`, `--data-length`, `-r`, `--randomize-hosts`, `--stats-every`, `--profile <quick|quick-plus|intense|intense-udp|all-ports|ping|web|vuln>`, and Ctrl+C cancellation.
- **Output formats**: Normal Nmap table (`-oN` / default), XML (`-oX`), Grepable (`-oG`), JSON (`-oJ` / `--json`), RFC 4180 CSV, `-oA <basename>` (all 4 Nmap formats), plus `--format <text|normal|json|csv|xml|grepable>` and `-o` / `--output <FILE>`.
- **Android Jetpack Compose GUI**: 4-tab Material 3 app (`Scan`, `Results`, `History`, `Explore`) with 9 scan profiles, Guided Builder + raw Nmap CLI mode, live progress/cancel, Visual/Nmap/JSON/XML/Grep/CSV viewers, Copy/Share, offline history (View/Reuse/Share/Clear), searchable script catalog, and device capability diagnostics.

## Local builds

```sh
sh scripts/bootstrap.sh
mise exec -- cargo xtask doctor
mise exec -- cargo xtask build cli
mise exec -- cargo xtask build android
mise exec -- cargo xtask build all
mise exec -- cargo xtask release verify
```

Release archives, APK, `SHA256SUMS`, and `release-manifest.json` are output to `release/v0.1.0/` for manual GitHub Release upload (no CI). See [build and release guide](docs/BUILD.md) and [architecture guide](docs/ARCHITECTURE.md).

Use only on networks you own or are explicitly authorized to assess.

use clap::{Args, Parser, Subcommand, ValueEnum};
use nmapx_core::raw::parse_scanflags;
use nmapx_core::services::{
    parse_ip_protocols, parse_port_spec, parse_ports, top_tcp_ports, top_udp_ports,
};
use nmapx_core::util::parse_duration_str;
use nmapx_core::{
    capabilities, format_nmap_command, list_scripts, scan_with_control, DnsMode, HostDiscoveryMode,
    ScanConfig, ScanControl, ScanReport, ScanType, TimingTemplate,
};
use nmapx_output::{
    render_csv, render_grepable, render_normal, render_report_json, render_xml, RenderOptions,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "nmapx",
    version,
    about = "NmapX: Cross-platform Rust Network Scanner",
    long_about = "NmapX: Cross-platform Rust network scanner with Nmap-compatible flags, service/TLS/OS detection, built-in NSE scripts, and multiple output formats.\nInstall: mise use -g github:manhavn/nmapx\nDocumentation: https://github.com/manhavn/nmapx\nScan only networks you own or are explicitly authorized to assess."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    scan: ScanArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Run a network scan (also works directly without typing 'scan')
    Scan(ScanArgs),
    /// Show live platform capabilities and privilege status
    Capabilities,
    /// List built-in NSE-style scripts and categories
    Scripts {
        /// Optional filter by script name or category (e.g. http, ssl, default)
        filter: Option<String>,
    },
    /// Print comprehensive usage examples
    Docs,
    /// Print mise and release installation instructions
    InstallHelp,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
enum OutputFormat {
    #[default]
    Normal,
    Text,
    Json,
    Csv,
    Xml,
    Grepable,
}

#[derive(Args, Clone, Default)]
struct ScanArgs {
    /// Targets: IP, hostname, CIDR (192.168.1.0/24), or octet ranges (10.0.1-5.1-50)
    #[arg(value_name = "TARGET")]
    targets: Vec<String>,

    /// Read targets from file (one per line or whitespace-separated)
    #[arg(long = "iL", value_name = "FILE")]
    input_list: Option<PathBuf>,

    /// Exclude targets (comma-separated IPs/CIDRs/hostnames)
    #[arg(long = "exclude", value_name = "TARGETS")]
    exclude: Option<String>,

    /// Exclude targets from file
    #[arg(long = "excludefile", value_name = "FILE")]
    exclude_file: Option<PathBuf>,

    /// Scan profile preset (quick, quick-plus, intense, intense-udp, all-ports, ping, web, vuln)
    #[arg(long = "profile", value_name = "NAME")]
    profile: Option<String>,

    // ---- Scan Techniques ----
    /// TCP SYN stealth scan (-sS; falls back to -sT if unprivileged)
    #[arg(long = "sS")]
    syn_scan: bool,
    /// TCP Connect scan (-sT)
    #[arg(short = 's', long = "tcp-connect", alias = "sT")]
    tcp_connect: bool,
    /// UDP scan (-sU)
    #[arg(long = "sU")]
    udp_scan: bool,
    /// TCP NULL scan (-sN)
    #[arg(long = "sN")]
    null_scan: bool,
    /// TCP FIN scan (-sF)
    #[arg(long = "sF")]
    fin_scan: bool,
    /// TCP Xmas scan (-sX)
    #[arg(long = "sX")]
    xmas_scan: bool,
    /// TCP ACK firewall rule scan (-sA)
    #[arg(long = "sA")]
    ack_scan: bool,
    /// TCP Window scan (-sW)
    #[arg(long = "sW")]
    window_scan: bool,
    /// TCP Maimon scan (-sM)
    #[arg(long = "sM")]
    maimon_scan: bool,
    /// IP Protocol scan (-sO)
    #[arg(long = "sO")]
    ip_proto_scan: bool,
    /// Ping scan: host discovery only, disable port scan (-sn / -sP)
    #[arg(long = "sn", alias = "sP")]
    ping_only: bool,
    /// List scan: expand & resolve targets without sending probes (-sL)
    #[arg(long = "sL")]
    list_only: bool,
    /// Customize TCP scan flags (e.g. SYN,ACK or numeric)
    #[arg(long = "scanflags", value_name = "FLAGS")]
    scanflags: Option<String>,

    // ---- Port Specification ----
    /// Ports/ranges/services (e.g. 22,80,443, 1-1024, T:80,U:53, http,ssh, or - for all)
    #[arg(short = 'p', long = "ports", value_name = "PORTS")]
    ports: Option<String>,
    /// Fast mode: scan top 100 ports (-F)
    #[arg(short = 'F', long = "fast")]
    fast: bool,
    /// Scan N most common ports
    #[arg(long = "top-ports", value_name = "N")]
    top_ports: Option<usize>,
    /// Exclude specified ports from scanning
    #[arg(long = "exclude-ports", value_name = "PORTS")]
    exclude_ports: Option<String>,
    /// Scan ports sequentially instead of randomizing (-r)
    #[arg(short = 'r', long = "no-randomize-ports")]
    sequential_ports: bool,

    // ---- Host Discovery ----
    /// Skip host discovery; treat all hosts as online (-Pn)
    #[arg(long = "Pn", alias = "PN")]
    skip_discovery: bool,
    /// ICMP echo ping discovery (-PE)
    #[arg(long = "PE")]
    disc_icmp_echo: bool,
    /// ICMP timestamp discovery (-PP)
    #[arg(long = "PP")]
    disc_icmp_timestamp: bool,
    /// ICMP netmask discovery (-PM)
    #[arg(long = "PM")]
    disc_icmp_netmask: bool,
    /// ARP/neighbor discovery (-PR)
    #[arg(long = "PR")]
    disc_arp: bool,
    /// TCP SYN discovery probes on comma-separated ports (-PS[ports])
    #[arg(long = "PS", value_name = "PORTS")]
    disc_syn: Option<String>,
    /// TCP ACK discovery probes on comma-separated ports (-PA[ports])
    #[arg(long = "PA", value_name = "PORTS")]
    disc_ack: Option<String>,
    /// UDP discovery probes on comma-separated ports (-PU[ports])
    #[arg(long = "PU", value_name = "PORTS")]
    disc_udp: Option<String>,

    // ---- DNS & IP Family ----
    /// Never perform reverse DNS resolution (-n)
    #[arg(short = 'n', long = "no-dns")]
    no_dns: bool,
    /// Always perform reverse DNS resolution (-R)
    #[arg(short = 'R', long = "resolve-all")]
    always_dns: bool,
    /// Custom DNS servers (comma-separated IPs)
    #[arg(long = "dns-servers", value_name = "IPS")]
    dns_servers: Option<String>,
    /// Restrict to IPv4 (-4)
    #[arg(long = "ipv4")]
    ipv4_only: bool,
    /// Restrict to IPv6 (-6)
    #[arg(long = "ipv6")]
    ipv6_only: bool,

    // ---- Service, Script, OS, Traceroute ----
    /// Probe open ports for service/version info (-sV)
    #[arg(long = "sV")]
    service_detection: bool,
    /// Version detection intensity 0..=9
    #[arg(long = "version-intensity", value_name = "0-9")]
    version_intensity: Option<u8>,
    /// Light version probing (intensity 2)
    #[arg(long = "version-light")]
    version_light: bool,
    /// Try all version probes (intensity 9)
    #[arg(long = "version-all")]
    version_all: bool,
    /// Run default NSE scripts (-sC)
    #[arg(long = "sC")]
    default_scripts: bool,
    /// Run scripts matching comma-separated IDs/categories/globs
    #[arg(long = "script", value_name = "SCRIPTS")]
    script: Vec<String>,
    /// Script arguments (k1=v1,k2=v2)
    #[arg(long = "script-args", value_name = "ARGS")]
    script_args: Option<String>,
    /// Show help for matching scripts and exit
    #[arg(long = "script-help", value_name = "SCRIPTS")]
    script_help: Option<String>,
    /// Enable OS detection (-O)
    #[arg(short = 'O', long = "osscan")]
    os_detection: bool,
    /// Guess OS more aggressively
    #[arg(long = "osscan-guess")]
    osscan_guess: bool,
    /// Aggressive scan: enables -O, -sV, -sC, and --traceroute (-A)
    #[arg(short = 'A', long = "aggressive")]
    aggressive: bool,
    /// Trace hop path to each live host
    #[arg(long = "traceroute")]
    traceroute: bool,

    // ---- Timing & Performance ----
    /// Timing template 0..=5 (-T0..-T5)
    #[arg(short = 'T', long = "timing", value_name = "0-5")]
    timing: Option<u8>,
    /// Probe timeout (e.g. 1000, 500ms, 2s)
    #[arg(long = "timeout", value_name = "DUR")]
    timeout: Option<String>,
    /// Host/scan timeout (e.g. 30s, 5m)
    #[arg(long = "host-timeout", value_name = "DUR")]
    host_timeout: Option<String>,
    /// Delay between probes (e.g. 100ms, 1s)
    #[arg(long = "scan-delay", value_name = "DUR")]
    scan_delay: Option<String>,
    /// Maximum simultaneous probe tasks (1..=4096)
    #[arg(long = "concurrency", alias = "min-parallelism", value_name = "N")]
    concurrency: Option<usize>,
    /// Maximum probe retries
    #[arg(long = "max-retries", value_name = "N")]
    max_retries: Option<u32>,
    /// Minimum packets/probes per second hint
    #[arg(long = "min-rate", value_name = "N")]
    min_rate: Option<u32>,
    /// Maximum packets/probes per second rate limit
    #[arg(long = "max-rate", value_name = "N")]
    max_rate: Option<u32>,
    /// Randomize host order
    #[arg(long = "randomize-hosts")]
    randomize_hosts: bool,

    // ---- Evasion / Misc Probe Options ----
    /// Source port number (-g)
    #[arg(short = 'g', long = "source-port", value_name = "PORT")]
    source_port: Option<u16>,
    /// Set IP time-to-live
    #[arg(long = "ttl", value_name = "TTL")]
    ttl: Option<u8>,
    /// Append random payload padding up to LEN bytes
    #[arg(long = "data-length", value_name = "LEN")]
    data_length: Option<usize>,

    // ---- Output Options ----
    /// Output format for -o/--output or stdout (normal, text, json, csv, xml, grepable)
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::Normal)]
    format: OutputFormat,
    /// Output file for --format (or - for stdout)
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    output: Option<PathBuf>,
    /// Write normal Nmap text output to file (or - for stdout)
    #[arg(long = "oN", value_name = "FILE")]
    out_normal: Option<PathBuf>,
    /// Write XML output to file (or - for stdout)
    #[arg(long = "oX", value_name = "FILE")]
    out_xml: Option<PathBuf>,
    /// Write grepable output to file (or - for stdout)
    #[arg(long = "oG", value_name = "FILE")]
    out_grep: Option<PathBuf>,
    /// Write JSON report to file (or - for stdout)
    #[arg(long = "json", short = 'J', alias = "oJ", value_name = "FILE")]
    json: Option<PathBuf>,
    /// Output in all formats (<BASENAME>.nmap, .xml, .gnmap, .json)
    #[arg(long = "oA", value_name = "BASENAME")]
    out_all: Option<String>,
    /// Show reason for each port/host state
    #[arg(long = "reason")]
    reason: bool,
    /// Show only open ports
    #[arg(long = "open")]
    open: bool,
    /// Include closed, filtered, and down hosts in output
    #[arg(long = "all")]
    all: bool,
    /// Increase verbosity (-v, -vv)
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    verbose: u8,
    /// Print periodic scan progress to stderr (e.g. 2s)
    #[arg(long = "stats-every", value_name = "DUR")]
    stats_every: Option<String>,
}

/// Normalizes classic Nmap compound short flags (e.g. `-sT`, `-sS`, `-Pn`, `-oN`, `-T4`, `-p-`, `-PS80,443`, `-4`)
/// into Clap-friendly `--long` flags before parsing.
pub fn normalize_nmap_args<I>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = String>,
{
    let mut out = Vec::new();
    let mut iter = args.into_iter().peekable();
    if let Some(prog) = iter.next() {
        out.push(prog);
    }

    for arg in iter {
        match arg.as_str() {
            "-sS" => out.push("--sS".into()),
            "-sT" => out.push("--sT".into()),
            "-sU" => out.push("--sU".into()),
            "-sN" => out.push("--sN".into()),
            "-sF" => out.push("--sF".into()),
            "-sX" => out.push("--sX".into()),
            "-sA" => out.push("--sA".into()),
            "-sW" => out.push("--sW".into()),
            "-sM" => out.push("--sM".into()),
            "-sO" => out.push("--sO".into()),
            "-sn" => out.push("--sn".into()),
            "-sP" => out.push("--sP".into()),
            "-sL" => out.push("--sL".into()),
            "-sV" => out.push("--sV".into()),
            "-sC" => out.push("--sC".into()),
            "-Pn" | "-PN" | "-P0" => out.push("--Pn".into()),
            "-PE" => out.push("--PE".into()),
            "-PP" => out.push("--PP".into()),
            "-PM" => out.push("--PM".into()),
            "-PR" => out.push("--PR".into()),
            "-PS" => {
                out.push("--PS".into());
                out.push("80".into());
            }
            "-PA" => {
                out.push("--PA".into());
                out.push("80".into());
            }
            "-PU" => {
                out.push("--PU".into());
                out.push("40125".into());
            }
            "-oN" => out.push("--oN".into()),
            "-oX" => out.push("--oX".into()),
            "-oG" => out.push("--oG".into()),
            "-oJ" => out.push("--oJ".into()),
            "-oA" => out.push("--oA".into()),
            "-iL" => out.push("--iL".into()),
            "-4" => out.push("--ipv4".into()),
            "-6" => out.push("--ipv6".into()),
            "-p-" => {
                out.push("-p".into());
                out.push("-".into());
            }
            "-vv" => {
                out.push("-v".into());
                out.push("-v".into());
            }
            "-vvv" => {
                out.push("-v".into());
                out.push("-v".into());
                out.push("-v".into());
            }
            s if s.starts_with("-PS") && s.len() > 3 => {
                out.push("--PS".into());
                out.push(s[3..].to_string());
            }
            s if s.starts_with("-PA") && s.len() > 3 => {
                out.push("--PA".into());
                out.push(s[3..].to_string());
            }
            s if s.starts_with("-PU") && s.len() > 3 => {
                out.push("--PU".into());
                out.push(s[3..].to_string());
            }
            s if s.starts_with("-T") && s.len() == 3 && s.as_bytes()[2].is_ascii_digit() => {
                out.push("-T".into());
                out.push(s[2..].to_string());
            }
            s if s.starts_with("-oN") && s.len() > 3 => {
                out.push("--oN".into());
                out.push(s[3..].to_string());
            }
            s if s.starts_with("-oX") && s.len() > 3 => {
                out.push("--oX".into());
                out.push(s[3..].to_string());
            }
            s if s.starts_with("-oG") && s.len() > 3 => {
                out.push("--oG".into());
                out.push(s[3..].to_string());
            }
            s if s.starts_with("-oJ") && s.len() > 3 => {
                out.push("--oJ".into());
                out.push(s[3..].to_string());
            }
            s if s.starts_with("-oA") && s.len() > 3 => {
                out.push("--oA".into());
                out.push(s[3..].to_string());
            }
            _ => out.push(arg),
        }
    }
    out
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let normalized = normalize_nmap_args(raw_args.clone());
    let cli = Cli::parse_from(normalized);

    let result = match cli.command {
        Some(Command::Capabilities) => {
            print_capabilities();
            Ok(())
        }
        Some(Command::Scripts { filter }) => {
            print_scripts(filter.as_deref());
            Ok(())
        }
        Some(Command::Docs) => {
            print_docs();
            Ok(())
        }
        Some(Command::InstallHelp) => {
            println!("Install mise: https://mise.jdx.dev/getting-started.html\nInstall NmapX after a GitHub release is published:\n  mise use -g github:manhavn/nmapx\n  nmapx --help\nAndroid APK: download from GitHub Releases.");
            Ok(())
        }
        Some(Command::Scan(args)) => run_scan(args, raw_args).await,
        None => run_scan(cli.scan, raw_args).await,
    };

    if let Err(e) = result {
        eprintln!("nmapx: {e}");
        std::process::exit(2);
    }
}

fn print_capabilities() {
    let cap = capabilities();
    println!(
        "NmapX {} ({}/{})",
        env!("CARGO_PKG_VERSION"),
        cap.os,
        cap.arch
    );
    println!("  Privileged (euid=0):     {}", cap.is_privileged);
    println!("  Raw sockets (SYN/FIN..): {}", cap.raw_sockets);
    println!("  DGRAM ICMP Echo:         {}", cap.dgram_icmp);
    println!("  TCP Connect (-sT):       {}", cap.tcp_connect);
    println!("  UDP Scan (-sU):          {}", cap.udp_scan);
    println!("  Service/Version (-sV):   {}", cap.service_detection);
    println!("  TLS X.509 Inspection:    {}", cap.tls_inspection);
    println!("  Script Engine (-sC):     {}", cap.script_engine);
    println!("  OS Fingerprinting (-O):  {}", cap.os_detection_heuristic);
    println!("  Traceroute:              {}", cap.traceroute);
    println!("  ARP Neighbor Cache:      {}", cap.arp_cache_discovery);
    for note in cap.notes {
        println!("Note: {note}");
    }
}

fn print_scripts(filter: Option<&str>) {
    let scripts = list_scripts();
    let f_lower = filter.map(|s| s.to_ascii_lowercase());
    let mut count = 0usize;
    println!("{:<24} {:<28} {}", "SCRIPT", "CATEGORIES", "DESCRIPTION");
    for s in scripts {
        if let Some(ref f) = f_lower {
            let hit = s.id.to_ascii_lowercase().contains(f)
                || s.categories
                    .iter()
                    .any(|c| c.to_ascii_lowercase().contains(f))
                || s.description.to_ascii_lowercase().contains(f);
            if !hit {
                continue;
            }
        }
        println!(
            "{:<24} {:<28} {}",
            s.id,
            s.categories.join(","),
            s.description
        );
        count += 1;
    }
    println!("\nListed {count} built-in script(s).");
}

fn print_docs() {
    println!(
        "NmapX Examples:
  nmapx 127.0.0.1
  nmapx scan 192.168.1.0/24 -sn
  nmapx -sT -sV -sC -O -T4 -p 22,80,443 --reason 192.168.1.1
  nmapx -A -T4 scanme.nmap.org
  nmapx -sU --top-ports 20 192.168.1.1
  nmapx --profile intense 10.0.0.1-20 -oA scan_result
  nmapx -p T:80,443,U:53,161 --script \"http-*,ssl-cert\" 192.168.1.10
  nmapx scripts http
  nmapx capabilities"
    );
}

fn apply_profile(name: &str, cfg: &mut ScanConfig) -> Result<(), String> {
    match name.to_ascii_lowercase().as_str() {
        "quick" => {
            cfg.scan_types = vec![ScanType::TcpConnect];
            cfg.tcp_ports = top_tcp_ports(100);
            cfg.timing = TimingTemplate::Aggressive;
        }
        "quick-plus" => {
            cfg.scan_types = vec![ScanType::TcpConnect];
            cfg.tcp_ports = top_tcp_ports(100);
            cfg.service_detection = true;
            cfg.os_detection = true;
            cfg.timing = TimingTemplate::Aggressive;
        }
        "intense" => {
            cfg.scan_types = vec![ScanType::TcpConnect];
            cfg.tcp_ports = top_tcp_ports(1000);
            cfg.service_detection = true;
            cfg.os_detection = true;
            cfg.scripts = vec!["default".into()];
            cfg.traceroute = true;
            cfg.timing = TimingTemplate::Aggressive;
        }
        "intense-udp" => {
            cfg.scan_types = vec![ScanType::TcpConnect, ScanType::Udp];
            cfg.tcp_ports = top_tcp_ports(1000);
            cfg.udp_ports = top_udp_ports(100);
            cfg.service_detection = true;
            cfg.os_detection = true;
            cfg.scripts = vec!["default".into()];
            cfg.traceroute = true;
            cfg.timing = TimingTemplate::Aggressive;
        }
        "all-ports" | "intense-all" => {
            cfg.scan_types = vec![ScanType::TcpConnect];
            cfg.tcp_ports = (1..=65535).collect();
            cfg.service_detection = true;
            cfg.os_detection = true;
            cfg.scripts = vec!["default".into()];
            cfg.timing = TimingTemplate::Aggressive;
        }
        "ping" => {
            cfg.scan_types = vec![ScanType::PingOnly];
        }
        "web" => {
            cfg.scan_types = vec![ScanType::TcpConnect];
            cfg.tcp_ports = vec![80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000];
            cfg.service_detection = true;
            cfg.scripts = vec!["http-*".into(), "ssl-*".into()];
            cfg.timing = TimingTemplate::Aggressive;
        }
        "vuln" => {
            cfg.scan_types = vec![ScanType::TcpConnect];
            cfg.tcp_ports = top_tcp_ports(1000);
            cfg.service_detection = true;
            cfg.scripts = vec!["vuln".into(), "default".into()];
            cfg.timing = TimingTemplate::Aggressive;
        }
        other => {
            return Err(format!(
                "unknown profile '{other}'; expected quick, quick-plus, intense, intense-udp, all-ports, ping, web, or vuln"
            ));
        }
    }
    Ok(())
}

async fn run_scan(args: ScanArgs, raw_args: Vec<String>) -> Result<(), String> {
    if let Some(filter) = &args.script_help {
        print_scripts(Some(filter));
        return Ok(());
    }

    let mut cfg = ScanConfig::default();

    // Targets from CLI + -iL file
    cfg.targets.extend(args.targets.clone());
    if let Some(file) = &args.input_list {
        let content = std::fs::read_to_string(file)
            .map_err(|e| format!("failed to read {}: {e}", file.display()))?;
        for line in content.lines() {
            let line = line.split('#').next().unwrap_or("");
            for tok in line.split_whitespace() {
                cfg.targets.push(tok.to_string());
            }
        }
    }
    if cfg.targets.is_empty() {
        return Err("missing target; run nmapx --help".into());
    }

    if let Some(ex) = &args.exclude {
        cfg.exclude_targets.extend(
            ex.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );
    }
    if let Some(ex_file) = &args.exclude_file {
        let content = std::fs::read_to_string(ex_file)
            .map_err(|e| format!("failed to read {}: {e}", ex_file.display()))?;
        for line in content.lines() {
            let line = line.split('#').next().unwrap_or("");
            for tok in line.split_whitespace() {
                cfg.exclude_targets.push(tok.to_string());
            }
        }
    }

    if let Some(profile) = &args.profile {
        apply_profile(profile, &mut cfg)?;
    }

    // Scan types (explicit flags override profile scan_types if supplied)
    let mut scan_types = Vec::new();
    if args.syn_scan {
        scan_types.push(ScanType::TcpSyn);
    }
    if args.tcp_connect {
        scan_types.push(ScanType::TcpConnect);
    }
    if args.udp_scan {
        scan_types.push(ScanType::Udp);
    }
    if args.null_scan {
        scan_types.push(ScanType::TcpNull);
    }
    if args.fin_scan {
        scan_types.push(ScanType::TcpFin);
    }
    if args.xmas_scan {
        scan_types.push(ScanType::TcpXmas);
    }
    if args.ack_scan {
        scan_types.push(ScanType::TcpAck);
    }
    if args.window_scan {
        scan_types.push(ScanType::TcpWindow);
    }
    if args.maimon_scan {
        scan_types.push(ScanType::TcpMaimon);
    }
    if args.ip_proto_scan {
        scan_types.push(ScanType::IpProtocol);
    }
    if args.ping_only {
        scan_types.push(ScanType::PingOnly);
    }
    if args.list_only {
        scan_types.push(ScanType::ListOnly);
    }
    if let Some(sf) = &args.scanflags {
        scan_types.push(ScanType::CustomFlags(parse_scanflags(sf)?));
    }
    if !scan_types.is_empty() {
        cfg.scan_types = scan_types;
    }

    // Ports
    let is_ip_proto = cfg.scan_types.contains(&ScanType::IpProtocol);
    if let Some(port_str) = &args.ports {
        if is_ip_proto {
            cfg.ip_protocols = parse_ip_protocols(port_str)?;
        } else {
            let parsed = parse_port_spec(port_str)?;
            cfg.tcp_ports.clear();
            cfg.udp_ports.clear();
            cfg.tcp_ports.extend(parsed.tcp);
            cfg.udp_ports.extend(parsed.udp);
            let has_udp = cfg.scan_types.contains(&ScanType::Udp);
            let has_tcp = cfg.scan_types.iter().any(|s| {
                !matches!(
                    s,
                    ScanType::Udp | ScanType::IpProtocol | ScanType::PingOnly | ScanType::ListOnly
                )
            });
            if !parsed.unspecified.is_empty() {
                if has_tcp || !has_udp {
                    cfg.tcp_ports.extend(parsed.unspecified.iter().copied());
                }
                if has_udp {
                    cfg.udp_ports.extend(parsed.unspecified);
                }
            }
        }
    } else if let Some(n) = args.top_ports {
        cfg.tcp_ports = top_tcp_ports(n);
        if cfg.scan_types.contains(&ScanType::Udp) {
            cfg.udp_ports = top_udp_ports(n);
        }
    } else if args.fast {
        cfg.tcp_ports = top_tcp_ports(100);
        if cfg.scan_types.contains(&ScanType::Udp) {
            cfg.udp_ports = top_udp_ports(100);
        }
    }

    if let Some(ex_ports) = &args.exclude_ports {
        cfg.exclude_ports = parse_ports(ex_ports)?;
    }

    // Discovery
    if args.skip_discovery {
        cfg.discovery = HostDiscoveryMode::Skip;
    } else if args.disc_icmp_echo
        || args.disc_icmp_timestamp
        || args.disc_icmp_netmask
        || args.disc_arp
        || args.disc_syn.is_some()
        || args.disc_ack.is_some()
        || args.disc_udp.is_some()
    {
        cfg.discovery = HostDiscoveryMode::Custom {
            icmp_echo: args.disc_icmp_echo,
            icmp_timestamp: args.disc_icmp_timestamp,
            icmp_netmask: args.disc_icmp_netmask,
            tcp_syn_ports: args
                .disc_syn
                .as_deref()
                .map(parse_ports)
                .transpose()?
                .unwrap_or_default(),
            tcp_ack_ports: args
                .disc_ack
                .as_deref()
                .map(parse_ports)
                .transpose()?
                .unwrap_or_default(),
            udp_ports: args
                .disc_udp
                .as_deref()
                .map(parse_ports)
                .transpose()?
                .unwrap_or_default(),
            arp: args.disc_arp,
        };
    }

    // DNS & IP family
    if args.no_dns {
        cfg.dns_mode = DnsMode::Never;
    } else if args.always_dns {
        cfg.dns_mode = DnsMode::Always;
    }
    if let Some(srvs) = &args.dns_servers {
        for s in srvs.split(',') {
            let ip: IpAddr = s
                .trim()
                .parse()
                .map_err(|_| format!("invalid DNS server IP: {s}"))?;
            cfg.dns_servers.push(ip);
        }
    }
    cfg.ipv4_only = args.ipv4_only;
    cfg.ipv6_only = args.ipv6_only;

    // Detection, Scripts, OS, Traceroute
    if args.aggressive {
        cfg.service_detection = true;
        cfg.os_detection = true;
        cfg.traceroute = true;
        if !cfg.scripts.iter().any(|s| s == "default") {
            cfg.scripts.push("default".into());
        }
    }
    if args.service_detection {
        cfg.service_detection = true;
    }
    if let Some(vi) = args.version_intensity {
        cfg.version_intensity = vi;
    } else if args.version_light {
        cfg.version_intensity = 2;
    } else if args.version_all {
        cfg.version_intensity = 9;
    }
    if args.default_scripts && !cfg.scripts.iter().any(|s| s == "default") {
        cfg.scripts.push("default".into());
    }
    for s in &args.script {
        cfg.scripts.push(s.clone());
    }
    if let Some(sa) = &args.script_args {
        let mut map = BTreeMap::new();
        for pair in sa.split(',') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        cfg.script_args.extend(map);
    }
    if args.os_detection || args.osscan_guess {
        cfg.os_detection = true;
    }
    if args.osscan_guess {
        cfg.osscan_guess = true;
    }
    if args.traceroute {
        cfg.traceroute = true;
    }

    // Timing & tuning
    if let Some(t) = args.timing {
        cfg.timing = TimingTemplate::from_u8(t)?;
    }
    if let Some(t) = &args.timeout {
        cfg.timeout_ms = Some(parse_duration_str(t)?.as_millis() as u64);
    }
    if let Some(ht) = &args.host_timeout {
        cfg.host_timeout_ms = Some(parse_duration_str(ht)?.as_millis() as u64);
    }
    if let Some(sd) = &args.scan_delay {
        cfg.scan_delay_ms = Some(parse_duration_str(sd)?.as_millis() as u64);
    }
    if let Some(c) = args.concurrency {
        cfg.concurrency = Some(c);
    }
    if let Some(mr) = args.max_retries {
        cfg.max_retries = Some(mr);
    }
    cfg.min_rate = args.min_rate;
    cfg.max_rate = args.max_rate;
    if args.sequential_ports {
        cfg.randomize_ports = false;
    }
    if args.randomize_hosts {
        cfg.randomize_hosts = true;
    }
    cfg.source_port = args.source_port;
    cfg.ttl = args.ttl;
    cfg.data_length = args.data_length;
    cfg.show_reason = args.reason;
    cfg.open_only = args.open;
    cfg.verbosity = args.verbose;
    cfg.args_display = if raw_args.is_empty() {
        Some(format_nmap_command(&cfg))
    } else {
        Some(raw_args.join(" "))
    };

    // Setup cancellation & optional --stats-every ticker
    let control = ScanControl::new();
    let ctrl_sig = control.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\n[nmapx] Interrupt received, finishing active probes...");
            ctrl_sig.cancel();
        }
    });

    let stats_handle = if let Some(dur_str) = &args.stats_every {
        let dur = parse_duration_str(dur_str)?;
        if !dur.is_zero() {
            let ctrl_stats = control.clone();
            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(dur);
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let p = ctrl_stats.snapshot();
                    eprintln!(
                        "[stats] {} | {:.1}% | probes {}/{} | open {} | {:.1}s",
                        p.phase_label,
                        p.percent,
                        p.completed_probes,
                        p.total_probes,
                        p.open_ports_found,
                        p.elapsed_secs
                    );
                }
            }))
        } else {
            None
        }
    } else {
        None
    };

    let report = scan_with_control(cfg, control).await?;
    if let Some(h) = stats_handle {
        h.abort();
    }

    let render_opts = RenderOptions {
        open_only: args.open,
        show_reason: args.reason,
        show_all: args.all,
        verbosity: args.verbose,
    };

    write_outputs(&report, &args, &render_opts)
}

fn write_outputs(report: &ScanReport, args: &ScanArgs, opts: &RenderOptions) -> Result<(), String> {
    let mut wrote_any = false;

    if let Some(base) = &args.out_all {
        write_target(
            Path::new(&format!("{base}.nmap")),
            &render_normal(report, opts),
            &mut wrote_any,
        )?;
        write_target(
            Path::new(&format!("{base}.xml")),
            &render_xml(report),
            &mut wrote_any,
        )?;
        write_target(
            Path::new(&format!("{base}.gnmap")),
            &render_grepable(report),
            &mut wrote_any,
        )?;
        let json = render_report_json(report).map_err(|e| e.to_string())?;
        write_target(Path::new(&format!("{base}.json")), &json, &mut wrote_any)?;
    }

    if let Some(p) = &args.out_normal {
        write_target(p, &render_normal(report, opts), &mut wrote_any)?;
    }
    if let Some(p) = &args.out_xml {
        write_target(p, &render_xml(report), &mut wrote_any)?;
    }
    if let Some(p) = &args.out_grep {
        write_target(p, &render_grepable(report), &mut wrote_any)?;
    }
    if let Some(p) = &args.json {
        let json = render_report_json(report).map_err(|e| e.to_string())?;
        write_target(p, &json, &mut wrote_any)?;
    }

    if args.output.is_some() || args.format != OutputFormat::Normal {
        let body = match args.format {
            OutputFormat::Normal | OutputFormat::Text => render_normal(report, opts),
            OutputFormat::Json => render_report_json(report).map_err(|e| e.to_string())?,
            OutputFormat::Csv => render_csv(report, opts),
            OutputFormat::Xml => render_xml(report),
            OutputFormat::Grepable => render_grepable(report),
        };
        let target_path = args.output.as_deref().unwrap_or_else(|| Path::new("-"));
        write_target(target_path, &body, &mut wrote_any)?;
    }

    if !wrote_any {
        print!("{}", render_normal(report, opts));
    }
    Ok(())
}

fn write_target(path: &Path, content: &str, wrote_any: &mut bool) -> Result<(), String> {
    if path.as_os_str() == "-" {
        print!("{content}");
        if !content.ends_with('\n') {
            println!();
        }
    } else {
        std::fs::write(path, content).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    *wrote_any = true;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_compound_flags() {
        let norm = normalize_nmap_args([
            "nmapx".into(),
            "-sS".into(),
            "-sV".into(),
            "-sC".into(),
            "-Pn".into(),
            "-T4".into(),
            "-p-".into(),
            "-PS80,443".into(),
            "-oA".into(),
            "out".into(),
            "127.0.0.1".into(),
        ]);
        assert!(norm.contains(&"--sS".to_string()));
        assert!(norm.contains(&"--sV".to_string()));
        assert!(norm.contains(&"--sC".to_string()));
        assert!(norm.contains(&"--Pn".to_string()));
        assert!(norm.contains(&"-T".to_string()));
        assert!(norm.contains(&"4".to_string()));
        assert!(norm.contains(&"--PS".to_string()));
        assert!(norm.contains(&"80,443".to_string()));

        let parsed = Cli::try_parse_from(norm).unwrap();
        assert!(parsed.scan.syn_scan);
        assert!(parsed.scan.service_detection);
        assert!(parsed.scan.default_scripts);
        assert!(parsed.scan.skip_discovery);
        assert_eq!(parsed.scan.timing, Some(4));
        assert_eq!(parsed.scan.ports.as_deref(), Some("-"));
    }

    #[test]
    fn profile_presets_apply() {
        let mut cfg = ScanConfig::default();
        apply_profile("intense", &mut cfg).unwrap();
        assert!(cfg.service_detection);
        assert!(cfg.os_detection);
        assert!(cfg.traceroute);
        assert_eq!(cfg.scripts, vec!["default"]);
    }

    #[test]
    fn parse_format_and_output_coexistence() {
        let norm = normalize_nmap_args([
            "nmapx".into(),
            "scan".into(),
            "127.0.0.1".into(),
            "--format".into(),
            "csv".into(),
            "-o".into(),
            "out.csv".into(),
        ]);
        let parsed = Cli::try_parse_from(norm).unwrap();
        let Some(Command::Scan(args)) = parsed.command else {
            panic!("expected Scan subcommand");
        };
        assert!(args.format == OutputFormat::Csv);
        assert_eq!(args.output, Some(PathBuf::from("out.csv")));

        let norm2 = normalize_nmap_args([
            "nmapx".into(),
            "-oN".into(),
            "out.nmap".into(),
            "127.0.0.1".into(),
        ]);
        let parsed2 = Cli::try_parse_from(norm2).unwrap();
        assert_eq!(parsed2.scan.out_normal, Some(PathBuf::from("out.nmap")));
    }
}

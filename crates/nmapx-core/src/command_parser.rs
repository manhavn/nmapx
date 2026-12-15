use crate::raw::parse_scanflags;
use crate::services::{parse_ip_protocols, parse_port_spec, top_tcp_ports, top_udp_ports};
use crate::types::{DnsMode, HostDiscoveryMode, ScanConfig, ScanType, TimingTemplate};
use crate::util::parse_duration_str;
use std::net::IpAddr;

pub fn tokenize_command(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' => in_single = true,
                '"' => in_double = true,
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            }
        }
    }
    if in_single || in_double {
        return Err("unclosed quote in command string".into());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Ok(tokens)
}

pub fn parse_nmap_command(input: &str) -> Result<ScanConfig, String> {
    let mut tokens = tokenize_command(input)?;
    if tokens
        .first()
        .is_some_and(|t| matches!(t.as_str(), "nmap" | "nmapx" | "scan"))
    {
        tokens.remove(0);
    }
    if tokens.first().is_some_and(|t| t == "scan") {
        tokens.remove(0);
    }

    let mut cfg = ScanConfig::default();
    let mut explicit_scan_types: Vec<ScanType> = Vec::new();
    let mut fast_mode = false;
    let mut top_ports: Option<usize> = None;
    let mut port_spec_raw: Option<String> = None;
    let mut custom_discovery = false;
    let mut disc_icmp_echo = false;
    let mut disc_icmp_ts = false;
    let mut disc_icmp_mask = false;
    let mut disc_syn: Vec<u16> = Vec::new();
    let mut disc_ack: Vec<u16> = Vec::new();
    let mut disc_udp: Vec<u16> = Vec::new();
    let mut disc_arp = false;
    let mut skip_discovery = false;

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            tokens
                .get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing argument for {flag}"))
        };

        if let Some(rest) = tok.strip_prefix("-p") {
            let val = if rest.is_empty() {
                next_val(&mut i, "-p")?
            } else {
                rest.to_string()
            };
            port_spec_raw = Some(val);
        } else if let Some(rest) = tok.strip_prefix("--ports=") {
            port_spec_raw = Some(rest.to_string());
        } else if tok == "--ports" {
            port_spec_raw = Some(next_val(&mut i, "--ports")?);
        } else if tok == "-F" || tok == "--fast" {
            fast_mode = true;
        } else if tok == "--top-ports" {
            let v = next_val(&mut i, "--top-ports")?;
            top_ports = Some(
                v.parse::<usize>()
                    .map_err(|_| format!("invalid --top-ports value: {v}"))?,
            );
        } else if let Some(rest) = tok.strip_prefix("--top-ports=") {
            top_ports = Some(
                rest.parse::<usize>()
                    .map_err(|_| format!("invalid --top-ports value: {rest}"))?,
            );
        } else if tok == "--exclude-ports" {
            let v = next_val(&mut i, "--exclude-ports")?;
            cfg.exclude_ports.extend(crate::services::parse_ports(&v)?);
        } else if tok == "--exclude" {
            let v = next_val(&mut i, "--exclude")?;
            cfg.exclude_targets.extend(
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
        } else if tok == "-sT" || tok == "--tcp-connect" {
            push_unique_scan(&mut explicit_scan_types, ScanType::TcpConnect);
        } else if tok == "-sS" {
            push_unique_scan(&mut explicit_scan_types, ScanType::TcpSyn);
        } else if tok == "-sU" {
            push_unique_scan(&mut explicit_scan_types, ScanType::Udp);
        } else if tok == "-sN" {
            push_unique_scan(&mut explicit_scan_types, ScanType::TcpNull);
        } else if tok == "-sF" {
            push_unique_scan(&mut explicit_scan_types, ScanType::TcpFin);
        } else if tok == "-sX" {
            push_unique_scan(&mut explicit_scan_types, ScanType::TcpXmas);
        } else if tok == "-sA" {
            push_unique_scan(&mut explicit_scan_types, ScanType::TcpAck);
        } else if tok == "-sW" {
            push_unique_scan(&mut explicit_scan_types, ScanType::TcpWindow);
        } else if tok == "-sM" {
            push_unique_scan(&mut explicit_scan_types, ScanType::TcpMaimon);
        } else if tok == "-sO" {
            push_unique_scan(&mut explicit_scan_types, ScanType::IpProtocol);
        } else if tok == "-sn" || tok == "-sP" {
            push_unique_scan(&mut explicit_scan_types, ScanType::PingOnly);
        } else if tok == "-sL" {
            push_unique_scan(&mut explicit_scan_types, ScanType::ListOnly);
        } else if tok == "-sV" {
            cfg.service_detection = true;
        } else if tok == "-sC" {
            if !cfg.scripts.iter().any(|s| s == "default") {
                cfg.scripts.push("default".into());
            }
        } else if tok == "--script" {
            let v = next_val(&mut i, "--script")?;
            cfg.scripts.push(v);
        } else if let Some(rest) = tok.strip_prefix("--script=") {
            cfg.scripts.push(rest.to_string());
        } else if tok == "--script-args" {
            let v = next_val(&mut i, "--script-args")?;
            for pair in v.split(',') {
                if let Some((k, val)) = pair.split_once('=') {
                    cfg.script_args
                        .insert(k.trim().to_string(), val.trim().to_string());
                }
            }
        } else if tok == "-O" {
            cfg.os_detection = true;
        } else if tok == "--osscan-guess" || tok == "--fuzzy" {
            cfg.os_detection = true;
            cfg.osscan_guess = true;
        } else if tok == "-A" {
            cfg.os_detection = true;
            cfg.service_detection = true;
            if !cfg.scripts.iter().any(|s| s == "default") {
                cfg.scripts.push("default".into());
            }
            cfg.traceroute = true;
        } else if tok == "--traceroute" {
            cfg.traceroute = true;
        } else if tok == "-Pn" || tok == "-PN" || tok == "-P0" {
            skip_discovery = true;
        } else if tok == "-PE" {
            custom_discovery = true;
            disc_icmp_echo = true;
        } else if tok == "-PP" {
            custom_discovery = true;
            disc_icmp_ts = true;
        } else if tok == "-PM" {
            custom_discovery = true;
            disc_icmp_mask = true;
        } else if tok == "-PR" {
            custom_discovery = true;
            disc_arp = true;
        } else if let Some(ports_str) = tok.strip_prefix("-PS") {
            custom_discovery = true;
            if ports_str.is_empty() {
                disc_syn.push(80);
            } else {
                disc_syn.extend(crate::services::parse_ports(ports_str)?);
            }
        } else if let Some(ports_str) = tok.strip_prefix("-PA") {
            custom_discovery = true;
            if ports_str.is_empty() {
                disc_ack.push(80);
            } else {
                disc_ack.extend(crate::services::parse_ports(ports_str)?);
            }
        } else if let Some(ports_str) = tok.strip_prefix("-PU") {
            custom_discovery = true;
            if ports_str.is_empty() {
                disc_udp.push(40125);
            } else {
                disc_udp.extend(crate::services::parse_ports(ports_str)?);
            }
        } else if tok == "-n" {
            cfg.dns_mode = DnsMode::Never;
        } else if tok == "-R" {
            cfg.dns_mode = DnsMode::Always;
        } else if tok == "--dns-servers" {
            let v = next_val(&mut i, "--dns-servers")?;
            for part in v.split(',') {
                let ip: IpAddr = part
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid DNS server IP: {part}"))?;
                cfg.dns_servers.push(ip);
            }
        } else if tok == "-4" {
            cfg.ipv4_only = true;
        } else if tok == "-6" {
            cfg.ipv6_only = true;
        } else if let Some(t) = tok.strip_prefix("-T") {
            let num: u8 = t
                .parse()
                .map_err(|_| format!("invalid timing flag {tok}"))?;
            cfg.timing = TimingTemplate::from_u8(num)?;
        } else if tok == "--timeout" {
            let v = next_val(&mut i, "--timeout")?;
            let dur = parse_duration_str(&v)?;
            cfg.timeout_ms = Some(dur.as_millis() as u64);
        } else if tok == "--host-timeout" {
            let v = next_val(&mut i, "--host-timeout")?;
            let dur = parse_duration_str(&v)?;
            cfg.host_timeout_ms = Some(dur.as_millis() as u64);
        } else if tok == "--scan-delay" {
            let v = next_val(&mut i, "--scan-delay")?;
            let dur = parse_duration_str(&v)?;
            cfg.scan_delay_ms = Some(dur.as_millis() as u64);
        } else if tok == "--concurrency" || tok == "--min-parallelism" {
            let v = next_val(&mut i, tok)?;
            cfg.concurrency = Some(v.parse().map_err(|_| format!("invalid concurrency: {v}"))?);
        } else if tok == "--max-retries" {
            let v = next_val(&mut i, "--max-retries")?;
            cfg.max_retries = Some(v.parse().map_err(|_| format!("invalid max-retries: {v}"))?);
        } else if tok == "--min-rate" {
            let v = next_val(&mut i, "--min-rate")?;
            cfg.min_rate = Some(v.parse().map_err(|_| format!("invalid min-rate: {v}"))?);
        } else if tok == "--max-rate" {
            let v = next_val(&mut i, "--max-rate")?;
            cfg.max_rate = Some(v.parse().map_err(|_| format!("invalid max-rate: {v}"))?);
        } else if tok == "--version-intensity" {
            let v = next_val(&mut i, "--version-intensity")?;
            cfg.version_intensity = v
                .parse()
                .map_err(|_| format!("invalid version-intensity: {v}"))?;
        } else if tok == "--version-light" {
            cfg.version_intensity = 2;
        } else if tok == "--version-all" {
            cfg.version_intensity = 9;
        } else if tok == "--scanflags" {
            let v = next_val(&mut i, "--scanflags")?;
            let flags = parse_scanflags(&v)?;
            push_unique_scan(&mut explicit_scan_types, ScanType::CustomFlags(flags));
        } else if tok == "-g" || tok == "--source-port" {
            let v = next_val(&mut i, tok)?;
            cfg.source_port = Some(v.parse().map_err(|_| format!("invalid source port: {v}"))?);
        } else if tok == "--ttl" {
            let v = next_val(&mut i, "--ttl")?;
            cfg.ttl = Some(v.parse().map_err(|_| format!("invalid ttl: {v}"))?);
        } else if tok == "--data-length" {
            let v = next_val(&mut i, "--data-length")?;
            cfg.data_length = Some(v.parse().map_err(|_| format!("invalid data-length: {v}"))?);
        } else if tok == "-r" {
            cfg.randomize_ports = false;
        } else if tok == "--randomize-hosts" {
            cfg.randomize_hosts = true;
        } else if tok == "--reason" {
            cfg.show_reason = true;
        } else if tok == "--open" {
            cfg.open_only = true;
        } else if tok == "-v" {
            cfg.verbosity = cfg.verbosity.saturating_add(1);
        } else if tok == "-vv" {
            cfg.verbosity = cfg.verbosity.saturating_add(2);
        } else if tok == "-vvv" {
            cfg.verbosity = cfg.verbosity.saturating_add(3);
        } else if tok.starts_with('-') {
            return Err(format!("unrecognized option in command: {tok}"));
        } else {
            cfg.targets.push(tok.to_string());
        }
        i += 1;
    }

    if !explicit_scan_types.is_empty() {
        cfg.scan_types = explicit_scan_types;
    }

    if skip_discovery {
        cfg.discovery = HostDiscoveryMode::Skip;
    } else if custom_discovery {
        cfg.discovery = HostDiscoveryMode::Custom {
            icmp_echo: disc_icmp_echo,
            icmp_timestamp: disc_icmp_ts,
            icmp_netmask: disc_icmp_mask,
            tcp_syn_ports: disc_syn,
            tcp_ack_ports: disc_ack,
            udp_ports: disc_udp,
            arp: disc_arp,
        };
    }

    // Apply port selection
    let is_ip_proto = cfg.scan_types.contains(&ScanType::IpProtocol);
    if let Some(raw_p) = port_spec_raw {
        if is_ip_proto {
            cfg.ip_protocols = parse_ip_protocols(&raw_p)?;
        } else {
            let parsed = parse_port_spec(&raw_p)?;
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
    } else if let Some(top) = top_ports {
        cfg.tcp_ports = top_tcp_ports(top);
        if cfg.scan_types.contains(&ScanType::Udp) {
            cfg.udp_ports = top_udp_ports(top);
        }
    } else if fast_mode {
        cfg.tcp_ports = top_tcp_ports(100);
        if cfg.scan_types.contains(&ScanType::Udp) {
            cfg.udp_ports = top_udp_ports(100);
        }
    }

    cfg.args_display = Some(input.trim().to_string());
    Ok(cfg)
}

fn push_unique_scan(vec: &mut Vec<ScanType>, st: ScanType) {
    if !vec.contains(&st) {
        vec.push(st);
    }
}

pub fn format_nmap_command(cfg: &ScanConfig) -> String {
    let mut parts = vec!["nmapx".to_string()];

    for st in &cfg.scan_types {
        parts.push(st.flag_label().to_string());
    }
    if cfg.service_detection {
        parts.push("-sV".into());
    }
    if !cfg.scripts.is_empty() {
        if cfg.scripts.len() == 1 && cfg.scripts[0] == "default" {
            parts.push("-sC".into());
        } else {
            parts.push("--script".into());
            parts.push(cfg.scripts.join(","));
        }
    }
    if cfg.os_detection {
        parts.push("-O".into());
    }
    if cfg.traceroute {
        parts.push("--traceroute".into());
    }

    match &cfg.discovery {
        HostDiscoveryMode::Skip => parts.push("-Pn".into()),
        HostDiscoveryMode::Default => {}
        HostDiscoveryMode::Custom {
            icmp_echo,
            icmp_timestamp,
            icmp_netmask,
            tcp_syn_ports,
            tcp_ack_ports,
            udp_ports,
            arp,
        } => {
            if *icmp_echo {
                parts.push("-PE".into());
            }
            if *icmp_timestamp {
                parts.push("-PP".into());
            }
            if *icmp_netmask {
                parts.push("-PM".into());
            }
            if *arp {
                parts.push("-PR".into());
            }
            if !tcp_syn_ports.is_empty() {
                parts.push(format!(
                    "-PS{}",
                    tcp_syn_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if !tcp_ack_ports.is_empty() {
                parts.push(format!(
                    "-PA{}",
                    tcp_ack_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if !udp_ports.is_empty() {
                parts.push(format!(
                    "-PU{}",
                    udp_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
    }

    match cfg.dns_mode {
        DnsMode::Never => parts.push("-n".into()),
        DnsMode::Always => parts.push("-R".into()),
        DnsMode::Default => {}
    }

    if cfg.timing != TimingTemplate::Normal {
        parts.push(cfg.timing.as_flag().to_string());
    }
    if cfg.show_reason {
        parts.push("--reason".into());
    }
    if cfg.open_only {
        parts.push("--open".into());
    }
    if !cfg.tcp_ports.is_empty() {
        parts.push("-p".into());
        parts.push(compress_port_list(&cfg.tcp_ports));
    }
    if !cfg.exclude_targets.is_empty() {
        parts.push("--exclude".into());
        parts.push(cfg.exclude_targets.join(","));
    }
    for t in &cfg.targets {
        parts.push(t.clone());
    }
    parts.join(" ")
}

pub fn compress_port_list(ports: &[u16]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() == 65535 {
        return "-".into();
    }
    if sorted.len() > 25 {
        return format!("{} ports", sorted.len());
    }
    let mut ranges = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &p in sorted.iter().skip(1) {
        if p == prev + 1 {
            prev = p;
        } else {
            if start == prev {
                ranges.push(start.to_string());
            } else {
                ranges.push(format!("{start}-{prev}"));
            }
            start = p;
            prev = p;
        }
    }
    if start == prev {
        ranges.push(start.to_string());
    } else {
        ranges.push(format!("{start}-{prev}"));
    }
    ranges.join(",")
}

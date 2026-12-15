use nmapx_core::services::lookup_service;
use nmapx_core::{HostStatus, PortResult, PortState, ScanReport, ServiceInfo};
use std::fmt::Write;

#[derive(Debug, Clone, Default)]
pub struct RenderOptions {
    pub open_only: bool,
    pub show_reason: bool,
    pub show_all: bool,
    pub verbosity: u8,
}

/// Backward-compatible JSON renderer for flat `PortResult` slices.
pub fn render_json(results: &[PortResult]) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(results)
}

/// Backward-compatible plain table renderer for flat `PortResult` slices.
pub fn render_text(results: &[PortResult], show_all: bool) -> String {
    let mut output = String::from("IP\tPORT\tSTATE\tLATENCY(ms)\n");
    for r in results {
        if show_all || r.state == PortState::Open {
            let _ = writeln!(
                output,
                "{}\t{}\t{:?}\t{}",
                r.ip, r.port, r.state, r.latency_ms
            );
        }
    }
    output
}

pub fn render_report_json(report: &ScanReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

pub fn render_normal(report: &ScanReport, opts: &RenderOptions) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Starting {} {} ( https://github.com/manhavn/nmapx ) at {}",
        report.scanner, report.version, report.start_time_str
    );

    for warn in &report.warnings {
        let _ = writeln!(out, "Warning: {warn}");
    }

    for host in &report.hosts {
        if host.status == HostStatus::Down && opts.verbosity == 0 && !opts.show_all {
            continue;
        }
        let target_label = match (&host.hostname, &host.ptr_name) {
            (Some(h), _) => format!("{h} ({})", host.ip),
            (None, Some(ptr)) => format!("{ptr} ({})", host.ip),
            (None, None) => host.ip.to_string(),
        };
        let _ = writeln!(out, "NmapX scan report for {target_label}");
        match host.status {
            HostStatus::Up => {
                let lat = host
                    .latency_ms
                    .map(|ms| format!(" ({:.4}s latency)", ms / 1000.0))
                    .unwrap_or_default();
                if opts.show_reason {
                    let _ = writeln!(out, "Host is up, received {}{lat}.", host.status_reason);
                } else {
                    let _ = writeln!(out, "Host is up{lat}.");
                }
            }
            HostStatus::Down => {
                let _ = writeln!(out, "Host is down ({}).", host.status_reason);
                continue;
            }
            HostStatus::Unknown => {
                let _ = writeln!(out, "Host listed ({}).", host.status_reason);
                continue;
            }
        }

        if let Some(mac) = &host.mac_address {
            let _ = writeln!(out, "MAC Address: {mac}");
        }

        if !host.ports.is_empty() {
            let is_visible = |p: &PortResult| {
                if opts.show_all {
                    true
                } else if opts.open_only {
                    p.state == PortState::Open
                } else {
                    p.state.is_interesting() || host.ports.len() <= 25
                }
            };
            let visible: Vec<&PortResult> = host.ports.iter().filter(|p| is_visible(p)).collect();

            let hidden_closed = host
                .ports
                .iter()
                .filter(|p| p.state == PortState::Closed && !is_visible(p))
                .count();
            let hidden_filtered = host
                .ports
                .iter()
                .filter(|p| p.state == PortState::Filtered && !is_visible(p))
                .count();

            if hidden_closed > 0 {
                let _ = writeln!(
                    out,
                    "Not shown: {hidden_closed} closed {} ports",
                    host.ports
                        .first()
                        .map(|p| p.protocol.as_str())
                        .unwrap_or("tcp")
                );
            }
            if hidden_filtered > 0 {
                let _ = writeln!(out, "Not shown: {hidden_filtered} filtered ports");
            }

            if !visible.is_empty() {
                if opts.show_reason {
                    let _ = writeln!(
                        out,
                        "{:<12} {:<15} {:<18} {:<18} {}",
                        "PORT", "STATE", "SERVICE", "REASON", "VERSION"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "{:<12} {:<15} {:<18} {}",
                        "PORT", "STATE", "SERVICE", "VERSION"
                    );
                }

                for p in visible {
                    let port_proto = format!("{}/{}", p.port, p.protocol.as_str());
                    let svc_name = p
                        .service
                        .as_ref()
                        .map(|s| s.name.as_str())
                        .unwrap_or_else(|| lookup_service(p.port, p.protocol));
                    let version_str = p
                        .service
                        .as_ref()
                        .map(format_service_version)
                        .unwrap_or_default();

                    if opts.show_reason {
                        let reason_str = if let Some(ttl) = p.reason_ttl {
                            format!("{} ttl {ttl}", p.reason)
                        } else {
                            p.reason.clone()
                        };
                        let _ = writeln!(
                            out,
                            "{:<12} {:<15} {:<18} {:<18} {}",
                            port_proto,
                            p.state.as_str(),
                            svc_name,
                            reason_str,
                            version_str
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "{:<12} {:<15} {:<18} {}",
                            port_proto,
                            p.state.as_str(),
                            svc_name,
                            version_str
                        );
                    }

                    for sr in &p.scripts {
                        let mut lines = sr.output.lines();
                        if let Some(first) = lines.next() {
                            let _ = writeln!(out, "| {}: {}", sr.id, first);
                            for rest in lines {
                                let _ = writeln!(out, "|   {rest}");
                            }
                        }
                    }
                }
            }
        }

        if !host.os_matches.is_empty() {
            let formatted: Vec<String> = host
                .os_matches
                .iter()
                .take(3)
                .map(|m| format!("{} ({}%)", m.name, m.accuracy))
                .collect();
            let _ = writeln!(out, "OS guesses: {}", formatted.join(", "));
        }

        if !host.traceroute.is_empty() {
            let _ = writeln!(out, "\nTRACEROUTE");
            let _ = writeln!(out, "{:<4} {:<10} {}", "HOP", "RTT", "ADDRESS");
            for hop in &host.traceroute {
                let rtt = hop
                    .rtt_ms
                    .map(|r| format!("{r:.2} ms"))
                    .unwrap_or_else(|| "...".into());
                let addr = match (&hop.hostname, hop.ip) {
                    (Some(h), Some(ip)) => format!("{h} ({ip})"),
                    (None, Some(ip)) => ip.to_string(),
                    _ => "* * *".into(),
                };
                let _ = writeln!(out, "{:<4} {:<10} {addr}", hop.ttl, rtt);
            }
        }
        out.push('\n');
    }

    let _ = writeln!(
        out,
        "{} done: {} IP address(es) ({} host(s) up) scanned in {:.2} seconds{}",
        report.scanner,
        report.stats.hosts_total,
        report.stats.hosts_up,
        report.stats.elapsed_secs,
        if report.stats.cancelled {
            " [CANCELLED]"
        } else {
            ""
        }
    );
    out
}

fn format_service_version(svc: &ServiceInfo) -> String {
    let mut parts = Vec::new();
    if let Some(p) = &svc.product {
        parts.push(p.clone());
    }
    if let Some(v) = &svc.version {
        parts.push(v.clone());
    }
    if let Some(e) = &svc.extra_info {
        parts.push(format!("({e})"));
    }
    if parts.is_empty() {
        if let Some(b) = &svc.banner {
            return b.chars().take(60).collect();
        }
    }
    parts.join(" ")
}

pub fn render_xml(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        out,
        "<nmaprun scanner=\"{}\" args=\"{}\" start=\"{}\" startstr=\"{}\" version=\"{}\">",
        xml_escape(&report.scanner.to_lowercase()),
        xml_escape(&report.args),
        report.stats.started_at_unix,
        xml_escape(&report.start_time_str),
        xml_escape(&report.version),
    );
    let _ = writeln!(out, "  <verbose level=\"0\"/>");

    for host in &report.hosts {
        let _ = writeln!(out, "  <host>");
        let state = match host.status {
            HostStatus::Up => "up",
            HostStatus::Down => "down",
            HostStatus::Unknown => "unknown",
        };
        let _ = writeln!(
            out,
            "    <status state=\"{state}\" reason=\"{}\"/>",
            xml_escape(&host.status_reason)
        );
        let addr_type = if host.ip.is_ipv6() { "ipv6" } else { "ipv4" };
        let _ = writeln!(
            out,
            "    <address addr=\"{}\" addrtype=\"{addr_type}\"/>",
            host.ip
        );
        if let Some(mac) = &host.mac_address {
            let _ = writeln!(
                out,
                "    <address addr=\"{}\" addrtype=\"mac\"/>",
                xml_escape(mac)
            );
        }

        if host.hostname.is_some() || host.ptr_name.is_some() {
            let _ = writeln!(out, "    <hostnames>");
            if let Some(h) = &host.hostname {
                let _ = writeln!(
                    out,
                    "      <hostname name=\"{}\" type=\"user\"/>",
                    xml_escape(h)
                );
            }
            if let Some(p) = &host.ptr_name {
                let _ = writeln!(
                    out,
                    "      <hostname name=\"{}\" type=\"PTR\"/>",
                    xml_escape(p)
                );
            }
            let _ = writeln!(out, "    </hostnames>");
        }

        if !host.ports.is_empty() {
            let _ = writeln!(out, "    <ports>");
            for p in &host.ports {
                let _ = writeln!(
                    out,
                    "      <port protocol=\"{}\" portid=\"{}\">",
                    p.protocol.as_str(),
                    p.port
                );
                let _ = writeln!(
                    out,
                    "        <state state=\"{}\" reason=\"{}\"{}/>",
                    p.state.as_str(),
                    xml_escape(&p.reason),
                    p.reason_ttl
                        .map(|t| format!(" reason_ttl=\"{t}\""))
                        .unwrap_or_default()
                );
                if let Some(svc) = &p.service {
                    let _ = write!(
                        out,
                        "        <service name=\"{}\" conf=\"{}\"",
                        xml_escape(&svc.name),
                        svc.confidence
                    );
                    if let Some(prod) = &svc.product {
                        let _ = write!(out, " product=\"{}\"", xml_escape(prod));
                    }
                    if let Some(ver) = &svc.version {
                        let _ = write!(out, " version=\"{}\"", xml_escape(ver));
                    }
                    if let Some(ext) = &svc.extra_info {
                        let _ = write!(out, " extrainfo=\"{}\"", xml_escape(ext));
                    }
                    if let Some(tun) = &svc.tunnel {
                        let _ = write!(out, " tunnel=\"{}\"", xml_escape(tun));
                    }
                    let _ = writeln!(out, "/>");
                }
                for sr in &p.scripts {
                    let _ = writeln!(
                        out,
                        "        <script id=\"{}\" output=\"{}\"/>",
                        xml_escape(&sr.id),
                        xml_escape(&sr.output)
                    );
                }
                let _ = writeln!(out, "      </port>");
            }
            let _ = writeln!(out, "    </ports>");
        }

        if !host.os_matches.is_empty() {
            let _ = writeln!(out, "    <os>");
            for m in &host.os_matches {
                let _ = writeln!(
                    out,
                    "      <osmatch name=\"{}\" accuracy=\"{}\">",
                    xml_escape(&m.name),
                    m.accuracy
                );
                let _ = writeln!(
                    out,
                    "        <osclass osfamily=\"{}\" accuracy=\"{}\"/>",
                    xml_escape(&m.family),
                    m.accuracy
                );
                let _ = writeln!(out, "      </osmatch>");
            }
            let _ = writeln!(out, "    </os>");
        }

        if !host.traceroute.is_empty() {
            let _ = writeln!(out, "    <trace>");
            for hop in &host.traceroute {
                let _ = write!(out, "      <hop ttl=\"{}\"", hop.ttl);
                if let Some(ip) = hop.ip {
                    let _ = write!(out, " ipaddr=\"{ip}\"");
                }
                if let Some(h) = &hop.hostname {
                    let _ = write!(out, " host=\"{}\"", xml_escape(h));
                }
                if let Some(r) = hop.rtt_ms {
                    let _ = write!(out, " rtt=\"{r:.2}\"");
                }
                let _ = writeln!(out, "/>");
            }
            let _ = writeln!(out, "    </trace>");
        }

        let _ = writeln!(out, "  </host>");
    }

    let _ = writeln!(out, "  <runstats>");
    let _ = writeln!(
        out,
        "    <finished time=\"{}\" timestr=\"{}\" elapsed=\"{:.2}\"/>",
        report.stats.finished_at_unix,
        xml_escape(&report.finish_time_str),
        report.stats.elapsed_secs
    );
    let _ = writeln!(
        out,
        "    <hosts up=\"{}\" down=\"{}\" total=\"{}\"/>",
        report.stats.hosts_up, report.stats.hosts_down, report.stats.hosts_total
    );
    let _ = writeln!(out, "  </runstats>");
    let _ = writeln!(out, "</nmaprun>");
    out
}

pub fn render_grepable(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# {} {} scan initiated {} as: {}",
        report.scanner, report.version, report.start_time_str, report.args
    );
    for host in &report.hosts {
        let name = host
            .hostname
            .as_deref()
            .or(host.ptr_name.as_deref())
            .unwrap_or("");
        let status = match host.status {
            HostStatus::Up => "Up",
            HostStatus::Down => "Down",
            HostStatus::Unknown => "Unknown",
        };
        let _ = writeln!(out, "Host: {} ({}) Status: {status}", host.ip, name);
        if !host.ports.is_empty() {
            let port_strs: Vec<String> = host
                .ports
                .iter()
                .map(|p| {
                    let svc = p
                        .service
                        .as_ref()
                        .map(|s| s.name.as_str())
                        .unwrap_or_else(|| lookup_service(p.port, p.protocol));
                    let ver = p
                        .service
                        .as_ref()
                        .map(format_service_version)
                        .unwrap_or_default();
                    format!(
                        "{}/{}/{}/{}/{}/{}/",
                        p.port,
                        p.state.as_str(),
                        p.protocol.as_str(),
                        "",
                        svc,
                        ver.replace('/', "|")
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "Host: {} ({}) Ports: {}",
                host.ip,
                name,
                port_strs.join(", ")
            );
        }
    }
    let _ = writeln!(
        out,
        "# {} done at {} -- {} IP address(es) ({} host(s) up) scanned in {:.2} seconds",
        report.scanner,
        report.finish_time_str,
        report.stats.hosts_total,
        report.stats.hosts_up,
        report.stats.elapsed_secs
    );
    out
}

pub fn render_csv(report: &ScanReport, opts: &RenderOptions) -> String {
    let mut out = String::from(
        "ip,hostname,protocol,port,state,reason,service,product,version,latency_ms\r\n",
    );
    for host in &report.hosts {
        let host_name = host
            .hostname
            .as_deref()
            .or(host.ptr_name.as_deref())
            .unwrap_or("");
        for p in &host.ports {
            let include = if opts.show_all {
                true
            } else if opts.open_only {
                p.state == PortState::Open
            } else {
                p.state.is_interesting() || host.ports.len() <= 25
            };
            if !include {
                continue;
            }
            let svc_name = p
                .service
                .as_ref()
                .map(|s| s.name.as_str())
                .unwrap_or_else(|| lookup_service(p.port, p.protocol));
            let product = p
                .service
                .as_ref()
                .and_then(|s| s.product.as_deref())
                .unwrap_or("");
            let version = p
                .service
                .as_ref()
                .and_then(|s| s.version.as_deref())
                .unwrap_or("");
            let _ = write!(
                out,
                "{},{},{},{},{},{},{},{},{},{}\r\n",
                csv_escape(&host.ip.to_string()),
                csv_escape(host_name),
                csv_escape(p.protocol.as_str()),
                p.port,
                csv_escape(p.state.as_str()),
                csv_escape(&p.reason),
                csv_escape(svc_name),
                csv_escape(product),
                csv_escape(version),
                p.latency_ms,
            );
        }
    }
    out
}

/// RFC 4180-compatible CSV renderer for flat `PortResult` slices.
pub fn render_ports_csv(results: &[PortResult], show_all: bool) -> String {
    let mut output = String::from("ip,protocol,port,state,reason,latency_ms\r\n");
    for r in results {
        if show_all || r.state == PortState::Open {
            let _ = write!(
                output,
                "{},{},{},{},{},{}\r\n",
                csv_escape(&r.ip.to_string()),
                csv_escape(r.protocol.as_str()),
                r.port,
                csv_escape(r.state.as_str()),
                csv_escape(&r.reason),
                r.latency_ms
            );
        }
    }
    output
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nmapx_core::{HostResult, Protocol, ScanStats, ScriptResult};
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_report() -> ScanReport {
        ScanReport {
            scanner: "NmapX".into(),
            version: "0.1.0".into(),
            args: "nmapx -sT -p 80 127.0.0.1".into(),
            start_time_str: "2026-12-15 00:00:00 UTC".into(),
            finish_time_str: "2026-12-15 00:00:01 UTC".into(),
            hosts: vec![HostResult {
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                hostname: Some("localhost".into()),
                ptr_name: None,
                status: HostStatus::Up,
                status_reason: "syn-ack".into(),
                latency_ms: Some(1.2),
                mac_address: None,
                ports: vec![PortResult {
                    ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    protocol: Protocol::Tcp,
                    port: 80,
                    state: PortState::Open,
                    reason: "syn-ack".into(),
                    reason_ttl: Some(64),
                    latency_ms: 1,
                    service: Some(ServiceInfo {
                        name: "http".into(),
                        product: Some("nginx".into()),
                        version: Some("1.25".into()),
                        confidence: 10,
                        ..Default::default()
                    }),
                    scripts: vec![ScriptResult {
                        id: "http-title".into(),
                        output: "Welcome & <Test>".into(),
                        fields: BTreeMap::new(),
                    }],
                }],
                os_matches: vec![],
                traceroute: vec![],
                host_scripts: vec![],
                extra_closed_ports: 0,
                extra_filtered_ports: 0,
            }],
            stats: ScanStats {
                started_at_unix: 1000,
                finished_at_unix: 1001,
                elapsed_secs: 0.42,
                hosts_total: 1,
                hosts_up: 1,
                hosts_down: 0,
                total_probes: 1,
                open_ports_total: 1,
                cancelled: false,
            },
            warnings: vec![],
        }
    }

    #[test]
    fn render_all_formats() {
        let rep = sample_report();
        let normal = render_normal(
            &rep,
            &RenderOptions {
                open_only: false,
                show_reason: true,
                show_all: false,
                verbosity: 0,
            },
        );
        assert!(normal.contains("80/tcp"));
        assert!(normal.contains("nginx 1.25"));
        assert!(normal.contains("| http-title:"));

        let xml = render_xml(&rep);
        assert!(xml.contains("<nmaprun"));
        assert!(xml.contains("&amp; &lt;Test&gt;"));
        assert!(xml.contains("</nmaprun>"));

        let grep = render_grepable(&rep);
        assert!(grep.contains("Host: 127.0.0.1 (localhost) Ports: 80/open/tcp//http/nginx 1.25/"));

        let json = render_report_json(&rep).unwrap();
        assert!(json.contains("\"open_ports_total\": 1"));

        let csv = render_csv(
            &rep,
            &RenderOptions {
                open_only: false,
                show_reason: true,
                show_all: false,
                verbosity: 0,
            },
        );
        assert!(csv.starts_with(
            "ip,hostname,protocol,port,state,reason,service,product,version,latency_ms\r\n"
        ));
        assert!(csv.contains("127.0.0.1,localhost,tcp,80,open,syn-ack,http,nginx,1.25,1\r\n"));
        assert_eq!(csv_escape("a,b\"c"), "\"a,b\"\"c\"");
    }
}

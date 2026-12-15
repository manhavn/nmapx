//! Cross-platform NmapX scan engine.

pub mod command_parser;
pub mod discovery;
pub mod dns;
pub mod os_detect;
pub mod raw;
pub mod scanner;
pub mod scripts;
pub mod services;
pub mod targets;
pub mod tls;
pub mod types;
pub mod util;
pub mod version;

pub use command_parser::{format_nmap_command, parse_nmap_command};
pub use scripts::list_scripts;
pub use services::{
    parse_ip_protocols, parse_port_spec, parse_ports, top_tcp_ports, top_udp_ports,
};
pub use types::*;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub fn capabilities() -> CapabilitiesReport {
    let is_privileged = raw::is_effective_root();
    let raw_sockets = raw::can_open_raw_socket();
    let dgram_icmp = raw::can_open_dgram_icmp();
    let mut notes = Vec::new();
    if !raw_sockets {
        notes.push(
            "Raw sockets require root or CAP_NET_RAW; -sS automatically falls back to -sT (TCP Connect)."
                .into(),
        );
    }
    if dgram_icmp {
        notes.push("Unprivileged ICMP Echo (SOCK_DGRAM) is available on this device.".into());
    } else {
        notes
            .push("Unprivileged ICMP Echo unavailable; host discovery uses TCP/ARP probes.".into());
    }
    #[cfg(target_os = "android")]
    notes.push("Running inside Android sandbox: TCP connect, UDP, TLS, -sV, -sC, and heuristic -O work without root.".into());

    CapabilitiesReport {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        is_privileged,
        raw_sockets,
        dgram_icmp,
        tcp_connect: true,
        udp_scan: true,
        service_detection: true,
        tls_inspection: true,
        script_engine: true,
        os_detection_heuristic: true,
        traceroute: cfg!(any(target_os = "linux", target_os = "android")),
        arp_cache_discovery: cfg!(any(target_os = "linux", target_os = "android")),
        notes,
    }
}

/// Backward-compatible scan entrypoint returning flat `Vec<PortResult>`.
pub async fn scan(config: ScanConfig) -> Result<Vec<PortResult>, String> {
    let report = scan_report(config).await?;
    let mut out = Vec::new();
    for host in report.hosts {
        out.extend(host.ports);
    }
    Ok(out)
}

pub async fn scan_report(config: ScanConfig) -> Result<ScanReport, String> {
    let control = ScanControl::new();
    scan_with_control(config, control).await
}

pub async fn scan_with_control(
    mut config: ScanConfig,
    control: Arc<ScanControl>,
) -> Result<ScanReport, String> {
    config.validate()?;
    let started_unix = util::unix_now_secs();
    let started_instant = std::time::Instant::now();
    let start_time_str = util::format_utc_timestamp(started_unix);

    let mut warnings = Vec::new();

    // Check raw socket capability & warn early
    let raw_available = raw::can_open_raw_socket();
    for st in &config.scan_types {
        if *st == ScanType::TcpSyn && !raw_available {
            warnings.push(
                "Raw sockets unavailable (unprivileged); TCP SYN (-sS) falling back to TCP Connect (-sT)."
                    .into(),
            );
        } else if st.requires_raw_socket() && *st != ScanType::TcpSyn && !raw_available {
            warnings.push(format!(
                "{} requires root/CAP_NET_RAW privileges; probes may report filtered.",
                st.display_name()
            ));
        }
    }

    // Populate default port lists if not explicitly specified
    let is_list_only = config.scan_types.contains(&ScanType::ListOnly);
    let is_ping_only = config.scan_types.len() == 1 && config.scan_types[0] == ScanType::PingOnly;

    if !is_list_only && !is_ping_only {
        let has_tcp = config.scan_types.iter().any(|s| {
            !matches!(
                s,
                ScanType::Udp | ScanType::IpProtocol | ScanType::PingOnly | ScanType::ListOnly
            )
        });
        let has_udp = config.scan_types.contains(&ScanType::Udp);
        let has_ip = config.scan_types.contains(&ScanType::IpProtocol);

        if has_tcp && config.tcp_ports.is_empty() {
            config.tcp_ports = top_tcp_ports(1000);
        }
        if has_udp && config.udp_ports.is_empty() {
            config.udp_ports = top_udp_ports(100);
        }
        if has_ip && config.ip_protocols.is_empty() {
            config.ip_protocols = vec![1, 2, 6, 17, 47, 50, 51, 58, 89, 132];
        }
    }

    if !config.exclude_ports.is_empty() {
        config
            .tcp_ports
            .retain(|p| !config.exclude_ports.contains(p));
        config
            .udp_ports
            .retain(|p| !config.exclude_ports.contains(p));
    }

    if !is_list_only
        && !is_ping_only
        && config.tcp_ports.is_empty()
        && config.udp_ports.is_empty()
        && config.ip_protocols.is_empty()
    {
        return Err("no ports remain after exclusions".into());
    }

    // 1. Target expansion
    control.update(|p| {
        p.phase = ScanPhase::Resolving;
        p.phase_label = "Resolving targets...".into();
        p.percent = 2.0;
    });

    let mut resolved = targets::expand_targets(
        &config.targets,
        &config.exclude_targets,
        config.ipv4_only,
        config.ipv6_only,
    )
    .await?;

    if config.randomize_hosts {
        util::SimpleRng::from_entropy().shuffle(&mut resolved);
    }

    let total_hosts = resolved.len();
    control.update(|p| {
        p.total_hosts = total_hosts;
        p.percent = 5.0;
    });

    // 2. List scan (-sL)
    if is_list_only {
        let mut hosts = Vec::with_capacity(resolved.len());
        for (ip, hostname) in resolved {
            let ptr = if config.dns_mode != DnsMode::Never {
                dns::reverse_dns(ip, &config.dns_servers, Duration::from_millis(400)).await
            } else {
                None
            };
            hosts.push(HostResult {
                ip,
                hostname,
                ptr_name: ptr,
                status: HostStatus::Unknown,
                status_reason: "list-scan".into(),
                latency_ms: None,
                mac_address: None,
                ports: Vec::new(),
                os_matches: Vec::new(),
                traceroute: Vec::new(),
                host_scripts: Vec::new(),
                extra_closed_ports: 0,
                extra_filtered_ports: 0,
            });
        }
        let finished_unix = util::unix_now_secs();
        return Ok(ScanReport {
            scanner: "NmapX".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            args: config
                .args_display
                .clone()
                .unwrap_or_else(|| format_nmap_command(&config)),
            start_time_str,
            finish_time_str: util::format_utc_timestamp(finished_unix),
            hosts,
            stats: ScanStats {
                started_at_unix: started_unix,
                finished_at_unix: finished_unix,
                elapsed_secs: started_instant.elapsed().as_secs_f64(),
                hosts_total: total_hosts,
                hosts_up: 0,
                hosts_down: 0,
                total_probes: 0,
                open_ports_total: 0,
                cancelled: false,
            },
            warnings,
        });
    }

    // 3. Host discovery
    control.update(|p| {
        p.phase = ScanPhase::Discovering;
        p.phase_label = "Discovering hosts...".into();
        p.percent = 8.0;
    });

    let arp_cache = discovery::read_arp_cache();
    let mut host_map: BTreeMap<IpAddr, HostResult> = BTreeMap::new();
    let mut live_ips: Vec<(IpAddr, Option<String>)> = Vec::new();

    {
        let mut disc_tasks = JoinSet::new();
        let disc_sem = Arc::new(Semaphore::new(config.effective_concurrency().min(128)));
        for (ip, hostname) in resolved {
            let sem = disc_sem.clone();
            let mode = config.discovery.clone();
            let wait = config.effective_timeout();
            let arp = arp_cache.clone();
            let dns_mode = config.dns_mode;
            let dns_servers = config.dns_servers.clone();
            let ctrl = control.clone();
            disc_tasks.spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                if ctrl.is_cancelled() {
                    return None;
                }
                let outcome = discovery::discover_host(ip, &mode, wait, &arp).await;
                let ptr_name = if outcome.status == HostStatus::Up
                    && (dns_mode == DnsMode::Always
                        || (dns_mode == DnsMode::Default && hostname.is_none()))
                {
                    dns::reverse_dns(ip, &dns_servers, Duration::from_millis(500)).await
                } else {
                    None
                };
                Some((ip, hostname, ptr_name, outcome))
            });
        }

        while let Some(res) = disc_tasks.join_next().await {
            if let Ok(Some((ip, hostname, ptr_name, outcome))) = res {
                let is_up = outcome.status == HostStatus::Up;
                if is_up {
                    live_ips.push((ip, hostname.clone().or_else(|| ptr_name.clone())));
                }
                host_map.insert(
                    ip,
                    HostResult {
                        ip,
                        hostname,
                        ptr_name,
                        status: outcome.status,
                        status_reason: outcome.reason,
                        latency_ms: outcome.latency_ms,
                        mac_address: outcome.mac_address,
                        ports: Vec::new(),
                        os_matches: Vec::new(),
                        traceroute: Vec::new(),
                        host_scripts: Vec::new(),
                        extra_closed_ports: 0,
                        extra_filtered_ports: 0,
                    },
                );
            }
        }
    }

    let hosts_up = live_ips.len();
    let hosts_down = total_hosts.saturating_sub(hosts_up);

    // 4. Build port probe jobs (unless -sn)
    let mut jobs = Vec::new();
    if !is_ping_only && !control.is_cancelled() {
        let mut tcp_ports = config.tcp_ports.clone();
        let mut udp_ports = config.udp_ports.clone();
        let mut ip_protos = config.ip_protocols.clone();

        if config.randomize_ports {
            let mut rng = util::SimpleRng::from_entropy();
            rng.shuffle(&mut tcp_ports);
            rng.shuffle(&mut udp_ports);
            rng.shuffle(&mut ip_protos);
        }

        for (ip, _) in &live_ips {
            for &st in &config.scan_types {
                match st {
                    ScanType::Udp => {
                        for &p in &udp_ports {
                            jobs.push(scanner::ProbeJob {
                                ip: *ip,
                                protocol: Protocol::Udp,
                                port: p,
                                scan_type: st,
                            });
                        }
                    }
                    ScanType::IpProtocol => {
                        for &proto in &ip_protos {
                            jobs.push(scanner::ProbeJob {
                                ip: *ip,
                                protocol: Protocol::Ip,
                                port: proto as u16,
                                scan_type: st,
                            });
                        }
                    }
                    ScanType::PingOnly | ScanType::ListOnly => {}
                    _ => {
                        for &p in &tcp_ports {
                            jobs.push(scanner::ProbeJob {
                                ip: *ip,
                                protocol: Protocol::Tcp,
                                port: p,
                                scan_type: st,
                            });
                        }
                    }
                }
            }
        }
    }

    if jobs.len() > 1_000_000 {
        return Err("scan exceeds 1,000,000 probe attempts; narrow target or port range".into());
    }

    let total_probes = jobs.len();
    control.update(|p| {
        p.phase = ScanPhase::Scanning;
        p.phase_label = format!("Scanning {hosts_up} live host(s)...");
        p.total_probes = total_probes;
        p.hosts_done = 0;
        p.percent = 12.0;
    });

    // 5. Execute port probes
    let completed_counter = Arc::new(AtomicUsize::new(0));
    let open_counter = Arc::new(AtomicUsize::new(0));
    let mut window_hints_by_ip: HashMap<IpAddr, Vec<u16>> = HashMap::new();

    if !jobs.is_empty() && !control.is_cancelled() {
        let scan_fut = scanner::execute_port_probes(
            jobs,
            &config,
            &control,
            completed_counter.clone(),
            open_counter.clone(),
        );
        let probe_results = if let Some(ht_ms) = config.host_timeout_ms {
            match tokio::time::timeout(Duration::from_millis(ht_ms), scan_fut).await {
                Ok(res) => res,
                Err(_) => {
                    warnings.push("host/scan timeout reached; returning partial results.".into());
                    Vec::new()
                }
            }
        } else {
            scan_fut.await
        };

        for (port_res, win_hint) in probe_results {
            if let Some(w) = win_hint {
                window_hints_by_ip.entry(port_res.ip).or_default().push(w);
            }
            if let Some(host) = host_map.get_mut(&port_res.ip) {
                match port_res.state {
                    PortState::Closed => host.extra_closed_ports += 1,
                    PortState::Filtered => host.extra_filtered_ports += 1,
                    _ => {}
                }
                host.ports.push(port_res);
            }
        }
    }

    // 6. Service / version detection (-sV)
    if config.service_detection && !control.is_cancelled() {
        control.update(|p| {
            p.phase = ScanPhase::ServiceDetection;
            p.phase_label = "Detecting service versions...".into();
            p.percent = 78.0;
        });

        let wait = config.effective_timeout().max(Duration::from_millis(1200));
        let intensity = config.version_intensity;
        let sem = Arc::new(Semaphore::new(32));
        let mut tasks = JoinSet::new();

        for (ip, host) in &mut host_map {
            let hname = host.hostname.clone().or_else(|| host.ptr_name.clone());
            for (idx, port_res) in host.ports.iter().enumerate() {
                if port_res.state == PortState::Open || port_res.state == PortState::OpenFiltered {
                    let mut pr = port_res.clone();
                    let sem = sem.clone();
                    let hn = hname.clone();
                    let ip_copy = *ip;
                    let ctrl = control.clone();
                    tasks.spawn(async move {
                        let _permit = sem.acquire_owned().await.ok()?;
                        if ctrl.is_cancelled() {
                            return None;
                        }
                        version::detect_service(&mut pr, hn.as_deref(), intensity, wait).await;
                        Some((ip_copy, idx, pr))
                    });
                }
            }
        }
        while let Some(res) = tasks.join_next().await {
            if let Ok(Some((ip, idx, updated))) = res {
                if let Some(host) = host_map.get_mut(&ip) {
                    if let Some(slot) = host.ports.get_mut(idx) {
                        *slot = updated;
                    }
                }
            }
        }
    }

    // 7. Script engine (-sC / --script)
    let selected_scripts = scripts::resolve_selected_scripts(&config.scripts);
    if !selected_scripts.is_empty() && !control.is_cancelled() {
        control.update(|p| {
            p.phase = ScanPhase::Scripting;
            p.phase_label = format!("Running {} NSE script(s)...", selected_scripts.len());
            p.percent = 86.0;
        });

        let wait = config.effective_timeout().max(Duration::from_millis(1500));
        let sem = Arc::new(Semaphore::new(24));
        let mut tasks = JoinSet::new();
        let script_args = Arc::new(config.script_args.clone());
        let sel = Arc::new(selected_scripts);

        for (ip, host) in &host_map {
            let hname = host.hostname.clone().or_else(|| host.ptr_name.clone());
            for (idx, port_res) in host.ports.iter().enumerate() {
                if port_res.state == PortState::Open || port_res.state == PortState::OpenFiltered {
                    let mut pr = port_res.clone();
                    let sem = sem.clone();
                    let hn = hname.clone();
                    let args = script_args.clone();
                    let scripts_ref = sel.clone();
                    let ip_copy = *ip;
                    let ctrl = control.clone();
                    tasks.spawn(async move {
                        let _permit = sem.acquire_owned().await.ok()?;
                        if ctrl.is_cancelled() {
                            return None;
                        }
                        scripts::run_scripts_for_port(
                            &mut pr,
                            hn.as_deref(),
                            &scripts_ref,
                            &args,
                            wait,
                        )
                        .await;
                        Some((ip_copy, idx, pr))
                    });
                }
            }
        }
        while let Some(res) = tasks.join_next().await {
            if let Ok(Some((ip, idx, updated))) = res {
                if let Some(host) = host_map.get_mut(&ip) {
                    if let Some(slot) = host.ports.get_mut(idx) {
                        *slot = updated;
                    }
                }
            }
        }
    }

    // 8. OS Detection (-O)
    if config.os_detection && !control.is_cancelled() {
        control.update(|p| {
            p.phase = ScanPhase::OsDetection;
            p.phase_label = "Fingerprinting OS...".into();
            p.percent = 92.0;
        });
        for (ip, host) in &mut host_map {
            if host.status == HostStatus::Up {
                let win_hints = window_hints_by_ip.get(ip).map(Vec::as_slice).unwrap_or(&[]);
                host.os_matches = os_detect::detect_os(&host.ports, win_hints, config.osscan_guess);
            }
        }
    }

    // 9. Traceroute (--traceroute)
    if config.traceroute && !control.is_cancelled() {
        control.update(|p| {
            p.phase = ScanPhase::Traceroute;
            p.phase_label = "Tracing network route...".into();
            p.percent = 96.0;
        });
        for (ip, host) in &mut host_map {
            if host.status == HostStatus::Up && !control.is_cancelled() {
                host.traceroute = discovery::trace_route(
                    *ip,
                    30,
                    Duration::from_millis(400),
                    &config.dns_servers,
                    config.dns_mode != DnsMode::Never,
                )
                .await;
            }
        }
    }

    let mut hosts: Vec<HostResult> = host_map.into_values().collect();
    let mut open_ports_total = 0usize;
    for host in &mut hosts {
        host.ports.sort_by_key(|p| (p.protocol, p.port));
        open_ports_total += host
            .ports
            .iter()
            .filter(|p| p.state == PortState::Open)
            .count();
    }

    let cancelled = control.is_cancelled();
    control.update(|p| {
        p.phase = if cancelled {
            ScanPhase::Cancelled
        } else {
            ScanPhase::Completed
        };
        p.phase_label = if cancelled {
            "Cancelled".into()
        } else {
            "Scan complete".into()
        };
        p.hosts_done = total_hosts;
        p.completed_probes = completed_counter.load(Ordering::Relaxed);
        p.open_ports_found = open_ports_total;
        p.percent = if cancelled { p.percent } else { 100.0 };
    });

    let finished_unix = util::unix_now_secs();
    Ok(ScanReport {
        scanner: "NmapX".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        args: config
            .args_display
            .clone()
            .unwrap_or_else(|| format_nmap_command(&config)),
        start_time_str,
        finish_time_str: util::format_utc_timestamp(finished_unix),
        hosts,
        stats: ScanStats {
            started_at_unix: started_unix,
            finished_at_unix: finished_unix,
            elapsed_secs: started_instant.elapsed().as_secs_f64(),
            hosts_total: total_hosts,
            hosts_up,
            hosts_down,
            total_probes,
            open_ports_total,
            cancelled,
        },
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn parse_ranges_and_services() {
        assert_eq!(
            parse_ports("443,80,80,100-102").unwrap(),
            vec![80, 100, 101, 102, 443]
        );
        assert_eq!(parse_ports("ssh,http").unwrap(), vec![22, 80, 8008]);
        let parsed = parse_port_spec("T:22,80,U:53,161").unwrap();
        assert_eq!(parsed.tcp, vec![22, 80]);
        assert_eq!(parsed.udp, vec![53, 161]);
        assert_eq!(parse_ports("-10").unwrap().len(), 10);
    }

    #[test]
    fn reject_invalid_ports() {
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("9-2").is_err());
        assert!(parse_ports("not-a-service-xyz").is_err());
    }

    #[tokio::test]
    async fn cidr_and_range_expansion() {
        let cidr = targets::expand_targets(
            &["192.168.1.0/30".into()],
            &["192.168.1.2".into()],
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(cidr.len(), 3);
        let range = targets::expand_targets(&["10.0.1,2.5-6".into()], &[], false, false)
            .await
            .unwrap();
        assert_eq!(range.len(), 4);
    }

    #[test]
    fn parse_nmap_command_flags() {
        let cfg = parse_nmap_command(
            "nmap -sT -sV -sC -O -T4 -Pn --traceroute -p 22,80,443 --reason 127.0.0.1",
        )
        .unwrap();
        assert_eq!(cfg.scan_types, vec![ScanType::TcpConnect]);
        assert!(cfg.service_detection);
        assert_eq!(cfg.scripts, vec!["default"]);
        assert!(cfg.os_detection);
        assert!(cfg.traceroute);
        assert_eq!(cfg.timing, TimingTemplate::Aggressive);
        assert_eq!(cfg.discovery, HostDiscoveryMode::Skip);
        assert_eq!(cfg.tcp_ports, vec![22, 80, 443]);
        assert!(cfg.show_reason);
        assert_eq!(cfg.targets, vec!["127.0.0.1"]);
    }

    #[test]
    fn parse_x509_der_self_signed() {
        let dummy = vec![0x30, 0x03, 0x30, 0x01, 0x00];
        let mut info = tls::TlsCertInfo::default();
        tls::parse_x509_der(&dummy, &mut info);
        assert!(!info.sha256_fingerprint.is_empty());
    }

    #[tokio::test]
    async fn localhost_tcp_service_and_scripts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = stream.read(&mut buf).await;
                    let resp = b"HTTP/1.0 200 OK\r\nServer: nginx/1.25.0 (Ubuntu)\r\nX-Frame-Options: DENY\r\n\r\n<html><head><title>NmapX Test</title></head></html>";
                    let _ = stream.write_all(resp).await;
                    let _ = stream.shutdown().await;
                }
            }
        });

        let mut cfg = ScanConfig::default();
        cfg.targets = vec!["127.0.0.1".into()];
        cfg.tcp_ports = vec![port];
        cfg.service_detection = true;
        cfg.os_detection = true;
        cfg.scripts = vec!["http-title".into(), "http-server-header".into()];
        cfg.timeout = Duration::from_secs(2);

        let report = scan_report(cfg).await.unwrap();
        assert_eq!(report.hosts.len(), 1);
        let host = &report.hosts[0];
        assert_eq!(host.status, HostStatus::Up);
        assert_eq!(host.ports[0].state, PortState::Open);
        let svc = host.ports[0].service.as_ref().unwrap();
        assert_eq!(svc.name, "http");
        assert_eq!(svc.product.as_deref(), Some("nginx"));
        assert!(!host.os_matches.is_empty());
        assert!(host.ports[0].scripts.iter().any(|s| s.id == "http-title"));
    }

    #[tokio::test]
    async fn localhost_udp_scan_and_cancel() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((_, peer)) = udp.recv_from(&mut buf).await {
                let _ = udp.send_to(b"PONG", peer).await;
            }
        });

        let mut cfg = ScanConfig::default();
        cfg.targets = vec!["127.0.0.1".into()];
        cfg.scan_types = vec![ScanType::Udp];
        cfg.udp_ports = vec![port];
        cfg.timeout = Duration::from_millis(800);

        let report = scan_report(cfg.clone()).await.unwrap();
        assert_eq!(report.hosts[0].ports[0].state, PortState::Open);
        assert_eq!(report.hosts[0].ports[0].reason, "udp-response");

        let control = ScanControl::new();
        control.cancel();
        let cancelled_report = scan_with_control(cfg, control).await.unwrap();
        assert!(cancelled_report.stats.cancelled);
    }

    #[tokio::test]
    async fn list_scan_and_ping_scan() {
        let mut cfg = ScanConfig::default();
        cfg.targets = vec!["127.0.0.1".into()];
        cfg.scan_types = vec![ScanType::ListOnly];
        let rep = scan_report(cfg).await.unwrap();
        assert_eq!(rep.hosts[0].status, HostStatus::Unknown);

        let mut ping_cfg = ScanConfig::default();
        ping_cfg.targets = vec!["127.0.0.1".into()];
        ping_cfg.scan_types = vec![ScanType::PingOnly];
        let ping_rep = scan_report(ping_cfg).await.unwrap();
        assert_eq!(ping_rep.hosts[0].status, HostStatus::Up);
        assert!(ping_rep.hosts[0].ports.is_empty());
    }

    #[tokio::test]
    async fn reject_all_excluded_ports() {
        let mut cfg = ScanConfig::default();
        cfg.targets = vec!["127.0.0.1".into()];
        cfg.tcp_ports = vec![22, 80];
        cfg.exclude_ports = vec![22, 80];
        let err = scan_report(cfg).await.unwrap_err();
        assert!(err.contains("no ports remain after exclusions"));
    }
}

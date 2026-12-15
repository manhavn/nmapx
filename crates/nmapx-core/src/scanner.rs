use crate::raw;
use crate::types::{PortResult, PortState, Protocol, ScanConfig, ScanControl, ScanType};
use crate::util::SimpleRng;
use socket2::{Domain, Protocol as SockProto, SockAddr, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

#[derive(Clone)]
pub struct RateLimiter {
    interval: Duration,
    next_slot: Arc<Mutex<Instant>>,
}

impl RateLimiter {
    pub fn new(max_rate_per_sec: u32) -> Self {
        let rate = max_rate_per_sec.max(1) as f64;
        let interval = Duration::from_secs_f64(1.0 / rate);
        Self {
            interval,
            next_slot: Arc::new(Mutex::new(Instant::now())),
        }
    }

    pub async fn acquire(&self) {
        let sleep_until = {
            let mut guard = self.next_slot.lock().await;
            let now = Instant::now();
            let scheduled = if *guard > now { *guard } else { now };
            *guard = scheduled + self.interval;
            scheduled
        };
        let now = Instant::now();
        if sleep_until > now {
            tokio::time::sleep(sleep_until - now).await;
        }
    }
}

pub async fn tcp_connect_probe(
    ip: IpAddr,
    port: u16,
    config: &ScanConfig,
) -> (PortState, String, u128) {
    let wait = config.effective_timeout();
    let retries = config.effective_max_retries().min(3);

    for attempt in 0..=retries {
        let start = Instant::now();
        let addr = SocketAddr::new(ip, port);

        // Use socket2 when source_port, source_ip, or custom ttl is requested
        let connect_res =
            if config.source_port.is_some() || config.source_ip.is_some() || config.ttl.is_some() {
                connect_with_socket2(addr, config, wait).await
            } else {
                match timeout(wait, TcpStream::connect(addr)).await {
                    Ok(Ok(_stream)) => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out",
                    )),
                }
            };

        let elapsed = start.elapsed().as_millis();
        match connect_res {
            Ok(()) => return (PortState::Open, "syn-ack".into(), elapsed),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return (PortState::Closed, "conn-refused".into(), elapsed);
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                if attempt == retries {
                    return (PortState::Filtered, "no-response".into(), elapsed);
                }
            }
            Err(e) => {
                if attempt == retries {
                    let reason = match e.kind() {
                        std::io::ErrorKind::NetworkUnreachable => "net-unreach",
                        std::io::ErrorKind::HostUnreachable => "host-unreach",
                        std::io::ErrorKind::PermissionDenied => "admin-prohibited",
                        _ => "no-response",
                    };
                    return (PortState::Filtered, reason.into(), elapsed);
                }
            }
        }
    }
    (PortState::Filtered, "no-response".into(), wait.as_millis())
}

async fn connect_with_socket2(
    addr: SocketAddr,
    config: &ScanConfig,
    wait: Duration,
) -> Result<(), std::io::Error> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(SockProto::TCP))?;
    sock.set_nonblocking(true)?;
    if let Some(ttl) = config.ttl {
        if addr.is_ipv4() {
            let _ = sock.set_ttl_v4(ttl as u32);
        } else {
            let _ = sock.set_unicast_hops_v6(ttl as u32);
        }
    }
    if config.source_port.is_some() || config.source_ip.is_some() {
        let bind_ip = config.source_ip.unwrap_or_else(|| {
            if addr.is_ipv6() {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            }
        });
        let bind_port = config.source_port.unwrap_or(0);
        let _ = sock.set_reuse_address(true);
        sock.bind(&SockAddr::from(SocketAddr::new(bind_ip, bind_port)))?;
    }
    match sock.connect(&SockAddr::from(addr)) {
        Ok(()) => Ok(()),
        Err(e)
            if e.raw_os_error() == Some(libc_einprogress())
                || e.kind() == std::io::ErrorKind::WouldBlock =>
        {
            let std_stream: std::net::TcpStream = sock.into();
            let stream = TcpStream::from_std(std_stream)?;
            match timeout(wait, stream.writable()).await {
                Ok(Ok(())) => {
                    if let Some(err) = stream.take_error()? {
                        Err(err)
                    } else {
                        Ok(())
                    }
                }
                Ok(Err(e)) => Err(e),
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out",
                )),
            }
        }
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn libc_einprogress() -> i32 {
    libc::EINPROGRESS
}

#[cfg(not(unix))]
fn libc_einprogress() -> i32 {
    10035 // WSAEWOULDBLOCK
}

pub fn udp_payload_for_port(port: u16, extra_len: Option<usize>) -> Vec<u8> {
    let mut payload = match port {
        53 => {
            // Minimal DNS query for version.bind CH TXT or example
            vec![
                0x4E, 0x4D, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'v',
                b'e', b'r', b's', b'i', b'o', b'n', 0x04, b'b', b'i', b'n', b'd', 0x00, 0x00, 0x10,
                0x00, 0x03,
            ]
        }
        123 => {
            // NTP v4 client mode 3
            let mut p = vec![0u8; 48];
            p[0] = 0x23;
            p
        }
        161 => {
            // SNMPv1 GetRequest public sysDescr.0
            vec![
                0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
                0x1c, 0x02, 0x04, 0x11, 0x22, 0x33, 0x44, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30,
                0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05,
                0x00,
            ]
        }
        137 => {
            // NetBIOS Node Status request
            vec![
                0x80, 0x94, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x43,
                0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
                0x41, 0x41, 0x41, 0x00, 0x00, 0x21, 0x00, 0x01,
            ]
        }
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n".to_vec(),
        5353 => vec![
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, b'_',
            b's', b'e', b'r', b'v', b'i', b'c', b'e', b's', 0x07, b'_', b'd', b'n', b's', b'-',
            b's', b'd', 0x04, b'_', b'u', b'd', b'p', 0x05, b'l', b'o', b'c', b'a', b'l', 0x00,
            0x00, 0x0c, 0x00, 0x01,
        ],
        69 => b"\x00\x01nmapx\x00octet\x00".to_vec(),
        5060 => b"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP nm;branch=foo\r\nFrom: <sip:nm@nm>;tag=root\r\nTo: <sip:nm2@nm2>\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n".to_vec(),
        111 => vec![
            0x72, 0xfe, 0x1d, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01,
            0x86, 0xa0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        11211 => b"version\r\n".to_vec(),
        _ => Vec::new(),
    };
    if let Some(len) = extra_len {
        if payload.len() < len {
            let diff = len - payload.len();
            let mut pad = vec![0u8; diff];
            SimpleRng::from_entropy().fill_bytes(&mut pad);
            payload.extend_from_slice(&pad);
        }
    }
    payload
}

pub async fn udp_probe(ip: IpAddr, port: u16, config: &ScanConfig) -> (PortState, String, u128) {
    let wait = config.effective_timeout();
    let retries = config.effective_max_retries().min(2);
    let payload = udp_payload_for_port(port, config.data_length);
    let bind_addr = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };

    for attempt in 0..=retries {
        let start = Instant::now();
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            return (PortState::Filtered, "bind-error".into(), 0);
        };
        if sock.connect(SocketAddr::new(ip, port)).await.is_err() {
            return (PortState::Filtered, "connect-error".into(), 0);
        }
        if sock.send(&payload).await.is_err() {
            return (PortState::Filtered, "send-error".into(), 0);
        }
        let mut buf = [0u8; 2048];
        match timeout(wait, sock.recv(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                return (
                    PortState::Open,
                    "udp-response".into(),
                    start.elapsed().as_millis(),
                );
            }
            Ok(Ok(_)) => {
                return (
                    PortState::Open,
                    "udp-response".into(),
                    start.elapsed().as_millis(),
                );
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return (
                    PortState::Closed,
                    "port-unreach".into(),
                    start.elapsed().as_millis(),
                );
            }
            _ => {
                if attempt == retries {
                    return (
                        PortState::OpenFiltered,
                        "no-response".into(),
                        start.elapsed().as_millis(),
                    );
                }
            }
        }
    }
    (
        PortState::OpenFiltered,
        "no-response".into(),
        wait.as_millis(),
    )
}

#[derive(Debug, Clone)]
pub struct ProbeJob {
    pub ip: IpAddr,
    pub protocol: Protocol,
    pub port: u16,
    pub scan_type: ScanType,
}

pub async fn execute_port_probes(
    jobs: Vec<ProbeJob>,
    config: &ScanConfig,
    control: &Arc<ScanControl>,
    completed_counter: Arc<AtomicUsize>,
    open_counter: Arc<AtomicUsize>,
) -> Vec<(PortResult, Option<u16>)> {
    let total_probes = jobs.len();
    let sem = Arc::new(Semaphore::new(config.effective_concurrency()));
    let rate_limiter = config.max_rate.map(RateLimiter::new);
    let scan_delay = config.effective_scan_delay();
    let cfg = Arc::new(config.clone());
    let mut tasks = JoinSet::new();

    for (idx, job) in jobs.into_iter().enumerate() {
        if control.is_cancelled() {
            break;
        }
        let sem = sem.clone();
        let rate_limiter = rate_limiter.clone();
        let cfg = cfg.clone();
        let ctrl = control.clone();
        let completed = completed_counter.clone();
        let open_cnt = open_counter.clone();

        tasks.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            if ctrl.is_cancelled() {
                return None;
            }
            if let Some(rl) = &rate_limiter {
                rl.acquire().await;
            }
            if !scan_delay.is_zero() {
                tokio::time::sleep(scan_delay).await;
            }
            if ctrl.is_cancelled() {
                return None;
            }

            let mut window_hint = None;
            let mut ttl_hint = None;

            let (state, reason, latency_ms) = match job.scan_type {
                ScanType::TcpConnect => tcp_connect_probe(job.ip, job.port, &cfg).await,
                ScanType::Udp => udp_probe(job.ip, job.port, &cfg).await,
                ScanType::IpProtocol => match job.ip {
                    IpAddr::V4(v4) => {
                        match raw::raw_ip_proto_probe_v4(
                            v4,
                            job.port as u8,
                            cfg.effective_timeout(),
                        )
                        .await
                        {
                            Ok((st, r, t, lat)) => {
                                ttl_hint = t;
                                (st, r, lat)
                            }
                            Err(e) => (PortState::Filtered, e, 0),
                        }
                    }
                    IpAddr::V6(_) => (PortState::Filtered, "ipv6-raw-unsupported".into(), 0),
                },
                st if st.requires_raw_socket() => match job.ip {
                    IpAddr::V4(v4) => {
                        let sport = cfg
                            .source_port
                            .unwrap_or_else(|| 40000u16.wrapping_add((idx % 20000) as u16));
                        let pad = cfg
                            .data_length
                            .map(|l| {
                                let mut b = vec![0u8; l];
                                SimpleRng::from_entropy().fill_bytes(&mut b);
                                b
                            })
                            .unwrap_or_default();
                        match raw::raw_tcp_probe_v4(
                            v4,
                            job.port,
                            st,
                            sport,
                            cfg.ttl,
                            pad,
                            cfg.effective_timeout(),
                        )
                        .await
                        {
                            Ok(reply) => {
                                ttl_hint = reply.ttl;
                                window_hint = reply.window;
                                (reply.state, reply.reason, reply.latency_ms)
                            }
                            Err(_) if st == ScanType::TcpSyn => {
                                tcp_connect_probe(job.ip, job.port, &cfg).await
                            }
                            Err(e) => (PortState::Filtered, format!("raw-error: {e}"), 0),
                        }
                    }
                    IpAddr::V6(_) if st == ScanType::TcpSyn => {
                        tcp_connect_probe(job.ip, job.port, &cfg).await
                    }
                    IpAddr::V6(_) => (PortState::Filtered, "ipv6-raw-unsupported".into(), 0),
                },
                _ => tcp_connect_probe(job.ip, job.port, &cfg).await,
            };

            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if state == PortState::Open {
                open_cnt.fetch_add(1, Ordering::Relaxed);
            }
            if done % 16 == 0 || done == total_probes {
                let open_now = open_cnt.load(Ordering::Relaxed);
                ctrl.update(|p| {
                    p.completed_probes = done;
                    p.open_ports_found = open_now;
                    p.current_target = Some(format!("{}:{}", job.ip, job.port));
                    if total_probes > 0 {
                        p.percent = ((done as f32 / total_probes as f32) * 75.0).min(75.0);
                    }
                });
            }

            Some((
                PortResult {
                    ip: job.ip,
                    protocol: job.protocol,
                    port: job.port,
                    state,
                    reason,
                    reason_ttl: ttl_hint,
                    latency_ms,
                    service: None,
                    scripts: Vec::new(),
                },
                window_hint,
            ))
        });
    }

    let mut out = Vec::new();
    while let Some(res) = tasks.join_next().await {
        if let Ok(Some(item)) = res {
            out.push(item);
        }
    }
    out
}

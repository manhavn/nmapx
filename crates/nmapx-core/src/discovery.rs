use crate::dns;
use crate::raw;
use crate::types::{HostDiscoveryMode, HostStatus, TraceHop};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub struct DiscoveryOutcome {
    pub status: HostStatus,
    pub reason: String,
    pub latency_ms: Option<f64>,
    pub mac_address: Option<String>,
}

/// Reads `/proc/net/arp` on Linux/Android to map IPv4 -> MAC address when on local subnet.
pub fn read_arp_cache() -> HashMap<IpAddr, String> {
    #[allow(unused_mut)]
    let mut map = HashMap::new();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Ok(content) = std::fs::read_to_string("/proc/net/arp") {
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                if let Ok(ip) = cols[0].parse::<IpAddr>() {
                    let mac = cols[3];
                    if mac != "00:00:00:00:00:00" && mac.contains(':') {
                        map.insert(ip, mac.to_ascii_uppercase());
                    }
                }
            }
        }
    }
    map
}

pub async fn discover_host(
    ip: IpAddr,
    mode: &HostDiscoveryMode,
    wait: Duration,
    arp_cache: &HashMap<IpAddr, String>,
) -> DiscoveryOutcome {
    let mac = arp_cache.get(&ip).cloned();
    match mode {
        HostDiscoveryMode::Skip => DiscoveryOutcome {
            status: HostStatus::Up,
            reason: "user-set".into(),
            latency_ms: None,
            mac_address: mac,
        },
        HostDiscoveryMode::Default => {
            if ip.is_loopback() {
                return DiscoveryOutcome {
                    status: HostStatus::Up,
                    reason: "localhost-response".into(),
                    latency_ms: Some(0.1),
                    mac_address: mac,
                };
            }
            if let Some(m) = mac.clone() {
                // Verify or nudge via TCP/ICMP, but local ARP presence already confirms L2 neighbor
                if let Some(res) = dgram_or_tcp_probe(ip, &[80, 443], wait).await {
                    return DiscoveryOutcome {
                        mac_address: Some(m),
                        ..res
                    };
                }
                return DiscoveryOutcome {
                    status: HostStatus::Up,
                    reason: "arp-cache".into(),
                    latency_ms: Some(0.5),
                    mac_address: Some(m),
                };
            }
            if let Some(res) = dgram_or_tcp_probe(ip, &[80, 443, 22], wait).await {
                return res;
            }
            DiscoveryOutcome {
                status: HostStatus::Down,
                reason: "no-response".into(),
                latency_ms: None,
                mac_address: None,
            }
        }
        HostDiscoveryMode::Custom {
            icmp_echo,
            icmp_timestamp: _,
            icmp_netmask: _,
            tcp_syn_ports,
            tcp_ack_ports,
            udp_ports,
            arp,
        } => {
            if *arp {
                if let Some(m) = mac.clone() {
                    return DiscoveryOutcome {
                        status: HostStatus::Up,
                        reason: "arp-response".into(),
                        latency_ms: Some(0.5),
                        mac_address: Some(m),
                    };
                }
                // Trigger kernel ARP resolution with a quick UDP send, then re-read /proc/net/arp
                if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                    let _ = sock.send_to(&[0u8; 1], SocketAddr::new(ip, 9)).await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    if let Some(m) = read_arp_cache().get(&ip).cloned() {
                        return DiscoveryOutcome {
                            status: HostStatus::Up,
                            reason: "arp-response".into(),
                            latency_ms: Some(1.0),
                            mac_address: Some(m),
                        };
                    }
                }
            }
            if *icmp_echo {
                if let Some(reply) = raw::dgram_icmp_ping(ip, wait).await {
                    return DiscoveryOutcome {
                        status: HostStatus::Up,
                        reason: reply.reason,
                        latency_ms: Some(reply.latency_ms as f64),
                        mac_address: mac,
                    };
                }
            }
            let mut tcp_ports = tcp_syn_ports.clone();
            for &p in tcp_ack_ports {
                if !tcp_ports.contains(&p) {
                    tcp_ports.push(p);
                }
            }
            for port in tcp_ports {
                if let Some(outcome) =
                    tcp_connect_discovery_probe(ip, port, wait, mac.clone()).await
                {
                    return outcome;
                }
            }
            for &port in udp_ports {
                if let Some(outcome) = udp_discovery_probe(ip, port, wait, mac.clone()).await {
                    return outcome;
                }
            }
            DiscoveryOutcome {
                status: HostStatus::Down,
                reason: "no-response".into(),
                latency_ms: None,
                mac_address: mac,
            }
        }
    }
}

async fn dgram_or_tcp_probe(ip: IpAddr, ports: &[u16], wait: Duration) -> Option<DiscoveryOutcome> {
    if let Some(reply) = raw::dgram_icmp_ping(ip, wait.min(Duration::from_millis(600))).await {
        return Some(DiscoveryOutcome {
            status: HostStatus::Up,
            reason: reply.reason,
            latency_ms: Some(reply.latency_ms as f64),
            mac_address: None,
        });
    }
    let per_port = wait.min(Duration::from_millis(750));
    for &port in ports {
        if let Some(out) = tcp_connect_discovery_probe(ip, port, per_port, None).await {
            return Some(out);
        }
    }
    None
}

async fn tcp_connect_discovery_probe(
    ip: IpAddr,
    port: u16,
    wait: Duration,
    mac: Option<String>,
) -> Option<DiscoveryOutcome> {
    let start = Instant::now();
    match timeout(wait, TcpStream::connect(SocketAddr::new(ip, port))).await {
        Ok(Ok(_)) => Some(DiscoveryOutcome {
            status: HostStatus::Up,
            reason: "syn-ack".into(),
            latency_ms: Some(start.elapsed().as_secs_f64() * 1000.0),
            mac_address: mac,
        }),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Some(DiscoveryOutcome {
            status: HostStatus::Up,
            reason: "conn-refused".into(),
            latency_ms: Some(start.elapsed().as_secs_f64() * 1000.0),
            mac_address: mac,
        }),
        _ => None,
    }
}

async fn udp_discovery_probe(
    ip: IpAddr,
    port: u16,
    wait: Duration,
    mac: Option<String>,
) -> Option<DiscoveryOutcome> {
    let bind = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind).await.ok()?;
    let start = Instant::now();
    sock.connect(SocketAddr::new(ip, port)).await.ok()?;
    sock.send(&[]).await.ok()?;
    let mut buf = [0u8; 256];
    match timeout(wait, sock.recv(&mut buf)).await {
        Ok(Ok(_)) => Some(DiscoveryOutcome {
            status: HostStatus::Up,
            reason: "udp-response".into(),
            latency_ms: Some(start.elapsed().as_secs_f64() * 1000.0),
            mac_address: mac,
        }),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Some(DiscoveryOutcome {
            status: HostStatus::Up,
            reason: "port-unreach".into(),
            latency_ms: Some(start.elapsed().as_secs_f64() * 1000.0),
            mac_address: mac,
        }),
        _ => None,
    }
}

/// Runs traceroute up to `max_hops` (default 30).
/// Uses Linux/Android `IP_RECVERR` (`MSG_ERRQUEUE`) unprivileged UDP TTL probing when supported,
/// falling back cleanly when OS restricts error queue inspection.
pub async fn trace_route(
    target_ip: IpAddr,
    max_hops: u8,
    wait: Duration,
    dns_servers: &[IpAddr],
    resolve_dns: bool,
) -> Vec<TraceHop> {
    let hops_raw =
        tokio::task::spawn_blocking(move || trace_route_blocking(target_ip, max_hops, wait))
            .await
            .unwrap_or_default();

    let mut hops = Vec::with_capacity(hops_raw.len());
    for mut hop in hops_raw {
        if resolve_dns {
            if let Some(ip) = hop.ip {
                hop.hostname = dns::reverse_dns(ip, dns_servers, Duration::from_millis(500)).await;
            }
        }
        hops.push(hop);
    }
    hops
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn trace_route_blocking(target_ip: IpAddr, max_hops: u8, wait: Duration) -> Vec<TraceHop> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::os::fd::AsRawFd;

    let v4 = match target_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => return Vec::new(),
    };

    let Ok(sock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
        return Vec::new();
    };
    let fd = sock.as_raw_fd();
    let enable: libc::c_int = 1;
    let recverr_ok = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVERR,
            &enable as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    };
    if !recverr_ok {
        return Vec::new();
    }
    let _ = sock.set_read_timeout(Some(wait.min(Duration::from_millis(450))));

    let mut hops = Vec::new();
    for ttl in 1..=max_hops {
        if sock.set_ttl_v4(ttl as u32).is_err() {
            break;
        }
        let port = 33434u16.saturating_add(ttl as u16);
        let dst = SockAddr::from(SocketAddr::new(IpAddr::V4(v4), port));
        let start = Instant::now();
        let _ = sock.send_to(b"nmapx-trace", &dst);

        let mut found_ip: Option<IpAddr> = None;
        let mut rtt_ms: Option<f64> = None;
        let mut reached = false;

        let deadline = start + wait.min(Duration::from_millis(450));
        while Instant::now() < deadline {
            if let Some((ip, icmp_type)) = read_errqueue_v4(fd) {
                found_ip = Some(ip);
                rtt_ms = Some(start.elapsed().as_secs_f64() * 1000.0);
                // ICMP Time Exceeded = 11, Destination Unreachable = 3
                if ip == target_ip || icmp_type == 3 {
                    reached = true;
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(12));
        }

        hops.push(TraceHop {
            ttl,
            ip: found_ip,
            hostname: None,
            rtt_ms,
        });

        if reached {
            break;
        }
    }
    hops
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_errqueue_v4(fd: libc::c_int) -> Option<(IpAddr, u8)> {
    let mut data_buf = [0u8; 128];
    let mut cmsg_buf = [0u8; 512];
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: data_buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1.try_into().unwrap_or(1);
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len().try_into().unwrap_or(512);

    let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
    if rc < 0 {
        return None;
    }

    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_RECVERR {
                let err_ptr = libc::CMSG_DATA(cmsg) as *const libc::sock_extended_err;
                let ee = &*err_ptr;
                if ee.ee_origin == 2 {
                    // SO_EE_ORIGIN_ICMP = 2
                    let offender_ptr = err_ptr.add(1) as *const libc::sockaddr_in;
                    let sin = &*offender_ptr;
                    if sin.sin_family as i32 == libc::AF_INET {
                        let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        return Some((IpAddr::V4(ip), ee.ee_type));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    None
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn trace_route_blocking(_target_ip: IpAddr, _max_hops: u8, _wait: Duration) -> Vec<TraceHop> {
    Vec::new()
}

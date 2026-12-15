use crate::types::{PortState, ScanType};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;
pub const TCP_ECE: u8 = 0x40;
pub const TCP_CWR: u8 = 0x80;

#[derive(Debug, Clone)]
pub struct RawTcpReply {
    pub state: PortState,
    pub reason: String,
    pub ttl: Option<u8>,
    pub window: Option<u16>,
    pub latency_ms: u128,
}

#[derive(Debug, Clone)]
pub struct IcmpReply {
    pub ttl: Option<u8>,
    pub latency_ms: u128,
    pub reason: String,
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn tcp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + tcp_segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(6); // IPPROTO_TCP
    pseudo.extend_from_slice(&(tcp_segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(tcp_segment);
    internet_checksum(&pseudo)
}

pub fn build_tcp_segment_v4(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let header_len = if (flags & TCP_SYN) != 0 { 24 } else { 20 };
    let mut seg = vec![0u8; header_len + payload.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = ((header_len / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&window.to_be_bytes());
    if (flags & TCP_SYN) != 0 {
        // MSS = 1460
        seg[20] = 2;
        seg[21] = 4;
        seg[22..24].copy_from_slice(&1460u16.to_be_bytes());
    }
    if !payload.is_empty() {
        seg[header_len..].copy_from_slice(payload);
    }
    let csum = tcp_checksum_v4(src_ip, dst_ip, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

pub fn build_icmp_echo(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 8 + payload.len()];
    pkt[0] = 8; // Echo Request
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    if !payload.is_empty() {
        pkt[8..].copy_from_slice(payload);
    }
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn build_icmp_timestamp(id: u16, seq: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 20];
    pkt[0] = 13; // Timestamp Request
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn build_icmp_netmask(id: u16, seq: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 12];
    pkt[0] = 17; // Address Mask Request
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn tcp_flags_for_scan(scan_type: ScanType) -> Option<u8> {
    match scan_type {
        ScanType::TcpSyn => Some(TCP_SYN),
        ScanType::TcpNull => Some(0),
        ScanType::TcpFin => Some(TCP_FIN),
        ScanType::TcpXmas => Some(TCP_FIN | TCP_PSH | TCP_URG),
        ScanType::TcpAck => Some(TCP_ACK),
        ScanType::TcpWindow => Some(TCP_ACK),
        ScanType::TcpMaimon => Some(TCP_FIN | TCP_ACK),
        ScanType::CustomFlags(f) => Some(f),
        _ => None,
    }
}

pub fn parse_scanflags(spec: &str) -> Result<u8, String> {
    let trimmed = spec.trim();
    if let Ok(num) = trimmed.parse::<u8>() {
        return Ok(num);
    }
    let upper = trimmed.to_ascii_uppercase();
    let mut flags = 0u8;
    for token in ["SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE", "CWR"] {
        if upper.contains(token) {
            flags |= match token {
                "SYN" => TCP_SYN,
                "ACK" => TCP_ACK,
                "FIN" => TCP_FIN,
                "RST" => TCP_RST,
                "PSH" => TCP_PSH,
                "URG" => TCP_URG,
                "ECE" => TCP_ECE,
                "CWR" => TCP_CWR,
                _ => 0,
            };
        }
    }
    if flags == 0 && !upper.contains("NONE") && upper != "NULL" {
        return Err(format!("invalid --scanflags specification: {spec}"));
    }
    Ok(flags)
}

#[cfg(unix)]
pub fn is_effective_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
pub fn is_effective_root() -> bool {
    false
}

#[cfg(unix)]
pub fn can_open_raw_socket() -> bool {
    use socket2::{Domain, Protocol, Socket, Type};
    Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP)).is_ok()
}

#[cfg(not(unix))]
pub fn can_open_raw_socket() -> bool {
    false
}

#[cfg(unix)]
pub fn can_open_dgram_icmp() -> bool {
    use socket2::{Domain, Protocol, Socket, Type};
    Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).is_ok()
}

#[cfg(not(unix))]
pub fn can_open_dgram_icmp() -> bool {
    false
}

/// Sends an unprivileged DGRAM ICMP Echo request (supported on Linux & Android when ping_group_range permits).
#[cfg(unix)]
pub async fn dgram_icmp_ping(ip: IpAddr, wait: Duration) -> Option<IcmpReply> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::net::SocketAddr;
    use std::time::Instant;

    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => return None,
    };

    tokio::task::spawn_blocking(move || {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).ok()?;
        let _ = sock.set_read_timeout(Some(wait));
        let _ = sock.set_write_timeout(Some(wait));
        let target = SockAddr::from(SocketAddr::new(IpAddr::V4(v4), 0));
        let id = (std::process::id() as u16) ^ 0x1337;
        let pkt = build_icmp_echo(id, 1, b"nmapx-ping");
        let start = Instant::now();
        sock.send_to(&pkt, &target).ok()?;
        let mut buf = [std::mem::MaybeUninit::uninit(); 512];
        let (n, _) = sock.recv_from(&mut buf).ok()?;
        if n >= 8 {
            let reply = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
            // DGRAM ICMP may strip IP header on Linux or include it on macOS
            let icmp_type = if reply.len() >= 28 && (reply[0] >> 4) == 4 {
                let ihl = ((reply[0] & 0x0f) as usize) * 4;
                reply.get(ihl).copied().unwrap_or(255)
            } else {
                reply[0]
            };
            if icmp_type == 0 {
                return Some(IcmpReply {
                    ttl: None,
                    latency_ms: start.elapsed().as_millis(),
                    reason: "echo-reply".into(),
                });
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

#[cfg(not(unix))]
pub async fn dgram_icmp_ping(_ip: IpAddr, _wait: Duration) -> Option<IcmpReply> {
    None
}

/// Discovers the local IPv4 address used to reach `dst` via a connected UDP socket (no packets sent).
pub fn local_ipv4_for(dst: Ipv4Addr) -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect((dst, 80)).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

/// Raw TCP probe (SYN, FIN, NULL, Xmas, ACK, Window, Maimon, Custom) on Unix with CAP_NET_RAW / root.
#[cfg(unix)]
pub async fn raw_tcp_probe_v4(
    dst_ip: Ipv4Addr,
    dst_port: u16,
    scan_type: ScanType,
    src_port: u16,
    ttl: Option<u8>,
    payload: Vec<u8>,
    wait: Duration,
) -> Result<RawTcpReply, String> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::net::SocketAddr;
    use std::time::Instant;

    let flags = tcp_flags_for_scan(scan_type)
        .ok_or_else(|| format!("{:?} is not a raw TCP flag scan", scan_type))?;
    let src_ip = local_ipv4_for(dst_ip).unwrap_or(Ipv4Addr::LOCALHOST);

    tokio::task::spawn_blocking(move || {
        let send_sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))
            .map_err(|e| format!("raw TCP socket unavailable (need root/CAP_NET_RAW): {e}"))?;
        let recv_sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))
            .map_err(|e| format!("raw TCP recv socket failed: {e}"))?;
        if let Some(t) = ttl {
            let _ = send_sock.set_ttl_v4(t as u32);
        }
        let _ = recv_sock.set_read_timeout(Some(Duration::from_millis(80)));

        let seg = build_tcp_segment_v4(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            0x4E4D_5058,
            0,
            flags,
            1024,
            &payload,
        );
        let target = SockAddr::from(SocketAddr::new(IpAddr::V4(dst_ip), dst_port));
        let start = Instant::now();
        send_sock
            .send_to(&seg, &target)
            .map_err(|e| format!("raw send failed: {e}"))?;

        let mut buf = [std::mem::MaybeUninit::uninit(); 1500];
        let deadline = start + wait;
        while Instant::now() < deadline {
            if let Ok((n, _)) = recv_sock.recv_from(&mut buf) {
                let pkt = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                if pkt.len() < 40 || (pkt[0] >> 4) != 4 {
                    continue;
                }
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                if pkt.len() < ihl + 20 {
                    continue;
                }
                let pkt_src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                if pkt_src != dst_ip {
                    continue;
                }
                let tcp = &pkt[ihl..];
                let r_sport = u16::from_be_bytes([tcp[0], tcp[1]]);
                let r_dport = u16::from_be_bytes([tcp[2], tcp[3]]);
                if r_sport != dst_port || r_dport != src_port {
                    continue;
                }
                let r_flags = tcp[13];
                let r_ttl = pkt[8];
                let r_win = u16::from_be_bytes([tcp[14], tcp[15]]);
                let latency_ms = start.elapsed().as_millis();

                let (state, reason) = interpret_raw_tcp_reply(scan_type, r_flags, r_win);
                return Ok(RawTcpReply {
                    state,
                    reason,
                    ttl: Some(r_ttl),
                    window: Some(r_win),
                    latency_ms,
                });
            }
        }

        let (state, reason) = match scan_type {
            ScanType::TcpNull | ScanType::TcpFin | ScanType::TcpXmas | ScanType::TcpMaimon => {
                (PortState::OpenFiltered, "no-response".to_string())
            }
            _ => (PortState::Filtered, "no-response".to_string()),
        };
        Ok(RawTcpReply {
            state,
            reason,
            ttl: None,
            window: None,
            latency_ms: start.elapsed().as_millis(),
        })
    })
    .await
    .map_err(|e| format!("raw probe join error: {e}"))?
}

#[cfg(not(unix))]
pub async fn raw_tcp_probe_v4(
    _dst_ip: Ipv4Addr,
    _dst_port: u16,
    _scan_type: ScanType,
    _src_port: u16,
    _ttl: Option<u8>,
    _payload: Vec<u8>,
    _wait: Duration,
) -> Result<RawTcpReply, String> {
    Err("raw TCP sockets are not supported on this platform".into())
}

#[cfg(unix)]
fn interpret_raw_tcp_reply(scan_type: ScanType, flags: u8, window: u16) -> (PortState, String) {
    let has_syn = (flags & TCP_SYN) != 0;
    let has_ack = (flags & TCP_ACK) != 0;
    let has_rst = (flags & TCP_RST) != 0;
    match scan_type {
        ScanType::TcpSyn | ScanType::CustomFlags(_) => {
            if has_syn && has_ack {
                (PortState::Open, "syn-ack".into())
            } else if has_rst {
                (PortState::Closed, "reset".into())
            } else {
                (PortState::Filtered, "unexpected-flags".into())
            }
        }
        ScanType::TcpNull | ScanType::TcpFin | ScanType::TcpXmas | ScanType::TcpMaimon => {
            if has_rst {
                (PortState::Closed, "reset".into())
            } else {
                (PortState::OpenFiltered, "response".into())
            }
        }
        ScanType::TcpAck => {
            if has_rst {
                (PortState::Unfiltered, "reset".into())
            } else {
                (PortState::Filtered, "no-reset".into())
            }
        }
        ScanType::TcpWindow => {
            if has_rst {
                if window > 0 {
                    (PortState::Open, "reset-nonzero-win".into())
                } else {
                    (PortState::Closed, "reset-zero-win".into())
                }
            } else {
                (PortState::Filtered, "no-reset".into())
            }
        }
        _ => (PortState::Filtered, "unknown".into()),
    }
}

/// Raw IP protocol probe (`-sO`) on Unix with root/CAP_NET_RAW.
#[cfg(unix)]
pub async fn raw_ip_proto_probe_v4(
    dst_ip: Ipv4Addr,
    proto_num: u8,
    wait: Duration,
) -> Result<(PortState, String, Option<u8>, u128), String> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::net::SocketAddr;
    use std::time::Instant;

    tokio::task::spawn_blocking(move || {
        let send_sock = Socket::new(
            Domain::IPV4,
            Type::RAW,
            Some(Protocol::from(proto_num as i32)),
        )
        .map_err(|e| format!("raw IP protocol socket unavailable: {e}"))?;
        let icmp_sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
            .map_err(|e| format!("raw ICMP socket unavailable: {e}"))?;
        let _ = icmp_sock.set_read_timeout(Some(Duration::from_millis(80)));

        let payload = match proto_num {
            1 => build_icmp_echo(0x4E4D, 1, b"nmapx"),
            6 => build_tcp_segment_v4(
                local_ipv4_for(dst_ip).unwrap_or(Ipv4Addr::LOCALHOST),
                dst_ip,
                40000,
                80,
                1,
                0,
                TCP_SYN,
                1024,
                &[],
            ),
            17 => vec![0x9c, 0x40, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00],
            _ => Vec::new(),
        };
        let target = SockAddr::from(SocketAddr::new(IpAddr::V4(dst_ip), 0));
        let start = Instant::now();
        let _ = send_sock.send_to(&payload, &target);

        let mut buf = [std::mem::MaybeUninit::uninit(); 512];
        let deadline = start + wait;
        while Instant::now() < deadline {
            if let Ok((n, _)) = icmp_sock.recv_from(&mut buf) {
                let pkt = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                if pkt.len() >= 28 && (pkt[0] >> 4) == 4 {
                    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                    let pkt_src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                    if pkt_src == dst_ip && pkt.len() >= ihl + 8 {
                        let icmp_type = pkt[ihl];
                        let icmp_code = pkt[ihl + 1];
                        let ttl = pkt[8];
                        if icmp_type == 3 && icmp_code == 2 {
                            return Ok((
                                PortState::Closed,
                                "proto-unreach".into(),
                                Some(ttl),
                                start.elapsed().as_millis(),
                            ));
                        }
                        if icmp_type == 3 {
                            return Ok((
                                PortState::Filtered,
                                format!("icmp-unreach-{icmp_code}"),
                                Some(ttl),
                                start.elapsed().as_millis(),
                            ));
                        }
                    }
                }
            }
        }
        Ok((
            PortState::OpenFiltered,
            "no-response".into(),
            None,
            start.elapsed().as_millis(),
        ))
    })
    .await
    .map_err(|e| format!("raw IP proto task failed: {e}"))?
}

#[cfg(not(unix))]
pub async fn raw_ip_proto_probe_v4(
    _dst_ip: Ipv4Addr,
    _proto_num: u8,
    _wait: Duration,
) -> Result<(PortState, String, Option<u8>, u128), String> {
    Err("raw IP protocol scan is not supported on this platform".into())
}

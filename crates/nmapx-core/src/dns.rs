use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

#[derive(Debug, Clone, Copy)]
pub enum DnsClass {
    In = 1,
    Ch = 3,
}

#[derive(Debug, Clone, Copy)]
pub enum DnsQType {
    A = 1,
    Ptr = 12,
    Txt = 16,
    Aaaa = 28,
}

#[derive(Debug, Clone)]
pub struct DnsResponse {
    pub rcode: u8,
    pub ra: bool,
    pub answers: Vec<DnsAnswer>,
}

#[derive(Debug, Clone)]
pub enum DnsAnswer {
    Ptr(String),
    Txt(String),
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Raw(u16, Vec<u8>),
}

pub fn system_dns_servers() -> Vec<IpAddr> {
    let mut servers = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                    if !servers.contains(&ip) {
                        servers.push(ip);
                    }
                }
            }
        }
    }
    if servers.is_empty() {
        servers.push(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        servers.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }
    servers
}

pub fn build_dns_query(
    txid: u16,
    name: &str,
    qtype: DnsQType,
    qclass: DnsClass,
    rd: bool,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    let flags: u16 = if rd { 0x0100 } else { 0x0000 };
    pkt.extend_from_slice(&flags.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        pkt.push(len as u8);
        pkt.extend_from_slice(&bytes[..len]);
    }
    pkt.push(0);
    pkt.extend_from_slice(&(qtype as u16).to_be_bytes());
    pkt.extend_from_slice(&(qclass as u16).to_be_bytes());
    pkt
}

pub fn parse_dns_response(buf: &[u8]) -> Option<DnsResponse> {
    if buf.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let rcode = (flags & 0x000F) as u8;
    let ra = (flags & 0x0080) != 0;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut offset = 12;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(buf, offset)?;
        offset = next.checked_add(4)?;
        if offset > buf.len() {
            return None;
        }
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        if offset >= buf.len() {
            break;
        }
        let (_, next) = read_dns_name(buf, offset)?;
        offset = next;
        if offset + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let rdlength = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > buf.len() {
            break;
        }
        let rdata = &buf[offset..offset + rdlength];
        match rtype {
            1 if rdlength == 4 => {
                answers.push(DnsAnswer::A(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            }
            28 if rdlength == 16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(rdata);
                answers.push(DnsAnswer::Aaaa(Ipv6Addr::from(arr)));
            }
            12 => {
                if let Some((name, _)) = read_dns_name(buf, offset) {
                    answers.push(DnsAnswer::Ptr(name));
                }
            }
            16 => {
                let mut pos = 0;
                let mut texts = Vec::new();
                while pos < rdata.len() {
                    let tlen = rdata[pos] as usize;
                    pos += 1;
                    if pos + tlen > rdata.len() {
                        break;
                    }
                    texts.push(String::from_utf8_lossy(&rdata[pos..pos + tlen]).to_string());
                    pos += tlen;
                }
                answers.push(DnsAnswer::Txt(texts.join("")));
            }
            other => {
                answers.push(DnsAnswer::Raw(other, rdata.to_vec()));
            }
        }
        offset += rdlength;
    }

    Some(DnsResponse { rcode, ra, answers })
}

fn read_dns_name(buf: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end_offset = None;
    let mut jumps = 0;

    loop {
        if offset >= buf.len() || jumps > 32 {
            return None;
        }
        let len = buf[offset];
        if len == 0 {
            let final_off = end_offset.unwrap_or(offset + 1);
            return Some((labels.join("."), final_off));
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[offset + 1] as usize);
            if end_offset.is_none() {
                end_offset = Some(offset + 2);
            }
            offset = ptr;
            jumps += 1;
        } else {
            let llen = len as usize;
            offset += 1;
            if offset + llen > buf.len() {
                return None;
            }
            labels.push(String::from_utf8_lossy(&buf[offset..offset + llen]).to_string());
            offset += llen;
        }
    }
}

pub fn ptr_domain_for_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let segs = v6.octets();
            let mut nibbles = Vec::with_capacity(32);
            for b in segs.iter().rev() {
                nibbles.push(format!("{:x}", b & 0x0f));
                nibbles.push(format!("{:x}", (b >> 4) & 0x0f));
            }
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

pub async fn query_dns_udp(
    server: SocketAddr,
    name: &str,
    qtype: DnsQType,
    qclass: DnsClass,
    rd: bool,
    wait: Duration,
) -> Option<DnsResponse> {
    let bind_addr: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    let txid = ((std::process::id() as u16) ^ 0x4E4D).wrapping_add(name.len() as u16);
    let query = build_dns_query(txid, name, qtype, qclass, rd);
    timeout(wait, sock.send_to(&query, server))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = timeout(wait, sock.recv_from(&mut buf)).await.ok()?.ok()?;
    if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) != txid {
        return None;
    }
    parse_dns_response(&buf[..n])
}

pub async fn reverse_dns(ip: IpAddr, custom_servers: &[IpAddr], wait: Duration) -> Option<String> {
    let ptr_name = ptr_domain_for_ip(ip);
    let servers: Vec<IpAddr> = if custom_servers.is_empty() {
        system_dns_servers()
    } else {
        custom_servers.to_vec()
    };
    let per_server = wait.min(Duration::from_millis(800));
    for srv in servers.into_iter().take(2) {
        if let Some(resp) = query_dns_udp(
            SocketAddr::new(srv, 53),
            &ptr_name,
            DnsQType::Ptr,
            DnsClass::In,
            true,
            per_server,
        )
        .await
        {
            for ans in resp.answers {
                if let DnsAnswer::Ptr(name) = ans {
                    if !name.is_empty() {
                        return Some(name);
                    }
                }
            }
        }
    }
    None
}

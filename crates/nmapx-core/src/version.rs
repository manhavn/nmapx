use crate::scanner::udp_payload_for_port;
use crate::services::lookup_service;
use crate::tls;
use crate::types::{PortResult, PortState, Protocol, ServiceInfo};
use crate::util::sanitize_printable;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub async fn detect_service(
    port_res: &mut PortResult,
    hostname: Option<&str>,
    intensity: u8,
    wait: Duration,
) {
    if port_res.state != PortState::Open && port_res.state != PortState::OpenFiltered {
        return;
    }

    let base_name = lookup_service(port_res.port, port_res.protocol).to_string();
    let addr = SocketAddr::new(port_res.ip, port_res.port);

    if port_res.protocol == Protocol::Udp {
        if let Some(info) = detect_udp_service(addr, port_res.port, &base_name, wait).await {
            port_res.service = Some(info);
        } else {
            port_res.service = Some(ServiceInfo {
                name: base_name,
                confidence: 3,
                ..Default::default()
            });
        }
        return;
    }

    if port_res.protocol != Protocol::Tcp || port_res.state != PortState::Open {
        return;
    }

    // Check TLS first on well-known TLS ports or if intensity >= 5
    let likely_tls = matches!(
        port_res.port,
        443 | 465
            | 636
            | 853
            | 990
            | 992
            | 993
            | 995
            | 2376
            | 3269
            | 5061
            | 6443
            | 8443
            | 8883
            | 9443
    );

    if likely_tls {
        if let Some(cert) = tls::probe_tls(addr, hostname, wait).await {
            let mut info = probe_https_or_tls(addr, port_res.port, hostname, cert, wait).await;
            if info.name == "unknown" {
                info.name = base_name;
            }
            port_res.service = Some(info);
            return;
        }
    }

    // 1. NULL probe (banner grab)
    if let Some(banner_bytes) =
        grab_tcp_banner(addr, None, wait.min(Duration::from_millis(800))).await
    {
        if let Some(info) = classify_tcp_banner(port_res.port, &base_name, &banner_bytes) {
            port_res.service = Some(info);
            return;
        }
    }

    // 2. HTTP probe
    if intensity >= 2
        || matches!(
            port_res.port,
            80 | 81 | 8000 | 8008 | 8080 | 8081 | 8888 | 3000 | 5000 | 9000 | 9090
        )
    {
        let host_hdr = hostname
            .map(|h| h.to_string())
            .unwrap_or_else(|| port_res.ip.to_string());
        let http_req = format!(
            "GET / HTTP/1.0\r\nHost: {host_hdr}\r\nUser-Agent: NmapX/0.2\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        if let Some(resp) = grab_tcp_banner(addr, Some(http_req.as_bytes()), wait).await {
            if let Some(info) = parse_http_service(&resp, false) {
                port_res.service = Some(info);
                return;
            }
            // Check if server responded with a TLS alert to plaintext HTTP
            if resp.len() >= 5 && resp[0] == 0x15 && resp[1] == 0x03 {
                if let Some(cert) = tls::probe_tls(addr, hostname, wait).await {
                    let info = probe_https_or_tls(addr, port_res.port, hostname, cert, wait).await;
                    port_res.service = Some(info);
                    return;
                }
            }
        }
    }

    // 3. Redis probe
    if intensity >= 4 || port_res.port == 6379 {
        if let Some(resp) = grab_tcp_banner(addr, Some(b"PING\r\n"), wait).await {
            if resp.starts_with(b"+PONG")
                || resp.starts_with(b"-NOAUTH")
                || resp.starts_with(b"-ERR")
            {
                port_res.service = Some(ServiceInfo {
                    name: "redis".into(),
                    product: Some("Redis key-value store".into()),
                    confidence: 10,
                    banner: Some(sanitize_printable(&resp, 120)),
                    cpes: vec!["cpe:/a:redis:redis".into()],
                    ..Default::default()
                });
                return;
            }
        }
    }

    // 4. Memcached probe
    if intensity >= 4 || port_res.port == 11211 {
        if let Some(resp) = grab_tcp_banner(addr, Some(b"version\r\n"), wait).await {
            let text = String::from_utf8_lossy(&resp);
            if let Some(ver) = text.strip_prefix("VERSION ") {
                let ver = ver.trim().to_string();
                port_res.service = Some(ServiceInfo {
                    name: "memcache".into(),
                    product: Some("Memcached".into()),
                    version: Some(ver),
                    confidence: 10,
                    banner: Some(sanitize_printable(&resp, 120)),
                    ..Default::default()
                });
                return;
            }
        }
    }

    // 5. PostgreSQL SSLRequest probe
    if intensity >= 5 || port_res.port == 5432 {
        let ssl_req = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
        if let Some(resp) = grab_tcp_banner(addr, Some(&ssl_req), wait).await {
            if resp == b"S" || resp == b"N" {
                port_res.service = Some(ServiceInfo {
                    name: "postgresql".into(),
                    product: Some("PostgreSQL DB".into()),
                    extra_info: Some(
                        if resp == b"S" {
                            "TLS supported"
                        } else {
                            "no TLS"
                        }
                        .into(),
                    ),
                    confidence: 10,
                    cpes: vec!["cpe:/a:postgresql:postgresql".into()],
                    ..Default::default()
                });
                return;
            }
        }
    }

    // 6. TLS probe on non-standard ports if intensity >= 6
    if !likely_tls && intensity >= 6 {
        if let Some(cert) = tls::probe_tls(addr, hostname, wait).await {
            let info = probe_https_or_tls(addr, port_res.port, hostname, cert, wait).await;
            port_res.service = Some(info);
            return;
        }
    }

    port_res.service = Some(ServiceInfo {
        name: base_name,
        confidence: 3,
        ..Default::default()
    });
}

async fn probe_https_or_tls(
    _addr: SocketAddr,
    port: u16,
    _hostname: Option<&str>,
    cert: tls::TlsCertInfo,
    _wait: Duration,
) -> ServiceInfo {
    let name = match port {
        443 | 8443 | 9443 | 4443 => "https",
        465 => "smtps",
        636 | 3269 => "ldapssl",
        990 => "ftps",
        993 => "imaps",
        995 => "pop3s",
        8883 => "secure-mqtt",
        _ => "ssl/unknown",
    };
    let mut extra = vec![cert.version_negotiated.clone()];
    if let Some(cn) = &cert.common_name {
        extra.push(format!("CN={cn}"));
    }
    ServiceInfo {
        name: name.into(),
        product: None,
        version: None,
        extra_info: Some(extra.join("; ")),
        tunnel: Some("ssl".into()),
        confidence: 9,
        ..Default::default()
    }
}

pub async fn grab_tcp_banner(
    addr: SocketAddr,
    probe: Option<&[u8]>,
    wait: Duration,
) -> Option<Vec<u8>> {
    let mut stream = timeout(wait, TcpStream::connect(addr)).await.ok()?.ok()?;
    if let Some(payload) = probe {
        timeout(wait, stream.write_all(payload)).await.ok()?.ok()?;
    }
    let mut buf = vec![0u8; 4096];
    let n = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        None
    } else {
        buf.truncate(n);
        Some(buf)
    }
}

pub fn classify_tcp_banner(port: u16, fallback_name: &str, data: &[u8]) -> Option<ServiceInfo> {
    let text = String::from_utf8_lossy(data);
    let trimmed = text.trim();

    // SSH banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
    if let Some(rest) = trimmed.strip_prefix("SSH-") {
        let mut parts = rest.splitn(2, '-');
        let proto_ver = parts.next().unwrap_or("2.0");
        let sw = parts
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>();
        let (product, version) = if let Some(first) = sw.first() {
            if let Some((p, v)) = first.split_once('_') {
                (Some(p.to_string()), Some(v.to_string()))
            } else {
                (Some((*first).to_string()), None)
            }
        } else {
            (None, None)
        };
        let os_type = if trimmed.contains("Ubuntu")
            || trimmed.contains("Debian")
            || trimmed.contains("Linux")
        {
            Some("Linux".into())
        } else if trimmed.contains("FreeBSD") {
            Some("FreeBSD".into())
        } else if trimmed.contains("Windows") {
            Some("Windows".into())
        } else {
            None
        };
        return Some(ServiceInfo {
            name: "ssh".into(),
            product,
            version,
            extra_info: Some(format!("protocol {proto_ver}")),
            os_type,
            confidence: 10,
            banner: Some(sanitize_printable(data, 160)),
            cpes: vec!["cpe:/a:openbsd:openssh".into()],
            ..Default::default()
        });
    }

    // MySQL / MariaDB binary handshake v10 (len3 + seq1 + 0x0a + version\0)
    if data.len() > 10 && data[3] == 0x00 && data[4] == 0x0a {
        if let Some(end) = data[5..].iter().position(|&b| b == 0) {
            let ver = String::from_utf8_lossy(&data[5..5 + end]).to_string();
            let product = if ver.to_ascii_lowercase().contains("mariadb") {
                "MariaDB"
            } else {
                "MySQL"
            };
            return Some(ServiceInfo {
                name: "mysql".into(),
                product: Some(product.into()),
                version: Some(ver),
                confidence: 10,
                cpes: vec!["cpe:/a:mysql:mysql".into()],
                ..Default::default()
            });
        }
    }

    // HTTP response
    if trimmed.starts_with("HTTP/") {
        return parse_http_service(data, false);
    }

    // FTP 220 banner
    if trimmed.starts_with("220") && (port == 21 || trimmed.to_ascii_uppercase().contains("FTP")) {
        let lower = trimmed.to_ascii_lowercase();
        let (prod, ver) = if lower.contains("vsftpd") {
            let v = trimmed
                .split("vsFTPd ")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit() && c != '.').next())
                .map(str::to_string);
            (Some("vsftpd".into()), v)
        } else if lower.contains("proftpd") {
            (Some("ProFTPD".into()), None)
        } else if lower.contains("filezilla") {
            (Some("FileZilla ftpd".into()), None)
        } else {
            (None, None)
        };
        return Some(ServiceInfo {
            name: "ftp".into(),
            product: prod,
            version: ver,
            confidence: 10,
            banner: Some(sanitize_printable(data, 160)),
            ..Default::default()
        });
    }

    // SMTP 220 banner
    if trimmed.starts_with("220 ")
        && (port == 25
            || port == 587
            || trimmed.to_ascii_uppercase().contains("SMTP")
            || trimmed.to_ascii_uppercase().contains("ESMTP"))
    {
        let prod = if trimmed.contains("Postfix") {
            Some("Postfix smtpd".into())
        } else if trimmed.contains("Exim") {
            Some("Exim smtpd".into())
        } else if trimmed.contains("Sendmail") {
            Some("Sendmail".into())
        } else {
            None
        };
        return Some(ServiceInfo {
            name: "smtp".into(),
            product: prod,
            confidence: 10,
            banner: Some(sanitize_printable(data, 160)),
            ..Default::default()
        });
    }

    // POP3 +OK
    if trimmed.starts_with("+OK") && (port == 110 || trimmed.to_ascii_uppercase().contains("POP")) {
        return Some(ServiceInfo {
            name: "pop3".into(),
            product: if trimmed.contains("Dovecot") {
                Some("Dovecot pop3d".into())
            } else {
                None
            },
            confidence: 9,
            banner: Some(sanitize_printable(data, 160)),
            ..Default::default()
        });
    }

    // IMAP * OK
    if trimmed.starts_with("* OK") && (port == 143 || trimmed.to_ascii_uppercase().contains("IMAP"))
    {
        return Some(ServiceInfo {
            name: "imap".into(),
            product: if trimmed.contains("Dovecot") {
                Some("Dovecot imapd".into())
            } else {
                None
            },
            confidence: 9,
            banner: Some(sanitize_printable(data, 160)),
            ..Default::default()
        });
    }

    // RFB (VNC)
    if let Some(ver) = trimmed.strip_prefix("RFB ") {
        return Some(ServiceInfo {
            name: "vnc".into(),
            product: Some("VNC".into()),
            version: Some(format!("protocol {}", ver.trim())),
            confidence: 10,
            banner: Some(sanitize_printable(data, 80)),
            ..Default::default()
        });
    }

    let clean = sanitize_printable(data, 160);
    if !clean.is_empty() {
        return Some(ServiceInfo {
            name: fallback_name.to_string(),
            confidence: 6,
            banner: Some(clean),
            ..Default::default()
        });
    }
    None
}

pub fn parse_http_service(data: &[u8], is_tls: bool) -> Option<ServiceInfo> {
    let text = String::from_utf8_lossy(data);
    if !text.starts_with("HTTP/") && !text.to_ascii_lowercase().contains("<html") {
        return None;
    }
    let mut server_hdr: Option<String> = None;
    let mut powered_by: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if kl == "server" {
                server_hdr = Some(v.trim().to_string());
            } else if kl == "x-powered-by" {
                powered_by = Some(v.trim().to_string());
            }
        }
    }

    let (product, version, os_type) = if let Some(srv) = &server_hdr {
        let first_tok = srv.split_whitespace().next().unwrap_or(srv);
        let (p, v) = if let Some((prod, ver)) = first_tok.split_once('/') {
            (Some(prod.to_string()), Some(ver.to_string()))
        } else {
            (Some(srv.clone()), None)
        };
        let os = if srv.contains("Ubuntu") || srv.contains("Debian") || srv.contains("CentOS") {
            Some("Linux".into())
        } else if srv.contains("Win32") || srv.contains("Win64") || srv.contains("IIS") {
            Some("Windows".into())
        } else {
            None
        };
        (p, v, os)
    } else {
        (None, None, None)
    };

    Some(ServiceInfo {
        name: if is_tls {
            "https".into()
        } else {
            "http".into()
        },
        product,
        version,
        extra_info: powered_by.map(|p| format!("X-Powered-By: {p}")),
        tunnel: if is_tls { Some("ssl".into()) } else { None },
        os_type,
        confidence: 10,
        banner: server_hdr,
        ..Default::default()
    })
}

async fn detect_udp_service(
    addr: SocketAddr,
    port: u16,
    base_name: &str,
    wait: Duration,
) -> Option<ServiceInfo> {
    let bind = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(addr).await.ok()?;
    let probe = udp_payload_for_port(port, None);
    if probe.is_empty() {
        return None;
    }
    sock.send(&probe).await.ok()?;
    let mut buf = [0u8; 2048];
    let n = timeout(wait, sock.recv(&mut buf)).await.ok()?.ok()?;
    let resp = &buf[..n];

    match port {
        53 if n >= 12 => Some(ServiceInfo {
            name: "domain".into(),
            product: Some("DNS server".into()),
            confidence: 9,
            ..Default::default()
        }),
        123 if n >= 48 => {
            let stratum = resp[1];
            Some(ServiceInfo {
                name: "ntp".into(),
                product: Some("NTP".into()),
                version: Some(format!("v{}", (resp[0] >> 3) & 0x07)),
                extra_info: Some(format!("stratum {stratum}")),
                confidence: 10,
                ..Default::default()
            })
        }
        161 if n >= 10 => Some(ServiceInfo {
            name: "snmp".into(),
            product: Some("SNMPv1 server".into()),
            extra_info: Some("public".into()),
            confidence: 10,
            banner: Some(sanitize_printable(resp, 120)),
            ..Default::default()
        }),
        1900 => {
            let text = String::from_utf8_lossy(resp);
            let srv = text.lines().find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.eq_ignore_ascii_case("server"))
                    .map(|(_, v)| v.trim().to_string())
            });
            Some(ServiceInfo {
                name: "upnp".into(),
                product: srv,
                confidence: 9,
                ..Default::default()
            })
        }
        5060 => Some(ServiceInfo {
            name: "sip".into(),
            product: Some("SIP".into()),
            confidence: 9,
            banner: Some(sanitize_printable(resp, 120)),
            ..Default::default()
        }),
        _ => Some(ServiceInfo {
            name: base_name.to_string(),
            confidence: 7,
            banner: Some(sanitize_printable(resp, 120)),
            ..Default::default()
        }),
    }
}

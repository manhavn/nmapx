use crate::dns::{self, DnsAnswer, DnsClass, DnsQType};
use crate::services::glob_match;
use crate::tls;
use crate::types::{PortResult, PortState, Protocol, ScriptMeta, ScriptResult};
use crate::util::sanitize_printable;
use crate::version::grab_tcp_banner;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Clone, Copy)]
struct BuiltinScript {
    id: &'static str,
    categories: &'static [&'static str],
    description: &'static str,
    ports_hint: &'static str,
}

const SCRIPTS: &[BuiltinScript] = &[
    BuiltinScript {
        id: "banner",
        categories: &["discovery", "safe"],
        description: "Reads initial TCP service banner on open ports.",
        ports_hint: "any open TCP port",
    },
    BuiltinScript {
        id: "http-title",
        categories: &["default", "discovery", "safe", "http"],
        description: "Fetches HTTP/HTTPS root page and extracts the HTML <title>.",
        ports_hint: "80, 443, 8000, 8008, 8080, 8443, http*",
    },
    BuiltinScript {
        id: "http-headers",
        categories: &["discovery", "safe", "http"],
        description: "Displays HTTP response headers returned by the web server.",
        ports_hint: "80, 443, 8000, 8080, 8443, http*",
    },
    BuiltinScript {
        id: "http-server-header",
        categories: &["default", "discovery", "safe", "version", "http"],
        description: "Extracts the HTTP Server response header.",
        ports_hint: "80, 443, 8080, 8443, http*",
    },
    BuiltinScript {
        id: "http-methods",
        categories: &["default", "safe", "http"],
        description: "Checks supported HTTP methods via OPTIONS request.",
        ports_hint: "80, 8000, 8080, http",
    },
    BuiltinScript {
        id: "http-robots.txt",
        categories: &["default", "discovery", "safe", "http"],
        description: "Checks /robots.txt for disallowed paths and sitemaps.",
        ports_hint: "80, 8000, 8080, http",
    },
    BuiltinScript {
        id: "http-security-headers",
        categories: &["safe", "vuln", "http"],
        description: "Audits HSTS, CSP, X-Frame-Options, and X-Content-Type-Options headers.",
        ports_hint: "80, 443, 8080, 8443, http*",
    },
    BuiltinScript {
        id: "ssl-cert",
        categories: &["default", "safe", "discovery", "ssl"],
        description: "Retrieves X.509 certificate Subject, Issuer, Validity, SANs, and SHA-256.",
        ports_hint: "443, 465, 636, 993, 995, 8443, ssl/*",
    },
    BuiltinScript {
        id: "ssl-enum-ciphers",
        categories: &["discovery", "safe", "ssl"],
        description: "Probes supported TLS protocol versions (TLSv1.0 - TLSv1.3) and cipher.",
        ports_hint: "443, 8443, ssl/*",
    },
    BuiltinScript {
        id: "ssh-hostkey",
        categories: &["default", "safe", "discovery"],
        description: "Reads SSH protocol banner and server identification string.",
        ports_hint: "22, ssh",
    },
    BuiltinScript {
        id: "ssh2-enum-algos",
        categories: &["safe", "discovery"],
        description: "Parses SSH KEXINIT to enumerate key-exchange, cipher, and MAC algorithms.",
        ports_hint: "22, ssh",
    },
    BuiltinScript {
        id: "ftp-anon",
        categories: &["default", "auth", "safe"],
        description: "Tests whether FTP server permits anonymous login.",
        ports_hint: "21, ftp",
    },
    BuiltinScript {
        id: "smtp-commands",
        categories: &["default", "discovery", "safe"],
        description: "Queries SMTP server with EHLO to enumerate supported commands.",
        ports_hint: "25, 587, smtp",
    },
    BuiltinScript {
        id: "dns-recursion",
        categories: &["default", "safe", "vuln"],
        description: "Checks if a DNS server permits open recursion (RD/RA).",
        ports_hint: "53/udp, domain",
    },
    BuiltinScript {
        id: "dns-nsid",
        categories: &["discovery", "safe"],
        description: "Queries CHAOS TXT version.bind on DNS servers.",
        ports_hint: "53/udp, domain",
    },
    BuiltinScript {
        id: "mysql-info",
        categories: &["default", "discovery", "safe"],
        description: "Extracts MySQL/MariaDB server version, thread ID, and capability flags.",
        ports_hint: "3306, mysql",
    },
    BuiltinScript {
        id: "redis-info",
        categories: &["default", "discovery", "safe"],
        description: "Queries Redis INFO command for version, OS, memory, and client stats.",
        ports_hint: "6379, redis",
    },
    BuiltinScript {
        id: "ntp-info",
        categories: &["default", "discovery", "safe"],
        description: "Extracts NTP version, mode, stratum, and precision.",
        ports_hint: "123/udp, ntp",
    },
    BuiltinScript {
        id: "snmp-info",
        categories: &["default", "discovery", "safe"],
        description: "Queries SNMP sysDescr using public community string.",
        ports_hint: "161/udp, snmp",
    },
    BuiltinScript {
        id: "rdp-ntlm-info",
        categories: &["discovery", "safe"],
        description: "Probes RDP X.224 negotiation response.",
        ports_hint: "3389, ms-wbt-server",
    },
    BuiltinScript {
        id: "upnp-info",
        categories: &["default", "discovery", "safe"],
        description: "Discovers UPnP Server/Location details on UDP port 1900.",
        ports_hint: "1900/udp, upnp",
    },
];

pub fn list_scripts() -> Vec<ScriptMeta> {
    SCRIPTS
        .iter()
        .map(|s| ScriptMeta {
            id: s.id.to_string(),
            categories: s.categories.iter().map(|c| c.to_string()).collect(),
            description: s.description.to_string(),
            ports_hint: s.ports_hint.to_string(),
        })
        .collect()
}

pub fn resolve_selected_scripts(selectors: &[String]) -> Vec<&'static str> {
    if selectors.is_empty() {
        return Vec::new();
    }
    let mut selected: BTreeSet<&'static str> = BTreeSet::new();
    let mut excluded: BTreeSet<&'static str> = BTreeSet::new();

    for raw in selectors {
        for token in raw.split(',') {
            let tok = token.trim().to_ascii_lowercase();
            if tok.is_empty() {
                continue;
            }
            if let Some(neg) = tok.strip_prefix("not ") {
                for s in SCRIPTS {
                    if matches_token(s, neg.trim()) {
                        excluded.insert(s.id);
                    }
                }
            } else {
                for s in SCRIPTS {
                    if matches_token(s, &tok) {
                        selected.insert(s.id);
                    }
                }
            }
        }
    }

    SCRIPTS
        .iter()
        .filter(|s| selected.contains(s.id) && !excluded.contains(s.id))
        .map(|s| s.id)
        .collect()
}

fn matches_token(s: &BuiltinScript, tok: &str) -> bool {
    if tok == "all" {
        return true;
    }
    if s.id == tok || glob_match(tok, s.id) {
        return true;
    }
    s.categories.iter().any(|&c| c == tok)
}

pub async fn run_scripts_for_port(
    port_res: &mut PortResult,
    hostname: Option<&str>,
    selected_scripts: &[&'static str],
    _script_args: &BTreeMap<String, String>,
    wait: Duration,
) {
    if port_res.state != PortState::Open && port_res.state != PortState::OpenFiltered {
        return;
    }
    if selected_scripts.is_empty() {
        return;
    }

    let addr = SocketAddr::new(port_res.ip, port_res.port);
    let svc_name = port_res
        .service
        .as_ref()
        .map(|s| s.name.as_str())
        .unwrap_or("");
    let is_http = port_res.protocol == Protocol::Tcp
        && port_res.state == PortState::Open
        && (matches!(
            port_res.port,
            80 | 81 | 443 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8443 | 8888 | 9000 | 9090
        ) || svc_name.starts_with("http"));
    let is_tls = port_res.protocol == Protocol::Tcp
        && port_res.state == PortState::Open
        && (matches!(
            port_res.port,
            443 | 465 | 636 | 990 | 993 | 995 | 8443 | 9443
        ) || port_res.service.as_ref().and_then(|s| s.tunnel.as_deref()) == Some("ssl"));

    // Fetch HTTP response once if needed by any http-* script
    let needs_http_get = is_http
        && selected_scripts.iter().any(|id| {
            matches!(
                *id,
                "http-title" | "http-headers" | "http-server-header" | "http-security-headers"
            )
        });
    let http_raw = if needs_http_get && !is_tls {
        let host_hdr = hostname
            .map(str::to_string)
            .unwrap_or_else(|| port_res.ip.to_string());
        let req = format!(
            "GET / HTTP/1.0\r\nHost: {host_hdr}\r\nUser-Agent: NmapX/0.2\r\nConnection: close\r\n\r\n"
        );
        grab_tcp_banner(addr, Some(req.as_bytes()), wait).await
    } else {
        None
    };

    for &script_id in selected_scripts {
        let res = match script_id {
            "banner" if port_res.protocol == Protocol::Tcp && port_res.state == PortState::Open => {
                run_banner(port_res, addr, wait).await
            }
            "http-title" if is_http => run_http_title(http_raw.as_deref()),
            "http-headers" if is_http => run_http_headers(http_raw.as_deref()),
            "http-server-header" if is_http => run_http_server_header(http_raw.as_deref()),
            "http-security-headers" if is_http => run_http_security_headers(http_raw.as_deref()),
            "http-methods" if is_http && !is_tls => run_http_methods(addr, hostname, wait).await,
            "http-robots.txt" if is_http && !is_tls => run_http_robots(addr, hostname, wait).await,
            "ssl-cert" if is_tls => run_ssl_cert(addr, hostname, wait).await,
            "ssl-enum-ciphers" if is_tls => run_ssl_enum_ciphers(addr, hostname, wait).await,
            "ssh-hostkey"
                if port_res.protocol == Protocol::Tcp
                    && port_res.state == PortState::Open
                    && (port_res.port == 22 || svc_name == "ssh") =>
            {
                run_ssh_hostkey(addr, wait).await
            }
            "ssh2-enum-algos"
                if port_res.protocol == Protocol::Tcp
                    && port_res.state == PortState::Open
                    && (port_res.port == 22 || svc_name == "ssh") =>
            {
                run_ssh2_algos(addr, wait).await
            }
            "ftp-anon"
                if port_res.protocol == Protocol::Tcp
                    && port_res.state == PortState::Open
                    && (port_res.port == 21 || svc_name == "ftp") =>
            {
                run_ftp_anon(addr, wait).await
            }
            "smtp-commands"
                if port_res.protocol == Protocol::Tcp
                    && port_res.state == PortState::Open
                    && (port_res.port == 25 || port_res.port == 587 || svc_name == "smtp") =>
            {
                run_smtp_commands(addr, wait).await
            }
            "dns-recursion"
                if port_res.protocol == Protocol::Udp
                    && (port_res.port == 53 || svc_name == "domain") =>
            {
                run_dns_recursion(addr, wait).await
            }
            "dns-nsid"
                if port_res.protocol == Protocol::Udp
                    && (port_res.port == 53 || svc_name == "domain") =>
            {
                run_dns_nsid(addr, wait).await
            }
            "mysql-info"
                if port_res.protocol == Protocol::Tcp
                    && port_res.state == PortState::Open
                    && (port_res.port == 3306 || svc_name == "mysql") =>
            {
                run_mysql_info(addr, wait).await
            }
            "redis-info"
                if port_res.protocol == Protocol::Tcp
                    && port_res.state == PortState::Open
                    && (port_res.port == 6379 || svc_name == "redis") =>
            {
                run_redis_info(addr, wait).await
            }
            "ntp-info"
                if port_res.protocol == Protocol::Udp
                    && (port_res.port == 123 || svc_name == "ntp") =>
            {
                run_ntp_info(addr, wait).await
            }
            "snmp-info"
                if port_res.protocol == Protocol::Udp
                    && (port_res.port == 161 || svc_name == "snmp") =>
            {
                run_snmp_info(addr, wait).await
            }
            "rdp-ntlm-info"
                if port_res.protocol == Protocol::Tcp
                    && port_res.state == PortState::Open
                    && (port_res.port == 3389 || svc_name == "ms-wbt-server") =>
            {
                run_rdp_info(addr, wait).await
            }
            "upnp-info"
                if port_res.protocol == Protocol::Udp
                    && (port_res.port == 1900 || svc_name == "upnp") =>
            {
                run_upnp_info(addr, wait).await
            }
            _ => None,
        };
        if let Some(sr) = res {
            port_res.scripts.push(sr);
        }
    }
}

async fn run_banner(
    port_res: &PortResult,
    addr: SocketAddr,
    wait: Duration,
) -> Option<ScriptResult> {
    if let Some(b) = port_res.service.as_ref().and_then(|s| s.banner.as_ref()) {
        return Some(ScriptResult {
            id: "banner".into(),
            output: b.clone(),
            fields: BTreeMap::new(),
        });
    }
    let bytes = grab_tcp_banner(addr, None, wait.min(Duration::from_millis(700))).await?;
    let clean = sanitize_printable(&bytes, 160);
    if clean.is_empty() {
        return None;
    }
    Some(ScriptResult {
        id: "banner".into(),
        output: clean,
        fields: BTreeMap::new(),
    })
}

fn run_http_title(raw: Option<&[u8]>) -> Option<ScriptResult> {
    let text = String::from_utf8_lossy(raw?);
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<title>")?;
    let end = lower[start + 7..].find("</title>")?;
    let title = text[start + 7..start + 7 + end].trim().to_string();
    let mut fields = BTreeMap::new();
    fields.insert("title".into(), title.clone());
    Some(ScriptResult {
        id: "http-title".into(),
        output: format!("Site doesn't have a title ({title}).")
            .replace("Site doesn't have a title (", "")
            .trim_end_matches(").")
            .to_string(),
        fields,
    })
}

fn run_http_headers(raw: Option<&[u8]>) -> Option<ScriptResult> {
    let text = String::from_utf8_lossy(raw?);
    let mut lines = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        lines.push(line.trim_end().to_string());
    }
    if lines.is_empty() {
        return None;
    }
    Some(ScriptResult {
        id: "http-headers".into(),
        output: lines.join("\n"),
        fields: BTreeMap::new(),
    })
}

fn run_http_server_header(raw: Option<&[u8]>) -> Option<ScriptResult> {
    let text = String::from_utf8_lossy(raw?);
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("server") {
                return Some(ScriptResult {
                    id: "http-server-header".into(),
                    output: v.trim().to_string(),
                    fields: BTreeMap::new(),
                });
            }
        }
    }
    None
}

fn run_http_security_headers(raw: Option<&[u8]>) -> Option<ScriptResult> {
    let text = String::from_utf8_lossy(raw?);
    let mut hdrs = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    if hdrs.is_empty() {
        return None;
    }
    let checks = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
    ];
    let mut out = Vec::new();
    for c in checks {
        if let Some(val) = hdrs.get(c) {
            out.push(format!("{c}: {val}"));
        } else {
            out.push(format!("Missing: {c}"));
        }
    }
    Some(ScriptResult {
        id: "http-security-headers".into(),
        output: out.join("\n"),
        fields: BTreeMap::new(),
    })
}

async fn run_http_methods(
    addr: SocketAddr,
    hostname: Option<&str>,
    wait: Duration,
) -> Option<ScriptResult> {
    let host_hdr = hostname
        .map(str::to_string)
        .unwrap_or_else(|| addr.ip().to_string());
    let req = format!("OPTIONS / HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
    let raw = grab_tcp_banner(addr, Some(req.as_bytes()), wait).await?;
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("allow") {
                return Some(ScriptResult {
                    id: "http-methods".into(),
                    output: format!("Supported Methods: {}", v.trim()),
                    fields: BTreeMap::new(),
                });
            }
        }
    }
    None
}

async fn run_http_robots(
    addr: SocketAddr,
    hostname: Option<&str>,
    wait: Duration,
) -> Option<ScriptResult> {
    let host_hdr = hostname
        .map(str::to_string)
        .unwrap_or_else(|| addr.ip().to_string());
    let req = format!("GET /robots.txt HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
    let raw = grab_tcp_banner(addr, Some(req.as_bytes()), wait).await?;
    let text = String::from_utf8_lossy(&raw);
    if !text.starts_with("HTTP/1.") || !text.contains(" 200 ") {
        return None;
    }
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
    let entries: Vec<String> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .take(15)
        .map(str::to_string)
        .collect();
    if entries.is_empty() {
        return None;
    }
    Some(ScriptResult {
        id: "http-robots.txt".into(),
        output: entries.join("\n"),
        fields: BTreeMap::new(),
    })
}

async fn run_ssl_cert(
    addr: SocketAddr,
    hostname: Option<&str>,
    wait: Duration,
) -> Option<ScriptResult> {
    let cert = tls::probe_tls(addr, hostname, wait).await?;
    let mut lines = Vec::new();
    if !cert.subject.is_empty() {
        lines.push(format!("Subject: {}", cert.subject));
    }
    if !cert.sans.is_empty() {
        lines.push(format!(
            "Subject Alternative Name: {}",
            cert.sans.join(", ")
        ));
    }
    if !cert.issuer.is_empty() {
        lines.push(format!("Issuer: {}", cert.issuer));
    }
    if let Some(nb) = &cert.not_before {
        lines.push(format!("Not valid before: {nb}"));
    }
    if let Some(na) = &cert.not_after {
        lines.push(format!("Not valid after:  {na}"));
    }
    if let Some(alg) = &cert.sig_alg {
        lines.push(format!("Signature Algorithm: {alg}"));
    }
    if !cert.sha256_fingerprint.is_empty() {
        lines.push(format!("SHA-256: {}", cert.sha256_fingerprint));
    }
    if lines.is_empty() {
        return None;
    }
    Some(ScriptResult {
        id: "ssl-cert".into(),
        output: lines.join("\n"),
        fields: BTreeMap::new(),
    })
}

async fn run_ssl_enum_ciphers(
    addr: SocketAddr,
    hostname: Option<&str>,
    wait: Duration,
) -> Option<ScriptResult> {
    let versions = tls::probe_tls_versions(addr, hostname, wait).await;
    let cert = tls::probe_tls(addr, hostname, wait).await;
    if versions.is_empty() && cert.is_none() {
        return None;
    }
    let mut lines = Vec::new();
    if !versions.is_empty() {
        lines.push(format!("Supported protocols: {}", versions.join(", ")));
    }
    if let Some(c) = cert.and_then(|c| c.cipher_suite) {
        lines.push(format!("Preferred cipher: {c}"));
    }
    Some(ScriptResult {
        id: "ssl-enum-ciphers".into(),
        output: lines.join("\n"),
        fields: BTreeMap::new(),
    })
}

async fn run_ssh_hostkey(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let bytes = grab_tcp_banner(addr, None, wait).await?;
    let banner = String::from_utf8_lossy(&bytes).trim().to_string();
    if !banner.starts_with("SSH-") {
        return None;
    }
    Some(ScriptResult {
        id: "ssh-hostkey".into(),
        output: format!("Banner: {banner}"),
        fields: BTreeMap::new(),
    })
}

async fn run_ssh2_algos(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let mut stream = timeout(wait, TcpStream::connect(addr)).await.ok()?.ok()?;
    let mut buf = [0u8; 4096];
    let n = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
    if !buf[..n].starts_with(b"SSH-") {
        return None;
    }
    timeout(wait, stream.write_all(b"SSH-2.0-NmapX_0.2\r\n"))
        .await
        .ok()?
        .ok()?;
    let n2 = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
    if n2 < 22 {
        return None;
    }
    // Parse SSH_MSG_KEXINIT (packet_len[4], pad_len[1], msg_code=20[1], cookie[16], name-lists...)
    let pkt = &buf[..n2];
    if pkt[5] != 20 {
        return None;
    }
    let mut off = 22usize;
    let labels = [
        "kex_algorithms",
        "server_host_key_algorithms",
        "encryption_algorithms",
        "encryption_algorithms_s2c",
        "mac_algorithms",
    ];
    let mut lines = Vec::new();
    for (idx, label) in labels.iter().enumerate() {
        if off + 4 > pkt.len() {
            break;
        }
        let len = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]) as usize;
        off += 4;
        if off + len > pkt.len() {
            break;
        }
        let list = String::from_utf8_lossy(&pkt[off..off + len]).to_string();
        off += len;
        if idx != 2 {
            // Skip c2s duplicate label, show kex, hostkey, s2c encryption, mac
            lines.push(format!("{label}: {list}"));
        }
    }
    if lines.is_empty() {
        return None;
    }
    Some(ScriptResult {
        id: "ssh2-enum-algos".into(),
        output: lines.join("\n"),
        fields: BTreeMap::new(),
    })
}

async fn run_ftp_anon(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let mut stream = timeout(wait, TcpStream::connect(addr)).await.ok()?.ok()?;
    let mut buf = [0u8; 1024];
    let _ = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
    timeout(wait, stream.write_all(b"USER anonymous\r\n"))
        .await
        .ok()?
        .ok()?;
    let n = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    if resp.starts_with("230") {
        return Some(ScriptResult {
            id: "ftp-anon".into(),
            output: "Anonymous FTP login allowed (FTP code 230)".into(),
            fields: BTreeMap::new(),
        });
    }
    if resp.starts_with("331") {
        timeout(wait, stream.write_all(b"PASS anonymous@nmapx\r\n"))
            .await
            .ok()?
            .ok()?;
        let n2 = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
        let resp2 = String::from_utf8_lossy(&buf[..n2]);
        if resp2.starts_with("230") {
            return Some(ScriptResult {
                id: "ftp-anon".into(),
                output: "Anonymous FTP login allowed (FTP code 230)".into(),
                fields: BTreeMap::new(),
            });
        }
    }
    None
}

async fn run_smtp_commands(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let mut stream = timeout(wait, TcpStream::connect(addr)).await.ok()?.ok()?;
    let mut buf = [0u8; 2048];
    let _ = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
    timeout(wait, stream.write_all(b"EHLO nmapx.local\r\n"))
        .await
        .ok()?
        .ok()?;
    let n = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
    let resp = String::from_utf8_lossy(&buf[..n]).trim().to_string();
    if resp.is_empty() {
        return None;
    }
    Some(ScriptResult {
        id: "smtp-commands".into(),
        output: resp,
        fields: BTreeMap::new(),
    })
}

async fn run_dns_recursion(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let resp =
        dns::query_dns_udp(addr, "example.com", DnsQType::A, DnsClass::In, true, wait).await?;
    let msg = if resp.ra {
        "Recursion appears to be enabled (RA=1)"
    } else {
        "Recursion disabled (RA=0)"
    };
    Some(ScriptResult {
        id: "dns-recursion".into(),
        output: msg.into(),
        fields: BTreeMap::new(),
    })
}

async fn run_dns_nsid(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let resp = dns::query_dns_udp(
        addr,
        "version.bind",
        DnsQType::Txt,
        DnsClass::Ch,
        false,
        wait,
    )
    .await?;
    for ans in resp.answers {
        if let DnsAnswer::Txt(txt) = ans {
            if !txt.is_empty() {
                return Some(ScriptResult {
                    id: "dns-nsid".into(),
                    output: format!("version.bind: {txt}"),
                    fields: BTreeMap::new(),
                });
            }
        }
    }
    None
}

async fn run_mysql_info(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let data = grab_tcp_banner(addr, None, wait).await?;
    if data.len() < 12 || data[3] != 0x00 || data[4] != 0x0a {
        return None;
    }
    let nul_pos = data[5..].iter().position(|&b| b == 0)?;
    let ver = String::from_utf8_lossy(&data[5..5 + nul_pos]).to_string();
    let after_ver = 5 + nul_pos + 1;
    let thread_id = if after_ver + 4 <= data.len() {
        u32::from_le_bytes([
            data[after_ver],
            data[after_ver + 1],
            data[after_ver + 2],
            data[after_ver + 3],
        ])
    } else {
        0
    };
    Some(ScriptResult {
        id: "mysql-info".into(),
        output: format!("Protocol: 10\nVersion: {ver}\nThread ID: {thread_id}"),
        fields: BTreeMap::new(),
    })
}

async fn run_redis_info(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let data = grab_tcp_banner(addr, Some(b"INFO server\r\n"), wait).await?;
    let text = String::from_utf8_lossy(&data);
    if text.contains("redis_version:") {
        let interesting: Vec<String> = text
            .lines()
            .filter(|l| {
                l.starts_with("redis_version:")
                    || l.starts_with("os:")
                    || l.starts_with("arch_bits:")
                    || l.starts_with("tcp_port:")
            })
            .map(str::to_string)
            .collect();
        return Some(ScriptResult {
            id: "redis-info".into(),
            output: interesting.join("\n"),
            fields: BTreeMap::new(),
        });
    }
    if text.starts_with("-NOAUTH") {
        return Some(ScriptResult {
            id: "redis-info".into(),
            output: "Authentication required (-NOAUTH)".into(),
            fields: BTreeMap::new(),
        });
    }
    None
}

async fn run_ntp_info(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let bind = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(addr).await.ok()?;
    let mut req = [0u8; 48];
    req[0] = 0x23;
    sock.send(&req).await.ok()?;
    let mut buf = [0u8; 256];
    let n = timeout(wait, sock.recv(&mut buf)).await.ok()?.ok()?;
    if n < 48 {
        return None;
    }
    let version = (buf[0] >> 3) & 0x07;
    let mode = buf[0] & 0x07;
    let stratum = buf[1];
    let ref_id = sanitize_printable(&buf[12..16], 4);
    Some(ScriptResult {
        id: "ntp-info".into(),
        output: format!("version: {version}\nmode: {mode}\nstratum: {stratum}\nrefid: {ref_id}"),
        fields: BTreeMap::new(),
    })
}

async fn run_snmp_info(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let bind = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(addr).await.ok()?;
    let req = crate::scanner::udp_payload_for_port(161, None);
    sock.send(&req).await.ok()?;
    let mut buf = [0u8; 1024];
    let n = timeout(wait, sock.recv(&mut buf)).await.ok()?.ok()?;
    let clean = sanitize_printable(&buf[..n], 160);
    if clean.is_empty() {
        return None;
    }
    Some(ScriptResult {
        id: "snmp-info".into(),
        output: format!("SNMP response: {clean}"),
        fields: BTreeMap::new(),
    })
}

async fn run_rdp_info(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    // TPKT + X.224 Connection Request with RDP Negotiation Request
    let pkt: &[u8] = &[
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    let resp = grab_tcp_banner(addr, Some(pkt), wait).await?;
    if resp.len() >= 11 && resp[0] == 0x03 && resp[5] == 0xd0 {
        return Some(ScriptResult {
            id: "rdp-ntlm-info".into(),
            output: "RDP X.224 Connection Confirm received (CredSSP/TLS supported)".into(),
            fields: BTreeMap::new(),
        });
    }
    None
}

async fn run_upnp_info(addr: SocketAddr, wait: Duration) -> Option<ScriptResult> {
    let bind = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind).await.ok()?;
    sock.connect(addr).await.ok()?;
    let req = crate::scanner::udp_payload_for_port(1900, None);
    sock.send(&req).await.ok()?;
    let mut buf = [0u8; 2048];
    let n = timeout(wait, sock.recv(&mut buf)).await.ok()?.ok()?;
    let text = String::from_utf8_lossy(&buf[..n]).trim().to_string();
    if text.is_empty() {
        return None;
    }
    Some(ScriptResult {
        id: "upnp-info".into(),
        output: text,
        fields: BTreeMap::new(),
    })
}

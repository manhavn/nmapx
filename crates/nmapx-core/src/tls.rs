use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone, Default)]
pub struct TlsCertInfo {
    pub version_negotiated: String,
    pub cipher_suite: Option<String>,
    pub subject: String,
    pub issuer: String,
    pub common_name: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub sans: Vec<String>,
    pub sha256_fingerprint: String,
    pub sig_alg: Option<String>,
    pub is_self_signed: bool,
}

pub fn build_client_hello(sni: Option<&str>, max_tls13: bool) -> Vec<u8> {
    let mut extensions = Vec::new();

    // SNI extension (0x0000)
    if let Some(host) = sni {
        if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
            let hbytes = host.as_bytes();
            let list_len = 3 + hbytes.len();
            let ext_len = 2 + list_len;
            extensions.extend_from_slice(&0x0000u16.to_be_bytes());
            extensions.extend_from_slice(&(ext_len as u16).to_be_bytes());
            extensions.extend_from_slice(&(list_len as u16).to_be_bytes());
            extensions.push(0x00); // host_name
            extensions.extend_from_slice(&(hbytes.len() as u16).to_be_bytes());
            extensions.extend_from_slice(hbytes);
        }
    }

    // supported_groups (0x000a)
    extensions.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
    ]);

    // ec_point_formats (0x000b)
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // signature_algorithms (0x000d)
    extensions.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x04,
        0x01,
    ]);

    if max_tls13 {
        // supported_versions (0x002b): TLS 1.3 + TLS 1.2
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    }

    let cipher_suites: &[u16] = &[
        0x1301, 0x1302, 0x1303, // TLS 1.3
        0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, // ECDHE
        0x009e, 0x009f, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a, // RSA/DHE
    ];

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // ClientHello legacy_version TLS 1.2
                                           // 32 bytes random
    body.extend_from_slice(&[0x4E; 32]);
    body.push(0x00); // session_id len
    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for cs in cipher_suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.push(0x01); // compression methods len
    body.push(0x00); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01); // ClientHello
    let b_len = body.len();
    handshake.push(((b_len >> 16) & 0xff) as u8);
    handshake.push(((b_len >> 8) & 0xff) as u8);
    handshake.push((b_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer for max compatibility
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

pub async fn probe_tls(addr: SocketAddr, sni: Option<&str>, wait: Duration) -> Option<TlsCertInfo> {
    let mut stream = timeout(wait, TcpStream::connect(addr)).await.ok()?.ok()?;
    // First try TLS 1.2 (which returns clear ServerHello + Certificate without encrypted TLS 1.3 certs)
    let hello = build_client_hello(sni, false);
    timeout(wait, stream.write_all(&hello)).await.ok()?.ok()?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait;
    while tokio::time::Instant::now() < deadline && raw.len() < 32768 {
        match timeout(Duration::from_millis(350), stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() >= 1024 && has_server_hello_done(&raw) {
                    break;
                }
            }
            _ => break,
        }
    }

    if raw.is_empty() {
        return None;
    }

    parse_tls_records(&raw)
}

pub async fn probe_tls_versions(
    addr: SocketAddr,
    sni: Option<&str>,
    wait: Duration,
) -> Vec<String> {
    let mut supported = Vec::new();
    // Probe TLS 1.3 support via supported_versions extension
    if let Some(ver) = probe_single_version(addr, sni, &[0x03, 0x04], wait).await {
        supported.push(ver);
    }
    for (label, bytes) in [
        ("TLSv1.2", [0x03, 0x03]),
        ("TLSv1.1", [0x03, 0x02]),
        ("TLSv1.0", [0x03, 0x01]),
    ] {
        if let Ok(Ok(mut stream)) = timeout(wait, TcpStream::connect(addr)).await {
            let mut pkt = build_client_hello(sni, false);
            // Adjust ClientHello version bytes at offset 9..11
            if pkt.len() > 11 {
                pkt[9] = bytes[0];
                pkt[10] = bytes[1];
            }
            if timeout(wait, stream.write_all(&pkt)).await.is_ok() {
                let mut buf = [0u8; 256];
                if let Ok(Ok(n)) = timeout(wait, stream.read(&mut buf)).await {
                    if n >= 11 && buf[0] == 0x16 && buf[5] == 0x02 {
                        let srv_ver = [buf[9], buf[10]];
                        if srv_ver == bytes {
                            supported.push(label.to_string());
                        }
                    }
                }
            }
        }
    }
    supported
}

async fn probe_single_version(
    addr: SocketAddr,
    sni: Option<&str>,
    _ver: &[u8; 2],
    wait: Duration,
) -> Option<String> {
    let mut stream = timeout(wait, TcpStream::connect(addr)).await.ok()?.ok()?;
    let pkt = build_client_hello(sni, true);
    timeout(wait, stream.write_all(&pkt)).await.ok()?.ok()?;
    let mut buf = [0u8; 1024];
    let n = timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
    if n >= 11 && buf[0] == 0x16 && buf[5] == 0x02 {
        // Check if ServerHello contains supported_versions 0x0304
        if buf[..n]
            .windows(6)
            .any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
        {
            return Some("TLSv1.3".into());
        }
    }
    None
}

fn has_server_hello_done(raw: &[u8]) -> bool {
    // Check for ServerHelloDone handshake marker (0x0e 0x00 0x00 0x00)
    raw.windows(4).any(|w| w == [0x0e, 0x00, 0x00, 0x00])
}

fn parse_tls_records(raw: &[u8]) -> Option<TlsCertInfo> {
    let mut pos = 0usize;
    let mut handshake_bytes = Vec::new();
    while pos + 5 <= raw.len() {
        let content_type = raw[pos];
        let rec_len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        if pos + rec_len > raw.len() {
            break;
        }
        if content_type == 0x16 {
            handshake_bytes.extend_from_slice(&raw[pos..pos + rec_len]);
        }
        pos += rec_len;
    }
    if handshake_bytes.is_empty() {
        return None;
    }

    let mut info = TlsCertInfo::default();
    let mut hp = 0usize;
    let mut got_server_hello = false;

    while hp + 4 <= handshake_bytes.len() {
        let hs_type = handshake_bytes[hp];
        let hs_len = ((handshake_bytes[hp + 1] as usize) << 16)
            | ((handshake_bytes[hp + 2] as usize) << 8)
            | (handshake_bytes[hp + 3] as usize);
        hp += 4;
        if hp + hs_len > handshake_bytes.len() {
            break;
        }
        let body = &handshake_bytes[hp..hp + hs_len];
        hp += hs_len;

        if hs_type == 0x02 && body.len() >= 38 {
            got_server_hello = true;
            info.version_negotiated = match [body[0], body[1]] {
                [0x03, 0x01] => "TLSv1.0".into(),
                [0x03, 0x02] => "TLSv1.1".into(),
                [0x03, 0x03] => "TLSv1.2".into(),
                [0x03, 0x04] => "TLSv1.3".into(),
                _ => format!("0x{:02x}{:02x}", body[0], body[1]),
            };
            let sess_len = body[34] as usize;
            let cs_off = 35 + sess_len;
            if cs_off + 2 <= body.len() {
                let cs = u16::from_be_bytes([body[cs_off], body[cs_off + 1]]);
                info.cipher_suite = Some(cipher_suite_name(cs));
            }
        } else if hs_type == 0x0b && body.len() >= 6 {
            // Certificate message: 3-byte total certs len, then 3-byte first cert len
            let first_len =
                ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | (body[5] as usize);
            if 6 + first_len <= body.len() {
                let cert_der = &body[6..6 + first_len];
                parse_x509_der(cert_der, &mut info);
            }
        }
    }

    if got_server_hello {
        Some(info)
    } else {
        None
    }
}

fn cipher_suite_name(cs: u16) -> String {
    match cs {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".into(),
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into(),
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256".into(),
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384".into(),
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA".into(),
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA".into(),
        _ => format!("0x{cs:04x}"),
    }
}

#[derive(Debug, Clone)]
struct DerNode<'a> {
    tag: u8,
    content: &'a [u8],
    next_offset: usize,
}

fn read_der_tlv(data: &[u8], offset: usize) -> Option<DerNode<'_>> {
    if offset >= data.len() {
        return None;
    }
    let tag = data[offset];
    if offset + 1 >= data.len() {
        return None;
    }
    let len_byte = data[offset + 1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || offset + 2 + num_bytes > data.len() {
            return None;
        }
        let mut l = 0usize;
        for i in 0..num_bytes {
            l = (l << 8) | (data[offset + 2 + i] as usize);
        }
        (l, 2 + num_bytes)
    };
    let start = offset + hdr_len;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some(DerNode {
        tag,
        content: &data[start..end],
        next_offset: end,
    })
}

fn der_children(content: &[u8]) -> Vec<DerNode<'_>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < content.len() {
        if let Some(node) = read_der_tlv(content, pos) {
            pos = node.next_offset;
            out.push(node);
        } else {
            break;
        }
    }
    out
}

pub fn parse_x509_der(der: &[u8], info: &mut TlsCertInfo) {
    let digest = Sha256::digest(der);
    info.sha256_fingerprint = digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    let Some(cert_seq) = read_der_tlv(der, 0) else {
        return;
    };
    let top_children = der_children(cert_seq.content);
    if top_children.is_empty() {
        return;
    }

    // TBSCertificate
    let tbs = &top_children[0];
    if let Some(sig_seq) = top_children.get(1) {
        let sig_children = der_children(sig_seq.content);
        if let Some(oid_node) = sig_children.first() {
            info.sig_alg = Some(oid_name(oid_node.content));
        }
    }

    let tbs_fields = der_children(tbs.content);
    let mut idx = 0;
    // Optional explicit [0] version
    if tbs_fields.first().is_some_and(|n| n.tag == 0xA0) {
        idx += 1;
    }
    // serialNumber (idx), signature (idx+1), issuer (idx+2), validity (idx+3), subject (idx+4)
    if let Some(issuer_node) = tbs_fields.get(idx + 2) {
        let (dn, _) = parse_x509_name(issuer_node.content);
        info.issuer = dn;
    }
    if let Some(validity_node) = tbs_fields.get(idx + 3) {
        let times = der_children(validity_node.content);
        if let Some(nb) = times.first() {
            info.not_before = parse_asn1_time(nb.tag, nb.content);
        }
        if let Some(na) = times.get(1) {
            info.not_after = parse_asn1_time(na.tag, na.content);
        }
    }
    if let Some(subject_node) = tbs_fields.get(idx + 4) {
        let (dn, cn) = parse_x509_name(subject_node.content);
        info.subject = dn;
        info.common_name = cn;
    }
    if !info.subject.is_empty() && info.subject == info.issuer {
        info.is_self_signed = true;
    }

    // Extensions are in explicit [3] (tag 0xA3)
    for field in tbs_fields.iter().skip(idx + 5) {
        if field.tag == 0xA3 {
            if let Some(ext_seq) = read_der_tlv(field.content, 0) {
                for ext in der_children(ext_seq.content) {
                    let parts = der_children(ext.content);
                    if let Some(oid_node) = parts.first() {
                        // OID 2.5.29.17 (SubjectAltName) = 55 1d 11
                        if oid_node.content == [0x55, 0x1d, 0x11] {
                            if let Some(octet) = parts.last() {
                                if let Some(san_seq) = read_der_tlv(octet.content, 0) {
                                    for name_node in der_children(san_seq.content) {
                                        if name_node.tag == 0x82 {
                                            info.sans.push(
                                                String::from_utf8_lossy(name_node.content)
                                                    .to_string(),
                                            );
                                        } else if name_node.tag == 0x87
                                            && name_node.content.len() == 4
                                        {
                                            let c = name_node.content;
                                            info.sans.push(format!(
                                                "{}.{}.{}.{}",
                                                c[0], c[1], c[2], c[3]
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn parse_x509_name(content: &[u8]) -> (String, Option<String>) {
    let mut parts = Vec::new();
    let mut cn = None;
    for rdn in der_children(content) {
        for atv in der_children(rdn.content) {
            let pair = der_children(atv.content);
            if pair.len() >= 2 {
                let key = match pair[0].content {
                    [0x55, 0x04, 0x03] => "CN",
                    [0x55, 0x04, 0x06] => "C",
                    [0x55, 0x04, 0x07] => "L",
                    [0x55, 0x04, 0x08] => "ST",
                    [0x55, 0x04, 0x0a] => "O",
                    [0x55, 0x04, 0x0b] => "OU",
                    _ => continue,
                };
                let val = String::from_utf8_lossy(pair[1].content).to_string();
                if key == "CN" && cn.is_none() {
                    cn = Some(val.clone());
                }
                parts.push(format!("{key}={val}"));
            }
        }
    }
    (parts.join(", "), cn)
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    if tag == 0x17 && s.len() >= 12 {
        // UTCTime YYMMDDHHMMSSZ
        let yy: u16 = s[0..2].parse().ok()?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        return Some(format!(
            "{year:04}-{}-{}T{}:{}:{}Z",
            &s[2..4],
            &s[4..6],
            &s[6..8],
            &s[8..10],
            &s[10..12]
        ));
    }
    if tag == 0x18 && s.len() >= 14 {
        // GeneralizedTime YYYYMMDDHHMMSSZ
        return Some(format!(
            "{}-{}-{}T{}:{}:{}Z",
            &s[0..4],
            &s[4..6],
            &s[6..8],
            &s[8..10],
            &s[10..12],
            &s[12..14]
        ));
    }
    Some(s.to_string())
}

fn oid_name(oid: &[u8]) -> String {
    match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] => "sha256WithRSAEncryption".into(),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] => "sha384WithRSAEncryption".into(),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] => "sha512WithRSAEncryption".into(),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05] => "sha1WithRSAEncryption".into(),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => "ecdsa-with-SHA256".into(),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => "ecdsa-with-SHA384".into(),
        _ => oid
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join("."),
    }
}

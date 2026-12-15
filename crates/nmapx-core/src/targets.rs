use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::net::lookup_host;

const MAX_TARGET_EXPANSION: usize = 65_536;

/// Expands Nmap target expressions:
/// - Single IPv4 / IPv6
/// - IPv4 CIDR (`192.168.1.0/24`)
/// - IPv6 CIDR (`fe80::/126`)
/// - IPv4 octet ranges / lists / wildcards (`192.168.1.1-50`, `10.0.1,2.*`)
/// - Hostnames via DNS lookup
pub async fn expand_targets(
    specs: &[String],
    excludes: &[String],
    ipv4_only: bool,
    ipv6_only: bool,
) -> Result<Vec<(IpAddr, Option<String>)>, String> {
    if ipv4_only && ipv6_only {
        return Err("cannot specify both IPv4-only and IPv6-only".into());
    }

    let mut excluded_ips = BTreeSet::new();
    for ex in excludes {
        let trimmed = ex.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = expand_single_spec(trimmed, false, false).await?;
        for (ip, _) in expanded {
            excluded_ips.insert(ip);
        }
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for spec in specs {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = expand_single_spec(trimmed, ipv4_only, ipv6_only).await?;
        for (ip, host) in expanded {
            if excluded_ips.contains(&ip) {
                continue;
            }
            if seen.insert(ip) {
                out.push((ip, host));
            }
            if out.len() > MAX_TARGET_EXPANSION {
                return Err(format!(
                    "target expansion exceeds {MAX_TARGET_EXPANSION} hosts; narrow the range"
                ));
            }
        }
    }

    if out.is_empty() {
        return Err("no targets remaining after resolution/exclusions".into());
    }
    Ok(out)
}

async fn expand_single_spec(
    spec: &str,
    ipv4_only: bool,
    ipv6_only: bool,
) -> Result<Vec<(IpAddr, Option<String>)>, String> {
    // 1. Direct IP address
    if let Ok(ip) = spec.parse::<IpAddr>() {
        if !matches_ip_family(ip, ipv4_only, ipv6_only) {
            return Err(format!("target {spec} does not match requested IP family"));
        }
        return Ok(vec![(ip, None)]);
    }

    // 2. CIDR notation
    if let Some((addr_str, prefix_str)) = spec.split_once('/') {
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid CIDR prefix in {spec}"))?;
        if let Ok(v4) = addr_str.trim().parse::<Ipv4Addr>() {
            if ipv6_only {
                return Err(format!("IPv4 CIDR {spec} incompatible with -6"));
            }
            if prefix > 32 {
                return Err(format!("invalid IPv4 CIDR prefix /{prefix}"));
            }
            return expand_ipv4_cidr(v4, prefix);
        }
        if let Ok(v6) = addr_str.trim().parse::<Ipv6Addr>() {
            if ipv4_only {
                return Err(format!("IPv6 CIDR {spec} incompatible with -4"));
            }
            if prefix > 128 {
                return Err(format!("invalid IPv6 CIDR prefix /{prefix}"));
            }
            return expand_ipv6_cidr(v6, prefix);
        }
    }

    // 3. IPv4 octet range / list / wildcard (e.g. 192.168.1.1-50 or 10.0.1,2.*)
    if looks_like_ipv4_range(spec) {
        if ipv6_only {
            return Err(format!("IPv4 range {spec} incompatible with -6"));
        }
        return expand_ipv4_octet_ranges(spec);
    }

    // 4. Hostname DNS lookup
    let resolved = lookup_host((spec, 0))
        .await
        .map_err(|e| format!("cannot resolve {spec}: {e}"))?;
    let mut results = Vec::new();
    let mut seen = BTreeSet::new();
    for addr in resolved {
        let ip = addr.ip();
        if matches_ip_family(ip, ipv4_only, ipv6_only) && seen.insert(ip) {
            results.push((ip, Some(spec.to_string())));
        }
    }
    if results.is_empty() {
        return Err(format!(
            "no addresses resolved for {spec} matching IP family"
        ));
    }
    Ok(results)
}

fn matches_ip_family(ip: IpAddr, ipv4_only: bool, ipv6_only: bool) -> bool {
    if ipv4_only {
        ip.is_ipv4()
    } else if ipv6_only {
        ip.is_ipv6()
    } else {
        true
    }
}

fn expand_ipv4_cidr(addr: Ipv4Addr, prefix: u8) -> Result<Vec<(IpAddr, Option<String>)>, String> {
    let host_bits = 32 - prefix;
    if host_bits > 16 {
        return Err(format!(
            "IPv4 CIDR /{prefix} expands to {} hosts (max {MAX_TARGET_EXPANSION})",
            1u64 << host_bits
        ));
    }
    let count = 1u32 << host_bits;
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << host_bits
    };
    let net = u32::from(addr) & mask;
    let mut out = Vec::with_capacity(count as usize);
    for offset in 0..count {
        out.push((IpAddr::V4(Ipv4Addr::from(net | offset)), None));
    }
    Ok(out)
}

fn expand_ipv6_cidr(addr: Ipv6Addr, prefix: u8) -> Result<Vec<(IpAddr, Option<String>)>, String> {
    let host_bits = 128 - prefix;
    if host_bits > 16 {
        return Err(format!(
            "IPv6 CIDR /{prefix} is too large (max {MAX_TARGET_EXPANSION} hosts)"
        ));
    }
    let count = 1u128 << host_bits;
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << host_bits
    };
    let net = u128::from(addr) & mask;
    let mut out = Vec::with_capacity(count as usize);
    for offset in 0..count {
        out.push((IpAddr::V6(Ipv6Addr::from(net | offset)), None));
    }
    Ok(out)
}

fn looks_like_ipv4_range(spec: &str) -> bool {
    let parts: Vec<&str> = spec.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_digit() || c == '-' || c == ',' || c == '*')
    })
}

fn expand_ipv4_octet_ranges(spec: &str) -> Result<Vec<(IpAddr, Option<String>)>, String> {
    let parts: Vec<&str> = spec.split('.').collect();
    if parts.len() != 4 {
        return Err(format!("invalid IPv4 range: {spec}"));
    }
    let o1 = parse_octet_expr(parts[0])?;
    let o2 = parse_octet_expr(parts[1])?;
    let o3 = parse_octet_expr(parts[2])?;
    let o4 = parse_octet_expr(parts[3])?;

    let total = o1.len() * o2.len() * o3.len() * o4.len();
    if total > MAX_TARGET_EXPANSION {
        return Err(format!(
            "IPv4 range {spec} expands to {total} hosts (max {MAX_TARGET_EXPANSION})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    for &a in &o1 {
        for &b in &o2 {
            for &c in &o3 {
                for &d in &o4 {
                    out.push((IpAddr::V4(Ipv4Addr::new(a, b, c, d)), None));
                }
            }
        }
    }
    Ok(out)
}

fn parse_octet_expr(expr: &str) -> Result<Vec<u8>, String> {
    if expr == "*" {
        return Ok((0u8..=255).collect());
    }
    let mut set = BTreeSet::new();
    for seg in expr.split(',') {
        let seg = seg.trim();
        if seg.is_empty() {
            return Err(format!("empty octet segment in {expr}"));
        }
        if seg == "*" {
            set.extend(0u8..=255);
        } else if let Some((a, b)) = seg.split_once('-') {
            let start: u8 = if a.is_empty() {
                0
            } else {
                a.parse().map_err(|_| format!("invalid octet: {a}"))?
            };
            let end: u8 = if b.is_empty() {
                255
            } else {
                b.parse().map_err(|_| format!("invalid octet: {b}"))?
            };
            if start > end {
                return Err(format!("invalid octet range: {seg}"));
            }
            set.extend(start..=end);
        } else {
            let val: u8 = seg.parse().map_err(|_| format!("invalid octet: {seg}"))?;
            set.insert(val);
        }
    }
    Ok(set.into_iter().collect())
}

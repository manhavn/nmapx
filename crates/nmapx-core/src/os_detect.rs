use crate::types::{OsMatch, PortResult, PortState};
use std::collections::BTreeSet;

/// Combines raw TCP TTL/window hints (when available), service banner OS tokens, and open port profiles
/// into ranked `OsMatch` guesses.
pub fn detect_os(
    ports: &[PortResult],
    window_hints: &[u16],
    aggressive_guess: bool,
) -> Vec<OsMatch> {
    let mut matches: Vec<OsMatch> = Vec::new();
    let mut seen_names = BTreeSet::new();

    // 1. Service banner / detected os_type signals (highest precision)
    for p in ports {
        if let Some(svc) = &p.service {
            let combined = format!(
                "{} {} {} {}",
                svc.os_type.as_deref().unwrap_or(""),
                svc.product.as_deref().unwrap_or(""),
                svc.extra_info.as_deref().unwrap_or(""),
                svc.banner.as_deref().unwrap_or("")
            );
            let lower = combined.to_ascii_lowercase();
            if lower.contains("ubuntu") {
                push_unique(
                    &mut matches,
                    &mut seen_names,
                    OsMatch {
                        name: "Ubuntu Linux".into(),
                        family: "Linux".into(),
                        generation: Some("5.x - 6.x".into()),
                        accuracy: 95,
                        cpes: vec!["cpe:/o:canonical:ubuntu_linux".into()],
                        method: "service-banner".into(),
                    },
                );
            } else if lower.contains("debian") {
                push_unique(
                    &mut matches,
                    &mut seen_names,
                    OsMatch {
                        name: "Debian GNU/Linux".into(),
                        family: "Linux".into(),
                        generation: Some("5.x - 6.x".into()),
                        accuracy: 95,
                        cpes: vec!["cpe:/o:debian:debian_linux".into()],
                        method: "service-banner".into(),
                    },
                );
            } else if lower.contains("freebsd") {
                push_unique(
                    &mut matches,
                    &mut seen_names,
                    OsMatch {
                        name: "FreeBSD".into(),
                        family: "FreeBSD".into(),
                        generation: None,
                        accuracy: 94,
                        cpes: vec!["cpe:/o:freebsd:freebsd".into()],
                        method: "service-banner".into(),
                    },
                );
            } else if lower.contains("windows")
                || lower.contains("iis")
                || lower.contains("microsoft")
            {
                push_unique(
                    &mut matches,
                    &mut seen_names,
                    OsMatch {
                        name: "Microsoft Windows".into(),
                        family: "Windows".into(),
                        generation: Some("10 / 11 / Server 2019-2022".into()),
                        accuracy: 92,
                        cpes: vec!["cpe:/o:microsoft:windows".into()],
                        method: "service-banner".into(),
                    },
                );
            } else if lower.contains("dropbear") || lower.contains("openwrt") {
                push_unique(
                    &mut matches,
                    &mut seen_names,
                    OsMatch {
                        name: "Linux (Embedded / OpenWrt)".into(),
                        family: "Linux".into(),
                        generation: Some("4.x - 5.x".into()),
                        accuracy: 90,
                        cpes: vec!["cpe:/o:linux:linux_kernel".into()],
                        method: "service-banner".into(),
                    },
                );
            }
        }
    }

    // 2. Raw TCP TTL + Window fingerprint hints (when raw SYN/ACK ran)
    let ttls: Vec<u8> = ports.iter().filter_map(|p| p.reason_ttl).collect();
    if let Some(&ttl) = ttls.first() {
        let win = window_hints.first().copied().unwrap_or(0);
        if ttl <= 64 {
            let (name, fam, acc) = if win == 65535 {
                ("macOS / FreeBSD (TTL<=64, Win=65535)", "BSD/Darwin", 82)
            } else {
                ("Linux 4.x - 6.x (TTL<=64)", "Linux", 85)
            };
            push_unique(
                &mut matches,
                &mut seen_names,
                OsMatch {
                    name: name.into(),
                    family: fam.into(),
                    generation: None,
                    accuracy: acc,
                    cpes: vec![if fam == "Linux" {
                        "cpe:/o:linux:linux_kernel".into()
                    } else {
                        "cpe:/o:apple:mac_os_x".into()
                    }],
                    method: "tcp-ip-ttl".into(),
                },
            );
        } else if ttl <= 128 {
            push_unique(
                &mut matches,
                &mut seen_names,
                OsMatch {
                    name: "Microsoft Windows (TTL<=128)".into(),
                    family: "Windows".into(),
                    generation: Some("10 / 11 / Server".into()),
                    accuracy: 85,
                    cpes: vec!["cpe:/o:microsoft:windows".into()],
                    method: "tcp-ip-ttl".into(),
                },
            );
        } else {
            push_unique(
                &mut matches,
                &mut seen_names,
                OsMatch {
                    name: "Network Appliance / Cisco IOS / Solaris (TTL<=255)".into(),
                    family: "Embedded/Network".into(),
                    generation: None,
                    accuracy: 78,
                    cpes: vec![],
                    method: "tcp-ip-ttl".into(),
                },
            );
        }
    }

    // 3. Port-profile heuristics (especially helpful on unprivileged platforms like Android)
    let open_ports: BTreeSet<u16> = ports
        .iter()
        .filter(|p| p.state == PortState::Open)
        .map(|p| p.port)
        .collect();

    if open_ports.contains(&3389) || (open_ports.contains(&135) && open_ports.contains(&445)) {
        push_unique(
            &mut matches,
            &mut seen_names,
            OsMatch {
                name: "Microsoft Windows (SMB/RPC/RDP profile)".into(),
                family: "Windows".into(),
                generation: Some("10 / 11 / Server".into()),
                accuracy: 84,
                cpes: vec!["cpe:/o:microsoft:windows".into()],
                method: "port-profile".into(),
            },
        );
    }
    if open_ports.contains(&5555) {
        push_unique(
            &mut matches,
            &mut seen_names,
            OsMatch {
                name: "Android (ADB port 5555)".into(),
                family: "Android".into(),
                generation: None,
                accuracy: 80,
                cpes: vec!["cpe:/o:google:android".into()],
                method: "port-profile".into(),
            },
        );
    }
    if open_ports.contains(&62078) || open_ports.contains(&548) {
        push_unique(
            &mut matches,
            &mut seen_names,
            OsMatch {
                name: "Apple macOS / iOS".into(),
                family: "Apple".into(),
                generation: None,
                accuracy: 82,
                cpes: vec!["cpe:/o:apple:mac_os_x".into()],
                method: "port-profile".into(),
            },
        );
    }
    if matches.is_empty() && aggressive_guess && !open_ports.is_empty() && open_ports.contains(&22)
    {
        push_unique(
            &mut matches,
            &mut seen_names,
            OsMatch {
                name: "Unix / Linux-like (SSH open)".into(),
                family: "Unix".into(),
                generation: None,
                accuracy: 65,
                cpes: vec!["cpe:/o:linux:linux_kernel".into()],
                method: "port-heuristic".into(),
            },
        );
    }

    matches.sort_by(|a, b| b.accuracy.cmp(&a.accuracy));
    matches
}

fn push_unique(out: &mut Vec<OsMatch>, seen: &mut BTreeSet<String>, item: OsMatch) {
    if seen.insert(item.name.clone()) {
        out.push(item);
    }
}

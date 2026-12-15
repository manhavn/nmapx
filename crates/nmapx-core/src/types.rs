use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Ip,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Ip => "ip",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortState {
    #[serde(rename = "open")]
    Open,
    #[serde(rename = "closed")]
    Closed,
    #[serde(rename = "filtered")]
    Filtered,
    #[serde(rename = "unfiltered")]
    Unfiltered,
    #[serde(rename = "open|filtered")]
    OpenFiltered,
    #[serde(rename = "closed|filtered")]
    ClosedFiltered,
}

impl PortState {
    pub fn as_str(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::Unfiltered => "unfiltered",
            PortState::OpenFiltered => "open|filtered",
            PortState::ClosedFiltered => "closed|filtered",
        }
    }

    pub fn is_interesting(self) -> bool {
        matches!(
            self,
            PortState::Open | PortState::OpenFiltered | PortState::Unfiltered
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ScanType {
    TcpConnect,
    TcpSyn,
    Udp,
    TcpNull,
    TcpFin,
    TcpXmas,
    TcpAck,
    TcpWindow,
    TcpMaimon,
    IpProtocol,
    PingOnly,
    ListOnly,
    CustomFlags(u8),
}

impl ScanType {
    pub fn requires_raw_socket(self) -> bool {
        matches!(
            self,
            ScanType::TcpSyn
                | ScanType::TcpNull
                | ScanType::TcpFin
                | ScanType::TcpXmas
                | ScanType::TcpAck
                | ScanType::TcpWindow
                | ScanType::TcpMaimon
                | ScanType::IpProtocol
                | ScanType::CustomFlags(_)
        )
    }

    pub fn flag_label(self) -> &'static str {
        match self {
            ScanType::TcpConnect => "-sT",
            ScanType::TcpSyn => "-sS",
            ScanType::Udp => "-sU",
            ScanType::TcpNull => "-sN",
            ScanType::TcpFin => "-sF",
            ScanType::TcpXmas => "-sX",
            ScanType::TcpAck => "-sA",
            ScanType::TcpWindow => "-sW",
            ScanType::TcpMaimon => "-sM",
            ScanType::IpProtocol => "-sO",
            ScanType::PingOnly => "-sn",
            ScanType::ListOnly => "-sL",
            ScanType::CustomFlags(_) => "--scanflags",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            ScanType::TcpConnect => "TCP Connect (-sT)",
            ScanType::TcpSyn => "TCP SYN Stealth (-sS)",
            ScanType::Udp => "UDP Scan (-sU)",
            ScanType::TcpNull => "TCP NULL (-sN)",
            ScanType::TcpFin => "TCP FIN (-sF)",
            ScanType::TcpXmas => "TCP Xmas (-sX)",
            ScanType::TcpAck => "TCP ACK (-sA)",
            ScanType::TcpWindow => "TCP Window (-sW)",
            ScanType::TcpMaimon => "TCP Maimon (-sM)",
            ScanType::IpProtocol => "IP Protocol (-sO)",
            ScanType::PingOnly => "Ping Scan (-sn)",
            ScanType::ListOnly => "List Scan (-sL)",
            ScanType::CustomFlags(_) => "Custom TCP Flags (--scanflags)",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum TimingTemplate {
    Paranoid = 0,
    Sneaky = 1,
    Polite = 2,
    #[default]
    Normal = 3,
    Aggressive = 4,
    Insane = 5,
}

impl TimingTemplate {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(TimingTemplate::Paranoid),
            1 => Ok(TimingTemplate::Sneaky),
            2 => Ok(TimingTemplate::Polite),
            3 => Ok(TimingTemplate::Normal),
            4 => Ok(TimingTemplate::Aggressive),
            5 => Ok(TimingTemplate::Insane),
            _ => Err(format!("invalid timing template T{v}; expected T0..T5")),
        }
    }

    /// Returns `(concurrency, timeout_ms, scan_delay_ms, max_retries)`.
    pub fn defaults(self) -> (usize, u64, u64, u32) {
        match self {
            TimingTemplate::Paranoid => (1, 5000, 300_000, 3),
            TimingTemplate::Sneaky => (2, 3000, 15_000, 3),
            TimingTemplate::Polite => (16, 2000, 400, 3),
            TimingTemplate::Normal => (256, 1000, 0, 2),
            TimingTemplate::Aggressive => (512, 500, 0, 1),
            TimingTemplate::Insane => (1024, 250, 0, 1),
        }
    }

    pub fn as_flag(self) -> &'static str {
        match self {
            TimingTemplate::Paranoid => "-T0",
            TimingTemplate::Sneaky => "-T1",
            TimingTemplate::Polite => "-T2",
            TimingTemplate::Normal => "-T3",
            TimingTemplate::Aggressive => "-T4",
            TimingTemplate::Insane => "-T5",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum HostDiscoveryMode {
    Skip,
    #[default]
    Default,
    Custom {
        #[serde(default)]
        icmp_echo: bool,
        #[serde(default)]
        icmp_timestamp: bool,
        #[serde(default)]
        icmp_netmask: bool,
        #[serde(default)]
        tcp_syn_ports: Vec<u16>,
        #[serde(default)]
        tcp_ack_ports: Vec<u16>,
        #[serde(default)]
        udp_ports: Vec<u16>,
        #[serde(default)]
        arp: bool,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    #[default]
    Default,
    Never,
    Always,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HostStatus {
    Up,
    Down,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_info: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    pub confidence: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptResult {
    pub id: String,
    pub output: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub ip: IpAddr,
    pub protocol: Protocol,
    pub port: u16,
    pub state: PortState,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_ttl: Option<u8>,
    pub latency_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<ServiceInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<ScriptResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsMatch {
    pub name: String,
    pub family: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    pub accuracy: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpes: Vec<String>,
    pub method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceHop {
    pub ttl: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub ip: IpAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ptr_name: Option<String>,
    pub status: HostStatus,
    pub status_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub ports: Vec<PortResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os_matches: Vec<OsMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traceroute: Vec<TraceHop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_scripts: Vec<ScriptResult>,
    pub extra_closed_ports: usize,
    pub extra_filtered_ports: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanStats {
    pub started_at_unix: u64,
    pub finished_at_unix: u64,
    pub elapsed_secs: f64,
    pub hosts_total: usize,
    pub hosts_up: usize,
    pub hosts_down: usize,
    pub total_probes: usize,
    pub open_ports_total: usize,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scanner: String,
    pub version: String,
    pub args: String,
    pub start_time_str: String,
    pub finish_time_str: String,
    pub hosts: Vec<HostResult>,
    pub stats: ScanStats,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitiesReport {
    pub os: String,
    pub arch: String,
    pub is_privileged: bool,
    pub raw_sockets: bool,
    pub dgram_icmp: bool,
    pub tcp_connect: bool,
    pub udp_scan: bool,
    pub service_detection: bool,
    pub tls_inspection: bool,
    pub script_engine: bool,
    pub os_detection_heuristic: bool,
    pub traceroute: bool,
    pub arp_cache_discovery: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptMeta {
    pub id: String,
    pub categories: Vec<String>,
    pub description: String,
    pub ports_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanConfig {
    pub targets: Vec<String>,
    pub exclude_targets: Vec<String>,
    pub scan_types: Vec<ScanType>,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub ip_protocols: Vec<u8>,
    pub exclude_ports: Vec<u16>,
    pub discovery: HostDiscoveryMode,
    pub dns_mode: DnsMode,
    pub dns_servers: Vec<IpAddr>,
    pub ipv4_only: bool,
    pub ipv6_only: bool,
    pub service_detection: bool,
    pub version_intensity: u8,
    pub os_detection: bool,
    pub osscan_guess: bool,
    pub scripts: Vec<String>,
    pub script_args: BTreeMap<String, String>,
    pub traceroute: bool,
    pub timing: TimingTemplate,
    /// Timeout per probe in milliseconds. `None` uses timing template default.
    pub timeout_ms: Option<u64>,
    /// Legacy/direct timeout field kept as `Duration` when constructing in Rust.
    #[serde(skip)]
    pub timeout: Duration,
    pub host_timeout_ms: Option<u64>,
    pub scan_delay_ms: Option<u64>,
    pub concurrency: Option<usize>,
    pub max_retries: Option<u32>,
    pub min_rate: Option<u32>,
    pub max_rate: Option<u32>,
    pub randomize_hosts: bool,
    pub randomize_ports: bool,
    pub source_port: Option<u16>,
    pub source_ip: Option<IpAddr>,
    pub ttl: Option<u8>,
    pub data_length: Option<usize>,
    pub show_reason: bool,
    pub open_only: bool,
    pub verbosity: u8,
    pub args_display: Option<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            exclude_targets: Vec::new(),
            scan_types: vec![ScanType::TcpConnect],
            tcp_ports: Vec::new(),
            udp_ports: Vec::new(),
            ip_protocols: Vec::new(),
            exclude_ports: Vec::new(),
            discovery: HostDiscoveryMode::Default,
            dns_mode: DnsMode::Default,
            dns_servers: Vec::new(),
            ipv4_only: false,
            ipv6_only: false,
            service_detection: false,
            version_intensity: 7,
            os_detection: false,
            osscan_guess: false,
            scripts: Vec::new(),
            script_args: BTreeMap::new(),
            traceroute: false,
            timing: TimingTemplate::Normal,
            timeout_ms: None,
            timeout: Duration::from_millis(1000),
            host_timeout_ms: None,
            scan_delay_ms: None,
            concurrency: None,
            max_retries: None,
            min_rate: None,
            max_rate: None,
            randomize_hosts: false,
            randomize_ports: true,
            source_port: None,
            source_ip: None,
            ttl: None,
            data_length: None,
            show_reason: false,
            open_only: false,
            verbosity: 0,
            args_display: None,
        }
    }
}

impl ScanConfig {
    pub fn effective_concurrency(&self) -> usize {
        self.concurrency
            .unwrap_or_else(|| self.timing.defaults().0)
            .clamp(1, 4096)
    }

    pub fn effective_timeout(&self) -> Duration {
        if let Some(ms) = self.timeout_ms {
            Duration::from_millis(ms.max(10))
        } else if self.timeout != Duration::from_millis(1000) {
            self.timeout
        } else {
            Duration::from_millis(self.timing.defaults().1)
        }
    }

    pub fn effective_scan_delay(&self) -> Duration {
        Duration::from_millis(
            self.scan_delay_ms
                .unwrap_or_else(|| self.timing.defaults().2),
        )
    }

    pub fn effective_max_retries(&self) -> u32 {
        self.max_retries.unwrap_or_else(|| self.timing.defaults().3)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.targets.is_empty() {
            return Err("targets cannot be empty".into());
        }
        if self.ipv4_only && self.ipv6_only {
            return Err("cannot specify both -4 (IPv4 only) and -6 (IPv6 only)".into());
        }
        if let Some(c) = self.concurrency {
            if c == 0 || c > 4096 {
                return Err("concurrency must be 1..=4096".into());
            }
        }
        if self.effective_timeout().is_zero() {
            return Err("timeout must be positive".into());
        }
        if self.version_intensity > 9 {
            return Err("version-intensity must be 0..=9".into());
        }
        if let Some(0) = self.ttl {
            return Err("ttl must be 1..=255".into());
        }
        if let Some(len) = self.data_length {
            if len > 1400 {
                return Err("data-length must be <= 1400 bytes".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanPhase {
    Initializing,
    Resolving,
    Discovering,
    Scanning,
    ServiceDetection,
    Scripting,
    OsDetection,
    Traceroute,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: ScanPhase,
    pub phase_label: String,
    pub total_hosts: usize,
    pub hosts_done: usize,
    pub total_probes: usize,
    pub completed_probes: usize,
    pub open_ports_found: usize,
    pub percent: f32,
    pub current_target: Option<String>,
    pub elapsed_secs: f64,
}

impl Default for ScanProgress {
    fn default() -> Self {
        Self {
            phase: ScanPhase::Initializing,
            phase_label: "Initializing".into(),
            total_hosts: 0,
            hosts_done: 0,
            total_probes: 0,
            completed_probes: 0,
            open_ports_found: 0,
            percent: 0.0,
            current_target: None,
            elapsed_secs: 0.0,
        }
    }
}

#[derive(Debug)]
pub struct ScanControl {
    cancelled: AtomicBool,
    progress: Mutex<ScanProgress>,
    started: std::time::Instant,
}

impl ScanControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            cancelled: AtomicBool::new(false),
            progress: Mutex::new(ScanProgress::default()),
            started: std::time::Instant::now(),
        })
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut p) = self.progress.lock() {
            p.phase = ScanPhase::Cancelled;
            p.phase_label = "Cancelling scan...".into();
            p.elapsed_secs = self.started.elapsed().as_secs_f64();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn update(&self, f: impl FnOnce(&mut ScanProgress)) {
        if let Ok(mut p) = self.progress.lock() {
            f(&mut p);
            p.elapsed_secs = self.started.elapsed().as_secs_f64();
        }
    }

    pub fn snapshot(&self) -> ScanProgress {
        if let Ok(mut p) = self.progress.lock() {
            p.elapsed_secs = self.started.elapsed().as_secs_f64();
            p.clone()
        } else {
            ScanProgress::default()
        }
    }
}

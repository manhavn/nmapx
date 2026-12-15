use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Formats a Unix timestamp (seconds) as `YYYY-MM-DD HH:MM UTC` without external chrono dependency.
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Parses Nmap duration strings like `500ms`, `2s`, `1m`, `1h`, or bare milliseconds (`1000`).
pub fn parse_duration_str(input: &str) -> Result<Duration, String> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    if let Some(v) = s.strip_suffix("ms") {
        let n: u64 = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration: {input}"))?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(v) = s.strip_suffix('s') {
        if let Ok(n) = v.trim().parse::<u64>() {
            return Ok(Duration::from_secs(n));
        }
        let f: f64 = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration: {input}"))?;
        if f < 0.0 || !f.is_finite() {
            return Err(format!("invalid duration: {input}"));
        }
        return Ok(Duration::from_secs_f64(f));
    }
    if let Some(v) = s.strip_suffix('m') {
        let n: u64 = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration: {input}"))?;
        return Ok(Duration::from_secs(n.saturating_mul(60)));
    }
    if let Some(v) = s.strip_suffix('h') {
        let n: u64 = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration: {input}"))?;
        return Ok(Duration::from_secs(n.saturating_mul(3600)));
    }
    let ms: u64 = s
        .parse()
        .map_err(|_| format!("invalid duration: {input}"))?;
    Ok(Duration::from_millis(ms))
}

/// Lightweight xorshift64* PRNG for port/host shuffling and probe padding.
pub struct SimpleRng {
    state: u64,
}

impl SimpleRng {
    pub fn from_entropy() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        let pid = std::process::id() as u64;
        let mut s = nanos ^ pid.rotate_left(17) ^ 0xA076_1D64_78BD_642F;
        if s == 0 {
            s = 0x517C_C1B7_2722_0A95;
        }
        Self { state: s }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        let len = slice.len();
        if len <= 1 {
            return;
        }
        for i in (1..len).rev() {
            let j = (self.next_u64() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }

    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i < buf.len() {
            let val = self.next_u64().to_le_bytes();
            let take = (buf.len() - i).min(8);
            buf[i..i + take].copy_from_slice(&val[..take]);
            i += take;
        }
    }
}

pub fn sanitize_printable(bytes: &[u8], max_len: usize) -> String {
    let mut out = String::new();
    for &b in bytes.iter().take(max_len) {
        match b {
            b'\r' => {}
            b'\n' | b'\t' => out.push(' '),
            0x20..=0x7e => out.push(b as char),
            _ => out.push('.'),
        }
    }
    out.trim().to_string()
}

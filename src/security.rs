//! Security primitives: CSPRNG tokens, constant-time PIN checks, session store with CSRF tokens,
//! IP brute-force rate limiter, private-LAN filter, and local SVG QR generation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ring::rand::{SecureRandom, SystemRandom};

const MAX_PIN_ATTEMPTS: u32 = 5;
const BLOCK_DURATION: Duration = Duration::from_secs(5 * 60);

pub fn random_hex(bytes_len: usize) -> String {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; bytes_len];
    let _ = rng.fill(&mut buf);
    let mut out = String::with_capacity(bytes_len * 2);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn random_token_128() -> String {
    random_hex(16)
}

pub fn random_pin_6() -> String {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 4];
    let _ = rng.fill(&mut buf);
    let num = u32::from_le_bytes(buf) % 1_000_000;
    format!("{:03}-{:03}", num / 1000, num % 1000)
}

/// Constant-time comparison ignoring `-` and spaces so `482915` matches `482-915`.
pub fn pin_matches(expected: &str, provided: &str) -> bool {
    let a: Vec<u8> = expected.bytes().filter(|&b| b.is_ascii_digit()).collect();
    let b: Vec<u8> = provided.bytes().filter(|&b| b.is_ascii_digit()).collect();
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || mapped.is_private() || mapped.is_link_local();
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub csrf: String,
    pub created_at: Instant,
}

#[derive(Default)]
pub struct AuthState {
    sessions: HashMap<String, SessionInfo>,
    attempts: HashMap<IpAddr, (u32, Option<Instant>)>,
}

impl AuthState {
    pub fn is_blocked(&mut self, ip: IpAddr) -> bool {
        if let Some((_, Some(until))) = self.attempts.get(&ip).copied() {
            if Instant::now() < until {
                return true;
            }
            self.attempts.remove(&ip);
        }
        false
    }

    pub fn record_failure(&mut self, ip: IpAddr) -> u32 {
        let entry = self.attempts.entry(ip).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= MAX_PIN_ATTEMPTS {
            entry.1 = Some(Instant::now() + BLOCK_DURATION);
            0
        } else {
            MAX_PIN_ATTEMPTS - entry.0
        }
    }

    pub fn clear_failures(&mut self, ip: IpAddr) {
        self.attempts.remove(&ip);
    }

    pub fn create_session(&mut self) -> (String, String) {
        let sid = random_hex(16);
        let csrf = random_hex(16);
        self.sessions.insert(sid.clone(), SessionInfo { csrf: csrf.clone(), created_at: Instant::now() });
        (sid, csrf)
    }

    pub fn get_session(&self, sid: &str) -> Option<&SessionInfo> {
        self.sessions.get(sid)
    }

    pub fn revoke_session(&mut self, sid: &str) {
        self.sessions.remove(sid);
    }

    pub fn revoke_all(&mut self) {
        self.sessions.clear();
    }

    #[allow(dead_code)]
    pub fn prune_old(&mut self, max_age: Duration) {
        let now = Instant::now();
        self.sessions.retain(|_, v| now.duration_since(v.created_at) < max_age);
    }
}

pub fn make_qr_svg(data: &str) -> String {
    use qrcode::{QrCode, render::svg};
    match QrCode::new(data.as_bytes()) {
        Ok(code) => code
            .render::<svg::Color<'_>>()
            .min_dimensions(180, 180)
            .quiet_zone(true)
            .dark_color(svg::Color("#111111"))
            .light_color(svg::Color("#ffffff"))
            .build(),
        Err(_) => String::new(),
    }
}

/// Detects the primary non-loopback IPv4 LAN address without sending any external packets.
pub fn local_lan_ip() -> String {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.168.1.1:80").is_ok()
        && let Ok(addr) = sock.local_addr()
        && let IpAddr::V4(v4) = addr.ip()
        && !v4.is_loopback()
        && !v4.is_unspecified()
    {
        return v4.to_string();
    }
    "127.0.0.1".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_compare_ignores_dash_and_spaces() {
        assert!(pin_matches("482-915", "482915"));
        assert!(pin_matches("482-915", " 482-915 "));
        assert!(!pin_matches("482-915", "482-916"));
    }

    #[test]
    fn rate_limiter_blocks_after_five_failures() {
        let mut auth = AuthState::default();
        let ip: IpAddr = "192.168.1.25".parse().unwrap();
        for i in 1..5 {
            assert_eq!(auth.record_failure(ip), 5 - i);
            assert!(!auth.is_blocked(ip));
        }
        assert_eq!(auth.record_failure(ip), 0);
        assert!(auth.is_blocked(ip));
    }

    #[test]
    fn private_lan_filter_allows_local_and_rejects_public() {
        assert!(is_private_lan_ip("192.168.1.10".parse().unwrap()));
        assert!(is_private_lan_ip("10.0.0.5".parse().unwrap()));
        assert!(is_private_lan_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_private_lan_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_private_lan_ip("1.1.1.1".parse().unwrap()));
    }
}

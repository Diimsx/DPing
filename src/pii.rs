use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Sensitive local machine/network identifiers scrubbed before leaving the user's PC.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PiiContext {
    pub local_username: String,
    pub hostname: String,
    pub local_macs: Vec<String>,
    pub bssids: Vec<String>,
    pub ssids: Vec<String>,
}

/// Hop telemetry entry inside a diagnostic bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticHop {
    pub ttl: u8,
    pub addr: String,
    pub rtt_ms: Option<f32>,
    pub lost: bool,
}

/// Process bandwidth & action summary inside a diagnostic bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticProcess {
    pub name: String,
    pub exe_path: Option<String>,
    pub tx_bytes_per_sec: u64,
    pub rx_bytes_per_sec: u64,
    pub action_taken: Option<String>,
}

/// Unscrubbed local diagnostic context collected during a session.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct RawDiagnosticContext {
    pub game_name: String,
    pub game_exe_path: Option<String>,
    pub traffic_direction: String,
    pub adapter_summary: String,
    pub diagnosis_summary: String,
    pub hops: Vec<DiagnosticHop>,
    pub processes: Vec<DiagnosticProcess>,
    pub raw_logs: Vec<String>,
}

/// Privacy-scrubbed diagnostic bundle safe for clipboard export, AI consultation, and opt-in admin reports.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SanitizedBundle {
    pub game_name: String,
    pub game_exe_basename: Option<String>,
    pub game_exe_path_masked: Option<String>,
    pub traffic_direction: String,
    pub adapter_summary: String,
    pub diagnosis_summary: String,
    pub hops: Vec<DiagnosticHop>,
    pub processes: Vec<DiagnosticProcess>,
    pub sanitized_logs: Vec<String>,
}

/// Opt-in admin ticket for unknown recurring latency issues.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnknownIssueTicket {
    pub app_version: String,
    pub issue_signature: String,
    pub created_at_epoch_s: u64,
    pub bundle: SanitizedBundle,
    pub ai_summary: Option<String>,
}

fn exe_basename(path: &str) -> &str {
    path.trim().rsplit(['\\', '/']).next().unwrap_or(path).trim()
}

fn replace_case_insensitive(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return text.to_string();
    }
    let text_lower = text.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    // Guard against non-ASCII byte-length drift during lowercase folding.
    if text_lower.len() != text.len() || needle_lower.len() != needle.len() {
        return text.replace(needle, replacement);
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(rel) = text_lower[cursor..].find(&needle_lower) {
        let start = cursor + rel;
        let end = start + needle_lower.len();
        out.push_str(&text[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

fn scrub_users_path_prefixes(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        let rest_lower = text[i..].to_ascii_lowercase();
        let prefix_len = if rest_lower.starts_with("\\\\users\\\\") {
            Some(9)
        } else if rest_lower.starts_with("\\users\\\\") {
            Some(8)
        } else if rest_lower.starts_with("\\users\\") || rest_lower.starts_with("/users/") {
            Some(7)
        } else {
            None
        };

        if let Some(plen) = prefix_len {
            out.push_str(&text[i..i + plen]);
            i += plen;
            let seg_start = i;

            // If a closing path separator appears before a line break, quote, or new path/URI delimiter,
            // treat the entire directory segment (including spaces in multi-word usernames) as the username.
            let mut look = i;
            let mut closing_sep = None;
            while look < bytes.len() {
                let b = bytes[look];
                if b == b'\\' || b == b'/' {
                    closing_sep = Some(look);
                    break;
                }
                if matches!(
                    b,
                    b'\r' | b'\n' | b'"' | b'\'' | b':' | b';' | b',' | b'=' | b'(' | b')' | b'[' | b']'
                ) {
                    break;
                }
                look += 1;
            }

            if let Some(sep_idx) = closing_sep {
                i = sep_idx;
            } else {
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b'\\' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\''
                    )
                {
                    i += 1;
                }
            }

            if i > seg_start {
                out.push_str("<USER>");
            }
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_mac_patterns(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 17 <= bytes.len() {
            let slice = &bytes[i..i + 17];
            let sep = slice[2];
            let valid_sep = sep == b':' || sep == b'-';
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_hexdigit();
            let next_ok = i + 17 == bytes.len() || !bytes[i + 17].is_ascii_hexdigit();

            if valid_sep && prev_ok && next_ok {
                let is_mac = (0..6).all(|g| {
                    let off = g * 3;
                    slice[off].is_ascii_hexdigit()
                        && slice[off + 1].is_ascii_hexdigit()
                        && (g == 5 || slice[off + 2] == sep)
                });
                if is_mac {
                    out.push_str("<MAC_REDACTED>");
                    i += 17;
                    continue;
                }
            }
        }

        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_safe_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified() || is_cgnat
}

fn scrub_public_ipv4(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_digit() && bytes[i - 1] != b'.');
        if prev_ok && bytes[i].is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            // Trim trailing sentence/punctuation dots (e.g. "203.0.113.45.")
            while j > i && bytes[j - 1] == b'.' {
                j -= 1;
            }
            let dot_count = bytes[i..j].iter().filter(|&&b| b == b'.').count();
            let next_ok = j == bytes.len() || !bytes[j].is_ascii_digit();
            if dot_count == 3 && next_ok {
                if let Ok(ip) = Ipv4Addr::from_str(&text[i..j]) {
                    if is_safe_ipv4(ip) {
                        out.push_str(&text[i..j]);
                    } else {
                        let o = ip.octets();
                        out.push_str(&format!("{}.{}.x.x", o[0], o[1]));
                    }
                    i = j;
                    continue;
                }
            }
        }

        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_non_loopback_ipv6(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < bytes.len() {
        let prev_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
        let can_start = !prev_alnum && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':');
        if can_start {
            let mut j = i;
            let mut colon_count = 0usize;
            while j < bytes.len()
                && (bytes[j].is_ascii_hexdigit() || bytes[j] == b':' || bytes[j] == b'.')
            {
                if bytes[j] == b':' {
                    colon_count += 1;
                }
                j += 1;
            }
            // Trim trailing '.' or single ':' that may be punctuation
            while j > i && bytes[j - 1] == b'.' {
                j -= 1;
            }
            if j > i + 1 && bytes[j - 1] == b':' && bytes[j - 2] != b':' {
                j -= 1;
                colon_count = colon_count.saturating_sub(1);
            }

            // Optional %zone_id suffix (e.g. fe80::1%12)
            let mut end_with_zone = j;
            if j < bytes.len() && bytes[j] == b'%' {
                let mut z = j + 1;
                while z < bytes.len()
                    && (bytes[z].is_ascii_alphanumeric() || bytes[z] == b'_' || bytes[z] == b'-')
                {
                    z += 1;
                }
                if z > j + 1 {
                    end_with_zone = z;
                }
            }

            let next_ok =
                end_with_zone == bytes.len() || !bytes[end_with_zone].is_ascii_alphanumeric();
            if colon_count >= 2 && next_ok {
                if let Ok(ip) = Ipv6Addr::from_str(&text[i..j]) {
                    if ip.is_loopback() && end_with_zone == j {
                        out.push_str(&text[i..j]);
                    } else {
                        out.push_str("<IPv6_REDACTED>");
                    }
                    i = end_with_zone;
                    continue;
                }

                // Fallback for unbracketed IPv6:port (e.g. 2001:db8::1:27015)
                if end_with_zone == j && colon_count >= 3 {
                    if let Some(rel_colon) = text[i..j].rfind(':') {
                        let last_colon = i + rel_colon;
                        let port_slice = &bytes[last_colon + 1..j];
                        if last_colon > i + 1
                            && bytes[last_colon - 1] != b':'
                            && !port_slice.is_empty()
                            && port_slice.len() <= 5
                            && port_slice.iter().all(|b| b.is_ascii_digit())
                        {
                            if let Ok(ip) = Ipv6Addr::from_str(&text[i..last_colon]) {
                                if ip.is_loopback() {
                                    out.push_str(&text[i..last_colon]);
                                } else {
                                    out.push_str("<IPv6_REDACTED>");
                                }
                                i = last_colon;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Scrubs all PII patterns and explicit tokens from an arbitrary string.
pub fn scrub_text(input: &str, pii: &PiiContext) -> String {
    let mut result = input.to_string();

    // Collect explicit tokens longest-first to avoid partial replacements leaving PII fragments.
    let mut exact_tokens: Vec<(&str, &str)> = Vec::new();
    if pii.local_username.len() >= 2 {
        exact_tokens.push((pii.local_username.as_str(), "<USER>"));
    }
    if pii.hostname.len() >= 2 {
        exact_tokens.push((pii.hostname.as_str(), "<HOST>"));
    }
    for ssid in &pii.ssids {
        if ssid.len() >= 2 {
            exact_tokens.push((ssid.as_str(), "<SSID>"));
        }
    }
    for mac in &pii.local_macs {
        if mac.len() >= 6 {
            exact_tokens.push((mac.as_str(), "<MAC_REDACTED>"));
        }
    }
    for bssid in &pii.bssids {
        if bssid.len() >= 6 {
            exact_tokens.push((bssid.as_str(), "<BSSID_REDACTED>"));
        }
    }
    exact_tokens.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

    for (needle, replacement) in exact_tokens {
        result = replace_case_insensitive(&result, needle, replacement);
    }

    result = scrub_users_path_prefixes(&result);
    result = scrub_mac_patterns(&result);
    result = scrub_non_loopback_ipv6(&result);
    result = scrub_public_ipv4(&result);
    result
}

/// Converts a raw local diagnostic snapshot into a privacy-safe `SanitizedBundle`.
pub fn sanitize_diagnostic_bundle(
    raw: &RawDiagnosticContext,
    pii: &PiiContext,
) -> SanitizedBundle {
    SanitizedBundle {
        game_name: scrub_text(&raw.game_name, pii),
        game_exe_basename: raw
            .game_exe_path
            .as_deref()
            .map(exe_basename)
            .map(|base| scrub_text(base, pii)),
        game_exe_path_masked: raw
            .game_exe_path
            .as_deref()
            .map(|path| scrub_text(path, pii)),
        traffic_direction: scrub_text(&raw.traffic_direction, pii),
        adapter_summary: scrub_text(&raw.adapter_summary, pii),
        diagnosis_summary: scrub_text(&raw.diagnosis_summary, pii),
        hops: raw
            .hops
            .iter()
            .map(|hop| DiagnosticHop {
                ttl: hop.ttl,
                addr: scrub_text(&hop.addr, pii),
                rtt_ms: hop.rtt_ms,
                lost: hop.lost,
            })
            .collect(),
        processes: raw
            .processes
            .iter()
            .map(|proc_item| DiagnosticProcess {
                name: scrub_text(exe_basename(&proc_item.name), pii),
                exe_path: proc_item
                    .exe_path
                    .as_deref()
                    .map(|path| scrub_text(path, pii)),
                tx_bytes_per_sec: proc_item.tx_bytes_per_sec,
                rx_bytes_per_sec: proc_item.rx_bytes_per_sec,
                action_taken: proc_item
                    .action_taken
                    .as_deref()
                    .map(|act| scrub_text(act, pii)),
            })
            .collect(),
        sanitized_logs: raw
            .raw_logs
            .iter()
            .map(|line| scrub_text(line, pii))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pii_scrubbing_masks_ipv6_bssid_hostname_and_custom_exe_user_path() {
        let pii = PiiContext {
            local_username: "BudiSantoso".to_string(),
            hostname: "DESKTOP-GAMING99".to_string(),
            local_macs: vec!["AA:BB:CC:11:22:33".to_string()],
            bssids: vec!["00:11:22:33:44:55".to_string()],
            ssids: vec!["RumahBudi_5G".to_string()],
        };

        let raw = RawDiagnosticContext {
            game_name: "MyGame".to_string(),
            game_exe_path: Some(r"C:\Users\BudiSantoso\Games\MyGame.exe".to_string()),
            traffic_direction: "203.0.113.45:7000 (UDP) via DESKTOP-GAMING99".to_string(),
            adapter_summary: "Wi-Fi SSID RumahBudi_5G BSSID 00:11:22:33:44:55 MAC aa:bb:cc:11:22:33 IPv6 2001:db8:85a3::8a2e:370:7334".to_string(),
            diagnosis_summary: "Host desktop-gaming99 user budisantoso path C:\\Users\\BudiSantoso\\AppData".to_string(),
            hops: vec![
                DiagnosticHop {
                    ttl: 0,
                    addr: "127.0.0.1".to_string(),
                    rtt_ms: Some(0.2),
                    lost: false,
                },
                DiagnosticHop {
                    ttl: 1,
                    addr: "192.168.1.1".to_string(),
                    rtt_ms: Some(1.4),
                    lost: false,
                },
                DiagnosticHop {
                    ttl: 3,
                    addr: "203.0.113.45".to_string(),
                    rtt_ms: Some(25.0),
                    lost: false,
                },
                DiagnosticHop {
                    ttl: 4,
                    addr: "2001:db8:85a3::8a2e:370:7334".to_string(),
                    rtt_ms: Some(28.0),
                    lost: false,
                },
            ],
            processes: vec![
                DiagnosticProcess {
                    name: "MyGame.exe".to_string(),
                    exe_path: Some(r"C:\Users\BudiSantoso\Games\MyGame.exe".to_string()),
                    tx_bytes_per_sec: 45_000,
                    rx_bytes_per_sec: 120_000,
                    action_taken: None,
                },
                DiagnosticProcess {
                    name: "Chrome.exe".to_string(),
                    exe_path: Some(r"C:\Program Files\Google\Chrome\Application\Chrome.exe".to_string()),
                    tx_bytes_per_sec: 1_500_000,
                    rx_bytes_per_sec: 2_000_000,
                    action_taken: Some("Throttle".to_string()),
                },
            ],
            raw_logs: vec![
                "Connected to SSID=RumahBudi_5G bssid=00:11:22:33:44:55 from 203.0.113.45".to_string(),
            ],
        };

        let bundle = sanitize_diagnostic_bundle(&raw, &pii);
        let serialized = serde_json::to_string(&bundle).expect("serialize SanitizedBundle");
        let serialized_lower = serialized.to_ascii_lowercase();

        for forbidden in [
            "budisantoso",
            "203.0.113.45",
            "2001:db8:85a3::8a2e:370:7334",
            "aa:bb:cc:11:22:33",
            "00:11:22:33:44:55",
            "desktop-gaming99",
            "rumahbudi_5g",
        ] {
            assert!(
                !serialized_lower.contains(forbidden),
                "leaked PII substring '{forbidden}' in: {serialized}"
            );
        }

        // Loopback, RFC1918 local hop, hop indices, and process basenames must remain preserved
        assert_eq!(bundle.hops[0].ttl, 0);
        assert_eq!(bundle.hops[0].addr, "127.0.0.1");
        assert_eq!(bundle.hops[1].ttl, 1);
        assert_eq!(bundle.hops[1].addr, "192.168.1.1");
        assert!(serialized.contains("MyGame.exe"));
        assert!(serialized.contains("Chrome.exe"));
    }

    #[test]
    fn test_pii_scrubs_unlisted_mac_linklocal_ipv6_cgnat_and_user_path() {
        let pii = PiiContext::default();
        let text = "Adapter MAC 12-34-56-78-9A-BC link fe80::1ff:fe23:4567:890a%14 loop ::1 cgnat 100.64.12.9 path C:\\Users\\Andi\\Games\\Game.exe";
        let scrubbed = scrub_text(text, &pii);
        assert!(!scrubbed.contains("12-34-56-78-9A-BC"));
        assert!(!scrubbed.contains("fe80::1ff:fe23:4567:890a"));
        assert!(!scrubbed.contains("Andi"));
        assert!(scrubbed.contains("::1"));
        assert!(scrubbed.contains("100.64.12.9"));
        assert!(scrubbed.contains("Game.exe"));
    }

    #[test]
    fn test_pii_scrubs_public_ipv4_with_trailing_period_and_preserves_punctuation() {
        let pii = PiiContext::default();
        let raw = RawDiagnosticContext {
            diagnosis_summary: "Connected from 203.0.113.45.".to_string(),
            raw_logs: vec![
                "Gateway 192.168.1.1. Peer 198.51.100.77..".to_string(),
            ],
            ..RawDiagnosticContext::default()
        };

        let bundle = sanitize_diagnostic_bundle(&raw, &pii);
        assert!(!bundle.diagnosis_summary.contains("203.0.113.45"));
        assert_eq!(bundle.diagnosis_summary, "Connected from 203.0.x.x.");
        assert!(!bundle.sanitized_logs[0].contains("198.51.100.77"));
        assert_eq!(bundle.sanitized_logs[0], "Gateway 192.168.1.1. Peer 198.51.x.x..");
    }

    #[test]
    fn test_pii_scrubs_multiword_username_and_json_escaped_user_paths() {
        let pii = PiiContext {
            local_username: "Budi Santoso".to_string(),
            ..PiiContext::default()
        };
        let raw = RawDiagnosticContext {
            game_exe_path: Some(r"C:\Users\Budi Santoso\Games\MyGame.exe".to_string()),
            diagnosis_summary: r"Unlisted C:\Users\Maria Clara\Games\MyGame.exe and C:\Users\Budi Santoso\AppData".to_string(),
            raw_logs: vec![
                r#"{"exe":"C:\\Users\\Andi\\AppData\\Local\\tool.exe","alt":"C:\\Users\\Budi Santoso\\bin\\app.exe"}"#.to_string(),
            ],
            ..RawDiagnosticContext::default()
        };

        let bundle = sanitize_diagnostic_bundle(&raw, &pii);
        let serialized = serde_json::to_string(&bundle).expect("serialize");
        let lower = serialized.to_ascii_lowercase();

        for leaked in ["budi", "santoso", "maria", "clara", "andi"] {
            assert!(
                !lower.contains(leaked),
                "leaked username token '{leaked}' in: {serialized}"
            );
        }
        assert!(serialized.contains("MyGame.exe"));
        assert!(serialized.contains("tool.exe"));
    }

    #[test]
    fn test_pii_scrubs_unbracketed_and_bracketed_ipv6_with_5_digit_port() {
        let pii = PiiContext::default();
        let raw = RawDiagnosticContext {
            traffic_direction: "2001:db8::1:27015 -> [2001:db8:85a3::1]:27015".to_string(),
            raw_logs: vec![
                "loopback ::1:27015 and remote 2001:db8::abcd:65535".to_string(),
            ],
            ..RawDiagnosticContext::default()
        };

        let bundle = sanitize_diagnostic_bundle(&raw, &pii);
        assert!(!bundle.traffic_direction.contains("2001:db8::1"));
        assert!(!bundle.traffic_direction.contains("2001:db8:85a3::1"));
        assert!(bundle.traffic_direction.contains(":27015"));
        assert_eq!(bundle.traffic_direction, "<IPv6_REDACTED>:27015 -> [<IPv6_REDACTED>]:27015");
        assert!(!bundle.sanitized_logs[0].contains("2001:db8::abcd"));
        assert!(bundle.sanitized_logs[0].contains("::1:27015"));
        assert!(bundle.sanitized_logs[0].contains("<IPv6_REDACTED>:65535"));
    }
}

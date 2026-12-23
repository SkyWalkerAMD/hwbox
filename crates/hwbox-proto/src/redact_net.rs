#![forbid(unsafe_code)]
//! Pure Safe-Rust network identifier redaction helpers (`--redact-net`).
//!
//! Redacts NIC MAC addresses (colon- or hyphen-separated 6-octet hex), IPv4 addresses
//! (strictly 4 decimal octets via `std::net::Ipv4Addr`), and IPv6 addresses (full, compressed,
//! IPv4-mapped, and `%zone`-qualified forms via `std::net::Ipv6Addr`) without external crates,
//! regexes, or false positives on Linux kernel versions, PCI BDFs, USB/SCSI paths, timestamps,
//! OIDs, `v1.2.3.4` version tokens, or Rust `foo::bar` paths.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde_json::Value;

use crate::neutral::is_protected_neutral_schema_key;

/// Replacement token emitted for redacted MAC addresses.
pub const REDACTED_MAC: &str = "REDACTED-MAC";
/// Replacement token emitted for redacted IPv4 and IPv6 addresses.
pub const REDACTED_IP: &str = "REDACTED-IP";

const MAX_IPV6_ZONE_LEN: usize = 32;

/// Returns `true` when `key_lower` (ASCII-lowercased JSON object key) must never be modified
/// by [`redact_network_json`].
///
/// Reuses the shared neutral-mode protected schema key set (`schema_version`, `hwbox_version`,
/// `sha256`, `boot_id`, `prev_boot_id`, `incident_id`, `generated_at_utc`, `captured_at_utc`,
/// `checked_at_utc`, `first_seen_at`, `last_seen_at`, `start_utc`, `end_utc`, `tail_wall_utc`,
/// `prev_boot_start_utc`, `prev_boot_end_utc`, `curr_boot_start_utc`, `pcie_bdf`,
/// `archive_format`, `neutral_root`, `correlation_id`, etc.) and additionally protects `kernel`
/// so release strings such as `4.18.0-553.el8_10.x86_64` remain intact.
pub fn is_protected_net_key(key_lower: &str) -> bool {
    is_protected_neutral_schema_key(key_lower) || key_lower == "kernel"
}

/// Redact NIC MAC addresses, IPv4 addresses, and IPv6 addresses from free-form text while
/// preserving UTF-8 characters, line endings, PCI BDFs, timestamps, kernel versions, OIDs,
/// `v1.2.3.4` / `ver 1.2.3.4` / `version 1.2.3.4` software versions, and Rust `foo::bar` paths.
pub fn redact_network_text(input: &str) -> String {
    if !input.contains(':') && !input.contains('.') && !input.contains('-') {
        return input.to_string();
    }

    let pass1 = if input.contains(':') || input.contains('.') {
        redact_colon_and_dot_tokens(input)
    } else {
        input.to_string()
    };

    if pass1.contains('-') {
        redact_hyphen_macs(&pass1)
    } else {
        pass1
    }
}

/// Recursively redact MAC, IPv4, and IPv6 identifiers from non-protected JSON string values.
pub fn redact_network_json(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if is_protected_net_key(&lower) && v.is_string() {
                    continue;
                }
                redact_network_json(v);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_network_json(item);
            }
        }
        Value::String(s) => {
            let scrubbed = redact_network_text(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        _ => {}
    }
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b':' || b == b'.'
}

fn is_zone_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn is_strict_sep_mac(bytes: &[u8], sep: u8) -> bool {
    if bytes.len() != 17 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 2 | 5 | 8 | 11 | 14) {
            if b != sep {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn prev_word_is_version(input: &str, token_start: usize) -> bool {
    let bytes = input.as_bytes();
    let mut j = token_start;
    let mut saw_delim = false;

    while j > 0 {
        let b = bytes[j - 1];
        if b == b' ' || b == b'\t' || b == b':' || b == b'=' {
            saw_delim = true;
            j -= 1;
        } else {
            break;
        }
    }
    if !saw_delim || j == 0 {
        return false;
    }

    let word_end = j;
    while j > 0 && bytes[j - 1].is_ascii_alphanumeric() {
        j -= 1;
    }
    let word = &bytes[j..word_end];
    word.eq_ignore_ascii_case(b"ver") || word.eq_ignore_ascii_case(b"version")
}

fn is_version_word(word: &str) -> bool {
    word.eq_ignore_ascii_case("ver") || word.eq_ignore_ascii_case("version")
}

/// Strip a single non-hex label prefix such as `MAC:`, `src:`, `ip:`, `addr:`, or `version:`.
///
/// Rejects `::` (so `foo::bar` and `foo::1` are never split), rejects prefixes containing `.`,
/// and rejects all-hex prefixes (so longer hex sequences like `fe80:aa:bb:cc:dd:ee:ff` or
/// `00:11:22:33:44:55:66` are never split).
fn try_strip_label_prefix(token: &str) -> Option<(&str, &str)> {
    let colon_pos = token.find(':')?;
    if colon_pos == 0 {
        return None;
    }
    let prefix = &token[..colon_pos];
    let rest = &token[colon_pos + 1..];
    if rest.is_empty() || rest.starts_with(':') || prefix.contains('.') {
        return None;
    }
    let has_non_hex_alpha = prefix
        .bytes()
        .any(|b| b.is_ascii_alphabetic() && !b.is_ascii_hexdigit());
    if !has_non_hex_alpha {
        return None;
    }
    Some((prefix, rest))
}

fn split_trailing_dots(s: &str) -> (&str, &str) {
    let trimmed = s.trim_end_matches('.');
    let split = trimmed.len();
    (&s[..split], &s[split..])
}

fn strip_ipv6_trailing_punct(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return (s, "");
    }
    let (no_dots, dots) = split_trailing_dots(s);
    if !dots.is_empty() {
        return (no_dots, dots);
    }
    if bytes.ends_with(b":") && !bytes.ends_with(b"::") {
        let split = s.len() - 1;
        return (&s[..split], &s[split..]);
    }
    (s, "")
}

fn is_strict_ipv6(candidate: &str) -> bool {
    if candidate.is_empty() || candidate == "::" || !candidate.contains(':') {
        return false;
    }
    Ipv6Addr::from_str(candidate).is_ok()
}

fn consume_optional_ipv6_zone(input: &str, pos: usize) -> usize {
    let bytes = input.as_bytes();
    if pos >= bytes.len() || bytes[pos] != b'%' {
        return pos;
    }
    let mut z = pos + 1;
    let limit = bytes.len().min(pos + 1 + MAX_IPV6_ZONE_LEN);
    while z < limit && is_zone_byte(bytes[z]) {
        z += 1;
    }
    while z > pos + 1 && bytes[z - 1] == b'.' {
        z -= 1;
    }
    if z > pos + 1 {
        z
    } else {
        pos
    }
}

fn is_strict_ipv4(candidate: &str) -> bool {
    Ipv4Addr::from_str(candidate).is_ok()
}

/// Match an IPv4 token (optionally followed by trailing `.` run, `:`, or `:<port/label>`).
/// Returns `Some(redacted_replacement)` preserving any trailing punctuation or `:port` suffix.
fn try_match_ipv4_token(candidate: &str, version_context: bool) -> Option<String> {
    if candidate.is_empty() {
        return None;
    }

    let (trimmed, trail_dots) = split_trailing_dots(candidate);
    if trimmed.is_empty() {
        return None;
    }

    // Preserve explicit `v1.2.3.4` / `V1.2.3.4` version tokens (without `:port`).
    if let Some(after_v) = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
    {
        if is_strict_ipv4(after_v) {
            return None;
        }
    }

    let (base, suffix) = if let Some(colon_pos) = trimmed.find(':') {
        let host = &trimmed[..colon_pos];
        let rest = &trimmed[colon_pos..];
        let after_colon = &rest[1..];
        if after_colon.starts_with(':') || after_colon.contains(':') || after_colon.contains('.') {
            return None;
        }
        (host, rest)
    } else {
        (trimmed, "")
    };

    if !is_strict_ipv4(base) {
        return None;
    }

    let has_port_or_label = suffix.len() > 1 && suffix.starts_with(':');
    if version_context && !has_port_or_label {
        return None;
    }

    Some(format!("{REDACTED_IP}{suffix}{trail_dots}"))
}

enum MatchOutcome {
    Replaced { text: String, consume_zone: bool },
    Unchanged,
}

fn try_match_candidate(candidate: &str, version_context: bool) -> MatchOutcome {
    // 1. Colon-separated 6-octet NIC MAC address (`xx:xx:xx:xx:xx:xx`), preserving trailing dots.
    let (mac_core, mac_dots) = split_trailing_dots(candidate);
    if is_strict_sep_mac(mac_core.as_bytes(), b':') {
        return MatchOutcome::Replaced {
            text: format!("{REDACTED_MAC}{mac_dots}"),
            consume_zone: false,
        };
    }

    // 2. IPv6 address (full, compressed `::`, IPv4-mapped `::ffff:a.b.c.d`, optional `%zone`).
    let (v6_base, v6_trail) = strip_ipv6_trailing_punct(candidate);
    if is_strict_ipv6(v6_base) {
        if v6_trail.is_empty() {
            return MatchOutcome::Replaced {
                text: REDACTED_IP.to_string(),
                consume_zone: true,
            };
        }
        return MatchOutcome::Replaced {
            text: format!("{REDACTED_IP}{v6_trail}"),
            consume_zone: false,
        };
    }

    // 3. IPv4 address (4 decimal octets `0..=255`, no leading zeros, optional `:port`).
    if let Some(replaced) = try_match_ipv4_token(candidate, version_context) {
        return MatchOutcome::Replaced {
            text: replaced,
            consume_zone: false,
        };
    }

    MatchOutcome::Unchanged
}

fn redact_colon_and_dot_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if is_token_byte(bytes[i]) {
            let start = i;
            i += 1;
            while i < len && is_token_byte(bytes[i]) {
                i += 1;
            }
            let end = i;
            let token = &input[start..end];

            let prev_version = prev_word_is_version(input, start);
            match try_match_candidate(token, prev_version) {
                MatchOutcome::Replaced { text, consume_zone } => {
                    if consume_zone {
                        i = consume_optional_ipv6_zone(input, end);
                    }
                    out.push_str(&text);
                }
                MatchOutcome::Unchanged => {
                    if let Some((prefix, rest)) = try_strip_label_prefix(token) {
                        let prefix_is_ver = is_version_word(prefix);
                        match try_match_candidate(rest, prefix_is_ver) {
                            MatchOutcome::Replaced { text, consume_zone } => {
                                if consume_zone {
                                    i = consume_optional_ipv6_zone(input, end);
                                }
                                out.push_str(prefix);
                                out.push(':');
                                out.push_str(&text);
                            }
                            MatchOutcome::Unchanged => {
                                out.push_str(token);
                            }
                        }
                    } else {
                        out.push_str(token);
                    }
                }
            }
        } else {
            let ch = input[i..]
                .chars()
                .next()
                .expect("valid UTF-8 char boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

fn hyphen_left_boundary_ok(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let prev = bytes[start - 1];
    if prev.is_ascii_alphanumeric() {
        return false;
    }
    if prev == b'-' {
        let mut j = start - 1;
        while j > 0 && bytes[j - 1].is_ascii_alphanumeric() {
            j -= 1;
        }
        let seg = &bytes[j..start - 1];
        if seg.is_empty() || (seg.len() == 2 && seg.iter().all(|b| b.is_ascii_hexdigit())) {
            return false;
        }
    }
    true
}

fn hyphen_right_boundary_ok(bytes: &[u8], end: usize) -> bool {
    if end >= bytes.len() {
        return true;
    }
    let next = bytes[end];
    if next.is_ascii_alphanumeric() {
        return false;
    }
    if next == b'-' {
        let mut k = end + 1;
        while k < bytes.len() && bytes[k].is_ascii_alphanumeric() {
            k += 1;
        }
        let seg = &bytes[end + 1..k];
        if seg.len() == 2 && seg.iter().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    true
}

fn redact_hyphen_macs(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if i + 17 <= len
            && is_strict_sep_mac(&bytes[i..i + 17], b'-')
            && hyphen_left_boundary_ok(bytes, i)
            && hyphen_right_boundary_ok(bytes, i + 17)
        {
            out.push_str(REDACTED_MAC);
            i += 17;
        } else {
            let ch = input[i..]
                .chars()
                .next()
                .expect("valid UTF-8 char boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_colon_and_hyphen_mac_addresses() {
        assert_eq!(
            redact_network_text("igc 0000:06:00.0: MAC: aa:bb:cc:dd:ee:ff"),
            "igc 0000:06:00.0: MAC: REDACTED-MAC"
        );
        assert_eq!(
            redact_network_text("ether 0C:42:A1:12:34:56, mac:01:23:45:67:89:ab"),
            "ether REDACTED-MAC, mac:REDACTED-MAC"
        );
        assert_eq!(
            redact_network_text("switch port mac=aa-bb-cc-dd-ee-ff up"),
            "switch port mac=REDACTED-MAC up"
        );
        assert_eq!(
            redact_network_text("mac-AA-BB-CC-DD-EE-FF"),
            "mac-REDACTED-MAC"
        );
        assert_eq!(
            redact_network_text("zero 00:00:00:00:00:00 bcast ff:ff:ff:ff:ff:ff"),
            "zero REDACTED-MAC bcast REDACTED-MAC"
        );
        // Reject 7-octet colon/hyphen hex sequences (not 6-octet NIC MACs).
        assert_eq!(
            redact_network_text("seq 00:11:22:33:44:55:66 and 00-11-22-33-44-55-66"),
            "seq 00:11:22:33:44:55:66 and 00-11-22-33-44-55-66"
        );
    }

    #[test]
    fn redacts_ipv4_and_preserves_versions_and_oids() {
        assert_eq!(
            redact_network_text("src=192.0.2.1:51400 dst=198.51.100.40 peer=198.51.100.7."),
            "src=REDACTED-IP:51400 dst=REDACTED-IP peer=REDACTED-IP."
        );
        assert_eq!(
            redact_network_text("http://203.0.113.5:8080/api lo=127.0.0.1 cidr=192.0.2.0/24"),
            "http://REDACTED-IP:8080/api lo=REDACTED-IP cidr=REDACTED-IP/24"
        );
        assert_eq!(
            redact_network_text("kdump dir 192.0.2.10-2026-12-22-03:12:00"),
            "kdump dir REDACTED-IP-2026-12-22-03:12:00"
        );
        assert_eq!(
            redact_network_text("client:192.0.2.1:51400 server 192.0.2.2"),
            "client:REDACTED-IP:51400 server REDACTED-IP"
        );
        assert_eq!(
            redact_network_text("4.18.0-553.el8_10.x86_64"),
            "4.18.0-553.el8_10.x86_64"
        );
        assert_eq!(redact_network_text("hwbox 0.9.1"), "hwbox 0.9.1");
        assert_eq!(
            redact_network_text("OID 1.3.6.1.4.1.9999"),
            "OID 1.3.6.1.4.1.9999"
        );
        assert_eq!(
            redact_network_text("v1.2.3.4 ver 1.2.3.4 version 1.2.3.4 version:1.2.3.4"),
            "v1.2.3.4 ver 1.2.3.4 version 1.2.3.4 version:1.2.3.4"
        );
        assert_eq!(
            redact_network_text("bad 999.0.0.1 extra 1.2.3.4.5"),
            "bad 999.0.0.1 extra 1.2.3.4.5"
        );
    }

    #[test]
    fn redacts_ipv6_including_zone_and_ipv4_mapped() {
        assert_eq!(redact_network_text("fe80::1"), "REDACTED-IP");
        assert_eq!(redact_network_text("fe80::1%eth0"), "REDACTED-IP");
        assert_eq!(redact_network_text("fe80::1%eth0.100."), "REDACTED-IP.");
        assert_eq!(
            redact_network_text("peer [2001:db8::abcd]:51400"),
            "peer [REDACTED-IP]:51400"
        );
        assert_eq!(
            redact_network_text("full 2001:0db8:85a3:0000:0000:8a2e:0370:7334"),
            "full REDACTED-IP"
        );
        assert_eq!(
            redact_network_text("mapped ::ffff:192.0.2.1 lo ::1 prefix fe80::"),
            "mapped REDACTED-IP lo REDACTED-IP prefix REDACTED-IP"
        );
        assert_eq!(
            redact_network_text("src:2001:db8::1 neighbor fe80::1: unreachable"),
            "src:REDACTED-IP neighbor REDACTED-IP: unreachable"
        );
        assert_eq!(
            redact_network_text("cidr 2001:db8::/64"),
            "cidr REDACTED-IP/64"
        );
    }

    #[test]
    fn preserves_non_network_identifiers_and_utf8() {
        let samples = [
            "0000:01:00.0",
            "usb-0000:0d:00.0-10.3",
            "sd 13:0:0:0",
            "usb 5-10.3:2.0",
            "acpi PNP0C14:01",
            "2026-12-22T09:40:51Z",
            "Dec 22 17:40:51",
            "foo::bar",
            "foo::1",
            "std::net::Ipv6Addr",
            "separator :: used",
            "REDACTED-HOST",
            "4.18.0-553.el8_10.x86_64",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "0.9.1",
            "OID 1.3.6.1.4.1.9999",
            "v1.2.3.4",
            "内核日志 无IP",
        ];
        for sample in samples {
            assert_eq!(
                redact_network_text(sample),
                sample,
                "unexpected redaction on {sample:?}"
            );
        }
    }

    #[test]
    fn redact_network_json_protects_schema_and_metadata_keys() {
        let mut doc = json!({
            "schema_version": 1,
            "hwbox_version": "0.9.1",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "prev_boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "incident_id": "20261222T094051Z-11111111",
            "generated_at_utc": "2026-12-22T09:40:51Z",
            "captured_at_utc": "2026-12-22T09:40:51Z",
            "checked_at_utc": "2026-12-22T09:40:51Z",
            "first_seen_at": "2026-12-22T09:40:51Z",
            "last_seen_at": "2026-12-22T09:40:51Z",
            "start_utc": "2026-12-22T09:40:51Z",
            "end_utc": "2026-12-22T09:41:51Z",
            "tail_wall_utc": "2026-12-22T09:41:51Z",
            "prev_boot_start_utc": "2026-12-21T09:40:51Z",
            "prev_boot_end_utc": "2026-12-22T09:39:51Z",
            "curr_boot_start_utc": "2026-12-22T09:40:51Z",
            "pcie_bdf": "0000:01:00.0",
            "archive_format": "tar.gz",
            "neutral_root": "diag-01",
            "correlation_id": "batch-192.0.2.1",
            "host": {
                "kernel": "4.18.0-553.el8_10.x86_64",
                "note": "ssh from 192.0.2.10 fe80::1%eth0 mac aa:bb:cc:dd:ee:ff"
            },
            "raw_excerpt": "igc 0000:06:00.0: MAC: aa:bb:cc:dd:ee:ff src=203.0.113.9:51400 dst=::ffff:192.0.2.1",
            "stale_kdump_ignored": ["192.0.2.10-2026-11-28-03:12:00"]
        });

        redact_network_json(&mut doc);

        assert_eq!(doc["hwbox_version"], "0.9.1");
        assert_eq!(doc["pcie_bdf"], "0000:01:00.0");
        assert_eq!(doc["correlation_id"], "batch-192.0.2.1");
        assert_eq!(doc["first_seen_at"], "2026-12-22T09:40:51Z");
        assert_eq!(doc["host"]["kernel"], "4.18.0-553.el8_10.x86_64");
        assert_eq!(
            doc["host"]["note"],
            "ssh from REDACTED-IP REDACTED-IP mac REDACTED-MAC"
        );
        assert_eq!(
            doc["raw_excerpt"],
            "igc 0000:06:00.0: MAC: REDACTED-MAC src=REDACTED-IP:51400 dst=REDACTED-IP"
        );
        assert_eq!(
            doc["stale_kdump_ignored"],
            json!(["REDACTED-IP-2026-11-28-03:12:00"])
        );
    }

    #[test]
    fn redacts_ellipsis_trailing_dots_and_non_octet_hex_hyphen_prefixes() {
        assert_eq!(
            redact_network_text(
                "mac_ell=bc:bf:2e:11:22:33... ip_ell=192.0.2.10... ip_port_dot=198.51.100.20:51400. ip_port_ell=198.51.100.20:514... v6_ell=2001:db8::42..."
            ),
            "mac_ell=REDACTED-MAC... ip_ell=REDACTED-IP... ip_port_dot=REDACTED-IP:51400. ip_port_ell=REDACTED-IP:514... v6_ell=REDACTED-IP..."
        );
        // Non-punctuation dot inside port segment stays untouched.
        assert_eq!(
            redact_network_text("weird=192.0.2.1:5.6"),
            "weird=192.0.2.1:5.6"
        );
        // Non-2-hex-digit prefixes/suffixes around hyphenated 6-octet MACs must still redact.
        assert_eq!(
            redact_network_text(
                "dead-DE-B4-0B-AA-BB-CC cafe-00-11-22-33-44-55 DE-B4-0B-AA-BB-CC-dead"
            ),
            "dead-REDACTED-MAC cafe-REDACTED-MAC REDACTED-MAC-dead"
        );
        // True 7-octet hyphenated sequence stays untouched.
        assert_eq!(
            redact_network_text("00-11-22-33-44-55-66"),
            "00-11-22-33-44-55-66"
        );
    }
}

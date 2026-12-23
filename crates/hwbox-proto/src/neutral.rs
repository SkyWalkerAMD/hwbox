//! Brand-neutral archive root validation, tar member path safety guards, and brand-token
//! scrubbing helpers for `--neutral-root <name>` mode.

use serde_json::{Map, Value};

/// Maximum permitted byte length of a `--neutral-root <name>` archive root identifier.
pub const MAX_NEUTRAL_ROOT_LEN: usize = 64;

/// Validate a `--neutral-root <name>` identifier as a strict single-segment safe path name.
///
/// Enforced invariants:
/// - Non-empty, length `1..=64` ASCII bytes.
/// - First character MUST be ASCII alphanumeric (`[A-Za-z0-9]`), preventing hidden dotfiles
///   (`.hidden`, `.`, `..`) and CLI flag injection (`-rf`, `--flag`).
/// - Every character MUST be in `[A-Za-z0-9._-]`.
/// - Rejects `/`, `\`, `:`, NUL, whitespace, ASCII control characters (`0x00..=0x1F`, `0x7F`),
///   any `".."` substring, trailing `.` (Windows safety), and Windows reserved device names
///   (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, case-insensitive, including stem before `.`).
pub fn validate_neutral_root(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("invalid --neutral-root: value must not be empty".to_string());
    }

    let bytes = name.as_bytes();
    for &b in bytes {
        if b == 0 {
            return Err("invalid --neutral-root: must not contain NUL bytes".to_string());
        }
        if b <= 0x1F || b == 0x7F {
            return Err(
                "invalid --neutral-root: must not contain ASCII control characters".to_string(),
            );
        }
        if b.is_ascii_whitespace() {
            return Err("invalid --neutral-root: must not contain whitespace".to_string());
        }
        if matches!(b, b'/' | b'\\' | b':') {
            return Err(
                "invalid --neutral-root: must not contain path separators or colons".to_string(),
            );
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(
                "invalid --neutral-root: only ASCII [A-Za-z0-9._-] characters are permitted"
                    .to_string(),
            );
        }
    }

    if bytes.len() > MAX_NEUTRAL_ROOT_LEN {
        return Err(format!(
            "invalid --neutral-root: length {} exceeds maximum of {MAX_NEUTRAL_ROOT_LEN} bytes",
            bytes.len()
        ));
    }

    if !bytes[0].is_ascii_alphanumeric() {
        return Err(
            "invalid --neutral-root: must start with an ASCII alphanumeric character [A-Za-z0-9]"
                .to_string(),
        );
    }

    if name == "." || name == ".." || name.contains("..") {
        return Err("invalid --neutral-root: must not contain '..' traversal segments".to_string());
    }

    if name.ends_with('.') {
        return Err("invalid --neutral-root: must not end with '.'".to_string());
    }

    let stem = name.split('.').next().unwrap_or(name);
    if is_windows_reserved_device_name(stem) {
        return Err(format!(
            "invalid --neutral-root: '{name}' uses a reserved Windows device name"
        ));
    }

    Ok(name.to_string())
}

fn is_windows_reserved_device_name(stem: &str) -> bool {
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
    {
        return true;
    }

    let bytes = stem.as_bytes();
    if bytes.len() == 4 {
        let prefix_is_com = bytes[..3].eq_ignore_ascii_case(b"COM");
        let prefix_is_lpt = bytes[..3].eq_ignore_ascii_case(b"LPT");
        if (prefix_is_com || prefix_is_lpt) && (b'1'..=b'9').contains(&bytes[3]) {
            return true;
        }
    }

    false
}

/// Validate a tar archive member path `<root>/<rel_path>`, guaranteeing zero traversal,
/// zero absolute paths, zero backslashes, zero NUL/control characters, and strict containment
/// inside `<root>/`.
pub fn is_safe_archive_member_path(root: &str, rel_path: &str) -> Result<String, String> {
    let safe_root = validate_neutral_root(root)?;

    if rel_path.is_empty() {
        return Err("unsafe archive member path: relative path must not be empty".to_string());
    }

    for &b in rel_path.as_bytes() {
        if b == 0 {
            return Err(
                "unsafe archive member path: relative path must not contain NUL bytes".to_string(),
            );
        }
        if b <= 0x1F || b == 0x7F {
            return Err(
                "unsafe archive member path: relative path must not contain control characters"
                    .to_string(),
            );
        }
        if b == b'\\' {
            return Err(
                "unsafe archive member path: relative path must not contain backslashes"
                    .to_string(),
            );
        }
    }

    if rel_path.starts_with('/') {
        return Err(
            "unsafe archive member path: relative path must not start with '/'".to_string(),
        );
    }
    if rel_path.ends_with('/') {
        return Err("unsafe archive member path: relative path must not end with '/'".to_string());
    }
    if rel_path.contains("..") {
        return Err("unsafe archive member path: relative path must not contain '..'".to_string());
    }

    let rel_bytes = rel_path.as_bytes();
    if rel_bytes.len() >= 2 && rel_bytes[0].is_ascii_alphabetic() && rel_bytes[1] == b':' {
        return Err(
            "unsafe archive member path: relative path must not start with a drive prefix"
                .to_string(),
        );
    }

    for seg in rel_path.split('/') {
        if seg.is_empty() {
            return Err(
                "unsafe archive member path: relative path must not contain empty segments"
                    .to_string(),
            );
        }
        if seg == "." || seg == ".." {
            return Err(
                "unsafe archive member path: relative path must not contain '.' or '..' segments"
                    .to_string(),
            );
        }
    }

    let full = format!("{safe_root}/{rel_path}");
    let expected_prefix = format!("{safe_root}/");
    if !full.starts_with(&expected_prefix) || full.len() <= expected_prefix.len() {
        return Err("unsafe archive member path: escaped archive root prefix".to_string());
    }

    Ok(full)
}

/// Format the default archive filename with the given extension (e.g. `"tar.gz"` or `"zip"`)
/// for `--neutral-root <name>` mode.
pub fn neutral_default_filename_ext(neutral_root: &str, ext: &str) -> String {
    format!("{neutral_root}.{ext}")
}

/// Format the default `.tar.gz` archive filename for `--neutral-root <name>` mode.
pub fn neutral_default_filename(neutral_root: &str) -> String {
    neutral_default_filename_ext(neutral_root, "tar.gz")
}

/// Scrub product brand tokens from free-form text or serialized content for `--neutral-root`
/// mode while preserving valid JSON/text structure.
///
/// Replacements (case-insensitive, longest/most-specific first):
/// - `/var/lib/hwbox` -> `/var/lib/diag`
/// - `/etc/hwbox` -> `/etc/diag`
/// - `/run/hwbox` -> `/run/diag`
/// - `hwbox-grab-` -> `diag-bundle-`
/// - `hwbox-receiver` -> `collector-receiver`
/// - `hwbox-collect` -> `collector-agent`
/// - `hwbox-watch` -> `collector-watch`
/// - standalone `hwbox` (word/identifier boundary) -> `diag-collector`
pub fn scrub_brand_tokens_for_neutral_mode(text: &str) -> String {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        let rest_bytes = &bytes[i..];

        if starts_with_ignore_ascii_case(rest_bytes, b"/var/lib/hwbox")
            && is_boundary_after(bytes, i + 14)
        {
            out.push_str("/var/lib/diag");
            i += 14;
            continue;
        }
        if starts_with_ignore_ascii_case(rest_bytes, b"/etc/hwbox")
            && is_boundary_after(bytes, i + 10)
        {
            out.push_str("/etc/diag");
            i += 10;
            continue;
        }
        if starts_with_ignore_ascii_case(rest_bytes, b"/run/hwbox")
            && is_boundary_after(bytes, i + 10)
        {
            out.push_str("/run/diag");
            i += 10;
            continue;
        }

        if is_boundary_before(bytes, i) {
            if starts_with_ignore_ascii_case(rest_bytes, b"hwbox-grab-") {
                out.push_str("diag-bundle-");
                i += 11;
                continue;
            }
            if starts_with_ignore_ascii_case(rest_bytes, b"hwbox-receiver")
                && is_boundary_after(bytes, i + 14)
            {
                out.push_str("collector-receiver");
                i += 14;
                continue;
            }
            if starts_with_ignore_ascii_case(rest_bytes, b"hwbox-collect")
                && is_boundary_after(bytes, i + 13)
            {
                out.push_str("collector-agent");
                i += 13;
                continue;
            }
            if starts_with_ignore_ascii_case(rest_bytes, b"hwbox-watch")
                && is_boundary_after(bytes, i + 11)
            {
                out.push_str("collector-watch");
                i += 11;
                continue;
            }
            if starts_with_ignore_ascii_case(rest_bytes, b"hwbox")
                && is_boundary_after(bytes, i + 5)
            {
                out.push_str("diag-collector");
                i += 5;
                continue;
            }
        }

        let ch = text[i..].chars().next().expect("valid UTF-8 char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn is_boundary_before(bytes: &[u8], start: usize) -> bool {
    start == 0 || !bytes[start - 1].is_ascii_alphanumeric()
}

fn is_boundary_after(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !bytes[end].is_ascii_alphanumeric()
}

pub(crate) fn is_protected_neutral_schema_key(key_lower: &str) -> bool {
    matches!(
        key_lower,
        "schema_version"
            | "mode"
            | "status"
            | "category"
            | "severity"
            | "scope"
            | "sha256"
            | "hwbox_version"
            | "boot_id"
            | "prev_boot_id"
            | "id"
            | "incident_id"
            | "priority"
            | "relative_dir"
            | "generated_at_utc"
            | "captured_at_utc"
            | "checked_at_utc"
            | "generated_at"
            | "first_seen_at"
            | "last_seen_at"
            | "start_utc"
            | "end_utc"
            | "tail_wall_utc"
            | "prev_boot_start_utc"
            | "prev_boot_end_utc"
            | "curr_boot_start_utc"
            | "pcie_bdf"
            | "kind"
            | "arch"
            | "lockdown"
            | "provider_kind"
            | "provider_state"
            | "load_waveform"
            | "domain"
            | "primary"
            | "confidence"
            | "ecc"
            | "nvme"
            | "pcie_aer"
            | "psu"
            | "subsystem"
            | "correlation_id"
            | "collector_status"
            | "neutral_root"
            | "action"
            | "metric"
            | "archive_format"
    )
}

/// Recursively scrub brand tokens from JSON string values for `--neutral-root` archives while
/// preserving protected schema enum/identifier keys (`schema_version`, `mode`, `status`,
/// `category`, `severity`, `scope`, `sha256`, `hwbox_version`, `boot_id`, `id`, `priority`,
/// `relative_dir`, etc.).
pub fn scrub_json_for_neutral_mode(val: Value) -> Value {
    match val {
        Value::String(s) => Value::String(scrub_brand_tokens_for_neutral_mode(&s)),
        Value::Array(arr) => {
            Value::Array(arr.into_iter().map(scrub_json_for_neutral_mode).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                let scrubbed = if is_protected_neutral_schema_key(&lower) && v.is_string() {
                    v
                } else {
                    scrub_json_for_neutral_mode(v)
                };
                out.insert(k, scrubbed);
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Brand-free header for `REDACTION_NOTICE.txt` when `--neutral-root` is active.
pub fn neutral_redaction_notice_header() -> &'static str {
    "diagnostic capture redaction omitted raw incident artifacts that embed plaintext hardware serial numbers or could not be safely decompressed/redacted:\n"
}

/// Brand-free title for archive summaries when `--neutral-root` is active.
pub fn neutral_summary_title() -> &'static str {
    "DIAGNOSTIC SUPPORT SUMMARY"
}

/// Brand-free header for `config_redacted.toml` when `--neutral-root` is active.
pub fn neutral_config_header() -> &'static str {
    "# Sanitized diagnostic collector effective configuration (PSK/secret contents are NEVER bundled)\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validate_neutral_root_accepts_safe_identifiers() {
        let max_len = "a".repeat(MAX_NEUTRAL_ROOT_LEN);
        for valid in [
            "diag-01",
            "node_bundle.v1",
            "A",
            "0",
            "diag-bundle",
            "node-diag-20261221",
            "bundle_01",
            "console",
            "null-bundle",
            "com10",
            "lpt0",
            max_len.as_str(),
        ] {
            assert_eq!(
                validate_neutral_root(valid),
                Ok(valid.to_string()),
                "expected '{valid}' to be accepted"
            );
        }
    }

    #[test]
    fn validate_neutral_root_rejects_traversal_injection_reserved_and_invalid_chars() {
        let overlong = "a".repeat(MAX_NEUTRAL_ROOT_LEN + 1);
        for invalid in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "a:b",
            "C:diag",
            "-rf",
            "--flag",
            ".hidden",
            "_leading_underscore",
            "a..b",
            "foo.",
            "foo..",
            "a\x00b",
            "a\nb",
            "a\rb",
            "a\tb",
            "a\x1fb",
            "a\x7fb",
            "a b",
            " diag",
            "diag ",
            "diag$1",
            "diag;rm",
            "diag/sub",
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "nul",
            "CON.txt",
            "nul.v1",
            "COM1",
            "com9",
            "LPT1",
            "lpt9",
            "LPT3.log",
            "diag-\u{00E9}",
            overlong.as_str(),
        ] {
            assert!(
                validate_neutral_root(invalid).is_err(),
                "expected '{invalid:?}' to be rejected"
            );
        }
    }

    #[test]
    fn is_safe_archive_member_path_validates_containment_and_rejects_attacks() {
        assert_eq!(
            is_safe_archive_member_path("diag-01", "manifest.json"),
            Ok("diag-01/manifest.json".to_string())
        );
        assert_eq!(
            is_safe_archive_member_path("node_bundle.v1", "live/raw/live_kernel_tail.log"),
            Ok("node_bundle.v1/live/raw/live_kernel_tail.log".to_string())
        );
        assert_eq!(
            is_safe_archive_member_path("hwbox-grab-20261221T000000Z", "GRAB_SUMMARY.txt"),
            Ok("hwbox-grab-20261221T000000Z/GRAB_SUMMARY.txt".to_string())
        );

        let bad_cases = [
            ("../evil", "manifest.json"),
            ("-rf", "manifest.json"),
            ("CON", "manifest.json"),
            ("diag-01", ""),
            ("diag-01", "/etc/passwd"),
            ("diag-01", "manifest.json/"),
            ("diag-01", "../escape"),
            ("diag-01", "live/../../etc/passwd"),
            ("diag-01", "live/.."),
            ("diag-01", "live/foo..bar"),
            ("diag-01", "./manifest.json"),
            ("diag-01", "live/./report.json"),
            ("diag-01", "live//report.json"),
            ("diag-01", "live\\report.json"),
            ("diag-01", "C:/Windows/win.ini"),
            ("diag-01", "C:file.txt"),
            ("diag-01", "manifest\x00.json"),
            ("diag-01", "manifest\n.json"),
            ("diag-01", "manifest\x7f.json"),
        ];
        for (root, rel) in bad_cases {
            assert!(
                is_safe_archive_member_path(root, rel).is_err(),
                "expected ({root:?}, {rel:?}) to be rejected"
            );
        }
    }

    #[test]
    fn neutral_filename_and_headers_are_brand_free() {
        assert_eq!(neutral_default_filename("diag-01"), "diag-01.tar.gz");
        assert_eq!(
            neutral_default_filename_ext("diag-01", "zip"),
            "diag-01.zip"
        );
        for text in [
            neutral_redaction_notice_header(),
            neutral_summary_title(),
            neutral_config_header(),
        ] {
            assert!(!text.is_empty());
            assert!(
                !text.to_ascii_lowercase().contains("hwbox"),
                "brand token leaked in neutral header: {text:?}"
            );
        }
    }

    #[test]
    fn scrub_brand_tokens_replaces_all_variants_and_preserves_json_structure() {
        let input = concat!(
            "Archive hwbox-grab-20261221T000000Z.tar.gz ",
            "from HWBOX-WATCH, hwbox-collect, HwBox-Receiver; ",
            "paths /var/lib/hwbox/blackbox.ring, /etc/hwbox/hwbox.toml, /run/hwbox/ingest.sock; ",
            "runner HWBOX (hwbox_state) ok."
        );
        let scrubbed = scrub_brand_tokens_for_neutral_mode(input);
        assert_eq!(
            scrubbed,
            concat!(
                "Archive diag-bundle-20261221T000000Z.tar.gz ",
                "from collector-watch, collector-agent, collector-receiver; ",
                "paths /var/lib/diag/blackbox.ring, /etc/diag/diag-collector.toml, /run/diag/ingest.sock; ",
                "runner diag-collector (diag-collector_state) ok."
            )
        );
        assert!(!scrubbed.to_ascii_lowercase().contains("hwbox"));

        // Preserves valid JSON syntax and multi-byte UTF-8 text.
        let json_text = r#"{"msg":"hwbox-watch at /var/lib/hwbox","note":"status: hwbox ok"}"#;
        let scrubbed_json = scrub_brand_tokens_for_neutral_mode(json_text);
        let parsed: Value = serde_json::from_str(&scrubbed_json).expect("valid JSON after scrub");
        assert_eq!(parsed["msg"], "collector-watch at /var/lib/diag");
        assert_eq!(parsed["note"], "status: diag-collector ok");
    }

    #[test]
    fn scrub_json_for_neutral_mode_scrubs_values_and_preserves_protected_schema_keys() {
        let raw = json!({
            "schema_version": "diagnostics-v1",
            "mode": "unified_grab",
            "status": "ok",
            "category": "hardware_error",
            "severity": "critical",
            "scope": "current_boot",
            "sha256": "deadbeef",
            "hwbox_version": "0.8.0",
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "id": "evt-001",
            "priority": "P1",
            "relative_dir": "incidents/20261221T000000Z-0000-11111111",
            "state_disk_path": "/var/lib/hwbox",
            "config_path": "/etc/hwbox/hwbox.toml",
            "socket_path": "/run/hwbox/ingest.sock",
            "warnings": [
                "hwbox-watch not running",
                "hwbox-collect skipped",
                "hwbox-receiver disabled",
                "archive hwbox-grab-20261221.tar.gz created by HWBOX"
            ],
            "nested": {
                "detail": "Inspect /var/lib/hwbox/blackbox.ring with hwbox",
                "count": 3,
                "active": true
            }
        });

        let scrubbed = scrub_json_for_neutral_mode(raw);

        // Protected keys stay untouched.
        assert_eq!(scrubbed["schema_version"], "diagnostics-v1");
        assert_eq!(scrubbed["mode"], "unified_grab");
        assert_eq!(scrubbed["status"], "ok");
        assert_eq!(scrubbed["category"], "hardware_error");
        assert_eq!(scrubbed["severity"], "critical");
        assert_eq!(scrubbed["scope"], "current_boot");
        assert_eq!(scrubbed["sha256"], "deadbeef");
        assert_eq!(scrubbed["hwbox_version"], "0.8.0");
        assert_eq!(scrubbed["boot_id"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(scrubbed["id"], "evt-001");
        assert_eq!(scrubbed["priority"], "P1");
        assert_eq!(
            scrubbed["relative_dir"],
            "incidents/20261221T000000Z-0000-11111111"
        );

        // Non-protected string values have zero brand remnants.
        assert_eq!(scrubbed["state_disk_path"], "/var/lib/diag");
        assert_eq!(scrubbed["config_path"], "/etc/diag/diag-collector.toml");
        assert_eq!(scrubbed["socket_path"], "/run/diag/ingest.sock");
        assert_eq!(
            scrubbed["warnings"],
            json!([
                "collector-watch not running",
                "collector-agent skipped",
                "collector-receiver disabled",
                "archive diag-bundle-20261221.tar.gz created by diag-collector"
            ])
        );
        assert_eq!(
            scrubbed["nested"]["detail"],
            "Inspect /var/lib/diag/blackbox.ring with diag-collector"
        );
        assert_eq!(scrubbed["nested"]["count"], 3);
        assert_eq!(scrubbed["nested"]["active"], true);

        // Verify zero `hwbox` tokens remain in any string value across the entire JSON tree.
        fn assert_no_brand_in_string_values(v: &Value) {
            match v {
                Value::String(s) => {
                    assert!(
                        !s.to_ascii_lowercase().contains("hwbox"),
                        "unexpected brand token in scrubbed JSON string value: {s:?}"
                    );
                }
                Value::Array(arr) => {
                    for item in arr {
                        assert_no_brand_in_string_values(item);
                    }
                }
                Value::Object(map) => {
                    for val in map.values() {
                        assert_no_brand_in_string_values(val);
                    }
                }
                _ => {}
            }
        }
        assert_no_brand_in_string_values(&scrubbed);
    }

    #[test]
    fn protected_neutral_keys_include_timestamps_sha256_and_pcie_bdf() {
        for key in [
            "sha256",
            "first_seen_at",
            "last_seen_at",
            "start_utc",
            "end_utc",
            "tail_wall_utc",
            "prev_boot_start_utc",
            "prev_boot_end_utc",
            "curr_boot_start_utc",
            "pcie_bdf",
            "collector_status",
            "neutral_root",
            "action",
            "metric",
        ] {
            assert!(
                is_protected_neutral_schema_key(key),
                "expected '{key}' to be protected"
            );
        }
    }
}

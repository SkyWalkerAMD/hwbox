//! Bounded, sanitized stress-batch context injection (`BatchContextV1`) and correlation ID
//! validation for `hwbox`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::api::sanitize_control_chars;

/// Maximum UTF-8 byte length for `--correlation-id` (ASCII-only, so bytes == chars).
pub const MAX_CORRELATION_ID_LEN: usize = 128;

/// Hard upper bound (64 KiB) on raw `--context-json` inline payloads or regular files.
pub const MAX_CONTEXT_JSON_BYTES: usize = 64 * 1024;

/// Maximum JSON container nesting depth (root object counts as depth 1).
pub const MAX_CONTEXT_JSON_DEPTH: usize = 8;

/// Maximum total JSON nodes (root object plus every descendant value).
pub const MAX_CONTEXT_JSON_NODES: usize = 512;

/// Maximum UTF-8 byte length for any single key or string value in context JSON.
pub const MAX_CONTEXT_STRING_LEN: usize = 4_096;

/// Validated, sanitized, and deterministically serialized batch context attached to a capture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchContextV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_keys: Vec<String>,
}

impl BatchContextV1 {
    /// Returns `true` when no correlation ID, context fields, or redaction records are present.
    pub fn is_empty(&self) -> bool {
        self.correlation_id.is_none() && self.fields.is_empty() && self.redacted_keys.is_empty()
    }
}

/// Validate `--correlation-id`: enforces `^[A-Za-z0-9._-]{1,128}$` and rejects `.` / `..`.
pub fn validate_correlation_id(id: &str) -> Result<String, String> {
    let bytes = id.as_bytes();
    if bytes.is_empty() {
        return Err("correlation_id must not be empty".to_string());
    }
    if bytes.len() > MAX_CORRELATION_ID_LEN {
        return Err(format!(
            "correlation_id exceeds maximum length of {MAX_CORRELATION_ID_LEN} bytes (got {})",
            bytes.len()
        ));
    }
    if id == "." || id.contains("..") {
        return Err("correlation_id must not be '.' or contain '..'".to_string());
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(
            "correlation_id must match ^[A-Za-z0-9._-]{1,128}$ (no whitespace, slashes, or control chars)"
                .to_string(),
        );
    }
    Ok(id.to_string())
}

/// Normalize a JSON key to lowercase ASCII `snake_case`, stripping ASCII control chars and
/// splitting camelCase / `-` / `.` / `/` / whitespace boundaries.
fn normalize_snake_ascii(key: &str) -> String {
    let chars: Vec<char> = key
        .chars()
        .filter(|&c| {
            let code = c as u32;
            code > 0x1F && code != 0x7F
        })
        .collect();
    let mut out = String::with_capacity(chars.len() + 4);
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '-' || ch == '.' || ch == '/' || ch == ' ' || ch == '_' {
            if !out.ends_with('_') && !out.is_empty() {
                out.push('_');
            }
            continue;
        }
        if ch.is_ascii_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            let is_camel_boundary = (prev.is_ascii_lowercase() || prev.is_ascii_digit())
                || (prev.is_ascii_uppercase() && next_is_lower);
            if is_camel_boundary && !out.ends_with('_') && !out.is_empty() {
                out.push('_');
            }
        }
        out.push(ch.to_ascii_lowercase());
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Returns `true` if `key` names a credential/secret field whose value must ALWAYS be redacted
/// to `"REDACTED"` (even under `--raw-id`).
pub fn is_sensitive_context_key(key: &str) -> bool {
    let norm = normalize_snake_ascii(key);
    if norm.is_empty() {
        return false;
    }

    const SENSITIVE_SUBSTRINGS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "api_key",
        "apikey",
        "psk",
        "private_key",
        "privatekey",
        "privkey",
        "credential",
        "authorization",
        "cookie",
        "bearer",
        "access_key",
        "accesskey",
        "session_key",
        "sessionkey",
        "ssh_key",
        "sshkey",
    ];
    if SENSITIVE_SUBSTRINGS
        .iter()
        .any(|needle| norm.contains(needle))
    {
        return true;
    }

    norm.split('_').any(|word| {
        word == "auth"
            || word == "oauth"
            || word == "authn"
            || word == "authz"
            || (word.starts_with("auth") && !word.starts_with("author"))
            || word.ends_with("auth")
    })
}

fn is_host_context_key(key: &str) -> bool {
    let norm = normalize_snake_ascii(key);
    norm == "hostname"
        || norm == "host_name"
        || norm.ends_with("_hostname")
        || norm.ends_with("_host_name")
}

fn is_serial_context_key(key: &str) -> bool {
    let norm = normalize_snake_ascii(key);
    norm == "serial"
        || norm == "serial_number"
        || norm == "serialnumber"
        || norm.ends_with("_serial")
        || norm.ends_with("_serial_number")
        || norm.ends_with("_serialnumber")
}

/// Returns `true` if `key` names a hostname or hardware serial field that must be scrubbed
/// when `--redact` is active.
pub fn is_serial_or_host_context_key(key: &str) -> bool {
    is_host_context_key(key) || is_serial_context_key(key)
}

fn join_dotted_path(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{prefix}.{key}")
    }
}

fn validate_bounds_only(value: &Value, depth: usize, nodes: &mut usize) -> Result<(), String> {
    *nodes += 1;
    if *nodes > MAX_CONTEXT_JSON_NODES {
        return Err(format!(
            "context JSON exceeds maximum node count of {MAX_CONTEXT_JSON_NODES}"
        ));
    }

    match value {
        Value::Object(map) => {
            if depth > MAX_CONTEXT_JSON_DEPTH {
                return Err(format!(
                    "context JSON exceeds maximum nesting depth of {MAX_CONTEXT_JSON_DEPTH}"
                ));
            }
            for (k, v) in map {
                if k.len() > MAX_CONTEXT_STRING_LEN {
                    return Err(format!(
                        "context JSON key exceeds maximum length of {MAX_CONTEXT_STRING_LEN} bytes"
                    ));
                }
                let next_depth = match v {
                    Value::Object(_) | Value::Array(_) => depth + 1,
                    _ => depth,
                };
                validate_bounds_only(v, next_depth, nodes)?;
            }
            Ok(())
        }
        Value::Array(arr) => {
            if depth > MAX_CONTEXT_JSON_DEPTH {
                return Err(format!(
                    "context JSON exceeds maximum nesting depth of {MAX_CONTEXT_JSON_DEPTH}"
                ));
            }
            for item in arr {
                let next_depth = match item {
                    Value::Object(_) | Value::Array(_) => depth + 1,
                    _ => depth,
                };
                validate_bounds_only(item, next_depth, nodes)?;
            }
            Ok(())
        }
        Value::String(s) => {
            if s.len() > MAX_CONTEXT_STRING_LEN {
                return Err(format!(
                    "context JSON string exceeds maximum length of {MAX_CONTEXT_STRING_LEN} bytes"
                ));
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn sanitize_context_value(
    value: Value,
    depth: usize,
    path: &str,
    nodes: &mut usize,
    redacted_keys: &mut BTreeSet<String>,
) -> Result<Value, String> {
    *nodes += 1;
    if *nodes > MAX_CONTEXT_JSON_NODES {
        return Err(format!(
            "context JSON exceeds maximum node count of {MAX_CONTEXT_JSON_NODES}"
        ));
    }

    match value {
        Value::Object(map) => {
            if depth > MAX_CONTEXT_JSON_DEPTH {
                return Err(format!(
                    "context JSON exceeds maximum nesting depth of {MAX_CONTEXT_JSON_DEPTH}"
                ));
            }
            let mut out = Map::with_capacity(map.len());
            for (raw_k, v) in map {
                if raw_k.len() > MAX_CONTEXT_STRING_LEN {
                    return Err(format!(
                        "context JSON key exceeds maximum length of {MAX_CONTEXT_STRING_LEN} bytes"
                    ));
                }
                let clean_k = sanitize_control_chars(&raw_k);
                let field_path = join_dotted_path(path, &clean_k);
                let next_depth = match &v {
                    Value::Object(_) | Value::Array(_) => depth + 1,
                    _ => depth,
                };

                if is_sensitive_context_key(&raw_k) || is_sensitive_context_key(&clean_k) {
                    // Enforce structural/length bounds on the hidden subtree before replacing
                    // with "REDACTED" so oversized payloads cannot hide behind sensitive keys.
                    validate_bounds_only(&v, next_depth, nodes)?;
                    redacted_keys.insert(field_path);
                    out.insert(clean_k, Value::String("REDACTED".to_string()));
                } else {
                    let clean_v =
                        sanitize_context_value(v, next_depth, &field_path, nodes, redacted_keys)?;
                    out.insert(clean_k, clean_v);
                }
            }
            Ok(Value::Object(out))
        }
        Value::Array(arr) => {
            if depth > MAX_CONTEXT_JSON_DEPTH {
                return Err(format!(
                    "context JSON exceeds maximum nesting depth of {MAX_CONTEXT_JSON_DEPTH}"
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.into_iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                let next_depth = match &item {
                    Value::Object(_) | Value::Array(_) => depth + 1,
                    _ => depth,
                };
                out.push(sanitize_context_value(
                    item,
                    next_depth,
                    &item_path,
                    nodes,
                    redacted_keys,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::String(s) => {
            if s.len() > MAX_CONTEXT_STRING_LEN {
                return Err(format!(
                    "context JSON string exceeds maximum length of {MAX_CONTEXT_STRING_LEN} bytes"
                ));
            }
            Ok(Value::String(sanitize_control_chars(&s)))
        }
        other => Ok(other),
    }
}

/// Validate a parsed JSON value as a bounded root object, sanitize all control characters,
/// unconditionally scrub sensitive credential keys, and resolve/validate `correlation_id`.
pub fn validate_and_sanitize_context_value(
    raw: Value,
    correlation_id: Option<&str>,
) -> Result<BatchContextV1, String> {
    let cli_correlation_id = match correlation_id {
        Some(cid) => Some(validate_correlation_id(cid)?),
        None => None,
    };

    let map = match raw {
        Value::Object(m) => m,
        _ => return Err("context JSON root must be a JSON object".to_string()),
    };

    let mut nodes: usize = 1; // Root object itself counts as node #1.
    let mut fields = BTreeMap::new();
    let mut redacted_set = BTreeSet::new();
    let mut json_correlation_id: Option<String> = None;

    for (raw_k, v) in map {
        if raw_k.len() > MAX_CONTEXT_STRING_LEN {
            return Err(format!(
                "context JSON key exceeds maximum length of {MAX_CONTEXT_STRING_LEN} bytes"
            ));
        }

        if raw_k == "correlation_id" {
            nodes += 1;
            if nodes > MAX_CONTEXT_JSON_NODES {
                return Err(format!(
                    "context JSON exceeds maximum node count of {MAX_CONTEXT_JSON_NODES}"
                ));
            }
            match v {
                Value::String(s) => {
                    json_correlation_id = Some(validate_correlation_id(&s)?);
                }
                Value::Null => {}
                _ => {
                    return Err("context JSON field 'correlation_id' must be a string".to_string());
                }
            }
            continue;
        }

        let clean_k = sanitize_control_chars(&raw_k);
        let next_depth = match &v {
            Value::Object(_) | Value::Array(_) => 2,
            _ => 1,
        };

        if is_sensitive_context_key(&raw_k) || is_sensitive_context_key(&clean_k) {
            validate_bounds_only(&v, next_depth, &mut nodes)?;
            redacted_set.insert(clean_k.clone());
            fields.insert(clean_k, Value::String("REDACTED".to_string()));
        } else {
            let clean_v =
                sanitize_context_value(v, next_depth, &clean_k, &mut nodes, &mut redacted_set)?;
            fields.insert(clean_k, clean_v);
        }
    }

    Ok(BatchContextV1 {
        correlation_id: cli_correlation_id.or(json_correlation_id),
        fields,
        redacted_keys: redacted_set.into_iter().collect(),
    })
}

fn looks_like_secret_token(s: &str) -> bool {
    const HIGH_SIGNAL_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "sk_live_",
        "sk-proj-",
        "AKIA",
        "ASIA",
    ];
    HIGH_SIGNAL_PREFIXES
        .iter()
        .any(|prefix| s.starts_with(prefix) && s.len() >= prefix.len() + 12)
}

fn redact_value_recursive<F>(
    value: &mut Value,
    path: &str,
    scrub_str: &mut F,
    redacted_set: &mut BTreeSet<String>,
) where
    F: FnMut(&str) -> String,
{
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let child_path = join_dotted_path(path, k);
                if is_sensitive_context_key(k) {
                    *v = Value::String("REDACTED".to_string());
                    redacted_set.insert(child_path);
                } else if is_host_context_key(k) {
                    if !v.is_null() {
                        *v = Value::String("REDACTED-HOST".to_string());
                        redacted_set.insert(child_path);
                    }
                } else if is_serial_context_key(k) {
                    if !v.is_null() {
                        *v = Value::String("REDACTED".to_string());
                        redacted_set.insert(child_path);
                    }
                } else {
                    redact_value_recursive(v, &child_path, scrub_str, redacted_set);
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter_mut().enumerate() {
                let item_path = format!("{path}[{idx}]");
                redact_value_recursive(item, &item_path, scrub_str, redacted_set);
            }
        }
        Value::String(s) if s != "REDACTED" && s != "REDACTED-HOST" => {
            let scrubbed = sanitize_control_chars(&scrub_str(s));
            if scrubbed != *s {
                *s = scrubbed;
                redacted_set.insert(path.to_string());
            }
        }
        _ => {}
    }
}

/// Apply `--redact` scrubbing to a `BatchContextV1`:
/// - Overwrites hostname keys (`is_serial_or_host_context_key`) with `"REDACTED-HOST"` and serial
///   keys with `"REDACTED"`.
/// - Defense-in-depth: ensures any sensitive key is `"REDACTED"`.
/// - Applies `scrub_str` to all other string values, preserving non-sensitive batch metadata
///   (`batch_id`, `step_id`, `workload`, `stop_reason`, etc.) and `correlation_id` unless it
///   contains a secret or scrubbed host/serial string.
/// - Records all scrubbed key paths in `ctx.redacted_keys` (sorted, deduplicated).
pub fn redact_batch_context<F>(ctx: &mut BatchContextV1, mut scrub_str: F)
where
    F: FnMut(&str) -> String,
{
    let mut redacted_set: BTreeSet<String> = ctx.redacted_keys.iter().cloned().collect();

    if let Some(ref mut cid) = ctx.correlation_id {
        if looks_like_secret_token(cid) {
            *cid = "REDACTED".to_string();
            redacted_set.insert("correlation_id".to_string());
        } else {
            let scrubbed = sanitize_control_chars(&scrub_str(cid));
            if scrubbed != *cid {
                *cid = scrubbed;
                redacted_set.insert("correlation_id".to_string());
            }
        }
    }

    for (k, v) in ctx.fields.iter_mut() {
        if is_sensitive_context_key(k) {
            *v = Value::String("REDACTED".to_string());
            redacted_set.insert(k.clone());
        } else if is_host_context_key(k) {
            if !v.is_null() {
                *v = Value::String("REDACTED-HOST".to_string());
                redacted_set.insert(k.clone());
            }
        } else if is_serial_context_key(k) {
            if !v.is_null() {
                *v = Value::String("REDACTED".to_string());
                redacted_set.insert(k.clone());
            }
        } else {
            redact_value_recursive(v, k, &mut scrub_str, &mut redacted_set);
        }
    }

    ctx.redacted_keys = redacted_set.into_iter().collect();
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn correlation_id_accepts_valid_and_rejects_malicious() {
        assert_eq!(
            validate_correlation_id("batch-2026.12_step01").unwrap(),
            "batch-2026.12_step01"
        );
        let max_valid = "a".repeat(MAX_CORRELATION_ID_LEN);
        assert_eq!(validate_correlation_id(&max_valid).unwrap(), max_valid);

        let invalid_cases = [
            "",
            ".",
            "..",
            "../evil",
            "foo..bar",
            "bad id",
            " leading",
            "trailing ",
            "a/b",
            "a\\b",
            "has\x00nul",
            "has\nnewline",
            "has\ttab",
            "bad:char",
        ];
        for bad in invalid_cases {
            assert!(
                validate_correlation_id(bad).is_err(),
                "expected rejection for correlation_id {bad:?}"
            );
        }
        assert!(validate_correlation_id(&"a".repeat(MAX_CORRELATION_ID_LEN + 1)).is_err());
    }

    #[test]
    fn sensitive_key_detection_covers_all_required_patterns_and_avoids_false_positives() {
        let sensitive = [
            "password",
            "BMC_PASSWORD",
            "dbPassword",
            "passwd",
            "ipmi_passwd",
            "secret",
            "client_secret",
            "token",
            "auth_token",
            "api_key",
            "api-key",
            "apiKey",
            "apikey",
            "psk",
            "udp_psk",
            "private_key",
            "privateKey",
            "privkey",
            "credential",
            "bmc_credentials",
            "auth",
            "bmc_auth",
            "authHeader",
            "x-auth",
            "authorization",
            "cookie",
            "session_cookie",
            "bearer",
            "access_key",
            "accessKey",
            "session_key",
            "sessionKey",
            "ssh_key",
            "sshKey",
            "passphrase",
            "pass\x00word",
        ];
        for key in sensitive {
            assert!(
                is_sensitive_context_key(key),
                "expected sensitive key match for {key:?}"
            );
        }

        let safe = [
            "batch_id",
            "step_id",
            "workload",
            "stop_reason",
            "author",
            "operator",
            "hostname",
            "serial_number",
            "bios_version",
            "profile",
            "iteration",
            "notes",
        ];
        for key in safe {
            assert!(
                !is_sensitive_context_key(key),
                "unexpected sensitive key match for {key:?}"
            );
        }
    }

    #[test]
    fn serial_and_host_key_detection_matches_expected_names() {
        for key in [
            "hostname",
            "HOSTNAME",
            "host_name",
            "host-name",
            "hostName",
            "node_hostname",
            "target_host_name",
            "serial",
            "SERIAL",
            "serial_number",
            "serial-number",
            "serialNumber",
            "dimm_serial",
            "chassis_serial_number",
            "boardSerial",
        ] {
            assert!(
                is_serial_or_host_context_key(key),
                "expected serial/host match for {key:?}"
            );
        }

        for key in [
            "host_arch",
            "batch_id",
            "step_id",
            "workload",
            "stop_reason",
        ] {
            assert!(
                !is_serial_or_host_context_key(key),
                "unexpected serial/host match for {key:?}"
            );
        }
    }

    #[test]
    fn validate_context_rejects_non_object_roots() {
        for bad in [
            json!([]),
            json!([1, 2]),
            json!("str"),
            json!(42),
            json!(true),
            json!(null),
        ] {
            assert!(
                validate_and_sanitize_context_value(bad, None).is_err(),
                "non-object root must be rejected"
            );
        }
    }

    #[test]
    fn validate_context_enforces_depth_node_and_string_limits() {
        // Exact depth 8 passes; depth 9 fails.
        let mut depth8 = json!({"leaf": "ok"});
        for i in 0..7 {
            depth8 = json!({ format!("lvl{i}"): depth8 });
        }
        assert!(validate_and_sanitize_context_value(depth8.clone(), None).is_ok());

        let depth9 = json!({ "outer": depth8 });
        assert!(validate_and_sanitize_context_value(depth9, None).is_err());

        // Exact 512 nodes (root + 511 entries) passes; 513 nodes fails.
        let mut map511 = Map::new();
        for i in 0..511 {
            map511.insert(format!("k{i:03}"), json!(i));
        }
        assert!(validate_and_sanitize_context_value(Value::Object(map511.clone()), None).is_ok());
        map511.insert("k511".to_string(), json!(511));
        assert!(validate_and_sanitize_context_value(Value::Object(map511), None).is_err());

        // Oversized tree hidden under a sensitive key must still be rejected.
        let mut huge_secret = Map::new();
        for i in 0..512 {
            huge_secret.insert(format!("s{i:03}"), json!(i));
        }
        assert!(validate_and_sanitize_context_value(
            json!({ "secret": Value::Object(huge_secret) }),
            None
        )
        .is_err());

        // Exact 4096-byte string passes; 4097 bytes fails (both value and key).
        let ok_str = "x".repeat(MAX_CONTEXT_STRING_LEN);
        assert!(validate_and_sanitize_context_value(json!({ "note": ok_str }), None).is_ok());
        let bad_str = "x".repeat(MAX_CONTEXT_STRING_LEN + 1);
        assert!(validate_and_sanitize_context_value(json!({ "note": bad_str }), None).is_err());
        let bad_key = "k".repeat(MAX_CONTEXT_STRING_LEN + 1);
        let mut bad_key_map = Map::new();
        bad_key_map.insert(bad_key, json!("v"));
        assert!(validate_and_sanitize_context_value(Value::Object(bad_key_map), None).is_err());
    }

    #[test]
    fn validate_context_sanitizes_control_chars_scrubs_secrets_and_promotes_correlation_id() {
        let raw = json!({
            "correlation_id": "run-2026-01",
            "batch_id": "b-42\nnext",
            "bad\x00key": "val\x1fend\x7f",
            "api_key": "live-key-123",
            "bmc_password": "pw",
            "auth_token": "tok",
            "nested": {
                "secret": "nested-val",
                "workload": "mprime"
            },
            "steps": [
                { "private_key": "pem-body", "step_id": "mem-1" }
            ]
        });

        let ctx = validate_and_sanitize_context_value(raw, None).unwrap();
        assert_eq!(ctx.correlation_id.as_deref(), Some("run-2026-01"));
        assert!(!ctx.fields.contains_key("correlation_id"));
        assert_eq!(ctx.fields["batch_id"], json!("b-42\u{FFFD}next"));
        assert_eq!(
            ctx.fields["bad\u{FFFD}key"],
            json!("val\u{FFFD}end\u{FFFD}")
        );
        assert_eq!(ctx.fields["api_key"], json!("REDACTED"));
        assert_eq!(ctx.fields["bmc_password"], json!("REDACTED"));
        assert_eq!(ctx.fields["auth_token"], json!("REDACTED"));
        assert_eq!(ctx.fields["nested"]["secret"], json!("REDACTED"));
        assert_eq!(ctx.fields["nested"]["workload"], json!("mprime"));
        assert_eq!(ctx.fields["steps"][0]["private_key"], json!("REDACTED"));
        assert_eq!(ctx.fields["steps"][0]["step_id"], json!("mem-1"));
        assert_eq!(
            ctx.redacted_keys,
            vec![
                "api_key".to_string(),
                "auth_token".to_string(),
                "bmc_password".to_string(),
                "nested.secret".to_string(),
                "steps[0].private_key".to_string(),
            ]
        );

        // CLI correlation_id overrides valid JSON correlation_id.
        let cli_win = validate_and_sanitize_context_value(
            json!({"correlation_id": "from-json", "batch_id": "b-1"}),
            Some("from-cli"),
        )
        .unwrap();
        assert_eq!(cli_win.correlation_id.as_deref(), Some("from-cli"));

        // Invalid correlation_id inside JSON is rejected.
        assert!(
            validate_and_sanitize_context_value(json!({"correlation_id": "../evil"}), None)
                .is_err()
        );
        assert!(
            validate_and_sanitize_context_value(json!({"correlation_id": 12345}), None).is_err()
        );
    }

    #[test]
    fn redact_batch_context_scrubs_host_serial_and_embedded_values_while_preserving_metadata() {
        let raw = json!({
            "batch_id": "b-42",
            "step_id": "mem-1",
            "workload": "mprime",
            "stop_reason": "edac_ue",
            "hostname": "srv-alpha.example.invalid",
            "dimm_serial": "SN-DIMM-98765",
            "nested": {
                "host_name": "srv-alpha",
                "chassis_serial_number": "CH-55555",
                "note": "fault observed on srv-alpha (SN-DIMM-98765)"
            },
            "api_key": "top-secret"
        });
        let mut ctx = validate_and_sanitize_context_value(raw, Some("corr-2026-42")).unwrap();

        redact_batch_context(&mut ctx, |s| {
            s.replace("srv-alpha.example.invalid", "REDACTED-HOST")
                .replace("srv-alpha", "REDACTED-HOST")
                .replace("SN-DIMM-98765", "REDACTED")
        });

        assert_eq!(ctx.correlation_id.as_deref(), Some("corr-2026-42"));
        assert_eq!(ctx.fields["batch_id"], json!("b-42"));
        assert_eq!(ctx.fields["step_id"], json!("mem-1"));
        assert_eq!(ctx.fields["workload"], json!("mprime"));
        assert_eq!(ctx.fields["stop_reason"], json!("edac_ue"));
        assert_eq!(ctx.fields["api_key"], json!("REDACTED"));
        assert_eq!(ctx.fields["hostname"], json!("REDACTED-HOST"));
        assert_eq!(ctx.fields["dimm_serial"], json!("REDACTED"));
        assert_eq!(ctx.fields["nested"]["host_name"], json!("REDACTED-HOST"));
        assert_eq!(
            ctx.fields["nested"]["chassis_serial_number"],
            json!("REDACTED")
        );
        assert_eq!(
            ctx.fields["nested"]["note"],
            json!("fault observed on REDACTED-HOST (REDACTED)")
        );
        assert_eq!(
            ctx.redacted_keys,
            vec![
                "api_key".to_string(),
                "dimm_serial".to_string(),
                "hostname".to_string(),
                "nested.chassis_serial_number".to_string(),
                "nested.host_name".to_string(),
                "nested.note".to_string(),
            ]
        );
    }

    #[test]
    fn redact_batch_context_redacts_secret_like_correlation_id() {
        let mut ctx = validate_and_sanitize_context_value(
            json!({"batch_id": "b-9"}),
            Some("ghp_0123456789abcdef0123456789abcdef"),
        )
        .unwrap();
        redact_batch_context(&mut ctx, |s| s.to_string());
        assert_eq!(ctx.correlation_id.as_deref(), Some("REDACTED"));
        assert!(ctx.redacted_keys.contains(&"correlation_id".to_string()));
        assert_eq!(ctx.fields["batch_id"], json!("b-9"));
    }
}

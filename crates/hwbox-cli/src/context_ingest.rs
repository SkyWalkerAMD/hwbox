//! Stress-batch context ingestion (`--context-json <path|inline>` and `--correlation-id <id>`),
//! deterministic `context.json` serialization, and `GRAB_SUMMARY.txt` rendering.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use hwbox_os::read_regular_file_bounded;
use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::context::{
    validate_and_sanitize_context_value, validate_correlation_id, BatchContextV1,
    MAX_CONTEXT_JSON_BYTES,
};
use serde_json::Value;

const MAX_SUMMARY_FIELDS: usize = 16;
const MAX_SUMMARY_REDACTED_KEYS: usize = 16;
const MAX_SUMMARY_VALUE_BYTES: usize = 160;

fn is_non_object_json_literal(trimmed: &str) -> bool {
    if trimmed.starts_with('[') {
        return true;
    }
    if trimmed.len() > MAX_CONTEXT_JSON_BYTES {
        return false;
    }
    matches!(
        serde_json::from_str::<Value>(trimmed),
        Ok(Value::Array(_) | Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_))
    )
}

/// Load and validate optional stress-batch context from `--context-json <path|inline>` and/or
/// `--correlation-id <id>`.
///
/// - Inline JSON is recognized when the trimmed `--context-json` argument starts with `{`.
/// - File paths are strictly verified via `symlink_metadata` (rejecting symlinks, directories,
///   FIFOs/devices, and files > 64 KiB) and opened via `hwbox_os::read_regular_file_bounded`
///   (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC` on Unix).
/// - Sensitive keys are ALWAYS replaced with `"REDACTED"` regardless of `--raw-id`.
#[allow(dead_code)]
pub fn load_context_from_arg(
    context_json_arg: Option<&str>,
    correlation_id_arg: Option<&str>,
) -> Result<Option<BatchContextV1>, String> {
    match (context_json_arg, correlation_id_arg) {
        (None, None) => Ok(None),
        (None, Some(cid)) => {
            let valid_cid = validate_correlation_id(cid)?;
            Ok(Some(BatchContextV1 {
                correlation_id: Some(valid_cid),
                fields: BTreeMap::new(),
                redacted_keys: Vec::new(),
            }))
        }
        (Some(raw_arg), cid_opt) => {
            let trimmed = raw_arg.trim();
            if trimmed.is_empty() {
                return Err("--context-json must not be empty".to_string());
            }

            let parsed: Value = if trimmed.starts_with('{') {
                if raw_arg.len() > MAX_CONTEXT_JSON_BYTES {
                    return Err(format!(
                        "--context-json inline payload exceeds {MAX_CONTEXT_JSON_BYTES} bytes limit ({} bytes)",
                        raw_arg.len()
                    ));
                }
                serde_json::from_str(trimmed)
                    .map_err(|e| format!("invalid --context-json inline JSON: {e}"))?
            } else {
                let path = Path::new(raw_arg);
                let meta = match fs::symlink_metadata(path) {
                    Ok(m) => m,
                    Err(e)
                        if e.kind() != ErrorKind::PermissionDenied
                            && is_non_object_json_literal(trimmed) =>
                    {
                        return Err("--context-json root must be a JSON object".to_string());
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        return Err(format!(
                            "failed to open --context-json file '{}': {e}",
                            path.display()
                        ));
                    }
                    Err(e) => {
                        return Err(format!(
                            "failed to inspect --context-json file '{}': {e}",
                            path.display()
                        ));
                    }
                };

                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to read symlink --context-json file '{}'",
                        path.display()
                    ));
                }
                if !meta.file_type().is_file() {
                    return Err(format!(
                        "--context-json path '{}' is not a regular file",
                        path.display()
                    ));
                }
                if meta.len() > MAX_CONTEXT_JSON_BYTES as u64 {
                    return Err(format!(
                        "--context-json file '{}' exceeds {MAX_CONTEXT_JSON_BYTES} bytes limit ({} bytes)",
                        path.display(),
                        meta.len()
                    ));
                }

                let bytes = read_regular_file_bounded(path, MAX_CONTEXT_JSON_BYTES).ok_or_else(
                    || {
                        format!(
                            "failed to safely read --context-json file '{}' (must be a regular non-symlink file <= {MAX_CONTEXT_JSON_BYTES} bytes)",
                            path.display()
                        )
                    },
                )?;
                let text = String::from_utf8(bytes).map_err(|e| {
                    format!(
                        "--context-json file '{}' is not valid UTF-8: {e}",
                        path.display()
                    )
                })?;
                serde_json::from_str(&text).map_err(|e| {
                    format!(
                        "invalid JSON in --context-json file '{}': {e}",
                        path.display()
                    )
                })?
            };

            let ctx = validate_and_sanitize_context_value(parsed, cid_opt)?;
            Ok(Some(ctx))
        }
    }
}

/// Serialize `BatchContextV1` as deterministic pretty-printed UTF-8 JSON with a trailing LF (`\n`)
/// for `<root>/context.json`.
#[allow(dead_code)]
pub fn render_context_json_bytes(ctx: &BatchContextV1) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(ctx)
        .map_err(|e| format!("failed to serialize context.json: {e}"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn truncate_summary_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let budget = max_bytes.saturating_sub(3);
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn format_compact_value(val: &Value) -> String {
    let raw = match val {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_else(|_| "<unprintable>".to_string()),
    };
    let clean = sanitize_control_chars(&raw);
    truncate_summary_utf8(&clean, MAX_SUMMARY_VALUE_BYTES)
}

/// Render compact, control-character-safe human-readable summary lines for `GRAB_SUMMARY.txt`.
#[allow(dead_code)]
pub fn render_context_summary_lines(ctx: &BatchContextV1) -> Vec<String> {
    if ctx.is_empty() {
        return Vec::new();
    }

    let mut lines = Vec::new();
    if let Some(ref cid) = ctx.correlation_id {
        lines.push(format!("Correlation ID:  {}", sanitize_control_chars(cid)));
    }
    if !ctx.fields.is_empty() {
        lines.push(format!(
            "Context Fields:  {} top-level key(s)",
            ctx.fields.len()
        ));
        for (k, v) in ctx.fields.iter().take(MAX_SUMMARY_FIELDS) {
            let clean_k = sanitize_control_chars(k);
            let compact_v = format_compact_value(v);
            lines.push(format!("  {clean_k}: {compact_v}"));
        }
        if ctx.fields.len() > MAX_SUMMARY_FIELDS {
            lines.push(format!(
                "  ... (+{} more field(s) in context.json)",
                ctx.fields.len() - MAX_SUMMARY_FIELDS
            ));
        }
    }
    if !ctx.redacted_keys.is_empty() {
        let mut shown: Vec<String> = ctx
            .redacted_keys
            .iter()
            .take(MAX_SUMMARY_REDACTED_KEYS)
            .map(|k| sanitize_control_chars(k))
            .collect();
        if ctx.redacted_keys.len() > MAX_SUMMARY_REDACTED_KEYS {
            shown.push(format!(
                "... (+{} more)",
                ctx.redacted_keys.len() - MAX_SUMMARY_REDACTED_KEYS
            ));
        }
        lines.push(format!("Redacted Keys:   {}", shown.join(", ")));
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use hwbox_proto::context::{
        redact_batch_context, MAX_CONTEXT_JSON_DEPTH, MAX_CONTEXT_JSON_NODES,
        MAX_CORRELATION_ID_LEN,
    };
    use hwbox_proto::hash::sha256_hex;
    use serde_json::json;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!("hwbox-ctx-test-{label}-{pid}-{seq}"));
            fs::create_dir_all(&dir).expect("create test temp dir");
            Self { path: dir }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn load_context_none_and_correlation_only() {
        assert_eq!(load_context_from_arg(None, None).unwrap(), None);

        let cid_only = load_context_from_arg(None, Some("stress-batch_01.step-2"))
            .unwrap()
            .expect("expected Some(BatchContextV1)");
        assert_eq!(
            cid_only.correlation_id.as_deref(),
            Some("stress-batch_01.step-2")
        );
        assert!(cid_only.fields.is_empty());
        assert!(cid_only.redacted_keys.is_empty());

        for bad_cid in [
            "",
            "../evil",
            "bad id",
            &"x".repeat(MAX_CORRELATION_ID_LEN + 1),
        ] {
            assert!(
                load_context_from_arg(None, Some(bad_cid)).is_err(),
                "expected invalid correlation_id {bad_cid:?} to fail"
            );
        }
    }

    #[test]
    fn load_context_inline_json_and_correlation_id() {
        let inline = r#"  {"batch_id":"b-42","step_id":"mem-1","workload":"mprime","stop_reason":"edac_ue"} "#;
        let ctx = load_context_from_arg(Some(inline), Some("corr-b42"))
            .unwrap()
            .expect("expected Some(BatchContextV1)");

        assert_eq!(ctx.correlation_id.as_deref(), Some("corr-b42"));
        assert_eq!(ctx.fields["batch_id"], json!("b-42"));
        assert_eq!(ctx.fields["step_id"], json!("mem-1"));
        assert_eq!(ctx.fields["workload"], json!("mprime"));
        assert_eq!(ctx.fields["stop_reason"], json!("edac_ue"));
        assert!(ctx.redacted_keys.is_empty());
    }

    #[test]
    fn load_context_rejects_empty_oversized_invalid_and_non_object_inline() {
        assert!(load_context_from_arg(Some(""), None).is_err());
        assert!(load_context_from_arg(Some("   \t\n "), None).is_err());
        assert!(load_context_from_arg(Some("{not valid json"), None).is_err());

        for non_obj in ["[1,2,3]", "[]", "null", "true", "false", "42", r#""text""#] {
            let err = load_context_from_arg(Some(non_obj), None).unwrap_err();
            assert!(
                err.contains("must be a JSON object"),
                "expected JSON object error for {non_obj}, got: {err}"
            );
        }

        let oversized_inline = format!(r#"{{"pad":"{}"}}"#, "a".repeat(MAX_CONTEXT_JSON_BYTES));
        assert!(oversized_inline.len() > MAX_CONTEXT_JSON_BYTES);
        let err = load_context_from_arg(Some(&oversized_inline), None).unwrap_err();
        assert!(err.contains("exceeds"), "got: {err}");
    }

    #[test]
    fn load_context_file_valid_missing_directory_non_utf8_and_oversized() {
        let tmp = TempDirGuard::new("files");

        // Valid regular file.
        let valid_path = tmp.path().join("ctx.json");
        fs::write(
            &valid_path,
            br#"{"batch_id":"b-99","step_id":"cpu-2","workload":"linpack","stop_reason":"thermal"}"#,
        )
        .unwrap();
        let ctx = load_context_from_arg(Some(valid_path.to_str().unwrap()), Some("corr-file-1"))
            .unwrap()
            .unwrap();
        assert_eq!(ctx.correlation_id.as_deref(), Some("corr-file-1"));
        assert_eq!(ctx.fields["batch_id"], json!("b-99"));
        assert_eq!(ctx.fields["workload"], json!("linpack"));

        // Missing file.
        let missing_path = tmp.path().join("does-not-exist.json");
        assert!(load_context_from_arg(Some(missing_path.to_str().unwrap()), None).is_err());

        // Directory path rejected as non-regular file.
        let dir_err = load_context_from_arg(Some(tmp.path().to_str().unwrap()), None).unwrap_err();
        assert!(dir_err.contains("not a regular file"), "got: {dir_err}");

        // Non-UTF-8 file rejected.
        let bad_utf8 = tmp.path().join("bad_utf8.json");
        fs::write(&bad_utf8, [0x7b, 0xff, 0xfe, 0x7d]).unwrap();
        let utf8_err = load_context_from_arg(Some(bad_utf8.to_str().unwrap()), None).unwrap_err();
        assert!(utf8_err.contains("UTF-8"), "got: {utf8_err}");

        // Non-object JSON inside file rejected.
        let arr_file = tmp.path().join("array.json");
        fs::write(&arr_file, b"[1, 2, 3]").unwrap();
        let arr_err = load_context_from_arg(Some(arr_file.to_str().unwrap()), None).unwrap_err();
        assert!(arr_err.contains("JSON object"), "got: {arr_err}");

        // Exact 64 KiB file accepted (padded with spaces, short string values).
        let exact_file = tmp.path().join("exact_64k.json");
        let base = br#"{"batch_id":"b-exact"}"#;
        let mut exact_buf = Vec::with_capacity(MAX_CONTEXT_JSON_BYTES);
        exact_buf.extend_from_slice(base);
        exact_buf.resize(MAX_CONTEXT_JSON_BYTES, b' ');
        fs::write(&exact_file, &exact_buf).unwrap();
        let exact_ctx = load_context_from_arg(Some(exact_file.to_str().unwrap()), None)
            .unwrap()
            .unwrap();
        assert_eq!(exact_ctx.fields["batch_id"], json!("b-exact"));

        // Oversized (> 64 KiB) file rejected.
        let over_file = tmp.path().join("over_64k.json");
        exact_buf.push(b' ');
        assert_eq!(exact_buf.len(), MAX_CONTEXT_JSON_BYTES + 1);
        fs::write(&over_file, &exact_buf).unwrap();
        let over_err = load_context_from_arg(Some(over_file.to_str().unwrap()), None).unwrap_err();
        assert!(over_err.contains("exceeds"), "got: {over_err}");
    }

    #[test]
    fn load_context_rejects_symlink_file() {
        let tmp = TempDirGuard::new("symlink");
        let target = tmp.path().join("real.json");
        fs::write(&target, br#"{"batch_id":"b-link"}"#).unwrap();
        let link = tmp.path().join("link.json");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &link).expect("create unix symlink");
            let err = load_context_from_arg(Some(link.to_str().unwrap()), None).unwrap_err();
            assert!(err.contains("symlink"), "got: {err}");
        }

        #[cfg(windows)]
        {
            match std::os::windows::fs::symlink_file(&target, &link) {
                Ok(()) => {
                    let err =
                        load_context_from_arg(Some(link.to_str().unwrap()), None).unwrap_err();
                    assert!(err.contains("symlink"), "got: {err}");
                }
                Err(e)
                    if e.kind() == ErrorKind::PermissionDenied
                        || e.raw_os_error() == Some(1314) =>
                {
                    // Unprivileged Windows environment without Developer Mode symlink privilege.
                }
                Err(e) => panic!("unexpected error creating symlink: {e}"),
            }
        }
    }

    #[test]
    fn attack_vectors_depth_nodes_control_chars_secrets_and_redaction() {
        // 1. Deep nesting (> MAX_CONTEXT_JSON_DEPTH = 8) rejected.
        let mut deep = String::new();
        for i in 0..=MAX_CONTEXT_JSON_DEPTH {
            deep.push_str(&format!(r#"{{"d{i}":"#));
        }
        deep.push('1');
        for _ in 0..=MAX_CONTEXT_JSON_DEPTH {
            deep.push('}');
        }
        assert!(load_context_from_arg(Some(&deep), None).is_err());

        // 2. > MAX_CONTEXT_JSON_NODES (512) rejected.
        let mut many_nodes = String::from("{");
        for i in 0..MAX_CONTEXT_JSON_NODES {
            if i > 0 {
                many_nodes.push(',');
            }
            many_nodes.push_str(&format!(r#""k{i}":1"#));
        }
        many_nodes.push('}');
        assert!(load_context_from_arg(Some(&many_nodes), None).is_err());

        // 3. Control chars sanitized & secrets ALWAYS redacted, then hostname/serial scrubbed.
        let payload = r#"{
            "batch_id": "b-42",
            "step_id": "mem-1",
            "workload": "mprime\n--fast",
            "stop_reason": "edac_ue\u0000tail",
            "api_key": "secret-api-key",
            "bmc_password": "secret-bmc-password",
            "auth_token": "secret-auth-token",
            "nested": {
                "secret": "nested-secret-value",
                "hostname": "node-bravo.example.invalid",
                "board_serial": "SN-BOARD-7777"
            },
            "notes": "captured on node-bravo.example.invalid SN-BOARD-7777"
        }"#;
        let mut ctx = load_context_from_arg(Some(payload), Some("corr-sec-1"))
            .unwrap()
            .unwrap();

        assert_eq!(ctx.fields["workload"], json!("mprime\u{FFFD}--fast"));
        assert_eq!(ctx.fields["stop_reason"], json!("edac_ue\u{FFFD}tail"));
        assert_eq!(ctx.fields["api_key"], json!("REDACTED"));
        assert_eq!(ctx.fields["bmc_password"], json!("REDACTED"));
        assert_eq!(ctx.fields["auth_token"], json!("REDACTED"));
        assert_eq!(ctx.fields["nested"]["secret"], json!("REDACTED"));
        assert_eq!(
            ctx.redacted_keys,
            vec![
                "api_key".to_string(),
                "auth_token".to_string(),
                "bmc_password".to_string(),
                "nested.secret".to_string(),
            ]
        );

        redact_batch_context(&mut ctx, |s| {
            s.replace("node-bravo.example.invalid", "REDACTED-HOST")
                .replace("SN-BOARD-7777", "REDACTED")
        });
        assert_eq!(ctx.correlation_id.as_deref(), Some("corr-sec-1"));
        assert_eq!(ctx.fields["batch_id"], json!("b-42"));
        assert_eq!(ctx.fields["step_id"], json!("mem-1"));
        assert_eq!(ctx.fields["nested"]["hostname"], json!("REDACTED-HOST"));
        assert_eq!(ctx.fields["nested"]["board_serial"], json!("REDACTED"));
        assert_eq!(
            ctx.fields["notes"],
            json!("captured on REDACTED-HOST REDACTED")
        );
        let serialized = render_context_json_bytes(&ctx).unwrap();
        let text = String::from_utf8(serialized).unwrap();
        assert!(!text.contains("secret-api-key"));
        assert!(!text.contains("secret-bmc-password"));
        assert!(!text.contains("secret-auth-token"));
        assert!(!text.contains("nested-secret-value"));
        assert!(!text.contains("node-bravo.example.invalid"));
        assert!(!text.contains("SN-BOARD-7777"));
    }

    #[test]
    fn render_context_json_bytes_is_deterministic_lf_and_round_trips() {
        let a = load_context_from_arg(
            Some(r#"{"z_key":"z","a_key":"a","nested":{"b":2,"a":1}}"#),
            Some("corr-det"),
        )
        .unwrap()
        .unwrap();
        let b = load_context_from_arg(
            Some(r#"{"nested":{"a":1,"b":2},"a_key":"a","z_key":"z"}"#),
            Some("corr-det"),
        )
        .unwrap()
        .unwrap();

        let bytes_a = render_context_json_bytes(&a).unwrap();
        let bytes_b = render_context_json_bytes(&b).unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(sha256_hex(&bytes_a), sha256_hex(&bytes_b));
        assert!(!bytes_a.contains(&b'\r'), "output must be pure LF");
        assert!(bytes_a.ends_with(b"\n"), "output must end with trailing LF");

        let round_tripped: BatchContextV1 = serde_json::from_slice(&bytes_a).unwrap();
        assert_eq!(round_tripped, a);
    }

    #[test]
    fn render_context_summary_lines_are_compact_neutral_and_single_line() {
        assert!(render_context_summary_lines(&BatchContextV1::default()).is_empty());

        let ctx = load_context_from_arg(
            Some(
                r#"{"batch_id":"b-42","step_id":"mem-1","workload":"mprime","stop_reason":"edac_ue","api_key":"k"}"#,
            ),
            Some("corr-99"),
        )
        .unwrap()
        .unwrap();

        let lines = render_context_summary_lines(&ctx);
        assert!(lines.iter().any(|l| l.contains("Correlation ID:  corr-99")));
        assert!(lines.iter().any(|l| l.contains("batch_id: b-42")));
        assert!(lines.iter().any(|l| l.contains("workload: mprime")));
        assert!(lines.iter().any(|l| l.contains("Redacted Keys:   api_key")));
        for line in &lines {
            assert!(!line.contains('\n') && !line.contains('\r'));
            assert!(line
                .chars()
                .all(|c| (c as u32) > 0x1F && (c as u32) != 0x7F));
        }

        // Verify field capping and UTF-8-safe value truncation.
        let mut many_fields = BTreeMap::new();
        for i in 0..20 {
            many_fields.insert(format!("f{i:02}"), json!("v".repeat(200)));
        }
        let capped = BatchContextV1 {
            correlation_id: Some("corr-cap".to_string()),
            fields: many_fields,
            redacted_keys: Vec::new(),
        };
        let capped_lines = render_context_summary_lines(&capped);
        assert!(capped_lines
            .iter()
            .any(|l| l.contains("(+4 more field(s) in context.json)")));
        assert!(capped_lines.iter().any(|l| l.ends_with("...")));
    }
}

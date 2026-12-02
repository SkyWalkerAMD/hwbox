//! Machine-readable `hwbox-api-v1` envelope, error codes, and control-character sanitization.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{PRODUCT_NAME, PRODUCT_VERSION};

pub const SUPPORTED_API_VERSION: u32 = 1;

/// Replace ASCII control characters (`0x00..=0x1F` and `0x7F`) with U+FFFD (`\u{FFFD}`).
pub fn sanitize_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if code <= 0x1F || code == 0x7F {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Recursively sanitize all string values and object keys in a JSON value.
pub fn sanitize_json_value(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(sanitize_control_chars(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(sanitize_control_chars(&k), sanitize_json_value(v));
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// Validate `--request-id`: `^[A-Za-z0-9._-]{1,64}$`.
pub fn is_valid_request_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Parse `--api` version string: positive integer with NO leading zeros.
pub fn parse_api_version(s: &str) -> Result<u32, &'static str> {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("api version must be a positive integer without leading zeros");
    }
    s.parse::<u32>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or("api version out of range")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiMode {
    Ro,
    Rw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    Usage,
    UnsupportedApiVersion,
    NotFound,
    NotReady,
    PermissionDenied,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: ApiErrorCode,
    pub reason: Option<String>,
    pub changed: String,
    pub product_exit: Option<i32>,
    pub message: String,
    pub details: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiEnvelope {
    pub api: u32,
    pub action: String,
    pub ok: bool,
    pub product: String,
    pub product_version: String,
    pub request_id: Option<String>,
    pub mode: ApiMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl ApiEnvelope {
    pub fn ok(
        action: impl Into<String>,
        request_id: Option<String>,
        mode: ApiMode,
        data: Value,
    ) -> Self {
        Self {
            api: SUPPORTED_API_VERSION,
            action: sanitize_control_chars(&action.into()),
            ok: true,
            product: PRODUCT_NAME.to_string(),
            product_version: PRODUCT_VERSION.to_string(),
            request_id: request_id.map(|r| sanitize_control_chars(&r)),
            mode,
            data: Some(sanitize_json_value(data)),
            error: None,
        }
    }

    pub fn err(
        action: impl Into<String>,
        request_id: Option<String>,
        mode: ApiMode,
        code: ApiErrorCode,
        reason: Option<String>,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        let details_obj = match sanitize_json_value(details) {
            Value::Object(m) => Value::Object(m),
            other => serde_json::json!({ "value": other }),
        };
        Self {
            api: SUPPORTED_API_VERSION,
            action: sanitize_control_chars(&action.into()),
            ok: false,
            product: PRODUCT_NAME.to_string(),
            product_version: PRODUCT_VERSION.to_string(),
            request_id: request_id.map(|r| sanitize_control_chars(&r)),
            mode,
            data: None,
            error: Some(ApiError {
                code,
                reason: reason.map(|r| sanitize_control_chars(&r)),
                changed: "no".to_string(),
                product_exit: None,
                message: sanitize_control_chars(&message.into()),
                details: details_obj,
            }),
        }
    }

    /// Serialize to a single-line JSON string guaranteed free of unescaped newlines.
    pub fn to_single_line_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            format!(
                r#"{{"api":1,"action":"internal","ok":false,"product":"hwbox","product_version":"{PRODUCT_VERSION}","request_id":null,"mode":"ro","error":{{"code":"internal","reason":"serialization_failed","changed":"no","product_exit":null,"message":"failed to serialize response","details":{{}}}}}}"#
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_replaces_all_c0_and_del() {
        let raw = "a\x00b\x07c\x1fd\x7fe\nf";
        let clean = sanitize_control_chars(raw);
        assert_eq!(clean, "a\u{FFFD}b\u{FFFD}c\u{FFFD}d\u{FFFD}e\u{FFFD}f");
    }

    #[test]
    fn api_version_validation() {
        assert_eq!(parse_api_version("1"), Ok(1));
        assert_eq!(parse_api_version("2"), Ok(2));
        assert!(parse_api_version("0").is_err());
        assert!(parse_api_version("01").is_err());
        assert!(parse_api_version("-1").is_err());
        assert!(parse_api_version("").is_err());
        assert!(parse_api_version("1a").is_err());
    }

    #[test]
    fn request_id_validation() {
        assert!(is_valid_request_id("req-01.abc_XYZ"));
        assert!(!is_valid_request_id(""));
        assert!(!is_valid_request_id("bad id"));
        assert!(!is_valid_request_id(&"a".repeat(65)));
    }

    #[test]
    fn envelope_exclusivity_and_single_line() {
        let ok_env = ApiEnvelope::ok(
            "status",
            Some("req-1".to_string()),
            ApiMode::Ro,
            serde_json::json!({"note": "line1\nline2\x00"}),
        );
        let json = ok_env.to_single_line_json();
        assert!(!json.contains('\n'));
        assert!(json.contains("\\u{fffd}") || json.contains('\u{FFFD}'));
        let parsed: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["ok"], true);
        assert!(parsed.get("data").is_some());
        assert!(parsed.get("error").is_none());
    }
}

//! Archive byte-budget parsing and deterministic truncation report schema (`truncation-v1`).

use serde::{Deserialize, Serialize};

/// Minimum allowed archive byte budget (4 KiB).
pub const MIN_ARCHIVE_BUDGET_BYTES: u64 = 4_096;

/// Maximum allowed archive byte budget (16 GiB).
pub const MAX_ARCHIVE_BUDGET_BYTES: u64 = 16 * 1024 * 1024 * 1024;

const KIB_BYTES: u64 = 1024;
const MIB_BYTES: u64 = 1024 * 1024;
const GIB_BYTES: u64 = 1024 * 1024 * 1024;

/// Action applied to an archive entry while enforcing a target compressed byte budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncationAction {
    HeadTailTruncated,
    Dropped,
    Compacted,
}

impl TruncationAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HeadTailTruncated => "head_tail_truncated",
            Self::Dropped => "dropped",
            Self::Compacted => "compacted",
        }
    }
}

/// Deterministic record of a single entry truncated, compacted, or dropped under byte-budget enforcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TruncatedEntryV1 {
    pub path: String,
    pub action: TruncationAction,
    pub tier: u8,
    pub original_bytes: u64,
    pub retained_bytes: u64,
    pub reason: String,
}

/// Structured archive byte-budget enforcement summary embedded in `manifest.json` (`truncation_report`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TruncationReportV1 {
    pub budget_bytes: u64,
    pub estimated_uncompressed_before_bytes: u64,
    pub final_archive_bytes: u64,
    pub truncated: bool,
    pub dropped_count: u32,
    pub truncated_count: u32,
    #[serde(default)]
    pub entries: Vec<TruncatedEntryV1>,
}

impl TruncationReportV1 {
    /// Construct an initially unmodified truncation report for a given budget and pre-pack estimate.
    pub fn new(budget_bytes: u64, estimated_uncompressed_before_bytes: u64) -> Self {
        Self {
            budget_bytes,
            estimated_uncompressed_before_bytes,
            final_archive_bytes: 0,
            truncated: false,
            dropped_count: 0,
            truncated_count: 0,
            entries: Vec::new(),
        }
    }

    /// Sort `entries` deterministically by path (then tier and action) and synchronize summary counters.
    pub fn normalize(&mut self) {
        self.entries.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.tier.cmp(&b.tier))
                .then_with(|| a.action.cmp(&b.action))
                .then_with(|| a.original_bytes.cmp(&b.original_bytes))
                .then_with(|| a.retained_bytes.cmp(&b.retained_bytes))
                .then_with(|| a.reason.cmp(&b.reason))
        });

        let mut dropped: u32 = 0;
        let mut truncated: u32 = 0;
        for entry in &self.entries {
            match entry.action {
                TruncationAction::Dropped => dropped = dropped.saturating_add(1),
                TruncationAction::HeadTailTruncated | TruncationAction::Compacted => {
                    truncated = truncated.saturating_add(1);
                }
            }
        }
        self.dropped_count = dropped;
        self.truncated_count = truncated;
        self.truncated = !self.entries.is_empty();
    }
}

/// Parse a positive byte-size string with optional case-insensitive IEC binary unit suffix.
///
/// Supported forms:
/// - Positive integer bytes: `"4096"`, `"1048576"`, `"4096B"`, `"4096b"`
/// - Binary (base-1024) suffixes (case-insensitive):
///   - `K`, `KB`, `KiB` -> `1024`
///   - `M`, `MB`, `MiB` -> `1024^2`
///   - `G`, `GB`, `GiB` -> `1024^3`
///
/// Rejects empty, whitespace-only, non-ASCII, negative, signed, fractional, zero,
/// trailing garbage, and `u64`-overflowing inputs.
pub fn parse_byte_size(input: &str) -> Result<u64, String> {
    if !input.is_ascii() {
        return Err(format!(
            "invalid byte size '{input}': non-ASCII characters are not allowed"
        ));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("invalid byte size '': expected positive integer with optional B/K/KB/KiB/M/MB/MiB/G/GB/GiB suffix".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "invalid byte size '{input}': size must be positive"
        ));
    }

    let digit_end = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    let (digits, suffix) = trimmed.split_at(digit_end);
    if digits.is_empty() {
        return Err(format!(
            "invalid byte size '{input}': expected positive integer with optional B/K/KB/KiB/M/MB/MiB/G/GB/GiB suffix"
        ));
    }

    let multiplier = match suffix.to_ascii_lowercase().as_str() {
        "" | "b" => 1u64,
        "k" | "kb" | "kib" => KIB_BYTES,
        "m" | "mb" | "mib" => MIB_BYTES,
        "g" | "gb" | "gib" => GIB_BYTES,
        _ => {
            return Err(format!(
                "invalid byte size '{input}': unsupported unit suffix '{suffix}' (expected B, K/KB/KiB, M/MB/MiB, or G/GB/GiB)"
            ));
        }
    };

    let base = digits
        .parse::<u64>()
        .map_err(|_| format!("invalid byte size '{input}': numeric overflow"))?;
    let total = base
        .checked_mul(multiplier)
        .ok_or_else(|| format!("invalid byte size '{input}': byte count overflows u64"))?;
    if total == 0 {
        return Err(format!(
            "invalid byte size '{input}': size must be greater than 0"
        ));
    }
    Ok(total)
}

/// Parse and range-validate a `--max-archive-bytes` budget within
/// [`MIN_ARCHIVE_BUDGET_BYTES`]..=[`MAX_ARCHIVE_BUDGET_BYTES`].
pub fn parse_max_archive_bytes(input: &str) -> Result<u64, String> {
    let bytes = parse_byte_size(input)?;
    if bytes < MIN_ARCHIVE_BUDGET_BYTES {
        return Err(format!(
            "--max-archive-bytes must be at least {MIN_ARCHIVE_BUDGET_BYTES} bytes (4 KiB), got {bytes} from '{input}'"
        ));
    }
    if bytes > MAX_ARCHIVE_BUDGET_BYTES {
        return Err(format!(
            "--max-archive-bytes must not exceed {MAX_ARCHIVE_BUDGET_BYTES} bytes (16 GiB), got {bytes} from '{input}'"
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_byte_size_accepts_plain_and_case_insensitive_binary_suffixes() {
        assert_eq!(parse_byte_size("1"), Ok(1));
        assert_eq!(parse_byte_size("4096"), Ok(4_096));
        assert_eq!(parse_byte_size("4096B"), Ok(4_096));
        assert_eq!(parse_byte_size("4096b"), Ok(4_096));
        assert_eq!(parse_byte_size(" 1048576 "), Ok(1_048_576));

        assert_eq!(parse_byte_size("4K"), Ok(4 * 1024));
        assert_eq!(parse_byte_size("4k"), Ok(4 * 1024));
        assert_eq!(parse_byte_size("4KB"), Ok(4 * 1024));
        assert_eq!(parse_byte_size("4kb"), Ok(4 * 1024));
        assert_eq!(parse_byte_size("4KiB"), Ok(4 * 1024));
        assert_eq!(parse_byte_size("4kib"), Ok(4 * 1024));

        assert_eq!(parse_byte_size("10M"), Ok(10 * 1024 * 1024));
        assert_eq!(parse_byte_size("10MB"), Ok(10 * 1024 * 1024));
        assert_eq!(parse_byte_size("10MiB"), Ok(10 * 1024 * 1024));
        assert_eq!(parse_byte_size("10mib"), Ok(10 * 1024 * 1024));

        assert_eq!(parse_byte_size("2G"), Ok(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_byte_size("2GB"), Ok(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_byte_size("2GiB"), Ok(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_byte_size("16GiB"), Ok(MAX_ARCHIVE_BUDGET_BYTES));
    }

    #[test]
    fn parse_byte_size_rejects_invalid_and_overflow_inputs() {
        for bad in [
            "",
            "   ",
            "\t\n",
            "0",
            "0B",
            "0K",
            "0MiB",
            "-1",
            "-4096",
            "+4096",
            "1.5M",
            "10 M",
            "10MBx",
            "10TB",
            "10TiB",
            "abc",
            "KB",
            "4096\u{00A0}",
            "10\u{4E2D}",
            "99999999999999999999999999999",
            "18446744073709551616",
            "18446744073709551615K",
            "17179869184G",
        ] {
            assert!(
                parse_byte_size(bad).is_err(),
                "expected parse_byte_size({bad:?}) to fail"
            );
        }
    }

    #[test]
    fn parse_max_archive_bytes_enforces_floor_and_ceiling() {
        assert_eq!(
            parse_max_archive_bytes("4096"),
            Ok(MIN_ARCHIVE_BUDGET_BYTES)
        );
        assert_eq!(parse_max_archive_bytes("4KiB"), Ok(4_096));
        assert_eq!(parse_max_archive_bytes("4KB"), Ok(4_096));
        assert_eq!(
            parse_max_archive_bytes("16GiB"),
            Ok(MAX_ARCHIVE_BUDGET_BYTES)
        );

        assert!(parse_max_archive_bytes("0").is_err());
        assert!(parse_max_archive_bytes("1").is_err());
        assert!(parse_max_archive_bytes("4095").is_err());
        assert!(parse_max_archive_bytes("3KiB").is_err());
        assert!(parse_max_archive_bytes("17GiB").is_err());
        assert!(parse_max_archive_bytes("17179869185").is_err());
    }

    #[test]
    fn truncation_report_serde_roundtrip_and_deterministic_normalization() {
        let mut report = TruncationReportV1::new(16_384, 2_097_152);
        report.entries.push(TruncatedEntryV1 {
            path: "raw/blackbox_full.ring".to_string(),
            action: TruncationAction::Dropped,
            tier: 3,
            original_bytes: 1_048_576,
            retained_bytes: 0,
            reason: "dropped_tier3_binary_to_fit_budget".to_string(),
        });
        report.entries.push(TruncatedEntryV1 {
            path: "GRAB_SUMMARY.txt".to_string(),
            action: TruncationAction::Compacted,
            tier: 0,
            original_bytes: 8_192,
            retained_bytes: 2_048,
            reason: "compacted_tier0_summary_to_fit_budget".to_string(),
        });
        report.entries.push(TruncatedEntryV1 {
            path: "live/raw/live_kernel_tail.log".to_string(),
            action: TruncationAction::HeadTailTruncated,
            tier: 2,
            original_bytes: 524_288,
            retained_bytes: 4_096,
            reason: "head_tail_truncated_to_fit_budget".to_string(),
        });
        report.final_archive_bytes = 12_345;
        report.normalize();

        assert!(report.truncated);
        assert_eq!(report.dropped_count, 1);
        assert_eq!(report.truncated_count, 2);
        assert_eq!(report.entries[0].path, "GRAB_SUMMARY.txt");
        assert_eq!(report.entries[1].path, "live/raw/live_kernel_tail.log");
        assert_eq!(report.entries[2].path, "raw/blackbox_full.ring");

        let json = serde_json::to_string(&report).expect("serialize TruncationReportV1");
        assert!(json.contains("\"head_tail_truncated\""));
        assert!(json.contains("\"dropped\""));
        assert!(json.contains("\"compacted\""));

        let decoded: TruncationReportV1 =
            serde_json::from_str(&json).expect("deserialize TruncationReportV1");
        assert_eq!(decoded, report);
    }
}

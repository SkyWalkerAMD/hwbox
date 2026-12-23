//! Deterministic format-agnostic archive byte-budget enforcement (`.tar.gz` and `.zip`),
//! bounded head+tail file reader, and priority-tiered truncation engine for support bundles.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;

use hwbox_proto::truncation::{TruncatedEntryV1, TruncationAction, TruncationReportV1};
use serde_json::Value;

const MAX_PACK_ITERATIONS: usize = 60;
const MAX_FIXED_POINT_PROBES: usize = 2;
const TIER2_TRUNCATE_FLOOR_BYTES: usize = 512;
const TIER2_TRUNCATE_MID_BYTES: usize = 2_048;
const TIER0_SUMMARY_FLOOR_BYTES: usize = 256;

/// Result returned when an archive has been packed strictly within the requested byte budget.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetEnforcementResult {
    pub archive_bytes: Vec<u8>,
    pub entries: Vec<(String, Vec<u8>)>,
    pub report: TruncationReportV1,
}

/// Failure modes for [`enforce_archive_budget`].
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetError {
    FloorExceeded {
        budget_bytes: u64,
        minimum_core_bytes: u64,
    },
    PackFailed(String),
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FloorExceeded {
                budget_bytes,
                minimum_core_bytes,
            } => write!(
                f,
                "archive byte budget {budget_bytes} bytes is below minimum core archive size {minimum_core_bytes} bytes"
            ),
            Self::PackFailed(msg) => write!(f, "failed to pack archive: {msg}"),
        }
    }
}

impl std::error::Error for BudgetError {}

fn format_truncation_marker(omitted_bytes: u64, neutral: bool) -> String {
    if neutral {
        format!("\n... [TRUNCATED {omitted_bytes} bytes] ...\n")
    } else {
        format!("\n... [TRUNCATED {omitted_bytes} bytes to fit archive budget] ...\n")
    }
}

/// Trim any incomplete trailing multi-byte UTF-8 sequence (rustc 1.82 compatible, zero unsafe).
fn trim_incomplete_utf8_end(bytes: &[u8]) -> &[u8] {
    if bytes.is_empty() {
        return bytes;
    }
    let mut cont = 0usize;
    while cont < bytes.len() && cont < 4 && (bytes[bytes.len() - 1 - cont] & 0xC0) == 0x80 {
        cont += 1;
    }
    if cont == bytes.len() {
        return if cont <= 3 { &[] } else { bytes };
    }
    if cont == 4 {
        return bytes;
    }
    let lead_idx = bytes.len() - 1 - cont;
    let lead = bytes[lead_idx];
    let expected_len = if lead < 0x80 {
        1
    } else if (0xC2..=0xDF).contains(&lead) {
        2
    } else if (0xE0..=0xEF).contains(&lead) {
        3
    } else if (0xF0..=0xF4).contains(&lead) {
        4
    } else {
        return bytes;
    };
    if cont + 1 < expected_len {
        &bytes[..lead_idx]
    } else {
        bytes
    }
}

/// Trim any orphaned leading UTF-8 continuation bytes (1..=3 bytes) from a tail slice.
fn trim_incomplete_utf8_start(bytes: &[u8]) -> &[u8] {
    let mut skip = 0usize;
    while skip < bytes.len() && skip < 4 && (bytes[skip] & 0xC0) == 0x80 {
        skip += 1;
    }
    if (1..=3).contains(&skip) {
        &bytes[skip..]
    } else {
        bytes
    }
}

/// Snap a head slice cleanly to its last newline when that retains at least half of the head.
fn snap_head_to_line_boundary(head: &[u8]) -> &[u8] {
    if let Some(pos) = head.iter().rposition(|&b| b == b'\n') {
        if pos > 0 && pos >= head.len() / 2 {
            return &head[..pos];
        }
    }
    head
}

/// Snap a tail slice cleanly to start after its first newline when that retains at least half of the tail.
fn snap_tail_to_line_boundary(tail: &[u8]) -> &[u8] {
    if let Some(pos) = tail.iter().position(|&b| b == b'\n') {
        let next = pos + 1;
        if next < tail.len() && tail.len() - next >= tail.len() / 2 {
            return &tail[next..];
        }
    }
    tail
}

fn assemble_head_tail_from_parts(
    head_src: &[u8],
    tail_src: &[u8],
    original_total_bytes: u64,
    max_bytes: usize,
    neutral: bool,
) -> Vec<u8> {
    if max_bytes == 0 {
        return Vec::new();
    }

    let marker_reserve = format_truncation_marker(original_total_bytes, neutral).len();
    if max_bytes <= marker_reserve {
        let cap = head_src.len().min(max_bytes);
        return trim_incomplete_utf8_end(&head_src[..cap]).to_vec();
    }

    let payload_budget = max_bytes - marker_reserve;
    let head_budget = (payload_budget * 35) / 100;
    let tail_budget = payload_budget - head_budget;

    let head_raw_len = head_src.len().min(head_budget);
    let head_utf8 = trim_incomplete_utf8_end(&head_src[..head_raw_len]);
    let head = snap_head_to_line_boundary(head_utf8);

    let tail_raw_len = tail_src.len().min(tail_budget);
    let tail_start = tail_src.len().saturating_sub(tail_raw_len);
    let tail_utf8 = trim_incomplete_utf8_start(&tail_src[tail_start..]);
    let tail = snap_tail_to_line_boundary(tail_utf8);

    let retained = (head.len() as u64).saturating_add(tail.len() as u64);
    let omitted = original_total_bytes.saturating_sub(retained);
    let marker = format_truncation_marker(omitted, neutral);

    let mut out = Vec::with_capacity(head.len() + marker.len() + tail.len());
    out.extend_from_slice(head);
    out.extend_from_slice(marker.as_bytes());
    out.extend_from_slice(tail);
    debug_assert!(out.len() <= max_bytes);
    out
}

/// Deterministically truncate UTF-8/text bytes to at most `max_bytes`, retaining head (~35%) +
/// truncation marker + tail (~65%) without splitting multi-byte UTF-8 code points.
///
/// When `neutral == true`, the marker uses the brand-neutral `"... [TRUNCATED N bytes] ..."` form.
#[allow(dead_code)]
pub fn truncate_text_head_tail(data: &[u8], max_bytes: usize, neutral: bool) -> Vec<u8> {
    if data.len() <= max_bytes {
        return data.to_vec();
    }
    if max_bytes == 0 {
        return Vec::new();
    }

    let total_bytes = data.len() as u64;
    let marker_reserve = format_truncation_marker(total_bytes, neutral).len();
    if max_bytes <= marker_reserve {
        return trim_incomplete_utf8_end(&data[..max_bytes]).to_vec();
    }

    let payload_budget = max_bytes - marker_reserve;
    let head_budget = (payload_budget * 35) / 100;
    let tail_budget = payload_budget - head_budget;

    // Ensure non-overlapping slices when data.len() > max_bytes > marker_reserve.
    let head_src = &data[..head_budget.min(data.len())];
    let tail_min_start = head_src.len();
    let tail_start = data.len().saturating_sub(tail_budget).max(tail_min_start);
    let tail_src = &data[tail_start..];

    assemble_head_tail_from_parts(head_src, tail_src, total_bytes, max_bytes, neutral)
}

/// Strictly read-only bounded file reader that refuses symlinks and non-regular files.
///
/// Returns `(bytes, original_file_size, was_truncated)`:
/// - If file size `<= max_bytes`, reads the full file without truncation.
/// - If file size `> max_bytes`, seeks to read only the head (~35%) and tail (~65%) so giant
///   files are never fully buffered in memory, inserting
///   `\n... [TRUNCATED <N> bytes to fit archive budget] ...\n` on UTF-8 char boundaries.
#[allow(dead_code)]
pub fn read_file_head_tail_bounded(
    path: &Path,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, u64, bool)> {
    let lmeta = fs::symlink_metadata(path)?;
    if lmeta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to read symlink file: {}", path.display()),
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to read non-regular file: {}", path.display()),
        ));
    }

    let mut file = File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("opened path is not a regular file: {}", path.display()),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("file identity changed during open: {}", path.display()),
            ));
        }
    }

    let file_len = fmeta.len();
    if file_len <= max_bytes as u64 {
        let mut buf = Vec::with_capacity(file_len as usize);
        let read_cap = (max_bytes as u64).saturating_add(1);
        file.by_ref().take(read_cap).read_to_end(&mut buf)?;
        if buf.len() <= max_bytes {
            let actual_len = buf.len() as u64;
            return Ok((buf, actual_len, false));
        }
        // File grew past max_bytes concurrently while reading; fall back to bounded head+tail.
        let current_len = file.metadata().map(|m| m.len()).unwrap_or(buf.len() as u64);
        let effective_len = current_len.max(buf.len() as u64);
        let truncated = read_seeked_head_tail(&mut file, effective_len, max_bytes)?;
        return Ok((truncated, effective_len, true));
    }

    let truncated = read_seeked_head_tail(&mut file, file_len, max_bytes)?;
    Ok((truncated, file_len, true))
}

fn read_seeked_head_tail(file: &mut File, file_len: u64, max_bytes: usize) -> io::Result<Vec<u8>> {
    if max_bytes == 0 {
        return Ok(Vec::new());
    }

    let marker_reserve = format_truncation_marker(file_len, false).len();
    if max_bytes <= marker_reserve {
        file.seek(SeekFrom::Start(0))?;
        let mut buf = Vec::with_capacity(max_bytes);
        file.by_ref().take(max_bytes as u64).read_to_end(&mut buf)?;
        return Ok(trim_incomplete_utf8_end(&buf).to_vec());
    }

    let payload_budget = max_bytes - marker_reserve;
    let head_budget = (payload_budget * 35) / 100;
    let tail_budget = payload_budget - head_budget;

    file.seek(SeekFrom::Start(0))?;
    let mut head_buf = Vec::with_capacity(head_budget);
    file.by_ref()
        .take(head_budget as u64)
        .read_to_end(&mut head_buf)?;

    let tail_offset = file_len
        .saturating_sub(tail_budget as u64)
        .max(head_buf.len() as u64);
    file.seek(SeekFrom::Start(tail_offset))?;
    let mut tail_buf = Vec::with_capacity(tail_budget);
    file.by_ref()
        .take(tail_budget as u64)
        .read_to_end(&mut tail_buf)?;

    Ok(assemble_head_tail_from_parts(
        &head_buf, &tail_buf, file_len, max_bytes, false,
    ))
}

fn normalize_relative_path(path: &str, archive_root: &str) -> String {
    let slash_norm = path.replace('\\', "/");
    let trimmed = slash_norm.trim_start_matches("./").trim_start_matches('/');
    let root_clean = archive_root
        .replace('\\', "/")
        .trim_matches('/')
        .to_string();
    if !root_clean.is_empty() {
        let prefix = format!("{root_clean}/");
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            return rest.to_string();
        }
    }
    trimmed.to_string()
}

fn has_binary_artifact_extension(lower_path: &str) -> bool {
    lower_path.ends_with(".ring")
        || lower_path.ends_with(".bin")
        || lower_path.ends_with(".enc.z")
        || lower_path.ends_with(".z")
        || lower_path.ends_with(".dat")
        || lower_path.ends_with(".dmp")
        || lower_path.ends_with(".dump")
        || lower_path.ends_with(".core")
        || lower_path.ends_with(".img")
        || lower_path.ends_with(".gz")
        || lower_path.ends_with(".xz")
}

/// Classify a bundle-relative archive path into deterministic truncation priority tier `0..=3`:
/// - `0`: Protected core metadata & summaries (never dropped).
/// - `1`: Core diagnostics & incident summaries (`doctor.json`, `incidents/*/report.json`, etc.).
/// - `2`: Text logs (`live/raw/*.log`, `incidents/*/TIMELINE.txt`, `incidents/*/raw/*` logs).
/// - `3`: Bulk binary / ring buffers (`raw/blackbox_full.ring`, `*.ring`, `*.bin`, etc. — dropped first).
#[allow(dead_code)]
pub fn classify_entry_tier(relative_path: &str) -> u8 {
    let norm = normalize_relative_path(relative_path, "");
    let lower = norm.to_ascii_lowercase();

    // Tier 0: Protected root manifests, context, live report, grab summary, root redaction notice.
    if matches!(
        norm.as_str(),
        "manifest.json"
            | "context.json"
            | "live/live_report.json"
            | "GRAB_SUMMARY.txt"
            | "REDACTION_NOTICE.txt"
            | "index.json"
            | "INDEX.txt"
    ) {
        return 0;
    }

    // Tier 3: Bulk binary ring buffers & binary raw blobs anywhere in the archive (checked before
    // generic `incidents/*/raw/*` and `live/raw/*` rules so `.ring`/`.bin` always drop first).
    if norm == "raw/blackbox_full.ring"
        || norm == "live/raw/blackbox_live_tail.ring"
        || has_binary_artifact_extension(&lower)
    {
        return 3;
    }

    // Tier 1: Core diagnostics, sanitized configs, boot/ring summaries, incident reports & summaries.
    if matches!(
        norm.as_str(),
        "doctor.json"
            | "api_status.json"
            | "config_redacted.toml"
            | "raw/boot_history.txt"
            | "raw/blackbox_boots.txt"
            | "live/LIVE_SUMMARY.txt"
            | "report.json"
            | "SUMMARY.txt"
            | "DIAGNOSIS.md"
    ) || norm.starts_with("providers_redacted/")
    {
        return 1;
    }

    if let Some(rest) = norm.strip_prefix("incidents/") {
        if let Some((_inc_id, sub)) = rest.split_once('/') {
            if matches!(sub, "report.json" | "SUMMARY.txt" | "REDACTION_NOTICE.txt") {
                return 1;
            }
            if sub == "TIMELINE.txt" || sub.starts_with("raw/") {
                return 2;
            }
        }
    }

    // Tier 2: Offline HTML report (never head+tail sliced; dropped whole), telemetry CSV
    // (row-downsampled before whole drop), live raw text logs & general text logs.
    if matches!(
        norm.as_str(),
        "REPORT.html"
            | "telemetry_tail.csv"
            | "live/raw/telemetry_tail.csv"
            | "raw/telemetry_tail.csv"
    ) || norm.starts_with("live/raw/")
        || lower.ends_with(".log")
        || lower.ends_with(".txt")
    {
        return 2;
    }

    // Default fallback for unknown non-binary files: Tier 2 so they shrink/drop before Tier 1/0.
    2
}

fn incident_id_from_rel(rel_path: &str) -> Option<&str> {
    let rest = rel_path.strip_prefix("incidents/")?;
    let (inc_id, _sub) = rest.split_once('/')?;
    if inc_id.is_empty() {
        None
    } else {
        Some(inc_id)
    }
}

fn is_never_dropped_tier0(rel_path: &str) -> bool {
    matches!(
        rel_path,
        "manifest.json"
            | "context.json"
            | "live/live_report.json"
            | "GRAB_SUMMARY.txt"
            | "REDACTION_NOTICE.txt"
            | "index.json"
            | "INDEX.txt"
    )
}

fn is_tier1_truncatable_text(rel_path: &str) -> bool {
    matches!(
        rel_path,
        "raw/boot_history.txt"
            | "raw/blackbox_boots.txt"
            | "live/LIVE_SUMMARY.txt"
            | "SUMMARY.txt"
            | "DIAGNOSIS.md"
    ) || rel_path
        .strip_prefix("incidents/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, sub)| matches!(sub, "SUMMARY.txt" | "REDACTION_NOTICE.txt"))
}

fn is_non_truncatable_html(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".html") || lower.ends_with(".htm")
}

fn is_csv_entry(rel_path: &str) -> bool {
    rel_path.to_ascii_lowercase().ends_with(".csv")
}

/// Split RFC 4180 CSV bytes into `(header_line_lf, data_rows_lf)` without breaking quoted records.
///
/// Rejects NUL bytes so binary data is never treated as CSV. Normalizes record terminators to pure LF.
fn split_csv_records(data: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    if data.is_empty() || data.contains(&0) {
        return None;
    }
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut in_quotes = false;
    let mut i = 0usize;

    while i < data.len() {
        let b = data[i];
        if b == b'"' {
            cur.push(b);
            if in_quotes && i + 1 < data.len() && data[i + 1] == b'"' {
                cur.push(b'"');
                i += 2;
                continue;
            }
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes && (b == b'\n' || b == b'\r') {
            if b == b'\r' && i + 1 < data.len() && data[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            if !cur.is_empty() {
                cur.push(b'\n');
                records.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(b);
        i += 1;
    }
    if !cur.is_empty() {
        cur.push(b'\n');
        records.push(cur);
    }
    if records.is_empty() {
        return None;
    }
    let header = records.remove(0);
    Some((header, records))
}

/// Build a deterministic downsampled CSV retaining `header` and `keep` rows.
///
/// When `keep >= 2`, evenly spaced selection strictly preserves both the first and last row.
/// When `keep == 1`, retains the most recent (last) row. When `keep == 0`, returns `header` only.
fn build_downsampled_csv(header: &[u8], rows: &[Vec<u8>], keep: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(header.len() + keep.saturating_mul(64));
    out.extend_from_slice(header);
    let n = rows.len();
    if keep == 0 || n == 0 {
        return out;
    }
    if keep == 1 || n == 1 {
        out.extend_from_slice(&rows[n - 1]);
        return out;
    }
    if keep >= n {
        for row in rows {
            out.extend_from_slice(row);
        }
        return out;
    }
    for i in 0..keep {
        let idx = ((i as u128) * ((n - 1) as u128) / ((keep - 1) as u128)) as usize;
        out.extend_from_slice(&rows[idx]);
    }
    out
}

/// Deterministically downsample CSV rows to fit strictly within `max_bytes`, preserving valid
/// RFC 4180 structure (exact header + evenly-spaced first/last rows).
///
/// Returns `None` if input is not valid text CSV, has no data rows, even the header exceeds
/// `max_bytes`, or downsampling cannot reduce total byte size below `data.len()`.
fn downsample_csv_bytes(data: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    if data.len() <= max_bytes {
        return None;
    }
    let (header, rows) = split_csv_records(data)?;
    if rows.is_empty() || header.len() > max_bytes {
        return None;
    }

    // Binary search largest `keep` in `2..=rows.len() - 1` whose output fits within `max_bytes`.
    let mut best: Option<Vec<u8>> = None;
    if rows.len() >= 2 {
        let mut lo = 2usize;
        let mut hi = rows.len().saturating_sub(1);
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let cand = build_downsampled_csv(&header, &rows, mid);
            if cand.len() <= max_bytes {
                best = Some(cand);
                lo = mid + 1;
            } else {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
        }
    }

    let chosen = match best {
        Some(c) => c,
        None => {
            let one = build_downsampled_csv(&header, &rows, 1);
            if one.len() <= max_bytes {
                one
            } else {
                header
            }
        }
    };

    if chosen.len() < data.len() && chosen.len() <= max_bytes {
        Some(chosen)
    } else {
        None
    }
}

fn is_tier0_compactable_summary(rel_path: &str) -> bool {
    matches!(
        rel_path,
        "GRAB_SUMMARY.txt" | "REDACTION_NOTICE.txt" | "INDEX.txt"
    )
}

fn is_tier0_compactable_json(rel_path: &str) -> bool {
    matches!(rel_path, "live/live_report.json" | "context.json")
}

/// Internal working state for an archive entry during budget enforcement.
///
/// Once head+tail truncated, `head_source` and `tail_source` retain only the bounded true head and
/// tail slices of the original payload so subsequent tighter truncations emit a single accurate
/// marker without keeping multi-megabyte originals in memory.
struct StagedEntry {
    archive_path: String,
    rel_path: String,
    tier: u8,
    original_bytes: u64,
    data: Vec<u8>,
    head_source: Option<Vec<u8>>,
    tail_source: Option<Vec<u8>>,
    json_compacted: bool,
}

impl StagedEntry {
    fn new(archive_path: String, payload: Vec<u8>, archive_root: &str) -> Self {
        let rel_path = normalize_relative_path(&archive_path, archive_root);
        let tier = classify_entry_tier(&rel_path);
        let original_bytes = payload.len() as u64;
        Self {
            archive_path,
            rel_path,
            tier,
            original_bytes,
            data: payload,
            head_source: None,
            tail_source: None,
            json_compacted: false,
        }
    }

    fn is_likely_text(&self) -> bool {
        !self.data.contains(&0)
    }

    /// Shrink this entry to at most `target_bytes` keeping true original head (~35%) +
    /// a single exact marker + true original tail (~65%). Returns `true` if payload shrank.
    ///
    /// Never slices HTML (dropped whole instead) or CSV (use [`Self::apply_csv_downsample`]).
    fn apply_head_tail_shrink(&mut self, target_bytes: usize, neutral: bool) -> bool {
        if is_non_truncatable_html(&self.rel_path) || is_csv_entry(&self.rel_path) {
            return false;
        }
        if self.data.len() <= target_bytes {
            return false;
        }
        let marker_reserve = format_truncation_marker(self.original_bytes, neutral).len();
        let payload_budget = target_bytes.saturating_sub(marker_reserve);
        let head_budget = (payload_budget * 35) / 100;
        let tail_budget = payload_budget - head_budget;

        // Capture bounded true head/tail sources on first truncation and release full original vec.
        if self.head_source.is_none() || self.tail_source.is_none() {
            let head_end = head_budget.min(self.data.len());
            let tail_start = self.data.len().saturating_sub(tail_budget).max(head_end);
            self.head_source = Some(self.data[..head_end].to_vec());
            self.tail_source = Some(self.data[tail_start..].to_vec());
        } else {
            if let Some(ref mut h) = self.head_source {
                if h.len() > head_budget {
                    h.truncate(head_budget);
                }
            }
            if let Some(ref mut t) = self.tail_source {
                if t.len() > tail_budget {
                    let drop_prefix = t.len() - tail_budget;
                    t.drain(..drop_prefix);
                }
            }
        }

        let head_ref = self.head_source.as_deref().unwrap_or(&[]);
        let tail_ref = self.tail_source.as_deref().unwrap_or(&[]);
        let shrunk = assemble_head_tail_from_parts(
            head_ref,
            tail_ref,
            self.original_bytes,
            target_bytes,
            neutral,
        );
        if shrunk.len() < self.data.len() {
            self.data = shrunk;
            true
        } else {
            false
        }
    }

    fn apply_csv_downsample(&mut self, target_bytes: usize) -> bool {
        if !is_csv_entry(&self.rel_path) {
            return false;
        }
        if let Some(compacted) = downsample_csv_bytes(&self.data, target_bytes) {
            self.data = compacted;
            true
        } else {
            false
        }
    }

    fn apply_json_compact(&mut self) -> bool {
        if self.json_compacted {
            return false;
        }
        self.json_compacted = true;
        let Ok(val) = serde_json::from_slice::<Value>(&self.data) else {
            return false;
        };
        let Ok(mut compact) = serde_json::to_vec(&val) else {
            return false;
        };
        compact.push(b'\n');
        if compact.len() < self.data.len() {
            self.data = compact;
            true
        } else {
            false
        }
    }
}

fn build_report(
    budget_bytes: u64,
    estimated_uncompressed_before_bytes: u64,
    final_archive_bytes: u64,
    actions: &BTreeMap<String, TruncatedEntryV1>,
) -> TruncationReportV1 {
    let mut report = TruncationReportV1::new(budget_bytes, estimated_uncompressed_before_bytes);
    report.final_archive_bytes = final_archive_bytes;
    report.entries = actions.values().cloned().collect();
    report.normalize();
    report
}

fn record_action(
    actions: &mut BTreeMap<String, TruncatedEntryV1>,
    entry: &StagedEntry,
    action: TruncationAction,
    retained_bytes: u64,
    reason: &str,
) {
    actions.insert(
        entry.rel_path.clone(),
        TruncatedEntryV1 {
            path: entry.rel_path.clone(),
            action,
            tier: entry.tier,
            original_bytes: entry.original_bytes,
            retained_bytes,
            reason: reason.to_string(),
        },
    );
}

fn snapshot_entries(staged: &[StagedEntry]) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = staged
        .iter()
        .map(|e| (e.archive_path.clone(), e.data.clone()))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn total_uncompressed_bytes(staged: &[StagedEntry]) -> u64 {
    staged
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.data.len() as u64))
}

/// Phase 1: Pre-pack uncompressed safety cap so multi-megabyte rings and logs are reduced before the
/// very first compression pass.
fn run_phase1_pre_pack_cap(
    staged: &mut Vec<StagedEntry>,
    max_archive_bytes: u64,
    neutral: bool,
    actions: &mut BTreeMap<String, TruncatedEntryV1>,
) {
    let binary_cap = max_archive_bytes.saturating_mul(2);
    let tier3_total: u64 = staged
        .iter()
        .filter(|e| e.tier == 3)
        .fold(0u64, |acc, e| acc.saturating_add(e.data.len() as u64));

    if tier3_total > binary_cap {
        let mut tier3_indices: Vec<usize> = staged
            .iter()
            .enumerate()
            .filter_map(|(idx, e)| (e.tier == 3).then_some(idx))
            .collect();
        tier3_indices.sort_by(|&a, &b| {
            staged[b]
                .data
                .len()
                .cmp(&staged[a].data.len())
                .then_with(|| staged[b].rel_path.cmp(&staged[a].rel_path))
        });

        let mut remaining_t3 = tier3_total;
        let mut drop_flags = vec![false; staged.len()];
        for idx in tier3_indices {
            if remaining_t3 <= binary_cap && staged[idx].data.len() as u64 <= binary_cap {
                break;
            }
            drop_flags[idx] = true;
            remaining_t3 = remaining_t3.saturating_sub(staged[idx].data.len() as u64);
            record_action(
                actions,
                &staged[idx],
                TruncationAction::Dropped,
                0,
                "pre_dropped_tier3_over_uncompressed_cap",
            );
        }
        let mut idx = 0usize;
        staged.retain(|_| {
            let keep = !drop_flags[idx];
            idx += 1;
            keep
        });
    }

    let text_cap = max_archive_bytes.saturating_mul(16);
    if total_uncompressed_bytes(staged) > text_cap {
        let tier2_text_count = staged
            .iter()
            .filter(|e| e.tier == 2 && !is_non_truncatable_html(&e.rel_path) && e.is_likely_text())
            .count();
        if tier2_text_count > 0 {
            let target_pool = max_archive_bytes.saturating_mul(8);
            let per_entry_u64 =
                (target_pool / tier2_text_count as u64).max(TIER2_TRUNCATE_MID_BYTES as u64);
            let per_entry_cap = usize::try_from(per_entry_u64).unwrap_or(usize::MAX);
            for entry in staged.iter_mut() {
                if entry.tier != 2
                    || is_non_truncatable_html(&entry.rel_path)
                    || !entry.is_likely_text()
                    || entry.data.len() <= per_entry_cap
                {
                    continue;
                }
                if is_csv_entry(&entry.rel_path) {
                    if entry.apply_csv_downsample(per_entry_cap) {
                        let retained = entry.data.len() as u64;
                        record_action(
                            actions,
                            entry,
                            TruncationAction::Compacted,
                            retained,
                            "pre_downsampled_csv_over_uncompressed_cap",
                        );
                    }
                } else if entry.apply_head_tail_shrink(per_entry_cap, neutral) {
                    let retained = entry.data.len() as u64;
                    record_action(
                        actions,
                        entry,
                        TruncationAction::HeadTailTruncated,
                        retained,
                        "pre_truncated_tier2_over_uncompressed_cap",
                    );
                }
            }
        }
    }
}

fn drop_tier3_batch(
    staged: &mut Vec<StagedEntry>,
    excess_bytes: u64,
    actions: &mut BTreeMap<String, TruncatedEntryV1>,
) -> bool {
    let mut candidates: Vec<usize> = staged
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| (e.tier == 3).then_some(idx))
        .collect();
    if candidates.is_empty() {
        return false;
    }

    // Largest first, tie-break reverse lexicographical relative path.
    candidates.sort_by(|&a, &b| {
        staged[b]
            .data
            .len()
            .cmp(&staged[a].data.len())
            .then_with(|| staged[b].rel_path.cmp(&staged[a].rel_path))
    });

    let min_batch = (candidates.len() / 8).max(1);
    let mut dropped_uncompressed: u64 = 0;
    let mut dropped_count: usize = 0;
    let mut drop_flags = vec![false; staged.len()];

    for idx in candidates {
        drop_flags[idx] = true;
        dropped_uncompressed = dropped_uncompressed.saturating_add(staged[idx].data.len() as u64);
        dropped_count += 1;
        record_action(
            actions,
            &staged[idx],
            TruncationAction::Dropped,
            0,
            "dropped_tier3_binary_to_fit_budget",
        );
        if dropped_count >= min_batch && dropped_uncompressed >= excess_bytes {
            break;
        }
    }

    let mut i = 0usize;
    staged.retain(|_| {
        let keep = !drop_flags[i];
        i += 1;
        keep
    });
    true
}

fn truncate_tier2_step(
    staged: &mut [StagedEntry],
    archive_bytes_len: u64,
    max_archive_bytes: u64,
    neutral: bool,
    actions: &mut BTreeMap<String, TruncatedEntryV1>,
) -> bool {
    let max_cur_len = staged
        .iter()
        .filter(|e| {
            e.tier == 2
                && !is_non_truncatable_html(&e.rel_path)
                && e.is_likely_text()
                && e.data.len() > TIER2_TRUNCATE_FLOOR_BYTES
        })
        .map(|e| e.data.len())
        .max();

    let Some(max_len) = max_cur_len else {
        return false;
    };

    let next_target = if max_len > TIER2_TRUNCATE_MID_BYTES {
        let half = max_len / 2;
        if archive_bytes_len > max_archive_bytes.saturating_mul(2) {
            let budget_cap = usize::try_from(max_archive_bytes).unwrap_or(usize::MAX);
            half.min(budget_cap).max(TIER2_TRUNCATE_MID_BYTES)
        } else {
            half.max(TIER2_TRUNCATE_MID_BYTES)
        }
    } else {
        TIER2_TRUNCATE_FLOOR_BYTES
    };

    let mut changed = false;
    for entry in staged.iter_mut() {
        if entry.tier != 2
            || is_non_truncatable_html(&entry.rel_path)
            || !entry.is_likely_text()
            || entry.data.len() <= next_target
        {
            continue;
        }
        if is_csv_entry(&entry.rel_path) {
            if entry.apply_csv_downsample(next_target) {
                let retained = entry.data.len() as u64;
                record_action(
                    actions,
                    entry,
                    TruncationAction::Compacted,
                    retained,
                    "downsampled_csv_to_fit_budget",
                );
                changed = true;
            }
        } else if entry.apply_head_tail_shrink(next_target, neutral) {
            let retained = entry.data.len() as u64;
            record_action(
                actions,
                entry,
                TruncationAction::HeadTailTruncated,
                retained,
                "head_tail_truncated_to_fit_budget",
            );
            changed = true;
        }
    }
    changed
}

fn drop_tier2_batch(
    staged: &mut Vec<StagedEntry>,
    excess_bytes: u64,
    actions: &mut BTreeMap<String, TruncatedEntryV1>,
) -> bool {
    let mut candidates: Vec<usize> = staged
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| (e.tier == 2).then_some(idx))
        .collect();
    if candidates.is_empty() {
        return false;
    }

    // Oldest incidents first, then live/other; largest remaining size first; reverse path tie-break.
    candidates.sort_by(|&a, &b| {
        let ea = &staged[a];
        let eb = &staged[b];
        let inc_a = incident_id_from_rel(&ea.rel_path);
        let inc_b = incident_id_from_rel(&eb.rel_path);
        let group_a: u8 = if inc_a.is_some() { 0 } else { 1 };
        let group_b: u8 = if inc_b.is_some() { 0 } else { 1 };
        group_a
            .cmp(&group_b)
            .then_with(|| inc_a.cmp(&inc_b))
            .then_with(|| eb.data.len().cmp(&ea.data.len()))
            .then_with(|| eb.rel_path.cmp(&ea.rel_path))
    });

    let min_batch = (candidates.len() / 8).max(1);
    let mut dropped_uncompressed: u64 = 0;
    let mut dropped_count: usize = 0;
    let mut drop_flags = vec![false; staged.len()];

    for idx in candidates {
        drop_flags[idx] = true;
        dropped_uncompressed = dropped_uncompressed.saturating_add(staged[idx].data.len() as u64);
        dropped_count += 1;
        record_action(
            actions,
            &staged[idx],
            TruncationAction::Dropped,
            0,
            "dropped_tier2_log_to_fit_budget",
        );
        if dropped_count >= min_batch && dropped_uncompressed >= excess_bytes {
            break;
        }
    }

    let mut i = 0usize;
    staged.retain(|_| {
        let keep = !drop_flags[i];
        i += 1;
        keep
    });
    true
}

fn truncate_tier1_step(
    staged: &mut [StagedEntry],
    neutral: bool,
    actions: &mut BTreeMap<String, TruncatedEntryV1>,
) -> bool {
    let max_cur_len = staged
        .iter()
        .filter(|e| {
            e.tier == 1
                && is_tier1_truncatable_text(&e.rel_path)
                && e.is_likely_text()
                && e.data.len() > TIER2_TRUNCATE_FLOOR_BYTES
        })
        .map(|e| e.data.len())
        .max();

    let Some(max_len) = max_cur_len else {
        return false;
    };

    let next_target = if max_len > TIER2_TRUNCATE_MID_BYTES {
        (max_len / 2).max(TIER2_TRUNCATE_MID_BYTES)
    } else {
        TIER2_TRUNCATE_FLOOR_BYTES
    };

    let mut changed = false;
    for entry in staged.iter_mut() {
        if entry.tier == 1
            && is_tier1_truncatable_text(&entry.rel_path)
            && entry.is_likely_text()
            && entry.data.len() > next_target
            && entry.apply_head_tail_shrink(next_target, neutral)
        {
            let retained = entry.data.len() as u64;
            record_action(
                actions,
                entry,
                TruncationAction::HeadTailTruncated,
                retained,
                "head_tail_truncated_tier1_to_fit_budget",
            );
            changed = true;
        }
    }
    changed
}

fn tier1_drop_rank(rel_path: &str, newest_incident_id: Option<&str>) -> u8 {
    if rel_path.starts_with("providers_redacted/")
        || matches!(rel_path, "raw/blackbox_boots.txt" | "raw/boot_history.txt")
        || rel_path
            .strip_prefix("incidents/")
            .and_then(|r| r.split_once('/'))
            .is_some_and(|(_, sub)| sub == "REDACTION_NOTICE.txt")
    {
        return 0;
    }
    if rel_path == "DIAGNOSIS.md"
        || rel_path == "live/LIVE_SUMMARY.txt"
        || rel_path == "SUMMARY.txt"
        || rel_path
            .strip_prefix("incidents/")
            .and_then(|r| r.split_once('/'))
            .is_some_and(|(_, sub)| sub == "SUMMARY.txt")
    {
        return 1;
    }
    if matches!(
        rel_path,
        "config_redacted.toml" | "api_status.json" | "doctor.json"
    ) {
        return 2;
    }
    if let Some(inc_id) = incident_id_from_rel(rel_path) {
        if newest_incident_id == Some(inc_id) {
            return 4;
        }
        return 3;
    }
    if rel_path == "report.json" {
        return 4;
    }
    1
}

fn drop_tier1_batch(
    staged: &mut Vec<StagedEntry>,
    excess_bytes: u64,
    actions: &mut BTreeMap<String, TruncatedEntryV1>,
) -> bool {
    let newest_incident_id: Option<String> = staged
        .iter()
        .filter_map(|e| incident_id_from_rel(&e.rel_path))
        .max()
        .map(str::to_string);

    let mut candidates: Vec<usize> = staged
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| (e.tier == 1).then_some(idx))
        .collect();
    if candidates.is_empty() {
        return false;
    }

    candidates.sort_by(|&a, &b| {
        let ea = &staged[a];
        let eb = &staged[b];
        let rank_a = tier1_drop_rank(&ea.rel_path, newest_incident_id.as_deref());
        let rank_b = tier1_drop_rank(&eb.rel_path, newest_incident_id.as_deref());
        rank_a
            .cmp(&rank_b)
            .then_with(|| {
                incident_id_from_rel(&ea.rel_path).cmp(&incident_id_from_rel(&eb.rel_path))
            })
            .then_with(|| eb.data.len().cmp(&ea.data.len()))
            .then_with(|| eb.rel_path.cmp(&ea.rel_path))
    });

    // Drop one rank at a time so newest incident report.json is always preserved longest.
    let target_rank = tier1_drop_rank(
        &staged[candidates[0]].rel_path,
        newest_incident_id.as_deref(),
    );
    let rank_candidates: Vec<usize> = candidates
        .into_iter()
        .filter(|&idx| {
            tier1_drop_rank(&staged[idx].rel_path, newest_incident_id.as_deref()) == target_rank
        })
        .collect();

    let min_batch = (rank_candidates.len() / 8).max(1);
    let mut dropped_uncompressed: u64 = 0;
    let mut dropped_count: usize = 0;
    let mut drop_flags = vec![false; staged.len()];

    for idx in rank_candidates {
        drop_flags[idx] = true;
        dropped_uncompressed = dropped_uncompressed.saturating_add(staged[idx].data.len() as u64);
        dropped_count += 1;
        record_action(
            actions,
            &staged[idx],
            TruncationAction::Dropped,
            0,
            "dropped_tier1_to_fit_budget",
        );
        if dropped_count >= min_batch && dropped_uncompressed >= excess_bytes {
            break;
        }
    }

    let mut i = 0usize;
    staged.retain(|_| {
        let keep = !drop_flags[i];
        i += 1;
        keep
    });
    true
}

fn compact_tier0_step(
    staged: &mut [StagedEntry],
    neutral: bool,
    actions: &mut BTreeMap<String, TruncatedEntryV1>,
) -> bool {
    // 5a. Compact Tier 0 human-readable summaries (GRAB_SUMMARY.txt / REDACTION_NOTICE.txt)
    //     without ever dropping any Tier 0 protected file.
    let max_summary_len = staged
        .iter()
        .filter(|e| {
            e.tier == 0
                && is_tier0_compactable_summary(&e.rel_path)
                && e.is_likely_text()
                && e.data.len() > TIER0_SUMMARY_FLOOR_BYTES
        })
        .map(|e| e.data.len())
        .max();

    if let Some(max_len) = max_summary_len {
        let next_target = if max_len > TIER2_TRUNCATE_MID_BYTES {
            (max_len / 2).max(TIER2_TRUNCATE_MID_BYTES)
        } else if max_len > TIER2_TRUNCATE_FLOOR_BYTES {
            TIER2_TRUNCATE_FLOOR_BYTES
        } else {
            TIER0_SUMMARY_FLOOR_BYTES
        };

        let mut changed = false;
        for entry in staged.iter_mut() {
            if entry.tier == 0
                && is_tier0_compactable_summary(&entry.rel_path)
                && entry.is_likely_text()
                && entry.data.len() > next_target
                && entry.apply_head_tail_shrink(next_target, neutral)
            {
                let retained = entry.data.len() as u64;
                record_action(
                    actions,
                    entry,
                    TruncationAction::Compacted,
                    retained,
                    "compacted_tier0_summary_to_fit_budget",
                );
                changed = true;
            }
        }
        if changed {
            return true;
        }
    }

    // 5b. Compact pretty-printed Tier 0 JSON files (live/live_report.json, context.json)
    //     preserving 100% of fields and JSON schema validity.
    let mut changed = false;
    for entry in staged.iter_mut() {
        if entry.tier == 0
            && is_tier0_compactable_json(&entry.rel_path)
            && entry.apply_json_compact()
        {
            let retained = entry.data.len() as u64;
            record_action(
                actions,
                entry,
                TruncationAction::Compacted,
                retained,
                "compacted_tier0_json_to_fit_budget",
            );
            changed = true;
        }
    }
    changed
}

/// Enforce a hard compressed byte budget (`max_archive_bytes`) for any deterministic archive
/// format (`.tar.gz` or `.zip`) via pre-pack uncompressed capping and priority-tiered iterative
/// reduction.
///
/// Guarantees:
/// - Terminates in strictly bounded pack iterations (`<= 64`).
/// - Returns `Ok` ONLY when `archive_bytes.len() as u64 <= max_archive_bytes` and
///   `report.final_archive_bytes == archive_bytes.len() as u64`. (Note: the copy of
///   `truncation_report.final_archive_bytes` embedded inside `manifest.json` is a bounded
///   fixed-point estimate that may differ by a few bytes on DEFLATE/Huffman 2-cycles; the
///   outer `size_bytes` / file stat is authoritative.)
/// - Never drops Tier 0 protected files (`manifest.json`, `context.json`, `live/live_report.json`,
///   `GRAB_SUMMARY.txt`, `REDACTION_NOTICE.txt`); returns [`BudgetError::FloorExceeded`] when
///   even the minimal compacted core exceeds `max_archive_bytes`.
/// - Deterministic across runs: identical inputs produce byte-for-byte identical output.
#[allow(dead_code)]
pub fn enforce_archive_budget<F>(
    entries: Vec<(String, Vec<u8>)>,
    archive_root: &str,
    max_archive_bytes: u64,
    neutral: bool,
    mut rebuild_manifest_and_pack: F,
) -> Result<BudgetEnforcementResult, BudgetError>
where
    F: FnMut(&[(String, Vec<u8>)], &TruncationReportV1) -> Result<Vec<u8>, String>,
{
    let mut staged: Vec<StagedEntry> = entries
        .into_iter()
        .map(|(path, data)| StagedEntry::new(path, data, archive_root))
        .collect();
    staged.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));

    let estimated_before = total_uncompressed_bytes(&staged);
    let mut actions: BTreeMap<String, TruncatedEntryV1> = BTreeMap::new();

    // Phase 1: Pre-pack uncompressed cap to keep memory and compression cost bounded.
    run_phase1_pre_pack_cap(&mut staged, max_archive_bytes, neutral, &mut actions);

    // Phase 2: Deterministic iterative compression loop (strictly bounded <= 64 pack calls).
    // Probe with `max_archive_bytes` (never `0`) so `manifest.json` reserves the full digit
    // width of `final_archive_bytes` and can never ship `0` on a non-empty archive.
    let mut iterations: usize = 0;
    let last_archive: Vec<u8> = loop {
        iterations += 1;
        let current_entries = snapshot_entries(&staged);
        let probe_report = build_report(
            max_archive_bytes,
            estimated_before,
            max_archive_bytes,
            &actions,
        );
        let archive_bytes = rebuild_manifest_and_pack(&current_entries, &probe_report)
            .map_err(BudgetError::PackFailed)?;

        let current_len = archive_bytes.len() as u64;
        if current_len <= max_archive_bytes {
            // Try fixed-point refinement right inside the budget loop so that a 1-3 byte
            // compression/framing shift (gzip Huffman or DEFLATE/ZIP) when updating
            // `final_archive_bytes` triggers one extra trim step whenever more reducible data
            // exists, while keeping `archive_bytes` (with non-zero `max_archive_bytes`) as a
            // guaranteed fallback at the hard Tier 0 floor.
            let mut best = archive_bytes;
            let mut refined_exact = false;
            let mut refinement_overshoot: Option<u64> = None;
            for _ in 0..MAX_FIXED_POINT_PROBES {
                let candidate_size = best.len() as u64;
                let refined_report = build_report(
                    max_archive_bytes,
                    estimated_before,
                    candidate_size,
                    &actions,
                );
                let candidate_archive =
                    rebuild_manifest_and_pack(&current_entries, &refined_report)
                        .map_err(BudgetError::PackFailed)?;
                let new_size = candidate_archive.len() as u64;
                if new_size <= max_archive_bytes {
                    best = candidate_archive;
                    refined_exact = true;
                    if new_size == candidate_size {
                        break;
                    }
                } else {
                    refinement_overshoot = Some(new_size);
                    break;
                }
            }

            if refined_exact || refinement_overshoot.is_none() || iterations >= MAX_PACK_ITERATIONS
            {
                break best;
            }

            // Refinement overflowed by a few bytes due to gzip Huffman jitter: attempt one more
            // deterministic trim step if reducible data remains; otherwise keep `best` (which is
            // already `<= max_archive_bytes` and carries non-zero `final_archive_bytes`).
            let overshoot = refinement_overshoot.unwrap_or(current_len);
            let excess = overshoot.saturating_sub(max_archive_bytes).max(1);
            let progressed = drop_tier3_batch(&mut staged, excess, &mut actions)
                || truncate_tier2_step(
                    &mut staged,
                    overshoot,
                    max_archive_bytes,
                    neutral,
                    &mut actions,
                )
                || drop_tier2_batch(&mut staged, excess, &mut actions)
                || truncate_tier1_step(&mut staged, neutral, &mut actions)
                || drop_tier1_batch(&mut staged, excess, &mut actions)
                || compact_tier0_step(&mut staged, neutral, &mut actions);
            if !progressed {
                break best;
            }
            continue;
        }
        if iterations >= MAX_PACK_ITERATIONS {
            return Err(BudgetError::FloorExceeded {
                budget_bytes: max_archive_bytes,
                minimum_core_bytes: current_len,
            });
        }

        let excess = current_len.saturating_sub(max_archive_bytes);
        let progressed = drop_tier3_batch(&mut staged, excess, &mut actions)
            || truncate_tier2_step(
                &mut staged,
                current_len,
                max_archive_bytes,
                neutral,
                &mut actions,
            )
            || drop_tier2_batch(&mut staged, excess, &mut actions)
            || truncate_tier1_step(&mut staged, neutral, &mut actions)
            || drop_tier1_batch(&mut staged, excess, &mut actions)
            || compact_tier0_step(&mut staged, neutral, &mut actions);

        if !progressed {
            // Double-check Tier 0 protection invariant before returning FloorExceeded.
            debug_assert!(staged
                .iter()
                .filter(|e| e.tier == 0)
                .all(|e| is_never_dropped_tier0(&e.rel_path)));
            return Err(BudgetError::FloorExceeded {
                budget_bytes: max_archive_bytes,
                minimum_core_bytes: current_len,
            });
        }
    };

    let final_entries = snapshot_entries(&staged);

    let final_size = last_archive.len() as u64;
    if final_size > max_archive_bytes {
        return Err(BudgetError::FloorExceeded {
            budget_bytes: max_archive_bytes,
            minimum_core_bytes: final_size,
        });
    }

    let final_report = build_report(max_archive_bytes, estimated_before, final_size, &actions);
    debug_assert_eq!(final_report.final_archive_bytes, last_archive.len() as u64);

    Ok(BudgetEnforcementResult {
        archive_bytes: last_archive,
        entries: final_entries,
        report: final_report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::bundle::build_deterministic_tar_gz;
    use flate2::read::GzDecoder;
    use hwbox_proto::hash::sha256_hex;
    use hwbox_proto::truncation::{parse_byte_size, parse_max_archive_bytes};
    use serde_json::json;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static BUDGET_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let n = BUDGET_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-budget-test-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn unpack_tar_gz_entries(archive_bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let gz = GzDecoder::new(archive_bytes);
        let mut tar = tar::Archive::new(gz);
        let mut map = BTreeMap::new();
        for item in tar.entries().expect("read tar entries") {
            let mut entry = item.expect("tar entry");
            let path = entry
                .path()
                .expect("entry path")
                .to_string_lossy()
                .to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read entry payload");
            map.insert(path, data);
        }
        map
    }

    type ArchiveEntry = (String, Vec<u8>);

    fn test_packer(
        archive_root: &str,
    ) -> impl FnMut(&[ArchiveEntry], &TruncationReportV1) -> Result<Vec<u8>, String> {
        let root = archive_root.to_string();
        move |entries: &[(String, Vec<u8>)], report: &TruncationReportV1| {
            let manifest_path = format!("{root}/manifest.json");
            let mut merged: Vec<(String, Vec<u8>)> = entries
                .iter()
                .filter(|(p, _)| p != &manifest_path)
                .cloned()
                .collect();
            let manifest_json = json!({
                "schema_version": 1,
                "mode": "unified_grab",
                "truncation_report": report,
            });
            let mut manifest_bytes = serde_json::to_vec_pretty(&manifest_json)
                .map_err(|e| format!("manifest serialize failed: {e}"))?;
            manifest_bytes.push(b'\n');
            merged.push((manifest_path, manifest_bytes));
            build_deterministic_tar_gz(merged)
        }
    }

    /// Generate high-entropy incompressible-ish log lines with recognizable HEAD and TAIL anchors.
    fn make_synthetic_log(line_count: usize, tag: &str) -> Vec<u8> {
        let mut out = String::with_capacity(line_count * 72);
        out.push_str(&format!("HEAD_ANCHOR_{tag}: boot_start=0000 status=init\n"));
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ (line_count as u64);
        for i in 1..line_count.saturating_sub(1) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push_str(&format!(
                "[{i:06}] {tag} seq={state:016x} metric={:08x} cpu={}\n",
                (state >> 32) as u32,
                i % 64
            ));
        }
        out.push_str(&format!(
            "TAIL_ANCHOR_{tag}: fatal_event=final_critical_line\n"
        ));
        out.into_bytes()
    }

    /// Generate pseudo-random incompressible binary ring buffer bytes.
    fn make_synthetic_ring(len: usize, seed: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state = seed | 1;
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn build_sample_grab_entries(root: &str) -> Vec<(String, Vec<u8>)> {
        let live_report = serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "boot_id": "boot-sim-0001",
            "host": {
                "hostname": "REDACTED-HOST",
                "kernel": "6.6.0-sim",
                "arch": "x86_64"
            },
            "warnings": []
        }))
        .expect("serialize live_report");

        let grab_summary = concat!(
            "=== [1/5] HOST & CAPTURE ===\n",
            "Host: REDACTED-HOST\n",
            "=== [2/5] RECENT INCIDENTS ===\n",
            "1 incident bundled\n",
            "=== [5/5] NOTES ===\n",
            "TAIL_SUMMARY_OK\n"
        )
        .as_bytes()
        .to_vec();

        let inc_old_report = serde_json::to_vec_pretty(&json!({
            "incident_id": "20261219T010000Z-aaaa1111",
            "verdict": { "priority": "P2", "category": "thermal_trip" }
        }))
        .expect("serialize old incident");

        let inc_new_report = serde_json::to_vec_pretty(&json!({
            "incident_id": "20261221T120000Z-bbbb2222",
            "verdict": { "priority": "P1", "category": "hw_mce_fatal" }
        }))
        .expect("serialize new incident");

        vec![
            (format!("{root}/live/live_report.json"), live_report),
            (format!("{root}/GRAB_SUMMARY.txt"), grab_summary),
            (
                format!("{root}/context.json"),
                b"{\"correlation_id\":\"corr-001\",\"source\":\"diag\"}\n".to_vec(),
            ),
            (
                format!("{root}/doctor.json"),
                b"{\"checks\":[{\"name\":\"ring\",\"status\":\"ok\"}]}\n".to_vec(),
            ),
            (
                format!("{root}/api_status.json"),
                b"{\"ok\":true,\"action\":\"status\"}\n".to_vec(),
            ),
            (
                format!("{root}/config_redacted.toml"),
                b"state_dir = \"/var/lib/diag\"\n".to_vec(),
            ),
            (
                format!("{root}/raw/boot_history.txt"),
                make_synthetic_log(200, "BOOT_HIST"),
            ),
            (
                format!("{root}/raw/blackbox_full.ring"),
                make_synthetic_ring(2 * 1024 * 1024, 0xA11C_E001),
            ),
            (
                format!("{root}/live/raw/blackbox_live_tail.ring"),
                make_synthetic_ring(256 * 1024, 0xB00B_1002),
            ),
            (
                format!("{root}/live/raw/live_kernel_tail.log"),
                make_synthetic_log(25_000, "KMSG"),
            ),
            (
                format!("{root}/incidents/20261219T010000Z-aaaa1111/report.json"),
                inc_old_report,
            ),
            (
                format!("{root}/incidents/20261219T010000Z-aaaa1111/SUMMARY.txt"),
                make_synthetic_log(120, "OLD_SUM"),
            ),
            (
                format!("{root}/incidents/20261219T010000Z-aaaa1111/raw/dmesg.log"),
                make_synthetic_log(5_000, "OLD_DMESG"),
            ),
            (
                format!("{root}/incidents/20261221T120000Z-bbbb2222/report.json"),
                inc_new_report,
            ),
            (
                format!("{root}/incidents/20261221T120000Z-bbbb2222/SUMMARY.txt"),
                make_synthetic_log(120, "NEW_SUM"),
            ),
        ]
    }

    #[test]
    fn size_parsing_valid_and_invalid_cases() {
        assert_eq!(parse_byte_size("8192"), Ok(8_192));
        assert_eq!(parse_byte_size("16KiB"), Ok(16_384));
        assert_eq!(parse_byte_size("16k"), Ok(16_384));
        assert_eq!(parse_byte_size("50mb"), Ok(50 * 1024 * 1024));
        assert_eq!(parse_max_archive_bytes("4096"), Ok(4_096));
        assert!(parse_max_archive_bytes("0").is_err());
        assert!(parse_max_archive_bytes("4095").is_err());
        assert!(parse_byte_size("-10M").is_err());
        assert!(parse_byte_size("12XB").is_err());
    }

    #[test]
    fn classify_entry_tier_matches_priority_hierarchy() {
        assert_eq!(classify_entry_tier("manifest.json"), 0);
        assert_eq!(classify_entry_tier("context.json"), 0);
        assert_eq!(classify_entry_tier("live/live_report.json"), 0);
        assert_eq!(classify_entry_tier("GRAB_SUMMARY.txt"), 0);
        assert_eq!(classify_entry_tier("REDACTION_NOTICE.txt"), 0);

        assert_eq!(classify_entry_tier("doctor.json"), 1);
        assert_eq!(classify_entry_tier("api_status.json"), 1);
        assert_eq!(classify_entry_tier("config_redacted.toml"), 1);
        assert_eq!(classify_entry_tier("providers_redacted/01-custom.toml"), 1);
        assert_eq!(classify_entry_tier("raw/boot_history.txt"), 1);
        assert_eq!(classify_entry_tier("raw/blackbox_boots.txt"), 1);
        assert_eq!(classify_entry_tier("live/LIVE_SUMMARY.txt"), 1);
        assert_eq!(classify_entry_tier("DIAGNOSIS.md"), 1);
        assert_eq!(classify_entry_tier("incidents/inc-1/report.json"), 1);
        assert_eq!(classify_entry_tier("incidents/inc-1/SUMMARY.txt"), 1);

        assert_eq!(classify_entry_tier("REPORT.html"), 2);
        assert_eq!(classify_entry_tier("telemetry_tail.csv"), 2);
        assert_eq!(classify_entry_tier("live/raw/telemetry_tail.csv"), 2);
        assert_eq!(classify_entry_tier("raw/telemetry_tail.csv"), 2);
        assert_eq!(classify_entry_tier("live/raw/live_kernel_tail.log"), 2);
        assert_eq!(classify_entry_tier("live/raw/notes.txt"), 2);
        assert_eq!(classify_entry_tier("incidents/inc-1/TIMELINE.txt"), 2);
        assert_eq!(classify_entry_tier("incidents/inc-1/raw/dmesg.log"), 2);
        assert_eq!(
            classify_entry_tier("incidents/inc-1/raw/pstore/dmesg-efi-1"),
            2
        );

        assert_eq!(classify_entry_tier("raw/blackbox_full.ring"), 3);
        assert_eq!(classify_entry_tier("live/raw/blackbox_live_tail.ring"), 3);
        assert_eq!(
            classify_entry_tier("incidents/inc-1/raw/blackbox_tail.ring"),
            3
        );
        assert_eq!(classify_entry_tier("incidents/inc-1/raw/smbios_dmi.bin"), 3);
    }

    #[test]
    fn enforces_16kib_and_8kib_budgets_deterministically_keeping_core_and_head_tail() {
        let root = "diag-bundle-20261221T120000Z";
        let entries_a = build_sample_grab_entries(root);
        let entries_b = build_sample_grab_entries(root);

        // 16 KiB budget: drops multi-MB rings, head+tail truncates multi-MB logs, keeps core intact.
        let res_16k_a =
            enforce_archive_budget(entries_a, root, 16 * 1024, false, test_packer(root))
                .expect("16 KiB budget should succeed");
        let res_16k_b =
            enforce_archive_budget(entries_b, root, 16 * 1024, false, test_packer(root))
                .expect("second 16 KiB run should succeed");

        assert!(res_16k_a.archive_bytes.len() as u64 <= 16 * 1024);
        assert_eq!(
            res_16k_a.report.final_archive_bytes,
            res_16k_a.archive_bytes.len() as u64
        );
        assert!(res_16k_a.report.truncated);
        assert!(res_16k_a.report.dropped_count >= 2);
        assert!(res_16k_a.report.truncated_count >= 1);

        // Determinism: two independent runs produce byte-for-byte identical `.tar.gz`.
        assert_eq!(res_16k_a.archive_bytes, res_16k_b.archive_bytes);
        assert_eq!(
            sha256_hex(&res_16k_a.archive_bytes),
            sha256_hex(&res_16k_b.archive_bytes)
        );
        assert_eq!(res_16k_a.report, res_16k_b.report);

        // Inspect unpacked 16 KiB tarball contents.
        let unpacked = unpack_tar_gz_entries(&res_16k_a.archive_bytes);
        assert!(unpacked.contains_key(&format!("{root}/manifest.json")));
        assert!(unpacked.contains_key(&format!("{root}/context.json")));
        assert!(unpacked.contains_key(&format!("{root}/live/live_report.json")));
        assert!(unpacked.contains_key(&format!("{root}/GRAB_SUMMARY.txt")));
        assert!(!unpacked.contains_key(&format!("{root}/raw/blackbox_full.ring")));
        assert!(!unpacked.contains_key(&format!("{root}/live/raw/blackbox_live_tail.ring")));

        // Verify truncated text log retains BOTH head anchor and tail anchor with single marker.
        let kmsg_path = format!("{root}/live/raw/live_kernel_tail.log");
        let kmsg_text = String::from_utf8(
            unpacked
                .get(&kmsg_path)
                .expect("live_kernel_tail.log retained at 16 KiB")
                .clone(),
        )
        .expect("truncated kmsg must be valid UTF-8");
        assert!(kmsg_text.contains("HEAD_ANCHOR_KMSG"));
        assert!(kmsg_text.contains("TAIL_ANCHOR_KMSG"));
        assert_eq!(kmsg_text.matches("[TRUNCATED ").count(), 1);

        // Verify report.entries is sorted deterministically by path.
        let paths: Vec<&str> = res_16k_a
            .report
            .entries
            .iter()
            .map(|e| e.path.as_str())
            .collect();
        let mut sorted_paths = paths.clone();
        sorted_paths.sort();
        assert_eq!(paths, sorted_paths);

        // 8 KiB tighter budget: also succeeds deterministically and keeps protected Tier 0 intact.
        let res_8k = enforce_archive_budget(
            build_sample_grab_entries(root),
            root,
            8 * 1024,
            true,
            test_packer(root),
        )
        .expect("8 KiB budget should succeed");
        assert!(res_8k.archive_bytes.len() as u64 <= 8 * 1024);
        assert_eq!(
            res_8k.report.final_archive_bytes,
            res_8k.archive_bytes.len() as u64
        );
        let unpacked_8k = unpack_tar_gz_entries(&res_8k.archive_bytes);
        assert!(unpacked_8k.contains_key(&format!("{root}/manifest.json")));
        assert!(unpacked_8k.contains_key(&format!("{root}/context.json")));
        assert!(unpacked_8k.contains_key(&format!("{root}/live/live_report.json")));
        assert!(unpacked_8k.contains_key(&format!("{root}/GRAB_SUMMARY.txt")));

        // Verify neutral mode produces zero brand strings in manifest report and truncated logs.
        let manifest_str = String::from_utf8(unpacked_8k[&format!("{root}/manifest.json")].clone())
            .expect("manifest utf-8");
        assert!(!manifest_str.to_ascii_lowercase().contains("hwbox"));
        for (p, payload) in &unpacked_8k {
            if p.ends_with(".log") || p.ends_with(".txt") {
                let s = String::from_utf8_lossy(payload);
                assert!(!s.to_ascii_lowercase().contains("hwbox"));
            }
        }
    }

    #[test]
    fn preserves_newest_incident_report_longest_under_tier1_pressure() {
        let root = "bundle-tier1";
        let mut entries = vec![
            (
                format!("{root}/live/live_report.json"),
                b"{\"schema_version\":1,\"boot_id\":\"b1\"}\n".to_vec(),
            ),
            (
                format!("{root}/GRAB_SUMMARY.txt"),
                b"SUMMARY_HEAD\nSUMMARY_TAIL\n".to_vec(),
            ),
            (
                format!("{root}/doctor.json"),
                serde_json::to_vec_pretty(&json!({
                    "checks": (0..60).map(|i| json!({
                        "name": format!("chk-{i:03}"),
                        "detail": format!("val-{:016x}", (i as u64).wrapping_mul(0x1234_5678_9ABC_DEF1))
                    })).collect::<Vec<_>>()
                }))
                .expect("doctor"),
            ),
            (
                format!("{root}/incidents/20261201T000000Z-11111111/report.json"),
                serde_json::to_vec_pretty(&json!({
                    "incident_id": "20261201T000000Z-11111111",
                    "events": (0..600).map(|i| {
                        let mut x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678;
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        format!("old-evt-{i:03}-{x:016x}-{:016x}", x.rotate_left(19))
                    }).collect::<Vec<_>>()
                }))
                .expect("old report"),
            ),
            (
                format!("{root}/incidents/20261221T000000Z-99999999/report.json"),
                b"{\"incident_id\":\"20261221T000000Z-99999999\",\"verdict\":\"P1\"}\n".to_vec(),
            ),
        ];
        // Add a Tier 3 ring to ensure Tier 3 drops first too.
        entries.push((
            format!("{root}/raw/blackbox_full.ring"),
            make_synthetic_ring(32 * 1024, 0xDEAD_BEEF),
        ));

        // Pick a budget tight enough to drop old incident + doctor.json, while keeping newest report.json.
        let res = enforce_archive_budget(entries, root, 4_096, true, test_packer(root))
            .expect("4 KiB budget should retain core + newest incident report");
        assert!(res.archive_bytes.len() as u64 <= 4_096);
        let unpacked = unpack_tar_gz_entries(&res.archive_bytes);
        assert!(
            unpacked.contains_key(&format!(
                "{root}/incidents/20261221T000000Z-99999999/report.json"
            )),
            "newest incident report.json should be preserved longest"
        );
        assert!(
            !unpacked.contains_key(&format!(
                "{root}/incidents/20261201T000000Z-11111111/report.json"
            )),
            "older incident report.json should be dropped before newest"
        );
    }

    #[test]
    fn utf8_multibyte_head_tail_truncation_never_splits_code_points() {
        // Mix 2-byte accented, 3-byte CJK, and 4-byte emoji characters with zero ASCII newlines.
        let unit = "é中🔥文テスト🚀äöü";
        let big: String = unit.repeat(200);
        assert!(big.len() > 3_000);

        // Sweep every single byte boundary around small, medium, and large caps.
        for cap in [
            0usize, 1, 2, 3, 4, 5, 10, 31, 45, 64, 99, 100, 101, 102, 103, 256, 512, 1024,
        ] {
            for neutral in [false, true] {
                let truncated = truncate_text_head_tail(big.as_bytes(), cap, neutral);
                assert!(
                    truncated.len() <= cap,
                    "truncated len {} exceeded cap {cap} (neutral={neutral})",
                    truncated.len()
                );
                let as_str = std::str::from_utf8(&truncated)
                    .expect("UTF-8 input must remain valid UTF-8 after head+tail truncation");
                if cap >= 128 {
                    assert!(as_str.starts_with('é'));
                    assert!(as_str.ends_with('ü'));
                    if neutral {
                        assert!(as_str.contains("[TRUNCATED "));
                        assert!(!as_str.contains("archive budget"));
                    } else {
                        assert!(as_str.contains("to fit archive budget]"));
                    }
                }
            }
        }
    }

    #[test]
    fn tiny_budget_returns_floor_exceeded_without_panicking() {
        let root = "tiny-budget";
        let entries = build_sample_grab_entries(root);
        let err = enforce_archive_budget(entries, root, 256, true, test_packer(root))
            .expect_err("256-byte budget must fail with FloorExceeded");
        match err {
            BudgetError::FloorExceeded {
                budget_bytes,
                minimum_core_bytes,
            } => {
                assert_eq!(budget_bytes, 256);
                assert!(minimum_core_bytes > 256);
            }
            other => panic!("expected BudgetError::FloorExceeded, got {other:?}"),
        }
    }

    #[test]
    fn read_file_head_tail_bounded_handles_large_file_utf8_and_rejects_symlinks() {
        let dir = temp_test_dir("bounded-read");
        let small_path = dir.join("small.txt");
        fs::write(&small_path, "hello small\n").expect("write small file");
        let (small_bytes, small_orig, small_trunc) =
            read_file_head_tail_bounded(&small_path, 4096).expect("read small file");
        assert_eq!(small_bytes, b"hello small\n");
        assert_eq!(small_orig, 12);
        assert!(!small_trunc);

        // Large multi-megabyte UTF-8 file with CJK/emoji head & tail anchors.
        let large_path = dir.join("giant.log");
        {
            let mut f = File::create(&large_path).expect("create giant log");
            writeln!(f, "HEAD_开始_🔥: first critical record").expect("write head");
            let chunk = "中🔥日志数据 line payload 0123456789abcdef 0123456789abcdef\n";
            for _ in 0..40_000 {
                f.write_all(chunk.as_bytes()).expect("write body");
            }
            writeln!(f, "TAIL_结束_🚀: final critical record").expect("write tail");
        }
        let expected_len = fs::metadata(&large_path).expect("stat giant log").len();
        assert!(expected_len > 2 * 1024 * 1024);

        let cap = 4_096usize;
        let (bounded, orig_len, was_truncated) =
            read_file_head_tail_bounded(&large_path, cap).expect("read bounded giant log");
        assert!(was_truncated);
        assert_eq!(orig_len, expected_len);
        assert!(bounded.len() <= cap);
        let text = String::from_utf8(bounded).expect("bounded giant log must be valid UTF-8");
        assert!(text.contains("HEAD_开始_🔥: first critical record"));
        assert!(text.contains("TAIL_结束_🚀: final critical record"));
        assert!(text.contains("... [TRUNCATED "));
        assert!(text.contains("bytes to fit archive budget] ..."));

        // Non-regular directory path must be rejected.
        let sub_dir = dir.join("not_a_file");
        fs::create_dir(&sub_dir).expect("create subdir");
        assert!(read_file_head_tail_bounded(&sub_dir, 4096).is_err());

        // Symlink rejection test.
        let link_path = dir.join("symlink.log");
        #[cfg(unix)]
        let symlink_created = std::os::unix::fs::symlink(&small_path, &link_path).is_ok();
        #[cfg(windows)]
        let symlink_created = std::os::windows::fs::symlink_file(&small_path, &link_path).is_ok();

        if symlink_created {
            let err = read_file_head_tail_bounded(&link_path, 4096)
                .expect_err("symlink must be rejected");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_truncation_when_archive_already_fits_budget() {
        let root = "fits-budget";
        let entries = vec![
            (
                format!("{root}/live/live_report.json"),
                b"{\"schema_version\":1}\n".to_vec(),
            ),
            (format!("{root}/GRAB_SUMMARY.txt"), b"ok\n".to_vec()),
            (
                format!("{root}/live/raw/live_kernel_tail.log"),
                b"line 1\nline 2\n".to_vec(),
            ),
        ];
        let res = enforce_archive_budget(entries, root, 64 * 1024, false, test_packer(root))
            .expect("small archive fits easily");
        assert!(!res.report.truncated);
        assert_eq!(res.report.dropped_count, 0);
        assert_eq!(res.report.truncated_count, 0);
        assert!(res.report.entries.is_empty());
        assert_eq!(
            res.report.final_archive_bytes,
            res.archive_bytes.len() as u64
        );
        assert!(res.archive_bytes.len() as u64 <= 64 * 1024);
    }

    #[test]
    fn bounded_iterations_with_many_files_and_tier0_compaction_preserves_valid_json() {
        let root = "many-files";
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            (
                format!("{root}/live/live_report.json"),
                serde_json::to_vec_pretty(&json!({
                    "schema_version": 1,
                    "boot_id": "boot-compact-01",
                    "summary_lines": (0..80)
                        .map(|i| format!("metric-{i:03}: {:016x}", (i as u64).wrapping_mul(0x517C_C1B7_2722_0A95)))
                        .collect::<Vec<_>>()
                }))
                .expect("pretty live_report"),
            ),
            (
                format!("{root}/GRAB_SUMMARY.txt"),
                make_synthetic_log(200, "GRAB_SUM"),
            ),
        ];

        for idx in 0..20usize {
            entries.push((
                format!("{root}/incidents/202612{idx:02}T000000Z-aaaa/raw/ring_{idx:02}.ring"),
                make_synthetic_ring(4_096, 0x1000 + idx as u64),
            ));
        }
        for idx in 0..40usize {
            entries.push((
                format!("{root}/incidents/20261201T000000Z-aaaa/raw/log_{idx:02}.log"),
                make_synthetic_log(60, &format!("L{idx:02}")),
            ));
        }

        let mut pack_calls: usize = 0;
        let mut inner_packer = test_packer(root);
        let res = enforce_archive_budget(entries, root, 6 * 1024, true, |e, r| {
            pack_calls += 1;
            inner_packer(e, r)
        })
        .expect("6 KiB budget over 62 files should converge within <= 64 iterations");

        assert!(
            pack_calls <= 64,
            "pack calls {pack_calls} exceeded hard 64-iteration cap"
        );
        assert!(res.archive_bytes.len() as u64 <= 6 * 1024);
        assert_eq!(
            res.report.final_archive_bytes,
            res.archive_bytes.len() as u64
        );

        let unpacked = unpack_tar_gz_entries(&res.archive_bytes);
        let live_json_bytes = unpacked
            .get(&format!("{root}/live/live_report.json"))
            .expect("live_report.json must never be dropped");
        let parsed: Value = serde_json::from_slice(live_json_bytes)
            .expect("live_report.json must remain valid JSON even if compacted");
        assert_eq!(parsed["boot_id"], "boot-compact-01");
        assert!(unpacked.contains_key(&format!("{root}/GRAB_SUMMARY.txt")));
        assert!(unpacked.contains_key(&format!("{root}/manifest.json")));
    }

    #[test]
    fn truncate_text_head_tail_tolerates_non_utf8_raw_bytes_without_panicking() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"HEAD_RAW\n");
        raw.extend_from_slice(&[0xFF, 0xFE, 0x80, 0x81, 0x82, 0x83]);
        raw.extend_from_slice(&vec![b'x'; 2_000]);
        raw.extend_from_slice(&[0xFF, 0xC0, 0x80]);
        raw.extend_from_slice(b"\nTAIL_RAW\n");

        let out = truncate_text_head_tail(&raw, 256, true);
        assert!(out.len() <= 256);
        assert!(out.starts_with(b"HEAD_RAW"));
        assert!(out.ends_with(b"TAIL_RAW\n"));
    }

    fn make_synthetic_telemetry_csv(row_count: usize) -> Vec<u8> {
        let mut out = String::from(
            "seq,wall_utc,pkg_power_w,psu_input_w,cpu_temp_c,dimm_temp_c,vrm_temp_c,core_freq_mhz,vcore_mv,cpu_busy_pct,throttle_flags,frame_type\n",
        );
        let mut state: u64 = 0xD1B5_4A32_D192_ED03 ^ (row_count as u64);
        for i in 0..row_count {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let pwr = 100.0 + ((state % 25000) as f64) / 100.0;
            let psu = pwr + 35.0;
            let vrm = 40.0 + (((state >> 16) % 450) as f64) / 10.0;
            let freq = 2600 + ((state >> 28) % 2400) as u32;
            let mv = 900 + ((state >> 40) % 400) as u32;
            let busy = ((state >> 48) % 10000) as f64 / 100.0;
            out.push_str(&format!(
                "{i},2026-12-23T{:02}:{:02}:{:02}Z,{pwr:.2},{psu:.2},,42.0,{vrm:.1},{freq},{mv},{busy:.2},0x{:08x},telemetry\n",
                (i / 3600) % 24,
                (i / 60) % 60,
                i % 60,
                (state as u32) & 0xFF
            ));
        }
        out.into_bytes()
    }

    fn make_synthetic_report_html(padding_blocks: usize) -> Vec<u8> {
        let mut out =
            String::from("<!DOCTYPE html><html><head><title>Report</title></head><body>\n");
        let mut state: u64 = 0x94D0_49BB_1331_11EB ^ (padding_blocks as u64);
        for i in 0..padding_blocks {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push_str(&format!(
                "<p data-i=\"{i}\">block-{state:016x}-{:016x}</p>\n",
                state.rotate_left(17)
            ));
        }
        out.push_str("</body></html>\n");
        out.into_bytes()
    }

    #[test]
    fn downsample_csv_bytes_preserves_header_first_last_and_quoted_records() {
        let csv = make_synthetic_telemetry_csv(200);
        let small = downsample_csv_bytes(&csv, 1_024).expect("should downsample to <= 1024B");
        assert!(small.len() <= 1_024);
        assert!(small.len() < csv.len());
        let text = String::from_utf8(small).expect("valid utf-8 csv");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "seq,wall_utc,pkg_power_w,psu_input_w,cpu_temp_c,dimm_temp_c,vrm_temp_c,core_freq_mhz,vcore_mv,cpu_busy_pct,throttle_flags,frame_type"
        );
        assert!(lines.len() >= 3, "expected header + first + last rows");
        assert!(lines[1].starts_with("0,"), "first row must be preserved");
        assert!(
            lines.last().unwrap().starts_with("199,"),
            "last row must be preserved"
        );

        // Quoted comma and embedded newline stay together as a single CSV record.
        let quoted = b"id,note\n1,\"alpha, beta\nsecond line\"\n2,\"gamma\"\n3,\"delta\"\n";
        let (hdr, rows) = split_csv_records(quoted).expect("parse quoted csv");
        assert_eq!(hdr, b"id,note\n");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], b"1,\"alpha, beta\nsecond line\"\n");

        // Header-only or oversized header returns None.
        assert!(downsample_csv_bytes(b"a,b\n", 1).is_none());
        assert!(downsample_csv_bytes(b"a,b,c,d,e\n1,2,3,4,5\n", 4).is_none());
    }

    #[test]
    fn staged_entry_never_head_tail_slices_html_or_csv() {
        let mut html_entry = StagedEntry::new(
            "bundle/REPORT.html".to_string(),
            make_synthetic_report_html(100),
            "bundle",
        );
        assert!(!html_entry.apply_head_tail_shrink(512, false));

        let mut csv_entry = StagedEntry::new(
            "bundle/live/raw/telemetry_tail.csv".to_string(),
            make_synthetic_telemetry_csv(100),
            "bundle",
        );
        assert!(!csv_entry.apply_head_tail_shrink(512, false));
    }

    #[test]
    fn v091_artifacts_survive_16m_and_enforce_64k_16k_4k_budgets_cleanly() {
        let root = "diag-v091";
        let diag_md = make_synthetic_log(180, "DIAG_MD");
        let report_html = make_synthetic_report_html(2_400);
        let csv_bytes = make_synthetic_telemetry_csv(600);
        let newest_inc =
            b"{\"incident_id\":\"20261223T000000Z-new\",\"verdict\":\"P1\"}\n".to_vec();

        let make_entries = || {
            vec![
                (
                    format!("{root}/live/live_report.json"),
                    b"{\"schema_version\":1,\"boot_id\":\"b-v091\"}\n".to_vec(),
                ),
                (
                    format!("{root}/GRAB_SUMMARY.txt"),
                    b"GRAB_SUM_OK\n".to_vec(),
                ),
                (
                    format!("{root}/context.json"),
                    b"{\"correlation_id\":\"c-091\"}\n".to_vec(),
                ),
                (format!("{root}/REDACTION_NOTICE.txt"), b"notice\n".to_vec()),
                (format!("{root}/DIAGNOSIS.md"), diag_md.clone()),
                (format!("{root}/REPORT.html"), report_html.clone()),
                (
                    format!("{root}/live/raw/telemetry_tail.csv"),
                    csv_bytes.clone(),
                ),
                (
                    format!("{root}/incidents/20261223T000000Z-new/report.json"),
                    newest_inc.clone(),
                ),
            ]
        };

        // 16 MiB default budget: DIAGNOSIS.md, REPORT.html, telemetry_tail.csv all intact.
        let res_16m = enforce_archive_budget(
            make_entries(),
            root,
            16 * 1024 * 1024,
            false,
            test_packer(root),
        )
        .expect("16 MiB budget should keep all v0.9.1 artifacts intact");
        assert!(!res_16m.report.truncated);
        let unp_16m = unpack_tar_gz_entries(&res_16m.archive_bytes);
        assert_eq!(unp_16m[&format!("{root}/DIAGNOSIS.md")], diag_md);
        assert_eq!(unp_16m[&format!("{root}/REPORT.html")], report_html);
        assert_eq!(
            unp_16m[&format!("{root}/live/raw/telemetry_tail.csv")],
            csv_bytes
        );

        // 64 KiB budget: HTML dropped whole (never half-sliced!), CSV downsampled or intact, Tier 0 intact.
        let res_64k =
            enforce_archive_budget(make_entries(), root, 64 * 1024, false, test_packer(root))
                .expect("64 KiB budget should succeed");
        assert!(res_64k.archive_bytes.len() as u64 <= 64 * 1024);
        let unp_64k = unpack_tar_gz_entries(&res_64k.archive_bytes);
        if let Some(html_kept) = unp_64k.get(&format!("{root}/REPORT.html")) {
            assert_eq!(
                html_kept, &report_html,
                "REPORT.html must never be partially sliced"
            );
        } else {
            let rec = res_64k
                .report
                .entries
                .iter()
                .find(|e| e.path == "REPORT.html")
                .expect("dropped REPORT.html must appear in truncation_report");
            assert_eq!(rec.action, TruncationAction::Dropped);
            assert_eq!(rec.retained_bytes, 0);
        }
        assert!(unp_64k.contains_key(&format!("{root}/manifest.json")));
        assert!(unp_64k.contains_key(&format!("{root}/DIAGNOSIS.md")));

        // 16 KiB budget: REPORT.html dropped whole, CSV compacted or dropped cleanly, Tier 0 + newest report survive.
        let res_16k_a =
            enforce_archive_budget(make_entries(), root, 16 * 1024, false, test_packer(root))
                .expect("16 KiB budget should succeed");
        let res_16k_b =
            enforce_archive_budget(make_entries(), root, 16 * 1024, false, test_packer(root))
                .expect("second 16 KiB run should succeed");
        assert_eq!(res_16k_a.archive_bytes, res_16k_b.archive_bytes);
        assert!(res_16k_a.archive_bytes.len() as u64 <= 16 * 1024);
        assert_eq!(
            res_16k_a.report.final_archive_bytes,
            res_16k_a.archive_bytes.len() as u64
        );
        let unp_16k = unpack_tar_gz_entries(&res_16k_a.archive_bytes);
        assert!(!unp_16k.contains_key(&format!("{root}/REPORT.html")));
        let html_rec = res_16k_a
            .report
            .entries
            .iter()
            .find(|e| e.path == "REPORT.html")
            .expect("REPORT.html drop recorded");
        assert_eq!(html_rec.action, TruncationAction::Dropped);
        assert_eq!(html_rec.tier, 2);
        if let Some(csv_kept) = unp_16k.get(&format!("{root}/live/raw/telemetry_tail.csv")) {
            let csv_str = String::from_utf8(csv_kept.clone()).expect("valid utf-8 csv");
            assert!(csv_str.starts_with("seq,wall_utc,pkg_power_w,"));
            assert!(!csv_str.contains("[TRUNCATED "));
        }
        assert!(unp_16k.contains_key(&format!("{root}/live/live_report.json")));
        assert!(unp_16k.contains_key(&format!("{root}/GRAB_SUMMARY.txt")));
        assert!(unp_16k.contains_key(&format!("{root}/REDACTION_NOTICE.txt")));
        assert!(unp_16k.contains_key(&format!("{root}/context.json")));
        assert!(unp_16k.contains_key(&format!(
            "{root}/incidents/20261223T000000Z-new/report.json"
        )));

        // 4 KiB tight budget: Tier 0 survives, REPORT.html & CSV dropped whole, DIAGNOSIS.md truncated/dropped before newest report.json.
        let res_4k =
            enforce_archive_budget(make_entries(), root, 4 * 1024, true, test_packer(root))
                .expect("4 KiB budget should succeed");
        assert!(res_4k.archive_bytes.len() as u64 <= 4 * 1024);
        let unp_4k = unpack_tar_gz_entries(&res_4k.archive_bytes);
        assert!(!unp_4k.contains_key(&format!("{root}/REPORT.html")));
        assert!(unp_4k.contains_key(&format!("{root}/manifest.json")));
        assert!(unp_4k.contains_key(&format!("{root}/context.json")));
        assert!(unp_4k.contains_key(&format!("{root}/live/live_report.json")));
        assert!(unp_4k.contains_key(&format!("{root}/GRAB_SUMMARY.txt")));
        assert!(unp_4k.contains_key(&format!("{root}/REDACTION_NOTICE.txt")));
        assert!(
            unp_4k.contains_key(&format!(
                "{root}/incidents/20261223T000000Z-new/report.json"
            )),
            "newest incident report.json outlives DIAGNOSIS.md (rank 1 vs rank 4)"
        );
    }
}

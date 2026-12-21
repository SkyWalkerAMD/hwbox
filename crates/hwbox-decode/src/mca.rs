//! x86 Machine Check Architecture (MCA/MCE) bank & `MCACOD` domain classifier and
//! structured parser for kernel MCE logs, `/var/log/mcelog`, and ACPI CPER events.

use std::collections::BTreeSet;

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use hwbox_proto::report::{format_utc_iso8601, McaDomain, McaFaultRecord};

use crate::kmsg::extract_pcie_bdfs;
use crate::time_window::{parse_timestamp_utc, MAX_RFC3339_EPOCH_S};

/// Structured [`McaFaultRecord`] paired with an optional extracted UTC RFC 3339 timestamp
/// (e.g. from `/var/log/mcelog` `TIME <epoch>` lines or leading ISO-8601/RFC-3339 prefixes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedMcaFaultRecord {
    pub record: McaFaultRecord,
    pub timestamp_utc: Option<String>,
}

/// Maximum number of deduplicated MCA fault records retained per report.
pub const MAX_MCA_FAULTS: usize = 32;

type McaDedupKey = (
    String,
    Option<u8>,
    Option<String>,
    Option<u32>,
    Option<u8>,
    Option<u32>,
    Option<String>,
    Option<String>,
    &'static str,
    bool,
);

/// Maximum UTF-8 byte length of `McaFaultRecord::raw_excerpt`.
const MAX_EXCERPT_BYTES: usize = 200;

/// Maximum lines grouped into a single multi-line MCE / mcelog block.
const MAX_MCE_BLOCK_LINES: usize = 16;

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Normalize vendor hint strings into `"intel"`, `"amd"`, or `"unknown"`.
fn normalize_vendor(raw: &str) -> &'static str {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("intel") || lower == "0" {
        "intel"
    } else if lower.contains("amd") || lower == "2" {
        "amd"
    } else {
        "unknown"
    }
}

/// Boundary-safe case-insensitive acronym match:
/// preceding byte (if any) must NOT be ASCII alphanumeric;
/// following byte (if any) must NOT be ASCII alphabetic (so `UMC0`, `DIMM_A1`, `iMC1` match,
/// while substrings like `aerial` or `limit` do not).
fn contains_acronym(lower: &str, needle: &str) -> bool {
    let bytes = lower.as_bytes();
    let nlen = needle.len();
    if nlen == 0 || bytes.len() < nlen {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = lower.get(start..).and_then(|s| s.find(needle)) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + nlen;
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphabetic();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Boundary-safe case-insensitive phrase match (word boundaries on both ends).
fn contains_phrase(lower: &str, phrase: &str) -> bool {
    let bytes = lower.as_bytes();
    let plen = phrase.len();
    if plen == 0 || bytes.len() < plen {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = lower.get(start..).and_then(|s| s.find(phrase)) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + plen;
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn has_memory_cue(lower: &str) -> bool {
    contains_acronym(lower, "umc")
        || contains_acronym(lower, "imc")
        || contains_acronym(lower, "dimm")
        || contains_phrase(lower, "memory error")
        || contains_phrase(lower, "ecc ue")
        || contains_phrase(lower, "dram ecc")
}

fn has_pcie_io_cue(lower: &str) -> bool {
    contains_acronym(lower, "iio")
        || contains_acronym(lower, "nbio")
        || contains_acronym(lower, "iommu")
        || contains_acronym(lower, "pcie")
        || contains_acronym(lower, "aer")
}

fn has_power_thermal_cue(lower: &str) -> bool {
    contains_acronym(lower, "thermtrip")
        || contains_acronym(lower, "fivr")
        || contains_acronym(lower, "svid")
        || contains_acronym(lower, "prochot")
        || contains_acronym(lower, "vrm")
}

fn has_core_cache_cue(lower: &str) -> bool {
    contains_phrase(lower, "infinity fabric")
        || contains_phrase(lower, "data fabric")
        || contains_phrase(lower, "l2 cache")
        || contains_phrase(lower, "execution unit")
        || contains_phrase(lower, "instruction fetch")
}

/// Classify an MCA fault into its physical hardware domain following strict 5-domain priority:
/// 1. `MemoryChannel`
/// 2. `PcieIoPeripheral`
/// 3. `PowerThermal`
/// 4. `CoreCacheInterconnect`
/// 5. `Unknown`
pub fn classify_mca_domain(
    vendor: &str,
    bank: Option<u8>,
    mcacod: Option<u16>,
    text: &str,
) -> McaDomain {
    let vendor_norm = normalize_vendor(vendor);
    let lower = text.to_ascii_lowercase();

    // 1. MemoryChannel
    let mcacod_mem = mcacod.is_some_and(|c| (c & 0xEF80) == 0x0080 || (c & 0xFF80) == 0x0280);
    let amd_umc_bank_mem = vendor_norm == "amd"
        && bank.is_some_and(|b| (15..=20).contains(&b))
        && (mcacod_mem
            || mcacod.is_some_and(|c| (c & 0x0080) != 0)
            || has_memory_cue(&lower)
            || contains_acronym(&lower, "dram")
            || contains_acronym(&lower, "ecc")
            || contains_acronym(&lower, "memory"));
    if mcacod_mem || has_memory_cue(&lower) || amd_umc_bank_mem {
        return McaDomain::MemoryChannel;
    }

    // 2. PcieIoPeripheral
    let mcacod_pcie =
        mcacod.is_some_and(|c| c == 0x0E0B || ((c & 0xF800) == 0x0800 && (c & 0xFF00) != 0x0100));
    if mcacod_pcie || has_pcie_io_cue(&lower) {
        return McaDomain::PcieIoPeripheral;
    }

    // 3. PowerThermal
    if mcacod == Some(0x0407) || has_power_thermal_cue(&lower) {
        return McaDomain::PowerThermal;
    }

    // 4. CoreCacheInterconnect
    let mcacod_core = mcacod.is_some_and(|c| c == 0x0400 || (c & 0xFF00) == 0x0100 || c == 0x0406);
    let bank_core = (vendor_norm == "intel" && bank.is_some_and(|b| b <= 4))
        || (vendor_norm == "amd" && bank.is_some_and(|b| b <= 6 || (22..=24).contains(&b)));
    if mcacod_core || bank_core || has_core_cache_cue(&lower) {
        return McaDomain::CoreCacheInterconnect;
    }

    // 5. Unknown
    McaDomain::Unknown
}

fn tokenize(s: &str) -> Vec<&str> {
    s.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']'))
        .filter(|t| !t.is_empty())
        .collect()
}

fn parse_hex_u64_token(raw: &str, min_hex_digits: usize) -> Option<u64> {
    let trimmed = raw.trim_end_matches(&[':', ',', ';'][..]);
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.len() < min_hex_digits
        || stripped.len() > 16
        || !stripped.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    u64::from_str_radix(stripped, 16).ok()
}

fn parse_dec_or_hex_u32(raw: &str) -> Option<u32> {
    let trimmed = raw.trim_end_matches(&[':', ',', ';'][..]);
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if !hex.is_empty() && hex.len() <= 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return u32::from_str_radix(hex, 16).ok();
        }
        return None;
    }
    if trimmed.is_empty() || trimmed.len() > 10 {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u32>().ok();
    }
    if trimmed.len() <= 8 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return u32::from_str_radix(trimmed, 16).ok();
    }
    None
}

/// Extract `(bank, status)` from `Bank <n>: <hex>` or AMD `MC<n>_STATUS[...]: <hex>`.
fn extract_bank_and_status(line: &str) -> (Option<u8>, Option<u64>) {
    let mut bank: Option<u8> = None;
    let mut status: Option<u64> = None;

    // AMD kernel format: `MC17_STATUS[-|UE|...]: 0xbc20000000010090`
    let upper = line.to_ascii_uppercase();
    if let Some(pos) = upper.find("_STATUS") {
        let prefix = &upper[..pos];
        if let Some(mc_pos) = prefix.rfind("MC") {
            let digits = &prefix[mc_pos + 2..];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(b) = digits.parse::<u8>() {
                    bank = Some(b);
                }
            }
        }
        if let Some(after) = line.get(pos + 7..) {
            if let Some((_, val_part)) = after.split_once(':') {
                if let Some(tok) = val_part.split_whitespace().next() {
                    if let Some(v) = parse_hex_u64_token(tok, 8) {
                        status = Some(v);
                    }
                }
            }
        }
    }

    let tokens = tokenize(line);
    for (idx, tok) in tokens.iter().enumerate() {
        let key = tok.trim_end_matches(':').to_ascii_lowercase();
        if key == "bank" {
            if let Some(next_tok) = tokens.get(idx + 1) {
                let bank_digits = next_tok.trim_end_matches(':');
                if !bank_digits.is_empty() && bank_digits.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(b) = bank_digits.parse::<u8>() {
                        if bank.is_none() {
                            bank = Some(b);
                        }
                        if next_tok.ends_with(':') {
                            if let Some(hex_tok) = tokens.get(idx + 2) {
                                if let Some(v) = parse_hex_u64_token(hex_tok, 8) {
                                    if status.is_none() {
                                        status = Some(v);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if key == "status" && !tok.ends_with(':') {
            // Classic kernel/mcelog `STATUS b200000000010090` (excludes `MCGSTATUS` / `MCi status:`)
            if let Some(hex_tok) = tokens.get(idx + 1) {
                if let Some(v) = parse_hex_u64_token(hex_tok, 8) {
                    if status.is_none() {
                        status = Some(v);
                    }
                }
            }
        }
    }

    (bank, status)
}

fn extract_cpu_id(line: &str) -> Option<u32> {
    let tokens = tokenize(line);
    for (idx, tok) in tokens.iter().enumerate() {
        let lower = tok.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("cpu:") {
            let digits = rest.trim_end_matches(':');
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(v) = digits.parse::<u32>() {
                    return Some(v);
                }
            }
        }
        if let Some(rest) = lower.strip_prefix("cpu#") {
            let digits = rest.trim_end_matches(':');
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(v) = digits.parse::<u32>() {
                    return Some(v);
                }
            }
        }
        if lower.trim_end_matches(':') == "cpu" {
            if let Some(next_tok) = tokens.get(idx + 1) {
                let digits = next_tok.trim_end_matches(':');
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(v) = digits.parse::<u32>() {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

fn extract_socket_id(line: &str) -> Option<u8> {
    let tokens = tokenize(line);
    for pair in tokens.windows(2) {
        let k = pair[0].trim_end_matches(':').to_ascii_lowercase();
        if k == "socket" || k == "socketid" {
            let digits = pair[1].trim_end_matches(':');
            if let Ok(v) = digits.parse::<u8>() {
                return Some(v);
            }
        }
    }
    None
}

fn extract_apic_id(line: &str) -> Option<u32> {
    let tokens = tokenize(line);
    for pair in tokens.windows(2) {
        let k = pair[0].trim_end_matches(':').to_ascii_lowercase();
        if k == "apic" || k == "apicid" {
            if let Some(v) = parse_dec_or_hex_u32(pair[1]) {
                return Some(v);
            }
        }
    }
    None
}

fn extract_vendor_from_block(text: &str) -> Option<&'static str> {
    let tokens = tokenize(text);
    for pair in tokens.windows(2) {
        if pair[0].eq_ignore_ascii_case("processor") {
            if let Some((vendor_num, _cpuid)) = pair[1].split_once(':') {
                match vendor_num {
                    "0" => return Some("intel"),
                    "2" => return Some("amd"),
                    _ => {}
                }
            }
        }
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("cpuid vendor intel") || lower.contains("genuineintel") {
        return Some("intel");
    }
    if lower.contains("cpuid vendor amd") || lower.contains("authenticamd") {
        return Some("amd");
    }
    None
}

fn extract_dimm_slot(text: &str) -> Option<String> {
    for raw_tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '=' | '/')
    }) {
        let tok = raw_tok.trim_end_matches(&[':', '.'][..]);
        let lower = tok.to_ascii_lowercase();
        let is_dimm_prefixed = lower.starts_with("dimm") && tok.len() >= 5;
        let is_embedded_dimm = lower.contains("_dimm") && tok.len() >= 6;
        if (is_dimm_prefixed || is_embedded_dimm)
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && tok
                .bytes()
                .any(|b| b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Some(sanitize_control_chars(tok));
        }
    }
    None
}

fn is_new_mce_block_start(line: &str, current_has_status: bool) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("machine check exception:")
        || lower.contains("machine check:")
        || lower.contains("hardware event. this is not a software error")
    {
        return true;
    }
    if let Some(after_mce) = lower.strip_prefix("mce ") {
        if after_mce
            .split_whitespace()
            .next()
            .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    let (bank, status) = extract_bank_and_status(line);
    if upper_has_mc_status(line) {
        return true;
    }
    if (bank.is_some() && status.is_some()) || (status.is_some() && current_has_status) {
        return true;
    }
    false
}

fn upper_has_mc_status(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    if let Some(pos) = upper.find("_STATUS") {
        let prefix = &upper[..pos];
        if let Some(mc_pos) = prefix.rfind("MC") {
            let digits = &prefix[mc_pos + 2..];
            return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

fn strip_log_prefix(line: &str) -> &str {
    let trimmed = line.trim_start();
    // Strip leading dmesg `[  123.456]` prefix if present
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((inside, rest)) = after_open.split_once(']') {
            if !inside.is_empty()
                && inside
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'.' || b == b' ')
            {
                return rest.trim_start();
            }
        }
    }
    // Strip leading `kernel:` syslog/journal prefix if present
    if let Some((_, after_kernel)) = trimmed.split_once("kernel:") {
        return after_kernel.trim_start();
    }
    trimmed
}

fn is_mce_continuation_line(line: &str) -> bool {
    if line.is_empty() {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    let stripped = strip_log_prefix(&lower);
    lower.contains("mce:")
        || lower.contains("[hardware error]")
        || stripped.starts_with("cpu ")
        || stripped.starts_with("bank ")
        || stripped.starts_with("misc ")
        || stripped.starts_with("addr ")
        || stripped.starts_with("time ")
        || stripped.starts_with("status ")
        || stripped.starts_with("mcg")
        || stripped.starts_with("mci")
        || stripped.starts_with("mca:")
        || stripped.starts_with("cpuid ")
        || stripped.starts_with("rip ")
        || stripped.starts_with("tsc ")
        || stripped.starts_with("processor ")
        || stripped.starts_with("socket")
        || stripped.starts_with("apic")
        || lower.contains("uncorrected error")
        || lower.contains("corrected error")
        || lower.contains("processor context corrupt")
        || lower.contains("error addr")
        || lower.contains("cache level")
        || lower.contains("memory controller")
        || lower.contains("umc error")
        || lower.contains("imc")
}

fn finalize_mce_block(
    source: &str,
    block_lines: &[String],
    host_vendor_hint: Option<&str>,
) -> Option<McaFaultRecord> {
    if block_lines.is_empty() {
        return None;
    }

    let mut bank: Option<u8> = None;
    let mut status_val: Option<u64> = None;
    let mut cpu_id: Option<u32> = None;
    let mut socket_id: Option<u8> = None;
    let mut apic_id: Option<u32> = None;
    let mut best_excerpt: Option<&str> = None;

    for line in block_lines {
        let (b, st) = extract_bank_and_status(line);
        if bank.is_none() {
            bank = b;
        }
        if status_val.is_none() && st.is_some() {
            status_val = st;
            best_excerpt = Some(line.as_str());
        }
        if cpu_id.is_none() {
            cpu_id = extract_cpu_id(line);
        }
        if socket_id.is_none() {
            socket_id = extract_socket_id(line);
        }
        if apic_id.is_none() {
            apic_id = extract_apic_id(line);
        }
    }

    // Require concrete MCE bank or status to avoid turning generic info banners into MCA faults.
    if bank.is_none() && status_val.is_none() {
        return None;
    }

    let block_text = block_lines.join("\n");
    let lower = block_text.to_ascii_lowercase();

    let vendor = extract_vendor_from_block(&block_text)
        .or_else(|| host_vendor_hint.map(normalize_vendor))
        .unwrap_or("unknown")
        .to_string();

    let status_hex = status_val.map(|v| format!("0x{v:016x}"));
    let mcacod = status_val.map(|v| (v & 0xFFFF) as u16);
    let mscod = status_val.map(|v| ((v >> 16) & 0xFFFF) as u16);
    let uncorrected = match status_val {
        Some(v) => (v & (1u64 << 61)) != 0,
        None => {
            lower.contains("uncorrected")
                || lower.contains("uncorrectable")
                || lower.contains("fatal")
                || lower.contains("machine check exception")
        }
    };

    let dimm_slot = extract_dimm_slot(&block_text);
    let pcie_bdf = extract_pcie_bdfs(&block_text).into_iter().next();
    let domain = classify_mca_domain(&vendor, bank, mcacod, &block_text);

    let headline = best_excerpt.unwrap_or_else(|| block_lines[0].as_str());
    let raw_excerpt = truncate_utf8_bytes(headline, MAX_EXCERPT_BYTES);

    Some(McaFaultRecord {
        vendor,
        bank,
        status_hex,
        mcacod,
        mscod,
        uncorrected,
        cpu_id,
        socket_id,
        apic_id,
        dimm_slot,
        pcie_bdf,
        domain,
        source: source.to_string(),
        raw_excerpt,
    })
}

fn extract_block_timestamp_utc(block_lines: &[String]) -> Option<String> {
    // 1. Prefer explicit `/var/log/mcelog` `TIME <unix_epoch_s> ...` lines.
    for line in block_lines {
        let stripped = strip_log_prefix(line);
        let tokens: Vec<&str> = stripped.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0].eq_ignore_ascii_case("TIME") {
                let digits = pair[1].trim_end_matches(&[',', ';', ':'][..]);
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(epoch_s) = digits.parse::<i64>() {
                        if (0..=MAX_RFC3339_EPOCH_S).contains(&epoch_s) {
                            return Some(format_utc_iso8601(epoch_s));
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback: leading ISO-8601 / RFC 3339 / `YYYY-MM-DD HH:MM:SS +0000` timestamp on any line.
    for line in block_lines {
        let trimmed = line.trim_start();
        if let Some(tok) = trimmed.split_whitespace().next() {
            if let Some(epoch_s) = parse_timestamp_utc(tok) {
                return Some(format_utc_iso8601(epoch_s));
            }
        }
        let mut iter = trimmed.split_whitespace();
        if let (Some(a), Some(b)) = (iter.next(), iter.next()) {
            let two = format!("{a} {b}");
            if let Some(epoch_s) = parse_timestamp_utc(&two) {
                return Some(format_utc_iso8601(epoch_s));
            }
            if let Some(c) = iter.next() {
                let three = format!("{a} {b} {c}");
                if let Some(epoch_s) = parse_timestamp_utc(&three) {
                    return Some(format_utc_iso8601(epoch_s));
                }
            }
        }
    }

    None
}

/// Parse kernel MCE logs and `/var/log/mcelog` text blocks into timestamp-aware
/// [`TimedMcaFaultRecord`]s, plus a string containing only lines not consumed by any emitted
/// structured MCA block (preventing double-counting when combined with `scan_log_stream`).
pub fn parse_mca_from_text_with_timestamps_and_remainder(
    source: &str,
    text: &str,
    host_vendor_hint: Option<&str>,
) -> (Vec<TimedMcaFaultRecord>, String) {
    let clean_source = sanitize_control_chars(source.trim());
    let mut records: Vec<TimedMcaFaultRecord> = Vec::new();
    let mut current_block: Vec<String> = Vec::new();
    let mut current_raw_lines: Vec<&str> = Vec::new();
    let mut remainder_lines: Vec<&str> = Vec::new();
    let mut current_has_status = false;

    fn flush_block<'a>(
        clean_source: &str,
        host_vendor_hint: Option<&str>,
        block: &mut Vec<String>,
        raw_lines: &mut Vec<&'a str>,
        out_records: &mut Vec<TimedMcaFaultRecord>,
        out_rem: &mut Vec<&'a str>,
    ) {
        if block.is_empty() {
            return;
        }
        if let Some(rec) = finalize_mce_block(clean_source, block, host_vendor_hint) {
            let timestamp_utc = extract_block_timestamp_utc(block);
            out_records.push(TimedMcaFaultRecord {
                record: rec,
                timestamp_utc,
            });
        } else {
            out_rem.extend(raw_lines.iter().copied());
        }
        block.clear();
        raw_lines.clear();
    }

    for raw_line in text.lines() {
        let line = sanitize_control_chars(raw_line.trim());

        if line.is_empty() {
            flush_block(
                &clean_source,
                host_vendor_hint,
                &mut current_block,
                &mut current_raw_lines,
                &mut records,
                &mut remainder_lines,
            );
            current_has_status = false;
            continue;
        }

        if is_new_mce_block_start(&line, current_has_status) {
            flush_block(
                &clean_source,
                host_vendor_hint,
                &mut current_block,
                &mut current_raw_lines,
                &mut records,
                &mut remainder_lines,
            );
            let (_, st) = extract_bank_and_status(&line);
            current_has_status = st.is_some();
            current_block.push(line);
            current_raw_lines.push(raw_line);
            continue;
        }

        if !current_block.is_empty() {
            if current_block.len() < MAX_MCE_BLOCK_LINES && is_mce_continuation_line(&line) {
                let (_, st) = extract_bank_and_status(&line);
                if st.is_some() {
                    current_has_status = true;
                }
                current_block.push(line);
                current_raw_lines.push(raw_line);
                continue;
            }
            flush_block(
                &clean_source,
                host_vendor_hint,
                &mut current_block,
                &mut current_raw_lines,
                &mut records,
                &mut remainder_lines,
            );
            current_has_status = false;
        }

        // Single-line standalone STATUS or Bank MCE entries outside an open block.
        let (b, st) = extract_bank_and_status(&line);
        if st.is_some() || (b.is_some() && line.to_ascii_lowercase().contains("mce")) {
            current_has_status = st.is_some();
            current_block.push(line);
            current_raw_lines.push(raw_line);
        } else {
            remainder_lines.push(raw_line);
        }
    }

    flush_block(
        &clean_source,
        host_vendor_hint,
        &mut current_block,
        &mut current_raw_lines,
        &mut records,
        &mut remainder_lines,
    );

    // Deduplicate identical records that also share the exact same timestamp, preserving distinct
    // timestamps so time-window filtering never drops a newer MCE behind an older identical bank.
    let mut seen: BTreeSet<(McaDedupKey, Option<String>)> = BTreeSet::new();
    let mut deduped = Vec::new();
    for item in records {
        let rec = &item.record;
        let base_key: McaDedupKey = (
            rec.vendor.clone(),
            rec.bank,
            rec.status_hex.clone(),
            rec.cpu_id,
            rec.socket_id,
            rec.apic_id,
            rec.dimm_slot.clone(),
            rec.pcie_bdf.clone(),
            rec.domain.as_str(),
            rec.uncorrected,
        );
        if seen.insert((base_key, item.timestamp_utc.clone())) {
            deduped.push(item);
            if deduped.len() >= MAX_MCA_FAULTS {
                break;
            }
        }
    }

    (deduped, remainder_lines.join("\n"))
}

/// Parse kernel MCE logs (`dmesg`, `journal`, `pstore`, `vmcore-dmesg`) and `/var/log/mcelog`
/// text blocks into structured [`McaFaultRecord`]s.
pub fn parse_mca_from_text(
    source: &str,
    text: &str,
    host_vendor_hint: Option<&str>,
) -> Vec<McaFaultRecord> {
    let (timed, _) =
        parse_mca_from_text_with_timestamps_and_remainder(source, text, host_vendor_hint);
    dedup_mca_faults(timed.into_iter().map(|t| t.record).collect())
}

/// Extract [`McaFaultRecord`]s from decoded `Subsystem::AcpiCper` Processor / Memory / PCIe
/// [`FaultEvent`]s.
pub fn parse_mca_from_cper_events(
    events: &[FaultEvent],
    host_vendor_hint: Option<&str>,
) -> Vec<McaFaultRecord> {
    let default_vendor = host_vendor_hint.map(normalize_vendor).unwrap_or("unknown");
    let mut records = Vec::new();

    for ev in events {
        if ev.subsystem != Subsystem::AcpiCper {
            continue;
        }
        let upper = ev.code.to_ascii_uppercase();
        let is_mem = upper.contains("MEM");
        let is_pcie = upper.contains("PCIE");
        let is_proc = upper.contains("IA32")
            || upper.contains("X64")
            || upper.contains("MCA")
            || upper.contains("PROC");
        if !is_mem && !is_pcie && !is_proc {
            continue;
        }

        let source = ev
            .details
            .get("source")
            .and_then(|v| v.as_str())
            .map(|s| sanitize_control_chars(s.trim()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "acpi_cper".to_string());

        let vendor = ev
            .details
            .get("vendor")
            .and_then(|v| v.as_str())
            .map(normalize_vendor)
            .unwrap_or(default_vendor)
            .to_string();

        let apic_id = ev
            .details
            .get("lapic_id")
            .or_else(|| ev.details.get("apic_id"))
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok());

        let bank = ev
            .details
            .get("bank")
            .and_then(|v| v.as_u64())
            .and_then(|v| u8::try_from(v).ok());

        let cpu_id = ev
            .details
            .get("cpu_id")
            .or_else(|| ev.details.get("cpu"))
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok());

        let socket_id = ev
            .details
            .get("socket_id")
            .or_else(|| ev.details.get("socket"))
            .or_else(|| ev.details.get("node"))
            .and_then(|v| v.as_u64())
            .and_then(|v| u8::try_from(v).ok());

        let status_val = ev
            .details
            .get("status_hex")
            .or_else(|| ev.details.get("status"))
            .and_then(|v| v.as_str())
            .and_then(|s| parse_hex_u64_token(s, 1));
        let status_hex = status_val.map(|v| format!("0x{v:016x}"));
        let mcacod = status_val.map(|v| (v & 0xFFFF) as u16);
        let mscod = status_val.map(|v| ((v >> 16) & 0xFFFF) as u16);

        let dimm_slot = ev
            .details
            .get("dimm_locator")
            .or_else(|| ev.details.get("dimm_slot"))
            .or_else(|| ev.details.get("fru_text"))
            .and_then(|v| v.as_str())
            .map(|s| sanitize_control_chars(s.trim()))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ev.correlation_keys.iter().find_map(|k| match k {
                    CorrelationKey::DimmLocator(loc) if !loc.trim().is_empty() => {
                        Some(sanitize_control_chars(loc.trim()))
                    }
                    _ => None,
                })
            });

        let pcie_bdf = ev
            .details
            .get("bdf")
            .or_else(|| ev.details.get("pcie_bdf"))
            .and_then(|v| v.as_str())
            .map(|s| sanitize_control_chars(s.trim()))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ev.correlation_keys.iter().find_map(|k| match k {
                    CorrelationKey::PcieBdf(bdf) if !bdf.trim().is_empty() => {
                        Some(sanitize_control_chars(bdf.trim()))
                    }
                    _ => None,
                })
            })
            .or_else(|| extract_pcie_bdfs(&ev.summary).into_iter().next());

        let err_infos_uc = ev
            .details
            .get("err_infos")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| {
                arr.iter().any(|info| {
                    info.get("uc").and_then(|v| v.as_bool()) == Some(true)
                        || info.get("pcc").and_then(|v| v.as_bool()) == Some(true)
                })
            });

        let uncorrected = ev.severity >= Severity::Error
            || err_infos_uc
            || upper.contains("FATAL")
            || upper.contains("UNCORRECTED")
            || upper.contains("_UE")
            || upper.contains("NONFATAL");

        let domain = if is_mem {
            McaDomain::MemoryChannel
        } else if is_pcie {
            McaDomain::PcieIoPeripheral
        } else {
            let classified = classify_mca_domain(&vendor, bank, mcacod, &ev.summary);
            if classified == McaDomain::Unknown {
                McaDomain::CoreCacheInterconnect
            } else {
                classified
            }
        };

        let raw_excerpt =
            truncate_utf8_bytes(&sanitize_control_chars(&ev.summary), MAX_EXCERPT_BYTES);

        records.push(McaFaultRecord {
            vendor,
            bank,
            status_hex,
            mcacod,
            mscod,
            uncorrected,
            cpu_id,
            socket_id,
            apic_id,
            dimm_slot,
            pcie_bdf,
            domain,
            source,
            raw_excerpt,
        });
    }

    dedup_mca_faults(records)
}

/// Deduplicate [`McaFaultRecord`]s in appearance order and cap at [`MAX_MCA_FAULTS`] (32) records.
pub fn dedup_mca_faults(records: Vec<McaFaultRecord>) -> Vec<McaFaultRecord> {
    let mut out = Vec::with_capacity(records.len().min(MAX_MCA_FAULTS));
    let mut seen: BTreeSet<McaDedupKey> = BTreeSet::new();

    for rec in records {
        if out.len() >= MAX_MCA_FAULTS {
            break;
        }
        let key = (
            rec.vendor.clone(),
            rec.bank,
            rec.status_hex.clone(),
            rec.cpu_id,
            rec.socket_id,
            rec.apic_id,
            rec.dimm_slot.clone(),
            rec.pcie_bdf.clone(),
            rec.domain.as_str(),
            rec.uncorrected,
        );
        if seen.insert(key) {
            out.push(rec);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classify_mca_domain_respects_strict_5_domain_priority() {
        // 1. MemoryChannel via MCACOD 0x0090 / 0x0280 / text / AMD UMC bank 15..=20
        assert_eq!(
            classify_mca_domain("intel", Some(0), Some(0x0090), "core bank"),
            McaDomain::MemoryChannel
        );
        assert_eq!(
            classify_mca_domain("intel", Some(13), Some(0x0281), ""),
            McaDomain::MemoryChannel
        );
        assert_eq!(
            classify_mca_domain("amd", Some(17), Some(0x0085), "UMC channel error"),
            McaDomain::MemoryChannel
        );
        // Boundary safety: "aerial" / "document" must NOT false-match AER/UMC!
        assert_eq!(
            classify_mca_domain("unknown", None, None, "document aerial limit"),
            McaDomain::Unknown
        );

        // 2. PcieIoPeripheral via MCACOD 0x0E0B / 0x0800..0x0FFF / text
        assert_eq!(
            classify_mca_domain("intel", Some(6), Some(0x0E0B), ""),
            McaDomain::PcieIoPeripheral
        );
        assert_eq!(
            classify_mca_domain("amd", Some(12), None, "NBIO PCIe root error"),
            McaDomain::PcieIoPeripheral
        );

        // 3. PowerThermal via MCACOD 0x0407 / text
        assert_eq!(
            classify_mca_domain("intel", Some(4), Some(0x0407), ""),
            McaDomain::PowerThermal
        );
        assert_eq!(
            classify_mca_domain("intel", Some(0), None, "FIVR SVID fault"),
            McaDomain::PowerThermal
        );

        // 4. CoreCacheInterconnect via MCACOD 0x0400/0x01xx/0x0406, vendor bank, or text
        assert_eq!(
            classify_mca_domain("intel", Some(4), Some(0x0400), ""),
            McaDomain::CoreCacheInterconnect
        );
        assert_eq!(
            classify_mca_domain("intel", Some(2), Some(0x0135), ""),
            McaDomain::CoreCacheInterconnect
        );
        assert_eq!(
            classify_mca_domain("amd", Some(23), None, "Data Fabric error"),
            McaDomain::CoreCacheInterconnect
        );
        assert_eq!(
            classify_mca_domain("intel", Some(3), None, ""),
            McaDomain::CoreCacheInterconnect
        );

        // 5. Unknown
        assert_eq!(
            classify_mca_domain("unknown", Some(10), Some(0x0005), "generic error"),
            McaDomain::Unknown
        );
    }

    #[test]
    fn parses_intel_kernel_mce_block_with_processor_socket_apic() {
        let log = "\
[12345.678901] mce: [Hardware Error]: CPU 14: Machine Check Exception: 5 Bank 4: be00000000800400
[12345.678902] mce: [Hardware Error]: RIP !INEXACT! 10:<ffffffff81012345>
[12345.678903] mce: [Hardware Error]: TSC 123456789abc ADDR 1a2b3c4d00 MISC 80000000
[12345.678904] mce: [Hardware Error]: PROCESSOR 0:906ea TIME 1700000100 SOCKET 0 APIC 1c microcode 2b
";
        let records = parse_mca_from_text("journal_prev", log, None);
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.vendor, "intel");
        assert_eq!(r.bank, Some(4));
        assert_eq!(r.status_hex.as_deref(), Some("0xbe00000000800400"));
        assert_eq!(r.mcacod, Some(0x0400));
        assert_eq!(r.mscod, Some(0x0080));
        assert!(r.uncorrected);
        assert_eq!(r.cpu_id, Some(14));
        assert_eq!(r.socket_id, Some(0));
        assert_eq!(r.apic_id, Some(0x1c));
        assert_eq!(r.domain, McaDomain::CoreCacheInterconnect);
    }

    #[test]
    fn parses_mcelog_memory_and_amd_umc_and_pcie_bdf() {
        let log = "\
Hardware event. This is not a software error.
MCE 0
CPU 4 BANK 13 TSC 1a2b3c4d5e
MCA: Memory controller RD_CHANNEL0_ERR DIMM_B2
STATUS b200000000010090 MCGSTATUS 4
APICID 8 SOCKETID 1
CPUID Vendor Intel Family 6 Model 143

[  820.111002] [Hardware Error]: CPU:12 (19:11:1) MC17_STATUS[-|UE|MiscV|AddrV]: 0xbc20000000010090
[  820.111004] [Hardware Error]: UMC Error: DRAM ECC error on DIMM_A1

mce: [Hardware Error]: CPU 3: Machine Check: 0 Bank 6: ba00000058000e0b IIO PCIe 0000:3b:00.0
";
        let records = parse_mca_from_text("mcelog", log, Some("AuthenticAMD"));
        assert_eq!(records.len(), 3);

        assert_eq!(records[0].vendor, "intel");
        assert_eq!(records[0].bank, Some(13));
        assert_eq!(records[0].mcacod, Some(0x0090));
        assert_eq!(records[0].mscod, Some(0x0001));
        assert!(records[0].uncorrected);
        assert_eq!(records[0].socket_id, Some(1));
        assert_eq!(records[0].apic_id, Some(8));
        assert_eq!(records[0].dimm_slot.as_deref(), Some("DIMM_B2"));
        assert_eq!(records[0].domain, McaDomain::MemoryChannel);

        assert_eq!(records[1].vendor, "amd");
        assert_eq!(records[1].bank, Some(17));
        assert_eq!(records[1].cpu_id, Some(12));
        assert_eq!(records[1].dimm_slot.as_deref(), Some("DIMM_A1"));
        assert_eq!(records[1].domain, McaDomain::MemoryChannel);

        assert_eq!(records[2].bank, Some(6));
        assert_eq!(records[2].mcacod, Some(0x0E0B));
        assert_eq!(records[2].pcie_bdf.as_deref(), Some("0000:3b:00.0"));
        assert_eq!(records[2].domain, McaDomain::PcieIoPeripheral);
    }

    #[test]
    fn parses_cper_events_and_dedups_at_32() {
        let mut proc_ev = FaultEvent::new(
            "cper-proc-0",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_IA32_MCA_FATAL",
            "CPER IA32/X64 processor error (acpi_bert, lapic=0x10, check=[Cache], checks=1)",
        );
        proc_ev.details = json!({
            "source": "acpi_bert",
            "lapic_id": 16,
            "err_infos": [{"check_type": "Cache", "uc": true, "pcc": true}]
        });

        let mut mem_ev = FaultEvent::new(
            "cper-mem-1",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_MEM_UE",
            "CPER platform memory UE (acpi_bert, dimm=DIMM_A1, addr=0x12340000)",
        );
        mem_ev.correlation_keys = vec![CorrelationKey::DimmLocator("DIMM_A1".to_string())];
        mem_ev.details = json!({"source": "acpi_bert", "dimm_locator": "DIMM_A1"});

        let mut pcie_ev = FaultEvent::new(
            "cper-pcie-2",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_PCIE_FATAL",
            "CPER PCIe error (acpi_bert, bdf=0000:3b:00.0)",
        );
        pcie_ev.correlation_keys = vec![CorrelationKey::PcieBdf("0000:3b:00.0".to_string())];
        pcie_ev.details = json!({"source": "acpi_bert", "bdf": "0000:3b:00.0"});

        let records = parse_mca_from_cper_events(&[proc_ev, mem_ev, pcie_ev], Some("GenuineIntel"));
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].vendor, "intel");
        assert_eq!(records[0].apic_id, Some(16));
        assert_eq!(records[0].domain, McaDomain::CoreCacheInterconnect);
        assert!(records[0].uncorrected);

        assert_eq!(records[1].dimm_slot.as_deref(), Some("DIMM_A1"));
        assert_eq!(records[1].domain, McaDomain::MemoryChannel);
        assert!(records[1].uncorrected);

        assert_eq!(records[2].pcie_bdf.as_deref(), Some("0000:3b:00.0"));
        assert_eq!(records[2].domain, McaDomain::PcieIoPeripheral);
        assert!(records[2].uncorrected);

        // Cap at 32 unique records
        let mut many = Vec::new();
        for i in 0..45u32 {
            let mut r = records[0].clone();
            r.cpu_id = Some(i);
            many.push(r.clone());
            many.push(r);
        }
        let deduped = dedup_mca_faults(many);
        assert_eq!(deduped.len(), MAX_MCA_FAULTS);
    }

    #[test]
    fn corrected_mce_bit61_clear_sets_uncorrected_false() {
        // Bit 63 VAL=1, Bit 61 UC=0 -> 0x8000_0000_0001_0090
        let log = "mce: [Hardware Error]: CPU 2: Machine Check: 0 Bank 13: 8000000000010090\n";
        let records = parse_mca_from_text("kmsg", log, Some("intel"));
        assert_eq!(records.len(), 1);
        assert!(!records[0].uncorrected);
        assert_eq!(records[0].domain, McaDomain::MemoryChannel);
    }

    #[test]
    fn mcelog_extracts_time_epoch_iso_prefix_and_unconsumed_remainder() {
        let log = "\
Hardware event. This is not a software error.
MCE 0
CPU 0 BANK 4 TSC 123456
TIME 1797815100 Mon Dec 21 01:05:00 2026
STATUS fe00000000010090 MCGSTATUS 0

2026-12-21T02:10:00Z node-sim kernel: mce: [Hardware Error]: CPU 1: Machine Check: 0 Bank 6: be00000000800400

2026-12-21T02:15:00Z node-sim kernel: mce: [Hardware Error]: Machine check events logged
";
        let (records, remainder) =
            parse_mca_from_text_with_timestamps_and_remainder("mcelog", log, Some("intel"));
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].record.bank, Some(4));
        assert_eq!(
            records[0].timestamp_utc.as_deref(),
            Some("2026-12-21T01:05:00Z")
        );
        assert_eq!(records[1].record.bank, Some(6));
        assert_eq!(
            records[1].timestamp_utc.as_deref(),
            Some("2026-12-21T02:10:00Z")
        );
        assert!(
            remainder.contains("Machine check events logged"),
            "non-bank line must stay in remainder: {remainder}"
        );
        assert!(
            !remainder.contains("Bank 6"),
            "consumed dated MCE line must not remain in remainder: {remainder}"
        );
    }
}

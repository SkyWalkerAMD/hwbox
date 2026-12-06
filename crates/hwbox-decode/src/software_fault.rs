//! Kernel software/driver fault parser (`soft lockup`, `hard lockup`, `RCU stall`,
//! `hung_task`, `BUG/Oops/GPF/Panic`, `OOM killer`, and `SysRq Resetting`).
//!
//! Pure-Rust, zero-regex line-level state machine for v0.4.x fault attribution,
//! including 2-tier `culprit_module` extraction (never falling back to `Modules linked in:`)
//! and core-kernel pointer SDC corruption heuristics.

use std::collections::BTreeSet;

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{
    FaultEvent, Severity, Subsystem, CODE_KERNEL_SOFTWARE_FAULT, CODE_OS_OOM_KILLER,
    CODE_OS_SYSRQ_RESET,
};
use hwbox_proto::report::{SoftwareFaultKind, SoftwareFaultRecord};
use serde_json::json;

type SoftwareFaultDedupKey = (
    &'static str,
    Option<String>,
    Option<String>,
    Option<u32>,
    Option<String>,
);

/// Maximum number of deduplicated software fault records retained per scan.
pub const MAX_SOFTWARE_FAULTS: usize = 16;

/// Maximum number of lines to look ahead after a fatal software fault trigger for
/// `RIP:`/`IP:` symbol, `Call Trace:`, `CPU:/PID:/Comm:`, and register metadata.
const LOOKAHEAD_LINES: usize = 120;

/// Maximum UTF-8 byte length of `SoftwareFaultRecord::raw_excerpt`.
const MAX_EXCERPT_BYTES: usize = 200;

/// Canonical x86_64 high-half kernel virtual address start (`0xffff_8000_0000_0000`).
const KERNEL_CANONICAL_HIGH_START: u64 = 0xffff_8000_0000_0000;

/// Canonical x86_64 low-half user virtual address end (`0x0000_7fff_ffff_ffff`).
const KERNEL_CANONICAL_LOW_END: u64 = 0x0000_7fff_ffff_ffff;

/// Minimum `CR2` faulting address eligible for SDC heuristics (`0x0..0xFFFF` are NULL derefs).
const NULL_DEREF_GUARD_MIN: u64 = 0x0000_0000_0001_0000;

/// Proximity window (64 KiB) between corrupted `CR2` low bits and `RSP` / `task.ti`.
const STACK_PROXIMITY_BYTES: i64 = 0x10000;

/// SDC corruption reason for upper-32-bit zeroed kernel stack pointers.
pub const SDC_REASON_UPPER32_ZEROED: &str = "upper_32bit_zeroed_stack_ptr";

/// SDC corruption reason for single-bit flipped kernel pointers.
pub const SDC_REASON_SINGLE_BIT_FLIP: &str = "single_bit_flip_kernel_ptr";

/// Truncate `s` to at most `max_bytes` UTF-8 bytes without splitting a multi-byte char.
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

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(32));
    for ch in raw.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "klog".to_string()
    } else {
        out
    }
}

fn is_valid_module_name(tok: &str) -> bool {
    let s = tok.trim();
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if s.eq_ignore_ascii_case("task") || s.eq_ignore_ascii_case("irq") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_timestamp_like(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b == b'.' || b == b' ')
}

fn parse_leading_u32(s: &str) -> Option<u32> {
    let digits_len = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return None;
    }
    s.get(..digits_len)?.parse::<u32>().ok()
}

fn extract_cpu_id(line: &str) -> Option<u32> {
    let lower = line.to_ascii_lowercase();

    // Pattern 1: "CPU#12"
    if let Some(pos) = lower.find("cpu#") {
        if let Some(after) = lower.get(pos + 4..) {
            if let Some(v) = parse_leading_u32(after) {
                return Some(v);
            }
        }
    }

    // Pattern 2: "on cpu 4"
    if let Some(pos) = lower.find("on cpu ") {
        if let Some(after) = lower.get(pos + 7..).map(str::trim_start) {
            if let Some(v) = parse_leading_u32(after) {
                return Some(v);
            }
        }
    }

    // Pattern 3: "CPU: 4" (standard kernel oops header "CPU: 4 PID: ...")
    if let Some(pos) = lower.find("cpu:") {
        if let Some(after) = lower.get(pos + 4..).map(str::trim_start) {
            if let Some(v) = parse_leading_u32(after) {
                return Some(v);
            }
        }
    }

    // Pattern 4: standalone "cpu <n>" (e.g. "self-detected stall on CPU 7")
    let tokens: Vec<&str> = lower
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']'))
        .filter(|t| !t.is_empty())
        .collect();
    for pair in tokens.windows(2) {
        if pair[0].trim_end_matches(':') == "cpu" {
            if let Some(v) = parse_leading_u32(pair[1].trim_start_matches('#')) {
                return Some(v);
            }
        }
    }

    None
}

fn extract_comm_from_bracket_token(inner: &str) -> Option<String> {
    let trimmed = inner.trim();
    if trimmed.is_empty()
        || trimmed.bytes().all(|b| b.is_ascii_digit())
        || is_timestamp_like(trimmed)
    {
        return None;
    }

    // Prefer `[comm:pid]` (also handles `[kworker/12:1:4567]` via rsplit_once(':')).
    if let Some((left, right)) = trimmed.rsplit_once(':') {
        let left = left.trim();
        let right = right.trim();
        if !left.is_empty() && !right.is_empty() && right.bytes().all(|b| b.is_ascii_digit()) {
            return Some(sanitize_control_chars(left));
        }
    }

    // Fallback `[comm/pid]` when right side is purely numeric PID.
    if let Some((left, right)) = trimmed.rsplit_once('/') {
        let left = left.trim();
        let right = right.trim();
        if !left.is_empty() && !right.is_empty() && right.bytes().all(|b| b.is_ascii_digit()) {
            return Some(sanitize_control_chars(left));
        }
    }

    Some(sanitize_control_chars(trimmed))
}

fn extract_soft_lockup_task_comm(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let start = lower.find("bug: soft lockup").map(|p| p + 16).unwrap_or(0);
    let tail = line.get(start..)?;
    let open = tail.rfind('[')?;
    let rest = tail.get(open + 1..)?;
    let close = rest.find(']')?;
    extract_comm_from_bracket_token(rest.get(..close)?)
}

fn extract_info_task_comm(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find("info: task ")?;
    let after = line.get(pos + 11..)?.trim_start();
    let tok = after.split_whitespace().next()?;
    let trimmed = tok.trim_end_matches(&[':', ',', ';'][..]);
    if trimmed.is_empty() {
        return None;
    }
    if let Some((left, right)) = trimmed.rsplit_once(':') {
        if !left.is_empty() && !right.is_empty() && right.bytes().all(|b| b.is_ascii_digit()) {
            return Some(sanitize_control_chars(left));
        }
    }
    Some(sanitize_control_chars(trimmed))
}

fn extract_oom_task_comm(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find("killed process ")?;
    let after = line.get(pos + 15..)?.trim_start();
    let open = after.find('(')?;
    let rest = after.get(open + 1..)?;
    let close = rest.find(')')?;
    let comm = rest.get(..close)?.trim();
    if comm.is_empty() {
        None
    } else {
        Some(sanitize_control_chars(comm))
    }
}

fn extract_oops_header_comm(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find("comm:")?;
    let after = line.get(pos + 5..)?.trim_start();
    if after.is_empty() {
        return None;
    }
    let after_lower = after.to_ascii_lowercase();
    let end_idx = ["tainted:", "not tainted", "kdump:", "hardware name:"]
        .iter()
        .filter_map(|marker| after_lower.find(marker))
        .min();
    let raw = match end_idx {
        Some(idx) => after.get(..idx).unwrap_or("").trim(),
        None => after.split_whitespace().next().unwrap_or("").trim(),
    };
    if raw.is_empty() {
        None
    } else {
        Some(sanitize_control_chars(raw))
    }
}

fn find_marker_after<'a>(
    line: &'a str,
    marker: &str,
    case_insensitive: bool,
    forbid_dot_before: bool,
) -> Option<&'a str> {
    let haystack_owned;
    let needle_owned;
    let (haystack, needle) = if case_insensitive {
        haystack_owned = line.to_ascii_lowercase();
        needle_owned = marker.to_ascii_lowercase();
        (haystack_owned.as_str(), needle_owned.as_str())
    } else {
        (line, marker)
    };
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(needle) {
        let pos = offset + rel;
        let boundary_ok = if pos == 0 {
            true
        } else {
            let prev = line.as_bytes()[pos - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_' || (forbid_dot_before && prev == b'.'))
        };
        if boundary_ok {
            return line.get(pos + needle.len()..);
        }
        offset = pos + 1;
    }
    None
}

fn strip_segment_selector(tok: &str) -> &str {
    if let Some((seg, rest)) = tok.split_once(':') {
        if !seg.is_empty() && seg.len() <= 4 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
            return rest;
        }
    }
    tok
}

fn is_addr_bracket_token(tok: &str) -> bool {
    let t = tok.trim_end_matches(&[',', ';'][..]);
    if let Some(inner) = t.strip_prefix("[<").and_then(|s| s.strip_suffix(">]")) {
        let trimmed = inner.trim();
        let hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn is_taint_paren_suffix(s: &str) -> bool {
    let t = s.trim();
    t.starts_with('(')
        && t.ends_with(')')
        && t.len() >= 3
        && t[1..t.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b' ')
}

fn is_printk_caller_id(inner: &str) -> bool {
    let t = inner.trim();
    let bytes = t.as_bytes();
    bytes.len() >= 2
        && (bytes[0] == b'T' || bytes[0] == b'C')
        && bytes[1..].iter().all(|b| b.is_ascii_digit())
}

fn parse_valid_bracket_module(inner: &str) -> Option<String> {
    let trimmed = inner.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('<')
        || trimmed.ends_with('>')
        || is_timestamp_like(trimmed)
        || is_printk_caller_id(trimmed)
    {
        return None;
    }
    // Strip taint suffixes such as `(OE)`, `(T)`, `(POE)` inside the brackets.
    let base = trimmed
        .split('(')
        .next()
        .unwrap_or("")
        .trim_end_matches(&[',', ';', ':'][..])
        .trim();
    if is_valid_module_name(base) {
        Some(sanitize_control_chars(base))
    } else {
        None
    }
}

/// Extract `(rip_symbol, culprit_module)` from the text following `RIP:` or `IP:`.
///
/// Supports both modern and EL7/3.10 formats:
/// - `RIP: 0010:net_drv_irq_handler+0x24/0x80 [net_drv]`
/// - `RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0`
/// - `IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0`
/// - `RIP: 0010:native_queued_spin_lock_slowpath+0x120/0x200`
fn parse_ip_payload(raw_after: &str) -> Option<(Option<String>, Option<String>)> {
    let after = raw_after.trim();
    if after.is_empty() {
        return None;
    }

    let mut rip_symbol: Option<String> = None;
    for (tok_idx, raw_tok) in after.split_whitespace().enumerate() {
        let tok = if tok_idx == 0 {
            strip_segment_selector(raw_tok)
        } else {
            raw_tok
        };
        if tok.is_empty() || is_addr_bracket_token(tok) {
            continue;
        }
        // Skip bracket tokens (e.g. `[module]`) when scanning for the symbol name.
        if tok.starts_with('[') && tok.ends_with(']') {
            continue;
        }
        let sym_clean = tok
            .trim_end_matches(&[',', ';'][..])
            .trim_matches(|c| c == '<' || c == '>');
        if !sym_clean.is_empty() {
            rip_symbol = Some(sanitize_control_chars(sym_clean));
            break;
        }
    }

    // Priority 1: trailing `[module_name]` on the `RIP:` / `IP:` line.
    let mut rip_module: Option<String> = None;
    let mut scan = after;
    while let Some(open) = scan.find('[') {
        let rest = &scan[open + 1..];
        let Some(close) = rest.find(']') else {
            break;
        };
        if let Some(mod_name) = parse_valid_bracket_module(&rest[..close]) {
            rip_module = Some(mod_name);
            break;
        }
        scan = &rest[close + 1..];
    }

    if rip_symbol.is_none() && rip_module.is_none() {
        None
    } else {
        Some((rip_symbol, rip_module))
    }
}

fn parse_rip_line(line: &str) -> Option<(Option<String>, Option<String>)> {
    let after = find_marker_after(line, "RIP:", false, false)?;
    parse_ip_payload(after)
}

fn parse_ip_line(line: &str) -> Option<(Option<String>, Option<String>)> {
    let after = find_marker_after(line, "IP:", false, false)?;
    parse_ip_payload(after)
}

/// Extract a trailing `[module_name]` from a `Call Trace:` frame line, stripping `(OE)`/`(T)`
/// taint suffixes and strictly rejecting `[<hex>]` address brackets, timestamps, and caller IDs.
fn parse_call_trace_frame_module(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let close = trimmed.rfind(']')?;
    let trailing = trimmed[close + 1..].trim();
    if !trailing.is_empty() && !is_taint_paren_suffix(trailing) {
        return None;
    }
    let open = trimmed[..close].rfind('[')?;
    parse_valid_bracket_module(&trimmed[open + 1..close])
}

/// Priority 2: scan `Call Trace:` frames (up to [`LOOKAHEAD_LINES`] lines after `Call Trace:`)
/// and return the first valid `[module_name]`. Stops at `Code:`, `RIP  [`, `---[ end trace`,
/// an empty line, or the next fault trigger.
fn scan_call_trace_for_module(lines: &[String], call_trace_idx: usize) -> Option<String> {
    let end = (call_trace_idx + 1 + LOOKAHEAD_LINES).min(lines.len());
    for k in (call_trace_idx + 1)..end {
        let frame_line = &lines[k];
        if frame_line.is_empty() {
            break;
        }
        if detect_fault_kind(lines, k).is_some() {
            break;
        }
        let lower = frame_line.to_ascii_lowercase();
        if find_marker_after(frame_line, "Code:", false, false).is_some()
            || frame_line.contains("RIP  [")
            || frame_line.contains("RIP [")
            || lower.contains("---[ end trace")
        {
            break;
        }
        if let Some(mod_name) = parse_call_trace_frame_module(frame_line) {
            return Some(mod_name);
        }
    }
    None
}

fn parse_hex_u64(tok: &str) -> Option<u64> {
    let trimmed = tok
        .trim()
        .trim_matches(|c| matches!(c, '<' | '>' | ',' | ';' | ')' | '(' | '[' | ']'));
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn extract_trigger_cr2(line: &str) -> Option<u64> {
    let lower = line.to_ascii_lowercase();
    for needle in [
        "paging request at ",
        "null pointer dereference at ",
        "page fault for address:",
        "dereference, address:",
    ] {
        if let Some(pos) = lower.find(needle) {
            if let Some(after) = line.get(pos + needle.len()..) {
                if let Some(tok) = after.split_whitespace().next() {
                    if let Some(addr) = parse_hex_u64(tok) {
                        return Some(addr);
                    }
                }
            }
        }
    }
    None
}

fn extract_cr2_from_line(line: &str) -> Option<u64> {
    let after = find_marker_after(line, "CR2:", true, false)?;
    let tok = after.split_whitespace().next()?;
    parse_hex_u64(tok)
}

fn extract_rsp_from_line(line: &str) -> Option<u64> {
    // Pattern 1 & 2: `RSP: 0018:<hex>` or `RSP: <hex>`
    if let Some(after) = find_marker_after(line, "RSP:", true, false) {
        let mut parts = after.split_whitespace();
        if let Some(first) = parts.next() {
            let stripped = strip_segment_selector(first);
            let cand = if stripped.is_empty() {
                parts.next().unwrap_or("")
            } else {
                stripped
            };
            if let Some(val) = parse_hex_u64(cand) {
                return Some(val);
            }
        }
    }
    // Pattern 3: `RSP <<hex>>` (e.g. EL7 ` RSP <ffff8810731b7e60>`)
    if let Some(after) = find_marker_after(line, "RSP", true, false) {
        if after.starts_with(char::is_whitespace) {
            let trimmed = after.trim_start();
            if let Some(rest) = trimmed.strip_prefix('<') {
                if let Some(close) = rest.find('>') {
                    if let Some(val) = parse_hex_u64(&rest[..close]) {
                        return Some(val);
                    }
                }
            }
        }
    }
    None
}

fn extract_task_ti_from_line(line: &str) -> Option<u64> {
    if let Some(after) = find_marker_after(line, "task.ti:", true, false) {
        if let Some(tok) = after.split_whitespace().next() {
            if let Some(val) = parse_hex_u64(tok) {
                return Some(val);
            }
        }
    }
    if let Some(after) = find_marker_after(line, "ti:", true, true) {
        if let Some(tok) = after.split_whitespace().next() {
            if let Some(val) = parse_hex_u64(tok) {
                return Some(val);
            }
        }
    }
    None
}

/// Evaluate core-kernel pointer Silent Data Corruption (SDC) heuristics for pure core-kernel
/// `KernelOopsBug` records (`culprit_module.is_none()`).
///
/// Strictly enforces the NULL-pointer dereference red line (`cr2 >= 0x0000_0000_0001_0000`) so
/// `0x0..=0xFFFF` dereferences NEVER trigger SDC.
fn evaluate_core_pointer_sdc(
    kind: SoftwareFaultKind,
    culprit_module: Option<&str>,
    cr2: Option<u64>,
    rsp: Option<u64>,
    task_ti: Option<u64>,
) -> Option<&'static str> {
    if kind != SoftwareFaultKind::KernelOopsBug || culprit_module.is_some() {
        return None;
    }
    let (Some(cr2), Some(rsp)) = (cr2, rsp) else {
        return None;
    };
    if rsp < KERNEL_CANONICAL_HIGH_START || cr2 < NULL_DEREF_GUARD_MIN {
        return None;
    }

    // Pattern 1: Upper-32-bit zeroing of a canonical kernel stack pointer.
    if (cr2 >> 32) == 0 {
        let cr2_lo = (cr2 & 0xFFFF_FFFF) as i64;
        let rsp_lo = (rsp & 0xFFFF_FFFF) as i64;
        let near_rsp = (cr2_lo - rsp_lo).abs() <= STACK_PROXIMITY_BYTES;
        let near_task_ti = task_ti.is_some_and(|ti| {
            ti >= KERNEL_CANONICAL_HIGH_START && {
                let ti_lo = ti & 0xFFFF_FFFF;
                let cr2_lo_u64 = cr2 & 0xFFFF_FFFF;
                cr2_lo_u64 >= ti_lo
                    && cr2_lo_u64 <= ti_lo.saturating_add(STACK_PROXIMITY_BYTES as u64)
            }
        });
        if near_rsp || near_task_ti {
            return Some(SDC_REASON_UPPER32_ZEROED);
        }
    }

    // Pattern 2: Single-bit flip relative to kernel stack pointer or non-canonical high bits.
    let xor_ones = (cr2 ^ rsp).count_ones();
    if cr2 != rsp && xor_ones == 1 {
        return Some(SDC_REASON_SINGLE_BIT_FLIP);
    }
    let is_non_canonical = cr2 > KERNEL_CANONICAL_LOW_END && cr2 < KERNEL_CANONICAL_HIGH_START;
    if is_non_canonical {
        let high16_single_flip = ((cr2 >> 48) ^ 0xffff).count_ones() == 1;
        let low48_diff = (((cr2 & 0x0000_ffff_ffff_ffff) as i128)
            - ((rsp & 0x0000_ffff_ffff_ffff) as i128))
            .abs();
        if xor_ones == 1 || (high16_single_flip && low48_diff <= i128::from(STACK_PROXIMITY_BYTES))
        {
            return Some(SDC_REASON_SINGLE_BIT_FLIP);
        }
    }

    None
}

fn line_has_hung_task_cue(lower: &str) -> bool {
    lower.contains("hung_task") || lower.contains("info: task ")
}

fn detect_fault_kind(lines: &[String], idx: usize) -> Option<SoftwareFaultKind> {
    let lower = lines[idx].to_ascii_lowercase();

    if lower.contains("bug: soft lockup") {
        return Some(SoftwareFaultKind::SoftLockup);
    }
    if lower.contains("watchdog detected hard lockup") {
        return Some(SoftwareFaultKind::HardLockup);
    }
    if lower.contains("self-detected stall on cpu")
        || lower.contains("rcu_sched detected stalls")
        || lower.contains("rcu_preempt detected stalls")
    {
        return Some(SoftwareFaultKind::RcuStall);
    }
    if lower.contains("blocked for more than") {
        let prev_start = idx.saturating_sub(2);
        let has_cue = lines[prev_start..=idx]
            .iter()
            .any(|l| line_has_hung_task_cue(&l.to_ascii_lowercase()));
        if has_cue {
            return Some(SoftwareFaultKind::HungTask);
        }
    }
    if lower.contains("bug: unable to handle")
        || lower.contains("bug: kernel null pointer dereference")
        || lower.contains("general protection fault:")
        || lower.contains("kernel bug at ")
        || lower.contains("kernel panic - not syncing:")
    {
        return Some(SoftwareFaultKind::KernelOopsBug);
    }
    if lower.contains("out of memory: killed process") {
        return Some(SoftwareFaultKind::OomKiller);
    }
    if lower.contains("sysrq") && lower.contains("resetting") {
        return Some(SoftwareFaultKind::SysrqReset);
    }

    None
}

/// Scan kernel logs (`journal`, `dmesg`, `pstore`, `vmcore-dmesg`) for software/driver faults
/// using a pure-Rust line-level state machine. Deduplicates in appearance order and caps output
/// at [`MAX_SOFTWARE_FAULTS`] (16) records.
pub fn parse_software_faults(source: &str, text: &str) -> Vec<SoftwareFaultRecord> {
    let clean_source = sanitize_control_chars(source.trim());
    let clean_lines: Vec<String> = text
        .lines()
        .map(|l| sanitize_control_chars(l.trim()))
        .collect();

    let mut records = Vec::new();
    let mut seen: BTreeSet<SoftwareFaultDedupKey> = BTreeSet::new();
    let mut skipped_indices: Vec<bool> = vec![false; clean_lines.len()];

    for (idx, line) in clean_lines.iter().enumerate() {
        if records.len() >= MAX_SOFTWARE_FAULTS {
            break;
        }
        if skipped_indices[idx] {
            continue;
        }
        let Some(kind) = detect_fault_kind(&clean_lines, idx) else {
            continue;
        };

        let trigger_lower = line.to_ascii_lowercase();
        let trigger_is_oops_not_panic = kind == SoftwareFaultKind::KernelOopsBug
            && !trigger_lower.contains("kernel panic - not syncing:");

        let mut cpu_id = extract_cpu_id(line);
        let mut task_comm = match kind {
            SoftwareFaultKind::SoftLockup => extract_soft_lockup_task_comm(line),
            SoftwareFaultKind::HungTask => {
                let prev_start = idx.saturating_sub(2);
                clean_lines[prev_start..=idx]
                    .iter()
                    .rev()
                    .find_map(|l| extract_info_task_comm(l))
            }
            SoftwareFaultKind::OomKiller => extract_oom_task_comm(line),
            _ => None,
        };

        let mut rip_seen = false;
        let mut rip_symbol: Option<String> = None;
        let mut rip_module: Option<String> = None;
        let mut ip_seen = false;
        let mut ip_symbol: Option<String> = None;
        let mut ip_module: Option<String> = None;
        let mut call_trace_scanned = false;
        let mut call_trace_module: Option<String> = None;

        let mut cr2: Option<u64> = extract_trigger_cr2(line);
        let mut rsp: Option<u64> = None;
        let mut task_ti: Option<u64> = None;

        if kind.is_fatal_software_fault() {
            let lookahead_end = (idx + 1 + LOOKAHEAD_LINES).min(clean_lines.len());
            for j in (idx + 1)..lookahead_end {
                let next_line = &clean_lines[j];
                let next_lower = next_line.to_ascii_lowercase();
                if let Some(next_kind) = detect_fault_kind(&clean_lines, j) {
                    let is_same_panic_tail = trigger_is_oops_not_panic
                        && next_kind == SoftwareFaultKind::KernelOopsBug
                        && next_lower.contains("kernel panic - not syncing:");
                    if is_same_panic_tail {
                        // Mark trailing panic from the same Oops so it does NOT spawn a second
                        // duplicate SoftwareFaultRecord without SDC metadata, and stop lookahead
                        // so this Oops never bleeds into any subsequent dump.
                        skipped_indices[j] = true;
                        break;
                    }
                    break;
                }
                if !rip_seen {
                    if let Some((sym, mod_opt)) = parse_rip_line(next_line) {
                        rip_seen = true;
                        rip_symbol = sym;
                        rip_module = mod_opt;
                    }
                }
                if !ip_seen {
                    if let Some((sym, mod_opt)) = parse_ip_line(next_line) {
                        ip_seen = true;
                        ip_symbol = sym;
                        ip_module = mod_opt;
                    }
                }
                if !call_trace_scanned && next_lower.contains("call trace:") {
                    call_trace_scanned = true;
                    call_trace_module = scan_call_trace_for_module(&clean_lines, j);
                }
                if cr2.is_none() {
                    cr2 = extract_cr2_from_line(next_line);
                }
                if rsp.is_none() {
                    rsp = extract_rsp_from_line(next_line);
                }
                if task_ti.is_none() {
                    task_ti = extract_task_ti_from_line(next_line);
                }
                if next_lower.contains("cpu:") && next_lower.contains("pid:") {
                    if cpu_id.is_none() {
                        cpu_id = extract_cpu_id(next_line);
                    }
                    if task_comm.is_none() {
                        task_comm = extract_oops_header_comm(next_line);
                    }
                }
            }
        }

        let final_rip_symbol = rip_symbol.or(ip_symbol);
        // Strict 2-tier culprit_module: Priority 1 (RIP:/IP: trailing [module]) -> Priority 2
        // (first Call Trace [module]); NEVER fall back to `Modules linked in:`.
        let culprit_module = rip_module.or(ip_module).or(call_trace_module);

        let hw_corruption_reason =
            evaluate_core_pointer_sdc(kind, culprit_module.as_deref(), cr2, rsp, task_ti)
                .map(str::to_string);
        let suspected_hw_corruption = hw_corruption_reason.is_some();
        let cr2_hex = cr2.map(|v| format!("0x{v:016x}"));
        let rsp_hex = rsp.map(|v| format!("0x{v:016x}"));

        let raw_excerpt = truncate_utf8_bytes(line, MAX_EXCERPT_BYTES);

        let dedup_key = (
            kind.as_str(),
            culprit_module.clone(),
            final_rip_symbol.clone(),
            cpu_id,
            task_comm.clone(),
        );
        if seen.insert(dedup_key) {
            records.push(SoftwareFaultRecord {
                kind,
                culprit_module,
                rip_symbol: final_rip_symbol,
                cpu_id,
                task_comm,
                source: clean_source.clone(),
                raw_excerpt,
                suspected_hw_corruption,
                hw_corruption_reason,
                cr2_hex,
                rsp_hex,
            });
        }
    }

    records
}

/// Convert parsed [`SoftwareFaultRecord`]s into unified [`FaultEvent`]s for P0/P3 classification
/// and timeline correlation.
pub fn software_faults_to_events(records: &[SoftwareFaultRecord]) -> Vec<FaultEvent> {
    let mut events = Vec::with_capacity(records.len());

    for (idx, rec) in records.iter().enumerate() {
        let src_slug = sanitize_slug(&rec.source);
        let event_id = format!("swfault-{src_slug}-{}-{idx}", rec.kind.as_str());

        if rec.kind.is_fatal_software_fault() {
            let mut qualifiers = Vec::new();
            if let Some(ref m) = rec.culprit_module {
                qualifiers.push(format!("module={m}"));
            }
            if let Some(cpu) = rec.cpu_id {
                qualifiers.push(format!("cpu={cpu}"));
            }
            if let Some(ref comm) = rec.task_comm {
                qualifiers.push(format!("task={comm}"));
            }
            let qual_suffix = if qualifiers.is_empty() {
                String::new()
            } else {
                format!(" [{}]", qualifiers.join(", "))
            };
            let summary = format!(
                "Kernel software fault ({}{}): {}",
                rec.kind.as_str(),
                qual_suffix,
                rec.raw_excerpt
            );

            let mut ev = FaultEvent::new(
                event_id,
                Subsystem::KernelCrash,
                Severity::Fatal,
                CODE_KERNEL_SOFTWARE_FAULT,
                summary,
            );
            let mut details = json!({
                "kind": rec.kind.as_str(),
                "culprit_module": rec.culprit_module,
                "rip_symbol": rec.rip_symbol,
                "cpu_id": rec.cpu_id,
                "task_comm": rec.task_comm,
                "source": rec.source,
                "raw_excerpt": rec.raw_excerpt,
            });
            if let Some(obj) = details.as_object_mut() {
                if rec.suspected_hw_corruption {
                    obj.insert("suspected_hw_corruption".to_string(), json!(true));
                }
                if let Some(ref reason) = rec.hw_corruption_reason {
                    obj.insert("hw_corruption_reason".to_string(), json!(reason));
                }
                if let Some(ref cr2) = rec.cr2_hex {
                    obj.insert("cr2_hex".to_string(), json!(cr2));
                }
                if let Some(ref rsp) = rec.rsp_hex {
                    obj.insert("rsp_hex".to_string(), json!(rsp));
                }
            }
            ev.details = details;
            events.push(ev);
        } else if rec.kind == SoftwareFaultKind::SysrqReset {
            let summary = format!("OS SysRq reset requested: {}", rec.raw_excerpt);
            let mut ev = FaultEvent::new(
                event_id,
                Subsystem::OsShutdown,
                Severity::Info,
                CODE_OS_SYSRQ_RESET,
                summary,
            );
            ev.details = json!({
                "kind": rec.kind.as_str(),
                "source": rec.source,
                "raw_excerpt": rec.raw_excerpt,
            });
            events.push(ev);
        } else if rec.kind == SoftwareFaultKind::OomKiller {
            let summary = format!("Kernel OOM killer invoked: {}", rec.raw_excerpt);
            let mut ev = FaultEvent::new(
                event_id,
                Subsystem::KernelCrash,
                Severity::Warning,
                CODE_OS_OOM_KILLER,
                summary,
            );
            ev.details = json!({
                "kind": rec.kind.as_str(),
                "task_comm": rec.task_comm,
                "source": rec.source,
                "raw_excerpt": rec.raw_excerpt,
            });
            events.push(ev);
        }
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_soft_lockup_with_rip_module_and_task_comm() {
        let log = "\
[  512.100000] watchdog: BUG: soft lockup - CPU#12 stuck for 22s! [net_worker:4567]
[  512.100010] Modules linked in: other_mod(OE) net_drv(OE) ext4
[  512.100020] CPU: 12 PID: 4567 Comm: net_worker Tainted: G           OE
[  512.100030] RIP: 0010:net_drv_irq_handler+0x24/0x80 [net_drv]
[  512.100040] Call Trace:
[  512.100050]  <IRQ>
";
        let records = parse_software_faults("journal_prev", log);
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.kind, SoftwareFaultKind::SoftLockup);
        assert_eq!(r.cpu_id, Some(12));
        assert_eq!(r.task_comm.as_deref(), Some("net_worker"));
        assert_eq!(
            r.rip_symbol.as_deref(),
            Some("net_drv_irq_handler+0x24/0x80")
        );
        assert_eq!(r.culprit_module.as_deref(), Some("net_drv"));
        assert_eq!(r.source, "journal_prev");

        let events = software_faults_to_events(&records);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].subsystem, Subsystem::KernelCrash);
        assert_eq!(events[0].severity, Severity::Fatal);
        assert_eq!(events[0].code, CODE_KERNEL_SOFTWARE_FAULT);
        assert_eq!(events[0].details["kind"], "soft_lockup");
        assert_eq!(events[0].details["culprit_module"], "net_drv");
        assert_eq!(events[0].details["cpu_id"], 12);
        assert_eq!(events[0].details["task_comm"], "net_worker");
    }

    #[test]
    fn hard_lockup_never_falls_back_to_modules_linked_in_but_uses_call_trace() {
        let log_no_trace_mod = "\
[ 1001.000000] NMI watchdog: Watchdog detected hard LOCKUP on cpu 6
[ 1001.000010] Modules linked in: sim_nic(POE) nvme_core(T) ext4
[ 1001.000020] CPU: 6 PID: 88 Comm: kworker/6:1 Tainted: P           OE
[ 1001.000030] RIP: 0010:native_queued_spin_lock_slowpath+0x120/0x200
[ 1001.000040] Call Trace:
[ 1001.000050]  [<ffffffff857ef100>] _raw_spin_lock+0x20/0x30
[ 1001.000060] Code: 48 89 e5
";
        let records = parse_software_faults("pstore", log_no_trace_mod);
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.kind, SoftwareFaultKind::HardLockup);
        assert_eq!(r.cpu_id, Some(6));
        assert_eq!(r.task_comm.as_deref(), Some("kworker/6:1"));
        assert_eq!(
            r.rip_symbol.as_deref(),
            Some("native_queued_spin_lock_slowpath+0x120/0x200")
        );
        // Fix 3: NEVER fall back to `Modules linked in:`.
        assert_eq!(r.culprit_module, None);

        // Priority 2: Call Trace frame with module (and taint suffix stripped).
        let log_with_trace_mod = "\
[ 1002.000000] NMI watchdog: Watchdog detected hard LOCKUP on cpu 6
[ 1002.000010] Modules linked in: unrelated_mod(OE) sim_nic(POE) ext4
[ 1002.000020] CPU: 6 PID: 88 Comm: kworker/6:1 Tainted: P           OE
[ 1002.000030] RIP: 0010:native_queued_spin_lock_slowpath+0x120/0x200
[ 1002.000040] Call Trace:
[ 1002.000050]  [<ffffffff857ef100>] _raw_spin_lock+0x20/0x30
[ 1002.000060]  [<ffffffffc0234567>] sim_nic_tx_poll+0x40/0x90 [sim_nic(POE)]
[ 1002.000070]  [<ffffffffc0999999>] later_mod_fn+0x10/0x20 [later_mod]
[ 1002.000080] Code: 48 89 e5
";
        let records2 = parse_software_faults("pstore", log_with_trace_mod);
        assert_eq!(records2.len(), 1);
        assert_eq!(records2[0].culprit_module.as_deref(), Some("sim_nic"));
    }

    #[test]
    fn parses_rcu_stall_hung_task_oops_oom_and_sysrq() {
        let log = "\
[  100.0] rcu: INFO: rcu_sched self-detected stall on CPU 3
[  100.1] RIP: 0010:sim_stall_fn+0x10/0x20 [12345]
[  100.2] Modules linked in: storage_drv(OE)
[  200.0] INFO: task worker_io:912 blocked for more than 120 seconds.
[  250.0] general protection fault: 0000 [#1] PREEMPT SMP
[  250.1] RIP: 0010:bad_ptr_fn+0x08/0x40 [bad_mod]
[  300.0] Out of memory: Killed process 4201 (mem_hog) total-vm:8192000kB
[  350.0] sysrq: Resetting
";
        let records = parse_software_faults("journal", log);
        assert_eq!(records.len(), 5);

        assert_eq!(records[0].kind, SoftwareFaultKind::RcuStall);
        assert_eq!(records[0].cpu_id, Some(3));
        // All-digit `[12345]` rejected and `Modules linked in:` is NEVER used as fallback.
        assert_eq!(records[0].culprit_module, None);

        assert_eq!(records[1].kind, SoftwareFaultKind::HungTask);
        assert_eq!(records[1].task_comm.as_deref(), Some("worker_io"));

        assert_eq!(records[2].kind, SoftwareFaultKind::KernelOopsBug);
        assert_eq!(records[2].culprit_module.as_deref(), Some("bad_mod"));
        assert_eq!(
            records[2].rip_symbol.as_deref(),
            Some("bad_ptr_fn+0x08/0x40")
        );

        assert_eq!(records[3].kind, SoftwareFaultKind::OomKiller);
        assert_eq!(records[3].task_comm.as_deref(), Some("mem_hog"));

        assert_eq!(records[4].kind, SoftwareFaultKind::SysrqReset);

        let events = software_faults_to_events(&records);
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].code, CODE_KERNEL_SOFTWARE_FAULT);
        assert_eq!(events[0].severity, Severity::Fatal);
        assert_eq!(events[3].code, CODE_OS_OOM_KILLER);
        assert_eq!(events[3].severity, Severity::Warning);
        assert_eq!(events[4].code, CODE_OS_SYSRQ_RESET);
        assert_eq!(events[4].subsystem, Subsystem::OsShutdown);
        assert_eq!(events[4].severity, Severity::Info);
    }

    #[test]
    fn hung_task_requires_cue_within_two_preceding_lines() {
        let benign = "[ 10.0] app: connection blocked for more than 30 seconds\n";
        assert!(parse_software_faults("journal", benign).is_empty());

        let two_lines_prior = "\
[ 10.0] INFO: task db_sync:777
[ 10.1] hung_task: checking stack
[ 10.2] blocked for more than 120 seconds.
";
        let records = parse_software_faults("journal", two_lines_prior);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, SoftwareFaultKind::HungTask);
        assert_eq!(records[0].task_comm.as_deref(), Some("db_sync"));
    }

    #[test]
    fn deduplicates_caps_at_16_and_truncates_multibyte_utf8_safely() {
        let mut log = String::new();
        for i in 0..30u32 {
            // Emit duplicates + >16 unique CPUs + control chars + multibyte CJK suffix
            let line = format!(
                "BUG: soft lockup - CPU#{i} stuck for 22s! [worker/{i}] \x07{}\n",
                "中".repeat(90)
            );
            log.push_str(&line);
            log.push_str(&line);
        }
        let records = parse_software_faults("kmsg", &log);
        assert_eq!(records.len(), MAX_SOFTWARE_FAULTS);
        for (idx, r) in records.iter().enumerate() {
            assert_eq!(r.cpu_id, Some(idx as u32));
            assert!(r.raw_excerpt.len() <= MAX_EXCERPT_BYTES);
            assert!(!r.raw_excerpt.contains('\x07'));
            assert!(r.raw_excerpt.contains('\u{FFFD}'));
        }
    }

    #[test]
    fn sysrq_case_insensitive_variants() {
        let log = "SysRq : Resetting\nsysrq: Resetting\n";
        let records = parse_software_faults("journal", log);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].kind, SoftwareFaultKind::SysrqReset);
    }

    #[test]
    fn v041_el7_oops_upper32_zeroed_sdc_dedups_trailing_panic_and_ignores_linked_modules() {
        let log = "\
[12035.285001] BUG: unable to handle kernel paging request at 00000000731b7e60
[12035.285002] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12035.285003] PGD 0
[12035.285004] Oops: 0000 [#1] SMP
[12035.285005] Modules linked in: net_accel_drv(OE) nic_sim(OE) ext4
[12035.285006] CPU: 12 PID: 4120 Comm: worker_sim Tainted: G           OE  ------------   3.10.0-sim.el7.x86_64 #1
[12035.285007] Hardware name: SimVendor SimBoard/SimBoard, BIOS 1.0 01/01/2026
[12035.285008] task: ffff8810731b0000 ti: ffff8810731b4000 task.ti: ffff8810731b4000
[12035.285009] RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12035.285010] RSP: 0018:ffff8810731b7e60  EFLAGS: 00010246
[12035.285011] RAX: 00000000731b7e60 RBX: ffff8810731b7e60 RCX: 0000000000000001
[12035.285012] CR2: 00000000731b7e60 CR3: 000000105a3bc000 CR4: 00000000003607e0
[12035.285013] Call Trace:
[12035.285014]  [<ffffffff857ef999>] tlb_flush_mmu+0x39/0xc0
[12035.285015]  [<ffffffff857f0110>] unmap_vmas+0x60/0xb0
[12035.285016]  [<ffffffff857f8200>] exit_mmap+0xa0/0x1a0
[12035.285017] Code: 48 89 e5 48 8b 00
[12035.285018] RIP  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12035.285019]  RSP <ffff8810731b7e60>
[12035.285020] CR2: 00000000731b7e60
[12035.285021] ---[ end trace 1122334455667788 ]---
[12035.285022] Kernel panic - not syncing: Fatal exception
";
        let records = parse_software_faults("kdump_vmcore", log);
        // Trailing `Kernel panic - not syncing: Fatal exception` MUST be deduplicated (1 record only).
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.kind, SoftwareFaultKind::KernelOopsBug);
        assert_eq!(r.culprit_module, None);
        assert_eq!(r.rip_symbol.as_deref(), Some("__tlb_remove_page+0xa/0xa0"));
        assert_eq!(r.cpu_id, Some(12));
        assert_eq!(r.task_comm.as_deref(), Some("worker_sim"));
        assert!(r.suspected_hw_corruption);
        assert_eq!(
            r.hw_corruption_reason.as_deref(),
            Some("upper_32bit_zeroed_stack_ptr")
        );
        assert_eq!(r.cr2_hex.as_deref(), Some("0x00000000731b7e60"));
        assert_eq!(r.rsp_hex.as_deref(), Some("0xffff8810731b7e60"));

        let events = software_faults_to_events(&records);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].details["suspected_hw_corruption"], true);
        assert_eq!(
            events[0].details["hw_corruption_reason"],
            "upper_32bit_zeroed_stack_ptr"
        );
        assert_eq!(events[0].details["cr2_hex"], "0x00000000731b7e60");
        assert_eq!(events[0].details["rsp_hex"], "0xffff8810731b7e60");
    }

    #[test]
    fn v041_ip_only_fallback_and_rsp_angle_brackets_and_task_ti_sdc() {
        let log = "\
[12035.100000] BUG: unable to handle kernel paging request at 00000000731b5200
[12035.100001] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12035.100002] task: ffff8810731b0000 ti: ffff8810731b4000
[12035.100003] Call Trace:
[12035.100004]  [<ffffffff857ef999>] tlb_flush_mmu+0x39/0xc0
[12035.100005] Code: 48 89 e5
[12035.100006] RIP  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12035.100007]  RSP <ffff8810731d7e60>
";
        let records = parse_software_faults("pstore", log);
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.rip_symbol.as_deref(), Some("__tlb_remove_page+0xa/0xa0"));
        assert_eq!(r.culprit_module, None);
        assert_eq!(r.cr2_hex.as_deref(), Some("0x00000000731b5200"));
        assert_eq!(r.rsp_hex.as_deref(), Some("0xffff8810731d7e60"));
        // Even though |cr2_lo - rsp_lo| > 0x10000, cr2_lo is inside [ti_lo, ti_lo + 0x10000].
        assert!(r.suspected_hw_corruption);
        assert_eq!(
            r.hw_corruption_reason.as_deref(),
            Some("upper_32bit_zeroed_stack_ptr")
        );
    }

    #[test]
    fn v041_single_bit_flip_sdc_patterns() {
        // 1. Direct single-bit flip relative to RSP (bit 52 flipped: 0xffff -> 0xffef).
        let log_direct = "\
[ 500.0] BUG: unable to handle kernel paging request at ffef8810731b7e60
[ 500.1] RIP: 0010:do_exit+0x40/0x200
[ 500.2] RSP: 0018:ffff8810731b7e60 EFLAGS: 00010246
";
        let recs1 = parse_software_faults("journal", log_direct);
        assert_eq!(recs1.len(), 1);
        assert!(recs1[0].suspected_hw_corruption);
        assert_eq!(
            recs1[0].hw_corruption_reason.as_deref(),
            Some("single_bit_flip_kernel_ptr")
        );

        // 2. Non-canonical high-16 single-bit flip (bit 55 flipped) + small stack offset (+0x40).
        let log_noncanon_off = "\
[ 501.0] BUG: unable to handle kernel paging request at ff7f8810731b7ea0
[ 501.1] RIP: 0010:do_exit+0x40/0x200
[ 501.2] RSP: 0018:ffff8810731b7e60 EFLAGS: 00010246
";
        let recs2 = parse_software_faults("journal", log_noncanon_off);
        assert_eq!(recs2.len(), 1);
        assert!(recs2[0].suspected_hw_corruption);
        assert_eq!(
            recs2[0].hw_corruption_reason.as_deref(),
            Some("single_bit_flip_kernel_ptr")
        );

        // 3. Single-bit flip in lower address bit (bit 20 flipped, still canonical high-half).
        let log_lowbit = "\
[ 502.0] BUG: unable to handle kernel paging request at ffff8810730b7e60
[ 502.1] RIP: 0010:do_exit+0x40/0x200
[ 502.2] RSP: ffff8810731b7e60
";
        let recs3 = parse_software_faults("journal", log_lowbit);
        assert_eq!(recs3.len(), 1);
        assert!(recs3[0].suspected_hw_corruption);
        assert_eq!(
            recs3[0].hw_corruption_reason.as_deref(),
            Some("single_bit_flip_kernel_ptr")
        );
    }

    #[test]
    fn v041_sdc_red_lines_reject_null_deref_poison_driver_modules_and_unrelated_addrs() {
        // 1. NULL-deref red line: CR2 < 0x10000 MUST NEVER trigger SDC even if rsp_lo is near 0!
        for cr2_str in ["0000000000000000", "0000000000000018", "000000000000ffff"] {
            let log = format!(
                "BUG: unable to handle kernel paging request at {cr2_str}\n\
                 RIP: 0010:core_fn+0x10/0x40\n\
                 RSP: 0018:ffff881000000020 EFLAGS: 00010246\n"
            );
            let recs = parse_software_faults("journal", &log);
            assert_eq!(recs.len(), 1, "cr2={cr2_str}");
            assert!(
                !recs[0].suspected_hw_corruption,
                "NULL deref cr2={cr2_str} must NEVER trigger SDC"
            );
            assert_eq!(recs[0].hw_corruption_reason, None);
        }

        // 2. Driver module present on Call Trace -> NOT pure core kernel -> MUST NOT trigger SDC.
        let log_drv = "\
BUG: unable to handle kernel paging request at 00000000731b7e60
RIP: 0010:__tlb_remove_page+0xa/0xa0
RSP: 0018:ffff8810731b7e60 EFLAGS: 00010246
Call Trace:
 [<ffffffffc0112233>] net_accel_cleanup+0x14/0x40 [net_accel_drv(OE)]
Code: 48 89 e5
";
        let recs_drv = parse_software_faults("kdump", log_drv);
        assert_eq!(recs_drv.len(), 1);
        assert_eq!(recs_drv[0].culprit_module.as_deref(), Some("net_accel_drv"));
        assert!(!recs_drv[0].suspected_hw_corruption);
        assert_eq!(recs_drv[0].hw_corruption_reason, None);

        // 3. Kernel poison values (`LIST_POISON1`, `POISON_FREE`) and unrelated user address.
        for cr2_str in ["dead000000000100", "6b6b6b6b6b6b6b6b", "0000000012345678"] {
            let log = format!(
                "BUG: unable to handle kernel paging request at {cr2_str}\n\
                 RIP: 0010:core_fn+0x10/0x40\n\
                 RSP: 0018:ffff8810731b7e60 EFLAGS: 00010246\n"
            );
            let recs = parse_software_faults("journal", &log);
            assert_eq!(recs.len(), 1, "cr2={cr2_str}");
            assert!(
                !recs[0].suspected_hw_corruption,
                "cr2={cr2_str} must NOT trigger SDC"
            );
        }

        // 4. Call Trace stop boundary (`Code:`) prevents later lines from polluting culprit_module.
        let log_after_code = "\
[12035.285001] BUG: unable to handle kernel paging request at 00000000731b7e60
[12035.285002] RIP: 0010:__tlb_remove_page+0xa/0xa0
[12035.285003] RSP: 0018:ffff8810731b7e60 EFLAGS: 00010246
[12035.285004] Call Trace:
[12035.285005]  [<ffffffff857ef999>] tlb_flush_mmu+0x39/0xc0
[12035.285006] Code: 48 89 e5
[12035.285007]  fake_after_code+0x1/0x2 [net_accel_drv]
";
        let recs_stop = parse_software_faults("kdump", log_after_code);
        assert_eq!(recs_stop.len(), 1);
        assert_eq!(recs_stop[0].culprit_module, None);
        assert!(recs_stop[0].suspected_hw_corruption);
    }

    #[test]
    fn v041_rt01_deep_25_frame_el7_call_trace_extracts_post_code_rsp_and_dedups_trailing_panic() {
        // Realistic EL7 vmcore-dmesg with 25-frame Call Trace pushing post-Code `RSP <...>`
        // and trailing `Kernel panic - not syncing: Fatal exception` past line +40.
        let mut log = String::from(
            "\
[12035.285001] BUG: unable to handle kernel paging request at 00000000731b7e60
[12035.285002] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12035.285003] PGD 0
[12035.285004] Oops: 0000 [#1] SMP
[12035.285005] Modules linked in: net_accel_drv(OE) nic_sim(OE) ext4
[12035.285006] CPU: 12 PID: 4120 Comm: worker_sim Tainted: G           OE  ------------   3.10.0-sim.el7.x86_64 #1
[12035.285007] Hardware name: SimVendor SimBoard/SimBoard, BIOS 1.0 01/01/2026
[12035.285008] task: ffff8810731b0000 ti: ffff8810731b4000 task.ti: ffff8810731b4000
[12035.285009] RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12035.285010] RAX: 00000000731b7e60 RBX: ffff8810731b7e60 RCX: 0000000000000001
[12035.285011] RDX: 0000000000000000 RSI: 0000000000000000 RDI: 00000000731b7e60
[12035.285012] RBP: ffff8810731b7e90 R08: 0000000000000000 R09: 0000000000000000
[12035.285013] R10: 0000000000000000 R11: 0000000000000000 R12: 0000000000000000
[12035.285014] R13: 0000000000000000 R14: 0000000000000000 R15: 0000000000000000
[12035.285015] Stack:
[12035.285016]  ffff8810731b7eb0 ffffffff857ef999 ffff8810731b7ec0 0000000000000000
[12035.285017]  ffff8810731b7ed0 ffffffff857f0110 ffff8810731b7ee0 0000000000000000
[12035.285018] Call Trace:
",
        );
        for frame_i in 0..25u32 {
            log.push_str(&format!(
                "[12035.2851{frame_i:02}]  [<ffffffff857f{frame_i:04x}>] kernel_core_frame_{frame_i}+0x10/0x40\n"
            ));
        }
        log.push_str(
            "\
[12035.285200] Code: 48 89 e5 48 8b 00
[12035.285201] RIP  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[12035.285202]  RSP <ffff8810731b7e60>
[12035.285203] CR2: 00000000731b7e60
[12035.285204] ---[ end trace 1122334455667788 ]---
[12035.285205] Kernel panic - not syncing: Fatal exception
[12035.285206] CPU: 99 PID: 9999 Comm: unrelated_later_dump
[12035.285207]  RSP <ffff8810deadbeef>
",
        );

        let records = parse_software_faults("kdump_vmcore", &log);
        assert_eq!(records.len(), 1, "trailing panic must be deduplicated");
        let r = &records[0];
        assert_eq!(r.kind, SoftwareFaultKind::KernelOopsBug);
        assert_eq!(r.culprit_module, None);
        assert_eq!(r.rip_symbol.as_deref(), Some("__tlb_remove_page+0xa/0xa0"));
        assert_eq!(r.cpu_id, Some(12));
        assert_eq!(r.task_comm.as_deref(), Some("worker_sim"));
        assert_eq!(r.cr2_hex.as_deref(), Some("0x00000000731b7e60"));
        assert_eq!(r.rsp_hex.as_deref(), Some("0xffff8810731b7e60"));
        assert!(r.suspected_hw_corruption);
        assert_eq!(
            r.hw_corruption_reason.as_deref(),
            Some("upper_32bit_zeroed_stack_ptr")
        );
    }
}

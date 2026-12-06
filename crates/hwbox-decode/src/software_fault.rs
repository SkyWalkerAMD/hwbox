//! Kernel software/driver fault parser (`soft lockup`, `hard lockup`, `RCU stall`,
//! `hung_task`, `BUG/Oops/GPF/Panic`, `OOM killer`, and `SysRq Resetting`).
//!
//! Pure-Rust, zero-regex line-level state machine for v0.4.x fault attribution,
//! including 2-tier `culprit_module` extraction (never falling back to `Modules linked in:`)
//! and core-kernel pointer SDC corruption heuristics.

use std::collections::{BTreeSet, HashSet};

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{
    FaultEvent, Severity, Subsystem, CODE_KERNEL_SOFTWARE_FAULT, CODE_OS_OOM_KILLER,
    CODE_OS_SYSRQ_RESET,
};
use hwbox_proto::report::{SoftwareFaultKind, SoftwareFaultRecord, UserspaceCrashSummary};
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

/// SDC corruption reason for core-kernel general protection fault with non-canonical pointer/GPR.
pub const SDC_REASON_NON_CANONICAL_GPF: &str = "non_canonical_gpf_core_kernel";

/// SDC corruption reason for isolated core-kernel `invalid opcode: 0000` (excluding `BUG()`/`WARN_ON()`).
pub const SDC_REASON_INVALID_OPCODE: &str = "invalid_opcode_core_kernel";

/// Maximum number of distinct userspace binary names tracked in [`UserspaceCrashSummary`].
const MAX_USERSPACE_BINARIES: usize = 16;

/// Maximum number of sanitized userspace crash sample lines retained in [`UserspaceCrashSummary`].
const MAX_USERSPACE_SAMPLES: usize = 8;

/// Line window (`±10` lines) scanned around kernel `invalid opcode: 0000` for intentional
/// `BUG()` / `WARN_ON()` `UD2` software assertion markers.
const INVALID_OPCODE_ASSERTION_WINDOW: usize = 10;

/// General-purpose x86_64 register labels inspected for non-canonical GPF SDC detection.
const GPR_NAMES: [&str; 17] = [
    "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R08", "R09", "R8", "R9", "R10", "R11", "R12",
    "R13", "R14", "R15",
];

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

fn is_non_canonical_addr(v: u64) -> bool {
    v > KERNEL_CANONICAL_LOW_END && v < KERNEL_CANONICAL_HIGH_START
}

/// Known Linux kernel software poison ranges (`LIST_POISON1/2` modern & EL7 + struct-offset
/// windows, `POISON_FREE`, `POISON_INUSE`, and `0xcc` debug fill) that intentionally occupy
/// non-canonical space to trap software UAF/list bugs, not hardware SDC.
fn is_kernel_poison_addr(v: u64) -> bool {
    matches!(
        v,
        0xdead_0000_0000_0000..=0xdead_0000_0030_ffff
            | 0x6b6b_6b6b_6b6b_6b00..=0x6b6b_6b6b_6b6b_6bff
            | 0x5a5a_5a5a_5a5a_5a00..=0x5a5a_5a5a_5a5a_5aff
            | 0xcccc_cccc_cccc_cc00..=0xcccc_cccc_cccc_ccff
    )
}

/// Plausible single/double-bit-flipped canonical high-16-bit pointer shape (`0x0000` or `0xffff`
/// with at most 2 flipped bits), rejecting arbitrary 64-bit hashes/bitmasks such as
/// `GOLDEN_RATIO_64` (`0x9e3779b97f4a7c15`) in legacy GPFs without a kernel-reported fault addr.
fn is_plausible_corrupted_ptr_high16(v: u64) -> bool {
    let hi16 = (v >> 48) & 0xffff;
    hi16.count_ones() <= 2 || ((!hi16) & 0xffff).count_ones() <= 2
}

fn is_upper32_zeroed_kernel_stack_ptr(val: u64, rsp: Option<u64>, task_ti: Option<u64>) -> bool {
    let Some(rsp) = rsp else {
        return false;
    };
    if rsp < KERNEL_CANONICAL_HIGH_START || val < NULL_DEREF_GUARD_MIN || (val >> 32) != 0 {
        return false;
    }
    let val_lo = (val & 0xFFFF_FFFF) as i64;
    let rsp_lo = (rsp & 0xFFFF_FFFF) as i64;
    let near_rsp = (val_lo - rsp_lo).abs() <= STACK_PROXIMITY_BYTES;
    let near_task_ti = task_ti.is_some_and(|ti| {
        ti >= KERNEL_CANONICAL_HIGH_START && {
            let ti_lo = ti & 0xFFFF_FFFF;
            let val_lo_u64 = val & 0xFFFF_FFFF;
            val_lo_u64 >= ti_lo && val_lo_u64 <= ti_lo.saturating_add(STACK_PROXIMITY_BYTES as u64)
        }
    });
    near_rsp || near_task_ti
}

fn extract_gprs_from_line(line: &str, out: &mut Vec<u64>) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if let Some((reg_part, rest)) = tok.split_once(':') {
            let reg_clean = reg_part.trim_start_matches(['[', '(']);
            if GPR_NAMES.iter().any(|&g| reg_clean.eq_ignore_ascii_case(g)) {
                if !rest.is_empty() {
                    if let Some(v) = parse_hex_u64(rest) {
                        out.push(v);
                    }
                } else if let Some(&next_tok) = tokens.get(i + 1) {
                    if let Some(v) = parse_hex_u64(next_tok) {
                        out.push(v);
                        i += 1;
                    }
                }
            }
        }
        i += 1;
    }
}

fn extract_trigger_gpf_addr(line: &str) -> Option<u64> {
    let lower = line.to_ascii_lowercase();
    let needle = "probably for non-canonical address ";
    let pos = lower.find(needle)?;
    let after = line.get(pos + needle.len()..)?;
    let tok = after.split_whitespace().next()?;
    let trimmed = tok.trim_end_matches(':');
    parse_hex_u64(trimmed)
}

fn is_userspace_trap_line(lower: &str) -> bool {
    lower.contains("traps:")
        || (lower.contains("general protection fault") && lower.contains(" ip:"))
        || lower.contains("trap invalid opcode")
        || lower.contains("trap bus error")
}

fn is_kernel_gpf_line(lower: &str) -> bool {
    if is_userspace_trap_line(lower) {
        return false;
    }
    lower.contains("general protection fault:")
        || lower.contains("general protection fault, probably for non-canonical address")
}

fn is_kernel_invalid_opcode_line(lower: &str) -> bool {
    if is_userspace_trap_line(lower) {
        return false;
    }
    lower.contains("invalid opcode: 0000")
}

fn has_bug_or_warn_assertion_context(clean_lines: &[String], idx: usize) -> bool {
    if clean_lines.is_empty() {
        return false;
    }
    let start = idx.saturating_sub(INVALID_OPCODE_ASSERTION_WINDOW);
    let end = (idx + INVALID_OPCODE_ASSERTION_WINDOW).min(clean_lines.len() - 1);
    clean_lines[start..=end].iter().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("kernel bug at ")
            || lower.contains("bug: ")
            || lower.contains("warning: cpu:")
            || lower.contains("warning: at ")
            || lower.contains("------------[ cut here ]------------")
    })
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
    if is_upper32_zeroed_kernel_stack_ptr(cr2, Some(rsp), task_ti) {
        return Some(SDC_REASON_UPPER32_ZEROED);
    }

    // Pattern 2: Single-bit flip relative to kernel stack pointer or non-canonical high bits.
    let xor_ones = (cr2 ^ rsp).count_ones();
    if cr2 != rsp && xor_ones == 1 {
        return Some(SDC_REASON_SINGLE_BIT_FLIP);
    }
    if is_non_canonical_addr(cr2) {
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

fn evaluate_kernel_gpf_sdc(
    cr2: Option<u64>,
    rsp: Option<u64>,
    task_ti: Option<u64>,
    gprs: &[u64],
    trigger_gpf_addr: Option<u64>,
) -> Option<&'static str> {
    if let Some(addr) = trigger_gpf_addr {
        // Linux 5.6+ explicitly reports the exact faulting non-canonical address on the trigger
        // line; decide strictly on `addr` and never fall through to scan unrelated GPRs.
        return if is_non_canonical_addr(addr) && !is_kernel_poison_addr(addr) {
            Some(SDC_REASON_NON_CANONICAL_GPF)
        } else {
            None
        };
    }

    let is_legacy_gpf_sdc_ptr = |v: u64| {
        is_non_canonical_addr(v)
            && !is_kernel_poison_addr(v)
            && is_plausible_corrupted_ptr_high16(v)
    };
    let has_non_canon =
        cr2.is_some_and(is_legacy_gpf_sdc_ptr) || gprs.iter().copied().any(is_legacy_gpf_sdc_ptr);
    if has_non_canon {
        return Some(SDC_REASON_NON_CANONICAL_GPF);
    }
    let has_upper32_zeroed = cr2
        .is_some_and(|v| is_upper32_zeroed_kernel_stack_ptr(v, rsp, task_ti))
        || gprs
            .iter()
            .any(|&v| is_upper32_zeroed_kernel_stack_ptr(v, rsp, task_ti));
    if has_upper32_zeroed {
        return Some(SDC_REASON_NON_CANONICAL_GPF);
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
        || is_kernel_gpf_line(&lower)
        || is_kernel_invalid_opcode_line(&lower)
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
        let trigger_is_kernel_bug =
            kind == SoftwareFaultKind::KernelOopsBug && trigger_lower.contains("kernel bug at ");
        let trigger_is_kernel_gpf =
            kind == SoftwareFaultKind::KernelOopsBug && is_kernel_gpf_line(&trigger_lower);
        let trigger_is_invalid_opcode = kind == SoftwareFaultKind::KernelOopsBug
            && is_kernel_invalid_opcode_line(&trigger_lower);
        let trigger_gpf_addr = if trigger_is_kernel_gpf {
            extract_trigger_gpf_addr(line)
        } else {
            None
        };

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
        let mut gprs: Vec<u64> = Vec::new();
        let mut bug_invalid_opcode_skipped = false;

        if kind.is_fatal_software_fault() {
            let lookahead_end = (idx + 1 + LOOKAHEAD_LINES).min(clean_lines.len());
            for j in (idx + 1)..lookahead_end {
                let next_line = &clean_lines[j];
                let next_lower = next_line.to_ascii_lowercase();
                if let Some(next_kind) = detect_fault_kind(&clean_lines, j) {
                    let is_bug_invalid_opcode = trigger_is_kernel_bug
                        && !bug_invalid_opcode_skipped
                        && j <= idx + 5
                        && next_kind == SoftwareFaultKind::KernelOopsBug
                        && is_kernel_invalid_opcode_line(&next_lower);
                    if is_bug_invalid_opcode {
                        // A `kernel BUG at ...` immediately emits `invalid opcode: 0000` (UD2)
                        // as part of the same Oops dump. Skip it from spawning a duplicate record
                        // and keep scanning the remainder of this dump for RIP/Call Trace/panic.
                        skipped_indices[j] = true;
                        bug_invalid_opcode_skipped = true;
                        continue;
                    }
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
                if trigger_is_kernel_gpf {
                    extract_gprs_from_line(next_line, &mut gprs);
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
            if kind == SoftwareFaultKind::KernelOopsBug && culprit_module.is_none() {
                if trigger_is_kernel_gpf {
                    if trigger_gpf_addr.is_some() {
                        evaluate_kernel_gpf_sdc(cr2, rsp, task_ti, &gprs, trigger_gpf_addr)
                            .map(str::to_string)
                    } else {
                        evaluate_kernel_gpf_sdc(cr2, rsp, task_ti, &gprs, None)
                            .or_else(|| {
                                evaluate_core_pointer_sdc(
                                    kind,
                                    culprit_module.as_deref(),
                                    cr2,
                                    rsp,
                                    task_ti,
                                )
                            })
                            .map(str::to_string)
                    }
                } else if trigger_is_invalid_opcode {
                    if has_bug_or_warn_assertion_context(&clean_lines, idx) {
                        None
                    } else {
                        Some(SDC_REASON_INVALID_OPCODE.to_string())
                    }
                } else {
                    evaluate_core_pointer_sdc(kind, culprit_module.as_deref(), cr2, rsp, task_ti)
                        .map(str::to_string)
                }
            } else {
                None
            };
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

// =============================================================================
// Userspace Crash Storm Parser (v0.5.0)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UserspaceCrashSignal {
    Sigsegv,
    Sigill,
    Sigbus,
}

#[derive(Debug)]
struct ParsedUserspaceCrash {
    signal: UserspaceCrashSignal,
    binary: Option<String>,
    pointer_anomaly: bool,
}

/// Strip Linux `/dev/kmsg` record header `<prio>,<seq>,<usec>,<flags>[,<extra>];` if present.
fn strip_dev_kmsg_header(s: &str) -> &str {
    let Some((hdr, msg)) = s.split_once(';') else {
        return s;
    };
    let mut parts = hdr.split(',');
    let (Some(prio), Some(seq), Some(usec), Some(flags)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return s;
    };
    let nums_ok = [prio, seq, usec]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let flags_ok = !flags.is_empty()
        && flags
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'_' | b'='));
    if nums_ok && flags_ok {
        msg.trim_start()
    } else {
        s
    }
}

fn strip_kmsg_prio_prefix(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('<') {
        if let Some(close) = rest.find('>') {
            let digits = &rest[..close];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return rest[close + 1..].trim_start();
            }
        }
    }
    s
}

fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &[u8]) -> Option<&'a str> {
    let head = s.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn split_first_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(idx) => Some((&trimmed[..idx], trimmed[idx..].trim_start())),
        None => Some((trimmed, "")),
    }
}

fn is_syslog_month(tok: &str) -> bool {
    matches!(
        tok,
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    )
}

fn is_hhmmss_prefix(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() >= 8
        && b[2] == b':'
        && b[5] == b':'
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4].is_ascii_digit()
        && b[6].is_ascii_digit()
        && b[7].is_ascii_digit()
}

fn is_short_unix_ts(tok: &str) -> bool {
    if let Some((sec, usec)) = tok.split_once('.') {
        !sec.is_empty()
            && sec.len() >= 9
            && sec.bytes().all(|b| b.is_ascii_digit())
            && !usec.is_empty()
            && usec.bytes().all(|b| b.is_ascii_digit())
    } else {
        tok.len() >= 9 && tok.bytes().all(|b| b.is_ascii_digit())
    }
}

fn is_iso8601_date_prefix(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() >= 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_dmesg_ctime_bracket(inner: &str) -> bool {
    let parts: Vec<&str> = inner.split_whitespace().collect();
    parts.len() == 5
        && is_syslog_month(parts[1])
        && !parts[2].is_empty()
        && parts[2].bytes().all(|b| b.is_ascii_digit())
        && parts[3].len() == 8
        && is_hhmmss_prefix(parts[3])
        && parts[4].len() == 4
        && parts[4].bytes().all(|b| b.is_ascii_digit())
}

fn strip_host_kernel_prefix(s: &str) -> Option<&str> {
    let trimmed = s.trim_start();
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, b"kernel:") {
        return Some(rest.trim_start());
    }
    let (_, after_host) = split_first_token(trimmed)?;
    let rest = strip_ascii_prefix_ignore_case(after_host, b"kernel:")?;
    Some(rest.trim_start())
}

fn strip_leading_journal_header(s: &str) -> &str {
    let trimmed = s.trim_start();

    // 1. Syslog: `Mon DD HH:MM:SS <host> kernel:` (handles `Dec  6` double spaces).
    if let Some((mon, rest1)) = split_first_token(trimmed) {
        if is_syslog_month(mon) {
            if let Some((day, rest2)) = split_first_token(rest1) {
                if !day.is_empty() && day.len() <= 2 && day.bytes().all(|b| b.is_ascii_digit()) {
                    if let Some((hms, rest3)) = split_first_token(rest2) {
                        if hms.len() == 8 && is_hhmmss_prefix(hms) {
                            if let Some(payload) = strip_host_kernel_prefix(rest3) {
                                return payload;
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. `journalctl -o short-unix`: `<sec>.<usec> <host> kernel:`.
    if let Some((ts, rest1)) = split_first_token(trimmed) {
        if is_short_unix_ts(ts) {
            if let Some(payload) = strip_host_kernel_prefix(rest1) {
                return payload;
            }
        }
    }

    // 3. ISO-8601: `YYYY-MM-DDTHH:MM:SS... <host> kernel:` or `YYYY-MM-DD HH:MM:SS... <host> kernel:`.
    if let Some((tok1, rest1)) = split_first_token(trimmed) {
        if is_iso8601_date_prefix(tok1) {
            if tok1.len() > 10 {
                if let Some(payload) = strip_host_kernel_prefix(rest1) {
                    return payload;
                }
            } else if let Some((tok2, rest2)) = split_first_token(rest1) {
                if is_hhmmss_prefix(tok2) {
                    if let Some(payload) = strip_host_kernel_prefix(rest2) {
                        return payload;
                    }
                }
            }
        }
    }

    // 4. Bare leading `kernel:`.
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, b"kernel:") {
        return rest.trim_start();
    }

    trimmed
}

fn strip_leading_kernel_brackets(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        let Some(rest) = trimmed.strip_prefix('[') else {
            return trimmed;
        };
        let Some(close) = rest.find(']') else {
            return trimmed;
        };
        let inner = &rest[..close];
        if is_timestamp_like(inner) || is_printk_caller_id(inner) || is_dmesg_ctime_bracket(inner) {
            s = &rest[close + 1..];
            continue;
        }
        return trimmed;
    }
}

/// Normalize a userspace crash line into a cross-source deduplication payload by stripping
/// source-specific transport prefixes (`/dev/kmsg`, `<prio>`, syslog/`short-unix`/ISO-8601
/// `<host> kernel:`, and leading `[ secs]` / printk caller brackets).
fn normalize_userspace_crash_dedup_key(trimmed: &str) -> String {
    let mut s = trimmed;
    s = strip_dev_kmsg_header(s);
    s = strip_kmsg_prio_prefix(s);
    s = strip_leading_journal_header(s);
    s = strip_kmsg_prio_prefix(s);
    s = strip_leading_kernel_brackets(s);
    s.trim().to_string()
}

/// Extract `<comm>` from `<comm>[<pid>]` immediately preceding a crash trigger
/// (`segfault`, `trap invalid opcode`, `unhandled signal`, `trap bus error`).
/// Rejects empty names and `"kernel"`.
fn extract_comm_pid_before(prefix: &str) -> Option<String> {
    let stripped_kmsg = strip_dev_kmsg_header(prefix.trim_start());
    let p = stripped_kmsg.trim_end_matches(|c: char| c.is_whitespace() || c == ':');
    if !p.ends_with(']') {
        return None;
    }
    let open = p.rfind('[')?;
    let pid_str = &p[open + 1..p.len() - 1];
    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let before = p[..open].trim_end();
    if before.is_empty() {
        return None;
    }

    let boundary = match (before.rfind(']'), before.rfind(": ")) {
        (Some(a), Some(b)) => Some((a + 1).max(b + 2)),
        (Some(a), None) => Some(a + 1),
        (None, Some(b)) => Some(b + 2),
        (None, None) => None,
    };

    let raw_comm = match boundary {
        Some(pos) => before[pos..].trim(),
        None => before.split_whitespace().last().unwrap_or(""),
    };
    let comm = strip_kmsg_prio_prefix(raw_comm).trim();
    if comm.is_empty() || comm.eq_ignore_ascii_case("kernel") {
        None
    } else {
        Some(sanitize_control_chars(comm))
    }
}

/// Fallback binary extraction after ` in ` (strips `[...]` offset and path prefix).
fn extract_binary_after_in(after_trigger: &str) -> Option<String> {
    let lower = after_trigger.to_ascii_lowercase();
    let pos = lower.find(" in ")?;
    let rest = after_trigger.get(pos + 4..)?.trim_start();
    if rest.is_empty() {
        return None;
    }
    let tok = rest.split_whitespace().next()?;
    let without_bracket = tok.split('[').next().unwrap_or(tok);
    let trimmed = without_bracket.trim_end_matches(&[',', ';', ':'][..]);
    let basename = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let basename = basename.rsplit('\\').next().unwrap_or(basename).trim();
    if basename.is_empty() || basename.eq_ignore_ascii_case("kernel") {
        None
    } else {
        Some(sanitize_control_chars(basename))
    }
}

/// Extract a named hex value formatted as `<name> <hex>` or `<name>:<hex>`.
fn extract_named_hex(text: &str, name: &str) -> Option<u64> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        if tok.eq_ignore_ascii_case(name) {
            if let Some(&next) = tokens.get(idx + 1) {
                if let Some(v) = parse_hex_u64(next) {
                    return Some(v);
                }
            }
        } else if let Some((label, rest)) = tok.split_once(':') {
            if label.eq_ignore_ascii_case(name) {
                if !rest.is_empty() {
                    if let Some(v) = parse_hex_u64(rest) {
                        return Some(v);
                    }
                } else if let Some(&next) = tokens.get(idx + 1) {
                    if let Some(v) = parse_hex_u64(next) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// Find `phrase` in lowercased line with trailing alphanumeric boundary check when `phrase`
/// ends with a digit (so `unhandled signal 4` does not match `unhandled signal 40`).
fn find_signal_phrase(lower: &str, phrase: &str) -> Option<usize> {
    let ends_with_digit = phrase.as_bytes().last().is_some_and(u8::is_ascii_digit);
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find(phrase) {
        let pos = offset + rel;
        let end = pos + phrase.len();
        let after_ok = if ends_with_digit {
            lower
                .as_bytes()
                .get(end)
                .is_none_or(|b| !b.is_ascii_alphanumeric())
        } else {
            true
        };
        if after_ok {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

fn parse_userspace_crash_line(line: &str) -> Option<ParsedUserspaceCrash> {
    let lower = line.to_ascii_lowercase();

    // 1. SIGSEGV: `segfault at <hex> ip <hex> sp <hex> [error <n>] [in <binary>...]`
    if let Some(pos) = lower.find("segfault at ") {
        if let Some(after_at) = line.get(pos + "segfault at ".len()..) {
            let addr = after_at.split_whitespace().next().and_then(parse_hex_u64);
            let ip = extract_named_hex(after_at, "ip");
            let sp = extract_named_hex(after_at, "sp");
            if let (Some(addr), Some(ip), Some(sp)) = (addr, ip, sp) {
                let binary = extract_comm_pid_before(&line[..pos])
                    .or_else(|| extract_binary_after_in(after_at));

                let non_canon = is_non_canonical_addr(addr)
                    || is_non_canonical_addr(ip)
                    || is_non_canonical_addr(sp);
                let upper32_zeroed_sp = addr >= NULL_DEREF_GUARD_MIN
                    && (addr >> 32) == 0
                    && sp > 0xffff_ffff
                    && ((addr & 0xffff_ffff) as i64 - (sp & 0xffff_ffff) as i64).abs()
                        <= STACK_PROXIMITY_BYTES;

                return Some(ParsedUserspaceCrash {
                    signal: UserspaceCrashSignal::Sigsegv,
                    binary,
                    pointer_anomaly: non_canon || upper32_zeroed_sp,
                });
            }
        }
    }

    // 2. SIGILL: `trap invalid opcode` or `unhandled signal 4` (never kernel `invalid opcode: 0000`).
    if let Some(pos) = lower
        .find("trap invalid opcode")
        .or_else(|| find_signal_phrase(&lower, "unhandled signal 4"))
    {
        let after = line.get(pos..).unwrap_or("");
        let binary =
            extract_comm_pid_before(&line[..pos]).or_else(|| extract_binary_after_in(after));
        let ip = extract_named_hex(after, "ip").or_else(|| extract_named_hex(after, "nip"));
        let sp = extract_named_hex(after, "sp");
        let pointer_anomaly =
            ip.is_some_and(is_non_canonical_addr) || sp.is_some_and(is_non_canonical_addr);

        return Some(ParsedUserspaceCrash {
            signal: UserspaceCrashSignal::Sigill,
            binary,
            pointer_anomaly,
        });
    }

    // 3. SIGBUS: `unhandled signal 7` or `trap bus error`.
    if let Some(pos) =
        find_signal_phrase(&lower, "unhandled signal 7").or_else(|| lower.find("trap bus error"))
    {
        let after = line.get(pos..).unwrap_or("");
        let binary =
            extract_comm_pid_before(&line[..pos]).or_else(|| extract_binary_after_in(after));
        let ip = extract_named_hex(after, "ip").or_else(|| extract_named_hex(after, "nip"));
        let sp = extract_named_hex(after, "sp");
        let pointer_anomaly =
            ip.is_some_and(is_non_canonical_addr) || sp.is_some_and(is_non_canonical_addr);

        return Some(ParsedUserspaceCrash {
            signal: UserspaceCrashSignal::Sigbus,
            binary,
            pointer_anomaly,
        });
    }

    None
}

/// Scan a single kernel/journal log text for userspace crash signals (`SIGSEGV`/`SIGILL`/`SIGBUS`)
/// and evaluate hardware instability / SDC crash-storm thresholds with strict anti-FP guards.
///
/// Returns `None` when `total_crashes == 0`.
pub fn parse_userspace_crashes(text: &str) -> Option<UserspaceCrashSummary> {
    parse_userspace_crashes_multi(&[("klog", text)])
}

/// Scan multiple kernel/journal log sources for userspace crash signals while deduplicating
/// identical trimmed lines across different sources (preventing double-counting between overlapping
/// `journal_kernel_err` and `journald` logs) while preserving repeated lines within a single source.
///
/// Returns `None` when `total_crashes == 0`.
pub fn parse_userspace_crashes_multi(sources: &[(&str, &str)]) -> Option<UserspaceCrashSummary> {
    let mut total_crashes: u32 = 0;
    let mut sigsegv_count: u32 = 0;
    let mut sigill_count: u32 = 0;
    let mut sigbus_count: u32 = 0;
    let mut pointer_anomaly_count: u32 = 0;
    let mut distinct_binaries: Vec<String> = Vec::new();
    let mut samples: Vec<String> = Vec::new();

    let mut seen_in_prior_sources: HashSet<String> = HashSet::new();

    for &(_source_name, text) in sources {
        let mut current_source_keys: Vec<String> = Vec::new();
        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(parsed) = parse_userspace_crash_line(trimmed) else {
                continue;
            };
            let dedup_key = normalize_userspace_crash_dedup_key(trimmed);
            if seen_in_prior_sources.contains(&dedup_key) {
                continue;
            }
            current_source_keys.push(dedup_key);

            total_crashes = total_crashes.saturating_add(1);
            match parsed.signal {
                UserspaceCrashSignal::Sigsegv => {
                    sigsegv_count = sigsegv_count.saturating_add(1);
                }
                UserspaceCrashSignal::Sigill => {
                    sigill_count = sigill_count.saturating_add(1);
                }
                UserspaceCrashSignal::Sigbus => {
                    sigbus_count = sigbus_count.saturating_add(1);
                }
            }
            if parsed.pointer_anomaly {
                pointer_anomaly_count = pointer_anomaly_count.saturating_add(1);
            }
            if let Some(bin) = parsed.binary {
                if !distinct_binaries.contains(&bin)
                    && distinct_binaries.len() < MAX_USERSPACE_BINARIES
                {
                    distinct_binaries.push(bin);
                }
            }
            if samples.len() < MAX_USERSPACE_SAMPLES {
                let sanitized = sanitize_control_chars(trimmed);
                samples.push(truncate_utf8_bytes(&sanitized, MAX_EXCERPT_BYTES));
            }
        }
        seen_in_prior_sources.extend(current_source_keys);
    }

    if total_crashes == 0 {
        return None;
    }

    let (suspected_hw_storm, storm_reason) = if distinct_binaries.len() >= 2 && total_crashes >= 2 {
        (true, Some("multi_binary_crash_storm".to_string()))
    } else if sigill_count >= 2 {
        (true, Some("repeated_invalid_opcode".to_string()))
    } else if total_crashes >= 3 && pointer_anomaly_count >= 1 {
        (
            true,
            Some("repeated_crash_with_pointer_anomaly".to_string()),
        )
    } else {
        (false, None)
    };

    Some(UserspaceCrashSummary {
        total_crashes,
        sigsegv_count,
        sigill_count,
        sigbus_count,
        pointer_anomaly_count,
        distinct_binaries,
        suspected_hw_storm,
        storm_reason,
        samples,
    })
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

    #[test]
    fn v050_userspace_crashes_empty_and_non_crash_logs_return_none() {
        assert!(parse_userspace_crashes("").is_none());
        assert!(parse_userspace_crashes("   \n\t\n").is_none());

        let non_crash = "\
[  10.0] kernel: normal boot line
[  20.0] invalid opcode: 0000 [#1] PREEMPT SMP NOPTI
[  30.0] general protection fault: 0000 [#1] PREEMPT SMP
[  40.0] app_sim[100]: unhandled signal 40 at 00007f1234567890
[  50.0] app_sim[100]: unhandled signal 70 at 00007f1234567890
[  60.0] app_sim: documentation says segfault at line 10
";
        assert!(parse_userspace_crashes(non_crash).is_none());
        assert!(parse_userspace_crashes_multi(&[("a", non_crash), ("b", "")]).is_none());
    }

    #[test]
    fn v050_userspace_crashes_single_binary_null_derefs_never_trigger_storm() {
        let mut log = String::new();
        for i in 0..5u32 {
            // Even when sp low 32 bits are close to 0x10 and faulting VMA alternates between
            // shared libraries, `<comm>[<pid>]` pins all 5 crashes to `worker_bin_a` and NULL
            // deref guard (`addr < 0x10000`) ensures `pointer_anomaly_count == 0`.
            let lib = if i % 2 == 0 {
                "libc-2.31.so"
            } else {
                "libpthread-2.31.so"
            };
            log.push_str(&format!(
                "[ 10{i}.000000] worker_bin_a[{}]: segfault at 0000000000000010 ip 00007f1234567890 sp 00007ffd00000020 error 4 in {lib}[7f1234400000+1a0000]\n",
                1000 + i
            ));
        }
        let s = parse_userspace_crashes(&log).expect("5 crashes must return Some");
        assert_eq!(s.total_crashes, 5);
        assert_eq!(s.sigsegv_count, 5);
        assert_eq!(s.sigill_count, 0);
        assert_eq!(s.sigbus_count, 0);
        assert_eq!(s.pointer_anomaly_count, 0);
        assert_eq!(s.distinct_binaries, vec!["worker_bin_a"]);
        assert!(!s.suspected_hw_storm);
        assert_eq!(s.storm_reason, None);
        assert_eq!(s.samples.len(), 5);
    }

    #[test]
    fn v050_userspace_crashes_multi_binary_storm_and_kernel_prefix_fallback() {
        let log = "\
Dec 06 10:00:01 node-sim kernel: worker_bin_a[101]: segfault at 0000000000000000 ip 000055aabbccddee sp 00007ffd12345678 error 4 in /usr/bin/worker_bin_a[55aabbcc0000+20000]
Dec 06 10:00:02 node-sim kernel: segfault at 0000000000000008 ip 000055aabbccddef sp 00007ffd12345678 error 6 in /opt/sim/worker_bin_b[55aabbcc0000+10000]
Dec 06 10:00:03 node-sim kernel: kernel[9]: segfault at 0000000000000010 ip 000055aabbccddf0 sp 00007ffd12345678 error 4 in /usr/local/bin/app_sim[400000+10000]
";
        let s = parse_userspace_crashes(log).expect("3 crashes");
        assert_eq!(s.total_crashes, 3);
        assert_eq!(s.sigsegv_count, 3);
        assert_eq!(
            s.distinct_binaries,
            vec!["worker_bin_a", "worker_bin_b", "app_sim"]
        );
        assert!(s.suspected_hw_storm);
        assert_eq!(s.storm_reason.as_deref(), Some("multi_binary_crash_storm"));
    }

    #[test]
    fn v050_userspace_crashes_sigill_sigbus_and_storm_priority() {
        // 1. Single SIGILL does NOT trigger storm.
        let one_sigill = "[ 200.0] traps: worker_bin_a[123] trap invalid opcode ip:000055aabbccdd00 sp:00007ffd12345678 error:0 in worker_bin_a[55aabbcc0000+10000]\n";
        let s1 = parse_userspace_crashes(one_sigill).expect("1 sigill");
        assert_eq!(s1.total_crashes, 1);
        assert_eq!(s1.sigill_count, 1);
        assert_eq!(s1.pointer_anomaly_count, 0);
        assert_eq!(s1.distinct_binaries, vec!["worker_bin_a"]);
        assert!(!s1.suspected_hw_storm);
        assert_eq!(s1.storm_reason, None);

        // 2. Repeated SIGILL on same binary (`trap invalid opcode` + `unhandled signal 4`) triggers
        //    `repeated_invalid_opcode`, and non-canonical IP increments `pointer_anomaly_count`.
        let two_sigill = "\
[ 200.0] traps: worker_bin_a[123] trap invalid opcode ip:00ff7f1234567890 sp:00007ffd12345678 error:0 in worker_bin_a[55aabbcc0000+10000]
[ 201.0] worker_bin_a[124]: unhandled signal 4 at 000055aabbccdd00 ip 000055aabbccdd00 sp 00007ffd12345678 in worker_bin_a[55aabbcc0000+10000]
";
        let s2 = parse_userspace_crashes(two_sigill).expect("2 sigill");
        assert_eq!(s2.total_crashes, 2);
        assert_eq!(s2.sigill_count, 2);
        assert_eq!(s2.pointer_anomaly_count, 1);
        assert_eq!(s2.distinct_binaries, vec!["worker_bin_a"]);
        assert!(s2.suspected_hw_storm);
        assert_eq!(s2.storm_reason.as_deref(), Some("repeated_invalid_opcode"));

        // 3. Priority check: 2 SIGILL across 2 distinct binaries -> `multi_binary_crash_storm` wins.
        let multi_sigill = "\
[ 200.0] traps: worker_bin_a[123] trap invalid opcode ip:000055aabbccdd00 sp:00007ffd12345678 error:0 in worker_bin_a[55aabbcc0000+10000]
[ 201.0] traps: worker_bin_b[124] trap invalid opcode ip:000055aabbccdd00 sp:00007ffd12345678 error:0 in worker_bin_b[55aabbcc0000+10000]
";
        let s3 = parse_userspace_crashes(multi_sigill).expect("2 multi sigill");
        assert!(s3.suspected_hw_storm);
        assert_eq!(s3.storm_reason.as_deref(), Some("multi_binary_crash_storm"));

        // 4. SIGBUS (`unhandled signal 7` + `trap bus error`).
        let sigbus_log = "\
[ 300.0] worker_bin_a[301]: unhandled signal 7 at 00007f1234567890 ip 0000000000401234 sp 00007ffd12345678 in worker_bin_a[400000+10000]
[ 301.0] traps: worker_bin_b[302] trap bus error ip:000055aabbccdd00 sp:00007ffd12345678 error:0 in worker_bin_b[55aabbcc0000+10000]
";
        let s4 = parse_userspace_crashes(sigbus_log).expect("2 sigbus");
        assert_eq!(s4.total_crashes, 2);
        assert_eq!(s4.sigbus_count, 2);
        assert_eq!(s4.sigsegv_count, 0);
        assert_eq!(s4.sigill_count, 0);
        assert_eq!(s4.distinct_binaries, vec!["worker_bin_a", "worker_bin_b"]);
        assert!(s4.suspected_hw_storm);
        assert_eq!(s4.storm_reason.as_deref(), Some("multi_binary_crash_storm"));
    }

    #[test]
    fn v050_userspace_crashes_pointer_anomaly_boundaries_and_threshold() {
        // 2 crashes with 1 pointer anomaly on single binary -> below threshold (`total_crashes < 3`).
        let two_with_anom = "\
[ 10.0] app_sim[10]: segfault at 0000800000000000 ip 000055aabbcc0000 sp 00007ffd731b7e60 error 4 in app_sim[400000+1000]
[ 11.0] app_sim[11]: segfault at 0000000000000010 ip 000055aabbcc0000 sp 00007ffd731b7e60 error 4 in app_sim[400000+1000]
";
        let s2 = parse_userspace_crashes(two_with_anom).expect("2 crashes");
        assert_eq!(s2.total_crashes, 2);
        assert_eq!(s2.pointer_anomaly_count, 1);
        assert!(!s2.suspected_hw_storm);

        // 3rd crash pushes `total_crashes >= 3 && pointer_anomaly_count >= 1` -> storm triggered.
        let three_with_anom = format!(
            "{two_with_anom}[ 12.0] app_sim[12]: segfault at 0000000000000018 ip 000055aabbcc0000 sp 00007ffd731b7e60 error 4 in app_sim[400000+1000]\n"
        );
        let s3 = parse_userspace_crashes(&three_with_anom).expect("3 crashes");
        assert_eq!(s3.total_crashes, 3);
        assert_eq!(s3.pointer_anomaly_count, 1);
        assert!(s3.suspected_hw_storm);
        assert_eq!(
            s3.storm_reason.as_deref(),
            Some("repeated_crash_with_pointer_anomaly")
        );

        // Upper-32-bit zeroed stack pointer anomaly (`addr >= 0x10000`, diff <= 0x10000) vs
        // just outside bounds (`diff = 0x10001`, `addr = 0xffff`, canonical boundary `0x7fff_ffff_ffff`).
        let boundary_log = "\
[ 20.0] app_sim[20]: segfault at 00000000731b7e60 ip 000055aabbcc0000 sp 00007ffd731c7e60 error 4 in app_sim[400000+1000]
[ 21.0] app_sim[21]: segfault at 00000000731b7e60 ip 000055aabbcc0000 sp 00007ffd731c7e61 error 4 in app_sim[400000+1000]
[ 22.0] app_sim[22]: segfault at 000000000000ffff ip 000055aabbcc0000 sp 00007ffd0000ff00 error 4 in app_sim[400000+1000]
[ 23.0] app_sim[23]: segfault at 00007fffffffffff ip 000055aabbcc0000 sp 00007ffd12345678 error 4 in app_sim[400000+1000]
[ 24.0] app_sim[24]: segfault at ffff7fffffffffff ip 000055aabbcc0000 sp 00007ffd12345678 error 4 in app_sim[400000+1000]
[ 25.0] app_sim[25]: segfault at ffff800000000000 ip 000055aabbcc0000 sp 00007ffd12345678 error 4 in app_sim[400000+1000]
[ 26.0] app_sim[26]: segfault at 0000000000000000 ip 0000800012345678 sp 00007ffd12345678 error 4 in app_sim[400000+1000]
";
        let sb = parse_userspace_crashes(boundary_log).expect("7 crashes");
        assert_eq!(sb.total_crashes, 7);
        // Only lines 20 (exact 0x10000 upper32-zeroed sp), 24 (non-canonical addr), and 26 (non-canonical ip) count!
        assert_eq!(sb.pointer_anomaly_count, 3);
        assert!(sb.suspected_hw_storm);
        assert_eq!(
            sb.storm_reason.as_deref(),
            Some("repeated_crash_with_pointer_anomaly")
        );
    }

    #[test]
    fn v050_userspace_crashes_multi_dedups_cross_source_but_keeps_intra_source_dups() {
        let sigill_line = "Dec 06 10:00:01 node-sim kernel: traps: worker_bin_a[42] trap invalid opcode ip:000055aabbcc0000 sp:00007ffd12345678 error:0 in worker_bin_a[55aabbcc0000+10000]";

        // Overlapping `journal_kernel_err` and `journald` with identical trimmed line -> counted ONCE.
        let padded = format!("  {sigill_line}  \n");
        let deduped = parse_userspace_crashes_multi(&[
            ("journal_kernel_err", sigill_line),
            ("journald", &padded),
        ])
        .expect("1 deduplicated crash");
        assert_eq!(deduped.total_crashes, 1);
        assert_eq!(deduped.sigill_count, 1);
        assert!(!deduped.suspected_hw_storm);
        assert_eq!(deduped.storm_reason, None);

        // Same line appearing TWICE inside a SINGLE source -> BOTH count (`sigill_count == 2`).
        let intra_dup = format!("{sigill_line}\n{sigill_line}\n");
        let counted = parse_userspace_crashes_multi(&[
            ("journal_kernel_err", &intra_dup),
            ("journald", sigill_line),
        ])
        .expect("2 intra-source crashes, 3rd cross-source deduped");
        assert_eq!(counted.total_crashes, 2);
        assert_eq!(counted.sigill_count, 2);
        assert!(counted.suspected_hw_storm);
        assert_eq!(
            counted.storm_reason.as_deref(),
            Some("repeated_invalid_opcode")
        );
    }

    #[test]
    fn v050_userspace_crashes_caps_binaries_samples_and_sanitizes_multibyte_utf8() {
        let mut log = String::new();
        for i in 0..20u32 {
            log.push_str(&format!(
                "[ 50{i:02}.0] worker_bin_{i:02}[{i}]: segfault at 0000000000000010 ip 000055aabbcc0000 sp 00007ffd12345678 error 4 in worker_bin_{i:02}[400000+1000] \x07{}\n",
                "中".repeat(90)
            ));
        }
        let s = parse_userspace_crashes(&log).expect("20 crashes");
        assert_eq!(s.total_crashes, 20);
        assert_eq!(s.distinct_binaries.len(), 16);
        assert_eq!(s.distinct_binaries[0], "worker_bin_00");
        assert_eq!(s.distinct_binaries[15], "worker_bin_15");
        assert_eq!(s.samples.len(), 8);
        for sample in &s.samples {
            assert!(sample.len() <= MAX_EXCERPT_BYTES);
            assert!(!sample.contains('\x07'));
            assert!(sample.contains('\u{FFFD}'));
        }
    }

    #[test]
    fn v050_core_kernel_gpf_non_canonical_gpr_and_upper32_without_cr2_and_red_lines() {
        // 1. Core-kernel GPF without CR2, non-canonical 1-bit-flipped RAX -> SDC_REASON_NON_CANONICAL_GPF.
        let gpf_no_cr2 = "\
[ 600.000000] general protection fault: 0000 [#1] PREEMPT SMP NOPTI
[ 600.000001] Modules linked in: sim_nic(OE) ext4
[ 600.000002] CPU: 8 PID: 2345 Comm: worker_sim Not tainted 6.8.0-sim #1
[ 600.000003] RIP: 0010:__d_lookup_rcu+0x54/0x180
[ 600.000004] RSP: 0018:ffffc90001234e00 EFLAGS: 00010246
[ 600.000005] RAX: ffef888123456780 RBX: ffff888123456700 RCX: 0000000000000000
[ 600.000006] RDX: 0000000000000001 RSI: ffff888100001000 RDI: ffff888123456700
[ 600.000007] RBP: ffffc90001234e40 R08: 0000000000000000 R09: 0000000000000000
[ 600.000008] Call Trace:
[ 600.000009]  lookup_fast+0x30/0x100
";
        let r1 = parse_software_faults("journal", gpf_no_cr2);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].kind, SoftwareFaultKind::KernelOopsBug);
        assert_eq!(r1[0].culprit_module, None);
        assert_eq!(r1[0].cr2_hex, None);
        assert!(r1[0].suspected_hw_corruption);
        assert_eq!(
            r1[0].hw_corruption_reason.as_deref(),
            Some(SDC_REASON_NON_CANONICAL_GPF)
        );

        // 2. Non-canonical R8 (single-digit alias) & Linux 5.6+ `probably for non-canonical address`.
        let gpf_r8 = "\
[ 601.0] general protection fault: 0000 [#1] PREEMPT SMP
[ 601.1] RIP: 0010:core_sched_fn+0x10/0x80
[ 601.2] R8: ffef888123456780 R9: 0000000000000000
";
        let r2 = parse_software_faults("journal", gpf_r8);
        assert_eq!(r2.len(), 1);
        assert!(r2[0].suspected_hw_corruption);
        assert_eq!(
            r2[0].hw_corruption_reason.as_deref(),
            Some(SDC_REASON_NON_CANONICAL_GPF)
        );

        let gpf_modern = "\
[ 602.0] general protection fault, probably for non-canonical address 0x00ff888123456780: 0000 [#1] PREEMPT SMP NOPTI
[ 602.1] RIP: 0010:__d_lookup_rcu+0x54/0x180
";
        let r2b = parse_software_faults("journal", gpf_modern);
        assert_eq!(r2b.len(), 1);
        assert!(r2b[0].suspected_hw_corruption);
        assert_eq!(
            r2b[0].hw_corruption_reason.as_deref(),
            Some(SDC_REASON_NON_CANONICAL_GPF)
        );

        // 3. Core-kernel GPF with NO CR2 and upper-32-bit zeroed stack pointer in GPR (RDI).
        let gpf_upper32_gpr = "\
[ 603.0] general protection fault: 0000 [#1] PREEMPT SMP
[ 603.1] RIP: 0010:core_mm_fn+0x10/0x80
[ 603.2] RSP: 0018:ffff8810731b7e60 EFLAGS: 00010246
[ 603.3] RAX: 0000000000000000 RDI: 00000000731b7e70
";
        let r3 = parse_software_faults("journal", gpf_upper32_gpr);
        assert_eq!(r3.len(), 1);
        assert!(r3[0].suspected_hw_corruption);
        assert_eq!(
            r3[0].hw_corruption_reason.as_deref(),
            Some(SDC_REASON_NON_CANONICAL_GPF)
        );

        // 4. All-canonical GPRs on GPF -> NO SDC.
        let gpf_canonical = "\
[ 604.0] general protection fault: 0000 [#1] PREEMPT SMP
[ 604.1] RIP: 0010:core_fn+0x10/0x80
[ 604.2] RSP: 0018:ffff8810731b7e60 EFLAGS: 00010246
[ 604.3] RAX: 0000000000000000 RBX: ffff888123456700 RCX: 00007f1234567890
";
        let r4 = parse_software_faults("journal", gpf_canonical);
        assert_eq!(r4.len(), 1);
        assert!(!r4[0].suspected_hw_corruption);
        assert_eq!(r4[0].hw_corruption_reason, None);

        // 5. Kernel poison values (`LIST_POISON1`, `POISON_FREE`) on GPF -> NO SDC.
        for poison in ["dead000000000100", "6b6b6b6b6b6b6b6b"] {
            let gpf_poison = format!(
                "[ 605.0] general protection fault: 0000 [#1] PREEMPT SMP\n\
                 [ 605.1] RIP: 0010:core_fn+0x10/0x80\n\
                 [ 605.2] RAX: {poison} RBX: ffff888123456700\n"
            );
            let rp = parse_software_faults("journal", &gpf_poison);
            assert_eq!(rp.len(), 1);
            assert!(
                !rp[0].suspected_hw_corruption,
                "kernel poison {poison} must not trigger GPF SDC"
            );
        }

        // 6. 3rd-party module present on RIP/Call Trace -> NO SDC even with non-canonical RAX.
        let gpf_module = "\
[ 606.0] general protection fault: 0000 [#1] PREEMPT SMP
[ 606.1] RIP: 0010:sim_drv_fn+0x10/0x80 [sim_drv]
[ 606.2] RAX: 00ff888123456780
";
        let r6 = parse_software_faults("journal", gpf_module);
        assert_eq!(r6.len(), 1);
        assert_eq!(r6[0].culprit_module.as_deref(), Some("sim_drv"));
        assert!(!r6[0].suspected_hw_corruption);

        // 7. Userspace `traps: <comm>[<pid>] general protection fault ip:...` MUST NOT match
        //    kernel-mode GPF!
        let userspace_gpf = "\
[ 607.0] traps: worker_bin_a[412] general protection fault ip:000055aabbccdd00 sp:00007ffd12345678 error:0 in worker_bin_a[55aabbcc0000+10000]
[ 607.1] traps: worker_bin_b[413] general protection fault: ip:000055aabbccdd00 sp:00007ffd12345678 error:0 in worker_bin_b[55aabbcc0000+10000]
";
        assert!(parse_software_faults("journal", userspace_gpf).is_empty());
    }

    #[test]
    fn v050_core_kernel_invalid_opcode_sdc_and_bug_warn_ud2_anti_fp_guard() {
        // 1. Isolated pure core-kernel `invalid opcode: 0000` (even with `Modules linked in:`) -> SDC!
        let isolated_ud = "\
[ 700.000000] invalid opcode: 0000 [#1] PREEMPT SMP NOPTI
[ 700.000001] Modules linked in: sim_nic(OE) ext4
[ 700.000002] CPU: 3 PID: 900 Comm: worker_sim Not tainted 6.8.0-sim #1
[ 700.000003] RIP: 0010:__schedule+0x40/0x200
[ 700.000004] Call Trace:
[ 700.000005]  schedule+0x30/0xa0
[ 700.000006] Kernel panic - not syncing: Fatal exception
";
        let r1 = parse_software_faults("pstore", isolated_ud);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].kind, SoftwareFaultKind::KernelOopsBug);
        assert_eq!(r1[0].culprit_module, None);
        assert_eq!(r1[0].rip_symbol.as_deref(), Some("__schedule+0x40/0x200"));
        assert!(r1[0].suspected_hw_corruption);
        assert_eq!(
            r1[0].hw_corruption_reason.as_deref(),
            Some(SDC_REASON_INVALID_OPCODE)
        );

        // 2. 3rd-party module in RIP -> NO SDC.
        let mod_ud = "\
[ 701.0] invalid opcode: 0000 [#1] PREEMPT SMP
[ 701.1] RIP: 0010:sim_drv_fn+0x10/0x40 [sim_drv]
";
        let r2 = parse_software_faults("pstore", mod_ud);
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].culprit_module.as_deref(), Some("sim_drv"));
        assert!(!r2[0].suspected_hw_corruption);
        assert_eq!(r2[0].hw_corruption_reason, None);

        // 3. `kernel BUG at ` followed by `invalid opcode: 0000` + trailing `Kernel panic` ->
        //    MUST emit ONLY 1 record, preserve CPU/Comm/RIP, and keep `suspected_hw_corruption == false`.
        let bug_ud = "\
[ 702.0] ------------[ cut here ]------------
[ 702.1] kernel BUG at mm/slub.c:412!
[ 702.2] invalid opcode: 0000 [#1] PREEMPT SMP NOPTI
[ 702.3] CPU: 4 PID: 1234 Comm: worker_sim Not tainted 6.8.0-sim #1
[ 702.4] RIP: 0010:__slab_free+0x120/0x200
[ 702.5] Call Trace:
[ 702.6]  kfree+0x80/0x100
[ 702.7] ---[ end trace 0000000000000000 ]---
[ 702.8] Kernel panic - not syncing: Fatal exception
";
        let r3 = parse_software_faults("pstore", bug_ud);
        assert_eq!(
            r3.len(),
            1,
            "kernel BUG at + invalid opcode: 0000 + trailing panic must emit 1 record"
        );
        assert_eq!(r3[0].cpu_id, Some(4));
        assert_eq!(r3[0].task_comm.as_deref(), Some("worker_sim"));
        assert_eq!(r3[0].rip_symbol.as_deref(), Some("__slab_free+0x120/0x200"));
        assert!(!r3[0].suspected_hw_corruption);
        assert_eq!(r3[0].hw_corruption_reason, None);

        // 4. ±10 line assertion guard checks: `------------[ cut here ]------------`,
        //    `WARNING: CPU:`, EL7 `WARNING: at `, `BUG: ` within ±10 lines suppress SDC; 11 lines away does NOT.
        for marker in [
            "------------[ cut here ]------------",
            "WARNING: CPU: 2 PID: 99 at kernel/sched/core.c:123",
            "WARNING: at fs/ext4/inode.c:2140 ext4_mark_inode_dirty+0x42/0x100",
            "BUG: scheduling while atomic: worker_sim/99/0x00000002",
        ] {
            let mut within_10 = format!("[ 703.0] {marker}\n");
            for pad in 1..=9 {
                within_10.push_str(&format!("[ 703.{pad}] filler line {pad}\n"));
            }
            within_10.push_str("[ 703.10] invalid opcode: 0000 [#1] PREEMPT SMP\n");
            within_10.push_str("[ 703.11] RIP: 0010:__schedule+0x40/0x200\n");

            let recs = parse_software_faults("journal", &within_10);
            assert_eq!(recs.len(), 1, "marker={marker}");
            assert!(
                !recs[0].suspected_hw_corruption,
                "marker `{marker}` at distance 10 MUST suppress invalid opcode SDC"
            );
            assert_eq!(recs[0].hw_corruption_reason, None);
        }

        // Distance 11 (`------------[ cut here ]------------` 11 lines before trigger) -> outside ±10 -> SDC!
        let mut outside_10 = String::from("[ 704.0] ------------[ cut here ]------------\n");
        for pad in 1..=10 {
            outside_10.push_str(&format!("[ 704.{pad}] filler line {pad}\n"));
        }
        outside_10.push_str("[ 704.11] invalid opcode: 0000 [#1] PREEMPT SMP\n");
        outside_10.push_str("[ 704.12] RIP: 0010:__schedule+0x40/0x200\n");
        let r_out = parse_software_faults("journal", &outside_10);
        assert_eq!(r_out.len(), 1);
        assert!(r_out[0].suspected_hw_corruption);
        assert_eq!(
            r_out[0].hw_corruption_reason.as_deref(),
            Some(SDC_REASON_INVALID_OPCODE)
        );

        // 5. Userspace `trap invalid opcode` MUST NOT trigger kernel SoftwareFaultRecord!
        let user_ud = "[ 705.0] traps: worker_bin_a[42] trap invalid opcode ip:000055aabbccdd00 sp:00007ffd12345678 error:0 in worker_bin_a[55aabbcc0000+10000]\n";
        assert!(parse_software_faults("journal", user_ud).is_empty());
    }

    #[test]
    fn v050_p1_1_dev_kmsg_header_stripped_prevents_false_multi_binary_storm() {
        let raw_kmsg = "\
6,412,100100000,-;worker_a[101]: segfault at 0000000000000010 ip 00007f1234567890 sp 00007ffd12345678 error 4 in worker_a[400000+10000]
6,413,100200000,-;worker_a[102]: segfault at 0000000000000018 ip 00007f1234567890 sp 00007ffd12345678 error 4 in worker_a[400000+10000]
6,414,100300000,-,caller=T12;worker_a[103]: segfault at 0000000000000020 ip 00007f1234567890 sp 00007ffd12345678 error 4 in worker_a[400000+10000]
";
        let s = parse_userspace_crashes(raw_kmsg).expect("3 crashes from worker_a");
        assert_eq!(s.total_crashes, 3);
        assert_eq!(s.sigsegv_count, 3);
        assert_eq!(s.pointer_anomaly_count, 0);
        assert_eq!(s.distinct_binaries, vec!["worker_a"]);
        assert!(!s.suspected_hw_storm);
        assert_eq!(s.storm_reason, None);
    }

    #[test]
    fn v050_p1_2_cross_source_dedup_normalizes_syslog_short_unix_iso_dmesg_and_kmsg() {
        let payload = "traps: worker_bin_a[42] trap invalid opcode ip:000055aabbcc0000 sp:00007ffd12345678 error:0 in worker_bin_a[55aabbcc0000+10000]";
        let syslog = format!("Dec 06 10:00:01 node-sim kernel: {payload}\n");
        let short_unix = format!("1733479201.123456 node-sim kernel: {payload}\n");
        let iso = format!("2026-12-06T10:00:01+0900 node-sim kernel: [ 123.456789] {payload}\n");
        let dmesg = format!("[  123.456789] {payload}\n");
        let dev_kmsg = format!("4,412,123456789,-;{payload}\n");

        // Same single SIGILL across 5 differently formatted sources MUST deduplicate to 1.
        let s = parse_userspace_crashes_multi(&[
            ("journal_kernel_err", &syslog),
            ("journald", &short_unix),
            ("journal_iso", &iso),
            ("pstore", &dmesg),
            ("live_kmsg", &dev_kmsg),
        ])
        .expect("1 deduplicated crash");
        assert_eq!(s.total_crashes, 1);
        assert_eq!(s.sigill_count, 1);
        assert!(!s.suspected_hw_storm);
        assert_eq!(s.storm_reason, None);

        // Intra-source duplicates MUST still count even when timestamps differ, while a repeat in
        // a second source is still deduplicated.
        let intra = format!(
            "Dec  6 10:00:01 node-sim kernel: {payload}\nDec  6 10:00:02 node-sim kernel: {payload}\n"
        );
        let s2 = parse_userspace_crashes_multi(&[
            ("journal_kernel_err", &intra),
            ("journald", &short_unix),
        ])
        .expect("2 intra-source crashes");
        assert_eq!(s2.total_crashes, 2);
        assert_eq!(s2.sigill_count, 2);
        assert!(s2.suspected_hw_storm);
        assert_eq!(s2.storm_reason.as_deref(), Some("repeated_invalid_opcode"));

        // Non-ASCII UTF-8 leading tokens must never panic during header normalization.
        let non_ascii = format!("2026-12-06 中中中 kernel: {payload}\n中中中中 {payload}\n");
        let s3 = parse_userspace_crashes(&non_ascii).expect("non-ascii lines parsed safely");
        assert_eq!(s3.total_crashes, 2);
    }

    #[test]
    fn v050_p1_3_gpf_poison_ranges_strict_trigger_addr_and_legacy_high16_shape() {
        // 1. Linux 5.6+ `trigger_gpf_addr` is poison (`LIST_POISON1`) -> MUST return None
        //    immediately and NEVER fall through to scan GPRs (even with corrupted-looking RAX or GOLDEN_RATIO_64).
        let modern_poison_with_gprs = "\
[ 800.0] general protection fault, probably for non-canonical address 0xdead000000000100: 0000 [#1] PREEMPT SMP NOPTI
[ 800.1] RIP: 0010:__list_del_entry_valid+0x28/0x60
[ 800.2] RSP: 0018:ffffc90001234e00 EFLAGS: 00010246
[ 800.3] RAX: 0000800012345678 RBX: 9e3779b97f4a7c15 RCX: ffef888123456780
";
        let rm = parse_software_faults("journal", modern_poison_with_gprs);
        assert_eq!(rm.len(), 1);
        assert!(!rm[0].suspected_hw_corruption);
        assert_eq!(rm[0].hw_corruption_reason, None);

        // 2. Expanded poison ranges (EL7 LIST_POISON1/2 + struct offsets + SLUB/0xcc fill) rejected.
        for poison in [
            "dead000000100100",
            "dead000000200200",
            "dead000000100148",
            "6b6b6b6b6b6b6b83",
            "5a5a5a5a5a5a5a72",
            "cccccccccccccc40",
        ] {
            let modern_log = format!(
                "[ 801.0] general protection fault, probably for non-canonical address 0x{poison}: 0000 [#1] SMP\n\
                 [ 801.1] RIP: 0010:core_fn+0x10/0x40\n\
                 [ 801.2] RAX: 0000800012345678\n"
            );
            let rp_modern = parse_software_faults("journal", &modern_log);
            assert_eq!(rp_modern.len(), 1);
            assert!(
                !rp_modern[0].suspected_hw_corruption,
                "modern GPF poison {poison} must NOT trigger SDC"
            );

            let legacy_log = format!(
                "[ 802.0] general protection fault: 0000 [#1] SMP\n\
                 [ 802.1] RIP: 0010:core_fn+0x10/0x40\n\
                 [ 802.2] RAX: {poison} RBX: ffff888123456700\n"
            );
            let rp_legacy = parse_software_faults("journal", &legacy_log);
            assert_eq!(rp_legacy.len(), 1);
            assert!(
                !rp_legacy[0].suspected_hw_corruption,
                "legacy GPF poison {poison} must NOT trigger SDC"
            );
        }

        // 3. Legacy GPF with arbitrary 64-bit hash (`GOLDEN_RATIO_64` 0x9e3779b97f4a7c15) -> rejected!
        let legacy_hash = "\
[ 803.0] general protection fault: 0000 [#1] SMP
[ 803.1] RIP: 0010:core_hash_fn+0x10/0x40
[ 803.2] RAX: 9e3779b97f4a7c15 RBX: ffff888123456700 RCX: 0000000000000001
";
        let rh = parse_software_faults("journal", legacy_hash);
        assert_eq!(rh.len(), 1);
        assert!(!rh[0].suspected_hw_corruption);
        assert_eq!(rh[0].hw_corruption_reason, None);

        // 4. Legacy GPF with plausible corrupted-pointer high-16 shape (`0x0000_8000_1234_5678`,
        //    1-bit flip `0xffef_...`, 2-bit flip `0xfefd_...`) -> accepted as SDC!
        for valid_corrupted in ["0000800012345678", "ffef888123456780", "fefd888123456780"] {
            let legacy_sdc = format!(
                "[ 804.0] general protection fault: 0000 [#1] SMP\n\
                 [ 804.1] RIP: 0010:__schedule+0x20/0x200\n\
                 [ 804.2] RAX: {valid_corrupted} RBX: ffff888123456700\n"
            );
            let rs = parse_software_faults("journal", &legacy_sdc);
            assert_eq!(rs.len(), 1);
            assert!(
                rs[0].suspected_hw_corruption,
                "legacy GPF corrupted ptr {valid_corrupted} must trigger SDC"
            );
            assert_eq!(
                rs[0].hw_corruption_reason.as_deref(),
                Some(SDC_REASON_NON_CANONICAL_GPF)
            );
        }
    }
}

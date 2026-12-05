//! Kernel software/driver fault parser (`soft lockup`, `hard lockup`, `RCU stall`,
//! `hung_task`, `BUG/Oops/GPF/Panic`, `OOM killer`, and `SysRq Resetting`).
//!
//! Pure-Rust, zero-regex line-level state machine for v0.4.0 fault attribution.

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
/// `RIP:` symbol / culprit module, `Modules linked in:`, or `CPU:/PID:/Comm:` metadata.
const LOOKAHEAD_LINES: usize = 25;

/// Maximum UTF-8 byte length of `SoftwareFaultRecord::raw_excerpt`.
const MAX_EXCERPT_BYTES: usize = 200;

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

/// Extract `(rip_symbol, culprit_module)` from a Linux kernel `RIP:` line.
///
/// Examples:
/// - `RIP: 0010:net_drv_irq_handler+0x24/0x80 [net_drv]`
/// - `[  420.111230] RIP: 0010:native_queued_spin_lock_slowpath+0x120/0x200`
fn parse_rip_line(line: &str) -> Option<(Option<String>, Option<String>)> {
    let rip_pos = line.find("RIP:")?;
    let after = line.get(rip_pos + 4..)?.trim();
    if after.is_empty() {
        return None;
    }

    let mut parts = after.split_whitespace();
    let first = parts.next()?;
    let sym_raw = if let Some((_seg, rest)) = first.split_once(':') {
        if !rest.is_empty() {
            rest
        } else {
            parts.next().unwrap_or("")
        }
    } else {
        first
    };

    let sym_clean = sym_raw
        .trim_end_matches(&[',', ';'][..])
        .trim_matches(|c| c == '<' || c == '>');
    let rip_symbol = (!sym_clean.is_empty()).then(|| sanitize_control_chars(sym_clean));

    // Look for trailing `[module_name]` after `RIP:`.
    let mut rip_module: Option<String> = None;
    let mut scan = after;
    while let Some(open) = scan.find('[') {
        let rest = &scan[open + 1..];
        let Some(close) = rest.find(']') else {
            break;
        };
        let cand = rest[..close].trim();
        if is_valid_module_name(cand) {
            rip_module = Some(sanitize_control_chars(cand));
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

/// Extract the first valid module name from a `Modules linked in:` line,
/// stripping kernel taint suffixes such as `(OE)`, `(T)`, `(POE)`.
fn parse_modules_linked_in_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find("modules linked in:")?;
    let after = line.get(pos + 18..)?.trim();
    for raw_tok in after.split_whitespace() {
        let base = raw_tok
            .split('(')
            .next()
            .unwrap_or("")
            .trim_end_matches(&[',', ';', ':'][..]);
        if is_valid_module_name(base) {
            return Some(sanitize_control_chars(base));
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

    for (idx, line) in clean_lines.iter().enumerate() {
        if records.len() >= MAX_SOFTWARE_FAULTS {
            break;
        }
        let Some(kind) = detect_fault_kind(&clean_lines, idx) else {
            continue;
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
        let mut linked_module: Option<String> = None;

        if kind.is_fatal_software_fault() {
            let lookahead_end = (idx + 1 + LOOKAHEAD_LINES).min(clean_lines.len());
            for j in (idx + 1)..lookahead_end {
                if let Some(next_kind) = detect_fault_kind(&clean_lines, j) {
                    let is_same_panic_tail = kind == SoftwareFaultKind::KernelOopsBug
                        && next_kind == SoftwareFaultKind::KernelOopsBug
                        && clean_lines[j]
                            .to_ascii_lowercase()
                            .contains("kernel panic - not syncing:");
                    if !is_same_panic_tail {
                        break;
                    }
                }
                let next_line = &clean_lines[j];
                if !rip_seen {
                    if let Some((sym, mod_opt)) = parse_rip_line(next_line) {
                        rip_seen = true;
                        rip_symbol = sym;
                        rip_module = mod_opt;
                    }
                }
                if linked_module.is_none() {
                    linked_module = parse_modules_linked_in_line(next_line);
                }
                let next_lower = next_line.to_ascii_lowercase();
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

        let culprit_module = rip_module.or(linked_module);
        let raw_excerpt = truncate_utf8_bytes(line, MAX_EXCERPT_BYTES);

        let dedup_key = (
            kind.as_str(),
            culprit_module.clone(),
            rip_symbol.clone(),
            cpu_id,
            task_comm.clone(),
        );
        if seen.insert(dedup_key) {
            records.push(SoftwareFaultRecord {
                kind,
                culprit_module,
                rip_symbol,
                cpu_id,
                task_comm,
                source: clean_source.clone(),
                raw_excerpt,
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
            ev.details = json!({
                "kind": rec.kind.as_str(),
                "culprit_module": rec.culprit_module,
                "rip_symbol": rec.rip_symbol,
                "cpu_id": rec.cpu_id,
                "task_comm": rec.task_comm,
                "source": rec.source,
                "raw_excerpt": rec.raw_excerpt,
            });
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
    fn parses_hard_lockup_falling_back_to_modules_linked_in_and_strips_taint() {
        let log = "\
[ 1001.000000] NMI watchdog: Watchdog detected hard LOCKUP on cpu 6
[ 1001.000010] Modules linked in: sim_nic(POE) nvme_core(T) ext4
[ 1001.000020] CPU: 6 PID: 88 Comm: kworker/6:1 Tainted: P           OE
[ 1001.000030] RIP: 0010:native_queued_spin_lock_slowpath+0x120/0x200
";
        let records = parse_software_faults("pstore", log);
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(r.kind, SoftwareFaultKind::HardLockup);
        assert_eq!(r.cpu_id, Some(6));
        assert_eq!(r.task_comm.as_deref(), Some("kworker/6:1"));
        assert_eq!(
            r.rip_symbol.as_deref(),
            Some("native_queued_spin_lock_slowpath+0x120/0x200")
        );
        assert_eq!(r.culprit_module.as_deref(), Some("sim_nic"));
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
        // All-digit `[12345]` rejected -> falls back to `Modules linked in:`
        assert_eq!(records[0].culprit_module.as_deref(), Some("storage_drv"));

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
}

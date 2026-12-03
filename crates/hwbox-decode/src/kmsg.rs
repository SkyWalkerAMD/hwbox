//! `/dev/kmsg`, `dmesg`, and `journald -b -1` hardware fault rule engine.

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Parsed record from Linux `/dev/kmsg` (`priority,seq,mono_us,flags;message`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsgRecord {
    pub priority: u8,
    pub seq: u64,
    pub mono_us: u64,
    pub flags: String,
    pub message: String,
}

/// Parse a single `/dev/kmsg` line (`"priority,seq,mono_us,flags;message"`).
///
/// Continuation/dictionary lines (starting with whitespace or missing `;`) return `None`.
pub fn parse_kmsg_line(line: &str) -> Option<KmsgRecord> {
    let trimmed_end = line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed_end.is_empty() || trimmed_end.starts_with(' ') || trimmed_end.starts_with('\t') {
        return None;
    }
    let (header, msg) = trimmed_end.split_once(';')?;
    let mut parts = header.split(',');
    let priority = parts.next()?.trim().parse::<u8>().ok()?;
    let seq = parts.next()?.trim().parse::<u64>().ok()?;
    let mono_us = parts.next()?.trim().parse::<u64>().ok()?;
    let flags_raw = parts.next()?.trim();
    if flags_raw.is_empty() {
        return None;
    }

    Some(KmsgRecord {
        priority,
        seq,
        mono_us,
        flags: sanitize_control_chars(flags_raw),
        message: sanitize_control_chars(msg),
    })
}

/// Classify a single kernel or journald log message into a `FaultEvent` if it matches a known
/// hardware fault, crash, thermal, or graceful-shutdown signature.
pub fn classify_kernel_log_line(
    source: &str,
    seq: u64,
    aligned_ts_s: Option<i64>,
    message: &str,
) -> Option<FaultEvent> {
    let clean_msg = sanitize_control_chars(message.trim());
    if clean_msg.is_empty() {
        return None;
    }
    let clean_src = sanitize_control_chars(source.trim());
    let src_slug = sanitize_id_segment(&clean_src);
    let lower = clean_msg.to_ascii_lowercase();

    // 1. Graceful OS shutdown / reboot chain
    if is_graceful_shutdown_line(&lower) {
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::OsShutdown,
            Severity::Info,
            "OS_JOURNAL_SHUTDOWN",
            &clean_msg,
            Vec::new(),
            Map::new(),
        ));
    }

    // 2. Kernel panic / oops / lockup / hung task / RCU stall / OOM / NMI
    if let Some((sev, code)) = classify_kernel_crash(&lower) {
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::KernelCrash,
            sev,
            code,
            &clean_msg,
            Vec::new(),
            Map::new(),
        ));
    }

    // 3. HWPoison / memory_failure
    if lower.contains("hwpoison")
        || lower.contains("memory_failure")
        || lower.contains("memory failure:")
        || lower.contains("uncorrected hardware memory error")
    {
        let mut extra = Map::new();
        if let Some(hex_addr) = extract_first_hex_0x(&clean_msg) {
            extra.insert("addr_or_pfn".into(), json!(hex_addr));
        }
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::MemoryEdac,
            Severity::Fatal,
            "KMSG_HWPOISON",
            &clean_msg,
            Vec::new(),
            extra,
        ));
    }

    // 4. EDAC lines (UE -> Fatal, CE -> Warning; skip benign EDAC driver banner lines)
    if lower.contains("edac ") || lower.starts_with("edac:") {
        let is_ue = has_word_token(&lower, "ue")
            || lower.contains("uncorrected")
            || lower.contains("uncorrectable");
        let is_ce = !is_ue && (has_word_token(&lower, "ce") || lower.contains("corrected"));
        if is_ue || is_ce {
            let (sev, code) = if is_ue {
                (Severity::Fatal, "KMSG_EDAC_UE")
            } else {
                (Severity::Warning, "KMSG_EDAC_CE")
            };
            let mut keys = Vec::new();
            let mut extra = Map::new();
            if let Some(loc) = extract_edac_dimm_locator(&clean_msg) {
                extra.insert("dimm_locator".into(), json!(loc));
                keys.push(CorrelationKey::DimmLocator(loc));
            }
            return Some(make_event(
                &src_slug,
                seq,
                aligned_ts_s,
                &clean_src,
                Subsystem::MemoryEdac,
                sev,
                code,
                &clean_msg,
                keys,
                extra,
            ));
        }
    }

    // 5. PCIe AER / DPC / Link Down
    if is_pcie_aer_or_link_line(&lower) {
        let bdfs = extract_pcie_bdfs(&clean_msg);
        let keys: Vec<CorrelationKey> = bdfs
            .iter()
            .map(|b| CorrelationKey::PcieBdf(b.clone()))
            .collect();
        let mut extra = Map::new();
        if let Some(first_bdf) = bdfs.first() {
            extra.insert("bdf".into(), json!(first_bdf));
        }
        let (sev, code) = if lower.contains("dpc:") || lower.contains("downstream port containment")
        {
            (Severity::Fatal, "KMSG_PCIE_DPC")
        } else if lower.contains("data link layer link active")
            || lower.contains("link down")
            || lower.contains("surprise down")
        {
            let s = if lower.contains("fatal") && !is_nonfatal_mention(&lower) {
                Severity::Fatal
            } else {
                Severity::Error
            };
            (s, "KMSG_PCIE_LINK_DOWN")
        } else if is_nonfatal_mention(&lower) {
            (Severity::Error, "KMSG_PCIE_AER_NONFATAL")
        } else if lower.contains("fatal") {
            (Severity::Fatal, "KMSG_PCIE_AER_FATAL")
        } else if lower.contains("uncorrected") || lower.contains("uncorrectable") {
            (Severity::Error, "KMSG_PCIE_AER_NONFATAL")
        } else if lower.contains("corrected") {
            (Severity::Warning, "KMSG_PCIE_AER_COR")
        } else {
            (Severity::Warning, "KMSG_PCIE_AER")
        };

        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::PcieAer,
            sev,
            code,
            &clean_msg,
            keys,
            extra,
        ));
    }

    // 6. GPU Xid (NVRM) & AMD GPU RAS / Reset
    if lower.contains("nvrm: xid") {
        let bdfs = extract_pcie_bdfs(&clean_msg);
        let keys: Vec<CorrelationKey> = bdfs
            .iter()
            .map(|b| CorrelationKey::PcieBdf(b.clone()))
            .collect();
        let mut extra = Map::new();
        let xid = extract_nvrm_xid(&clean_msg);
        if let Some(x) = xid {
            extra.insert("xid".into(), json!(x));
        }
        if let Some(first_bdf) = bdfs.first() {
            extra.insert("bdf".into(), json!(first_bdf));
        }
        let sev = match xid {
            Some(48 | 79 | 94 | 95) => Severity::Fatal,
            _ => Severity::Error,
        };
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::PcieAer,
            sev,
            "KMSG_GPU_XID",
            &clean_msg,
            keys,
            extra,
        ));
    }

    if lower.contains("amdgpu")
        && (has_word_token(&lower, "ras")
            || has_word_token(&lower, "ue")
            || lower.contains("uncorrectable")
            || lower.contains("gpu reset")
            || lower.contains("fatal")
            || (lower.contains("ring") && lower.contains("timeout")))
    {
        let bdfs = extract_pcie_bdfs(&clean_msg);
        let keys: Vec<CorrelationKey> = bdfs
            .iter()
            .map(|b| CorrelationKey::PcieBdf(b.clone()))
            .collect();
        let mut extra = Map::new();
        if let Some(first_bdf) = bdfs.first() {
            extra.insert("bdf".into(), json!(first_bdf));
        }
        let sev = if has_word_token(&lower, "ue")
            || lower.contains("uncorrectable")
            || lower.contains("fatal")
        {
            Severity::Fatal
        } else {
            Severity::Error
        };
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::PcieAer,
            sev,
            "KMSG_AMDGPU_RAS",
            &clean_msg,
            keys,
            extra,
        ));
    }

    // 7. PROCHOT / Thermal Throttle (must precede MCE because Linux prints "mce: CPU0: Package temperature above threshold")
    if lower.contains("package temperature above threshold")
        || lower.contains("core temperature above threshold")
        || lower.contains("thermal throttle")
        || lower.contains("prochot")
        || lower.contains("cpu clock throttled")
    {
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::ThermalPower,
            Severity::Warning,
            "KMSG_THERMAL_THROTTLE",
            &clean_msg,
            Vec::new(),
            Map::new(),
        ));
    }

    // 8. MCE / MCA / Hardware Error
    if lower.contains("mce:")
        || lower.contains("machine check events logged")
        || lower.contains("machine check exception")
        || lower.contains("machine check:")
        || lower.contains("hardware error")
    {
        let mut extra = Map::new();
        let mut keys = Vec::new();

        let bank = extract_u64_after_keyword(&clean_msg, "bank");
        let cpu = extract_u64_after_keyword(&clean_msg, "cpu");
        let socket = extract_u64_after_keyword(&clean_msg, "socket");
        let status_hex = extract_mce_status(&clean_msg);
        let addr_hex = extract_hex_after_keyword(&clean_msg, "addr");
        let misc_hex = extract_hex_after_keyword(&clean_msg, "misc");

        if let Some(b) = bank {
            extra.insert("bank".into(), json!(b));
        }
        if let Some(c) = cpu {
            extra.insert("cpu".into(), json!(c));
        }
        if let Some(s) = socket {
            extra.insert("socket".into(), json!(s));
            if let Ok(s32) = u32::try_from(s) {
                keys.push(CorrelationKey::CpuSocket(s32));
            }
        }
        let status_val = status_hex
            .as_deref()
            .and_then(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).ok());
        if let Some(ref st) = status_hex {
            extra.insert("status".into(), json!(st));
        }
        if let Some(ref a) = addr_hex {
            extra.insert("addr".into(), json!(a));
        }
        if let Some(ref m) = misc_hex {
            extra.insert("misc".into(), json!(m));
        }

        // IA32_MCi_STATUS: bit 63 VAL, bit 61 UC, bit 57 PCC
        let status_fatal = status_val
            .map(|v| (v & (1u64 << 63)) != 0 && (v & (1u64 << 61)) != 0 && (v & (1u64 << 57)) != 0)
            .unwrap_or(false);

        let is_uncorrected = lower.contains("uncorrected") || lower.contains("uncorrectable");
        let is_fatal = status_fatal
            || lower.contains("fatal")
            || is_uncorrected
            || lower.contains("processor context corrupt")
            || has_word_token(&lower, "pcc")
            || lower.contains("machine check exception")
            || lower.contains("action required");
        let is_corrected = !is_fatal && !is_uncorrected && lower.contains("corrected");

        let (sev, code) = if is_fatal {
            (Severity::Fatal, "KMSG_MCE_FATAL")
        } else if is_corrected {
            (Severity::Warning, "KMSG_MCE_CORRECTED")
        } else {
            (Severity::Error, "KMSG_MCE_ERROR")
        };

        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::CpuMca,
            sev,
            code,
            &clean_msg,
            keys,
            extra,
        ));
    }

    // 9. NVMe I/O / controller errors
    if lower.contains("nvme")
        && (lower.contains("error")
            || lower.contains("i/o")
            || lower.contains("timeout")
            || lower.contains("resetting")
            || lower.contains("controller is down")
            || lower.contains("failed")
            || lower.contains("abort")
            || lower.contains("critical")
            || lower.contains("read-only"))
    {
        let bdfs = extract_pcie_bdfs(&clean_msg);
        let keys: Vec<CorrelationKey> = bdfs
            .iter()
            .map(|b| CorrelationKey::PcieBdf(b.clone()))
            .collect();
        let mut extra = Map::new();
        if let Some(first_bdf) = bdfs.first() {
            extra.insert("bdf".into(), json!(first_bdf));
        }
        let sev = if lower.contains("controller is down") || lower.contains("fatal") {
            Severity::Fatal
        } else {
            Severity::Error
        };
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::StorageNvme,
            sev,
            "KMSG_NVME_ERROR",
            &clean_msg,
            keys,
            extra,
        ));
    }

    // 10. Block / SCSI / ATA / EXT4 / XFS errors
    if lower.contains("ext4-fs error")
        || (lower.contains("xfs (")
            && (lower.contains("error")
                || lower.contains("corruption")
                || lower.contains("shutdown")
                || lower.contains("i/o")
                || lower.contains("metadata")))
    {
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::StorageBlock,
            Severity::Error,
            "KMSG_FS_ERROR",
            &clean_msg,
            Vec::new(),
            Map::new(),
        ));
    }

    if lower.contains("blk_update_request: i/o error")
        || lower.contains("i/o error, dev ")
        || ((lower.contains("sd ") || lower.contains("scsi"))
            && (lower.contains("i/o error")
                || lower.contains("medium error")
                || lower.contains("hardware error")
                || lower.contains("unrecovered read")))
        || (lower.contains("ata")
            && (lower.contains("serror")
                || lower.contains("failed command")
                || lower.contains("i/o error")
                || lower.contains("bus reset")))
    {
        return Some(make_event(
            &src_slug,
            seq,
            aligned_ts_s,
            &clean_src,
            Subsystem::StorageBlock,
            Severity::Error,
            "KMSG_BLOCK_IO_ERROR",
            &clean_msg,
            Vec::new(),
            Map::new(),
        ));
    }

    None
}

/// Parse multi-line kernel logs (`/dev/kmsg`, `journalctl -o short-unix`, `dmesg`, or plain text)
/// into classified `FaultEvent`s.
pub fn parse_kernel_logs(source: &str, text: &str, boot_time_s: Option<i64>) -> Vec<FaultEvent> {
    let mut events = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let fallback_seq = (idx as u64).saturating_add(1);

        if let Some(rec) = parse_kmsg_line(line) {
            let aligned_ts =
                boot_time_s.map(|bt| bt.saturating_add((rec.mono_us / 1_000_000) as i64));
            if let Some(mut ev) =
                classify_kernel_log_line(source, rec.seq, aligned_ts, &rec.message)
            {
                ev.timestamp_ns = i64::try_from(rec.mono_us.saturating_mul(1_000)).ok();
                if let Some(obj) = ev.details.as_object_mut() {
                    obj.insert("priority".into(), json!(rec.priority));
                    obj.insert("mono_us".into(), json!(rec.mono_us));
                }
                events.push(ev);
            }
            continue;
        }

        if let Some((unix_s, unix_ns, msg)) = parse_journal_short_unix_line(line) {
            if let Some(mut ev) = classify_kernel_log_line(source, fallback_seq, Some(unix_s), msg)
            {
                ev.timestamp_ns = unix_ns;
                events.push(ev);
            }
            continue;
        }

        if let Some((unix_s, unix_ns, msg)) = parse_journal_iso_line(line) {
            if let Some(mut ev) = classify_kernel_log_line(source, fallback_seq, Some(unix_s), msg)
            {
                ev.timestamp_ns = unix_ns;
                events.push(ev);
            }
            continue;
        }

        if let Some((mono_us, msg)) = parse_dmesg_bracket_line(line) {
            let aligned_ts = boot_time_s.map(|bt| bt.saturating_add((mono_us / 1_000_000) as i64));
            if let Some(mut ev) = classify_kernel_log_line(source, fallback_seq, aligned_ts, msg) {
                ev.timestamp_ns = i64::try_from(mono_us.saturating_mul(1_000)).ok();
                events.push(ev);
            }
            continue;
        }

        if let Some(ev) = classify_kernel_log_line(source, fallback_seq, boot_time_s, line) {
            events.push(ev);
        }
    }
    events
}

#[allow(clippy::too_many_arguments)]
fn make_event(
    src_slug: &str,
    seq: u64,
    aligned_ts_s: Option<i64>,
    source: &str,
    subsystem: Subsystem,
    severity: Severity,
    code: &str,
    message: &str,
    correlation_keys: Vec<CorrelationKey>,
    mut extra: Map<String, Value>,
) -> FaultEvent {
    let mut ev = FaultEvent::new(
        format!("{src_slug}-{seq}"),
        subsystem,
        severity,
        code,
        message,
    );
    ev.aligned_ts_s = aligned_ts_s;
    ev.correlation_keys = correlation_keys;
    extra.insert("source".into(), json!(source));
    extra.insert("seq".into(), json!(seq));
    extra.insert("message".into(), json!(message));
    ev.details = Value::Object(extra);
    ev
}

/// Scan journal log lines in reverse and return the Unix epoch seconds of the latest
/// `short-unix` (`1700000123.456 ...`) or ISO-8601 (`2026-12-03T08:15:30Z ...`) timestamp.
pub fn extract_last_journal_timestamp_s(text: &str) -> Option<i64> {
    for raw_line in text.lines().rev() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let first_tok = trimmed.split_whitespace().next()?;
        if let Some(sec) = parse_short_unix_token(first_tok).map(|(s, _)| s) {
            return Some(sec);
        }
        if let Some(sec) = parse_iso8601_token(first_tok).map(|(s, _)| s) {
            return Some(sec);
        }
    }
    None
}

fn has_non_pid1_systemd_prefix(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = "systemd[";
    let mut start = 0usize;
    while let Some(rel) = lower.get(start..).and_then(|s| s.find(needle)) {
        let idx = start + rel;
        let preceded_by_ident = idx > 0
            && (bytes[idx - 1].is_ascii_alphanumeric()
                || bytes[idx - 1] == b'-'
                || bytes[idx - 1] == b'_');
        let after_bracket = idx + needle.len();
        if !preceded_by_ident {
            if let Some(rest) = lower.get(after_bracket..) {
                if let Some(close) = rest.find(']') {
                    if let Some(pid_str) = rest.get(..close) {
                        if !pid_str.is_empty()
                            && pid_str.bytes().all(|b| b.is_ascii_digit())
                            && pid_str != "1"
                        {
                            return true;
                        }
                    }
                }
            }
        }
        start = after_bracket;
    }
    false
}

fn has_pid1_systemd_prefix(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for needle in ["systemd[1]:", "systemd-shutdown[1]:"] {
        let mut start = 0usize;
        while let Some(rel) = lower.get(start..).and_then(|s| s.find(needle)) {
            let idx = start + rel;
            let preceded_by_ident = idx > 0
                && (bytes[idx - 1].is_ascii_alphanumeric()
                    || bytes[idx - 1] == b'-'
                    || bytes[idx - 1] == b'_');
            if !preceded_by_ident {
                return true;
            }
            start = idx + needle.len();
        }
    }
    false
}

fn is_user_session_shutdown_line(lower: &str) -> bool {
    if has_non_pid1_systemd_prefix(lower) {
        return true;
    }
    // Reject systemd user session service shutdown messages such as `user@1000.service`.
    if let Some(pos) = lower.find("user@") {
        if let Some(after) = lower.get(pos + 5..) {
            let uid_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
            if uid_len > 0
                && after
                    .get(uid_len..)
                    .is_some_and(|r| r.starts_with(".service"))
            {
                return true;
            }
        }
    }
    false
}

fn is_graceful_shutdown_line(lower: &str) -> bool {
    if is_user_session_shutdown_line(lower) {
        return false;
    }

    if lower.contains("systemd-shutdownd")
        || lower.contains("systemd-shutdown[1]")
        || lower.contains("reached target shutdown")
        || lower.contains("reached target power-off")
        || lower.contains("reboot: power down")
        || lower.contains("reboot: restarting system")
    {
        return true;
    }

    // System-level PID 1 systemd shutdown transitions ("Shutting down.", "Powering off.", "Rebooting.")
    if has_pid1_systemd_prefix(lower)
        && (lower.contains("shutting down")
            || lower.contains("powering off")
            || lower.contains("rebooting"))
    {
        return true;
    }

    false
}

fn classify_kernel_crash(lower: &str) -> Option<(Severity, &'static str)> {
    if lower.contains("kernel panic") {
        return Some((Severity::Fatal, "KERNEL_PANIC"));
    }
    if lower.contains("hard lockup") || lower.contains("watchdog detected hard lockup") {
        return Some((Severity::Fatal, "KMSG_HARD_LOCKUP"));
    }
    if lower.contains("soft lockup") {
        return Some((Severity::Error, "KMSG_SOFT_LOCKUP"));
    }
    if lower.contains("uhhuh. nmi received")
        || lower.contains("nmi watchdog:")
        || lower.contains("dazed and confused")
        || lower.contains("pci parity error")
    {
        return Some((Severity::Fatal, "KMSG_NMI"));
    }
    if lower.contains("oops:") || lower.contains("bug: ") {
        return Some((Severity::Error, "KERNEL_OOPS"));
    }
    if lower.contains("rcu_sched self-detected stall")
        || lower.contains("rcu_preempt self-detected stall")
        || (lower.contains("rcu:") && lower.contains("stall"))
    {
        return Some((Severity::Error, "KMSG_RCU_STALL"));
    }
    if lower.contains("out of memory: killed process")
        || lower.contains("invoked oom-killer")
        || lower.contains("oom-killer")
    {
        return Some((Severity::Error, "KMSG_OOM_KILLER"));
    }
    if lower.contains("blocked for more than") || lower.contains("hung_task") {
        return Some((Severity::Warning, "KMSG_HUNG_TASK"));
    }
    None
}

fn is_pcie_aer_or_link_line(lower: &str) -> bool {
    if lower.contains("aer:")
        || lower.contains("dpc:")
        || lower.contains("data link layer link active")
        || lower.contains("downstream port containment")
    {
        return true;
    }
    if lower.contains("pcieport")
        && (lower.contains("error")
            || lower.contains("aer")
            || lower.contains("dpc")
            || lower.contains("link down")
            || lower.contains("surprise")
            || lower.contains("fatal")
            || lower.contains("uncorrected")
            || lower.contains("corrected")
            || lower.contains("timeout")
            || lower.contains("bad tlp")
            || lower.contains("bad dllp"))
    {
        return true;
    }
    false
}

fn is_nonfatal_mention(lower: &str) -> bool {
    lower.contains("non-fatal") || lower.contains("nonfatal")
}

fn has_word_token(lower: &str, target: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == target)
}

/// Extract normalized `dddd:bb:dd.f` PCIe BDF addresses from a log message.
pub fn extract_pcie_bdfs(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut bdfs = Vec::new();
    let mut i = 0;

    while i + 12 <= bytes.len() {
        // Match full 12-char DDDD:BB:DD.F
        if is_hex4(bytes, i)
            && bytes[i + 4] == b':'
            && is_hex2(bytes, i + 5)
            && bytes[i + 7] == b':'
            && is_hex2(bytes, i + 8)
            && bytes[i + 10] == b'.'
            && bytes[i + 11].is_ascii_hexdigit()
        {
            let boundary_before = i == 0 || !bytes[i - 1].is_ascii_hexdigit();
            let boundary_after = i + 12 == bytes.len() || !bytes[i + 12].is_ascii_hexdigit();
            if boundary_before && boundary_after {
                if let Ok(s) = std::str::from_utf8(&bytes[i..i + 12]) {
                    let norm = s.to_ascii_lowercase();
                    if !bdfs.contains(&norm) {
                        bdfs.push(norm);
                    }
                    i += 12;
                    continue;
                }
            }
        }
        i += 1;
    }

    // Also handle NVRM style "PCI:0000:3b:00" (10 chars without function suffix) -> assume ".0"
    let mut j = 0;
    while j + 14 <= bytes.len() {
        if (bytes[j..j + 4].eq_ignore_ascii_case(b"PCI:"))
            && is_hex4(bytes, j + 4)
            && bytes[j + 8] == b':'
            && is_hex2(bytes, j + 9)
            && bytes[j + 11] == b':'
            && is_hex2(bytes, j + 12)
        {
            let after = j + 14;
            let has_dot_fn = after + 1 < bytes.len()
                && bytes[after] == b'.'
                && bytes[after + 1].is_ascii_hexdigit();
            if !has_dot_fn {
                if let Ok(base) = std::str::from_utf8(&bytes[j + 4..j + 14]) {
                    let norm = format!("{}.0", base.to_ascii_lowercase());
                    if !bdfs.contains(&norm) {
                        bdfs.push(norm);
                    }
                    j += 14;
                    continue;
                }
            }
        }
        j += 1;
    }

    bdfs
}

fn is_hex2(bytes: &[u8], off: usize) -> bool {
    off + 2 <= bytes.len() && bytes[off].is_ascii_hexdigit() && bytes[off + 1].is_ascii_hexdigit()
}

fn is_hex4(bytes: &[u8], off: usize) -> bool {
    is_hex2(bytes, off) && is_hex2(bytes, off + 2)
}

fn extract_nvrm_xid(msg: &str) -> Option<u32> {
    let lower = msg.to_ascii_lowercase();
    let idx = lower.find("xid")?;
    let after = &msg[idx + 3..];
    // Handle patterns like "Xid (PCI:0000:3b:00): 79," or "Xid: 48"
    let tail = if let Some(colon) = after.find(':') {
        // If there is "(PCI:...):" skip past closing ')' first
        if let Some(close_paren) = after.find(')') {
            let after_paren = &after[close_paren + 1..];
            after_paren
                .split_once(':')
                .map(|(_, r)| r)
                .unwrap_or(after_paren)
        } else {
            &after[colon + 1..]
        }
    } else {
        after
    };
    let token = tail
        .trim_start()
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())?;
    token.parse::<u32>().ok()
}

fn extract_u64_after_keyword(msg: &str, keyword: &str) -> Option<u64> {
    let tokens: Vec<&str> = msg
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']'))
        .filter(|t| !t.is_empty())
        .collect();
    for pair in tokens.windows(2) {
        let k = pair[0].trim_end_matches(':').to_ascii_lowercase();
        if k == keyword {
            let val_str = pair[1].trim_end_matches(':');
            if let Ok(v) = val_str.parse::<u64>() {
                return Some(v);
            }
        }
    }
    None
}

fn extract_hex_after_keyword(msg: &str, keyword: &str) -> Option<String> {
    let tokens: Vec<&str> = msg
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']'))
        .filter(|t| !t.is_empty())
        .collect();
    for pair in tokens.windows(2) {
        let k = pair[0].trim_end_matches(':').to_ascii_lowercase();
        if k == keyword {
            let raw = pair[1].trim_end_matches(':');
            let stripped = raw
                .strip_prefix("0x")
                .or_else(|| raw.strip_prefix("0X"))
                .unwrap_or(raw);
            if !stripped.is_empty()
                && stripped.len() <= 16
                && stripped.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Some(format!("0x{}", stripped.to_ascii_lowercase()));
            }
        }
    }
    None
}

fn extract_mce_status(msg: &str) -> Option<String> {
    if let Some(st) = extract_hex_after_keyword(msg, "status") {
        return Some(st);
    }
    // Also support Linux MCE format: "Bank 5: be00000000800400"
    let tokens: Vec<&str> = msg
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']'))
        .filter(|t| !t.is_empty())
        .collect();
    for triple in tokens.windows(3) {
        if triple[0].eq_ignore_ascii_case("bank") && triple[1].ends_with(':') {
            let bank_num = triple[1].trim_end_matches(':');
            if bank_num.bytes().all(|b| b.is_ascii_digit()) {
                let raw = triple[2].trim_end_matches(':');
                let stripped = raw
                    .strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .unwrap_or(raw);
                if stripped.len() >= 8
                    && stripped.len() <= 16
                    && stripped.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Some(format!("0x{}", stripped.to_ascii_lowercase()));
                }
            }
        }
    }
    None
}

fn extract_first_hex_0x(msg: &str) -> Option<String> {
    for tok in msg.split(|c: char| c.is_whitespace() || matches!(c, ':' | ',' | ';' | '(' | ')')) {
        if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(format!("0x{}", hex.to_ascii_lowercase()));
            }
        }
    }
    None
}

fn extract_edac_dimm_locator(msg: &str) -> Option<String> {
    let lower = msg.to_ascii_lowercase();
    let idx = lower.find(" on ")?;
    let after = msg[idx + 4..].trim_start();
    let tok = after
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';'))
        .next()?
        .trim();
    if tok.is_empty() {
        None
    } else {
        Some(sanitize_control_chars(tok))
    }
}

fn parse_short_unix_token(ts_tok: &str) -> Option<(i64, Option<i64>)> {
    let (sec_s, frac_s) = ts_tok.split_once('.')?;
    if sec_s.len() < 9
        || !sec_s.bytes().all(|b| b.is_ascii_digit())
        || frac_s.is_empty()
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let sec = sec_s.parse::<i64>().ok()?;
    let mut padded = frac_s.get(..6).unwrap_or(frac_s).to_string();
    while padded.len() < 6 {
        padded.push('0');
    }
    let usec = padded.parse::<i64>().ok().unwrap_or(0);
    let ns = sec
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(usec.saturating_mul(1_000)));
    Some((sec, ns))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_iso8601_token(token: &str) -> Option<(i64, Option<i64>)> {
    let b = token.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = token.get(0..4)?.parse().ok()?;
    let month: u32 = token.get(5..7)?.parse().ok()?;
    let day: u32 = token.get(8..10)?.parse().ok()?;
    let hour: i64 = token.get(11..13)?.parse().ok()?;
    let min: i64 = token.get(14..16)?.parse().ok()?;
    let sec: i64 = token.get(17..19)?.parse().ok()?;
    if !(1970..=2100).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let mut rest = token.get(19..).unwrap_or("");
    let mut subsec_ns: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if digits_len == 0 {
            return None;
        }
        let frac = after_dot.get(..digits_len)?;
        let mut padded = frac.get(..9).unwrap_or(frac).to_string();
        while padded.len() < 9 {
            padded.push('0');
        }
        subsec_ns = padded.parse::<i64>().ok().unwrap_or(0);
        rest = after_dot.get(digits_len..).unwrap_or("");
    }

    let mut tz_offset_s: i64 = 0;
    if !rest.is_empty() && !rest.starts_with('Z') && !rest.starts_with('z') {
        let sign = match rest.as_bytes().first() {
            Some(b'+') => 1i64,
            Some(b'-') => -1i64,
            _ => return None,
        };
        let tz = rest.get(1..).unwrap_or("");
        let (hh_str, mm_str) = if tz.len() >= 5 && tz.as_bytes().get(2) == Some(&b':') {
            (tz.get(0..2)?, tz.get(3..5)?)
        } else if tz.len() >= 4 {
            (tz.get(0..2)?, tz.get(2..4)?)
        } else {
            return None;
        };
        let tz_h: i64 = hh_str.parse().ok()?;
        let tz_m: i64 = mm_str.parse().ok()?;
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return None;
        }
        tz_offset_s = sign * (tz_h * 3600 + tz_m * 60);
    }

    let days = days_from_civil(year, month, day);
    let epoch = days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_s;
    let ns = epoch
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(subsec_ns));
    Some((epoch, ns))
}

fn parse_journal_short_unix_line(line: &str) -> Option<(i64, Option<i64>, &str)> {
    let trimmed = line.trim_start();
    let (ts_tok, rest) = trimmed.split_once(' ')?;
    let (sec, ns) = parse_short_unix_token(ts_tok)?;
    // Strip hostname + unit prefix if present: "<host> <unit>: <msg>"
    let after_host = rest
        .trim_start()
        .split_once(' ')
        .map(|(_, r)| r)
        .unwrap_or(rest);
    Some((sec, ns, after_host))
}

fn parse_journal_iso_line(line: &str) -> Option<(i64, Option<i64>, &str)> {
    let trimmed = line.trim_start();
    let (ts_tok, rest) = trimmed.split_once(' ')?;
    let (sec, ns) = parse_iso8601_token(ts_tok)?;
    let after_host = rest
        .trim_start()
        .split_once(' ')
        .map(|(_, r)| r)
        .unwrap_or(rest);
    Some((sec, ns, after_host))
}

fn parse_dmesg_bracket_line(line: &str) -> Option<(u64, &str)> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix('[')?;
    let (ts_str, msg) = rest.split_once(']')?;
    let ts_clean = ts_str.trim();
    let (sec_s, frac_s) = ts_clean.split_once('.')?;
    if sec_s.is_empty()
        || !sec_s.bytes().all(|b| b.is_ascii_digit())
        || frac_s.is_empty()
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let sec = sec_s.parse::<u64>().ok()?;
    let mut padded = frac_s.to_string();
    while padded.len() < 6 {
        padded.push('0');
    }
    let usec = padded[..6].parse::<u64>().ok()?;
    let mono_us = sec.saturating_mul(1_000_000).saturating_add(usec);
    Some((mono_us, msg.trim_start()))
}

fn sanitize_id_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "kmsg".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kmsg_line_valid_and_continuation() {
        let rec = parse_kmsg_line("3,1042,123456789,-;mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 5: be00000000800400\n")
            .expect("valid kmsg line");
        assert_eq!(rec.priority, 3);
        assert_eq!(rec.seq, 1042);
        assert_eq!(rec.mono_us, 123_456_789);
        assert_eq!(rec.flags, "-");
        assert!(rec.message.starts_with("mce:"));

        // Continuation line returns None.
        assert!(parse_kmsg_line(" SUBSYSTEM=pci").is_none());
        assert!(parse_kmsg_line("malformed without semicolon").is_none());
    }

    #[test]
    fn classify_mce_extracts_bank_status_addr_misc_cpu() {
        let ev = classify_kernel_log_line(
            "kmsg",
            10,
            Some(1_700_000_100),
            "mce: [Hardware Error]: CPU 4: Machine Check: 0 Bank 5: be00000000800400 ADDR 12345678 MISC 90abcdef",
        )
        .expect("mce event");
        assert_eq!(ev.subsystem, Subsystem::CpuMca);
        assert_eq!(ev.severity, Severity::Fatal);
        assert_eq!(ev.code, "KMSG_MCE_FATAL");
        assert_eq!(ev.details["cpu"], 4);
        assert_eq!(ev.details["bank"], 5);
        assert_eq!(ev.details["status"], "0xbe00000000800400");
        assert_eq!(ev.details["addr"], "0x12345678");
        assert_eq!(ev.details["misc"], "0x90abcdef");
    }

    #[test]
    fn classify_pcie_aer_distinguishes_fatal_and_nonfatal_and_extracts_bdf() {
        let nf = classify_kernel_log_line(
            "kmsg",
            1,
            None,
            "pcieport 0000:3a:00.0: AER: Uncorrected (Non-Fatal) error received: 0000:3b:00.0",
        )
        .expect("non-fatal aer");
        assert_eq!(nf.subsystem, Subsystem::PcieAer);
        assert_eq!(nf.severity, Severity::Error);
        assert_eq!(nf.code, "KMSG_PCIE_AER_NONFATAL");
        assert!(nf
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:3a:00.0".to_string())));
        assert!(nf
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:3b:00.0".to_string())));

        let fatal = classify_kernel_log_line(
            "kmsg",
            2,
            None,
            "pcieport 0000:3a:00.0: DPC: containment event, status:0x1f01 source:0x3b00",
        )
        .expect("dpc fatal");
        assert_eq!(fatal.severity, Severity::Fatal);
        assert_eq!(fatal.code, "KMSG_PCIE_DPC");
    }

    #[test]
    fn classify_edac_hwpoison_nvme_block_crash_thermal_gpu_shutdown() {
        let edac_ue = classify_kernel_log_line(
            "kmsg",
            1,
            None,
            "EDAC MC0: 1 UE memory read error on DIMM_A1 (channel:0 slot:0)",
        )
        .unwrap();
        assert_eq!(edac_ue.subsystem, Subsystem::MemoryEdac);
        assert_eq!(edac_ue.severity, Severity::Fatal);
        assert!(edac_ue
            .correlation_keys
            .contains(&CorrelationKey::DimmLocator("DIMM_A1".to_string())));

        // Benign EDAC banner ignored
        assert!(classify_kernel_log_line("kmsg", 2, None, "EDAC MC: Ver: 3.0.0").is_none());

        let hwpoison = classify_kernel_log_line(
            "kmsg",
            3,
            None,
            "Memory failure: 0x1a2b3c: recovery action for dirty LRU page: Recovered",
        )
        .unwrap();
        assert_eq!(hwpoison.code, "KMSG_HWPOISON");
        assert_eq!(hwpoison.severity, Severity::Fatal);

        let nvme = classify_kernel_log_line(
            "kmsg",
            4,
            None,
            "nvme 0000:01:00.0: I/O 42 QID 3 timeout, resetting controller",
        )
        .unwrap();
        assert_eq!(nvme.subsystem, Subsystem::StorageNvme);
        assert!(nvme
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:01:00.0".to_string())));

        let block = classify_kernel_log_line(
            "kmsg",
            5,
            None,
            "blk_update_request: I/O error, dev sda, sector 4096 op 0x0:(READ)",
        )
        .unwrap();
        assert_eq!(block.subsystem, Subsystem::StorageBlock);

        let lockup = classify_kernel_log_line(
            "kmsg",
            6,
            None,
            "watchdog: BUG: soft lockup - CPU#12 stuck for 23s!",
        )
        .unwrap();
        assert_eq!(lockup.subsystem, Subsystem::KernelCrash);
        assert_eq!(lockup.code, "KMSG_SOFT_LOCKUP");

        let thermal = classify_kernel_log_line(
            "kmsg",
            7,
            None,
            "mce: CPU0: Package temperature above threshold, cpu clock throttled",
        )
        .unwrap();
        assert_eq!(thermal.subsystem, Subsystem::ThermalPower);
        assert_eq!(thermal.code, "KMSG_THERMAL_THROTTLE");

        let thermal2 = classify_kernel_log_line(
            "kmsg",
            8,
            None,
            "CPU0: Package temperature above threshold, cpu clock throttled",
        )
        .unwrap();
        assert_eq!(thermal2.subsystem, Subsystem::ThermalPower);
        assert_eq!(thermal2.code, "KMSG_THERMAL_THROTTLE");

        let xid = classify_kernel_log_line(
            "kmsg",
            9,
            None,
            "NVRM: Xid (PCI:0000:3b:00): 79, pid='<unknown>', GPU has fallen off the bus.",
        )
        .unwrap();
        assert_eq!(xid.subsystem, Subsystem::PcieAer);
        assert_eq!(xid.severity, Severity::Fatal);
        assert_eq!(xid.details["xid"], 79);
        assert!(xid
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:3b:00.0".to_string())));

        let amd = classify_kernel_log_line(
            "kmsg",
            10,
            None,
            "amdgpu 0000:81:00.0: amdgpu: RAS uncorrectable hardware error detected",
        )
        .unwrap();
        assert_eq!(amd.subsystem, Subsystem::PcieAer);
        assert_eq!(amd.severity, Severity::Fatal);

        let shutdown = classify_kernel_log_line(
            "journald",
            11,
            Some(1_700_000_500),
            "systemd[1]: Reached target Shutdown.",
        )
        .unwrap();
        assert_eq!(shutdown.subsystem, Subsystem::OsShutdown);
        assert_eq!(shutdown.code, "OS_JOURNAL_SHUTDOWN");
        assert_eq!(shutdown.severity, Severity::Info);
    }

    #[test]
    fn parse_kernel_logs_handles_kmsg_and_journald_short_unix() {
        let log_text = "\
6,1,5000000,-;Booting Linux on node-sim-01
3,2,10000000,-;EDAC MC0: 1 UE memory read error on DIMM_A1
1700000250.123456 node-sim-01 systemd[1]: Reached target Power-Off.
";
        let events = parse_kernel_logs("kmsg", log_text, Some(1_700_000_000));
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].code, "KMSG_EDAC_UE");
        assert_eq!(events[0].aligned_ts_s, Some(1_700_000_010));
        assert_eq!(events[1].code, "OS_JOURNAL_SHUTDOWN");
        assert_eq!(events[1].aligned_ts_s, Some(1_700_000_250));
    }

    #[test]
    fn rejects_non_pid1_systemd_user_session_shutdown_and_extracts_last_journal_ts() {
        // Non-PID-1 systemd user instance shutdown messages MUST NEVER emit OS_JOURNAL_SHUTDOWN.
        for non_pid1 in [
            "systemd[3444]: Reached target Shutdown.",
            "systemd[3444]: Reached target Power-Off.",
            "systemd[1000]: Shutting down.",
            "systemd[2048]: Powering off.",
            "systemd[999]: Rebooting.",
            "systemd[1]: user@1000.service: Reached target Shutdown.",
        ] {
            assert!(
                classify_kernel_log_line("journald", 1, Some(1_700_000_100), non_pid1).is_none(),
                "expected None for user-session shutdown line: {non_pid1}"
            );
        }

        // PID 1 and kernel reboot lines MUST still emit OS_JOURNAL_SHUTDOWN.
        for system_line in [
            "systemd[1]: Reached target Shutdown.",
            "systemd[1]: Reached target Power-Off.",
            "systemd[1]: Shutting down.",
            "systemd-shutdown[1]: Syncing filesystems and block devices.",
            "systemd-shutdownd: Shutting down.",
            "kernel: reboot: Power down",
            "kernel: reboot: Restarting system",
            "Reached target Shutdown.",
        ] {
            let ev = classify_kernel_log_line("journald", 2, Some(1_700_000_200), system_line)
                .unwrap_or_else(|| panic!("expected OS_JOURNAL_SHUTDOWN for {system_line}"));
            assert_eq!(ev.code, "OS_JOURNAL_SHUTDOWN");
            assert_eq!(ev.subsystem, Subsystem::OsShutdown);
        }

        // extract_last_journal_timestamp_s handles short-unix and ISO-8601 in reverse.
        let short_unix_log = "\
1700000100.100000 node-sim-amd systemd[3444]: Reached target Shutdown.\n\
1700000900.500000 node-sim-amd kernel: normal activity\n\
unparseable trailer line\n";
        assert_eq!(
            extract_last_journal_timestamp_s(short_unix_log),
            Some(1_700_000_900)
        );
        // parse_kernel_logs emits 0 events from that log (user session shutdown filtered out).
        assert!(parse_kernel_logs("journald", short_unix_log, None).is_empty());

        let iso_log = "\
2026-12-03T08:00:00Z node-sim-amd kernel: start\n\
2026-12-03T17:10:00+09:00 node-sim-amd systemd[1]: Reached target Power-Off.\n";
        assert_eq!(
            extract_last_journal_timestamp_s(iso_log),
            Some(1_796_285_400)
        );
        let iso_evs = parse_kernel_logs("journald", iso_log, None);
        assert_eq!(iso_evs.len(), 1);
        assert_eq!(iso_evs[0].code, "OS_JOURNAL_SHUTDOWN");
        assert_eq!(iso_evs[0].aligned_ts_s, Some(1_796_285_400));
    }
}

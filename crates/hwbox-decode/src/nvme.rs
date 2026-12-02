//! NVMe Identify ELPE, SMART/Health Log (512B), Error Information Log (64B slots),
//! and Linux block `ioerr_cnt` hex counter decoders.

use std::collections::BTreeMap;

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::cursor::{ByteCursor, DecodeError};

/// Minimum length of Identify Controller data required to read ELPE at byte offset 262.
pub const NVME_IDENTIFY_ELPE_MIN_LEN: usize = 263;
/// Standard size of the NVMe SMART / Health Information Log Page (Log ID 0x02).
pub const NVME_SMART_LOG_LEN: usize = 512;
/// Fixed size of each NVMe Error Information Log entry (Log ID 0x01).
pub const NVME_ERROR_LOG_ENTRY_LEN: usize = 64;

/// Decoded fields from the 512-byte NVMe SMART / Health Information Log Page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeSmartLog {
    pub critical_warning: u8,
    pub spare_low: bool,
    pub temp_exceeded: bool,
    pub reliability_degraded: bool,
    pub read_only: bool,
    pub volatile_backup_failed: bool,
    pub composite_temp_c: i32,
    pub avail_spare: u8,
    pub pct_used: u8,
    pub media_errors: u128,
    pub num_err_log_entries: u128,
    pub warn_temp_time_min: u32,
    pub crit_temp_time_min: u32,
}

/// Decoded non-empty entry from the NVMe Error Information Log Page (64 bytes per slot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeErrorLogEntry {
    pub error_count: u64,
    pub sqid: u16,
    pub cmdid: u16,
    pub status_code: u8,
    pub status_code_type: u8,
    pub lba: u64,
    pub nsid: u32,
}

/// Read the 0-based Error Log Page Entries (`ELPE`) byte at offset 262 of Identify Controller data.
pub fn parse_nvme_identify_elpe(identify: &[u8]) -> Result<u8, DecodeError> {
    let cursor = ByteCursor::new(identify);
    let prefix = cursor.slice_at(0, NVME_IDENTIFY_ELPE_MIN_LEN, "nvme_identify_elpe")?;
    Ok(prefix[262])
}

/// Parse a 512-byte NVMe SMART / Health Information Log Page.
pub fn parse_nvme_smart_log(bytes: &[u8]) -> Result<NvmeSmartLog, DecodeError> {
    let mut cursor = ByteCursor::new(bytes);
    // Validate full 512-byte page presence up front.
    let _ = cursor.slice_at(0, NVME_SMART_LOG_LEN, "nvme_smart_log")?;

    let critical_warning = cursor.read_u8("nvme_smart_log.critical_warning")?;
    let composite_temp_k = cursor.read_u16_le("nvme_smart_log.composite_temp")?;
    let avail_spare = cursor.read_u8("nvme_smart_log.avail_spare")?;
    cursor.seek(5, "nvme_smart_log.pct_used")?;
    let pct_used = cursor.read_u8("nvme_smart_log.pct_used")?;

    cursor.seek(160, "nvme_smart_log.media_errors")?;
    let media_errors = cursor.read_u128_le("nvme_smart_log.media_errors")?;
    let num_err_log_entries = cursor.read_u128_le("nvme_smart_log.num_err_log_entries")?;
    let warn_temp_time_min = cursor.read_u32_le("nvme_smart_log.warn_temp_time")?;
    let crit_temp_time_min = cursor.read_u32_le("nvme_smart_log.crit_temp_time")?;

    Ok(NvmeSmartLog {
        critical_warning,
        spare_low: (critical_warning & (1 << 0)) != 0,
        temp_exceeded: (critical_warning & (1 << 1)) != 0,
        reliability_degraded: (critical_warning & (1 << 2)) != 0,
        read_only: (critical_warning & (1 << 3)) != 0,
        volatile_backup_failed: (critical_warning & (1 << 4)) != 0,
        composite_temp_c: i32::from(composite_temp_k) - 273,
        avail_spare,
        pct_used,
        media_errors,
        num_err_log_entries,
        warn_temp_time_min,
        crit_temp_time_min,
    })
}

/// Parse an NVMe Error Information Log buffer consisting of 64-byte slots.
///
/// Rejects truncated trailing bytes (`len % 64 != 0`) and skips unused slots (`error_count == 0`).
pub fn parse_nvme_error_log(bytes: &[u8]) -> Result<Vec<NvmeErrorLogEntry>, DecodeError> {
    let rem = bytes.len() % NVME_ERROR_LOG_ENTRY_LEN;
    if rem != 0 {
        return Err(DecodeError::Truncated {
            context: "nvme_error_log",
            offset: bytes.len() - rem,
            needed: NVME_ERROR_LOG_ENTRY_LEN,
            remaining: rem,
        });
    }

    let mut cursor = ByteCursor::new(bytes);
    let slot_count = bytes.len() / NVME_ERROR_LOG_ENTRY_LEN;
    let mut entries = Vec::new();

    for slot_idx in 0..slot_count {
        let slot_start = slot_idx * NVME_ERROR_LOG_ENTRY_LEN;
        cursor.seek(slot_start, "nvme_error_log.slot")?;
        let error_count = cursor.read_u64_le("nvme_error_log.error_count")?;
        if error_count == 0 {
            continue;
        }
        let sqid = cursor.read_u16_le("nvme_error_log.sqid")?;
        let cmdid = cursor.read_u16_le("nvme_error_log.cmdid")?;
        let status_raw = cursor.read_u16_le("nvme_error_log.status_field")?;
        let val = status_raw >> 1;
        let status_code = (val & 0xFF) as u8;
        let status_code_type = ((val >> 8) & 0x07) as u8;

        cursor.seek(slot_start + 16, "nvme_error_log.lba")?;
        let lba = cursor.read_u64_le("nvme_error_log.lba")?;
        let nsid = cursor.read_u32_le("nvme_error_log.nsid")?;

        entries.push(NvmeErrorLogEntry {
            error_count,
            sqid,
            cmdid,
            status_code,
            status_code_type,
            lba,
            nsid,
        });
    }

    Ok(entries)
}

/// Parse Linux `/sys/block/<dev>/device/ioerr_cnt` hexadecimal counter text.
pub fn parse_block_ioerr_cnt(text: &str) -> Result<u64, DecodeError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(DecodeError::InvalidFormat {
            context: "block_ioerr_cnt",
            detail: "empty ioerr_cnt value".to_string(),
        });
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return Err(DecodeError::InvalidFormat {
            context: "block_ioerr_cnt",
            detail: "missing hex digits after 0x prefix".to_string(),
        });
    }
    u64::from_str_radix(hex, 16).map_err(|e| DecodeError::InvalidFormat {
        context: "block_ioerr_cnt",
        detail: format!("invalid hexadecimal ioerr_cnt '{trimmed}': {e}"),
    })
}

/// Point-in-time Linux `/sys/block/<dev>` metadata and `ioerr_cnt` sample.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDeviceSample {
    pub name: String,
    pub pcie_bdf: Option<String>,
    pub ioerr_cnt: u64,
    pub iodone_cnt: Option<u64>,
    pub removable: Option<u8>,
    pub size_sectors: Option<u64>,
    pub scsi_type: Option<u32>,
}

/// Returns `true` if a block device is virtual, removable, zero-capacity, or CD/DVD-ROM
/// and must be excluded from block `ioerr_cnt` fault alerts.
pub fn is_filtered_virtual_or_removable_block(sample: &BlockDeviceSample) -> bool {
    let name = sample.name.trim();
    name.starts_with("sr")
        || name.starts_with("fd")
        || name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("dm-")
        || name.starts_with("md")
        || name.starts_with("zram")
        || sample.removable == Some(1)
        || sample.size_sectors == Some(0)
        || sample.scsi_type == Some(5)
}

/// Evaluate boot-time static `/sys/block/*/device/ioerr_cnt` snapshots.
///
/// Returns `(events, skipped_removable_or_virtual)`.
pub fn evaluate_block_ioerr_snapshot(samples: &[BlockDeviceSample]) -> (Vec<FaultEvent>, usize) {
    let mut events = Vec::new();
    let mut skipped_removable_or_virtual = 0usize;

    for sample in samples {
        if is_filtered_virtual_or_removable_block(sample) {
            skipped_removable_or_virtual += 1;
            continue;
        }
        if sample.ioerr_cnt == 0 {
            continue;
        }

        let dev_clean = sanitize_control_chars(sample.name.trim());
        let dev_slug = sanitize_id_segment(&dev_clean);
        let norm_bdf = sample
            .pcie_bdf
            .as_deref()
            .map(|b| sanitize_control_chars(b).trim().to_ascii_lowercase())
            .filter(|b| !b.is_empty());
        let corr_keys = match &norm_bdf {
            Some(bdf) => vec![CorrelationKey::PcieBdf(bdf.clone())],
            None => Vec::new(),
        };

        events.push(make_nvme_event(
            format!("block-ioerr-{dev_slug}"),
            Subsystem::StorageBlock,
            Severity::Info,
            "BLOCK_IOERR_CNT",
            format!(
                "Block device {dev_clean} static baseline ioerr_cnt={} (0x{:x})",
                sample.ioerr_cnt, sample.ioerr_cnt
            ),
            corr_keys,
            json!({
                "source": "block_ioerr_cnt",
                "mode": "static_baseline",
                "device": dev_clean,
                "ioerr_cnt": sample.ioerr_cnt,
                "iodone_cnt": sample.iodone_cnt,
                "removable": sample.removable,
                "size_sectors": sample.size_sectors,
                "scsi_type": sample.scsi_type,
                "pcie_bdf": norm_bdf,
            }),
        ));
    }

    (events, skipped_removable_or_virtual)
}

/// Stateful runtime `/sys/block/*/device/ioerr_cnt` delta monitor for `hwbox watch`.
#[derive(Debug, Clone, Default)]
pub struct BlockIoErrMonitorState {
    baselines: BTreeMap<String, u64>,
    next_event_seq: u64,
}

impl BlockIoErrMonitorState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, now_mono_ns: u64, samples: &[BlockDeviceSample]) -> Vec<FaultEvent> {
        let mut events = Vec::new();
        let ts_ns = i64::try_from(now_mono_ns).ok();

        for sample in samples {
            if is_filtered_virtual_or_removable_block(sample) {
                continue;
            }
            let dev_clean = sanitize_control_chars(sample.name.trim());
            if dev_clean.is_empty() {
                continue;
            }

            let Some(prev) = self.baselines.get(&dev_clean).copied() else {
                self.baselines.insert(dev_clean, sample.ioerr_cnt);
                continue;
            };

            if sample.ioerr_cnt == prev {
                continue;
            }

            let dev_slug = sanitize_id_segment(&dev_clean);
            let norm_bdf = sample
                .pcie_bdf
                .as_deref()
                .map(|b| sanitize_control_chars(b).trim().to_ascii_lowercase())
                .filter(|b| !b.is_empty());
            let corr_keys = match &norm_bdf {
                Some(bdf) => vec![CorrelationKey::PcieBdf(bdf.clone())],
                None => Vec::new(),
            };

            self.baselines.insert(dev_clean.clone(), sample.ioerr_cnt);
            self.next_event_seq = self.next_event_seq.saturating_add(1);
            let seq = self.next_event_seq;

            if sample.ioerr_cnt < prev {
                let mut ev = make_nvme_event(
                    format!("block-ioerr-reset-{dev_slug}-{seq}"),
                    Subsystem::StorageBlock,
                    Severity::Info,
                    "BLOCK_IOERR_COUNTER_RESET",
                    format!(
                        "Block device {dev_clean} ioerr_cnt reset from {prev} to {}; baseline re-initialized",
                        sample.ioerr_cnt
                    ),
                    corr_keys,
                    json!({
                        "source": "block_ioerr_cnt",
                        "mode": "runtime_delta",
                        "device": dev_clean,
                        "prev_ioerr_cnt": prev,
                        "ioerr_cnt": sample.ioerr_cnt,
                        "pcie_bdf": norm_bdf,
                    }),
                );
                ev.timestamp_ns = ts_ns;
                events.push(ev);
            } else {
                let delta = sample.ioerr_cnt - prev;
                let mut ev = make_nvme_event(
                    format!("block-ioerr-inc-{dev_slug}-{seq}"),
                    Subsystem::StorageBlock,
                    Severity::Error,
                    "BLOCK_IOERR_INCREMENT",
                    format!(
                        "Block device {dev_clean} ioerr_cnt incremented by +{delta} ({prev} -> {})",
                        sample.ioerr_cnt
                    ),
                    corr_keys,
                    json!({
                        "source": "block_ioerr_cnt",
                        "mode": "runtime_delta",
                        "device": dev_clean,
                        "delta": delta,
                        "prev_ioerr_cnt": prev,
                        "ioerr_cnt": sample.ioerr_cnt,
                        "pcie_bdf": norm_bdf,
                    }),
                );
                ev.timestamp_ns = ts_ns;
                events.push(ev);
            }
        }

        events
    }
}

/// Convert decoded NVMe SMART log, error log entries, and block `ioerr_cnt` into `FaultEvent`s.
pub fn nvme_to_fault_events(
    device: &str,
    pcie_bdf: Option<&str>,
    smart: Option<&NvmeSmartLog>,
    errors: &[NvmeErrorLogEntry],
    ioerr_cnt: Option<u64>,
) -> Vec<FaultEvent> {
    let dev_clean = sanitize_control_chars(device.trim());
    let dev_slug = sanitize_id_segment(&dev_clean);
    let norm_bdf = pcie_bdf
        .map(|b| sanitize_control_chars(b).trim().to_ascii_lowercase())
        .filter(|b| !b.is_empty());

    let corr_keys = match &norm_bdf {
        Some(bdf) => vec![CorrelationKey::PcieBdf(bdf.clone())],
        None => Vec::new(),
    };

    let mut events = Vec::new();

    if let Some(s) = smart {
        let base_smart = json!({
            "source": "nvme",
            "device": dev_clean,
            "pcie_bdf": norm_bdf,
            "critical_warning": s.critical_warning,
            "composite_temp_c": s.composite_temp_c,
            "avail_spare": s.avail_spare,
            "pct_used": s.pct_used,
            "media_errors": u128_to_json(s.media_errors),
            "num_err_log_entries": u128_to_json(s.num_err_log_entries),
            "warn_temp_time_min": s.warn_temp_time_min,
            "crit_temp_time_min": s.crit_temp_time_min,
        });

        if s.read_only {
            events.push(make_nvme_event(
                format!("nvme-ro-{dev_slug}"),
                Subsystem::StorageNvme,
                Severity::Error,
                "NVME_SMART_READ_ONLY",
                format!(
                    "NVMe {dev_clean} entered read-only mode (critical_warning=0x{:02x})",
                    s.critical_warning
                ),
                corr_keys.clone(),
                base_smart.clone(),
            ));
        }

        if s.reliability_degraded {
            events.push(make_nvme_event(
                format!("nvme-rel-{dev_slug}"),
                Subsystem::StorageNvme,
                Severity::Error,
                "NVME_SMART_RELIABILITY_DEGRADED",
                format!("NVMe {dev_clean} media/subsystem reliability degraded (critical_warning=0x{:02x})", s.critical_warning),
                corr_keys.clone(),
                base_smart.clone(),
            ));
        }

        if s.spare_low {
            events.push(make_nvme_event(
                format!("nvme-spare-{dev_slug}"),
                Subsystem::StorageNvme,
                Severity::Warning,
                "NVME_SMART_SPARE_LOW",
                format!(
                    "NVMe {dev_clean} available spare below threshold ({}%)",
                    s.avail_spare
                ),
                corr_keys.clone(),
                base_smart.clone(),
            ));
        }

        if s.temp_exceeded {
            events.push(make_nvme_event(
                format!("nvme-temp-{dev_slug}"),
                Subsystem::StorageNvme,
                Severity::Warning,
                "NVME_SMART_TEMP_EXCEEDED",
                format!(
                    "NVMe {dev_clean} temperature threshold exceeded ({} C)",
                    s.composite_temp_c
                ),
                corr_keys.clone(),
                base_smart.clone(),
            ));
        }

        if s.volatile_backup_failed {
            events.push(make_nvme_event(
                format!("nvme-vmb-{dev_slug}"),
                Subsystem::StorageNvme,
                Severity::Warning,
                "NVME_SMART_VOLATILE_BACKUP_FAILED",
                format!("NVMe {dev_clean} volatile memory backup device failed"),
                corr_keys.clone(),
                base_smart.clone(),
            ));
        }

        if s.media_errors > 0 {
            events.push(make_nvme_event(
                format!("nvme-media-{dev_slug}"),
                Subsystem::StorageNvme,
                Severity::Error,
                "NVME_MEDIA_ERRORS",
                format!(
                    "NVMe {dev_clean} reported {} media and data integrity errors",
                    s.media_errors
                ),
                corr_keys.clone(),
                base_smart.clone(),
            ));
        }

        if s.crit_temp_time_min > 0 && !s.temp_exceeded {
            events.push(make_nvme_event(
                format!("nvme-crittemp-{dev_slug}"),
                Subsystem::StorageNvme,
                Severity::Warning,
                "NVME_CRIT_TEMP_TIME",
                format!(
                    "NVMe {dev_clean} accumulated {} min above critical composite temperature",
                    s.crit_temp_time_min
                ),
                corr_keys.clone(),
                base_smart,
            ));
        }
    }

    if !errors.is_empty() {
        let has_media_integrity = errors.iter().any(|e| e.status_code_type == 0x02);
        let severity = if has_media_integrity {
            Severity::Error
        } else {
            Severity::Warning
        };
        let max_err_count = errors.iter().map(|e| e.error_count).max().unwrap_or(0);
        let sample_entries: Vec<Value> = errors
            .iter()
            .take(8)
            .map(|e| {
                json!({
                    "error_count": e.error_count,
                    "sqid": e.sqid,
                    "cmdid": e.cmdid,
                    "status_code": e.status_code,
                    "status_code_type": e.status_code_type,
                    "lba": e.lba,
                    "nsid": e.nsid,
                })
            })
            .collect();

        events.push(make_nvme_event(
            format!("nvme-errlog-{dev_slug}"),
            Subsystem::StorageNvme,
            severity,
            "NVME_ERROR_LOG_ENTRIES",
            format!(
                "NVMe {dev_clean} error log contains {} active entries (max error_count={})",
                errors.len(),
                max_err_count
            ),
            corr_keys.clone(),
            json!({
                "source": "nvme",
                "device": dev_clean,
                "pcie_bdf": norm_bdf,
                "entry_count": errors.len(),
                "max_error_count": max_err_count,
                "entries": sample_entries,
            }),
        ));
    }

    if let Some(cnt) = ioerr_cnt {
        if cnt > 0 {
            events.push(make_nvme_event(
                format!("block-ioerr-{dev_slug}"),
                Subsystem::StorageBlock,
                Severity::Info,
                "BLOCK_IOERR_CNT",
                format!("Block device {dev_clean} static baseline ioerr_cnt={cnt} (0x{cnt:x})"),
                corr_keys,
                json!({
                    "source": "block_ioerr_cnt",
                    "mode": "static_baseline",
                    "device": dev_clean,
                    "pcie_bdf": norm_bdf,
                    "ioerr_cnt": cnt,
                }),
            ));
        }
    }

    events
}

fn make_nvme_event(
    event_id: String,
    subsystem: Subsystem,
    severity: Severity,
    code: &str,
    summary: String,
    correlation_keys: Vec<CorrelationKey>,
    details: Value,
) -> FaultEvent {
    let mut ev = FaultEvent::new(event_id, subsystem, severity, code, summary);
    ev.correlation_keys = correlation_keys;
    ev.details = details;
    ev
}

fn u128_to_json(val: u128) -> Value {
    match u64::try_from(val) {
        Ok(n) => Value::from(n),
        Err(_) => Value::from(val.to_string()),
    }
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
        "unknown".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_identify_elpe_valid_and_truncated() {
        let mut buf = vec![0u8; 4096];
        buf[262] = 63;
        assert_eq!(parse_nvme_identify_elpe(&buf).unwrap(), 63);

        let short = vec![0u8; 262];
        assert!(matches!(
            parse_nvme_identify_elpe(&short),
            Err(DecodeError::Truncated { needed: 263, .. })
        ));
    }

    #[test]
    fn parse_smart_log_fields_and_truncation() {
        let mut buf = vec![0u8; 512];
        buf[0] = 0b0001_1101; // spare_low, reliability_degraded, read_only, volatile_backup_failed
        buf[1..3].copy_from_slice(&318u16.to_le_bytes()); // 318K -> 45C
        buf[3] = 8; // avail_spare
        buf[5] = 72; // pct_used
        buf[160..176].copy_from_slice(&3u128.to_le_bytes()); // media_errors
        buf[176..192].copy_from_slice(&14u128.to_le_bytes()); // num_err_log_entries
        buf[192..196].copy_from_slice(&12u32.to_le_bytes()); // warn_temp_time_min
        buf[196..200].copy_from_slice(&2u32.to_le_bytes()); // crit_temp_time_min

        let smart = parse_nvme_smart_log(&buf).unwrap();
        assert_eq!(smart.critical_warning, 0x1D);
        assert!(smart.spare_low);
        assert!(!smart.temp_exceeded);
        assert!(smart.reliability_degraded);
        assert!(smart.read_only);
        assert!(smart.volatile_backup_failed);
        assert_eq!(smart.composite_temp_c, 45);
        assert_eq!(smart.avail_spare, 8);
        assert_eq!(smart.pct_used, 72);
        assert_eq!(smart.media_errors, 3);
        assert_eq!(smart.num_err_log_entries, 14);
        assert_eq!(smart.warn_temp_time_min, 12);
        assert_eq!(smart.crit_temp_time_min, 2);

        assert!(matches!(
            parse_nvme_smart_log(&buf[..511]),
            Err(DecodeError::Truncated { needed: 512, .. })
        ));
    }

    #[test]
    fn parse_error_log_slots_skips_zero_and_rejects_truncated_tail() {
        let mut buf = vec![0u8; 128];
        // Slot 0: error_count = 42, sqid = 3, cmdid = 0x1234, sct = 2 (Media), sc = 0x81, phase = 1
        buf[0..8].copy_from_slice(&42u64.to_le_bytes());
        buf[8..10].copy_from_slice(&3u16.to_le_bytes());
        buf[10..12].copy_from_slice(&0x1234u16.to_le_bytes());
        let status_field: u16 = ((0x02u16 << 8) | 0x81u16) << 1 | 1;
        buf[12..14].copy_from_slice(&status_field.to_le_bytes());
        buf[16..24].copy_from_slice(&0x0000_0000_0010_2000u64.to_le_bytes());
        buf[24..28].copy_from_slice(&1u32.to_le_bytes());
        // Slot 1: error_count == 0 -> skipped.

        let entries = parse_nvme_error_log(&buf).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].error_count, 42);
        assert_eq!(entries[0].sqid, 3);
        assert_eq!(entries[0].cmdid, 0x1234);
        assert_eq!(entries[0].status_code, 0x81);
        assert_eq!(entries[0].status_code_type, 0x02);
        assert_eq!(entries[0].lba, 0x10_2000);
        assert_eq!(entries[0].nsid, 1);

        // Truncated tail rejected cleanly
        let mut bad = buf;
        bad.push(0xFF);
        assert!(matches!(
            parse_nvme_error_log(&bad),
            Err(DecodeError::Truncated {
                offset: 128,
                needed: 64,
                remaining: 1,
                ..
            })
        ));
    }

    #[test]
    fn parse_block_ioerr_cnt_hex() {
        assert_eq!(parse_block_ioerr_cnt("0x0000001a\n").unwrap(), 0x1a);
        assert_eq!(parse_block_ioerr_cnt("  0Xff ").unwrap(), 255);
        assert_eq!(parse_block_ioerr_cnt("10").unwrap(), 16);
        assert!(parse_block_ioerr_cnt("").is_err());
        assert!(parse_block_ioerr_cnt("0x").is_err());
        assert!(parse_block_ioerr_cnt("not_hex").is_err());
    }

    #[test]
    fn nvme_events_attach_pcie_bdf_and_cover_smart_errlog_ioerr() {
        let smart = NvmeSmartLog {
            critical_warning: 0x0C,
            spare_low: false,
            temp_exceeded: false,
            reliability_degraded: true,
            read_only: true,
            volatile_backup_failed: false,
            composite_temp_c: 55,
            avail_spare: 100,
            pct_used: 5,
            media_errors: 2,
            num_err_log_entries: 1,
            warn_temp_time_min: 0,
            crit_temp_time_min: 0,
        };
        let err_entries = vec![NvmeErrorLogEntry {
            error_count: 1,
            sqid: 1,
            cmdid: 7,
            status_code: 0x81,
            status_code_type: 0x02,
            lba: 512,
            nsid: 1,
        }];
        let events = nvme_to_fault_events(
            "nvme0n1",
            Some("0000:01:00.0"),
            Some(&smart),
            &err_entries,
            Some(4),
        );
        let codes: Vec<&str> = events.iter().map(|e| e.code.as_str()).collect();
        assert!(codes.contains(&"NVME_SMART_READ_ONLY"));
        assert!(codes.contains(&"NVME_SMART_RELIABILITY_DEGRADED"));
        assert!(codes.contains(&"NVME_MEDIA_ERRORS"));
        assert!(codes.contains(&"NVME_ERROR_LOG_ENTRIES"));
        assert!(codes.contains(&"BLOCK_IOERR_CNT"));
        for ev in &events {
            assert!(ev
                .correlation_keys
                .contains(&CorrelationKey::PcieBdf("0000:01:00.0".to_string())));
        }
        let ro_ev = events
            .iter()
            .find(|e| e.code == "NVME_SMART_READ_ONLY")
            .unwrap();
        assert_eq!(ro_ev.severity, Severity::Error);
        let blk_ev = events.iter().find(|e| e.code == "BLOCK_IOERR_CNT").unwrap();
        assert_eq!(blk_ev.severity, Severity::Info);
        assert_eq!(blk_ev.details["mode"], "static_baseline");
    }

    #[test]
    fn block_device_filter_covers_virtual_removable_zero_size_and_rom() {
        let fixed_disk = BlockDeviceSample {
            name: "sda".to_string(),
            pcie_bdf: Some("0000:01:00.0".to_string()),
            ioerr_cnt: 6,
            iodone_cnt: Some(100),
            removable: Some(0),
            size_sectors: Some(1_000_000),
            scsi_type: Some(0),
        };
        assert!(!is_filtered_virtual_or_removable_block(&fixed_disk));

        for prefix_name in ["sr0", "fd0", "loop0", "ram0", "dm-0", "md0", "zram0"] {
            let mut s = fixed_disk.clone();
            s.name = prefix_name.to_string();
            assert!(
                is_filtered_virtual_or_removable_block(&s),
                "expected {prefix_name} to be filtered"
            );
        }

        let mut removable = fixed_disk.clone();
        removable.removable = Some(1);
        assert!(is_filtered_virtual_or_removable_block(&removable));

        let mut zero_size = fixed_disk.clone();
        zero_size.size_sectors = Some(0);
        assert!(is_filtered_virtual_or_removable_block(&zero_size));

        let mut rom = fixed_disk;
        rom.scsi_type = Some(5);
        assert!(is_filtered_virtual_or_removable_block(&rom));
    }

    #[test]
    fn evaluate_block_ioerr_snapshot_emits_info_for_real_disk_and_skips_virtual() {
        let samples = vec![
            BlockDeviceSample {
                name: "sda".to_string(),
                pcie_bdf: Some("0000:02:00.0".to_string()),
                ioerr_cnt: 6,
                iodone_cnt: Some(4096),
                removable: Some(0),
                size_sectors: Some(1_000_000),
                scsi_type: Some(0),
            },
            BlockDeviceSample {
                name: "sdb".to_string(),
                pcie_bdf: None,
                ioerr_cnt: 0,
                iodone_cnt: Some(100),
                removable: Some(0),
                size_sectors: Some(500_000),
                scsi_type: Some(0),
            },
            BlockDeviceSample {
                name: "sdc".to_string(),
                pcie_bdf: None,
                ioerr_cnt: 0x3de,
                iodone_cnt: None,
                removable: Some(1),
                size_sectors: Some(0),
                scsi_type: Some(0),
            },
            BlockDeviceSample {
                name: "sr0".to_string(),
                pcie_bdf: None,
                ioerr_cnt: 99,
                iodone_cnt: None,
                removable: Some(1),
                size_sectors: Some(2048),
                scsi_type: Some(5),
            },
            BlockDeviceSample {
                name: "loop0".to_string(),
                pcie_bdf: None,
                ioerr_cnt: 5,
                iodone_cnt: None,
                removable: Some(0),
                size_sectors: Some(1024),
                scsi_type: None,
            },
        ];

        let (events, skipped) = evaluate_block_ioerr_snapshot(&samples);
        assert_eq!(skipped, 3);
        assert_eq!(events.len(), 1);

        let ev = &events[0];
        assert_eq!(ev.subsystem, Subsystem::StorageBlock);
        assert_eq!(ev.severity, Severity::Info);
        assert_eq!(ev.code, "BLOCK_IOERR_CNT");
        assert!(ev
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:02:00.0".to_string())));
        assert_eq!(ev.details["source"], "block_ioerr_cnt");
        assert_eq!(ev.details["mode"], "static_baseline");
        assert_eq!(ev.details["device"], "sda");
        assert_eq!(ev.details["ioerr_cnt"], 6);
        assert_eq!(ev.details["iodone_cnt"], 4096);
        assert_eq!(ev.details["removable"], 0);
        assert_eq!(ev.details["size_sectors"], 1_000_000);
        assert_eq!(ev.details["scsi_type"], 0);
        assert_eq!(ev.details["pcie_bdf"], "0000:02:00.0");
    }

    #[test]
    fn block_ioerr_monitor_state_tracks_delta_reset_and_ignores_virtual() {
        let mut monitor = BlockIoErrMonitorState::new();

        let real = |cnt: u64| BlockDeviceSample {
            name: "sda".to_string(),
            pcie_bdf: Some("0000:04:00.0".to_string()),
            ioerr_cnt: cnt,
            iodone_cnt: Some(1000),
            removable: Some(0),
            size_sectors: Some(2_000_000),
            scsi_type: Some(0),
        };
        let usb_virtual = |cnt: u64| BlockDeviceSample {
            name: "sdb".to_string(),
            pcie_bdf: None,
            ioerr_cnt: cnt,
            iodone_cnt: None,
            removable: Some(1),
            size_sectors: Some(0),
            scsi_type: Some(0),
        };
        let cdrom = |cnt: u64| BlockDeviceSample {
            name: "sr0".to_string(),
            pcie_bdf: None,
            ioerr_cnt: cnt,
            iodone_cnt: None,
            removable: Some(1),
            size_sectors: Some(1000),
            scsi_type: Some(5),
        };

        // Tick 1: initial baseline establishes counts without emitting errors.
        let evs1 = monitor.update(1_000_000_000, &[real(7), usb_virtual(10), cdrom(3)]);
        assert!(evs1.is_empty());

        // Tick 2: unchanged real disk + virtual deltas -> completely ignored.
        let evs2 = monitor.update(2_000_000_000, &[real(7), usb_virtual(999), cdrom(42)]);
        assert!(evs2.is_empty());

        // Tick 3: real disk +3 delta -> Severity::Error BLOCK_IOERR_INCREMENT.
        let evs3 = monitor.update(3_000_000_000, &[real(10), usb_virtual(1200)]);
        assert_eq!(evs3.len(), 1);
        let inc = &evs3[0];
        assert_eq!(inc.subsystem, Subsystem::StorageBlock);
        assert_eq!(inc.severity, Severity::Error);
        assert_eq!(inc.code, "BLOCK_IOERR_INCREMENT");
        assert_eq!(inc.timestamp_ns, Some(3_000_000_000));
        assert!(inc
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:04:00.0".to_string())));
        assert_eq!(inc.details["source"], "block_ioerr_cnt");
        assert_eq!(inc.details["mode"], "runtime_delta");
        assert_eq!(inc.details["device"], "sda");
        assert_eq!(inc.details["delta"], 3);
        assert_eq!(inc.details["prev_ioerr_cnt"], 7);
        assert_eq!(inc.details["ioerr_cnt"], 10);
        assert_eq!(inc.details["pcie_bdf"], "0000:04:00.0");

        // Tick 4: counter reset 10 -> 2 -> Severity::Info BLOCK_IOERR_COUNTER_RESET without underflow.
        let evs4 = monitor.update(4_000_000_000, &[real(2)]);
        assert_eq!(evs4.len(), 1);
        let rst = &evs4[0];
        assert_eq!(rst.subsystem, Subsystem::StorageBlock);
        assert_eq!(rst.severity, Severity::Info);
        assert_eq!(rst.code, "BLOCK_IOERR_COUNTER_RESET");
        assert_eq!(rst.timestamp_ns, Some(4_000_000_000));
        assert_eq!(rst.details["prev_ioerr_cnt"], 10);
        assert_eq!(rst.details["ioerr_cnt"], 2);

        // Tick 5: post-reset delta 2 -> 5 -> +3 BLOCK_IOERR_INCREMENT.
        let evs5 = monitor.update(5_000_000_000, &[real(5)]);
        assert_eq!(evs5.len(), 1);
        assert_eq!(evs5[0].code, "BLOCK_IOERR_INCREMENT");
        assert_eq!(evs5[0].details["delta"], 3);
        assert_eq!(evs5[0].details["prev_ioerr_cnt"], 2);
        assert_eq!(evs5[0].details["ioerr_cnt"], 5);
    }
}

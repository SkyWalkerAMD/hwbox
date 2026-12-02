//! NVMe Identify ELPE, SMART/Health Log (512B), Error Information Log (64B slots),
//! and Linux block `ioerr_cnt` hex counter decoders.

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
                Severity::Error,
                "BLOCK_IOERR_CNT",
                format!("Block device {dev_clean} reported ioerr_cnt={cnt} (0x{cnt:x})"),
                corr_keys,
                json!({
                    "source": "block_ioerr_cnt",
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
    }
}

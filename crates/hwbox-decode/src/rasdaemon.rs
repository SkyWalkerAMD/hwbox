//! Read-only `rasdaemon` SQLite event table decoder.
//!
//! Decodes `/var/lib/rasdaemon/ras-mc_event.db` (plus optional `-wal` sidecar) via
//! [`crate::sqlite_ro::ReadOnlySqlite`] without linking `libsqlite3` or performing any OS I/O.
//! Column lookup is name-based and case-insensitive so schema differences across EL7,
//! Rocky/RHEL 8/9, Debian, and Ubuntu `rasdaemon` builds are handled resiliently.

use std::collections::HashMap;

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::report::format_utc_iso8601;
use hwbox_proto::DiagnosticSeverity;
use serde::{Deserialize, Serialize};

use crate::sqlite_ro::{ReadOnlySqlite, SqliteByteSource, SqliteError, SqliteRow, SqliteValue};

/// Known `rasdaemon` event classification kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RasEventKind {
    MemoryCorrected,
    MemoryUncorrected,
    Mce,
    PcieAer,
    Extlog,
    MemoryFailure,
    DiskError,
    NonStandard,
}

/// Decoded structured event from one row of a `rasdaemon` SQLite table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RasEvent {
    pub table: String,
    pub rowid: i64,
    pub timestamp: Option<String>,
    pub event_kind: RasEventKind,
    pub severity: DiagnosticSeverity,
    pub summary: String,
    pub raw_excerpt: String,
    pub dedup_key: String,
}

/// Aggregate result of decoding all recognized `rasdaemon` tables from a SQLite database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RasDbReport {
    pub tables_found: Vec<String>,
    pub events: Vec<RasEvent>,
    pub truncated: bool,
}

const KNOWN_RAS_TABLES: [&str; 7] = [
    "mc_event",
    "mce_record",
    "aer_event",
    "extlog_event",
    "memory_failure_event",
    "disk_errors",
    "non_standard_event",
];

/// Decode all recognized `rasdaemon` event tables from a read-only SQLite 3 database and
/// optional WAL sidecar.
///
/// Up to `max_rows_per_table` most-recent rows are scanned per table; if any recognized table
/// contains more rows than `max_rows_per_table`, `RasDbReport::truncated` is set to `true`.
pub fn decode_rasdaemon_db(
    db: &dyn SqliteByteSource,
    wal: Option<&[u8]>,
    max_rows_per_table: usize,
) -> Result<RasDbReport, SqliteError> {
    let reader = ReadOnlySqlite::open(db, wal)?;

    let tables_found: Vec<String> = reader.tables().iter().map(|t| t.name.clone()).collect();
    let mut events = Vec::new();
    let mut truncated = false;

    for &target_table in &KNOWN_RAS_TABLES {
        let Some(info) = reader.table(target_table) else {
            continue;
        };
        let col_map: HashMap<String, usize> = info
            .columns
            .iter()
            .enumerate()
            .map(|(idx, name)| (name.to_ascii_lowercase(), idx))
            .collect();
        let actual_name = info.name.clone();

        let (rows, table_truncated) = reader.scan_table_latest(&actual_name, max_rows_per_table)?;
        if table_truncated {
            truncated = true;
        }

        for row in rows {
            let ev = match target_table {
                "mc_event" => decode_mc_event(&actual_name, &col_map, &row),
                "mce_record" => decode_mce_record(&actual_name, &col_map, &row),
                "aer_event" => decode_aer_event(&actual_name, &col_map, &row),
                "extlog_event" => decode_extlog_event(&actual_name, &col_map, &row),
                "memory_failure_event" => decode_memory_failure_event(&actual_name, &col_map, &row),
                "disk_errors" => decode_disk_error_event(&actual_name, &col_map, &row),
                "non_standard_event" => decode_non_standard_event(&actual_name, &col_map, &row),
                _ => continue,
            };
            events.push(ev);
        }
    }

    Ok(RasDbReport {
        tables_found,
        events,
        truncated,
    })
}

fn col_val<'a>(
    col_map: &HashMap<String, usize>,
    row: &'a SqliteRow,
    name: &str,
) -> Option<&'a SqliteValue> {
    let &idx = col_map.get(name)?;
    row.values.get(idx)
}

fn col_text(col_map: &HashMap<String, usize>, row: &SqliteRow, name: &str) -> Option<String> {
    match col_val(col_map, row, name)? {
        SqliteValue::Text(s) => {
            let clean = sanitize_control_chars(s.trim());
            (!clean.is_empty()).then_some(clean)
        }
        SqliteValue::Integer(v) => Some(v.to_string()),
        SqliteValue::Real(v) => Some(format!("{v}")),
        _ => None,
    }
}

fn col_i64(col_map: &HashMap<String, usize>, row: &SqliteRow, name: &str) -> Option<i64> {
    match col_val(col_map, row, name)? {
        SqliteValue::Integer(v) => Some(*v),
        SqliteValue::Text(s) => parse_i64_flexible(s),
        _ => None,
    }
}

fn col_u64(col_map: &HashMap<String, usize>, row: &SqliteRow, name: &str) -> Option<u64> {
    match col_val(col_map, row, name)? {
        SqliteValue::Integer(v) => Some(*v as u64),
        SqliteValue::Text(s) => parse_u64_flexible(s),
        _ => None,
    }
}

fn parse_i64_flexible(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else {
        t.parse::<i64>().ok()
    }
}

fn parse_u64_flexible(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if let Ok(v) = t.parse::<u64>() {
        Some(v)
    } else {
        t.parse::<i64>().ok().map(|v| v as u64)
    }
}

fn decode_mc_event(table: &str, cols: &HashMap<String, usize>, row: &SqliteRow) -> RasEvent {
    let timestamp = col_text(cols, row, "timestamp").map(|t| normalize_ras_timestamp(&t));
    let err_count = col_i64(cols, row, "err_count").unwrap_or(1).max(1);
    let err_type = col_text(cols, row, "err_type").unwrap_or_else(|| "Unknown".to_string());
    let err_msg = col_text(cols, row, "err_msg").unwrap_or_default();
    let label = col_text(cols, row, "label").unwrap_or_default();
    let mc = col_i64(cols, row, "mc");
    let top_layer = col_i64(cols, row, "top_layer");
    let middle_layer = col_i64(cols, row, "middle_layer");
    let lower_layer = col_i64(cols, row, "lower_layer");
    let address = col_u64(cols, row, "address");
    let driver_detail = col_text(cols, row, "driver_detail").unwrap_or_default();

    let type_lower = err_type.to_ascii_lowercase();
    let is_uncorrected = type_lower.contains("uncorrected")
        || type_lower.contains("uncorrectable")
        || type_lower.contains("fatal")
        || type_lower == "ue";

    let (event_kind, severity, kind_tag) = if is_uncorrected {
        (
            RasEventKind::MemoryUncorrected,
            DiagnosticSeverity::Critical,
            "ue",
        )
    } else {
        (
            RasEventKind::MemoryCorrected,
            DiagnosticSeverity::Warning,
            "ce",
        )
    };

    let mc_tag = mc
        .map(|v| format!("mc{v}"))
        .unwrap_or_else(|| "mc_unknown".to_string());
    let loc_tag = if !label.is_empty() {
        slug(&label)
    } else if top_layer.is_some() || middle_layer.is_some() || lower_layer.is_some() {
        format!(
            "loc_{}_{}_{}",
            top_layer.unwrap_or(-1),
            middle_layer.unwrap_or(-1),
            lower_layer.unwrap_or(-1)
        )
    } else {
        "dimm_unknown".to_string()
    };
    let dedup_key = format!("edac:{kind_tag}:{mc_tag}:{loc_tag}");

    let mut summary = format!("EDAC {err_type} memory error (count={err_count}, {mc_tag}");
    if !label.is_empty() {
        summary.push_str(&format!(", label={label}"));
    }
    summary.push(')');
    if !err_msg.is_empty() {
        summary.push_str(&format!(": {err_msg}"));
    }

    let mut excerpt_parts = vec![
        format!("table={table}"),
        format!("rowid={}", row.rowid),
        format!("err_type={err_type}"),
        format!("err_count={err_count}"),
    ];
    if let Some(m) = mc {
        excerpt_parts.push(format!("mc={m}"));
    }
    if !label.is_empty() {
        excerpt_parts.push(format!("label={label}"));
    }
    if let (Some(t), Some(m), Some(l)) = (top_layer, middle_layer, lower_layer) {
        excerpt_parts.push(format!("location={t}:{m}:{l}"));
    }
    if let Some(addr) = address.filter(|&a| a != 0) {
        excerpt_parts.push(format!("address=0x{addr:x}"));
    }
    if !err_msg.is_empty() {
        excerpt_parts.push(format!("err_msg={err_msg}"));
    }
    if !driver_detail.is_empty() {
        excerpt_parts.push(format!("driver_detail={driver_detail}"));
    }

    RasEvent {
        table: table.to_string(),
        rowid: row.rowid,
        timestamp,
        event_kind,
        severity,
        summary,
        raw_excerpt: excerpt_parts.join(" "),
        dedup_key,
    }
}

fn decode_mce_record(table: &str, cols: &HashMap<String, usize>, row: &SqliteRow) -> RasEvent {
    let timestamp = col_text(cols, row, "timestamp")
        .map(|t| normalize_ras_timestamp(&t))
        .or_else(|| {
            col_i64(cols, row, "walltime")
                .filter(|&w| w > 0)
                .map(format_utc_iso8601)
        });

    let status = col_u64(cols, row, "status");
    let mcgstatus = col_u64(cols, row, "mcgstatus");
    let addr = col_u64(cols, row, "addr");
    let misc = col_u64(cols, row, "misc");
    let cpu = col_i64(cols, row, "cpu");
    let socketid = col_i64(cols, row, "socketid");
    let bank = col_i64(cols, row, "bank");
    let bank_name = col_text(cols, row, "bank_name").unwrap_or_default();
    let error_msg = col_text(cols, row, "error_msg").unwrap_or_default();
    let mcgstatus_msg = col_text(cols, row, "mcgstatus_msg").unwrap_or_default();
    let mcistatus_msg = col_text(cols, row, "mcistatus_msg").unwrap_or_default();
    let mcastatus_msg = col_text(cols, row, "mcastatus_msg").unwrap_or_default();
    let user_action = col_text(cols, row, "user_action").unwrap_or_default();
    let mc_location = col_text(cols, row, "mc_location").unwrap_or_default();

    // IA32_MCi_STATUS: bit 63 VAL, bit 61 UC (uncorrected), bit 57 PCC (context corrupt).
    let status_uc_or_pcc = status
        .map(|v| {
            let val = (v & (1u64 << 63)) != 0;
            let uc = (v & (1u64 << 61)) != 0;
            let pcc = (v & (1u64 << 57)) != 0;
            val && (uc || pcc)
        })
        .unwrap_or(false);

    let combined_text =
        format!("{error_msg} {mcgstatus_msg} {mcistatus_msg} {mcastatus_msg} {user_action}")
            .to_ascii_lowercase();
    let text_critical = combined_text.contains("uncorrected")
        || combined_text.contains("uncorrectable")
        || combined_text.contains("fatal")
        || combined_text.contains("context corrupt")
        || combined_text.contains("action required")
        || combined_text.contains("mcip");

    let severity = if status_uc_or_pcc || text_critical {
        DiagnosticSeverity::Critical
    } else {
        DiagnosticSeverity::Warning
    };

    let bank_tag = bank
        .map(|b| format!("bank{b}"))
        .unwrap_or_else(|| "bank_unknown".to_string());
    let dedup_key = if let Some(a) = addr.filter(|&v| v != 0) {
        format!("mce:{bank_tag}:addr0x{a:x}")
    } else if let Some(st) = status.filter(|&v| v != 0) {
        format!("mce:{bank_tag}:status0x{st:x}")
    } else {
        format!("mce:{bank_tag}:rowid{}", row.rowid)
    };

    let bank_label = if !bank_name.is_empty() {
        format!("{bank_tag} ({bank_name})")
    } else {
        bank_tag
    };
    let primary_msg = if !error_msg.is_empty() {
        error_msg.as_str()
    } else if !mcastatus_msg.is_empty() {
        mcastatus_msg.as_str()
    } else if !mcistatus_msg.is_empty() {
        mcistatus_msg.as_str()
    } else {
        "Machine Check Exception recorded"
    };

    let mut summary = format!("MCE {bank_label}");
    if let Some(sock) = socketid {
        summary.push_str(&format!(" socket={sock}"));
    }
    if let Some(c) = cpu {
        summary.push_str(&format!(" cpu={c}"));
    }
    summary.push_str(&format!(": {primary_msg}"));

    let mut excerpt_parts = vec![format!("table={table}"), format!("rowid={}", row.rowid)];
    if let Some(b) = bank {
        excerpt_parts.push(format!("bank={b}"));
    }
    if !bank_name.is_empty() {
        excerpt_parts.push(format!("bank_name={bank_name}"));
    }
    if let Some(st) = status {
        excerpt_parts.push(format!("status=0x{st:016x}"));
    }
    if let Some(mcg) = mcgstatus.filter(|&v| v != 0) {
        excerpt_parts.push(format!("mcgstatus=0x{mcg:x}"));
    }
    if let Some(a) = addr.filter(|&v| v != 0) {
        excerpt_parts.push(format!("addr=0x{a:x}"));
    }
    if let Some(m) = misc.filter(|&v| v != 0) {
        excerpt_parts.push(format!("misc=0x{m:x}"));
    }
    if !mc_location.is_empty() {
        excerpt_parts.push(format!("mc_location={mc_location}"));
    }
    if !error_msg.is_empty() {
        excerpt_parts.push(format!("error_msg={error_msg}"));
    }
    if !mcastatus_msg.is_empty() {
        excerpt_parts.push(format!("mcastatus_msg={mcastatus_msg}"));
    }
    if !mcistatus_msg.is_empty() {
        excerpt_parts.push(format!("mcistatus_msg={mcistatus_msg}"));
    }

    RasEvent {
        table: table.to_string(),
        rowid: row.rowid,
        timestamp,
        event_kind: RasEventKind::Mce,
        severity,
        summary,
        raw_excerpt: excerpt_parts.join(" "),
        dedup_key,
    }
}

fn decode_aer_event(table: &str, cols: &HashMap<String, usize>, row: &SqliteRow) -> RasEvent {
    let timestamp = col_text(cols, row, "timestamp").map(|t| normalize_ras_timestamp(&t));
    let dev_name = col_text(cols, row, "dev_name").unwrap_or_else(|| "unknown_dev".to_string());
    let err_type = col_text(cols, row, "err_type").unwrap_or_else(|| "Unknown".to_string());
    let err_msg = col_text(cols, row, "err_msg").unwrap_or_default();

    let lower = err_type.to_ascii_lowercase();
    let is_nonfatal = lower.contains("non-fatal") || lower.contains("nonfatal");
    let is_fatal = !is_nonfatal && lower.contains("fatal");
    let is_uncorrected = lower.contains("uncorrected") || lower.contains("uncorrectable");

    let (severity, sev_tag) = if is_fatal {
        (DiagnosticSeverity::Critical, "fatal")
    } else if is_uncorrected || is_nonfatal {
        (DiagnosticSeverity::Critical, "uncorrected")
    } else {
        (DiagnosticSeverity::Warning, "corrected")
    };

    let dedup_key = format!("pcie_aer:{sev_tag}:{}", dev_name.to_ascii_lowercase());
    let summary = if err_msg.is_empty() {
        format!("PCIe AER {err_type} on {dev_name}")
    } else {
        format!("PCIe AER {err_type} on {dev_name}: {err_msg}")
    };

    let mut excerpt = format!(
        "table={table} rowid={} dev_name={dev_name} err_type={err_type}",
        row.rowid
    );
    if !err_msg.is_empty() {
        excerpt.push_str(&format!(" err_msg={err_msg}"));
    }

    RasEvent {
        table: table.to_string(),
        rowid: row.rowid,
        timestamp,
        event_kind: RasEventKind::PcieAer,
        severity,
        summary,
        raw_excerpt: excerpt,
        dedup_key,
    }
}

fn decode_extlog_event(table: &str, cols: &HashMap<String, usize>, row: &SqliteRow) -> RasEvent {
    let timestamp = col_text(cols, row, "timestamp").map(|t| normalize_ras_timestamp(&t));
    let etype = col_text(cols, row, "etype").unwrap_or_else(|| "unknown".to_string());
    let error_count = col_i64(cols, row, "error_count").unwrap_or(1).max(1);
    let sev_raw = col_text(cols, row, "severity").unwrap_or_default();
    let sev_num = col_i64(cols, row, "severity");
    let address = col_u64(cols, row, "address");
    let fru_id = col_text(cols, row, "fru_id").unwrap_or_default();
    let fru_text = col_text(cols, row, "fru_text").unwrap_or_default();

    let severity = classify_cper_severity(sev_num, &sev_raw);
    let fru_tag = if !fru_text.is_empty() {
        slug(&fru_text)
    } else if !fru_id.is_empty() {
        slug(&fru_id)
    } else {
        slug(&etype)
    };
    let addr_tag = address
        .filter(|&a| a != 0)
        .map(|a| format!(":addr0x{a:x}"))
        .unwrap_or_default();
    let dedup_key = format!("extlog:{}:{fru_tag}{addr_tag}", severity.as_str());

    let mut summary = format!("Firmware extlog {etype} (count={error_count}");
    if !sev_raw.is_empty() {
        summary.push_str(&format!(", severity={sev_raw}"));
    }
    if !fru_text.is_empty() {
        summary.push_str(&format!(", fru={fru_text}"));
    }
    summary.push(')');

    let mut parts = vec![
        format!("table={table}"),
        format!("rowid={}", row.rowid),
        format!("etype={etype}"),
        format!("error_count={error_count}"),
    ];
    if !sev_raw.is_empty() {
        parts.push(format!("severity={sev_raw}"));
    }
    if let Some(a) = address.filter(|&v| v != 0) {
        parts.push(format!("address=0x{a:x}"));
    }
    if !fru_id.is_empty() {
        parts.push(format!("fru_id={fru_id}"));
    }
    if !fru_text.is_empty() {
        parts.push(format!("fru_text={fru_text}"));
    }

    RasEvent {
        table: table.to_string(),
        rowid: row.rowid,
        timestamp,
        event_kind: RasEventKind::Extlog,
        severity,
        summary,
        raw_excerpt: parts.join(" "),
        dedup_key,
    }
}

fn decode_memory_failure_event(
    table: &str,
    cols: &HashMap<String, usize>,
    row: &SqliteRow,
) -> RasEvent {
    let timestamp = col_text(cols, row, "timestamp").map(|t| normalize_ras_timestamp(&t));
    let pfn = col_text(cols, row, "pfn").unwrap_or_else(|| "unknown".to_string());
    let page_type = col_text(cols, row, "page_type").unwrap_or_else(|| "unknown".to_string());
    let action_result =
        col_text(cols, row, "action_result").unwrap_or_else(|| "unknown".to_string());

    let dedup_key = format!("memory_failure:pfn_{}", slug(&pfn));
    let summary = format!(
        "Hardware memory_failure (HWPoison) pfn={pfn} page_type={page_type} action={action_result}"
    );
    let raw_excerpt = format!(
        "table={table} rowid={} pfn={pfn} page_type={page_type} action_result={action_result}",
        row.rowid
    );

    RasEvent {
        table: table.to_string(),
        rowid: row.rowid,
        timestamp,
        event_kind: RasEventKind::MemoryFailure,
        severity: DiagnosticSeverity::Critical,
        summary,
        raw_excerpt,
        dedup_key,
    }
}

fn decode_disk_error_event(
    table: &str,
    cols: &HashMap<String, usize>,
    row: &SqliteRow,
) -> RasEvent {
    let timestamp = col_text(cols, row, "timestamp").map(|t| normalize_ras_timestamp(&t));
    let dev = col_text(cols, row, "dev").unwrap_or_else(|| "unknown_dev".to_string());
    let sector = col_u64(cols, row, "sector");
    let nr_sector = col_u64(cols, row, "nr_sector");
    let error = col_text(cols, row, "error").unwrap_or_else(|| "unknown".to_string());
    let rwbs = col_text(cols, row, "rwbs").unwrap_or_default();
    let cmd = col_text(cols, row, "cmd").unwrap_or_default();

    let err_num = col_i64(cols, row, "error");
    let err_lower = error.to_ascii_lowercase();
    let severity = if err_num.is_some_and(|e| e != 0)
        || err_lower.contains("io")
        || err_lower.contains("medium")
        || err_lower.contains("timeout")
        || err_lower.contains("error")
    {
        DiagnosticSeverity::Critical
    } else {
        DiagnosticSeverity::Warning
    };

    let dedup_key = format!("disk_error:{}:{}", slug(&dev), slug(&error));
    let mut summary = format!("Block device I/O error on dev={dev} error={error}");
    if let Some(sec) = sector {
        summary.push_str(&format!(" sector={sec}"));
    }

    let mut parts = vec![
        format!("table={table}"),
        format!("rowid={}", row.rowid),
        format!("dev={dev}"),
        format!("error={error}"),
    ];
    if let Some(sec) = sector {
        parts.push(format!("sector={sec}"));
    }
    if let Some(n) = nr_sector {
        parts.push(format!("nr_sector={n}"));
    }
    if !rwbs.is_empty() {
        parts.push(format!("rwbs={rwbs}"));
    }
    if !cmd.is_empty() {
        parts.push(format!("cmd={cmd}"));
    }

    RasEvent {
        table: table.to_string(),
        rowid: row.rowid,
        timestamp,
        event_kind: RasEventKind::DiskError,
        severity,
        summary,
        raw_excerpt: parts.join(" "),
        dedup_key,
    }
}

fn decode_non_standard_event(
    table: &str,
    cols: &HashMap<String, usize>,
    row: &SqliteRow,
) -> RasEvent {
    let timestamp = col_text(cols, row, "timestamp").map(|t| normalize_ras_timestamp(&t));
    let sec_type = col_text(cols, row, "sec_type").unwrap_or_else(|| "unknown".to_string());
    let fru_id = col_text(cols, row, "fru_id").unwrap_or_default();
    let fru_text = col_text(cols, row, "fru_text").unwrap_or_default();
    let sev_raw = col_text(cols, row, "severity").unwrap_or_default();
    let sev_num = col_i64(cols, row, "severity");

    let severity = classify_cper_severity(sev_num, &sev_raw);
    let fru_tag = if !fru_text.is_empty() {
        slug(&fru_text)
    } else if !fru_id.is_empty() {
        slug(&fru_id)
    } else {
        "none".to_string()
    };
    let dedup_key = format!("non_standard:{}:{fru_tag}", slug(&sec_type));

    let mut summary = format!("Non-standard platform CPER event sec_type={sec_type}");
    if !sev_raw.is_empty() {
        summary.push_str(&format!(" severity={sev_raw}"));
    }
    if !fru_text.is_empty() {
        summary.push_str(&format!(" fru={fru_text}"));
    }

    let mut parts = vec![
        format!("table={table}"),
        format!("rowid={}", row.rowid),
        format!("sec_type={sec_type}"),
    ];
    if !sev_raw.is_empty() {
        parts.push(format!("severity={sev_raw}"));
    }
    if !fru_id.is_empty() {
        parts.push(format!("fru_id={fru_id}"));
    }
    if !fru_text.is_empty() {
        parts.push(format!("fru_text={fru_text}"));
    }

    RasEvent {
        table: table.to_string(),
        rowid: row.rowid,
        timestamp,
        event_kind: RasEventKind::NonStandard,
        severity,
        summary,
        raw_excerpt: parts.join(" "),
        dedup_key,
    }
}

fn classify_cper_severity(sev_num: Option<i64>, sev_text: &str) -> DiagnosticSeverity {
    let lower = sev_text.to_ascii_lowercase();
    if lower.contains("fatal")
        || lower.contains("recoverable")
        || lower.contains("uncorrected")
        || lower.contains("uncorrectable")
        || lower.contains("critical")
    {
        return DiagnosticSeverity::Critical;
    }
    if lower.contains("corrected") || lower.contains("warning") {
        return DiagnosticSeverity::Warning;
    }
    if lower.contains("info") {
        return DiagnosticSeverity::Info;
    }
    match sev_num {
        // UEFI CPER severity codes: 0 = Recoverable, 1 = Fatal, 2 = Corrected, 3 = Informational
        Some(0 | 1) => DiagnosticSeverity::Critical,
        Some(2) => DiagnosticSeverity::Warning,
        Some(3) => DiagnosticSeverity::Info,
        _ => DiagnosticSeverity::Warning,
    }
}

/// Normalize `rasdaemon` timestamps such as `"2026-12-14 23:15:01 +0900"` or
/// `"2026-12-14T14:15:01Z"` to canonical ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) when a timezone
/// offset is present.
pub(crate) fn normalize_ras_timestamp(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(epoch_s) = parse_iso_or_ras_datetime_to_utc(trimmed) {
        return format_utc_iso8601(epoch_s);
    }
    trimmed.to_string()
}

/// Parse `YYYY-MM-DD[ T]HH:MM:SS[(.frac)][ ][Z|±HHMM|±HH:MM]` into Unix UTC seconds when an
/// explicit timezone indicator is present.
pub(crate) fn parse_iso_or_ras_datetime_to_utc(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 || !bytes[..19].is_ascii() {
        return None;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b' ' && bytes[10] != b'T') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }

    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let mut rest = &s[19..];
    // Skip optional fractional seconds (e.g. `.123456`).
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        rest = &after_dot[digits..];
    }
    let tz = rest.trim_start();
    let tz_offset_s = parse_tz_offset_seconds(tz)?;

    let days = days_from_civil(year, month, day);
    let local_s = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec.min(59))?;
    local_s.checked_sub(tz_offset_s)
}

pub(crate) fn parse_tz_offset_seconds(tz: &str) -> Option<i64> {
    let tz = tz.trim();
    if tz.eq_ignore_ascii_case("Z")
        || tz.eq_ignore_ascii_case("UTC")
        || tz.eq_ignore_ascii_case("GMT")
    {
        return Some(0);
    }
    let (sign, rest) = if let Some(r) = tz.strip_prefix('+') {
        (1i64, r)
    } else {
        (-1i64, tz.strip_prefix('-')?)
    };

    let (hh, mm) =
        if rest.len() >= 5 && rest.as_bytes()[..5].is_ascii() && rest.as_bytes()[2] == b':' {
            (&rest[0..2], &rest[3..5])
        } else if rest.len() >= 4 && rest.as_bytes()[0..4].iter().all(u8::is_ascii_digit) {
            (&rest[0..2], &rest[2..4])
        } else {
            return None;
        };

    let h: i64 = hh.parse().ok()?;
    let m: i64 = mm.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(sign * (h * 3_600 + m * 60))
}

pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(64));
    for ch in s.chars().take(64) {
        if ch.is_ascii_alphanumeric() || ch == ':' || ch == '.' || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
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
    use crate::sqlite_ro::test_builder::{build_wal, SqliteFixtureBuilder};

    fn build_full_rasdaemon_fixture() -> (Vec<u8>, u32) {
        let mut b = SqliteFixtureBuilder::new(4096);

        let mc_root = b.add_table_leaf(
            "mc_event",
            "CREATE TABLE mc_event (id INTEGER PRIMARY KEY, timestamp TEXT, err_count INTEGER, err_type TEXT, err_msg TEXT, label TEXT, mc INTEGER, top_layer INTEGER, middle_layer INTEGER, lower_layer INTEGER, address INTEGER, driver_detail TEXT)",
            &[
                (
                    1,
                    vec![
                        SqliteValue::Null,
                        SqliteValue::Text("2026-12-14 23:15:01 +0900".to_string()),
                        SqliteValue::Integer(4),
                        SqliteValue::Text("Corrected".to_string()),
                        SqliteValue::Text("memory read error".to_string()),
                        SqliteValue::Text("DIMM_A1".to_string()),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(1),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0x1040_0000),
                        SqliteValue::Text("page_offset=0x100".to_string()),
                    ],
                ),
                (
                    2,
                    vec![
                        SqliteValue::Null,
                        SqliteValue::Text("2026-12-14 23:18:10 +0900".to_string()),
                        SqliteValue::Integer(1),
                        SqliteValue::Text("Uncorrected".to_string()),
                        SqliteValue::Text("memory scrub error".to_string()),
                        SqliteValue::Text("DIMM_B2".to_string()),
                        SqliteValue::Integer(1),
                        SqliteValue::Integer(1),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(1),
                        SqliteValue::Integer(0x2080_1000),
                        SqliteValue::Text("rank=1".to_string()),
                    ],
                ),
            ],
        );

        b.add_table_leaf(
            "mce_record",
            "CREATE TABLE mce_record (id INTEGER PRIMARY KEY, timestamp TEXT, mcgcap INTEGER, mcgstatus INTEGER, status INTEGER, addr INTEGER, misc INTEGER, ip INTEGER, tsc INTEGER, walltime INTEGER, cpu INTEGER, cpuid INTEGER, apicid INTEGER, socketid INTEGER, cs INTEGER, bank INTEGER, cpuvendor INTEGER, bank_name TEXT, error_msg TEXT, mcgstatus_msg TEXT, mcistatus_msg TEXT, mcastatus_msg TEXT, user_action TEXT, mc_location TEXT)",
            &[(
                10,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("2026-12-14 14:20:00 +0000".to_string()),
                    SqliteValue::Integer(0x1c14),
                    SqliteValue::Integer(0x5),
                    // VAL(63) | UC(61) | EN(60) | PCC(57) | low code 0x0090
                    SqliteValue::Integer(0xb200_0000_0000_0090_u64 as i64),
                    SqliteValue::Integer(0x1234_5000),
                    SqliteValue::Integer(0x86),
                    SqliteValue::Integer(0),
                    SqliteValue::Integer(999_999),
                    SqliteValue::Integer(1_765_722_000),
                    SqliteValue::Integer(12),
                    SqliteValue::Integer(0),
                    SqliteValue::Integer(12),
                    SqliteValue::Integer(0),
                    SqliteValue::Integer(0),
                    SqliteValue::Integer(4),
                    SqliteValue::Integer(0),
                    SqliteValue::Text("IMC0".to_string()),
                    SqliteValue::Text("Uncorrected memory read error".to_string()),
                    SqliteValue::Text("MCIP".to_string()),
                    SqliteValue::Text("Uncorrected_error Processor_context_corrupt".to_string()),
                    SqliteValue::Text("Memory_read_error".to_string()),
                    SqliteValue::Text("Action required".to_string()),
                    SqliteValue::Text("socket=0 channel=1".to_string()),
                ],
            )],
        );

        b.add_table_leaf(
            "aer_event",
            "CREATE TABLE aer_event (id INTEGER PRIMARY KEY, timestamp TEXT, dev_name TEXT, err_type TEXT, err_msg TEXT)",
            &[(
                3,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("2026-12-14 14:25:00 +0000".to_string()),
                    SqliteValue::Text("0000:81:00.0".to_string()),
                    SqliteValue::Text("Fatal".to_string()),
                    SqliteValue::Text("Surprise Down".to_string()),
                ],
            )],
        );

        b.add_table_leaf(
            "memory_failure_event",
            "CREATE TABLE memory_failure_event (id INTEGER PRIMARY KEY, timestamp TEXT, pfn TEXT, page_type TEXT, action_result TEXT)",
            &[(
                4,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("2026-12-14 14:26:00 +0000".to_string()),
                    SqliteValue::Text("0x45a12".to_string()),
                    SqliteValue::Text("dirty LRU page".to_string()),
                    SqliteValue::Text("Recovered".to_string()),
                ],
            )],
        );

        b.add_table_leaf(
            "disk_errors",
            "CREATE TABLE disk_errors (id INTEGER PRIMARY KEY, timestamp TEXT, dev TEXT, sector INTEGER, nr_sector INTEGER, error INTEGER, rwbs TEXT, cmd TEXT)",
            &[(
                5,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("2026-12-14 14:27:00 +0000".to_string()),
                    SqliteValue::Text("8:0".to_string()),
                    SqliteValue::Integer(204_800),
                    SqliteValue::Integer(8),
                    SqliteValue::Integer(-5),
                    SqliteValue::Text("R".to_string()),
                    SqliteValue::Text("READ_10".to_string()),
                ],
            )],
        );

        b.add_table_leaf(
            "extlog_event",
            "CREATE TABLE extlog_event (id INTEGER PRIMARY KEY, timestamp TEXT, etype TEXT, error_count INTEGER, severity TEXT, address INTEGER, fru_id TEXT, fru_text TEXT, cper_data BLOB)",
            &[(
                6,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("2026-12-14 14:28:00 +0000".to_string()),
                    SqliteValue::Text("memory error".to_string()),
                    SqliteValue::Integer(2),
                    SqliteValue::Text("Corrected".to_string()),
                    SqliteValue::Integer(0x8800_0000),
                    SqliteValue::Text("00000000-0000-0000-0000-000000000001".to_string()),
                    SqliteValue::Text("DIMM_C1".to_string()),
                    SqliteValue::Blob(vec![1, 2, 3, 4]),
                ],
            )],
        );

        b.add_table_leaf(
            "non_standard_event",
            "CREATE TABLE non_standard_event (id INTEGER PRIMARY KEY, timestamp TEXT, sec_type TEXT, fru_id TEXT, fru_text TEXT, severity TEXT)",
            &[(
                7,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("2026-12-14 14:29:00 +0000".to_string()),
                    SqliteValue::Text("oem-platform-err".to_string()),
                    SqliteValue::Text("fru-0".to_string()),
                    SqliteValue::Text("RISER_1".to_string()),
                    SqliteValue::Text("Fatal".to_string()),
                ],
            )],
        );

        (b.finish(), mc_root)
    }

    #[test]
    fn decodes_all_seven_rasdaemon_tables_with_utc_normalization() {
        let (db, _) = build_full_rasdaemon_fixture();
        let report = decode_rasdaemon_db(&db, None, 100).expect("decode full rasdaemon db");

        assert_eq!(report.tables_found.len(), 7);
        assert!(!report.truncated);
        assert_eq!(report.events.len(), 8);

        // mc_event #1: Corrected (+0900 -> UTC)
        let mc_ce = &report.events[0];
        assert_eq!(mc_ce.table, "mc_event");
        assert_eq!(mc_ce.event_kind, RasEventKind::MemoryCorrected);
        assert_eq!(mc_ce.severity, DiagnosticSeverity::Warning);
        assert_eq!(mc_ce.timestamp.as_deref(), Some("2026-12-14T14:15:01Z"));
        assert_eq!(mc_ce.dedup_key, "edac:ce:mc0:dimm_a1");

        // mc_event #2: Uncorrected
        let mc_ue = &report.events[1];
        assert_eq!(mc_ue.event_kind, RasEventKind::MemoryUncorrected);
        assert_eq!(mc_ue.severity, DiagnosticSeverity::Critical);
        assert_eq!(mc_ue.dedup_key, "edac:ue:mc1:dimm_b2");

        // mce_record
        let mce = &report.events[2];
        assert_eq!(mce.table, "mce_record");
        assert_eq!(mce.event_kind, RasEventKind::Mce);
        assert_eq!(mce.severity, DiagnosticSeverity::Critical);
        assert_eq!(mce.dedup_key, "mce:bank4:addr0x12345000");

        // aer_event
        let aer = &report.events[3];
        assert_eq!(aer.table, "aer_event");
        assert_eq!(aer.event_kind, RasEventKind::PcieAer);
        assert_eq!(aer.severity, DiagnosticSeverity::Critical);
        assert_eq!(aer.dedup_key, "pcie_aer:fatal:0000:81:00.0");

        // extlog_event
        let ext = &report.events[4];
        assert_eq!(ext.table, "extlog_event");
        assert_eq!(ext.event_kind, RasEventKind::Extlog);
        assert_eq!(ext.severity, DiagnosticSeverity::Warning);

        // memory_failure_event
        let mf = &report.events[5];
        assert_eq!(mf.table, "memory_failure_event");
        assert_eq!(mf.event_kind, RasEventKind::MemoryFailure);
        assert_eq!(mf.severity, DiagnosticSeverity::Critical);
        assert!(mf.summary.contains("0x45a12"));

        // disk_errors
        let disk = &report.events[6];
        assert_eq!(disk.table, "disk_errors");
        assert_eq!(disk.event_kind, RasEventKind::DiskError);
        assert_eq!(disk.severity, DiagnosticSeverity::Critical);
        assert!(disk.summary.contains("dev=8:0"));

        // non_standard_event
        let ns = &report.events[7];
        assert_eq!(ns.table, "non_standard_event");
        assert_eq!(ns.event_kind, RasEventKind::NonStandard);
        assert_eq!(ns.severity, DiagnosticSeverity::Critical);
    }

    #[test]
    fn decodes_committed_wal_mc_event_and_marks_truncation() {
        let (db, mc_root) = build_full_rasdaemon_fixture();

        // Construct a WAL replacement for mc_event root page with 3 rows instead of 2.
        let mut wal_gen = SqliteFixtureBuilder::new(4096);
        let _ = wal_gen.add_table_leaf(
            "mc_event",
            "CREATE TABLE mc_event (id INTEGER PRIMARY KEY, timestamp TEXT, err_count INTEGER, err_type TEXT, err_msg TEXT, label TEXT, mc INTEGER, top_layer INTEGER, middle_layer INTEGER, lower_layer INTEGER, address INTEGER, driver_detail TEXT)",
            &[
                (
                    1,
                    vec![
                        SqliteValue::Null,
                        SqliteValue::Text("2026-12-14 23:15:01 +0900".to_string()),
                        SqliteValue::Integer(1),
                        SqliteValue::Text("Corrected".to_string()),
                        SqliteValue::Text("old".to_string()),
                        SqliteValue::Text("DIMM_A1".to_string()),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Text(String::new()),
                    ],
                ),
                (
                    2,
                    vec![
                        SqliteValue::Null,
                        SqliteValue::Text("2026-12-14 23:18:10 +0900".to_string()),
                        SqliteValue::Integer(1),
                        SqliteValue::Text("Corrected".to_string()),
                        SqliteValue::Text("mid".to_string()),
                        SqliteValue::Text("DIMM_A1".to_string()),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Text(String::new()),
                    ],
                ),
                (
                    3,
                    vec![
                        SqliteValue::Null,
                        SqliteValue::Text("2026-12-14 23:55:00 +0900".to_string()),
                        SqliteValue::Integer(2),
                        SqliteValue::Text("Uncorrected".to_string()),
                        SqliteValue::Text("wal-latest-ue".to_string()),
                        SqliteValue::Text("DIMM_D1".to_string()),
                        SqliteValue::Integer(2),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0),
                        SqliteValue::Integer(0x9900_0000),
                        SqliteValue::Text("from-wal".to_string()),
                    ],
                ),
            ],
        );
        let new_mc_page = wal_gen.page_slice(mc_root).to_vec();
        let wal = build_wal(
            4096,
            false,
            0x2233_4455,
            0x6677_8899,
            &[(mc_root, 8, new_mc_page)],
        );

        // Cap at max_rows_per_table = 1 -> should pick the latest WAL row (rowid 3) and mark truncated.
        let report = decode_rasdaemon_db(&db, Some(&wal), 1).expect("decode with WAL + cap");
        assert!(report.truncated);
        let mc_events: Vec<&RasEvent> = report
            .events
            .iter()
            .filter(|e| e.table == "mc_event")
            .collect();
        assert_eq!(mc_events.len(), 1);
        assert_eq!(mc_events[0].rowid, 3);
        assert_eq!(mc_events[0].event_kind, RasEventKind::MemoryUncorrected);
        assert!(mc_events[0].summary.contains("wal-latest-ue"));
    }

    #[test]
    fn resilient_to_el7_subset_schema_with_fewer_columns() {
        // Older EL7 rasdaemon schema may only have mc_event with a subset of columns.
        let mut b = SqliteFixtureBuilder::new(4096);
        b.add_table_leaf(
            "mc_event",
            "CREATE TABLE mc_event (id INTEGER PRIMARY KEY, timestamp TEXT, err_type TEXT, label TEXT, mc INTEGER)",
            &[(
                1,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("2026-12-10 08:00:00".to_string()),
                    SqliteValue::Text("Corrected".to_string()),
                    SqliteValue::Text("CPU0_DIMM0".to_string()),
                    SqliteValue::Integer(0),
                ],
            )],
        );
        let db = b.finish();
        let report = decode_rasdaemon_db(&db, None, 50).expect("decode minimal EL7 schema");
        assert_eq!(report.tables_found, vec!["mc_event"]);
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.events[0].event_kind, RasEventKind::MemoryCorrected);
        assert_eq!(report.events[0].dedup_key, "edac:ce:mc0:cpu0_dimm0");
    }

    #[test]
    fn parse_iso_and_tz_offset_handle_non_ascii_without_panicking() {
        assert_eq!(
            parse_iso_or_ras_datetime_to_utc("2026-12-14T12:34:\u{3042}Z"),
            None
        );
        assert_eq!(parse_tz_offset_seconds("+09:\u{3042}"), None);
        assert_eq!(parse_tz_offset_seconds("-\u{3042}:00"), None);
    }
}

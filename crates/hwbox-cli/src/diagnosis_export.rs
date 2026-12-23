//! Structured diagnosis Markdown (`DIAGNOSIS.md`), telemetry tail CSV (`telemetry_tail.csv`),
//! shared health lamp computation, and report language selection for `hwbox grab` bundles.

use std::cmp::Ordering;
use std::fmt::Write as _;

use hwbox_decode::time_window::parse_rfc3339_utc;
use hwbox_proto::diagnostics::{DiagnosticFault, DiagnosticSeverity};
use hwbox_proto::ingest::{
    IngestFrameV1, FRAME_TYPE_FAULT_PULSE, FRAME_TYPE_MARKER, FRAME_TYPE_TELEMETRY,
};
use hwbox_proto::neutral::scrub_brand_tokens_for_neutral_mode;
use hwbox_proto::report::{
    format_utc_iso8601, GrabManifestV1, HardwareHealthSummary, HealthState, IncidentReport,
    LiveSnapshotV1, OcPostureStatus, RebootCategory, VerdictPriority,
};

/// Maximum number of recent telemetry frames retained by [`extract_telemetry_rows`].
pub const MAX_TELEMETRY_ROWS: usize = 600;

/// Exact CSV header row emitted by [`render_telemetry_tail_csv`].
pub const TELEMETRY_CSV_HEADER: &str = "seq,wall_utc,pkg_power_w,psu_input_w,cpu_temp_c,dimm_temp_c,vrm_temp_c,core_freq_mhz,vcore_mv,cpu_busy_pct,throttle_flags,frame_type";

const MAX_DISPLAY_INCIDENTS: usize = 10;
const MAX_DISPLAY_EVIDENCE_ITEMS: usize = 12;

/// Output language for human-facing diagnostic exports (`DIAGNOSIS.md` / `REPORT.html`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReportLang {
    #[default]
    Zh,
    En,
}

impl ReportLang {
    /// Parse a `--lang` value (`zh`/`zh-cn` or `en`/`en-us`, trimmed ASCII case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "zh" | "zh-cn" => Ok(Self::Zh),
            "en" | "en-us" => Ok(Self::En),
            _ => Err(format!(
                "invalid --lang value '{raw}': invalid_lang (expected zh or en)"
            )),
        }
    }

    /// Canonical lowercase CLI/schema string representation (`"zh"` or `"en"`).
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zh => "zh",
            Self::En => "en",
        }
    }
}

/// Normalized single-frame telemetry row shared by `telemetry_tail.csv` and inline SVG charts.
#[derive(Debug, Clone, PartialEq)]
pub struct TelemetrySampleRow {
    pub seq: u64,
    pub wall_utc: String,
    pub pkg_power_w: Option<f64>,
    pub psu_input_w: Option<f64>,
    pub cpu_temp_c: Option<f64>,
    pub dimm_temp_c: Option<f64>,
    pub vrm_temp_c: Option<f64>,
    pub core_freq_mhz: Option<u32>,
    pub vcore_mv: Option<u32>,
    pub cpu_busy_pct: Option<f64>,
    pub throttle_flags: u32,
    pub frame_type: String,
}

/// Overall single-glance health lamp shared by `DIAGNOSIS.md` and `REPORT.html`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthLamp {
    Green,
    Yellow,
    Red,
}

fn frame_type_label(frame_type: u16) -> String {
    match frame_type {
        FRAME_TYPE_TELEMETRY => "telemetry".to_string(),
        FRAME_TYPE_MARKER => "marker".to_string(),
        FRAME_TYPE_FAULT_PULSE => "fault_pulse".to_string(),
        other => format!("type_{other}"),
    }
}

/// Extract normalized telemetry rows from decoded `IngestFrameV1` frames.
///
/// Frames are sorted deterministically by `(seq, mono_ns)` and capped to the latest 600 rows.
/// Missing sensors (`presence_mask` bit unset) remain `None` rather than fabricating zeros.
pub fn extract_telemetry_rows(frames: &[IngestFrameV1]) -> Vec<TelemetrySampleRow> {
    if frames.is_empty() {
        return Vec::new();
    }

    let mut ordered: Vec<&IngestFrameV1> = frames.iter().collect();
    ordered.sort_by_key(|f| (f.seq, f.mono_ns));

    if ordered.len() > MAX_TELEMETRY_ROWS {
        let start = ordered.len() - MAX_TELEMETRY_ROWS;
        ordered.drain(0..start);
    }

    ordered
        .into_iter()
        .map(|f| {
            let wall_utc = if f.wall_ns > 0 {
                format_utc_iso8601(f.wall_ns.div_euclid(1_000_000_000))
            } else {
                String::new()
            };
            TelemetrySampleRow {
                seq: f.seq,
                wall_utc,
                pkg_power_w: f.pkg_power_mw_opt().map(|v| f64::from(v) / 1000.0),
                psu_input_w: f.psu_input_mw_opt().map(|v| f64::from(v) / 1000.0),
                cpu_temp_c: f.cpu_temp_max_mc_opt().map(|v| f64::from(v) / 1000.0),
                dimm_temp_c: f.dimm_temp_max_mc_opt().map(|v| f64::from(v) / 1000.0),
                vrm_temp_c: f.vrm_temp_max_mc_opt().map(|v| f64::from(v) / 1000.0),
                core_freq_mhz: f.core_mhz_max_opt().or_else(|| f.core_mhz_avg_opt()),
                vcore_mv: f.vcore_mv_opt(),
                cpu_busy_pct: f.cpu_busy_bp_opt().map(|v| f64::from(v) / 100.0),
                throttle_flags: f.throttle_flags_opt().unwrap_or(0),
                frame_type: frame_type_label(f.frame_type),
            }
        })
        .collect()
}

/// Deterministically downsample rows to at most `max_rows` evenly-spaced samples.
///
/// When `max_rows >= 2` and `rows.len() > max_rows`, both the first and last row are always
/// preserved with strictly increasing indices computed using integer arithmetic only.
pub fn downsample_rows(rows: &[TelemetrySampleRow], max_rows: usize) -> Vec<&TelemetrySampleRow> {
    if rows.is_empty() || max_rows == 0 {
        return Vec::new();
    }
    if rows.len() <= max_rows {
        return rows.iter().collect();
    }
    if max_rows == 1 {
        return vec![&rows[rows.len() - 1]];
    }

    let last_idx = rows.len() - 1;
    let denom = (max_rows - 1) as u128;
    let mut out = Vec::with_capacity(max_rows);
    for i in 0..max_rows {
        let idx = if i == max_rows - 1 {
            last_idx
        } else {
            ((i as u128) * (last_idx as u128) / denom) as usize
        };
        out.push(&rows[idx]);
    }
    out
}

fn format_opt_f64_1(val: Option<f64>) -> String {
    match val {
        Some(v) if v.is_finite() => {
            let clean = if v == 0.0 { 0.0 } else { v };
            format!("{clean:.1}")
        }
        _ => String::new(),
    }
}

fn format_opt_f64_2(val: Option<f64>) -> String {
    match val {
        Some(v) if v.is_finite() => {
            let clean = if v == 0.0 { 0.0 } else { v };
            format!("{clean:.2}")
        }
        _ => String::new(),
    }
}

fn format_opt_u32(val: Option<u32>) -> String {
    val.map(|v| v.to_string()).unwrap_or_default()
}

fn csv_escape_string_cell(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let first = raw.as_bytes()[0];
    let needs_formula_guard = matches!(first, b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r');
    let normalized = if raw.contains('\r') {
        raw.replace("\r\n", "\n").replace('\r', " ")
    } else {
        raw.to_string()
    };
    let guarded = if needs_formula_guard {
        format!("'{normalized}")
    } else {
        normalized
    };
    if guarded.contains([',', '"', '\n']) {
        let escaped = guarded.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        guarded
    }
}

/// Render normalized telemetry rows as pure-LF UTF-8 (no BOM) RFC 4180 CSV bytes.
///
/// Empty `rows` or `max_rows == Some(0)` cleanly emits the header row followed by `\n`.
pub fn render_telemetry_tail_csv(rows: &[TelemetrySampleRow], max_rows: Option<usize>) -> Vec<u8> {
    let selected: Vec<&TelemetrySampleRow> = match max_rows {
        Some(limit) => downsample_rows(rows, limit),
        None => rows.iter().collect(),
    };

    let mut out = String::with_capacity(TELEMETRY_CSV_HEADER.len() + 1 + selected.len() * 88);
    out.push_str(TELEMETRY_CSV_HEADER);
    out.push('\n');

    for r in selected {
        let wall_cell = csv_escape_string_cell(&r.wall_utc);
        let pkg_cell = format_opt_f64_2(r.pkg_power_w);
        let psu_cell = format_opt_f64_2(r.psu_input_w);
        let cpu_t_cell = format_opt_f64_1(r.cpu_temp_c);
        let dimm_t_cell = format_opt_f64_1(r.dimm_temp_c);
        let vrm_t_cell = format_opt_f64_1(r.vrm_temp_c);
        let freq_cell = format_opt_u32(r.core_freq_mhz);
        let vcore_cell = format_opt_u32(r.vcore_mv);
        let busy_cell = format_opt_f64_2(r.cpu_busy_pct);
        let frame_cell = csv_escape_string_cell(&r.frame_type);

        let _ = writeln!(
            out,
            "{},{wall_cell},{pkg_cell},{psu_cell},{cpu_t_cell},{dimm_t_cell},{vrm_t_cell},{freq_cell},{vcore_cell},{busy_cell},0x{:08x},{frame_cell}",
            r.seq, r.throttle_flags
        );
    }

    out.into_bytes()
}

fn is_hardware_health_red(hh: &HardwareHealthSummary) -> bool {
    matches!(hh.ecc, HealthState::Errors | HealthState::Degraded)
        || matches!(hh.nvme, HealthState::Errors | HealthState::Degraded)
        || matches!(hh.pcie_aer, HealthState::Errors | HealthState::Degraded)
        || matches!(hh.psu, HealthState::Errors | HealthState::Degraded)
}

fn red_hardware_subsystems(hh: &HardwareHealthSummary) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if matches!(hh.ecc, HealthState::Errors | HealthState::Degraded) {
        bad.push("ECC");
    }
    if matches!(hh.nvme, HealthState::Errors | HealthState::Degraded) {
        bad.push("NVMe");
    }
    if matches!(hh.pcie_aer, HealthState::Errors | HealthState::Degraded) {
        bad.push("PCIe AER");
    }
    if matches!(hh.psu, HealthState::Errors | HealthState::Degraded) {
        bad.push("PSU");
    }
    bad
}

fn is_benign_or_ops_incident(inc: &IncidentReport) -> bool {
    inc.verdict.category == RebootCategory::GracefulShutdown
        || (inc.verdict.priority == VerdictPriority::P0
            && inc.verdict.category == RebootCategory::RemoteBmcReset
            && inc.verdict.recovered_via.is_none())
}

fn is_fatal_non_benign_incident(inc: &IncidentReport) -> bool {
    !is_benign_or_ops_incident(inc)
        && matches!(
            inc.verdict.priority,
            VerdictPriority::P0 | VerdictPriority::P1 | VerdictPriority::P2 | VerdictPriority::P3
        )
}

fn is_warning_non_benign_incident(inc: &IncidentReport) -> bool {
    !is_benign_or_ops_incident(inc) && !is_fatal_non_benign_incident(inc)
}

fn is_deasserted_fault(fault: &DiagnosticFault) -> bool {
    let src = fault.source.to_ascii_lowercase();
    let is_sel = src.contains("sel") || src.contains("bmc") || src.contains("ipmi");
    if !is_sel {
        return false;
    }
    let s = fault.summary.to_ascii_lowercase();
    let r = fault.raw_excerpt.to_ascii_lowercase();
    let id = fault.id.to_ascii_lowercase();
    if s.contains("psu_presence")
        || s.contains("psu presence")
        || s.contains("power supply presence")
        || s.contains("presence detected")
        || id.contains("psu_presence")
    {
        return false;
    }
    s.contains("deasserted")
        || s.contains("de-asserted")
        || s.contains("deassertion")
        || r.contains("deasserted")
        || r.contains("de-asserted")
        || r.contains("deassertion")
        || r.contains("is_deassert=true")
        || id.contains("deassert")
}

fn is_out_of_window_sel_fault(fault: &DiagnosticFault) -> bool {
    let src = fault.source.to_ascii_lowercase();
    let is_sel = src.contains("sel") || src.contains("bmc") || src.contains("ipmi");
    if !is_sel {
        return false;
    }
    let s = fault.summary.to_ascii_lowercase();
    let r = fault.raw_excerpt.to_ascii_lowercase();
    let id = fault.id.to_ascii_lowercase();
    s.contains("out_of_window")
        || s.contains("out-of-window")
        || s.contains("outside window")
        || s.contains("outside time window")
        || r.contains("out_of_window")
        || r.contains("out-of-window")
        || r.contains("outside window")
        || r.contains("outside time window")
        || id.contains("out_of_window")
        || id.contains("out-of-window")
}

pub(crate) fn is_active_anomaly_fault(fault: &DiagnosticFault) -> bool {
    fault.severity != DiagnosticSeverity::Info
        && !is_deasserted_fault(fault)
        && !is_out_of_window_sel_fault(fault)
}

/// Compute the canonical Green/Yellow/Red health lamp shared by `DIAGNOSIS.md` and `REPORT.html`.
pub fn compute_health_lamp(live: &LiveSnapshotV1, incidents: &[IncidentReport]) -> HealthLamp {
    let has_hw_storm = live
        .userspace_crashes
        .as_ref()
        .is_some_and(|u| u.suspected_hw_storm);
    let has_bad_hh = live
        .hardware_health
        .as_ref()
        .is_some_and(is_hardware_health_red);
    let has_fatal_incident = incidents.iter().any(is_fatal_non_benign_incident);

    if !live.mca_faults.is_empty()
        || !live.software_faults.is_empty()
        || has_hw_storm
        || has_bad_hh
        || has_fatal_incident
    {
        return HealthLamp::Red;
    }

    let is_overclocked = live
        .oc_posture
        .as_ref()
        .is_some_and(|oc| oc.status == OcPostureStatus::Overclocked);
    let has_degraded_collector = live.collectors.values().any(|c| c.status.is_degraded());
    let has_active_timeline_fault = live.fault_timeline.iter().any(is_active_anomaly_fault);
    let has_warning_incident = incidents.iter().any(is_warning_non_benign_incident);

    if !live.warnings.is_empty()
        || is_overclocked
        || has_degraded_collector
        || has_active_timeline_fault
        || has_warning_incident
    {
        return HealthLamp::Yellow;
    }

    HealthLamp::Green
}

fn lamp_badge(lamp: HealthLamp, lang: ReportLang) -> &'static str {
    match (lamp, lang) {
        (HealthLamp::Green, ReportLang::Zh) => "[正常 / GREEN]",
        (HealthLamp::Yellow, ReportLang::Zh) => "[关注 / YELLOW]",
        (HealthLamp::Red, ReportLang::Zh) => "[异常 / RED]",
        (HealthLamp::Green, ReportLang::En) => "[HEALTHY / GREEN]",
        (HealthLamp::Yellow, ReportLang::En) => "[ATTENTION / YELLOW]",
        (HealthLamp::Red, ReportLang::En) => "[CRITICAL / RED]",
    }
}

fn sanitize_md_inline(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' | '\t' | ' ' => {
                if !out.is_empty() && !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            }
            c if c.is_control() => {}
            c => {
                out.push(c);
                prev_space = false;
            }
        }
    }
    out.trim().to_string()
}

fn escape_md_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        match ch {
            '|' => {
                out.push_str("\\|");
                prev_space = false;
            }
            '\r' | '\n' | '\t' | ' ' => {
                if !out.is_empty() && !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            }
            '`' => {
                out.push('\'');
                prev_space = false;
            }
            c if c.is_control() => {}
            c => {
                out.push(c);
                prev_space = false;
            }
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "-".to_string()
    } else {
        trimmed.to_string()
    }
}

fn collect_missing_sensors(live: &LiveSnapshotV1) -> Vec<String> {
    let mut missing = Vec::new();
    let push_unique = |list: &mut Vec<String>, name: &str| {
        if !list.iter().any(|existing| existing == name) {
            list.push(name.to_string());
        }
    };

    if let Some(ref bts) = live.blackbox_tail {
        for m in &bts.missing_metrics {
            let clean = sanitize_md_inline(m);
            if !clean.is_empty() {
                push_unique(&mut missing, &clean);
            }
        }
        if bts.pkg_power_w.is_none() {
            push_unique(&mut missing, "pkg_power_w");
        }
        if bts.psu_input_w.is_none() {
            push_unique(&mut missing, "psu_input_w");
        }
        if bts.cpu_temp_c.is_none() {
            push_unique(&mut missing, "cpu_temp_c");
        }
        if bts.dimm_temp_c.is_none() {
            push_unique(&mut missing, "dimm_temp_c");
        }
        if bts.vrm_temp_c.is_none() {
            push_unique(&mut missing, "vrm_temp_c");
        }
        if bts.core_freq_mhz.is_none() {
            push_unique(&mut missing, "core_freq_mhz");
        }
        if bts.min_vcore_mv.is_none() {
            push_unique(&mut missing, "vcore_mv");
        }
    } else {
        for name in [
            "pkg_power_w",
            "psu_input_w",
            "cpu_temp_c",
            "dimm_temp_c",
            "vrm_temp_c",
            "core_freq_mhz",
            "vcore_mv",
        ] {
            push_unique(&mut missing, name);
        }
    }

    missing
}

fn build_attribution_summary(
    lamp: HealthLamp,
    live: &LiveSnapshotV1,
    incidents: &[IncidentReport],
    active_faults: &[&DiagnosticFault],
    lang: ReportLang,
) -> String {
    let mut reasons = Vec::new();

    if !live.mca_faults.is_empty() {
        let ue_cnt = live.mca_faults.iter().filter(|m| m.uncorrected).count();
        match lang {
            ReportLang::Zh => reasons.push(format!(
                "检测到 {} 条活跃 MCA 硬件异常（UE={}）",
                live.mca_faults.len(),
                ue_cnt
            )),
            ReportLang::En => reasons.push(format!(
                "{} active MCA hardware fault(s) (UE={ue_cnt})",
                live.mca_faults.len()
            )),
        }
    }
    if !live.software_faults.is_empty() {
        let hw_corr = live
            .software_faults
            .iter()
            .filter(|s| s.suspected_hw_corruption)
            .count();
        match lang {
            ReportLang::Zh => reasons.push(format!(
                "检测到 {} 条内核异常（疑似硬件损坏={}）",
                live.software_faults.len(),
                hw_corr
            )),
            ReportLang::En => reasons.push(format!(
                "{} kernel software fault(s) (suspected_hw_corruption={hw_corr})",
                live.software_faults.len()
            )),
        }
    }
    if let Some(ref u) = live.userspace_crashes {
        if u.suspected_hw_storm {
            match lang {
                ReportLang::Zh => reasons.push(format!(
                    "用户态多进程崩溃风暴（SDC 嫌疑，total={}）",
                    u.total_crashes
                )),
                ReportLang::En => reasons.push(format!(
                    "multi-binary userspace crash storm (SDC suspect, total={})",
                    u.total_crashes
                )),
            }
        }
    }
    if let Some(ref hh) = live.hardware_health {
        let bad = red_hardware_subsystems(hh);
        if !bad.is_empty() {
            match lang {
                ReportLang::Zh => {
                    reasons.push(format!("硬件健康子系统异常：{}", bad.join(", ")));
                }
                ReportLang::En => {
                    reasons.push(format!(
                        "degraded/error hardware subsystem(s): {}",
                        bad.join(", ")
                    ));
                }
            }
        }
    }
    if let Some(fatal) = incidents.iter().find(|i| is_fatal_non_benign_incident(i)) {
        let attr = fatal
            .attribution
            .as_ref()
            .map(|a| a.primary.as_str())
            .unwrap_or("unattributed");
        match lang {
            ReportLang::Zh => reasons.push(format!(
                "存在致命/高优事件 {} {}（归因={}）",
                fatal.verdict.priority.as_str(),
                fatal.verdict.category.as_str(),
                attr
            )),
            ReportLang::En => reasons.push(format!(
                "non-benign incident {} {} (attribution={attr})",
                fatal.verdict.priority.as_str(),
                fatal.verdict.category.as_str()
            )),
        }
    }

    if reasons.is_empty() && lamp == HealthLamp::Yellow {
        if live
            .oc_posture
            .as_ref()
            .is_some_and(|oc| oc.status == OcPostureStatus::Overclocked)
        {
            match lang {
                ReportLang::Zh => {
                    reasons.push("平台处于超频/放宽功耗态（OC=overclocked）".to_string())
                }
                ReportLang::En => reasons.push("platform OC posture is overclocked".to_string()),
            }
        }
        if !live.warnings.is_empty() {
            match lang {
                ReportLang::Zh => {
                    reasons.push(format!("存在 {} 条 Doctor/实时告警", live.warnings.len()));
                }
                ReportLang::En => {
                    reasons.push(format!(
                        "{} Doctor/live warning(s) present",
                        live.warnings.len()
                    ));
                }
            }
        }
        let degraded = live
            .collectors
            .values()
            .filter(|c| c.status.is_degraded())
            .count();
        if degraded > 0 {
            match lang {
                ReportLang::Zh => {
                    reasons.push(format!("{degraded} 个采集器处于降级/超时/权限受限状态"))
                }
                ReportLang::En => reasons.push(format!(
                    "{degraded} collector(s) degraded/timeout/permission_denied"
                )),
            }
        }
        if !active_faults.is_empty() {
            match lang {
                ReportLang::Zh => reasons.push(format!(
                    "统一时间线含 {} 条非 benign 异常条目",
                    active_faults.len()
                )),
                ReportLang::En => reasons.push(format!(
                    "{} active non-benign fault_timeline entry(s)",
                    active_faults.len()
                )),
            }
        }
        if let Some(warn_inc) = incidents.iter().find(|i| is_warning_non_benign_incident(i)) {
            match lang {
                ReportLang::Zh => reasons.push(format!(
                    "存在待复核事件 {} {}",
                    warn_inc.verdict.priority.as_str(),
                    warn_inc.verdict.category.as_str()
                )),
                ReportLang::En => reasons.push(format!(
                    "warning/review incident {} {}",
                    warn_inc.verdict.priority.as_str(),
                    warn_inc.verdict.category.as_str()
                )),
            }
        }
    }

    if reasons.is_empty() {
        return match lang {
            ReportLang::Zh => "实时状态干净，无活跃硬件故障或 Doctor 告警，无异常重启事件".to_string(),
            ReportLang::En => {
                "clean live state, no active hardware faults, no Doctor warnings, and no abnormal incidents"
                    .to_string()
            }
        };
    }

    match lang {
        ReportLang::Zh => reasons.join("；"),
        ReportLang::En => reasons.join("; "),
    }
}

fn build_next_actions(
    lamp: HealthLamp,
    live: &LiveSnapshotV1,
    incidents: &[IncidentReport],
    lang: ReportLang,
) -> Vec<String> {
    let mut actions = Vec::new();
    match lamp {
        HealthLamp::Red => {
            if !live.mca_faults.is_empty()
                || live
                    .userspace_crashes
                    .as_ref()
                    .is_some_and(|u| u.suspected_hw_storm)
            {
                actions.push(match lang {
                    ReportLang::Zh => "优先复核 MCA / EDAC / SDC 证据；若处于超频或降压状态，恢复默认频率与电压后做回归压测。".to_string(),
                    ReportLang::En => "Review MCA/EDAC/SDC evidence first; if overclocked or undervolted, revert to stock frequency/voltage and rerun stability tests.".to_string(),
                });
            }
            if live
                .hardware_health
                .as_ref()
                .is_some_and(is_hardware_health_red)
            {
                actions.push(match lang {
                    ReportLang::Zh => "对照 BMC SEL、NVMe SMART 与 PCIe AER 计数定位具体槽位、内存通道或电源模块。".to_string(),
                    ReportLang::En => "Cross-check BMC SEL, NVMe SMART, and PCIe AER counters to isolate the failing slot, DIMM channel, or PSU module.".to_string(),
                });
            }
            if !live.software_faults.is_empty()
                || incidents.iter().any(is_fatal_non_benign_incident)
            {
                actions.push(match lang {
                    ReportLang::Zh => "结合近期事件目录与统一 UTC 时间线核对崩溃前 5 分钟功耗/温度/频率变化。".to_string(),
                    ReportLang::En => "Inspect the bundled incident records and unified UTC timeline against the 5-minute pre-crash power/temperature/frequency window.".to_string(),
                });
            }
        }
        HealthLamp::Yellow => {
            if live
                .oc_posture
                .as_ref()
                .is_some_and(|oc| oc.status == OcPostureStatus::Overclocked)
            {
                actions.push(match lang {
                    ReportLang::Zh => "当前为超频态，建议保留本次基线并在负载压测中持续观察 Vcore、PkgW 与温度余量。".to_string(),
                    ReportLang::En => "System is overclocked; retain this baseline and monitor Vcore, PkgW, and thermal headroom during load testing.".to_string(),
                });
            }
            if !live.warnings.is_empty() || live.collectors.values().any(|c| c.status.is_degraded())
            {
                actions.push(match lang {
                    ReportLang::Zh => "核查下方 Doctor 告警与降级采集器，确认权限、BMC 接口或传感器驱动是否完整。".to_string(),
                    ReportLang::En => "Review the Doctor warnings and degraded collectors below to verify permissions, BMC access, or sensor drivers.".to_string(),
                });
            }
            if actions.is_empty() {
                actions.push(match lang {
                    ReportLang::Zh => "复核时间线中的 warning/critical 历史条目与待查事件，确认是否与当前压测批次相关。".to_string(),
                    ReportLang::En => "Review historical warning/critical timeline entries and non-fatal incidents to confirm correlation with the current test batch.".to_string(),
                });
            }
        }
        HealthLamp::Green => {
            actions.push(match lang {
                ReportLang::Zh => "无需紧急处置；可保留本归档作为基线快照用于后续对比。".to_string(),
                ReportLang::En => "No urgent action required; retain this archive as a baseline snapshot for future comparison.".to_string(),
            });
        }
    }
    actions
}

struct UnifiedTimelineRow {
    epoch_s: Option<i64>,
    timestamp_display: String,
    source: String,
    severity: String,
    detail: String,
}

fn classify_timestamp(raw: Option<&str>) -> (Option<i64>, String) {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, "-".to_string());
    };
    match parse_rfc3339_utc(text) {
        Ok(epoch_s) => (Some(epoch_s), format_utc_iso8601(epoch_s)),
        Err(_) => (
            None,
            format!("{} [uncalibrated/local]", sanitize_md_inline(text)),
        ),
    }
}

fn build_unified_timeline(
    live: &LiveSnapshotV1,
    incidents: &[IncidentReport],
    active_faults: &[&DiagnosticFault],
) -> Vec<UnifiedTimelineRow> {
    let mut rows = Vec::new();

    for bh in &live.boot_history {
        let primary_ts = bh.start_utc.as_deref().or(bh.end_utc.as_deref());
        let (epoch_s, timestamp_display) = classify_timestamp(primary_ts);
        let severity = match bh.clean_shutdown {
            Some(false) => "warning",
            _ => "info",
        };
        let boot_short = bh
            .boot_id
            .as_deref()
            .map(|id| {
                let take = id.len().min(8);
                &id[..take]
            })
            .unwrap_or("-");
        let clean_str = match bh.clean_shutdown {
            Some(true) => "clean",
            Some(false) => "unclean",
            None => "unknown",
        };
        let end_note = match bh.end_utc.as_deref() {
            Some(end) if Some(end) != primary_ts => {
                format!(" end={}", sanitize_md_inline(end))
            }
            _ => String::new(),
        };
        rows.push(UnifiedTimelineRow {
            epoch_s,
            timestamp_display,
            source: format!("boot:{}", sanitize_md_inline(&bh.source)),
            severity: severity.to_string(),
            detail: format!(
                "offset={} boot={} shutdown={clean_str}{end_note}",
                bh.boot_offset,
                sanitize_md_inline(boot_short)
            ),
        });
    }

    for f in active_faults {
        let raw_ts = f.last_seen_at.as_deref().or(f.first_seen_at.as_deref());
        let (epoch_s, timestamp_display) = classify_timestamp(raw_ts);
        let scope_note = f.scope.as_str();
        let cat_note = f.category.as_str();
        rows.push(UnifiedTimelineRow {
            epoch_s,
            timestamp_display,
            source: sanitize_md_inline(&f.source),
            severity: f.severity.as_str().to_string(),
            detail: format!(
                "[{cat_note}|{scope_note}] x{} {}",
                f.count,
                sanitize_md_inline(&f.summary)
            ),
        });
    }

    for inc in incidents {
        let (epoch_s, timestamp_display) = if inc.created_at_s > 0 {
            (Some(inc.created_at_s), format_utc_iso8601(inc.created_at_s))
        } else {
            (None, "-".to_string())
        };
        let attr = inc
            .attribution
            .as_ref()
            .map(|a| a.primary.as_str())
            .unwrap_or("-");
        rows.push(UnifiedTimelineRow {
            epoch_s,
            timestamp_display,
            source: "incident".to_string(),
            severity: inc.verdict.priority.as_str().to_string(),
            detail: format!(
                "{} {} attr={} {}",
                sanitize_md_inline(&inc.incident_id),
                inc.verdict.category.as_str(),
                attr,
                sanitize_md_inline(&inc.verdict.summary)
            ),
        });
    }

    rows.sort_by(|a, b| match (a.epoch_s, b.epoch_s) {
        // Real RFC3339 UTC entries come first, sorted chronologically descending.
        (Some(ta), Some(tb)) => tb
            .cmp(&ta)
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.detail.cmp(&b.detail)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        // Un-zoned / unavailable timestamps are grouped cleanly at the bottom.
        (None, None) => a
            .timestamp_display
            .cmp(&b.timestamp_display)
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.detail.cmp(&b.detail)),
    });

    rows
}

fn format_opt_metric(val: Option<f64>, decimals: usize, unit: &str) -> String {
    match val {
        Some(v) if v.is_finite() => {
            let clean = if v == 0.0 { 0.0 } else { v };
            if decimals == 1 {
                format!("{clean:.1} {unit}")
            } else {
                format!("{clean:.2} {unit}")
            }
        }
        _ => "N/A".to_string(),
    }
}

fn format_duration_compact(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {rem}s")
    } else {
        format!("{rem}s")
    }
}

fn dedup_warnings(manifest: &GrabManifestV1, live: &LiveSnapshotV1) -> Vec<String> {
    let mut out = Vec::new();
    for raw in manifest.warnings.iter().chain(live.warnings.iter()) {
        let clean = sanitize_md_inline(raw);
        if !clean.is_empty() && !out.iter().any(|existing| existing == &clean) {
            out.push(clean);
        }
    }
    out
}

/// Render pure-LF UTF-8 (no BOM) `DIAGNOSIS.md` containing 4 structured sections:
/// 1. One-line health verdict lamp, primary attribution, and suggested next actions.
/// 2. Core hardware anomaly evidence (excluding benign info/deasserted/out-of-window SEL entries)
///    and missing sensor disclosure.
/// 3. Unified cross-source UTC timeline table (`boot_history`, active `fault_timeline`, incidents).
/// 4. Live telemetry overview, recent incidents quick view, and Doctor/collector warnings.
pub fn render_diagnosis_md(
    manifest: &GrabManifestV1,
    live: &LiveSnapshotV1,
    incidents: &[IncidentReport],
    lang: ReportLang,
    neutral: bool,
) -> String {
    let lamp = compute_health_lamp(live, incidents);
    let active_faults: Vec<&DiagnosticFault> = live
        .fault_timeline
        .iter()
        .filter(|f| is_active_anomaly_fault(f))
        .collect();
    let filtered_fault_count = live
        .fault_timeline
        .len()
        .saturating_sub(active_faults.len());
    let missing_sensors = collect_missing_sensors(live);
    let attribution = build_attribution_summary(lamp, live, incidents, &active_faults, lang);
    let actions = build_next_actions(lamp, live, incidents, lang);
    let timeline = build_unified_timeline(live, incidents, &active_faults);
    let warnings = dedup_warnings(manifest, live);

    // Never leak live hostname when manifest indicates redaction.
    let display_host = if manifest.redacted {
        "REDACTED-HOST"
    } else if !manifest.host_hostname.trim().is_empty() {
        manifest.host_hostname.as_str()
    } else {
        live.host.hostname.as_str()
    };

    let mut out = String::with_capacity(4096);

    // Title
    match lang {
        ReportLang::Zh => {
            out.push_str("# 硬件诊断速览 (DIAGNOSIS.md)\n\n");
        }
        ReportLang::En => {
            out.push_str("# Hardware Diagnosis Summary (DIAGNOSIS.md)\n\n");
        }
    }

    // Section 1: One-line health verdict lamp
    match lang {
        ReportLang::Zh => {
            out.push_str("## 1. 健康结论\n\n");
            let _ = writeln!(out, "**状态灯**：{}", lamp_badge(lamp, lang));
            let _ = writeln!(out, "**主要归因**：{}", sanitize_md_inline(&attribution));
            out.push_str("**建议动作**：\n");
        }
        ReportLang::En => {
            out.push_str("## 1. Health Verdict\n\n");
            let _ = writeln!(out, "**Status Lamp**: {}", lamp_badge(lamp, lang));
            let _ = writeln!(
                out,
                "**Primary Attribution**: {}",
                sanitize_md_inline(&attribution)
            );
            out.push_str("**Suggested Next Actions**:\n");
        }
    }
    for action in &actions {
        let _ = writeln!(out, "- {}", sanitize_md_inline(action));
    }
    out.push('\n');

    // Section 2: Core hardware anomaly evidence + missing sensors
    match lang {
        ReportLang::Zh => out.push_str("## 2. 核心硬件异常证据\n\n"),
        ReportLang::En => out.push_str("## 2. Core Hardware Anomaly Evidence\n\n"),
    }
    let mut evidence_count = 0usize;

    for mca in live.mca_faults.iter().take(MAX_DISPLAY_EVIDENCE_ITEMS) {
        evidence_count += 1;
        let sev = if mca.uncorrected { "UE" } else { "CE" };
        let bank = mca
            .bank
            .map(|b| format!("bank={b}"))
            .unwrap_or_else(|| "bank=N/A".to_string());
        let status = mca
            .status_hex
            .as_deref()
            .map(|s| format!("status={}", sanitize_md_inline(s)))
            .unwrap_or_else(|| "status=N/A".to_string());
        let cpu = mca
            .cpu_id
            .map(|c| format!("cpu={c}"))
            .unwrap_or_else(|| "cpu=N/A".to_string());
        let loc = match (mca.dimm_slot.as_deref(), mca.pcie_bdf.as_deref()) {
            (Some(d), _) => format!(" dimm={}", sanitize_md_inline(d)),
            (None, Some(p)) => format!(" pcie_bdf={}", sanitize_md_inline(p)),
            (None, None) => String::new(),
        };
        let _ = writeln!(
            out,
            "- **[MCA|{sev}|{}]** {} {bank} {status} {cpu}{loc} (source={})",
            mca.domain.as_str(),
            sanitize_md_inline(&mca.vendor),
            sanitize_md_inline(&mca.source)
        );
    }

    for sw in live.software_faults.iter().take(MAX_DISPLAY_EVIDENCE_ITEMS) {
        evidence_count += 1;
        let hw_tag = if sw.suspected_hw_corruption {
            " | suspected_hw_corruption"
        } else {
            ""
        };
        let module = sw
            .culprit_module
            .as_deref()
            .map(sanitize_md_inline)
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "- **[KERNEL|{}{hw_tag}]** module={module} source={} — {}",
            sw.kind.as_str(),
            sanitize_md_inline(&sw.source),
            sanitize_md_inline(&sw.raw_excerpt)
        );
    }

    if let Some(ref u) = live.userspace_crashes {
        if u.suspected_hw_storm || u.total_crashes > 0 {
            evidence_count += 1;
            let storm_tag = if u.suspected_hw_storm {
                "suspected_hw_storm=true"
            } else {
                "suspected_hw_storm=false"
            };
            let _ = writeln!(
                out,
                "- **[SDC/USERSPACE]** total={} segv={} sigill={} sigbus={} ptr_anom={} {storm_tag}",
                u.total_crashes,
                u.sigsegv_count,
                u.sigill_count,
                u.sigbus_count,
                u.pointer_anomaly_count
            );
        }
    }

    if let Some(ref hh) = live.hardware_health {
        let bad = red_hardware_subsystems(hh);
        if !bad.is_empty() {
            evidence_count += 1;
            let _ = writeln!(
                out,
                "- **[HEALTH]** {} — {}",
                bad.join(", "),
                sanitize_md_inline(&hh.summary_line)
            );
        }
    }

    for f in active_faults.iter().take(MAX_DISPLAY_EVIDENCE_ITEMS) {
        evidence_count += 1;
        let (_, ts_note) =
            classify_timestamp(f.last_seen_at.as_deref().or(f.first_seen_at.as_deref()));
        let _ = writeln!(
            out,
            "- **[{}|{}|{}]** {} ({ts_note}, x{}) — {}",
            f.severity.as_str().to_ascii_uppercase(),
            f.category.as_str(),
            f.scope.as_str(),
            sanitize_md_inline(&f.source),
            f.count,
            sanitize_md_inline(&f.summary)
        );
    }

    if evidence_count == 0 {
        match lang {
            ReportLang::Zh => out.push_str("- 未检测到活跃硬件异常证据。\n"),
            ReportLang::En => out.push_str("- No active hardware anomaly evidence detected.\n"),
        }
    }
    if filtered_fault_count > 0 {
        match lang {
            ReportLang::Zh => {
                let _ = writeln!(
                    out,
                    "- 说明：已过滤 {filtered_fault_count} 条 benign（info / deasserted / out-of-window BMC SEL）条目。"
                );
            }
            ReportLang::En => {
                let _ = writeln!(
                    out,
                    "- Note: filtered {filtered_fault_count} benign (info / deasserted / out-of-window BMC SEL) entries."
                );
            }
        }
    }
    if !missing_sensors.is_empty() {
        match lang {
            ReportLang::Zh => {
                let _ = writeln!(out, "- **缺失传感器**：`{}`", missing_sensors.join("`, `"));
            }
            ReportLang::En => {
                let _ = writeln!(
                    out,
                    "- **Missing Sensors**: `{}`",
                    missing_sensors.join("`, `")
                );
            }
        }
    }
    out.push('\n');

    // Section 3: Unified cross-source UTC timeline table
    match lang {
        ReportLang::Zh => {
            out.push_str("## 3. 统一跨源 UTC 时间线\n\n");
            out.push_str(
                "说明：真实 RFC3339 UTC 条目按时间倒序排列；无时区时间戳标记为 `[uncalibrated/local]` 并单独归于末尾，避免伪造为 `Z`。\n\n",
            );
            out.push_str("| 时间 (UTC / 标记) | 来源 | 级别 | 详情 |\n");
            out.push_str("| --- | --- | --- | --- |\n");
        }
        ReportLang::En => {
            out.push_str("## 3. Unified Cross-Source UTC Timeline\n\n");
            out.push_str(
                "Note: valid RFC3339 UTC entries are sorted newest-first; bare timestamps without timezone are labeled `[uncalibrated/local]` and grouped at the bottom so they never sort as `Z`.\n\n",
            );
            out.push_str("| Timestamp (UTC / Tag) | Source | Severity | Detail |\n");
            out.push_str("| --- | --- | --- | --- |\n");
        }
    }
    if timeline.is_empty() {
        let empty_label = match lang {
            ReportLang::Zh => "暂无记录",
            ReportLang::En => "none recorded",
        };
        let _ = writeln!(out, "| - | - | info | {empty_label} |");
    } else {
        for row in &timeline {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                escape_md_cell(&row.timestamp_display),
                escape_md_cell(&row.source),
                escape_md_cell(&row.severity),
                escape_md_cell(&row.detail)
            );
        }
    }
    out.push('\n');

    // Section 4: Live telemetry overview + recent incidents quick view + Doctor warnings
    match lang {
        ReportLang::Zh => out.push_str("## 4. 实时遥测、近期事件与告警\n\n"),
        ReportLang::En => out.push_str("## 4. Live Telemetry, Recent Incidents & Warnings\n\n"),
    }

    let uptime_str = live
        .uptime_s
        .map(|s| format!("{} ({s}s)", format_duration_compact(s)))
        .unwrap_or_else(|| "N/A".to_string());
    let oc_str = live
        .oc_posture
        .as_ref()
        .map(|o| o.status.as_str())
        .unwrap_or("N/A");
    let hh_str = live
        .hardware_health
        .as_ref()
        .map(|h| sanitize_md_inline(&h.summary_line))
        .unwrap_or_else(|| "N/A".to_string());
    let sb_str = match live.host.secure_boot {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown",
    };

    match lang {
        ReportLang::Zh => {
            out.push_str("### 主机与采集概览\n\n");
            let _ = writeln!(
                out,
                "- 主机：`{}` | 内核：`{}` | 架构：`{}`",
                sanitize_md_inline(display_host),
                sanitize_md_inline(&live.host.kernel),
                sanitize_md_inline(&live.host.arch)
            );
            let _ = writeln!(
                out,
                "- 采集时间：`{}` | Boot ID：`{}` | 运行时长：`{uptime_str}`",
                sanitize_md_inline(&manifest.captured_at_utc),
                sanitize_md_inline(&live.boot_id)
            );
            let _ = writeln!(
                out,
                "- 版本：`{}` | Secure Boot：`{sb_str}` | Lockdown：`{}` | 脱敏：`{}`",
                sanitize_md_inline(&manifest.hwbox_version),
                sanitize_md_inline(&live.host.lockdown),
                manifest.redacted
            );
            let _ = writeln!(out, "- OC 状态：`{oc_str}` | 硬件健康：{hh_str}");
        }
        ReportLang::En => {
            out.push_str("### Host & Capture Overview\n\n");
            let _ = writeln!(
                out,
                "- Host: `{}` | Kernel: `{}` | Arch: `{}`",
                sanitize_md_inline(display_host),
                sanitize_md_inline(&live.host.kernel),
                sanitize_md_inline(&live.host.arch)
            );
            let _ = writeln!(
                out,
                "- Captured: `{}` | Boot ID: `{}` | Uptime: `{uptime_str}`",
                sanitize_md_inline(&manifest.captured_at_utc),
                sanitize_md_inline(&live.boot_id)
            );
            let _ = writeln!(
                out,
                "- Version: `{}` | Secure Boot: `{sb_str}` | Lockdown: `{}` | Redacted: `{}`",
                sanitize_md_inline(&manifest.hwbox_version),
                sanitize_md_inline(&live.host.lockdown),
                manifest.redacted
            );
            let _ = writeln!(out, "- OC Posture: `{oc_str}` | Hardware Health: {hh_str}");
        }
    }
    if let Some(ref cid) = manifest.correlation_id {
        let _ = writeln!(out, "- Correlation ID: `{}`", sanitize_md_inline(cid));
    }

    if let Some(ref bts) = live.blackbox_tail {
        let prov = bts.provider_kind.as_deref().unwrap_or("unknown");
        let pstate = bts.provider_state.as_deref().unwrap_or("unknown");
        let pkg_str = format_opt_metric(bts.pkg_power_w, 2, "W");
        let psu_str = format_opt_metric(bts.psu_input_w, 2, "W");
        let cpu_t = format_opt_metric(bts.cpu_temp_c, 1, "C");
        let dimm_t = format_opt_metric(bts.dimm_temp_c, 1, "C");
        let vrm_t = format_opt_metric(bts.vrm_temp_c, 1, "C");
        let freq_str = bts
            .core_freq_mhz
            .map(|m| format!("{m} MHz"))
            .unwrap_or_else(|| "N/A".to_string());
        let vcore_str = bts
            .min_vcore_mv
            .map(|m| format!("{m} mV"))
            .unwrap_or_else(|| "N/A".to_string());
        match lang {
            ReportLang::Zh => {
                out.push_str("\n### 实时遥测尾部\n\n");
                let _ = writeln!(
                    out,
                    "- 采样源：`{}` (`{}`) | 匹配帧数：`{}`（窗口 `{}`s）",
                    sanitize_md_inline(prov),
                    sanitize_md_inline(pstate),
                    bts.matched_frames,
                    bts.window_sec
                );
                let _ = writeln!(
                    out,
                    "- PkgW：`{pkg_str}` | PSU：`{psu_str}` | CPU：`{cpu_t}` | DIMM：`{dimm_t}` | VRM：`{vrm_t}`"
                );
                let _ = writeln!(
                    out,
                    "- 频率：`{freq_str}` | 最低 Vcore：`{vcore_str}` | Throttle：`0x{:08x}`",
                    bts.throttle_flags
                );
            }
            ReportLang::En => {
                out.push_str("\n### Live Telemetry Tail\n\n");
                let _ = writeln!(
                    out,
                    "- Provider: `{}` (`{}`) | Matched Frames: `{}` (window `{}`s)",
                    sanitize_md_inline(prov),
                    sanitize_md_inline(pstate),
                    bts.matched_frames,
                    bts.window_sec
                );
                let _ = writeln!(
                    out,
                    "- PkgW: `{pkg_str}` | PSU: `{psu_str}` | CPU: `{cpu_t}` | DIMM: `{dimm_t}` | VRM: `{vrm_t}`"
                );
                let _ = writeln!(
                    out,
                    "- Freq: `{freq_str}` | Min Vcore: `{vcore_str}` | Throttle: `0x{:08x}`",
                    bts.throttle_flags
                );
            }
        }
    } else {
        match lang {
            ReportLang::Zh => {
                out.push_str("\n### 实时遥测尾部\n\n- 不可用（无当前启动周期黑匣子帧）。\n")
            }
            ReportLang::En => out.push_str(
                "\n### Live Telemetry Tail\n\n- Unavailable (no current-boot ring frames).\n",
            ),
        }
    }

    // Recent incidents quick view
    match lang {
        ReportLang::Zh => out.push_str("\n### 近期事件速览\n\n"),
        ReportLang::En => out.push_str("\n### Recent Incidents\n\n"),
    }
    if incidents.is_empty() {
        match lang {
            ReportLang::Zh => out.push_str("- 无历史异常事件。\n"),
            ReportLang::En => out.push_str("- None recorded.\n"),
        }
    } else {
        let mut sorted_inc: Vec<&IncidentReport> = incidents.iter().collect();
        sorted_inc.sort_by(|a, b| {
            b.created_at_s
                .cmp(&a.created_at_s)
                .then_with(|| b.incident_id.cmp(&a.incident_id))
        });
        match lang {
            ReportLang::Zh => {
                out.push_str("| Incident ID | 级别 | 类别 | 归因 | 摘要 |\n");
                out.push_str("| --- | --- | --- | --- | --- |\n");
            }
            ReportLang::En => {
                out.push_str("| Incident ID | Priority | Category | Attribution | Summary |\n");
                out.push_str("| --- | --- | --- | --- | --- |\n");
            }
        }
        for inc in sorted_inc.iter().take(MAX_DISPLAY_INCIDENTS) {
            let attr = inc
                .attribution
                .as_ref()
                .map(|a| a.primary.as_str())
                .unwrap_or("-");
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                escape_md_cell(&inc.incident_id),
                escape_md_cell(inc.verdict.priority.as_str()),
                escape_md_cell(inc.verdict.category.as_str()),
                escape_md_cell(attr),
                escape_md_cell(&inc.verdict.summary)
            );
        }
        if sorted_inc.len() > MAX_DISPLAY_INCIDENTS {
            let more = sorted_inc.len() - MAX_DISPLAY_INCIDENTS;
            match lang {
                ReportLang::Zh => {
                    let _ = writeln!(out, "\n（另有 {more} 条事件未展开）");
                }
                ReportLang::En => {
                    let _ = writeln!(out, "\n(+{more} more incident(s) omitted)");
                }
            }
        }
    }

    // Doctor warnings & degraded collectors
    match lang {
        ReportLang::Zh => out.push_str("\n### Doctor 告警与降级采集器\n\n"),
        ReportLang::En => out.push_str("\n### Doctor Warnings & Degraded Collectors\n\n"),
    }
    let degraded_collectors: Vec<(&String, _)> = live
        .collectors
        .iter()
        .filter(|(_, c)| c.status.is_degraded())
        .collect();
    if warnings.is_empty() && degraded_collectors.is_empty() {
        match lang {
            ReportLang::Zh => out.push_str("- 无告警。\n"),
            ReportLang::En => out.push_str("- None.\n"),
        }
    } else {
        for w in &warnings {
            let _ = writeln!(out, "- [WARN] {w}");
        }
        for (name, c) in degraded_collectors {
            let _ = writeln!(
                out,
                "- [{}] {}: {}",
                c.status.as_str().to_ascii_uppercase(),
                sanitize_md_inline(name),
                sanitize_md_inline(&c.detail)
            );
        }
    }

    if neutral {
        scrub_brand_tokens_for_neutral_mode(&out)
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::diagnostics::{
        BootHistoryEntry, CollectorHealth, CollectorHealthStatus, DiagnosticCategory,
        DiagnosticScope,
    };
    use hwbox_proto::ingest::{THROTTLE_POWER_LIMIT, THROTTLE_PROCHOT};
    use hwbox_proto::report::{
        AttributionAssessment, AttributionClass, AttributionScores, BlackboxTailSummary,
        BmcClockInfo, Confidence, HostSummary, IncidentKind, McaDomain, McaFaultRecord, OcPosture,
        SoftwareFaultKind, SoftwareFaultRecord, UserspaceCrashSummary, Verdict,
    };
    use std::collections::BTreeMap;

    fn sample_live() -> LiveSnapshotV1 {
        LiveSnapshotV1 {
            schema_version: 1,
            hwbox_version: "0.9.1".to_string(),
            captured_at_utc: "2026-12-23T03:00:00Z".to_string(),
            host: HostSummary {
                hostname: "node-alpha".to_string(),
                kernel: "6.8.0-generic".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            boot_id: "11111111-2222-3333-4444-555555555555".to_string(),
            uptime_s: Some(3725),
            kernel_cmdline_flags: None,
            oc_posture: None,
            hardware_health: None,
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            userspace_crashes: None,
            blackbox_tail: None,
            warnings: Vec::new(),
            summary_lines: Vec::new(),
            host_resources: None,
            collectors: BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        }
    }

    fn sample_manifest() -> GrabManifestV1 {
        GrabManifestV1 {
            schema_version: 1,
            hwbox_version: "0.9.1".to_string(),
            captured_at_utc: "2026-12-23T03:00:00Z".to_string(),
            mode: "unified_grab".to_string(),
            host_hostname: "node-alpha".to_string(),
            boot_id: "11111111-2222-3333-4444-555555555555".to_string(),
            redacted: false,
            live_included: true,
            ..GrabManifestV1::default()
        }
    }

    fn sample_incident(
        id: &str,
        created_at_s: i64,
        priority: VerdictPriority,
        category: RebootCategory,
        summary: &str,
    ) -> IncidentReport {
        IncidentReport {
            schema_version: 1,
            incident_id: id.to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s,
            boot_id: "bbbbbbbb".to_string(),
            prev_boot_id: Some("aaaaaaaa".to_string()),
            host: HostSummary {
                hostname: "node-alpha".to_string(),
                kernel: "6.8.0-generic".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority,
                category,
                confidence: Confidence::High,
                summary: summary.to_string(),
                primary_evidence_ids: Vec::new(),
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
            blackbox_tail_summary: None,
            same_boot_force: false,
            boot_continuity: None,
            raw_snapshots: Vec::new(),
            baseline_snapshot: None,
            correlations: Vec::new(),
            timeline: Vec::new(),
            events: Vec::new(),
            collectors_status: Vec::new(),
            attribution: Some(AttributionAssessment {
                primary: AttributionClass::HardwareOcSuspected,
                confidence: Confidence::Medium,
                scores: AttributionScores::default(),
                evidence: Vec::new(),
                summary: "sample attribution".to_string(),
            }),
            software_faults: Vec::new(),
            mca_faults: Vec::new(),
            oc_posture: None,
            hardware_health: None,
            history_pattern: None,
            kernel_cmdline_flags: None,
            stale_kdump_ignored: Vec::new(),
            userspace_crashes: None,
            host_resources: None,
            collectors: BTreeMap::new(),
            boot_history: Vec::new(),
            fault_timeline: Vec::new(),
        }
    }

    fn make_frame(seq: u64, mono_ns: u64, wall_s: i64, frame_type: u16) -> IngestFrameV1 {
        IngestFrameV1 {
            frame_type,
            seq,
            mono_ns,
            wall_ns: wall_s.saturating_mul(1_000_000_000),
            ..IngestFrameV1::default()
        }
    }

    #[test]
    fn report_lang_parse_accepts_valid_and_rejects_invalid() {
        assert_eq!(ReportLang::parse("zh"), Ok(ReportLang::Zh));
        assert_eq!(ReportLang::parse(" ZH-CN "), Ok(ReportLang::Zh));
        assert_eq!(ReportLang::parse("en"), Ok(ReportLang::En));
        assert_eq!(ReportLang::parse("En-Us"), Ok(ReportLang::En));
        assert_eq!(ReportLang::Zh.as_str(), "zh");
        assert_eq!(ReportLang::En.as_str(), "en");

        for bad in ["", "jp", "fr-FR", "zh-tw"] {
            let err = ReportLang::parse(bad).expect_err("invalid lang must fail");
            assert!(err.contains("invalid --lang"), "missing flag name: {err}");
            assert!(err.contains("invalid_lang"), "missing error code: {err}");
        }
    }

    #[test]
    fn extract_telemetry_rows_orders_by_seq_then_mono_and_caps_at_600() {
        let mut frames = Vec::new();
        for seq in 1..=605u64 {
            let mut f = make_frame(
                seq,
                seq * 100,
                1_797_994_800 + seq as i64,
                FRAME_TYPE_TELEMETRY,
            );
            f.set_pkg_power_mw(Some(250_500));
            f.set_core_mhz_avg(Some(3200));
            if seq == 605 {
                f.set_core_mhz_max(Some(4100));
                f.set_cpu_temp_max_mc(Some(72_400));
                f.set_cpu_busy_bp(Some(8765));
                f.set_throttle_flags(Some(THROTTLE_PROCHOT | THROTTLE_POWER_LIMIT));
            }
            frames.push(f);
        }
        // Push duplicate seq with smaller mono_ns out of order + marker frame without wall time.
        let mut tie = make_frame(605, 10, 0, FRAME_TYPE_MARKER);
        tie.set_vcore_mv(Some(1185));
        frames.push(tie);
        frames.reverse();

        let rows = extract_telemetry_rows(&frames);
        assert_eq!(rows.len(), MAX_TELEMETRY_ROWS);
        // Oldest 6 frames (1..=6) dropped because 606 frames were provided.
        assert_eq!(rows[0].seq, 7);
        assert_eq!(rows[598].seq, 605);
        assert_eq!(rows[598].frame_type, "marker");
        assert_eq!(rows[598].wall_utc, "");
        assert_eq!(rows[598].vcore_mv, Some(1185));
        assert_eq!(rows[598].pkg_power_w, None);

        let last = &rows[599];
        assert_eq!(last.seq, 605);
        assert_eq!(last.frame_type, "telemetry");
        assert_eq!(last.pkg_power_w, Some(250.5));
        assert_eq!(last.cpu_temp_c, Some(72.4));
        assert_eq!(last.core_freq_mhz, Some(4100));
        assert_eq!(last.cpu_busy_pct, Some(87.65));
        assert_eq!(last.throttle_flags, THROTTLE_PROCHOT | THROTTLE_POWER_LIMIT);
        assert!(last.wall_utc.ends_with('Z'));
        assert_eq!(last.dimm_temp_c, None);
    }

    #[test]
    fn downsample_rows_preserves_endpoints_and_monotonic_order() {
        let rows: Vec<TelemetrySampleRow> = (0..10u64)
            .map(|seq| TelemetrySampleRow {
                seq,
                wall_utc: String::new(),
                pkg_power_w: None,
                psu_input_w: None,
                cpu_temp_c: None,
                dimm_temp_c: None,
                vrm_temp_c: None,
                core_freq_mhz: None,
                vcore_mv: None,
                cpu_busy_pct: None,
                throttle_flags: 0,
                frame_type: "telemetry".to_string(),
            })
            .collect();

        assert!(downsample_rows(&[], 5).is_empty());
        assert!(downsample_rows(&rows, 0).is_empty());
        assert_eq!(downsample_rows(&rows, 1).len(), 1);
        assert_eq!(downsample_rows(&rows, 1)[0].seq, 9);
        assert_eq!(downsample_rows(&rows, 20).len(), 10);

        let ds = downsample_rows(&rows, 4);
        assert_eq!(ds.len(), 4);
        assert_eq!(ds[0].seq, 0);
        assert_eq!(ds[3].seq, 9);
        for pair in ds.windows(2) {
            assert!(pair[0].seq < pair[1].seq);
        }
    }

    #[test]
    fn render_telemetry_tail_csv_header_empty_quoting_and_formula_guard() {
        let empty = String::from_utf8(render_telemetry_tail_csv(&[], None)).expect("utf8");
        assert_eq!(empty, format!("{TELEMETRY_CSV_HEADER}\n"));
        assert!(!empty.contains('\r'));

        let rows = vec![
            TelemetrySampleRow {
                seq: 1,
                wall_utc: "2026-12-23T03:00:00Z".to_string(),
                pkg_power_w: Some(300.25),
                psu_input_w: Some(420.5),
                cpu_temp_c: Some(68.44),
                dimm_temp_c: None,
                vrm_temp_c: Some(55.0),
                core_freq_mhz: Some(3800),
                vcore_mv: Some(1150),
                cpu_busy_pct: Some(95.1),
                throttle_flags: 0x05,
                frame_type: "telemetry".to_string(),
            },
            TelemetrySampleRow {
                seq: 2,
                wall_utc: "=cmd|' /C calc'!A0".to_string(),
                pkg_power_w: Some(f64::NAN),
                psu_input_w: None,
                cpu_temp_c: None,
                dimm_temp_c: None,
                vrm_temp_c: None,
                core_freq_mhz: None,
                vcore_mv: None,
                cpu_busy_pct: None,
                throttle_flags: 0,
                frame_type: "a,\"b\"\r\nc".to_string(),
            },
            TelemetrySampleRow {
                seq: 3,
                wall_utc: "\r+1+1".to_string(),
                pkg_power_w: None,
                psu_input_w: None,
                cpu_temp_c: None,
                dimm_temp_c: None,
                vrm_temp_c: None,
                core_freq_mhz: None,
                vcore_mv: None,
                cpu_busy_pct: None,
                throttle_flags: 0,
                frame_type: "@SUM(A1)".to_string(),
            },
        ];

        let csv = String::from_utf8(render_telemetry_tail_csv(&rows, None)).expect("utf8");
        assert!(!csv.contains('\r'), "CSV must be pure LF");
        assert!(!csv.starts_with('\u{feff}'), "CSV must not have BOM");
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], TELEMETRY_CSV_HEADER);
        assert_eq!(
            lines[1],
            "1,2026-12-23T03:00:00Z,300.25,420.50,68.4,,55.0,3800,1150,95.10,0x00000005,telemetry"
        );
        assert!(lines[2].starts_with("2,'=cmd"));
        assert!(csv.contains("\"a,\"\"b\"\"\nc\""));
        assert!(csv.contains("3,' +1+1,,,,,,,,,0x00000000,'@SUM(A1)\n"));
    }

    #[test]
    fn compute_health_lamp_distinguishes_green_yellow_red() {
        let base_live = sample_live();
        assert_eq!(compute_health_lamp(&base_live, &[]), HealthLamp::Green);

        // Graceful shutdown + benign info/deasserted/out-of-window SEL entries remain Green.
        let mut benign_live = sample_live();
        benign_live.fault_timeline.push(DiagnosticFault {
            id: "f-info".to_string(),
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Info,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "bmc_sel".to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: Some("2026-12-20T00:00:00Z".to_string()),
            last_seen_at: None,
            count: 1,
            summary: "SEL clock synced".to_string(),
            raw_excerpt: "clock synced".to_string(),
            probable_cause: "normal".to_string(),
            suggested_action: "none".to_string(),
        });
        benign_live.fault_timeline.push(DiagnosticFault {
            id: "f-deassert".to_string(),
            category: DiagnosticCategory::ThermalThrottle,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "bmc_sel".to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: Some("2026-12-20T01:00:00Z".to_string()),
            last_seen_at: None,
            count: 1,
            summary: "Temp threshold Deasserted".to_string(),
            raw_excerpt: "Deasserted".to_string(),
            probable_cause: "cleared".to_string(),
            suggested_action: "none".to_string(),
        });
        benign_live.fault_timeline.push(DiagnosticFault {
            id: "f-oow".to_string(),
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::PreInstallHistory,
            boot_id: None,
            boot_offset: None,
            source: "ipmi_sel".to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: Some("2026-11-01T00:00:00Z".to_string()),
            last_seen_at: None,
            count: 1,
            summary: "out_of_window SEL event".to_string(),
            raw_excerpt: "outside window".to_string(),
            probable_cause: "old".to_string(),
            suggested_action: "none".to_string(),
        });
        let graceful = sample_incident(
            "inc-graceful",
            1_797_994_800,
            VerdictPriority::P4,
            RebootCategory::GracefulShutdown,
            "clean reboot",
        );
        assert_eq!(
            compute_health_lamp(&benign_live, &[graceful]),
            HealthLamp::Green
        );

        // Yellow triggers: Doctor warning, overclocked, degraded collector, P4 non-benign, active timeline.
        let mut warn_live = sample_live();
        warn_live.warnings.push("doctor_warn".to_string());
        assert_eq!(compute_health_lamp(&warn_live, &[]), HealthLamp::Yellow);

        let mut oc_live = sample_live();
        oc_live.oc_posture = Some(OcPosture {
            status: OcPostureStatus::Overclocked,
            signals: vec!["pl1_above_tdp".to_string()],
            spec_tdp_w: Some(350.0),
            pl1_w: Some(450.0),
            pl2_w: None,
            peak_observed_pkg_w: None,
            mem_rated_mts: None,
            mem_configured_mts: None,
            base_freq_mhz: None,
            peak_observed_freq_mhz: None,
            provider_meta: None,
            power_baseline_observed: None,
        });
        assert_eq!(compute_health_lamp(&oc_live, &[]), HealthLamp::Yellow);

        let mut col_live = sample_live();
        col_live.collectors.insert(
            "bmc_sel".to_string(),
            CollectorHealth::new(CollectorHealthStatus::Timeout, "timed out"),
        );
        assert_eq!(compute_health_lamp(&col_live, &[]), HealthLamp::Yellow);

        let p4_silent = sample_incident(
            "inc-p4",
            1_797_994_800,
            VerdictPriority::P4,
            RebootCategory::SilentHardReset,
            "silent reset",
        );
        assert_eq!(
            compute_health_lamp(&base_live, &[p4_silent]),
            HealthLamp::Yellow
        );

        // Red triggers: MCA, software fault, SDC storm, degraded HW health, P0-P3 non-benign incident.
        let mut mca_live = sample_live();
        mca_live.mca_faults.push(McaFaultRecord {
            vendor: "AMD".to_string(),
            bank: Some(5),
            status_hex: Some("0xbaa0000000000108".to_string()),
            mcacod: None,
            mscod: None,
            uncorrected: true,
            cpu_id: Some(3),
            socket_id: Some(0),
            apic_id: None,
            dimm_slot: None,
            pcie_bdf: None,
            domain: McaDomain::CoreCacheInterconnect,
            source: "kmsg".to_string(),
            raw_excerpt: "MCE uncorrected".to_string(),
        });
        assert_eq!(compute_health_lamp(&mca_live, &[]), HealthLamp::Red);

        let mut sw_live = sample_live();
        sw_live.software_faults.push(SoftwareFaultRecord {
            kind: SoftwareFaultKind::HardLockup,
            culprit_module: None,
            rip_symbol: None,
            cpu_id: Some(1),
            task_comm: None,
            source: "kmsg".to_string(),
            raw_excerpt: "hard lockup".to_string(),
            suspected_hw_corruption: false,
            hw_corruption_reason: None,
            cr2_hex: None,
            rsp_hex: None,
        });
        assert_eq!(compute_health_lamp(&sw_live, &[]), HealthLamp::Red);

        let mut sdc_live = sample_live();
        sdc_live.userspace_crashes = Some(UserspaceCrashSummary {
            total_crashes: 4,
            suspected_hw_storm: true,
            ..UserspaceCrashSummary::default()
        });
        assert_eq!(compute_health_lamp(&sdc_live, &[]), HealthLamp::Red);

        let mut hh_live = sample_live();
        hh_live.hardware_health = Some(HardwareHealthSummary {
            ecc: HealthState::Errors,
            nvme: HealthState::Clean,
            pcie_aer: HealthState::Clean,
            psu: HealthState::Clean,
            thermal_margin_c: Some(25.0),
            summary_line: "ecc errors".to_string(),
        });
        assert_eq!(compute_health_lamp(&hh_live, &[]), HealthLamp::Red);

        let p2_inc = sample_incident(
            "inc-p2",
            1_797_994_800,
            VerdictPriority::P2,
            RebootCategory::ThermalTrip,
            "thermal trip",
        );
        assert_eq!(compute_health_lamp(&base_live, &[p2_inc]), HealthLamp::Red);
    }

    #[test]
    fn render_diagnosis_md_zh_en_neutral_timeline_and_filtering() {
        let mut live = sample_live();
        live.warnings
            .push("hwbox-watch degraded at /var/lib/hwbox".to_string());
        live.blackbox_tail = Some(BlackboxTailSummary {
            matched_frames: 10,
            window_sec: 300,
            pkg_power_w: Some(280.0),
            core_freq_mhz: Some(3900),
            ..BlackboxTailSummary::default()
        });
        live.boot_history.push(BootHistoryEntry {
            boot_offset: 0,
            boot_id: Some("11111111-aaaa".to_string()),
            start_utc: Some("2026-12-23T01:00:00Z".to_string()),
            end_utc: None,
            clean_shutdown: None,
            source: "wtmp".to_string(),
        });
        // Bare un-zoned timestamp must NOT sort as Z.
        live.fault_timeline.push(DiagnosticFault {
            id: "f-local".to_string(),
            category: DiagnosticCategory::PowerLimit,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("11111111".to_string()),
            boot_offset: Some(0),
            source: "sensor_log".to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: Some("2026-12-23 12:30:00".to_string()),
            last_seen_at: None,
            count: 2,
            summary: "pipe | injected\nheading # spoof".to_string(),
            raw_excerpt: "raw".to_string(),
            probable_cause: "pl1".to_string(),
            suggested_action: "review".to_string(),
        });
        // Benign deasserted SEL entry must be filtered out.
        live.fault_timeline.push(DiagnosticFault {
            id: "f-sel-deassert".to_string(),
            category: DiagnosticCategory::ThermalThrottle,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "bmc_sel".to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: Some("2026-12-22T00:00:00Z".to_string()),
            last_seen_at: None,
            count: 1,
            summary: "CPU Temp Deasserted".to_string(),
            raw_excerpt: "Deasserted".to_string(),
            probable_cause: "cleared".to_string(),
            suggested_action: "none".to_string(),
        });

        let mut manifest = sample_manifest();
        manifest.redacted = true;
        manifest.host_hostname = "REDACTED-HOST".to_string();

        let inc = sample_incident(
            "inc-1",
            1_797_991_200, // 2026-12-23T02:00:00Z
            VerdictPriority::P4,
            RebootCategory::SilentHardReset,
            "silent | reset\nrow2",
        );

        let zh = render_diagnosis_md(
            &manifest,
            &live,
            std::slice::from_ref(&inc),
            ReportLang::Zh,
            false,
        );
        assert!(!zh.contains('\r'));
        assert!(zh.contains("[关注 / YELLOW]"));
        assert!(zh.contains("REDACTED-HOST"));
        assert!(
            !zh.contains("node-alpha"),
            "redacted mode must hide live host"
        );
        for sensor in [
            "cpu_temp_c",
            "dimm_temp_c",
            "vrm_temp_c",
            "vcore_mv",
            "psu_input_w",
        ] {
            assert!(zh.contains(sensor), "missing sensor not listed: {sensor}");
        }
        assert!(zh.contains("2026-12-23 12:30:00 [uncalibrated/local]"));
        assert!(!zh.contains("CPU Temp Deasserted"));
        assert!(zh.contains("pipe \\| injected heading # spoof"));
        assert!(zh.contains("silent \\| reset row2"));
        // Verify UTC rows appear descending and before un-zoned local row inside Section 3.
        let section3 = &zh[zh.find("## 3.").expect("section 3")..];
        let pos_inc = section3.find("2026-12-23T02:00:00Z").expect("incident UTC");
        let pos_boot = section3.find("2026-12-23T01:00:00Z").expect("boot UTC");
        let pos_local = section3
            .find("2026-12-23 12:30:00 [uncalibrated/local]")
            .expect("local row");
        assert!(pos_inc < pos_boot && pos_boot < pos_local);

        let en_neutral = render_diagnosis_md(&manifest, &live, &[inc], ReportLang::En, true);
        assert!(!en_neutral.contains('\r'));
        assert!(en_neutral.contains("[ATTENTION / YELLOW]"));
        assert!(
            !en_neutral.to_ascii_lowercase().contains("hwbox"),
            "neutral mode leaked brand token: {en_neutral}"
        );
        assert!(en_neutral.contains("collector-watch"));
        assert!(en_neutral.contains("/var/lib/diag"));
    }

    #[test]
    fn health_lamp_treats_standalone_p0_remote_bmc_reset_as_green_and_scopes_deassert() {
        let live = sample_live();
        let standalone = sample_incident(
            "inc-bmc",
            1_797_991_200,
            VerdictPriority::P0,
            RebootCategory::RemoteBmcReset,
            "admin chassis reset",
        );
        assert_eq!(
            compute_health_lamp(&live, std::slice::from_ref(&standalone)),
            HealthLamp::Green
        );

        // Escalated RemoteBmcReset with recovered_via stays Red.
        let mut escalated = standalone;
        escalated.verdict.recovered_via = Some("bmc_power_cycle".to_string());
        assert_eq!(compute_health_lamp(&live, &[escalated]), HealthLamp::Red);

        // Non-SEL source mentioning "deasserted" stays active (Yellow), and PSU presence stays active.
        let mut non_sel_live = sample_live();
        non_sel_live.fault_timeline.push(DiagnosticFault {
            id: "f-klog".to_string(),
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: Some("11111111".to_string()),
            boot_offset: Some(0),
            source: "syslog_rotated".to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: Some("2026-12-23T01:00:00Z".to_string()),
            last_seen_at: None,
            count: 1,
            summary: "link deasserted unexpectedly".to_string(),
            raw_excerpt: "deasserted".to_string(),
            probable_cause: "link".to_string(),
            suggested_action: "check".to_string(),
        });
        assert_eq!(compute_health_lamp(&non_sel_live, &[]), HealthLamp::Yellow);

        let mut psu_presence_live = sample_live();
        psu_presence_live.fault_timeline.push(DiagnosticFault {
            id: "f-psu-pres".to_string(),
            category: DiagnosticCategory::PowerLimit,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "bmc_sel".to_string(),
            corroborating_sources: Vec::new(),
            first_seen_at: Some("2026-12-23T01:00:00Z".to_string()),
            last_seen_at: None,
            count: 1,
            summary: "Power Supply Presence detected deasserted".to_string(),
            raw_excerpt: "deasserted".to_string(),
            probable_cause: "psu".to_string(),
            suggested_action: "inspect".to_string(),
        });
        assert_eq!(
            compute_health_lamp(&psu_presence_live, &[]),
            HealthLamp::Yellow
        );
    }
}

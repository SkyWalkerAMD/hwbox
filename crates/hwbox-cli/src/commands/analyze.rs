//! `hwbox analyze` subcommand: incident verdict/timeline viewer and offline `--ring` forensics.

use std::path::{Path, PathBuf};

use hwbox_decode::classifier::{classify_incident, slice_tail_window, ClassificationInput};
use hwbox_proto::ingest::{
    provider_kind_name, provider_state_name, IngestFrameV1, FRAME_TYPE_TELEMETRY,
    THROTTLE_FAN_FAULT, THROTTLE_POWER_LIMIT, THROTTLE_PROCHOT, THROTTLE_PSU_REDUNDANCY_LOST,
    THROTTLE_THERMAL, THROTTLE_VRM_ALERT,
};
use hwbox_proto::report::{Confidence, IncidentKind, IncidentReport, SilentResetSummary, Verdict};
use serde::{Deserialize, Serialize};

use crate::blackbox::ring::RingBuffer;
use crate::config::HwboxConfig;
use crate::store::{format_utc_iso8601, IncidentStore};

const WINDOW_10S_NS: u64 = 10 * 1_000_000_000;
const WINDOW_3S_NS: u64 = 3 * 1_000_000_000;

/// Offline forensic analysis output produced by `hwbox analyze --ring <PATH>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RingAnalysisReport {
    pub ring_path: String,
    pub total_valid_frames: usize,
    pub boot_frames: usize,
    pub boot_id_hash: Option<u64>,
    pub tail_seq: Option<u64>,
    pub tail_mono_ns: Option<u64>,
    pub tail_wall_ns: Option<i64>,
    pub tail_wall_iso8601: Option<String>,
    pub tail_provider_kind: Option<String>,
    pub tail_provider_state: Option<String>,
    pub verdict: Verdict,
    pub silent_reset_summary: Option<SilentResetSummary>,
}

pub fn run(args: &[String]) -> i32 {
    let mut target = "latest".to_string();
    let mut target_set = false;
    let mut ring_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox analyze [latest|<incident_id>] [--state-dir DIR] [--config PATH] [--json]\n       hwbox analyze --ring <PATH> [--json]"
            );
            return 0;
        }
        if arg == "--json" {
            json_output = true;
        } else if let Some(val) = arg.strip_prefix("--ring=") {
            ring_path = Some(PathBuf::from(val));
        } else if arg == "--ring" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --ring requires <PATH>");
                return 1;
            };
            ring_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --state-dir requires <DIR>");
                return 1;
            };
            state_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --config requires <PATH>");
                return 1;
            };
            config_path = Some(PathBuf::from(val));
        } else if arg.starts_with('-') {
            eprintln!("error: unknown option '{arg}' for analyze");
            return 1;
        } else if !target_set {
            target = arg.to_string();
            target_set = true;
        } else {
            eprintln!("error: unexpected positional argument '{arg}'");
            return 1;
        }
        i += 1;
    }

    if let Some(ref ring) = ring_path {
        if target_set {
            eprintln!("error: --ring cannot be combined with a positional incident ID");
            return 1;
        }
        let report = match analyze_ring_file(ring) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        };
        if json_output {
            match serde_json::to_string_pretty(&report) {
                Ok(js) => println!("{js}"),
                Err(e) => {
                    eprintln!("error: failed to serialize ring analysis report: {e}");
                    return 1;
                }
            }
        } else {
            print!("{}", render_ring_report(&report));
        }
        return 0;
    }

    let cfg = match HwboxConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };
    let effective_state = state_dir.unwrap_or(cfg.state_dir);
    let store = IncidentStore::new(effective_state, cfg.retention_max_incidents);

    let report = match store.load_incident(&target) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    if json_output {
        match serde_json::to_string_pretty(&report) {
            Ok(js) => println!("{js}"),
            Err(e) => {
                eprintln!("error: failed to serialize incident report: {e}");
                return 1;
            }
        }
    } else {
        print!("{}", render_report(&report));
    }
    0
}

/// Strictly read-only offline forensic analysis of a `blackbox.ring` file.
///
/// Anchors on the newest boot (`max (seq, mono_ns)`) and runs the standard P0-P4
/// blackbox classifier plus 10s/3s tail telemetry window statistics.
pub fn analyze_ring_file(path: &Path) -> Result<RingAnalysisReport, String> {
    let all_frames = RingBuffer::read_valid_frames(path)?;
    let total_valid_frames = all_frames.len();

    let anchor_hash = all_frames
        .iter()
        .max_by_key(|f| (f.seq, f.mono_ns))
        .map(|f| f.boot_id_hash);

    let mut boot_frames: Vec<IngestFrameV1> = match anchor_hash {
        Some(h) => all_frames
            .into_iter()
            .filter(|f| f.boot_id_hash == h)
            .collect(),
        None => Vec::new(),
    };
    boot_frames.sort_by_key(|f| (f.seq, f.mono_ns));

    let class_out = classify_incident(&ClassificationInput {
        kind: IncidentKind::BootCollect,
        events: &[],
        blackbox_frames: &boot_frames,
        prev_boot_id: None,
        current_boot_id: "",
        boot_changed: false,
    });

    // Preserve classifier's summary for P1/P4, and also provide 10s/3s telemetry stats
    // when the ring ended with a P0 graceful shutdown marker.
    let silent_reset_summary = class_out
        .silent_reset_summary
        .or_else(|| compute_ring_telemetry_summary(&boot_frames));

    let tail = boot_frames.last();
    let tail_wall_ns = tail.map(|f| f.wall_ns);
    let tail_wall_iso8601 = tail.and_then(|f| {
        (f.wall_ns > 0).then(|| format_utc_iso8601(f.wall_ns.div_euclid(1_000_000_000)))
    });

    Ok(RingAnalysisReport {
        ring_path: path.to_string_lossy().to_string(),
        total_valid_frames,
        boot_frames: boot_frames.len(),
        boot_id_hash: anchor_hash,
        tail_seq: tail.map(|f| f.seq),
        tail_mono_ns: tail.map(|f| f.mono_ns),
        tail_wall_ns,
        tail_wall_iso8601,
        tail_provider_kind: tail.map(|f| provider_kind_name(f.provider_kind).to_string()),
        tail_provider_state: tail.map(|f| provider_state_name(f.provider_state).to_string()),
        verdict: class_out.verdict,
        silent_reset_summary,
    })
}

fn compute_ring_telemetry_summary(boot_frames: &[IngestFrameV1]) -> Option<SilentResetSummary> {
    let telemetry_frames: Vec<&IngestFrameV1> = boot_frames
        .iter()
        .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
        .collect();
    if telemetry_frames.is_empty() {
        return None;
    }

    let mut summary = SilentResetSummary::default();
    let frames_10s = slice_tail_window(&telemetry_frames, WINDOW_10S_NS);
    summary.window_frames_10s = frames_10s.len();

    for f in &frames_10s {
        if let Some(mw) = f.pkg_power_mw_opt() {
            let w = f64::from(mw) / 1000.0;
            summary.peak_pkg_power_w = Some(summary.peak_pkg_power_w.map_or(w, |cur| cur.max(w)));
        }
        if let Some(mw) = f.psu_input_mw_opt() {
            let w = f64::from(mw) / 1000.0;
            summary.peak_psu_input_w = Some(summary.peak_psu_input_w.map_or(w, |cur| cur.max(w)));
        }
        if let Some(mc) = f.cpu_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.peak_cpu_temp_c = Some(summary.peak_cpu_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mc) = f.dimm_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.peak_dimm_temp_c = Some(summary.peak_dimm_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mc) = f.vrm_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.peak_vrm_temp_c = Some(summary.peak_vrm_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mhz) = f.core_mhz_max_opt().or_else(|| f.core_mhz_avg_opt()) {
            summary.peak_core_mhz = Some(summary.peak_core_mhz.map_or(mhz, |cur| cur.max(mhz)));
        }
        if let Some(mv) = f.vcore_mv_opt() {
            summary.min_vcore_mv = Some(summary.min_vcore_mv.map_or(mv, |cur| cur.min(mv)));
        }
        if let Some(tf) = f.throttle_flags_opt() {
            summary.throttle_flags_seen |= tf;
        }
    }

    let frames_3s = slice_tail_window(&telemetry_frames, WINDOW_3S_NS);
    let pkg_samples: Vec<u32> = frames_3s
        .iter()
        .filter_map(|f| f.pkg_power_mw_opt())
        .collect();
    if pkg_samples.len() >= 2 {
        if let (Some(&first_mw), Some(&last_mw)) = (pkg_samples.first(), pkg_samples.last()) {
            summary.delta_pkg_power_w = Some((f64::from(last_mw) - f64::from(first_mw)) / 1000.0);
        }
    }

    let busy_samples: Vec<u16> = frames_3s
        .iter()
        .filter_map(|f| f.cpu_busy_bp_opt())
        .collect();
    if busy_samples.len() >= 2 {
        if let (Some(&first_bp), Some(&last_bp)) = (busy_samples.first(), busy_samples.last()) {
            summary.delta_cpu_busy_pct = Some((f64::from(last_bp) - f64::from(first_bp)) / 100.0);
        }
    }

    Some(summary)
}

/// Render human-readable output for `hwbox analyze --ring <PATH>`.
pub fn render_ring_report(report: &RingAnalysisReport) -> String {
    let mut out = String::new();
    let conf_str = match report.verdict.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };

    out.push_str(&format!("Ring Path:   {}\n", report.ring_path));
    out.push_str(&format!(
        "Frames:      {} valid ({} in latest boot)\n",
        report.total_valid_frames, report.boot_frames
    ));
    if let Some(hash) = report.boot_id_hash {
        out.push_str(&format!("Boot Hash:   0x{hash:016x}\n"));
    }
    if let Some(seq) = report.tail_seq {
        out.push_str(&format!("Tail Seq:    {seq}\n"));
    }
    if let Some(mono) = report.tail_mono_ns {
        out.push_str(&format!("Tail Mono:   {mono} ns\n"));
    }
    if let Some(ref iso) = report.tail_wall_iso8601 {
        out.push_str(&format!("Tail Wall:   {iso} ({:?})\n", report.tail_wall_ns));
    }
    if let Some(ref kind) = report.tail_provider_kind {
        let state = report.tail_provider_state.as_deref().unwrap_or("unknown");
        out.push_str(&format!("Provider:    {kind} (state={state})\n"));
    }

    out.push_str("\n=== VERDICT ===\n");
    out.push_str(&format!(
        "Priority:    {}\n",
        report.verdict.priority.as_str()
    ));
    out.push_str(&format!(
        "Category:    {}\n",
        report.verdict.category.as_str()
    ));
    out.push_str(&format!("Confidence:  {conf_str}\n"));
    out.push_str(&format!("Summary:     {}\n", report.verdict.summary));

    if !report.verdict.primary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Primary:     {}\n",
            report.verdict.primary_evidence_ids.join(", ")
        ));
    }
    if !report.verdict.conflicts.is_empty() {
        out.push_str("Conflicts:\n");
        for conflict in &report.verdict.conflicts {
            out.push_str(&format!("  [CONFLICT] {conflict}\n"));
        }
    }

    if let Some(ref srs) = report.silent_reset_summary {
        render_silent_reset_summary(&mut out, srs);
    }

    out
}

fn render_silent_reset_summary(out: &mut String, srs: &SilentResetSummary) {
    out.push_str("\n=== SILENT RESET / PRE-DEATH BLACKBOX SUMMARY ===\n");
    out.push_str(&format!("10s Frames:      {}\n", srs.window_frames_10s));
    if let Some(w) = srs.peak_pkg_power_w {
        out.push_str(&format!("Peak Pkg Power:  {w:.2} W\n"));
    }
    if let Some(w) = srs.peak_psu_input_w {
        out.push_str(&format!("Peak PSU Input:  {w:.2} W\n"));
    }
    if let Some(t) = srs.peak_cpu_temp_c {
        out.push_str(&format!("Peak CPU Temp:   {t:.2} C\n"));
    }
    if let Some(t) = srs.peak_dimm_temp_c {
        out.push_str(&format!("Peak DIMM Temp:  {t:.2} C\n"));
    }
    if let Some(t) = srs.peak_vrm_temp_c {
        out.push_str(&format!("Peak VRM Temp:   {t:.2} C\n"));
    }
    if let Some(mhz) = srs.peak_core_mhz {
        out.push_str(&format!("Peak Core Freq:  {mhz} MHz\n"));
    }
    if let Some(mv) = srs.min_vcore_mv {
        out.push_str(&format!("Min Vcore:       {mv} mV\n"));
    }
    if let Some(dw) = srs.delta_pkg_power_w {
        out.push_str(&format!("3s dPkg Power:   {dw:+.2} W\n"));
    }
    if let Some(db) = srs.delta_cpu_busy_pct {
        out.push_str(&format!("3s dCPU Busy:    {db:+.2} %\n"));
    }
    out.push_str(&format!(
        "Throttle Flags:  0x{:08x} ({})\n",
        srs.throttle_flags_seen,
        format_throttle_flags(srs.throttle_flags_seen)
    ));
    if !srs.precursor_soft_errors_5m.is_empty() {
        out.push_str("Precursors (5m):\n");
        for item in &srs.precursor_soft_errors_5m {
            out.push_str(&format!("  - {item}\n"));
        }
    }
}

pub fn render_report(report: &IncidentReport) -> String {
    let mut out = String::new();
    let kind_str = match report.kind {
        IncidentKind::BootCollect => "boot_collect",
        IncidentKind::RuntimeFault => "runtime_fault",
    };
    let conf_str = match report.verdict.confidence {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };

    out.push_str(&format!("Incident:    {}\n", report.incident_id));
    out.push_str(&format!("Kind:        {kind_str}\n"));
    out.push_str(&format!(
        "Created:     {} ({})\n",
        format_utc_iso8601(report.created_at_s),
        report.created_at_s
    ));
    out.push_str(&format!("Boot ID:     {}\n", report.boot_id));
    if let Some(ref prev) = report.prev_boot_id {
        out.push_str(&format!("Prev Boot:   {prev}\n"));
    }
    out.push_str(&format!(
        "Host:        {} (kernel={}, arch={}, lockdown={}, secure_boot={})\n",
        report.host.hostname,
        report.host.kernel,
        report.host.arch,
        report.host.lockdown,
        match report.host.secure_boot {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        }
    ));

    out.push_str("\n=== VERDICT ===\n");
    out.push_str(&format!(
        "Priority:    {}\n",
        report.verdict.priority.as_str()
    ));
    out.push_str(&format!(
        "Category:    {}\n",
        report.verdict.category.as_str()
    ));
    out.push_str(&format!("Confidence:  {conf_str}\n"));
    out.push_str(&format!("Summary:     {}\n", report.verdict.summary));

    if !report.verdict.primary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Primary:     {}\n",
            report.verdict.primary_evidence_ids.join(", ")
        ));
    }
    if !report.verdict.secondary_evidence_ids.is_empty() {
        out.push_str(&format!(
            "Secondary:   {}\n",
            report.verdict.secondary_evidence_ids.join(", ")
        ));
    }
    if !report.verdict.conflicts.is_empty() {
        out.push_str("Conflicts:\n");
        for conflict in &report.verdict.conflicts {
            out.push_str(&format!("  [CONFLICT] {conflict}\n"));
        }
    }

    if report.bmc_clock.bmc_present {
        out.push_str("\n=== BMC CLOCK ===\n");
        out.push_str(&format!(
            "Valid:       {} (delta_s={:?}, host_s={:?}, bmc_s={:?})\n",
            report.bmc_clock.bmc_clock_valid,
            report.bmc_clock.delta_s,
            report.bmc_clock.host_sample_s,
            report.bmc_clock.bmc_sample_s
        ));
    }

    if let Some(ref srs) = report.silent_reset_summary {
        render_silent_reset_summary(&mut out, srs);
    }

    if !report.correlations.is_empty() {
        out.push_str("\n=== CORRELATIONS ===\n");
        for grp in &report.correlations {
            let subs: Vec<&str> = grp.subsystems.iter().map(|s| s.as_str()).collect();
            out.push_str(&format!(
                "  - {:?} [{}] ({}): {}\n",
                grp.key,
                subs.join("+"),
                grp.event_ids.join(", "),
                grp.summary
            ));
        }
    }

    if !report.timeline.is_empty() {
        out.push_str("\n=== TIMELINE ===\n");
        for entry in &report.timeline {
            let ts = match entry.aligned_ts_s {
                Some(s) => format_utc_iso8601(s),
                None => "unaligned           ".to_string(),
            };
            out.push_str(&format!(
                "  {ts} [{:<7}] {:<14} ({}) {}\n",
                entry.severity.as_str().to_ascii_uppercase(),
                entry.subsystem.as_str(),
                entry.event_id,
                entry.summary
            ));
        }
    }

    if !report.collectors_status.is_empty() {
        out.push_str("\n=== COLLECTORS ===\n");
        for cs in &report.collectors_status {
            let detail = cs.detail.as_deref().unwrap_or("");
            if detail.is_empty() {
                out.push_str(&format!("  - {:<16} {:?}\n", cs.name, cs.status));
            } else {
                out.push_str(&format!("  - {:<16} {:?} ({detail})\n", cs.name, cs.status));
            }
        }
    }

    out
}

fn format_throttle_flags(flags: u32) -> String {
    if flags == 0 {
        return "none".to_string();
    }
    let mut parts = Vec::new();
    if (flags & THROTTLE_PROCHOT) != 0 {
        parts.push("PROCHOT");
    }
    if (flags & THROTTLE_THERMAL) != 0 {
        parts.push("THERMAL");
    }
    if (flags & THROTTLE_POWER_LIMIT) != 0 {
        parts.push("POWER_LIMIT");
    }
    if (flags & THROTTLE_PSU_REDUNDANCY_LOST) != 0 {
        parts.push("PSU_REDUNDANCY_LOST");
    }
    if (flags & THROTTLE_VRM_ALERT) != 0 {
        parts.push("VRM_ALERT");
    }
    if (flags & THROTTLE_FAN_FAULT) != 0 {
        parts.push("FAN_FAULT");
    }
    if parts.is_empty() {
        "unknown".to_string()
    } else {
        parts.join("|")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use hwbox_proto::hash::boot_id_hash;
    use hwbox_proto::ingest::{
        FRAME_SIZE, MARKER_SHUTDOWN_SIGNAL, PROVIDER_EXEC_JSON, PROVIDER_NATIVE, PROVIDER_STATE_OK,
    };
    use hwbox_proto::report::{RebootCategory, VerdictPriority};
    use hwbox_proto::udp::hmac_sha256;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-analyze-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    struct TelSample {
        seq: u64,
        mono_s: u64,
        wall_s: i64,
        pkg_mw: u32,
        cpu_mc: i32,
        core_mhz: u32,
        vcore_mv: u32,
        busy_bp: u16,
        throttle_flags: u32,
    }

    fn make_tel_frame(boot_id: &str, s: TelSample) -> IngestFrameV1 {
        let mut f = IngestFrameV1::new_telemetry(
            s.seq,
            boot_id,
            s.mono_s * 1_000_000_000,
            s.wall_s * 1_000_000_000,
        );
        f.provider_kind = PROVIDER_EXEC_JSON;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(s.pkg_mw));
        f.set_cpu_temp_max_mc(Some(s.cpu_mc));
        f.set_tjmax_mc(Some(100_000));
        f.set_core_mhz_max(Some(s.core_mhz));
        f.set_vcore_mv(Some(s.vcore_mv));
        f.set_cpu_busy_bp(Some(s.busy_bp));
        f.set_throttle_flags(Some(s.throttle_flags));
        f
    }

    #[test]
    fn analyze_ring_p4_computes_exact_10s_peaks_3s_slopes_and_leaves_ring_immutable() {
        let dir = temp_dir("p4-ring");
        let ring_path = dir.join("blackbox.ring");
        let mut ring = RingBuffer::open_or_create(&ring_path, FRAME_SIZE * 64).expect("create");

        // Older boot frames that must be ignored once newer boot exists
        let old_boot = "00000000-0000-0000-0000-000000000001";
        ring.write_frame(&make_tel_frame(
            old_boot,
            TelSample {
                seq: 1,
                mono_s: 10,
                wall_s: 1_700_000_010,
                pkg_mw: 999_000,
                cpu_mc: 99_000,
                core_mhz: 5_500,
                vcore_mv: 500,
                busy_bp: 9900,
                throttle_flags: THROTTLE_PROCHOT,
            },
        ))
        .expect("write old boot");

        // Latest boot frames (seq 2..=6, mono 100..=104)
        let new_boot = "11111111-2222-3333-4444-555555555555";
        let samples = [
            // (seq, mono_s, pkg_mw, cpu_mc, core_mhz, vcore_mv, busy_bp, throttle)
            (2, 90, 120_000, 55_000, 3200, 1250, 2000, 0), // outside 10s window of tail=104
            (3, 100, 200_000, 70_000, 4100, 1210, 4000, 0), // inside 10s, outside 3s (104-3=101)
            (4, 101, 250_000, 76_000, 4500, 1180, 5000, 0), // first in 3s window
            (
                5,
                102,
                340_000,
                82_500,
                4800,
                1140,
                7500,
                THROTTLE_POWER_LIMIT,
            ),
            (6, 104, 310_000, 80_000, 4600, 1165, 9250, THROTTLE_THERMAL), // last in 3s window
        ];
        for (seq, mono_s, pkg_mw, cpu_mc, core_mhz, vcore_mv, busy_bp, throttle_flags) in samples {
            ring.write_frame(&make_tel_frame(
                new_boot,
                TelSample {
                    seq,
                    mono_s,
                    wall_s: 1_700_000_000 + mono_s as i64,
                    pkg_mw,
                    cpu_mc,
                    core_mhz,
                    vcore_mv,
                    busy_bp,
                    throttle_flags,
                },
            ))
            .expect("write new boot");
        }
        drop(ring);

        let before_bytes = fs::read(&ring_path).expect("read before");
        let before_digest = hmac_sha256(b"ring-immutability-check", &before_bytes);

        let report = analyze_ring_file(&ring_path).expect("analyze ring");
        assert_eq!(report.total_valid_frames, 6);
        assert_eq!(report.boot_frames, 5);
        assert_eq!(report.boot_id_hash, Some(boot_id_hash(new_boot)));
        assert_eq!(report.tail_seq, Some(6));
        assert_eq!(report.tail_mono_ns, Some(104 * 1_000_000_000));
        assert_eq!(report.tail_provider_kind.as_deref(), Some("exec_json"));
        assert_eq!(report.tail_provider_state.as_deref(), Some("ok"));
        assert_eq!(report.verdict.priority, VerdictPriority::P4);
        assert_eq!(report.verdict.category, RebootCategory::SilentHardReset);

        let srs = report
            .silent_reset_summary
            .as_ref()
            .expect("silent_reset_summary present");
        assert_eq!(srs.window_frames_10s, 4); // seqs 3, 4, 5, 6
        assert_eq!(srs.peak_pkg_power_w, Some(340.0));
        assert_eq!(srs.peak_cpu_temp_c, Some(82.5));
        assert_eq!(srs.peak_core_mhz, Some(4800));
        assert_eq!(srs.min_vcore_mv, Some(1140));
        assert_eq!(srs.delta_pkg_power_w, Some(60.0)); // 310W - 250W across 3s window (seq 4..=6)
        assert_eq!(srs.delta_cpu_busy_pct, Some(42.5)); // 92.5% - 50.0%
        assert_eq!(
            srs.throttle_flags_seen,
            THROTTLE_POWER_LIMIT | THROTTLE_THERMAL
        );

        // Exercise CLI entry points (human + JSON) and prove byte-for-byte immutability
        let path_str = ring_path.to_string_lossy().to_string();
        assert_eq!(run(&["--ring".to_string(), path_str.clone()]), 0);
        assert_eq!(
            run(&["--ring".to_string(), path_str, "--json".to_string()]),
            0
        );
        let rendered = render_ring_report(&report);
        assert!(rendered.contains("P4"));
        assert!(rendered.contains("340.00 W"));
        assert!(rendered.contains("1140 mV"));

        let json_val = serde_json::to_value(&report).expect("serialize ring analysis");
        assert_eq!(json_val["verdict"]["priority"], "P4");
        assert_eq!(json_val["silent_reset_summary"]["min_vcore_mv"], 1140);

        let after_bytes = fs::read(&ring_path).expect("read after");
        let after_digest = hmac_sha256(b"ring-immutability-check", &after_bytes);
        assert_eq!(before_digest, after_digest);
        assert_eq!(before_bytes, after_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analyze_ring_classifies_p1_thermal_and_p0_graceful_shutdown() {
        let dir = temp_dir("p1-p0-ring");
        let boot_id = "22222222-3333-4444-5555-666666666666";

        // 1. P1 thermal trip via PROCHOT in last 10s
        let p1_path = dir.join("p1.ring");
        {
            let mut ring = RingBuffer::open_or_create(&p1_path, FRAME_SIZE * 16).expect("p1");
            ring.write_frame(&make_tel_frame(
                boot_id,
                TelSample {
                    seq: 1,
                    mono_s: 50,
                    wall_s: 1_700_000_050,
                    pkg_mw: 380_000,
                    cpu_mc: 99_000,
                    core_mhz: 4200,
                    vcore_mv: 1190,
                    busy_bp: 9800,
                    throttle_flags: THROTTLE_PROCHOT,
                },
            ))
            .expect("write p1");
        }
        let p1_report = analyze_ring_file(&p1_path).expect("analyze p1");
        assert_eq!(p1_report.verdict.priority, VerdictPriority::P1);
        assert_eq!(p1_report.verdict.category, RebootCategory::ThermalTrip);
        let p1_srs = p1_report.silent_reset_summary.expect("p1 summary");
        assert_eq!(
            p1_srs.throttle_flags_seen & THROTTLE_PROCHOT,
            THROTTLE_PROCHOT
        );
        assert_eq!(p1_srs.peak_cpu_temp_c, Some(99.0));

        // 2. P0 graceful shutdown via MARKER_SHUTDOWN_SIGNAL at tail
        let p0_path = dir.join("p0.ring");
        {
            let mut ring = RingBuffer::open_or_create(&p0_path, FRAME_SIZE * 16).expect("p0");
            let mut tel = make_tel_frame(
                boot_id,
                TelSample {
                    seq: 1,
                    mono_s: 60,
                    wall_s: 1_700_000_060,
                    pkg_mw: 150_000,
                    cpu_mc: 60_000,
                    core_mhz: 3500,
                    vcore_mv: 1220,
                    busy_bp: 3000,
                    throttle_flags: 0,
                },
            );
            tel.provider_kind = PROVIDER_NATIVE;
            ring.write_frame(&tel).expect("write tel");
            let marker = IngestFrameV1::new_marker(
                2,
                boot_id,
                61_000_000_000,
                1_700_000_061_000_000_000,
                MARKER_SHUTDOWN_SIGNAL,
                "host-shutdown",
            );
            ring.write_frame(&marker).expect("write marker");
        }
        let p0_report = analyze_ring_file(&p0_path).expect("analyze p0");
        assert_eq!(p0_report.verdict.priority, VerdictPriority::P0);
        assert_eq!(p0_report.verdict.category, RebootCategory::GracefulShutdown);
        let p0_srs = p0_report
            .silent_reset_summary
            .expect("p0 ring still exposes telemetry summary");
        assert_eq!(p0_srs.peak_pkg_power_w, Some(150.0));
        assert_eq!(p0_srs.min_vcore_mv, Some(1220));

        let _ = fs::remove_dir_all(&dir);
    }
}

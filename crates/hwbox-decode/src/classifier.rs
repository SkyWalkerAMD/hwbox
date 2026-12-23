//! P0-P4 reboot root-cause classifier, confidence/conflict analysis, and P4 silent-reset
//! blackbox telemetry window statistics.

use std::collections::{BTreeMap, BTreeSet};

use hwbox_proto::fault::{
    FaultEvent, Severity, Subsystem, CODE_KERNEL_SOFTWARE_FAULT, CODE_OS_OOM_KILLER,
    CODE_OS_SYSRQ_RESET,
};
use hwbox_proto::hash::boot_id_hash;
use hwbox_proto::ingest::{
    provider_kind_name, provider_state_name, IngestFrameV1, FRAME_TYPE_TELEMETRY,
    MARKER_PREPARE_FOR_SHUTDOWN, MARKER_SHUTDOWN_SIGNAL, MARKER_WATCH_START, PRESENCE_CPU_BUSY,
    PRESENCE_PCIE_AER, PRESENCE_THROTTLE, THROTTLE_PROCHOT, THROTTLE_PSU_REDUNDANCY_LOST,
    THROTTLE_THERMAL, THROTTLE_VRM_ALERT,
};
use hwbox_proto::report::{
    format_utc_iso8601, BlackboxTailSummary, CollectorState, CollectorStatus, Confidence,
    HardwareHealthSummary, HealthState, IncidentKind, LoadWaveform, McaDomain, McaFaultRecord,
    RebootCategory, SilentResetSummary, Verdict, VerdictPriority,
};

const WINDOW_10S_NS: u64 = 10 * 1_000_000_000;
const WINDOW_60S_NS: u64 = 60 * 1_000_000_000;
const WINDOW_5M_NS: u64 = 300 * 1_000_000_000;
const DEFAULT_TAIL_SUMMARY_WINDOW_SEC: u64 = 10;
const SHUTDOWN_SUPERSEDED_TELEMETRY_NS: u64 = 1_000_000_000;
const WALL_CLOCK_SKEW_TOLERANCE_NS: i64 = 2_000_000_000;
const TJMAX_MARGIN_MC: i32 = 2_000; // 2.0 C in milli-Celsius
const STALE_SHUTDOWN_CONFLICT: &str = "stale_shutdown_marker_superseded_by_subsequent_activity";
const STALE_JOURNAL_SHUTDOWN_CONFLICT: &str =
    "stale_journal_shutdown_superseded_by_subsequent_activity";
const STALE_JOURNAL_ACTIVITY_WINDOW_S: i64 = 60;
const STALE_JOURNAL_TELEMETRY_WINDOW_S: i64 = 15;

/// Temporal margin (seconds) applied on each side of the previous boot window when determining
/// whether timestamped `bmc_sel` events belong to the previous boot incident.
pub const BMC_SEL_BOOT_WINDOW_MARGIN_S: i64 = 300;

/// Returns `true` strictly when `ev` is a `Subsystem::BmcIpmi` event that is explicitly tagged
/// `details["out_of_boot_window"] == true`, OR when BMC clock validity is confirmed
/// (`bmc_clock_valid == Some(true)`), `ev.aligned_ts_s` is present, and `boot_window` provides
/// valid bounds that `ts` falls strictly outside by more than [`BMC_SEL_BOOT_WINDOW_MARGIN_S`].
///
/// Conservative by design: returns `false` when `bmc_clock_valid` is `None` or `Some(false)`,
/// when `ev.aligned_ts_s` is `None`, when `boot_window` is `None`, or when `(Some(start), Some(end))`
/// is inverted (`start > end`).
pub fn is_out_of_boot_window_bmc_sel(
    ev: &FaultEvent,
    boot_window: Option<(Option<i64>, Option<i64>)>,
    bmc_clock_valid: Option<bool>,
) -> bool {
    if ev.subsystem != Subsystem::BmcIpmi {
        return false;
    }
    if ev
        .details
        .get("out_of_boot_window")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        return true;
    }
    if bmc_clock_valid != Some(true) {
        return false;
    }
    let Some(ts) = ev.aligned_ts_s else {
        return false;
    };
    let Some((start_opt, end_opt)) = boot_window else {
        return false;
    };
    match (start_opt, end_opt) {
        (Some(start_s), Some(end_s)) => {
            if start_s > end_s {
                return false;
            }
            ts < start_s.saturating_sub(BMC_SEL_BOOT_WINDOW_MARGIN_S)
                || ts > end_s.saturating_add(BMC_SEL_BOOT_WINDOW_MARGIN_S)
        }
        (Some(start_s), None) => ts < start_s.saturating_sub(BMC_SEL_BOOT_WINDOW_MARGIN_S),
        (None, Some(end_s)) => ts > end_s.saturating_add(BMC_SEL_BOOT_WINDOW_MARGIN_S),
        (None, None) => false,
    }
}

fn format_out_of_window_bmc_sel_note(ids: &[String]) -> String {
    const MAX_PREVIEW: usize = 5;
    if ids.len() <= MAX_PREVIEW {
        format!(
            "{} out-of-boot-window bmc_sel event(s) excluded from classification: {}",
            ids.len(),
            ids.join(", ")
        )
    } else {
        format!(
            "{} out-of-boot-window bmc_sel event(s) excluded from classification: {}, ... (+{} more)",
            ids.len(),
            ids[..MAX_PREVIEW].join(", "),
            ids.len() - MAX_PREVIEW
        )
    }
}

/// Inputs required for deterministic incident classification.
#[derive(Debug, Clone)]
pub struct ClassificationInput<'a> {
    pub kind: IncidentKind,
    pub events: &'a [FaultEvent],
    pub blackbox_frames: &'a [IngestFrameV1],
    pub prev_boot_id: Option<&'a str>,
    pub current_boot_id: &'a str,
    pub boot_changed: bool,
}

/// Output verdict plus optional blackbox telemetry summary for P0-P4 diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub struct ClassificationOutput {
    pub verdict: Verdict,
    pub silent_reset_summary: Option<SilentResetSummary>,
    pub blackbox_tail_summary: Option<BlackboxTailSummary>,
}

#[derive(Debug, Default)]
struct TierEvidence {
    categories: Vec<RebootCategory>,
    event_ids: Vec<String>,
    sources: BTreeSet<String>,
    reasons: Vec<String>,
}

impl TierEvidence {
    fn is_empty(&self) -> bool {
        self.event_ids.is_empty()
    }

    fn push(&mut self, category: RebootCategory, event_id: String, source: String, reason: String) {
        if !self.categories.contains(&category) {
            self.categories.push(category);
        }
        if !self.event_ids.contains(&event_id) {
            self.event_ids.push(event_id);
        }
        self.sources.insert(source);
        self.reasons.push(reason);
    }
}

/// Classify a `BootCollect` or `RuntimeFault` incident strictly following the P0 -> P4 hierarchy.
pub fn classify_incident(input: &ClassificationInput<'_>) -> ClassificationOutput {
    classify_incident_with_journal_tail(input, None)
}

/// Classify a `BootCollect` or `RuntimeFault` incident with an optional previous-boot journald
/// tail timestamp (`unix_s`) to reject stale `OS_JOURNAL_SHUTDOWN` events superseded by later
/// boot activity.
pub fn classify_incident_with_journal_tail(
    input: &ClassificationInput<'_>,
    last_journal_ts_s: Option<i64>,
) -> ClassificationOutput {
    classify_incident_with_journal_tail_and_cmdline(input, last_journal_ts_s, false)
}

/// Classify a `BootCollect` or `RuntimeFault` incident with optional journald tail timestamp
/// and kernel boot-parameter awareness (`idle_poll`: when `true` and package power telemetry is
/// absent, prevents artificially pinned ~100% `cpu_busy_pct` from triggering `SteadyHighLoad`).
pub fn classify_incident_with_journal_tail_and_cmdline(
    input: &ClassificationInput<'_>,
    last_journal_ts_s: Option<i64>,
    idle_poll: bool,
) -> ClassificationOutput {
    classify_incident_with_boot_window(input, last_journal_ts_s, idle_poll, None, None)
}

/// Classify a `BootCollect` or `RuntimeFault` incident with optional journald tail timestamp,
/// kernel boot-parameter awareness (`idle_poll`), and previous-boot window / BMC clock validity
/// to exclude out-of-boot-window `bmc_sel` records from active fault tiers, conflict reporting,
/// and secondary evidence while preserving them in `report.events` for auditability.
pub fn classify_incident_with_boot_window(
    input: &ClassificationInput<'_>,
    last_journal_ts_s: Option<i64>,
    idle_poll: bool,
    boot_window: Option<(Option<i64>, Option<i64>)>,
    bmc_clock_valid: Option<bool>,
) -> ClassificationOutput {
    let selected_frames = select_relevant_frames(input);
    let out_of_window_bmc_sel_ids: Vec<String> = input
        .events
        .iter()
        .filter(|ev| is_out_of_boot_window_bmc_sel(ev, boot_window, bmc_clock_valid))
        .map(|ev| ev.event_id.clone())
        .collect();
    let filtered_events: Option<Vec<FaultEvent>> = if out_of_window_bmc_sel_ids.is_empty() {
        None
    } else {
        Some(
            input
                .events
                .iter()
                .filter(|ev| !is_out_of_boot_window_bmc_sel(ev, boot_window, bmc_clock_valid))
                .cloned()
                .collect(),
        )
    };
    let active_events: &[FaultEvent] = filtered_events.as_deref().unwrap_or(input.events);

    if input.kind == IncidentKind::RuntimeFault {
        return classify_runtime_fault(
            active_events,
            &selected_frames,
            idle_poll,
            &out_of_window_bmc_sel_ids,
        );
    }

    let blackbox_tail_summary = compute_blackbox_tail_summary_with_idle_poll(
        active_events,
        &selected_frames,
        DEFAULT_TAIL_SUMMARY_WINDOW_SEC,
        idle_poll,
    );

    let prev_boot_blackbox_tail_wall_s: Option<i64> = selected_frames
        .iter()
        .rev()
        .find(|f| f.frame_type == FRAME_TYPE_TELEMETRY && f.wall_ns > 0)
        .map(|f| f.wall_ns / 1_000_000_000);
    let last_activity_ts: Option<i64> = match (prev_boot_blackbox_tail_wall_s, last_journal_ts_s) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let mut p0_graceful = TierEvidence::default();
    let mut p0_bmc_reset = TierEvidence::default();
    let mut p1 = TierEvidence::default();
    let mut p2 = TierEvidence::default();
    let mut p3 = TierEvidence::default();

    let mut stale_journal_shutdown_seen = false;
    let mut p1_has_non_latched_ac_failed = false;
    let mut p1_latched_ac_failed_ids: Vec<String> = Vec::new();
    let mut p2_has_timestamped_hw_fault = false;

    // 1. Evaluate all in-window events across tiers independently so cross-tier conflicts are preserved.
    for ev in active_events {
        let upper_code = ev.code.to_ascii_uppercase();
        let source = canonical_event_source(ev, &upper_code);

        // Skip deasserted IPMI SEL records so historical deassertions do not trigger fault tiers.
        if ev
            .details
            .get("is_deassert")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }

        // --- P0: GracefulShutdown (with stale OS_JOURNAL_SHUTDOWN guard) ---
        if upper_code == "OS_GRACEFUL_SHUTDOWN"
            || upper_code == "OS_JOURNAL_SHUTDOWN"
            || upper_code == CODE_OS_SYSRQ_RESET
            || ev.subsystem == Subsystem::OsShutdown
        {
            if upper_code == "OS_JOURNAL_SHUTDOWN" {
                if let Some(ev_ts) = ev.aligned_ts_s {
                    let older_than_activity = last_activity_ts.is_some_and(|act_ts| {
                        act_ts.saturating_sub(ev_ts) > STALE_JOURNAL_ACTIVITY_WINDOW_S
                    });
                    let superseded_by_telemetry =
                        prev_boot_blackbox_tail_wall_s.is_some_and(|bb_ts| {
                            bb_ts.saturating_sub(ev_ts) > STALE_JOURNAL_TELEMETRY_WINDOW_S
                        });
                    if older_than_activity || superseded_by_telemetry {
                        stale_journal_shutdown_seen = true;
                        continue;
                    }
                }
            }
            p0_graceful.push(
                RebootCategory::GracefulShutdown,
                ev.event_id.clone(),
                source.clone(),
                ev.summary.clone(),
            );
            continue;
        }

        // --- P0: RemoteBmcReset (kept separate from graceful shutdown so P1/P2 hardware faults
        //     are not masked when an admin resets a wedged host via BMC) ---
        if upper_code == "IPMI_RESTART_CHASSIS_CONTROL"
            || upper_code == "IPMI_RESTART_PEF_RESET"
            || upper_code == "IPMI_RESTART_PEF_POWER_CYCLE"
        {
            p0_bmc_reset.push(
                RebootCategory::RemoteBmcReset,
                ev.event_id.clone(),
                source.clone(),
                ev.summary.clone(),
            );
            continue;
        }

        // --- P1: PowerLoss / PsuFailure / ThermalTrip / VrmProtection ---
        if let Some(cat) = match_p1_event(ev, &upper_code) {
            if upper_code == "IPMI_CHASSIS_AC_FAILED" && ev.aligned_ts_s.is_none() {
                p1_latched_ac_failed_ids.push(ev.event_id.clone());
            } else {
                p1_has_non_latched_ac_failed = true;
            }
            p1.push(cat, ev.event_id.clone(), source.clone(), ev.summary.clone());
            continue;
        }

        // --- P2: HwMceFatal / MemoryEccUe / PcieFatal / SyncFlood ---
        if let Some(cat) = match_p2_event(ev, &upper_code) {
            if ev.aligned_ts_s.is_some() {
                p2_has_timestamped_hw_fault = true;
            }
            p2.push(cat, ev.event_id.clone(), source.clone(), ev.summary.clone());
            continue;
        }

        // --- P3: KernelPanic / WatchdogTimeout ---
        if let Some(cat) = match_p3_event(ev, &upper_code) {
            p3.push(cat, ev.event_id.clone(), source, ev.summary.clone());
        }
    }

    // 2. Evaluate blackbox frames for terminal P0 shutdown markers (rejecting superseded/stale
    //    markers and ignoring MARKER_SERVICE_STOP) and last-10s P1 thermal/power trips.
    let mut stale_shutdown_marker_seen = false;
    if !selected_frames.is_empty() {
        let tail_all_10s = slice_tail_window(&selected_frames, WINDOW_10S_NS);
        for (idx, &f) in selected_frames.iter().enumerate() {
            let is_shutdown_marker = f.marker_code == MARKER_SHUTDOWN_SIGNAL
                || f.marker_code == MARKER_PREPARE_FOR_SHUTDOWN;
            if is_shutdown_marker {
                if is_shutdown_marker_superseded(&selected_frames, idx, f) {
                    stale_shutdown_marker_seen = true;
                } else if tail_all_10s.iter().any(|&tf| std::ptr::eq(tf, f)) {
                    if f.marker_code == MARKER_SHUTDOWN_SIGNAL {
                        p0_graceful.push(
                            RebootCategory::GracefulShutdown,
                            "blackbox:marker_shutdown_signal".to_string(),
                            "blackbox_marker".to_string(),
                            "Blackbox ring recorded SHUTDOWN_SIGNAL marker".to_string(),
                        );
                    } else {
                        p0_graceful.push(
                            RebootCategory::GracefulShutdown,
                            "blackbox:marker_prepare_for_shutdown".to_string(),
                            "blackbox_marker".to_string(),
                            "Blackbox ring recorded PREPARE_FOR_SHUTDOWN marker".to_string(),
                        );
                    }
                }
            }
        }

        let telemetry_frames: Vec<&IngestFrameV1> = selected_frames
            .iter()
            .copied()
            .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
            .collect();
        let tail_10s = slice_tail_window(&telemetry_frames, WINDOW_10S_NS);

        for f in &tail_10s {
            let tflags = f.throttle_flags_opt().unwrap_or(0);
            if (tflags & THROTTLE_PROCHOT) != 0 {
                p1_has_non_latched_ac_failed = true;
                p1.push(
                    RebootCategory::ThermalTrip,
                    "blackbox:throttle_prochot".to_string(),
                    "blackbox_telemetry".to_string(),
                    "Blackbox last-10s telemetry asserted THROTTLE_PROCHOT".to_string(),
                );
            }
            if (tflags & THROTTLE_VRM_ALERT) != 0 {
                p1_has_non_latched_ac_failed = true;
                p1.push(
                    RebootCategory::VrmProtection,
                    "blackbox:throttle_vrm_alert".to_string(),
                    "blackbox_telemetry".to_string(),
                    "Blackbox last-10s telemetry asserted THROTTLE_VRM_ALERT".to_string(),
                );
            }
            if (tflags & THROTTLE_PSU_REDUNDANCY_LOST) != 0 {
                p1_has_non_latched_ac_failed = true;
                p1.push(
                    RebootCategory::PsuFailure,
                    "blackbox:throttle_psu_redundancy_lost".to_string(),
                    "blackbox_telemetry".to_string(),
                    "Blackbox last-10s telemetry asserted THROTTLE_PSU_REDUNDANCY_LOST".to_string(),
                );
            }
            if let (Some(cpu_mc), Some(tjmax_mc)) = (f.cpu_temp_max_mc_opt(), f.tjmax_mc_opt()) {
                if tjmax_mc > 0 && cpu_mc >= tjmax_mc.saturating_sub(TJMAX_MARGIN_MC) {
                    p1_has_non_latched_ac_failed = true;
                    p1.push(
                        RebootCategory::ThermalTrip,
                        "blackbox:cpu_temp_near_tjmax".to_string(),
                        "blackbox_telemetry".to_string(),
                        format!(
                            "Blackbox last-10s CPU temperature {:.1}C reached within 2C of TjMax {:.1}C",
                            f64::from(cpu_mc) / 1000.0,
                            f64::from(tjmax_mc) / 1000.0
                        ),
                    );
                }
            }
        }
    }

    // 2b. Demote untimestamped latched IPMI_CHASSIS_AC_FAILED when it is the SOLE P1 evidence
    //     and a timestamped P2 hardware fault (CATERR/MCE/CPER/EDAC UE) exists.
    let mut demoted_latched_ac_failed_ids: Vec<String> = Vec::new();
    let mut latched_ac_conflict: Option<String> = None;
    if !p1.is_empty()
        && !p1_has_non_latched_ac_failed
        && !p1_latched_ac_failed_ids.is_empty()
        && !p2.is_empty()
        && p2_has_timestamped_hw_fault
    {
        demoted_latched_ac_failed_ids = p1.event_ids.clone();
        latched_ac_conflict = Some(format!(
            "untimestamped latched IPMI_CHASSIS_AC_FAILED demoted in favor of timestamped P2 hardware fault: {}",
            demoted_latched_ac_failed_ids.join(", ")
        ));
        p1 = TierEvidence::default();
    }

    // 3. Pick winning tier:
    //    - Genuine graceful shutdown (p0_graceful) wins first.
    //    - P1/P2 hardware faults beat remote_bmc_reset (annotating recovered_via = "remote_bmc_reset").
    //    - P3 KernelSoftwareFault / KernelPanic also beat remote_bmc_reset (annotating recovered_via = "remote_bmc_reset").
    //    - Standalone remote_bmc_reset (no P1/P2/P3 software fault) stays P0 remote_bmc_reset with recovered_via = None.
    //    - Otherwise P3 (e.g. WatchdogTimeout), then P4 fallback.
    let (winner, recovered_via): (Option<(VerdictPriority, &TierEvidence)>, Option<String>) =
        if !p0_graceful.is_empty() {
            (Some((VerdictPriority::P0, &p0_graceful)), None)
        } else if !p1.is_empty() {
            let rec = (!p0_bmc_reset.is_empty()).then(|| "remote_bmc_reset".to_string());
            (Some((VerdictPriority::P1, &p1)), rec)
        } else if !p2.is_empty() {
            let rec = (!p0_bmc_reset.is_empty()).then(|| "remote_bmc_reset".to_string());
            (Some((VerdictPriority::P2, &p2)), rec)
        } else if !p3.is_empty()
            && (p3.categories.contains(&RebootCategory::KernelSoftwareFault)
                || p3.categories.contains(&RebootCategory::KernelPanic))
        {
            let rec = (!p0_bmc_reset.is_empty()).then(|| "remote_bmc_reset".to_string());
            (Some((VerdictPriority::P3, &p3)), rec)
        } else if !p0_bmc_reset.is_empty() {
            (Some((VerdictPriority::P0, &p0_bmc_reset)), None)
        } else if !p3.is_empty() {
            (Some((VerdictPriority::P3, &p3)), None)
        } else {
            (None, None)
        };

    let conflict_tiers: [(VerdictPriority, &TierEvidence); 4] = [
        (VerdictPriority::P0, &p0_graceful),
        (VerdictPriority::P1, &p1),
        (VerdictPriority::P2, &p2),
        (VerdictPriority::P3, &p3),
    ];

    if let Some((win_priority, win_ev)) = winner {
        let win_category = pick_category_for_tier(win_priority, &win_ev.categories);
        let confidence = if win_ev.sources.len() >= 2 {
            Confidence::High
        } else {
            Confidence::Medium
        };

        let primary_evidence_ids = win_ev.event_ids.clone();
        let mut secondary_evidence_ids: Vec<String> = Vec::new();
        let mut conflicts: Vec<String> = Vec::new();

        for &(tier_prio, tier_ev) in &conflict_tiers {
            if std::ptr::eq(tier_ev, win_ev) || tier_ev.is_empty() {
                continue;
            }
            let other_cat = pick_category_for_tier(tier_prio, &tier_ev.categories);
            conflicts.push(format!(
                "{} ({}) evidence also present alongside {} ({}): {}",
                tier_prio.as_str(),
                other_cat.as_str(),
                win_priority.as_str(),
                win_category.as_str(),
                tier_ev.event_ids.join(", ")
            ));
            for id in &tier_ev.event_ids {
                if !primary_evidence_ids.contains(id) && !secondary_evidence_ids.contains(id) {
                    secondary_evidence_ids.push(id.clone());
                }
            }
        }

        if recovered_via.is_some() {
            for id in &p0_bmc_reset.event_ids {
                if !primary_evidence_ids.contains(id) && !secondary_evidence_ids.contains(id) {
                    secondary_evidence_ids.push(id.clone());
                }
            }
        }

        if let Some(conflict) = latched_ac_conflict {
            conflicts.push(conflict);
            for id in &demoted_latched_ac_failed_ids {
                if !primary_evidence_ids.contains(id) && !secondary_evidence_ids.contains(id) {
                    secondary_evidence_ids.push(id.clone());
                }
            }
        }

        if stale_shutdown_marker_seen && !conflicts.iter().any(|c| c == STALE_SHUTDOWN_CONFLICT) {
            conflicts.push(STALE_SHUTDOWN_CONFLICT.to_string());
        }
        if stale_journal_shutdown_seen
            && !conflicts
                .iter()
                .any(|c| c == STALE_JOURNAL_SHUTDOWN_CONFLICT)
        {
            conflicts.push(STALE_JOURNAL_SHUTDOWN_CONFLICT.to_string());
        }
        if !out_of_window_bmc_sel_ids.is_empty() {
            conflicts.push(format_out_of_window_bmc_sel_note(
                &out_of_window_bmc_sel_ids,
            ));
        }

        // Attach remaining non-primary, non-informational-baseline in-window events as secondary evidence.
        for ev in active_events {
            if !is_informational_static_baseline(ev)
                && !primary_evidence_ids.contains(&ev.event_id)
                && !secondary_evidence_ids.contains(&ev.event_id)
            {
                secondary_evidence_ids.push(ev.event_id.clone());
            }
        }

        let mut summary = format!(
            "{} {}: {}",
            win_priority.as_str(),
            win_category.as_str(),
            win_ev
                .reasons
                .first()
                .map(String::as_str)
                .unwrap_or("hardware/OS evidence detected")
        );
        if let Some(ref via) = recovered_via {
            summary.push_str(&format!(" (recovered via {via})"));
        }

        let silent_reset_summary =
            if win_priority == VerdictPriority::P1 && !selected_frames.is_empty() {
                Some(compute_silent_reset_summary(
                    active_events,
                    &selected_frames,
                ))
            } else {
                None
            };

        return ClassificationOutput {
            verdict: Verdict {
                priority: win_priority,
                category: win_category,
                confidence,
                summary,
                primary_evidence_ids,
                secondary_evidence_ids,
                conflicts,
                recovered_via,
            },
            silent_reset_summary,
            blackbox_tail_summary,
        };
    }

    // 4. P4 fallback: SilentHardReset (boot changed or blackbox frames ceased without shutdown
    //    marker) vs Unknown.
    let is_silent_reset = input.boot_changed || !selected_frames.is_empty();
    let category = if is_silent_reset {
        RebootCategory::SilentHardReset
    } else {
        RebootCategory::Unknown
    };

    let summary_stats = compute_silent_reset_summary(active_events, &selected_frames);
    let secondary_evidence_ids: Vec<String> = active_events
        .iter()
        .filter(|e| !is_informational_static_baseline(e))
        .map(|e| e.event_id.clone())
        .collect();

    let summary = if is_silent_reset {
        format!(
            "P4 silent_hard_reset: no P0-P3 fault signature found ({} blackbox frames in last 10s, {} precursor soft errors)",
            summary_stats.window_frames_10s,
            summary_stats.precursor_soft_errors_5m.len()
        )
    } else {
        "P4 unknown: no boot transition, blackbox telemetry, or fault events recorded".to_string()
    };

    let silent_reset_summary = if is_silent_reset || !selected_frames.is_empty() {
        Some(summary_stats)
    } else {
        None
    };

    let mut p4_conflicts = Vec::new();
    if stale_shutdown_marker_seen {
        p4_conflicts.push(STALE_SHUTDOWN_CONFLICT.to_string());
    }
    if stale_journal_shutdown_seen {
        p4_conflicts.push(STALE_JOURNAL_SHUTDOWN_CONFLICT.to_string());
    }
    if !out_of_window_bmc_sel_ids.is_empty() {
        p4_conflicts.push(format_out_of_window_bmc_sel_note(
            &out_of_window_bmc_sel_ids,
        ));
    }

    ClassificationOutput {
        verdict: Verdict {
            priority: VerdictPriority::P4,
            category,
            confidence: Confidence::Low,
            summary,
            primary_evidence_ids: Vec::new(),
            secondary_evidence_ids,
            conflicts: p4_conflicts,
            recovered_via: None,
        },
        silent_reset_summary,
        blackbox_tail_summary,
    }
}

fn classify_runtime_fault(
    active_events: &[FaultEvent],
    selected_frames: &[&IngestFrameV1],
    idle_poll: bool,
    out_of_window_bmc_sel_ids: &[String],
) -> ClassificationOutput {
    let mut is_thermal_power = false;
    let mut primary_ids = Vec::new();
    let mut secondary_ids = Vec::new();
    let mut primary_sources: BTreeSet<String> = BTreeSet::new();
    let mut primary_reasons = Vec::new();

    for ev in active_events {
        let upper_code = ev.code.to_ascii_uppercase();
        if ev.subsystem == Subsystem::ThermalPower || match_p1_event(ev, &upper_code).is_some() {
            is_thermal_power = true;
        }
        if ev.severity >= Severity::Error {
            primary_ids.push(ev.event_id.clone());
            primary_sources.insert(canonical_event_source(ev, &upper_code));
            primary_reasons.push(ev.summary.clone());
        }
    }

    // If no Error/Fatal events, promote Warning fault events (e.g. EDAC_CE_STORM, PCIE_AER_COR_BURST).
    if primary_ids.is_empty() {
        for ev in active_events {
            let upper_code = ev.code.to_ascii_uppercase();
            if ev.severity >= Severity::Warning {
                primary_ids.push(ev.event_id.clone());
                primary_sources.insert(canonical_event_source(ev, &upper_code));
                primary_reasons.push(ev.summary.clone());
            }
        }
    }

    for ev in active_events {
        if !is_informational_static_baseline(ev) && !primary_ids.contains(&ev.event_id) {
            secondary_ids.push(ev.event_id.clone());
        }
    }

    let priority = if is_thermal_power {
        VerdictPriority::P1
    } else {
        VerdictPriority::P2
    };
    let confidence = if primary_sources.len() >= 2 {
        Confidence::High
    } else if !primary_ids.is_empty() {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    let summary = if let Some(first) = primary_reasons.first() {
        format!("{} runtime_hardware_fault: {first}", priority.as_str())
    } else {
        format!(
            "{} runtime_hardware_fault: runtime fault incident recorded",
            priority.as_str()
        )
    };

    let silent_reset_summary = if priority == VerdictPriority::P1 && !selected_frames.is_empty() {
        Some(compute_silent_reset_summary(active_events, selected_frames))
    } else {
        None
    };
    let blackbox_tail_summary = compute_blackbox_tail_summary_with_idle_poll(
        active_events,
        selected_frames,
        DEFAULT_TAIL_SUMMARY_WINDOW_SEC,
        idle_poll,
    );
    let conflicts = if out_of_window_bmc_sel_ids.is_empty() {
        Vec::new()
    } else {
        vec![format_out_of_window_bmc_sel_note(out_of_window_bmc_sel_ids)]
    };

    ClassificationOutput {
        verdict: Verdict {
            priority,
            category: RebootCategory::RuntimeHardwareFault,
            confidence,
            summary,
            primary_evidence_ids: primary_ids,
            secondary_evidence_ids: secondary_ids,
            conflicts,
            recovered_via: None,
        },
        silent_reset_summary,
        blackbox_tail_summary,
    }
}

fn match_p1_event(ev: &FaultEvent, upper_code: &str) -> Option<RebootCategory> {
    if upper_code == "WATCHDOG_OVERHEAT"
        || upper_code == "CHIPSET_THERMAL_TRIP"
        || upper_code == "IPMI_SEL_OEM_THERMAL_TRIP"
        || upper_code.contains("THERMTRIP")
        || upper_code.contains("THERMAL_TRIP")
        || upper_code == "IPMI_SEL_TEMP_UNR"
        || upper_code == "IPMI_SEL_MEM_OVERTEMP"
        || (ev.subsystem == Subsystem::ThermalPower && ev.severity == Severity::Fatal)
    {
        return Some(RebootCategory::ThermalTrip);
    }

    if upper_code == "IPMI_SEL_OEM_VRM_FAULT"
        || upper_code.contains("VRM_FAULT")
        || upper_code.contains("VRM_ALERT")
        || upper_code.contains("VRM_PROTECTION")
        || upper_code.contains("VRM_OCP")
        || upper_code.contains("VRM_OVERTEMP")
        || upper_code.contains("VR_FAULT")
        || (ev.severity == Severity::Fatal
            && matches!(
                upper_code,
                "IPMI_SEL_VOLT_LNR" | "IPMI_SEL_VOLT_UNR" | "IPMI_SEL_CURR_UNR"
            ))
    {
        return Some(RebootCategory::VrmProtection);
    }

    if upper_code == "IPMI_SEL_OEM_PSU_FAIL"
        || upper_code.contains("POWER_OVERLOAD")
        || upper_code.contains("POWER_FAULT")
        || upper_code.contains("PSU_FAILURE")
        || upper_code.contains("PSU_FAULT")
        || upper_code.contains("PSU_REDUNDANCY_LOST")
        || upper_code.contains("POWER_SUPPLY_FAIL")
    {
        return Some(RebootCategory::PsuFailure);
    }

    if upper_code == "WATCHDOG_POWERUNDER"
        || upper_code == "WATCHDOG_POWEROVER"
        || upper_code == "CHIPSET_PWR_FLR"
        || upper_code == "CHIPSET_PWR_GOOD_FAIL"
        || upper_code == "IPMI_SEL_OEM_AC_LOST"
        || upper_code == "IPMI_SEL_PSU_INPUT_OUT_OF_RANGE"
        || upper_code == "IPMI_RESTART_AUTO_ALWAYS_RESTORE"
        || upper_code == "IPMI_RESTART_AUTO_RESTORE_PREVIOUS"
        || upper_code.contains("AC_FAILED")
        || upper_code.contains("AC_LOST")
        || upper_code.contains("POWER_LOSS")
        || upper_code.contains("PWR_FLR")
    {
        return Some(RebootCategory::PowerLoss);
    }

    None
}

fn match_p2_event(ev: &FaultEvent, upper_code: &str) -> Option<RebootCategory> {
    if upper_code == "CHIPSET_AMD_SYNC_FLOOD"
        || upper_code.contains("SYNC_FLOOD")
        || upper_code.contains("SYNCFLOOD")
    {
        return Some(RebootCategory::SyncFlood);
    }

    if upper_code == "EDAC_MEM_UE"
        || upper_code == "EDAC_UE_EXISTING"
        || upper_code == "CPER_MEM_UE"
        || upper_code == "CPER_MEMORY_UNCORRECTED"
        || upper_code == "IPMI_SEL_OEM_MEM_UE"
        || upper_code == "KMSG_EDAC_UE"
        || upper_code == "KMSG_HWPOISON"
        || upper_code == "IPMI_SEL_MEM_PARITY"
        || upper_code.contains("MEM_UE")
        || upper_code.contains("MEMORY_UE")
        || upper_code.contains("ECC_UE")
    {
        return Some(RebootCategory::MemoryEccUe);
    }

    if upper_code == "PCIE_AER_FATAL"
        || upper_code == "CPER_PCIE_FATAL"
        || upper_code == "CPER_PCIE_NONFATAL"
        || upper_code == "IPMI_SEL_OEM_PCIE_FATAL"
        || upper_code == "KMSG_PCIE_AER_FATAL"
        || upper_code == "KMSG_PCIE_DPC"
        || upper_code == "IPMI_SEL_PCI_SERR"
        || (ev.subsystem == Subsystem::PcieAer && ev.severity == Severity::Fatal)
    {
        return Some(RebootCategory::PcieFatal);
    }

    if upper_code == "CPER_IA32_MCA_FATAL"
        || upper_code == "CPER_IA32_X64_UNCORRECTED"
        || upper_code == "CHIPSET_AMD_TRIPLE_FAULT"
        || upper_code == "IPMI_SEL_OEM_CPU_IERR"
        || upper_code == "KMSG_MCE_FATAL"
        || upper_code == "IPMI_SEL_PROC_MCE"
        || upper_code == "IPMI_SEL_BUS_FATAL_ERR"
        || upper_code == "IPMI_SEL_BUS_UNCORR_ERR"
        || upper_code == "IPMI_SEL_BUS_TIMEOUT"
        || upper_code.contains("CATERR")
        || upper_code.contains("IERR")
        || upper_code.contains("MCERR")
        || (ev.subsystem == Subsystem::AcpiCper
            && ev.severity == Severity::Fatal
            && !upper_code.contains("CORRECTED")
            && !upper_code.ends_with("_CE"))
        || (ev.subsystem == Subsystem::CpuMca && ev.severity == Severity::Fatal)
    {
        return Some(RebootCategory::HwMceFatal);
    }

    None
}

fn match_p3_event(ev: &FaultEvent, upper_code: &str) -> Option<RebootCategory> {
    if upper_code == CODE_OS_OOM_KILLER || upper_code == "KMSG_OOM_KILLER" {
        return None;
    }

    if upper_code == CODE_KERNEL_SOFTWARE_FAULT
        || upper_code == "KMSG_HARD_LOCKUP"
        || upper_code == "KMSG_SOFT_LOCKUP"
        || upper_code == "KMSG_RCU_STALL"
        || upper_code == "KMSG_HUNG_TASK"
    {
        return Some(RebootCategory::KernelSoftwareFault);
    }

    if upper_code == "KERNEL_PANIC"
        || upper_code == "KERNEL_OOPS"
        || upper_code == "KMSG_NMI"
        || (ev.subsystem == Subsystem::KernelCrash && ev.severity == Severity::Fatal)
    {
        return Some(RebootCategory::KernelPanic);
    }

    if upper_code == "WATCHDOG_CARDRESET"
        || upper_code == "CHIPSET_WATCHDOG_RESET"
        || upper_code == "IPMI_SEL_OEM_WATCHDOG_ASR"
        || upper_code == "IPMI_RESTART_WATCHDOG"
        || upper_code.starts_with("IPMI_SEL_WATCHDOG")
        || (ev.subsystem == Subsystem::BmcIpmi && upper_code.contains("WATCHDOG"))
    {
        return Some(RebootCategory::WatchdogTimeout);
    }

    None
}

fn pick_category_for_tier(
    priority: VerdictPriority,
    categories: &[RebootCategory],
) -> RebootCategory {
    let order: &[RebootCategory] = match priority {
        VerdictPriority::P0 => &[
            RebootCategory::GracefulShutdown,
            RebootCategory::RemoteBmcReset,
        ],
        VerdictPriority::P1 => &[
            RebootCategory::ThermalTrip,
            RebootCategory::VrmProtection,
            RebootCategory::PsuFailure,
            RebootCategory::PowerLoss,
        ],
        VerdictPriority::P2 => &[
            RebootCategory::MemoryEccUe,
            RebootCategory::PcieFatal,
            RebootCategory::SyncFlood,
            RebootCategory::HwMceFatal,
        ],
        VerdictPriority::P3 => &[
            RebootCategory::KernelPanic,
            RebootCategory::KernelSoftwareFault,
            RebootCategory::WatchdogTimeout,
        ],
        VerdictPriority::P4 => &[RebootCategory::SilentHardReset, RebootCategory::Unknown],
    };

    for &candidate in order {
        if categories.contains(&candidate) {
            return candidate;
        }
    }
    categories
        .first()
        .copied()
        .unwrap_or(RebootCategory::Unknown)
}

fn canonical_event_source(ev: &FaultEvent, upper_code: &str) -> String {
    if let Some(src) = ev.details.get("source").and_then(|v| v.as_str()) {
        let trimmed = src.trim();
        if !trimmed.is_empty() {
            return trimmed.to_ascii_lowercase();
        }
    }
    if upper_code == "OS_GRACEFUL_SHUTDOWN" {
        return "wtmp".to_string();
    }
    if upper_code == "OS_JOURNAL_SHUTDOWN" {
        return "journald".to_string();
    }
    if ev.event_id.starts_with("pstore-") {
        return "pstore".to_string();
    }
    ev.subsystem.as_str().to_string()
}

/// Extract the trailing `window_ns` slice anchored at the newest frame ordered by
/// `(seq, mono_ns)`.
///
/// Primary axis (`anchor.wall_ns > 0`): walks backward by `wall_ns` with a 2-second NTP backward
/// skew tolerance, ignoring `wall_ns <= 0` or wild future timestamps and breaking on the first
/// frame older than `window_ns`.
///
/// Fallback axis (`anchor.wall_ns <= 0`): walks backward by `mono_ns` and breaks immediately on
/// any `mono_ns` reset discontinuity (`f.mono_ns > prev_mono`) so pre-restart high-`mono_ns`
/// frames can never bleed into the post-restart tail window.
pub fn slice_tail_window<'a>(
    frames: &[&'a IngestFrameV1],
    window_ns: u64,
) -> Vec<&'a IngestFrameV1> {
    if frames.is_empty() {
        return Vec::new();
    }

    let mut sorted: Vec<&'a IngestFrameV1> = frames.to_vec();
    sorted.sort_by_key(|f| (f.seq, f.mono_ns));

    let anchor = *sorted.last().expect("non-empty frames checked above");
    let mut picked: Vec<&'a IngestFrameV1> = vec![anchor];

    if anchor.wall_ns > 0 {
        for &f in sorted[..sorted.len() - 1].iter().rev() {
            if f.wall_ns <= 0 {
                continue;
            }
            if f.wall_ns > anchor.wall_ns {
                let ahead = f.wall_ns.saturating_sub(anchor.wall_ns);
                if ahead <= WALL_CLOCK_SKEW_TOLERANCE_NS {
                    picked.push(f);
                }
                continue;
            }
            let delta = u64::try_from(anchor.wall_ns.saturating_sub(f.wall_ns)).unwrap_or(u64::MAX);
            if delta <= window_ns {
                picked.push(f);
            } else {
                break;
            }
        }
    } else {
        let mut prev_mono = anchor.mono_ns;
        for &f in sorted[..sorted.len() - 1].iter().rev() {
            if f.mono_ns > prev_mono {
                // Crossed a pre-restart mono_ns reset discontinuity: stop immediately.
                break;
            }
            let delta = anchor.mono_ns.saturating_sub(f.mono_ns);
            if delta <= window_ns {
                picked.push(f);
                prev_mono = f.mono_ns;
            } else {
                break;
            }
        }
    }

    picked.reverse();
    picked
}

fn is_shutdown_marker_superseded(
    selected_frames: &[&IngestFrameV1],
    marker_idx: usize,
    marker: &IngestFrameV1,
) -> bool {
    let mut post_reset_tel_count: usize = 0;
    let mut post_reset_min_mono: u64 = u64::MAX;
    let mut post_reset_max_mono: u64 = 0;

    for (later_idx, &later) in selected_frames.iter().enumerate() {
        if later_idx == marker_idx || later.boot_id_hash != marker.boot_id_hash {
            continue;
        }
        let is_subsequent = if marker.seq == 0 && later.seq == 0 {
            later_idx > marker_idx
        } else {
            later.seq > marker.seq
        };
        if !is_subsequent {
            continue;
        }
        if later.marker_code == MARKER_WATCH_START {
            return true;
        }
        if later.frame_type == FRAME_TYPE_TELEMETRY {
            if later.wall_ns > 0
                && marker.wall_ns > 0
                && later.wall_ns.saturating_sub(marker.wall_ns)
                    > SHUTDOWN_SUPERSEDED_TELEMETRY_NS as i64
            {
                return true;
            }
            if later.mono_ns >= marker.mono_ns
                && later.mono_ns.saturating_sub(marker.mono_ns) > SHUTDOWN_SUPERSEDED_TELEMETRY_NS
            {
                return true;
            }
            if later.mono_ns < marker.mono_ns {
                post_reset_tel_count = post_reset_tel_count.saturating_add(1);
                post_reset_min_mono = post_reset_min_mono.min(later.mono_ns);
                post_reset_max_mono = post_reset_max_mono.max(later.mono_ns);
                if post_reset_tel_count >= 2
                    || post_reset_max_mono.saturating_sub(post_reset_min_mono)
                        > SHUTDOWN_SUPERSEDED_TELEMETRY_NS
                    || later.mono_ns > SHUTDOWN_SUPERSEDED_TELEMETRY_NS
                {
                    return true;
                }
            }
        }
    }
    false
}

fn group_frame_refs_by_boot_newest_first<'a>(
    frames: &'a [IngestFrameV1],
) -> Vec<(u64, Vec<&'a IngestFrameV1>)> {
    let mut by_boot: BTreeMap<u64, Vec<&'a IngestFrameV1>> = BTreeMap::new();
    for frame in frames {
        by_boot.entry(frame.boot_id_hash).or_default().push(frame);
    }

    let mut groups: Vec<(u64, Vec<&'a IngestFrameV1>)> = by_boot
        .into_iter()
        .map(|(h, mut group_frames)| {
            group_frames.sort_by_key(|f| (f.seq, f.mono_ns));
            (h, group_frames)
        })
        .collect();

    groups.sort_by(|a, b| {
        let key_a =
            a.1.iter()
                .map(|f| (f.seq, f.mono_ns))
                .max()
                .unwrap_or((0, 0));
        let key_b =
            b.1.iter()
                .map(|f| (f.seq, f.mono_ns))
                .max()
                .unwrap_or((0, 0));
        key_b.cmp(&key_a).then_with(|| a.0.cmp(&b.0))
    });
    groups
}

fn select_relevant_frames<'a>(input: &ClassificationInput<'a>) -> Vec<&'a IngestFrameV1> {
    if input.blackbox_frames.is_empty() {
        return Vec::new();
    }

    let mut chosen: Vec<&'a IngestFrameV1> = if input.kind == IncidentKind::RuntimeFault {
        if !input.current_boot_id.trim().is_empty()
            && input.blackbox_frames.iter().any(|f| f.boot_id_hash != 0)
        {
            let cur_hash = boot_id_hash(input.current_boot_id);
            input
                .blackbox_frames
                .iter()
                .filter(|f| f.boot_id_hash == cur_hash)
                .collect()
        } else {
            input.blackbox_frames.iter().collect()
        }
    } else if input.boot_changed {
        if let Some(prev) = input.prev_boot_id.filter(|s| !s.trim().is_empty()) {
            // Strict boot_id isolation: when prev_boot_id is known, NEVER fall back to
            // current_boot_id or unrelated boots if prev_boot_id has zero frames.
            let prev_hash = boot_id_hash(prev);
            input
                .blackbox_frames
                .iter()
                .filter(|f| f.boot_id_hash == prev_hash)
                .collect()
        } else if !input.current_boot_id.trim().is_empty() {
            let cur_hash = boot_id_hash(input.current_boot_id);
            let non_current: Vec<&'a IngestFrameV1> = input
                .blackbox_frames
                .iter()
                .filter(|f| f.boot_id_hash != cur_hash)
                .collect();
            if let Some(target_hash) = non_current
                .iter()
                .max_by_key(|f| (f.seq, f.mono_ns))
                .map(|f| f.boot_id_hash)
            {
                non_current
                    .into_iter()
                    .filter(|f| f.boot_id_hash == target_hash)
                    .collect()
            } else {
                input
                    .blackbox_frames
                    .iter()
                    .filter(|f| f.boot_id_hash == cur_hash)
                    .collect()
            }
        } else {
            input.blackbox_frames.iter().collect()
        }
    } else if !input.current_boot_id.trim().is_empty()
        && input.blackbox_frames.iter().any(|f| f.boot_id_hash != 0)
    {
        // BootCollect with `!boot_changed` (same-boot `--force`): anchor to the previous boot's
        // ring frames whenever available so post-crash `--force` re-collection preserves the
        // crash-boot telemetry tail.
        let cur_trimmed = input.current_boot_id.trim();
        let cur_hash = boot_id_hash(input.current_boot_id);
        let prev_trimmed = input.prev_boot_id.map(str::trim).filter(|s| !s.is_empty());

        let prev_matched: Option<Vec<&'a IngestFrameV1>> = input
            .prev_boot_id
            .filter(|p| !p.trim().is_empty() && p.trim() != cur_trimmed)
            .and_then(|prev| {
                let prev_hash = boot_id_hash(prev);
                let matched: Vec<&'a IngestFrameV1> = input
                    .blackbox_frames
                    .iter()
                    .filter(|f| f.boot_id_hash == prev_hash)
                    .collect();
                (!matched.is_empty()).then_some(matched)
            });

        if let Some(matched) = prev_matched {
            matched
        } else if !input
            .blackbox_frames
            .iter()
            .any(|f| f.boot_id_hash == cur_hash)
        {
            // Caller already anchored a historical boot (no current-boot frames present).
            let groups = group_frame_refs_by_boot_newest_first(input.blackbox_frames);
            groups
                .into_iter()
                .next()
                .map(|(_, frames)| frames)
                .unwrap_or_default()
        } else if prev_trimmed != Some(cur_trimmed) {
            let groups = group_frame_refs_by_boot_newest_first(input.blackbox_frames);
            if groups.len() >= 2 && groups[0].0 == cur_hash {
                groups
                    .into_iter()
                    .nth(1)
                    .map(|(_, frames)| frames)
                    .unwrap_or_default()
            } else {
                input
                    .blackbox_frames
                    .iter()
                    .filter(|f| f.boot_id_hash == cur_hash)
                    .collect()
            }
        } else {
            input
                .blackbox_frames
                .iter()
                .filter(|f| f.boot_id_hash == cur_hash)
                .collect()
        }
    } else {
        input.blackbox_frames.iter().collect()
    };

    chosen.sort_by_key(|f| (f.seq, f.mono_ns));
    chosen
}

/// Compute an adaptive pre-death slope window (in seconds, clamped to `3..=10`) based on the
/// median inter-frame cadence of telemetry frames so slower providers (e.g. 3.5s `exec-json`)
/// reliably retain `>= 2` frames for `delta_pkg_power_w` and `delta_cpu_busy_pct`.
pub fn compute_adaptive_slope_window_s(telemetry_frames: &[&IngestFrameV1]) -> u32 {
    let mut tel: Vec<&IngestFrameV1> = telemetry_frames
        .iter()
        .copied()
        .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
        .collect();
    if tel.len() < 2 {
        return 3;
    }
    tel.sort_by_key(|f| (f.seq, f.mono_ns));

    let recent = slice_tail_window(&tel, WINDOW_60S_NS);
    let sample_slice: &[&IngestFrameV1] = if recent.len() >= 2 { &recent } else { &tel };

    let mut deltas_ms: Vec<u64> = Vec::with_capacity(sample_slice.len().saturating_sub(1));
    for pair in sample_slice.windows(2) {
        let a = pair[0];
        let b = pair[1];
        let delta_ns: Option<u64> = if a.wall_ns > 0 && b.wall_ns > 0 {
            (b.wall_ns > a.wall_ns).then(|| (b.wall_ns - a.wall_ns) as u64)
        } else {
            (b.mono_ns > a.mono_ns).then(|| b.mono_ns - a.mono_ns)
        };
        if let Some(ns) = delta_ns {
            let ms = (ns / 1_000_000).max(1);
            deltas_ms.push(ms);
        }
    }

    let median_interval_ms = if deltas_ms.is_empty() {
        1_000u64
    } else {
        deltas_ms.sort_unstable();
        deltas_ms[(deltas_ms.len() - 1) / 2]
    };

    ((median_interval_ms.saturating_mul(2).saturating_add(999)) / 1_000).clamp(3, 10) as u32
}

/// Classify the pre-death telemetry load waveform in strict priority order:
/// 1. `ThermalSaturation`
/// 2. `TransientLoadDrop`
/// 3. `SteadyHighLoad`
/// 4. `LowLoad`
/// 5. `Normal`
pub fn classify_load_waveform(
    telemetry_frames: &[&IngestFrameV1],
    window_ns: u64,
    delta_pkg_power_w: Option<f64>,
    delta_cpu_busy_pct: Option<f64>,
) -> LoadWaveform {
    classify_load_waveform_with_idle_poll(
        telemetry_frames,
        window_ns,
        delta_pkg_power_w,
        delta_cpu_busy_pct,
        false,
    )
}

/// Classify the pre-death telemetry load waveform with optional `idle=poll` protection:
/// when `idle_poll` is `true` and no real `pkg_power_w` telemetry is present in the tail window,
/// `mean_busy >= 90.0%` degrades to [`LoadWaveform::Normal`] instead of falsely claiming
/// [`LoadWaveform::SteadyHighLoad`].
pub fn classify_load_waveform_with_idle_poll(
    telemetry_frames: &[&IngestFrameV1],
    window_ns: u64,
    delta_pkg_power_w: Option<f64>,
    delta_cpu_busy_pct: Option<f64>,
    idle_poll: bool,
) -> LoadWaveform {
    let tel: Vec<&IngestFrameV1> = telemetry_frames
        .iter()
        .copied()
        .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
        .collect();
    if tel.is_empty() {
        return LoadWaveform::Normal;
    }

    let tail = slice_tail_window(&tel, window_ns);

    // 1. ThermalSaturation: within 1.0C of TjMax OR THROTTLE_THERMAL | THROTTLE_PROCHOT
    for f in &tail {
        if let (Some(cpu_mc), Some(tjmax_mc)) = (f.cpu_temp_max_mc_opt(), f.tjmax_mc_opt()) {
            if tjmax_mc > 0 && cpu_mc >= tjmax_mc.saturating_sub(1_000) {
                return LoadWaveform::ThermalSaturation;
            }
        }
        if f.throttle_flags_opt()
            .is_some_and(|tf| (tf & (THROTTLE_THERMAL | THROTTLE_PROCHOT)) != 0)
        {
            return LoadWaveform::ThermalSaturation;
        }
    }

    if tail.len() < 2 {
        return LoadWaveform::Normal;
    }

    let busy_vals: Vec<f64> = tail
        .iter()
        .filter_map(|f| f.cpu_busy_bp_opt().map(|bp| f64::from(bp) / 100.0))
        .collect();
    let pkg_vals: Vec<f64> = tail
        .iter()
        .filter_map(|f| f.pkg_power_mw_opt().map(|mw| f64::from(mw) / 1000.0))
        .collect();

    // 2. TransientLoadDrop: sharp drop in CPU busy (>= 30%) or package power (>= 80W)
    let prior_busy_drop = if busy_vals.len() >= 2 {
        let last_busy = *busy_vals.last().expect("len >= 2");
        let max_prior = busy_vals[..busy_vals.len() - 1]
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        (max_prior - last_busy) >= 30.0
    } else {
        false
    };
    let prior_pkg_drop = if pkg_vals.len() >= 2 {
        let last_pkg = *pkg_vals.last().expect("len >= 2");
        let max_prior = pkg_vals[..pkg_vals.len() - 1]
            .iter()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        (max_prior - last_pkg) >= 80.0
    } else {
        false
    };
    if delta_cpu_busy_pct.is_some_and(|d| d <= -30.0)
        || delta_pkg_power_w.is_some_and(|d| d <= -80.0)
        || prior_busy_drop
        || prior_pkg_drop
    {
        return LoadWaveform::TransientLoadDrop;
    }

    // 3. SteadyHighLoad: mean CPU busy >= 90.0%
    //    Guard: when `idle=poll` is active and zero real `pkg_power_w` samples exist, Busy%
    //    is pinned near 100% by the kernel polling idle loop -> degrade to `Normal`.
    if !busy_vals.is_empty() {
        let mean_busy = busy_vals.iter().sum::<f64>() / (busy_vals.len() as f64);
        if mean_busy >= 90.0 {
            if idle_poll && pkg_vals.is_empty() {
                return LoadWaveform::Normal;
            }
            return LoadWaveform::SteadyHighLoad;
        }
        // 4. LowLoad: max CPU busy < 20.0%
        let max_busy = busy_vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        if max_busy < 20.0 {
            return LoadWaveform::LowLoad;
        }
    }

    // 5. Normal
    LoadWaveform::Normal
}

/// Inputs for building the structured [`HardwareHealthSummary`] peripheral exclusion checklist.
#[derive(Debug, Clone, Default)]
pub struct HardwareHealthInput<'a> {
    pub events: &'a [FaultEvent],
    pub mca_faults: &'a [McaFaultRecord],
    pub collectors_status: &'a [CollectorStatus],
    pub blackbox_frames: &'a [IngestFrameV1],
    pub blackbox_tail: Option<&'a BlackboxTailSummary>,
    pub has_acpi_hest: bool,
    pub pcie_aer_sysfs_devices: Option<usize>,
    pub psu_redundancy_ok_reported: Option<bool>,
}

fn collector_is_ok(collectors_status: &[CollectorStatus], name: &str) -> bool {
    collectors_status
        .iter()
        .any(|c| c.name == name && c.status == CollectorState::Ok)
}

fn is_deasserted_event(ev: &FaultEvent) -> bool {
    ev.details
        .get("is_deassert")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Build the structured hardware health exclusion checklist (`ECC`, `NVMe`, `PCIe AER`, `PSU`,
/// and `ThermalMargin`).
pub fn build_hardware_health(input: &HardwareHealthInput<'_>) -> HardwareHealthSummary {
    build_hardware_health_with_window(input, None, None)
}

/// Build the structured hardware health exclusion checklist, excluding out-of-boot-window
/// `bmc_sel` events when `boot_window` + `bmc_clock_valid == Some(true)` or when
/// `details["out_of_boot_window"] == true`.
pub fn build_hardware_health_with_window(
    input: &HardwareHealthInput<'_>,
    boot_window: Option<(Option<i64>, Option<i64>)>,
    bmc_clock_valid: Option<bool>,
) -> HardwareHealthSummary {
    let mut ecc_errors = input
        .mca_faults
        .iter()
        .any(|m| m.domain == McaDomain::MemoryChannel);
    let mut nvme_errors = false;
    let mut pcie_errors = input
        .mca_faults
        .iter()
        .any(|m| m.domain == McaDomain::PcieIoPeripheral);
    let mut psu_degraded = input
        .blackbox_tail
        .is_some_and(|t| (t.throttle_flags & THROTTLE_PSU_REDUNDANCY_LOST) != 0)
        || input.blackbox_frames.iter().any(|f| {
            f.throttle_flags_opt()
                .is_some_and(|tf| (tf & THROTTLE_PSU_REDUNDANCY_LOST) != 0)
        });
    let mut has_sysfs_aer_telemetry = input
        .blackbox_frames
        .iter()
        .any(|f| f.has_presence(PRESENCE_PCIE_AER));

    for ev in input.events {
        if is_deasserted_event(ev)
            || is_out_of_boot_window_bmc_sel(ev, boot_window, bmc_clock_valid)
        {
            continue;
        }
        let upper = ev.code.to_ascii_uppercase();
        if ev.subsystem == Subsystem::PcieAer
            && (upper.starts_with("PCIE_AER_")
                || ev.details.get("static_zero_aer").and_then(|v| v.as_bool()) == Some(true))
        {
            has_sysfs_aer_telemetry = true;
        }
        if is_informational_static_baseline(ev) {
            continue;
        }

        if (ev.subsystem == Subsystem::MemoryEdac && ev.severity >= Severity::Warning)
            || matches!(
                upper.as_str(),
                "CPER_MEM_UE"
                    | "CPER_MEM_CE"
                    | "CPER_MEMORY_UNCORRECTED"
                    | "CPER_MEMORY_CORRECTED"
                    | "IPMI_SEL_OEM_MEM_UE"
                    | "IPMI_SEL_OEM_MEM_CE"
                    | "IPMI_SEL_MEM_PARITY"
            )
            || upper.contains("MEM_UE")
            || upper.contains("MEMORY_UE")
            || upper.contains("ECC_UE")
            || upper.contains("ECC_CE")
            || upper.contains("MEM_CE")
        {
            ecc_errors = true;
        }

        if (ev.subsystem == Subsystem::StorageNvme && ev.severity >= Severity::Warning)
            || (ev.subsystem == Subsystem::StorageBlock && ev.severity >= Severity::Error)
        {
            nvme_errors = true;
        }

        if (ev.subsystem == Subsystem::PcieAer && ev.severity >= Severity::Error)
            || matches!(
                upper.as_str(),
                "CPER_PCIE_FATAL"
                    | "CPER_PCIE_NONFATAL"
                    | "IPMI_SEL_OEM_PCIE_FATAL"
                    | "IPMI_SEL_PCI_SERR"
            )
        {
            pcie_errors = true;
        }

        if match_p1_event(ev, &upper) == Some(RebootCategory::PsuFailure) {
            psu_degraded = true;
        }
    }

    let ecc = if ecc_errors {
        HealthState::Errors
    } else if collector_is_ok(input.collectors_status, "edac") {
        HealthState::Clean
    } else if input.has_acpi_hest {
        HealthState::FirmwareFirst
    } else {
        HealthState::Unavailable
    };

    let nvme = if nvme_errors {
        HealthState::Errors
    } else if collector_is_ok(input.collectors_status, "nvme") {
        HealthState::Clean
    } else {
        HealthState::Unavailable
    };

    let pcie_aer = if pcie_errors {
        HealthState::Errors
    } else if input.has_acpi_hest
        && input
            .pcie_aer_sysfs_devices
            .map_or(!has_sysfs_aer_telemetry, |n| n == 0)
    {
        HealthState::FirmwareFirst
    } else if match input.pcie_aer_sysfs_devices {
        Some(n) => n > 0,
        None => collector_is_ok(input.collectors_status, "pcie_aer"),
    } {
        HealthState::Clean
    } else {
        HealthState::Unavailable
    };

    let psu = if psu_degraded {
        HealthState::Degraded
    } else if input.psu_redundancy_ok_reported == Some(true)
        || (input.psu_redundancy_ok_reported != Some(false)
            && input.blackbox_tail.is_some_and(|t| {
                t.throttle_reported
                    && (t.throttle_flags & THROTTLE_PSU_REDUNDANCY_LOST) == 0
                    && t.psu_input_w.is_some()
            }))
    {
        HealthState::Redundant
    } else {
        HealthState::Unknown
    };

    // Thermal margin: (tjmax_c - peak_cpu_temp_c) from tail telemetry frames.
    let tel_refs: Vec<&IngestFrameV1> = input
        .blackbox_frames
        .iter()
        .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
        .collect();
    let win_ns = input
        .blackbox_tail
        .map_or(DEFAULT_TAIL_SUMMARY_WINDOW_SEC, |t| t.window_sec)
        .saturating_mul(1_000_000_000);
    let tail_frames = slice_tail_window(&tel_refs, win_ns);

    let tjmax_c: Option<f64> = tail_frames
        .iter()
        .filter_map(|f| f.tjmax_mc_opt().filter(|&v| v > 0))
        .map(|mc| f64::from(mc) / 1000.0)
        .fold(None, |acc, v| Some(acc.map_or(v, |cur| cur.max(v))));
    let peak_cpu_c: Option<f64> = input.blackbox_tail.and_then(|t| t.cpu_temp_c).or_else(|| {
        tail_frames
            .iter()
            .filter_map(|f| f.cpu_temp_max_mc_opt())
            .map(|mc| f64::from(mc) / 1000.0)
            .fold(None, |acc, v| Some(acc.map_or(v, |cur| cur.max(v))))
    });
    let thermal_margin_c = match (tjmax_c, peak_cpu_c) {
        (Some(tj), Some(peak)) => Some((tj - peak) as f32),
        _ => None,
    };

    let margin_str = match thermal_margin_c {
        Some(m) => format!("{m:+.1}C"),
        None => "n/a".to_string(),
    };
    let summary_line = format!(
        "ECC={} | NVMe={} | PCIe={} | PSU={} | ThermalMargin={margin_str}",
        ecc.as_str(),
        nvme.as_str(),
        pcie_aer.as_str(),
        psu.as_str(),
    );

    HardwareHealthSummary {
        ecc,
        nvme,
        pcie_aer,
        psu,
        thermal_margin_c,
        summary_line,
    }
}

/// Compute a universal blackbox telemetry tail summary for any incident priority (P0-P4) or
/// standalone ring inspection (`hwbox analyze --ring`).
///
/// Returns `None` when `frames` is empty. Explicitly distinguishes unreported throttle flags
/// (`throttle_reported == false`, `"throttle_flags"` listed in `missing_metrics`) from reported
/// zero throttle flags (`throttle_reported == true`, `throttle_flags == 0`).
pub fn compute_blackbox_tail_summary(
    events: &[FaultEvent],
    frames: &[&IngestFrameV1],
    window_sec: u64,
) -> Option<BlackboxTailSummary> {
    compute_blackbox_tail_summary_with_idle_poll(events, frames, window_sec, false)
}

/// Compute a universal blackbox telemetry tail summary with optional `idle=poll` waveform guard.
pub fn compute_blackbox_tail_summary_with_idle_poll(
    events: &[FaultEvent],
    frames: &[&IngestFrameV1],
    window_sec: u64,
    idle_poll: bool,
) -> Option<BlackboxTailSummary> {
    if frames.is_empty() {
        return None;
    }

    let mut sorted_all: Vec<&IngestFrameV1> = frames.to_vec();
    sorted_all.sort_by_key(|f| (f.seq, f.mono_ns));

    let telemetry_frames: Vec<&IngestFrameV1> = sorted_all
        .iter()
        .copied()
        .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
        .collect();

    let anchor = telemetry_frames
        .last()
        .copied()
        .or_else(|| sorted_all.last().copied())?;

    let mut summary = BlackboxTailSummary {
        boot_id_hash: anchor.boot_id_hash,
        matched_frames: sorted_all.len(),
        window_sec,
        tail_wall_utc: (anchor.wall_ns > 0)
            .then(|| format_utc_iso8601(anchor.wall_ns / 1_000_000_000)),
        tail_mono_ns: Some(anchor.mono_ns),
        provider_kind: Some(provider_kind_name(anchor.provider_kind).to_string()),
        provider_state: Some(provider_state_name(anchor.provider_state).to_string()),
        ..BlackboxTailSummary::default()
    };

    let window_ns = window_sec.saturating_mul(1_000_000_000);
    let frames_window = if !telemetry_frames.is_empty() {
        slice_tail_window(&telemetry_frames, window_ns)
    } else {
        Vec::new()
    };
    summary.window_frames = frames_window.len();

    let mut cpu_busy_reported = false;
    for f in &frames_window {
        if let Some(mw) = f.pkg_power_mw_opt() {
            let w = f64::from(mw) / 1000.0;
            summary.pkg_power_w = Some(summary.pkg_power_w.map_or(w, |cur| cur.max(w)));
        }
        if let Some(mw) = f.psu_input_mw_opt() {
            let w = f64::from(mw) / 1000.0;
            summary.psu_input_w = Some(summary.psu_input_w.map_or(w, |cur| cur.max(w)));
        }
        if let Some(mc) = f.cpu_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.cpu_temp_c = Some(summary.cpu_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mc) = f.dimm_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.dimm_temp_c = Some(summary.dimm_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mc) = f.vrm_temp_max_mc_opt() {
            let c = f64::from(mc) / 1000.0;
            summary.vrm_temp_c = Some(summary.vrm_temp_c.map_or(c, |cur| cur.max(c)));
        }
        if let Some(mhz) = f.core_mhz_max_opt().or_else(|| f.core_mhz_avg_opt()) {
            summary.core_freq_mhz = Some(summary.core_freq_mhz.map_or(mhz, |cur| cur.max(mhz)));
        }
        if let Some(mv) = f.vcore_mv_opt() {
            summary.min_vcore_mv = Some(summary.min_vcore_mv.map_or(mv, |cur| cur.min(mv)));
        }
        if f.has_presence(PRESENCE_CPU_BUSY) {
            cpu_busy_reported = true;
        }
        if f.has_presence(PRESENCE_THROTTLE) {
            summary.throttle_reported = true;
            summary.throttle_flags |= f.throttle_flags;
        }
    }

    if !telemetry_frames.is_empty() {
        let slope_s = compute_adaptive_slope_window_s(&telemetry_frames);
        summary.slope_window_s = Some(slope_s);
        let slope_ns = u64::from(slope_s).saturating_mul(1_000_000_000);
        let delta_window_ns = window_ns.min(slope_ns);
        let frames_delta = slice_tail_window(&telemetry_frames, delta_window_ns);

        let pkg_samples: Vec<u32> = frames_delta
            .iter()
            .filter_map(|f| f.pkg_power_mw_opt())
            .collect();
        if let (Some(&first_mw), Some(&last_mw)) = (pkg_samples.first(), pkg_samples.last()) {
            if pkg_samples.len() >= 2 {
                summary.delta_pkg_power_w =
                    Some((f64::from(last_mw) - f64::from(first_mw)) / 1000.0);
            }
        }

        let busy_samples: Vec<u16> = frames_delta
            .iter()
            .filter_map(|f| f.cpu_busy_bp_opt())
            .collect();
        if let (Some(&first_bp), Some(&last_bp)) = (busy_samples.first(), busy_samples.last()) {
            if busy_samples.len() >= 2 {
                summary.delta_cpu_busy_pct =
                    Some((f64::from(last_bp) - f64::from(first_bp)) / 100.0);
            }
        }

        summary.load_waveform = Some(classify_load_waveform_with_idle_poll(
            &telemetry_frames,
            window_ns,
            summary.delta_pkg_power_w,
            summary.delta_cpu_busy_pct,
            idle_poll,
        ));
    }

    if summary.pkg_power_w.is_none() {
        summary.missing_metrics.push("pkg_power_w".to_string());
    }
    if summary.psu_input_w.is_none() {
        summary.missing_metrics.push("psu_input_w".to_string());
    }
    if summary.cpu_temp_c.is_none() {
        summary.missing_metrics.push("cpu_temp_c".to_string());
    }
    if summary.dimm_temp_c.is_none() {
        summary.missing_metrics.push("dimm_temp_c".to_string());
    }
    if summary.vrm_temp_c.is_none() {
        summary.missing_metrics.push("vrm_temp_c".to_string());
    }
    if summary.core_freq_mhz.is_none() {
        summary.missing_metrics.push("core_freq_mhz".to_string());
    }
    if summary.min_vcore_mv.is_none() {
        summary.missing_metrics.push("vcore_mv".to_string());
    }
    if !cpu_busy_reported {
        summary.missing_metrics.push("cpu_busy_pct".to_string());
    }
    if !summary.throttle_reported {
        summary.missing_metrics.push("throttle_flags".to_string());
    }

    summary.precursor_soft_errors_5m =
        collect_precursor_soft_errors_5m(events, &telemetry_frames, &sorted_all);
    Some(summary)
}

fn collect_precursor_soft_errors_5m(
    events: &[FaultEvent],
    telemetry_frames: &[&IngestFrameV1],
    all_frames: &[&IngestFrameV1],
) -> Vec<String> {
    let mut precursor_set: BTreeSet<String> = BTreeSet::new();

    if !telemetry_frames.is_empty() {
        // Last 5-minute frame EDAC / PCIe AER counter increments
        let frames_5m = slice_tail_window(telemetry_frames, WINDOW_5M_NS);

        let edac_ce_vals: Vec<u64> = frames_5m
            .iter()
            .filter_map(|f| f.edac_ce_total_opt())
            .collect();
        if let (Some(&first), Some(&last_v)) = (edac_ce_vals.first(), edac_ce_vals.last()) {
            if last_v > first {
                precursor_set.insert(format!(
                    "blackbox_edac_ce_delta: +{} in last 5m",
                    last_v - first
                ));
            }
        }

        let edac_ue_vals: Vec<u64> = frames_5m
            .iter()
            .filter_map(|f| f.edac_ue_total_opt())
            .collect();
        if let (Some(&first), Some(&last_v)) = (edac_ue_vals.first(), edac_ue_vals.last()) {
            if last_v > first {
                precursor_set.insert(format!(
                    "blackbox_edac_ue_delta: +{} in last 5m",
                    last_v - first
                ));
            }
        }

        let pcie_aer_vals: Vec<u64> = frames_5m
            .iter()
            .filter_map(|f| f.pcie_aer_total_opt())
            .collect();
        if let (Some(&first), Some(&last_v)) = (pcie_aer_vals.first(), pcie_aer_vals.last()) {
            if last_v > first {
                precursor_set.insert(format!(
                    "blackbox_pcie_aer_delta: +{} in last 5m",
                    last_v - first
                ));
            }
        }
    }

    // Soft/precursor events within 5 minutes of the latest reference timestamp (or untimestamped).
    let last_ref_frame = telemetry_frames
        .last()
        .copied()
        .or_else(|| all_frames.last().copied());
    let ref_wall_s: Option<i64> = last_ref_frame
        .and_then(|f| (f.wall_ns > 0).then_some(f.wall_ns / 1_000_000_000))
        .or_else(|| events.iter().filter_map(|e| e.aligned_ts_s).max());

    for ev in events {
        if !is_precursor_soft_error(ev) {
            continue;
        }
        let within_5m = match (ref_wall_s, ev.aligned_ts_s) {
            (Some(ref_s), Some(ev_s)) => {
                ref_s.saturating_sub(ev_s) <= 300 && ev_s <= ref_s.saturating_add(30)
            }
            _ => true,
        };
        if within_5m {
            precursor_set.insert(format!("{}: {}", ev.code, ev.summary));
        }
    }

    precursor_set.into_iter().collect()
}

fn compute_silent_reset_summary(
    events: &[FaultEvent],
    frames: &[&IngestFrameV1],
) -> SilentResetSummary {
    let mut summary = SilentResetSummary::default();

    let telemetry_frames: Vec<&IngestFrameV1> = frames
        .iter()
        .copied()
        .filter(|f| f.frame_type == FRAME_TYPE_TELEMETRY)
        .collect();

    if !telemetry_frames.is_empty() {
        let frames_10s = slice_tail_window(&telemetry_frames, WINDOW_10S_NS);
        summary.window_frames_10s = frames_10s.len();

        for f in &frames_10s {
            if let Some(mw) = f.pkg_power_mw_opt() {
                let w = f64::from(mw) / 1000.0;
                summary.peak_pkg_power_w =
                    Some(summary.peak_pkg_power_w.map_or(w, |cur| cur.max(w)));
            }
            if let Some(mw) = f.psu_input_mw_opt() {
                let w = f64::from(mw) / 1000.0;
                summary.peak_psu_input_w =
                    Some(summary.peak_psu_input_w.map_or(w, |cur| cur.max(w)));
            }
            if let Some(mc) = f.cpu_temp_max_mc_opt() {
                let c = f64::from(mc) / 1000.0;
                summary.peak_cpu_temp_c = Some(summary.peak_cpu_temp_c.map_or(c, |cur| cur.max(c)));
            }
            if let Some(mc) = f.dimm_temp_max_mc_opt() {
                let c = f64::from(mc) / 1000.0;
                summary.peak_dimm_temp_c =
                    Some(summary.peak_dimm_temp_c.map_or(c, |cur| cur.max(c)));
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

        // Adaptive slope window deltas (clamped 3..=10s): last - first among frames with valid presence bits.
        let slope_s = compute_adaptive_slope_window_s(&telemetry_frames);
        let slope_ns = u64::from(slope_s)
            .saturating_mul(1_000_000_000)
            .min(WINDOW_10S_NS);
        let frames_slope = slice_tail_window(&telemetry_frames, slope_ns);

        let pkg_samples: Vec<u32> = frames_slope
            .iter()
            .filter_map(|f| f.pkg_power_mw_opt())
            .collect();
        if let (Some(&first_mw), Some(&last_mw)) = (pkg_samples.first(), pkg_samples.last()) {
            if pkg_samples.len() >= 2 {
                summary.delta_pkg_power_w =
                    Some((f64::from(last_mw) - f64::from(first_mw)) / 1000.0);
            }
        }

        let busy_samples: Vec<u16> = frames_slope
            .iter()
            .filter_map(|f| f.cpu_busy_bp_opt())
            .collect();
        if let (Some(&first_bp), Some(&last_bp)) = (busy_samples.first(), busy_samples.last()) {
            if busy_samples.len() >= 2 {
                summary.delta_cpu_busy_pct =
                    Some((f64::from(last_bp) - f64::from(first_bp)) / 100.0);
            }
        }
    }

    summary.precursor_soft_errors_5m =
        collect_precursor_soft_errors_5m(events, &telemetry_frames, frames);
    summary
}

fn is_informational_static_baseline(ev: &FaultEvent) -> bool {
    if ev.severity != Severity::Info {
        return false;
    }
    ev.code == "PCIE_LINK_WIDTH_STATIC_MISMATCH"
        || ev.details.get("static_zero_aer").and_then(|v| v.as_bool()) == Some(true)
        || ev.details.get("mode").and_then(|v| v.as_str()) == Some("static_baseline")
        || ev.code == "BLOCK_IOERR_CNT"
        || ev.code == "EDAC_COUNTER_RESET"
        || ev.code == "PCIE_AER_COUNTER_RESET"
        || ev.code == "BLOCK_IOERR_COUNTER_RESET"
}

fn is_precursor_soft_error(ev: &FaultEvent) -> bool {
    if is_informational_static_baseline(ev) {
        return false;
    }
    let upper = ev.code.to_ascii_uppercase();
    matches!(
        ev.subsystem,
        Subsystem::MemoryEdac
            | Subsystem::PcieAer
            | Subsystem::StorageNvme
            | Subsystem::StorageBlock
            | Subsystem::ThermalPower
    ) || upper.contains("_CE")
        || upper.contains("CORRECTED")
        || upper.contains("AER")
        || upper.contains("NVME")
        || upper == "WATCHDOG_FANFAULT"
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_frame(seq: u64, boot_id: &str, mono_s: u64) -> IngestFrameV1 {
        IngestFrameV1::new_telemetry(
            seq,
            boot_id,
            mono_s * 1_000_000_000,
            (1_700_000_000 + mono_s as i64) * 1_000_000_000,
        )
    }

    #[test]
    fn p0_graceful_shutdown_high_confidence_with_two_sources() {
        let mut wtmp_ev = FaultEvent::new(
            "wtmp-1",
            Subsystem::OsShutdown,
            Severity::Info,
            "OS_GRACEFUL_SHUTDOWN",
            "Graceful shutdown recorded in wtmp",
        );
        wtmp_ev.details = json!({"source": "wtmp"});

        let marker = IngestFrameV1::new_marker(
            10,
            "boot-prev",
            50 * 1_000_000_000,
            1_700_000_050_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "SIGTERM",
        );

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[wtmp_ev],
            blackbox_frames: &[marker],
            prev_boot_id: Some("boot-prev"),
            current_boot_id: "boot-curr",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P0);
        assert_eq!(out.verdict.category, RebootCategory::GracefulShutdown);
        assert_eq!(out.verdict.confidence, Confidence::High);
        assert!(out.verdict.conflicts.is_empty());
        assert_eq!(out.verdict.primary_evidence_ids.len(), 2);
    }

    #[test]
    fn p0_remote_bmc_reset() {
        let bmc = FaultEvent::new(
            "ipmi-restart",
            Subsystem::BmcIpmi,
            Severity::Info,
            "IPMI_RESTART_CHASSIS_CONTROL",
            "Restart cause: ChassisControl",
        );
        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[bmc],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out.verdict.priority, VerdictPriority::P0);
        assert_eq!(out.verdict.category, RebootCategory::RemoteBmcReset);
        assert_eq!(out.verdict.confidence, Confidence::Medium);
    }

    #[test]
    fn p0_vs_p2_conflict_is_explicitly_recorded() {
        let wtmp_ev = FaultEvent::new(
            "wtmp-1",
            Subsystem::OsShutdown,
            Severity::Info,
            "OS_GRACEFUL_SHUTDOWN",
            "Graceful shutdown",
        );
        let cper_ev = FaultEvent::new(
            "cper-1",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_MEM_UE",
            "Fatal memory UE in BERT",
        );
        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[wtmp_ev, cper_ev],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P0);
        assert_eq!(out.verdict.category, RebootCategory::GracefulShutdown);
        assert_eq!(out.verdict.conflicts.len(), 1);
        assert!(out.verdict.conflicts[0].contains("P2"));
        assert!(out.verdict.conflicts[0].contains("cper-1"));
        assert!(out
            .verdict
            .secondary_evidence_ids
            .contains(&"cper-1".to_string()));
    }

    #[test]
    fn p1_thermal_trip_from_blackbox_near_tjmax_includes_summary() {
        let mut f1 = make_frame(1, "boot-old", 98);
        f1.set_pkg_power_mw(Some(250_000));
        f1.set_cpu_temp_max_mc(Some(94_000));
        f1.set_tjmax_mc(Some(100_000));

        let mut f2 = make_frame(2, "boot-old", 100);
        f2.set_pkg_power_mw(Some(320_000));
        f2.set_cpu_temp_max_mc(Some(98_500)); // within 2C of 100C TjMax!
        f2.set_tjmax_mc(Some(100_000));
        f2.set_throttle_flags(Some(THROTTLE_PROCHOT));

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[f1, f2],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P1);
        assert_eq!(out.verdict.category, RebootCategory::ThermalTrip);
        let stats = out.silent_reset_summary.expect("P1 diagnostic summary");
        assert_eq!(stats.window_frames_10s, 2);
        assert_eq!(stats.peak_cpu_temp_c, Some(98.5));
        assert_eq!(stats.throttle_flags_seen, THROTTLE_PROCHOT);
    }

    #[test]
    fn p2_memory_ecc_ue_corroborated_by_cper_and_ipmi_caterr() {
        let mut cper = FaultEvent::new(
            "cper-ue",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_MEM_UE",
            "CPER uncorrectable memory error",
        );
        cper.details = json!({"source": "acpi_bert"});

        let mut ipmi = FaultEvent::new(
            "ipmi-caterr",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_SEL_CATERR",
            "Processor IERR/CATERR asserted",
        );
        ipmi.details = json!({"source": "ipmi_sel"});

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[cper, ipmi],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P2);
        assert_eq!(out.verdict.category, RebootCategory::MemoryEccUe);
        assert_eq!(out.verdict.confidence, Confidence::High);
        assert_eq!(out.verdict.primary_evidence_ids.len(), 2);
    }

    #[test]
    fn p3_kernel_panic_and_watchdog_timeout() {
        let mut panic_ev = FaultEvent::new(
            "pstore-1",
            Subsystem::KernelCrash,
            Severity::Fatal,
            "KERNEL_PANIC",
            "Kernel panic - not syncing",
        );
        panic_ev.details = json!({"source": "pstore"});

        let mut wdt_ev = FaultEvent::new(
            "wdt-1",
            Subsystem::Watchdog,
            Severity::Error,
            "WATCHDOG_CARDRESET",
            "WDIOF_CARDRESET",
        );
        wdt_ev.details = json!({"source": "watchdog"});

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[panic_ev, wdt_ev],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P3);
        assert_eq!(out.verdict.category, RebootCategory::KernelPanic);
        assert_eq!(out.verdict.confidence, Confidence::High);
    }

    #[test]
    fn p4_silent_hard_reset_computes_10s_3s_and_5m_stats() {
        // 3 frames from previous boot + 1 frame from current boot (must be ignored!)
        let mut f_old_5m = make_frame(1, "boot-old", 10);
        f_old_5m.set_edac_ce_total(Some(2));
        f_old_5m.set_pcie_aer_total(Some(1));

        let mut f_10s = make_frame(2, "boot-old", 95);
        f_10s.set_pkg_power_mw(Some(150_000));
        f_10s.set_psu_input_mw(Some(420_000));
        f_10s.set_cpu_temp_max_mc(Some(72_000));
        f_10s.set_dimm_temp_max_mc(Some(48_500));
        f_10s.set_vrm_temp_max_mc(Some(66_000));
        f_10s.set_core_mhz_max(Some(4600));
        f_10s.set_vcore_mv(Some(1180));
        f_10s.set_cpu_busy_bp(Some(2000)); // 20.0%

        let mut f_3s_a = make_frame(3, "boot-old", 98);
        f_3s_a.set_pkg_power_mw(Some(180_000));
        f_3s_a.set_cpu_busy_bp(Some(3500)); // 35.0%
        f_3s_a.set_vcore_mv(Some(1120));

        let mut f_3s_b = make_frame(4, "boot-old", 100);
        f_3s_b.set_pkg_power_mw(Some(330_000));
        f_3s_b.set_psu_input_mw(Some(680_000));
        f_3s_b.set_cpu_temp_max_mc(Some(81_250));
        f_3s_b.set_core_mhz_max(Some(5100));
        f_3s_b.set_vcore_mv(Some(1090));
        f_3s_b.set_cpu_busy_bp(Some(9250)); // 92.5%
        f_3s_b.set_edac_ce_total(Some(7));
        f_3s_b.set_pcie_aer_total(Some(4));

        // Frame from new boot should NOT pollute old boot stats
        let mut f_curr = make_frame(5, "boot-new", 5);
        f_curr.set_pkg_power_mw(Some(999_000));

        let soft_ev = FaultEvent::new(
            "edac-ce-1",
            Subsystem::MemoryEdac,
            Severity::Warning,
            "EDAC_CE_STORM",
            "EDAC CE storm on DIMM_A1",
        );

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[soft_ev],
            blackbox_frames: &[f_old_5m, f_10s, f_3s_a, f_3s_b, f_curr],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P4);
        assert_eq!(out.verdict.category, RebootCategory::SilentHardReset);
        assert_eq!(out.verdict.confidence, Confidence::Low);

        let stats = out.silent_reset_summary.expect("P4 summary required");
        assert_eq!(stats.window_frames_10s, 3);
        assert_eq!(stats.peak_pkg_power_w, Some(330.0));
        assert_eq!(stats.peak_psu_input_w, Some(680.0));
        assert_eq!(stats.peak_cpu_temp_c, Some(81.25));
        assert_eq!(stats.peak_dimm_temp_c, Some(48.5));
        assert_eq!(stats.peak_vrm_temp_c, Some(66.0));
        assert_eq!(stats.peak_core_mhz, Some(5100));
        assert_eq!(stats.min_vcore_mv, Some(1090));
        assert_eq!(stats.delta_pkg_power_w, Some(150.0)); // 330 - 180
        assert_eq!(stats.delta_cpu_busy_pct, Some(57.5)); // 92.5 - 35.0
        assert!(stats
            .precursor_soft_errors_5m
            .iter()
            .any(|s| s.contains("blackbox_edac_ce_delta: +5")));
        assert!(stats
            .precursor_soft_errors_5m
            .iter()
            .any(|s| s.contains("blackbox_pcie_aer_delta: +3")));
        assert!(stats
            .precursor_soft_errors_5m
            .iter()
            .any(|s| s.contains("EDAC_CE_STORM")));
    }

    #[test]
    fn runtime_fault_assigns_p2_or_p1_for_thermal() {
        let pcie_ev = FaultEvent::new(
            "pcie-fatal-1",
            Subsystem::PcieAer,
            Severity::Fatal,
            "PCIE_AER_FATAL",
            "Fatal AER",
        );
        let out_hw = classify_incident(&ClassificationInput {
            kind: IncidentKind::RuntimeFault,
            events: &[pcie_ev],
            blackbox_frames: &[],
            prev_boot_id: None,
            current_boot_id: "boot-1",
            boot_changed: false,
        });
        assert_eq!(out_hw.verdict.priority, VerdictPriority::P2);
        assert_eq!(
            out_hw.verdict.category,
            RebootCategory::RuntimeHardwareFault
        );
        assert_eq!(out_hw.verdict.primary_evidence_ids, vec!["pcie-fatal-1"]);

        let therm_ev = FaultEvent::new(
            "therm-1",
            Subsystem::ThermalPower,
            Severity::Warning,
            "KMSG_THERMAL_THROTTLE",
            "Thermal throttle active",
        );
        let out_th = classify_incident(&ClassificationInput {
            kind: IncidentKind::RuntimeFault,
            events: &[therm_ev],
            blackbox_frames: &[],
            prev_boot_id: None,
            current_boot_id: "boot-1",
            boot_changed: false,
        });
        assert_eq!(out_th.verdict.priority, VerdictPriority::P1);
        assert_eq!(
            out_th.verdict.category,
            RebootCategory::RuntimeHardwareFault
        );
        assert_eq!(out_th.verdict.primary_evidence_ids, vec!["therm-1"]);
    }

    #[test]
    fn deasserted_ipmi_sel_is_ignored_and_power_on_via_ipmi_does_not_mask_p1() {
        let mut deasserted_thermtrip = FaultEvent::new(
            "ipmi-sel-0001",
            Subsystem::BmcIpmi,
            Severity::Info,
            "IPMI_SEL_THERMTRIP",
            "Processor Thermal Trip (deasserted)",
        );
        deasserted_thermtrip.details = json!({"is_deassert": true});

        let power_on = FaultEvent::new(
            "ipmi-chassis-power-on",
            Subsystem::BmcIpmi,
            Severity::Info,
            "IPMI_CHASSIS_POWER_ON_VIA_IPMI",
            "Chassis powered on via IPMI command",
        );

        let ac_fail = FaultEvent::new(
            "ipmi-chassis-ac",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_CHASSIS_AC_FAILED",
            "AC power failed",
        );

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[deasserted_thermtrip, power_on, ac_fail],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P1);
        assert_eq!(out.verdict.category, RebootCategory::PowerLoss);
        assert!(out.verdict.conflicts.is_empty());
        assert_eq!(out.verdict.primary_evidence_ids, vec!["ipmi-chassis-ac"]);
    }

    #[test]
    fn p2_sync_flood_and_p4_unknown_when_no_boot_change_or_frames() {
        let sync_flood = FaultEvent::new(
            "chipset-1",
            Subsystem::ChipsetReset,
            Severity::Fatal,
            "CHIPSET_SYNC_FLOOD",
            "Chipset sync flood status asserted",
        );
        let out_sf = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[sync_flood],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_sf.verdict.priority, VerdictPriority::P2);
        assert_eq!(out_sf.verdict.category, RebootCategory::SyncFlood);

        let out_unk = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[],
            prev_boot_id: None,
            current_boot_id: "boot-1",
            boot_changed: false,
        });
        assert_eq!(out_unk.verdict.priority, VerdictPriority::P4);
        assert_eq!(out_unk.verdict.category, RebootCategory::Unknown);
        assert_eq!(out_unk.verdict.confidence, Confidence::Low);
        assert!(out_unk.silent_reset_summary.is_none());
    }

    #[test]
    fn extreme_i64_and_u64_timestamps_never_overflow() {
        let mut ev_max = FaultEvent::new(
            "edac-max",
            Subsystem::MemoryEdac,
            Severity::Warning,
            "EDAC_MEM_CE",
            "CE at i64::MAX",
        );
        ev_max.aligned_ts_s = Some(i64::MAX);

        let mut ev_min = FaultEvent::new(
            "edac-min",
            Subsystem::MemoryEdac,
            Severity::Warning,
            "EDAC_MEM_CE",
            "CE at i64::MIN",
        );
        ev_min.aligned_ts_s = Some(i64::MIN);

        // No frames: ref_wall_s falls back to Some(i64::MAX). Must not overflow ref_s + 30.
        let out_max = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[ev_max, ev_min.clone()],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_max.verdict.priority, VerdictPriority::P4);
        let summary_max = out_max.silent_reset_summary.expect("P4 summary");
        assert!(summary_max
            .precursor_soft_errors_5m
            .iter()
            .any(|s| s.contains("CE at i64::MAX")));
        assert!(!summary_max
            .precursor_soft_errors_5m
            .iter()
            .any(|s| s.contains("CE at i64::MIN")));

        // Single event at i64::MIN: ref_wall_s == Some(i64::MIN).
        let out_min = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[ev_min],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_min.verdict.priority, VerdictPriority::P4);
        let summary_min = out_min.silent_reset_summary.expect("P4 summary");
        assert_eq!(summary_min.precursor_soft_errors_5m.len(), 1);

        // Extreme frame wall_ns / mono_ns values.
        let frame_extreme = IngestFrameV1::new_telemetry(1, "boot-1", u64::MAX, i64::MAX);
        let out_frame = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[frame_extreme],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_frame.verdict.priority, VerdictPriority::P4);
        assert_eq!(
            out_frame
                .silent_reset_summary
                .expect("P4 summary")
                .window_frames_10s,
            1
        );
    }

    #[test]
    fn static_informational_baselines_excluded_from_secondary_and_precursors_while_real_faults_kept(
    ) {
        let mut pcie_static = FaultEvent::new(
            "pcie-static-1",
            Subsystem::PcieAer,
            Severity::Info,
            "PCIE_LINK_WIDTH_STATIC_MISMATCH",
            "PCIe 0000:3b:00.0 static link width x2 below effective max x4 (zero AER)",
        );
        pcie_static.details = json!({"static_zero_aer": true});

        let mut block_static = FaultEvent::new(
            "blk-static-1",
            Subsystem::StorageBlock,
            Severity::Info,
            "BLOCK_IOERR_CNT",
            "Block device sda static baseline ioerr_cnt=6",
        );
        block_static.details = json!({"mode": "static_baseline"});

        let counter_reset = FaultEvent::new(
            "edac-reset-1",
            Subsystem::MemoryEdac,
            Severity::Info,
            "EDAC_COUNTER_RESET",
            "EDAC counter reset",
        );

        let pcie_degraded = FaultEvent::new(
            "pcie-deg-1",
            Subsystem::PcieAer,
            Severity::Warning,
            "PCIE_LINK_WIDTH_DEGRADED",
            "PCIe 0000:3b:00.0 link width degraded with AER errors",
        );

        let pcie_drop = FaultEvent::new(
            "pcie-drop-1",
            Subsystem::PcieAer,
            Severity::Warning,
            "PCIE_LINK_WIDTH_RUNTIME_DROP",
            "PCIe 0000:3b:00.0 runtime link width drop: x16 -> x8",
        );

        let mut blk_inc = FaultEvent::new(
            "blk-inc-1",
            Subsystem::StorageBlock,
            Severity::Error,
            "BLOCK_IOERR_INCREMENT",
            "Block device sda ioerr_cnt incremented (+3)",
        );
        blk_inc.details = json!({"mode": "runtime_delta"});

        // 1. P4 silent reset with ONLY static baseline Info events -> empty secondary & precursors!
        let out_clean_p4 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[
                pcie_static.clone(),
                block_static.clone(),
                counter_reset.clone(),
            ],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_clean_p4.verdict.priority, VerdictPriority::P4);
        assert!(out_clean_p4.verdict.secondary_evidence_ids.is_empty());
        let clean_stats = out_clean_p4.silent_reset_summary.expect("P4 summary");
        assert!(clean_stats.precursor_soft_errors_5m.is_empty());

        // 2. P4 silent reset mixing static baselines + real warnings/errors -> ONLY real ones kept!
        let out_mixed_p4 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[
                pcie_static.clone(),
                block_static.clone(),
                counter_reset.clone(),
                pcie_degraded.clone(),
                pcie_drop.clone(),
                blk_inc.clone(),
            ],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_mixed_p4.verdict.priority, VerdictPriority::P4);
        assert_eq!(
            out_mixed_p4.verdict.secondary_evidence_ids,
            vec!["pcie-deg-1", "pcie-drop-1", "blk-inc-1"]
        );
        let mixed_stats = out_mixed_p4.silent_reset_summary.expect("P4 summary");
        assert_eq!(mixed_stats.precursor_soft_errors_5m.len(), 3);
        assert!(mixed_stats
            .precursor_soft_errors_5m
            .iter()
            .any(|s| s.contains("PCIE_LINK_WIDTH_DEGRADED")));
        assert!(mixed_stats
            .precursor_soft_errors_5m
            .iter()
            .any(|s| s.contains("PCIE_LINK_WIDTH_RUNTIME_DROP")));
        assert!(mixed_stats
            .precursor_soft_errors_5m
            .iter()
            .any(|s| s.contains("BLOCK_IOERR_INCREMENT")));

        // 3. P0 winner also excludes informational static baselines from secondary_evidence_ids!
        let wtmp_ev = FaultEvent::new(
            "wtmp-1",
            Subsystem::OsShutdown,
            Severity::Info,
            "OS_GRACEFUL_SHUTDOWN",
            "Graceful shutdown",
        );
        let out_p0 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[
                wtmp_ev,
                pcie_static.clone(),
                block_static.clone(),
                pcie_degraded.clone(),
            ],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_p0.verdict.priority, VerdictPriority::P0);
        assert_eq!(out_p0.verdict.secondary_evidence_ids, vec!["pcie-deg-1"]);

        // 4. RuntimeFault also excludes informational static baselines from secondary_evidence_ids!
        let out_rt = classify_incident(&ClassificationInput {
            kind: IncidentKind::RuntimeFault,
            events: &[blk_inc, pcie_static, block_static, pcie_drop],
            blackbox_frames: &[],
            prev_boot_id: None,
            current_boot_id: "boot-2",
            boot_changed: false,
        });
        assert_eq!(out_rt.verdict.priority, VerdictPriority::P2);
        assert_eq!(out_rt.verdict.primary_evidence_ids, vec!["blk-inc-1"]);
        assert_eq!(out_rt.verdict.secondary_evidence_ids, vec!["pcie-drop-1"]);
    }

    #[test]
    fn service_stop_marker_never_triggers_p0_or_conflicts() {
        use hwbox_proto::ingest::MARKER_SERVICE_STOP;

        let f1 = make_frame(1, "boot-old", 10);
        let stop = IngestFrameV1::new_marker(
            2,
            "boot-old",
            11 * 1_000_000_000,
            1_700_000_011_000_000_000,
            MARKER_SERVICE_STOP,
            "service-stop",
        );
        let restart = IngestFrameV1::new_marker(
            3,
            "boot-old",
            12 * 1_000_000_000,
            1_700_000_012_000_000_000,
            MARKER_WATCH_START,
            "watch_start",
        );
        let f2 = make_frame(4, "boot-old", 15);

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[f1, stop, restart, f2],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P4);
        assert_eq!(out.verdict.category, RebootCategory::SilentHardReset);
        assert!(out.verdict.conflicts.is_empty());
    }

    #[test]
    fn superseded_shutdown_marker_records_conflict_and_falls_through() {
        // Case 1: legacy ShutdownSignal followed by WatchStart -> stale, falls through to P4
        let stale_sig = IngestFrameV1::new_marker(
            1,
            "boot-old",
            50 * 1_000_000_000,
            1_700_000_050_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );
        let watch_start = IngestFrameV1::new_marker(
            2,
            "boot-old",
            51 * 1_000_000_000,
            1_700_000_051_000_000_000,
            MARKER_WATCH_START,
            "watch_start",
        );
        let tel = make_frame(3, "boot-old", 52);

        let out_p4 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[stale_sig.clone(), watch_start, tel],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        assert_eq!(out_p4.verdict.priority, VerdictPriority::P4);
        assert_eq!(out_p4.verdict.category, RebootCategory::SilentHardReset);
        assert!(out_p4
            .verdict
            .conflicts
            .iter()
            .any(|c| c == STALE_SHUTDOWN_CONFLICT));

        // Case 2: legacy ShutdownSignal followed by >1s telemetry -> stale, P2 wins with conflict
        let later_tel = make_frame(2, "boot-old", 53); // +3s > 1s
        let mce = FaultEvent::new(
            "cper-mce-1",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_IA32_MCA_FATAL",
            "Fatal CPU MCA",
        );
        let out_p2 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[mce],
            blackbox_frames: &[stale_sig, later_tel],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        assert_eq!(out_p2.verdict.priority, VerdictPriority::P2);
        assert_eq!(out_p2.verdict.category, RebootCategory::HwMceFatal);
        assert!(out_p2
            .verdict
            .conflicts
            .iter()
            .any(|c| c == STALE_SHUTDOWN_CONFLICT));
    }

    #[test]
    fn genuine_terminal_shutdown_marker_and_earlier_stale_plus_terminal() {
        let tel1 = make_frame(1, "boot-old", 10);
        let terminal_sig = IngestFrameV1::new_marker(
            2,
            "boot-old",
            12 * 1_000_000_000,
            1_700_000_012_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "host-shutdown",
        );

        let out_clean = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[tel1.clone(), terminal_sig],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        assert_eq!(out_clean.verdict.priority, VerdictPriority::P0);
        assert_eq!(out_clean.verdict.category, RebootCategory::GracefulShutdown);
        assert!(out_clean.verdict.conflicts.is_empty());

        // Earlier stale ShutdownSignal + later genuine terminal ShutdownSignal -> P0 GracefulShutdown
        let stale_sig = IngestFrameV1::new_marker(
            2,
            "boot-old",
            11 * 1_000_000_000,
            1_700_000_011_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "old-signal",
        );
        let restart = IngestFrameV1::new_marker(
            3,
            "boot-old",
            12 * 1_000_000_000,
            1_700_000_012_000_000_000,
            MARKER_WATCH_START,
            "watch_start",
        );
        let tel2 = make_frame(4, "boot-old", 20);
        let final_sig = IngestFrameV1::new_marker(
            5,
            "boot-old",
            21 * 1_000_000_000,
            1_700_000_021_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "host-shutdown",
        );

        let out_mixed = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[tel1, stale_sig, restart, tel2, final_sig],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        assert_eq!(out_mixed.verdict.priority, VerdictPriority::P0);
        assert_eq!(out_mixed.verdict.category, RebootCategory::GracefulShutdown);
        assert!(out_mixed
            .verdict
            .conflicts
            .iter()
            .any(|c| c == STALE_SHUTDOWN_CONFLICT));
    }

    #[test]
    fn strict_boot_id_isolation_prevents_cross_boot_shutdown_bleed() {
        // boot_changed=true with prev_boot_id=Some("boot-a") while ring only holds "boot-b" ShutdownSignal
        let boot_b_sig = IngestFrameV1::new_marker(
            1,
            "boot-b",
            50 * 1_000_000_000,
            1_700_000_050_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "host-shutdown",
        );
        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[boot_b_sig],
            prev_boot_id: Some("boot-a"),
            current_boot_id: "boot-b",
            boot_changed: true,
        });
        assert_eq!(out.verdict.priority, VerdictPriority::P4);
        assert_eq!(out.verdict.category, RebootCategory::SilentHardReset);
        assert_eq!(
            out.silent_reset_summary
                .expect("P4 summary")
                .window_frames_10s,
            0
        );

        // Same-boot --force (boot_changed=false) isolates current_boot_id from older boot frames
        let old_sig = IngestFrameV1::new_marker(
            1,
            "boot-old",
            10 * 1_000_000_000,
            1_700_000_010_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "host-shutdown",
        );
        let curr_tel = make_frame(2, "boot-curr", 30);
        let out_same = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[old_sig, curr_tel],
            prev_boot_id: Some("boot-curr"),
            current_boot_id: "boot-curr",
            boot_changed: false,
        });
        assert_eq!(out_same.verdict.priority, VerdictPriority::P4);
        assert_eq!(
            out_same
                .silent_reset_summary
                .expect("P4 summary")
                .window_frames_10s,
            1
        );
    }

    #[test]
    fn mixed_historical_ring_after_restart_anchors_on_highest_seq_and_excludes_pre_restart_frames()
    {
        let mut frames = Vec::new();
        // Pre-restart historical frames: high mono_ns (~6657s), older wall_ns, 245W, no vcore
        for i in 0..=16u64 {
            let mut f = IngestFrameV1::new_telemetry(
                6400 + i,
                "boot-old",
                (6641 + i) * 1_000_000_000,
                (1_700_000_000 + i as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(245_000));
            f.set_cpu_temp_max_mc(Some(91_000));
            f.set_cpu_busy_bp(Some(1000));
            frames.push(f);
        }

        // Post-restart frames: mono_ns reset to 0..15s, higher seq (12530..12545), newer wall_ns
        // Last 3s (i=12..=15): pkg ramps 200W -> 230W (+30W), busy ramps 69.0% -> 99.0% (+30.0%)
        for i in 0..=15u64 {
            let mut f = IngestFrameV1::new_telemetry(
                12530 + i,
                "boot-old",
                i * 1_000_000_000,
                (1_700_006_000 + i as i64) * 1_000_000_000,
            );
            let pkg_mw = if i >= 12 {
                200_000 + ((i - 12) as u32) * 10_000
            } else {
                190_000
            };
            let busy_bp = if i >= 12 {
                6900 + ((i - 12) as u16) * 1000
            } else {
                5000
            };
            f.set_pkg_power_mw(Some(pkg_mw));
            f.set_cpu_temp_max_mc(Some(78_000));
            f.set_vcore_mv(Some(1270 + (15 - i) as u32));
            f.set_cpu_busy_bp(Some(busy_bp));
            frames.push(f);
        }

        // Deliberately shuffle order (newest first, oldest last) to verify seq-based anchoring
        frames.reverse();

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &frames,
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });

        assert_eq!(out.verdict.priority, VerdictPriority::P4);
        assert_eq!(out.verdict.category, RebootCategory::SilentHardReset);
        let stats = out.silent_reset_summary.expect("P4 summary");
        assert_eq!(stats.window_frames_10s, 11); // i=5..=15 (10s inclusive)
        assert_eq!(stats.peak_pkg_power_w, Some(230.0)); // NOT 245.0 from pre-restart!
        assert_eq!(stats.peak_cpu_temp_c, Some(78.0)); // NOT 91.0 from pre-restart!
        assert_eq!(stats.min_vcore_mv, Some(1270));
        assert_eq!(stats.delta_pkg_power_w, Some(30.0)); // 230.0 - 200.0
        assert_eq!(stats.delta_cpu_busy_pct, Some(30.0)); // 99.0 - 69.0
    }

    #[test]
    fn slice_tail_window_fallback_breaks_on_mono_ns_discontinuity() {
        let mut frames = Vec::new();
        // Pre-restart: seq 10..=15, high mono_ns (~6657s), wall_ns = 0
        for i in 0..=5u64 {
            frames.push(IngestFrameV1::new_telemetry(
                10 + i,
                "boot-old",
                (6652 + i) * 1_000_000_000,
                0,
            ));
        }
        // Post-restart: seq 16..=20, low mono_ns (1s..=5s), wall_ns = 0
        for i in 0..=4u64 {
            frames.push(IngestFrameV1::new_telemetry(
                16 + i,
                "boot-old",
                (1 + i) * 1_000_000_000,
                0,
            ));
        }

        let refs: Vec<&IngestFrameV1> = frames.iter().collect();
        let sliced = slice_tail_window(&refs, WINDOW_10S_NS);
        let seqs: Vec<u64> = sliced.iter().map(|f| f.seq).collect();
        assert_eq!(seqs, vec![16, 17, 18, 19, 20]);
    }

    #[test]
    fn slice_tail_window_handles_ntp_backward_skew_wild_future_and_nonpositive_wall_ns() {
        let base_wall_ns: i64 = 1_700_000_100 * 1_000_000_000;
        let f_old =
            IngestFrameV1::new_telemetry(1, "b", 1_000_000_000, base_wall_ns - 20_000_000_000);
        let f_in_window =
            IngestFrameV1::new_telemetry(2, "b", 2_000_000_000, base_wall_ns - 5_000_000_000);
        let f_zero_wall = IngestFrameV1::new_telemetry(3, "b", 3_000_000_000, 0);
        let f_neg_wall = IngestFrameV1::new_telemetry(4, "b", 4_000_000_000, -500);
        let f_wild_future =
            IngestFrameV1::new_telemetry(5, "b", 5_000_000_000, base_wall_ns + 60_000_000_000);
        // NTP stepped clock backward by 1s (within 2s tolerance) -> retained without underflow
        let f_slight_ahead =
            IngestFrameV1::new_telemetry(6, "b", 6_000_000_000, base_wall_ns + 1_000_000_000);
        let f_anchor = IngestFrameV1::new_telemetry(7, "b", 7_000_000_000, base_wall_ns);

        let refs = vec![
            &f_old,
            &f_in_window,
            &f_zero_wall,
            &f_neg_wall,
            &f_wild_future,
            &f_slight_ahead,
            &f_anchor,
        ];
        let sliced = slice_tail_window(&refs, WINDOW_10S_NS);
        let seqs: Vec<u64> = sliced.iter().map(|f| f.seq).collect();
        assert_eq!(seqs, vec![2, 6, 7]);
    }

    #[test]
    fn three_second_slope_skips_missing_presence_bits_without_fabricating_zero() {
        let mut f1 = make_frame(1, "boot-old", 10);
        f1.set_pkg_power_mw(Some(200_000));
        f1.set_cpu_busy_bp(Some(4000)); // 40.0%

        // Middle frame has missing pkg_power & cpu_busy (presence bits 0)
        let f2 = make_frame(2, "boot-old", 11);

        let mut f3 = make_frame(3, "boot-old", 12);
        f3.set_pkg_power_mw(Some(260_000));
        // cpu_busy missing here too -> only 1 valid busy sample in 3s window -> None!

        // Final frame has neither metric -> must NOT fabricate 0 for either slope!
        let f4 = make_frame(4, "boot-old", 13);

        let out = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[f1, f2, f3, f4],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        let stats = out.silent_reset_summary.expect("P4 summary");
        assert_eq!(stats.delta_pkg_power_w, Some(60.0)); // 260.0 - 200.0 (not 0 - 200!)
        assert_eq!(stats.delta_cpu_busy_pct, None); // only 1 valid busy sample -> None
    }

    #[test]
    fn p1_post_restart_prochot_and_p0_post_restart_terminal_shutdown_win_over_old_high_mono() {
        // Old healthy pre-restart frames with huge mono_ns=6657s, older wall_ns, lower seq
        let mut old_healthy = IngestFrameV1::new_telemetry(
            100,
            "boot-old",
            6657 * 1_000_000_000,
            1_700_000_000 * 1_000_000_000,
        );
        old_healthy.set_pkg_power_mw(Some(150_000));
        old_healthy.set_cpu_temp_max_mc(Some(55_000));

        // Post-restart frame with low mono_ns=3s, higher seq=200, newer wall_ns, PROCHOT asserted
        let mut post_prochot = IngestFrameV1::new_telemetry(
            200,
            "boot-old",
            3 * 1_000_000_000,
            1_700_006_000 * 1_000_000_000,
        );
        post_prochot.set_pkg_power_mw(Some(320_000));
        post_prochot.set_cpu_temp_max_mc(Some(99_000));
        post_prochot.set_tjmax_mc(Some(100_000));
        post_prochot.set_throttle_flags(Some(THROTTLE_PROCHOT));

        let out_p1 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[old_healthy.clone(), post_prochot],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        assert_eq!(out_p1.verdict.priority, VerdictPriority::P1);
        assert_eq!(out_p1.verdict.category, RebootCategory::ThermalTrip);

        // Post-restart terminal ShutdownSignal with low mono_ns=4s, higher seq=201 -> P0!
        let post_shutdown = IngestFrameV1::new_marker(
            201,
            "boot-old",
            4 * 1_000_000_000,
            1_700_006_004 * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "host-shutdown",
        );
        let out_p0 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[old_healthy, post_shutdown],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        assert_eq!(out_p0.verdict.priority, VerdictPriority::P0);
        assert_eq!(out_p0.verdict.category, RebootCategory::GracefulShutdown);
        assert!(out_p0.verdict.conflicts.is_empty());
    }

    #[test]
    fn shutdown_marker_superseded_detects_mono_ns_reset_with_and_without_wall_ns() {
        // Case 1: marker at mono_ns=6000s, followed by mono_ns reset telemetry with wall_ns +5s
        let marker_wall = IngestFrameV1::new_marker(
            100,
            "boot-old",
            6000 * 1_000_000_000,
            1_700_000_100 * 1_000_000_000,
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );
        let tel_after_wall = IngestFrameV1::new_telemetry(
            101,
            "boot-old",
            500_000_000, // 0.5s < 6000s (mono_ns reset!)
            1_700_000_105 * 1_000_000_000,
        );
        let out_wall = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[marker_wall, tel_after_wall],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        assert_eq!(out_wall.verdict.priority, VerdictPriority::P4);
        assert!(out_wall
            .verdict
            .conflicts
            .iter()
            .any(|c| c == STALE_SHUTDOWN_CONFLICT));

        // Case 2: wall_ns == 0 on both, marker at mono_ns=6000s, followed by post-reset telemetry
        // (mono_ns=200ms and 400ms -> count >= 2 even though each < 1s!)
        let marker_nowall = IngestFrameV1::new_marker(
            200,
            "boot-old",
            6000 * 1_000_000_000,
            0,
            MARKER_SHUTDOWN_SIGNAL,
            "shutdown_signal",
        );
        let post_t1 = IngestFrameV1::new_telemetry(201, "boot-old", 200_000_000, 0);
        let post_t2 = IngestFrameV1::new_telemetry(202, "boot-old", 400_000_000, 0);

        let out_nowall = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[marker_nowall, post_t1, post_t2],
            prev_boot_id: Some("boot-old"),
            current_boot_id: "boot-new",
            boot_changed: true,
        });
        assert_eq!(out_nowall.verdict.priority, VerdictPriority::P4);
        assert!(out_nowall
            .verdict
            .conflicts
            .iter()
            .any(|c| c == STALE_SHUTDOWN_CONFLICT));
    }

    #[test]
    fn chipset_reset_codes_map_to_p1_p2_p3_and_graceful_never_overrides() {
        use crate::chipset_reset::{
            amd_chipset_reset_to_fault_events, decode_amd_fch_s5_reset_status,
            decode_intel_gen_pmcon, intel_chipset_reset_to_fault_events,
            CODE_CHIPSET_AMD_SYNC_FLOOD, CODE_CHIPSET_GRACEFUL_SHUTDOWN, CODE_CHIPSET_PWR_FLR,
            CODE_CHIPSET_PWR_GOOD_FAIL, CODE_CHIPSET_THERMAL_TRIP, CODE_CHIPSET_WATCHDOG_RESET,
        };

        let run_single = |events: &[FaultEvent]| {
            classify_incident(&ClassificationInput {
                kind: IncidentKind::BootCollect,
                events,
                blackbox_frames: &[],
                prev_boot_id: Some("boot-1"),
                current_boot_id: "boot-2",
                boot_changed: true,
            })
        };

        // 1. CHIPSET_THERMAL_TRIP -> P1 ThermalTrip
        let intel_tt = decode_intel_gen_pmcon(0, 1 << 18);
        let tt_events = intel_chipset_reset_to_fault_events(
            "0000:00:1f.2",
            0x8086,
            0xA1A1,
            Some(&intel_tt),
            None,
            None,
        );
        assert_eq!(tt_events[0].code, CODE_CHIPSET_THERMAL_TRIP);
        let out_tt = run_single(&tt_events);
        assert_eq!(out_tt.verdict.priority, VerdictPriority::P1);
        assert_eq!(out_tt.verdict.category, RebootCategory::ThermalTrip);

        // 2. CHIPSET_PWR_FLR -> P1 PowerLoss
        let intel_pf = decode_intel_gen_pmcon(0, 1 << 1);
        let pf_events = intel_chipset_reset_to_fault_events(
            "0000:00:1f.2",
            0x8086,
            0xA1A1,
            Some(&intel_pf),
            None,
            None,
        );
        assert_eq!(pf_events[0].code, CODE_CHIPSET_PWR_FLR);
        let out_pf = run_single(&pf_events);
        assert_eq!(out_pf.verdict.priority, VerdictPriority::P1);
        assert_eq!(out_pf.verdict.category, RebootCategory::PowerLoss);

        // 3. CHIPSET_PWR_GOOD_FAIL (Bit 24) -> P1 PowerLoss
        let amd_pg = decode_amd_fch_s5_reset_status(1 << 24);
        let pg_events = amd_chipset_reset_to_fault_events(
            "0000:00:14.0",
            0x1022,
            0x790B,
            Some(&amd_pg),
            None,
            None,
            "sysfs:s5_reset_status",
        );
        assert_eq!(pg_events[0].code, CODE_CHIPSET_PWR_GOOD_FAIL);
        let out_pg = run_single(&pg_events);
        assert_eq!(out_pg.verdict.priority, VerdictPriority::P1);
        assert_eq!(out_pg.verdict.category, RebootCategory::PowerLoss);

        // 4. CHIPSET_AMD_SYNC_FLOOD (Bit 27) -> P2 SyncFlood
        let amd_sf = decode_amd_fch_s5_reset_status(1 << 27);
        let sf_events = amd_chipset_reset_to_fault_events(
            "0000:00:14.0",
            0x1022,
            0x790B,
            Some(&amd_sf),
            None,
            None,
            "kmsg_log",
        );
        assert_eq!(sf_events[0].code, CODE_CHIPSET_AMD_SYNC_FLOOD);
        let out_sf = run_single(&sf_events);
        assert_eq!(out_sf.verdict.priority, VerdictPriority::P2);
        assert_eq!(out_sf.verdict.category, RebootCategory::SyncFlood);

        // 5. CHIPSET_WATCHDOG_RESET (Bit 29) -> P3 WatchdogTimeout
        let amd_wdt = decode_amd_fch_s5_reset_status(1 << 29);
        let wdt_events = amd_chipset_reset_to_fault_events(
            "0000:00:14.0",
            0x1022,
            0x790B,
            Some(&amd_wdt),
            None,
            None,
            "sysfs:s5_reset_status",
        );
        assert_eq!(wdt_events[0].code, CODE_CHIPSET_WATCHDOG_RESET);
        let out_wdt = run_single(&wdt_events);
        assert_eq!(out_wdt.verdict.priority, VerdictPriority::P3);
        assert_eq!(out_wdt.verdict.category, RebootCategory::WatchdogTimeout);

        // 6. CHIPSET_GRACEFUL_SHUTDOWN (Bit 2) alone -> NEVER P0; stays P4 supporting secondary evidence
        let amd_clean = decode_amd_fch_s5_reset_status(1 << 2);
        let clean_events = amd_chipset_reset_to_fault_events(
            "0000:00:14.0",
            0x1022,
            0x790B,
            Some(&amd_clean),
            None,
            None,
            "sysfs:s5_reset_status",
        );
        assert_eq!(clean_events.len(), 1);
        assert_eq!(clean_events[0].code, CODE_CHIPSET_GRACEFUL_SHUTDOWN);
        let out_clean = run_single(&clean_events);
        assert_eq!(out_clean.verdict.priority, VerdictPriority::P4);
        assert_eq!(out_clean.verdict.category, RebootCategory::SilentHardReset);
        assert!(out_clean
            .verdict
            .secondary_evidence_ids
            .contains(&clean_events[0].event_id));
        assert!(out_clean
            .silent_reset_summary
            .as_ref()
            .expect("P4 summary")
            .precursor_soft_errors_5m
            .is_empty());

        // 7. CHIPSET_GRACEFUL_SHUTDOWN alongside P1/P2/P3 NEVER overrides them and causes no conflict
        for (fault_evs, expected_prio, expected_cat) in [
            (&pf_events, VerdictPriority::P1, RebootCategory::PowerLoss),
            (&sf_events, VerdictPriority::P2, RebootCategory::SyncFlood),
            (
                &wdt_events,
                VerdictPriority::P3,
                RebootCategory::WatchdogTimeout,
            ),
        ] {
            let mut combined = clean_events.clone();
            combined.extend(fault_evs.iter().cloned());
            let out = run_single(&combined);
            assert_eq!(out.verdict.priority, expected_prio);
            assert_eq!(out.verdict.category, expected_cat);
            assert!(out.verdict.conflicts.is_empty());
            assert!(out
                .verdict
                .secondary_evidence_ids
                .contains(&clean_events[0].event_id));
        }

        // 8. Watchdog-only CHIPSET_WATCHDOG_RESET + WATCHDOG_CARDRESET stay Confidence::Medium
        //    (same sysfs watchdog source), while AMD S5_RESET_STATUS + WATCHDOG_CARDRESET -> High.
        let mut wd_sysfs_ev = FaultEvent::new(
            "watchdog-cardreset-watchdog0",
            Subsystem::Watchdog,
            Severity::Error,
            "WATCHDOG_CARDRESET",
            "Watchdog watchdog0 reported WDIOF_CARDRESET",
        );
        wd_sysfs_ev.details = json!({"source": "watchdog"});

        let intel_wdt_only = intel_chipset_reset_to_fault_events(
            "0000:00:1f.0",
            0x8086,
            0x7A8A,
            None,
            Some("iTCO_wdt"),
            Some(0x20),
        );
        let out_same_src = run_single(&[wd_sysfs_ev.clone(), intel_wdt_only[0].clone()]);
        assert_eq!(out_same_src.verdict.priority, VerdictPriority::P3);
        assert_eq!(out_same_src.verdict.confidence, Confidence::Medium);

        let out_two_src = run_single(&[wd_sysfs_ev, wdt_events[0].clone()]);
        assert_eq!(out_two_src.verdict.priority, VerdictPriority::P3);
        assert_eq!(out_two_src.verdict.confidence, Confidence::High);
    }

    #[test]
    fn cper_and_oem_sel_codes_route_to_p1_p2_p3_and_raw_or_corrected_stay_p4() {
        let run_event = |subsystem: Subsystem, sev: Severity, code: &str| {
            let ev = FaultEvent::new(format!("ev-{code}"), subsystem, sev, code, code);
            classify_incident(&ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: &[ev],
                blackbox_frames: &[],
                prev_boot_id: Some("boot-1"),
                current_boot_id: "boot-2",
                boot_changed: true,
            })
        };

        // P1 OEM SEL codes
        for (code, expected_cat) in [
            ("IPMI_SEL_OEM_THERMAL_TRIP", RebootCategory::ThermalTrip),
            ("IPMI_SEL_OEM_VRM_FAULT", RebootCategory::VrmProtection),
            ("IPMI_SEL_OEM_PSU_FAIL", RebootCategory::PsuFailure),
            ("IPMI_SEL_OEM_AC_LOST", RebootCategory::PowerLoss),
        ] {
            let out = run_event(Subsystem::BmcIpmi, Severity::Fatal, code);
            assert_eq!(out.verdict.priority, VerdictPriority::P1, "code={code}");
            assert_eq!(out.verdict.category, expected_cat, "code={code}");
        }

        // P2 CPER + OEM SEL codes
        for (subsystem, sev, code, expected_cat) in [
            (
                Subsystem::AcpiCper,
                Severity::Fatal,
                "CPER_MEM_UE",
                RebootCategory::MemoryEccUe,
            ),
            (
                Subsystem::AcpiCper,
                Severity::Fatal,
                "CPER_MEMORY_UNCORRECTED",
                RebootCategory::MemoryEccUe,
            ),
            (
                Subsystem::BmcIpmi,
                Severity::Fatal,
                "IPMI_SEL_OEM_MEM_UE",
                RebootCategory::MemoryEccUe,
            ),
            (
                Subsystem::AcpiCper,
                Severity::Fatal,
                "CPER_PCIE_FATAL",
                RebootCategory::PcieFatal,
            ),
            (
                Subsystem::AcpiCper,
                Severity::Error,
                "CPER_PCIE_NONFATAL",
                RebootCategory::PcieFatal,
            ),
            (
                Subsystem::BmcIpmi,
                Severity::Fatal,
                "IPMI_SEL_OEM_PCIE_FATAL",
                RebootCategory::PcieFatal,
            ),
            (
                Subsystem::AcpiCper,
                Severity::Fatal,
                "CPER_IA32_MCA_FATAL",
                RebootCategory::HwMceFatal,
            ),
            (
                Subsystem::AcpiCper,
                Severity::Fatal,
                "CPER_IA32_X64_UNCORRECTED",
                RebootCategory::HwMceFatal,
            ),
            (
                Subsystem::BmcIpmi,
                Severity::Fatal,
                "IPMI_SEL_OEM_CPU_IERR",
                RebootCategory::HwMceFatal,
            ),
        ] {
            let out = run_event(subsystem, sev, code);
            assert_eq!(out.verdict.priority, VerdictPriority::P2, "code={code}");
            assert_eq!(out.verdict.category, expected_cat, "code={code}");
        }

        // P3 OEM SEL ASR Watchdog
        let out_asr = run_event(
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_SEL_OEM_WATCHDOG_ASR",
        );
        assert_eq!(out_asr.verdict.priority, VerdictPriority::P3);
        assert_eq!(out_asr.verdict.category, RebootCategory::WatchdogTimeout);

        // Corrected CPER, OEM CE, and IPMI_SEL_OEM_RAW must NEVER trigger P0/P1/P2/P3!
        for (subsystem, sev, code) in [
            (Subsystem::AcpiCper, Severity::Warning, "CPER_MEM_CE"),
            (
                Subsystem::AcpiCper,
                Severity::Warning,
                "CPER_MEMORY_CORRECTED",
            ),
            (
                Subsystem::AcpiCper,
                Severity::Warning,
                "CPER_IA32_X64_CORRECTED",
            ),
            (
                Subsystem::AcpiCper,
                Severity::Warning,
                "CPER_PCIE_CORRECTED",
            ),
            (Subsystem::BmcIpmi, Severity::Warning, "IPMI_SEL_OEM_MEM_CE"),
            (Subsystem::BmcIpmi, Severity::Info, "IPMI_SEL_OEM_RAW"),
        ] {
            let out = run_event(subsystem, sev, code);
            assert_eq!(
                out.verdict.priority,
                VerdictPriority::P4,
                "non-fault code={code} must stay P4"
            );
            assert_eq!(
                out.verdict.category,
                RebootCategory::SilentHardReset,
                "non-fault code={code}"
            );
        }
    }

    #[test]
    fn fix1_stale_journal_shutdown_rejected_by_journal_tail_and_blackbox_telemetry() {
        let mut js = FaultEvent::new(
            "journal-shutdown-1",
            Subsystem::OsShutdown,
            Severity::Info,
            "OS_JOURNAL_SHUTDOWN",
            "System journal recorded graceful shutdown",
        );
        js.aligned_ts_s = Some(1_700_000_100);

        // 1. Journal activity continued > 60s after OS_JOURNAL_SHUTDOWN -> rejected!
        let out_journal = classify_incident_with_journal_tail(
            &ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: std::slice::from_ref(&js),
                blackbox_frames: &[],
                prev_boot_id: Some("boot-1"),
                current_boot_id: "boot-2",
                boot_changed: true,
            },
            Some(1_700_000_200),
        );
        assert_eq!(out_journal.verdict.priority, VerdictPriority::P4);
        assert_eq!(
            out_journal.verdict.category,
            RebootCategory::SilentHardReset
        );
        assert!(out_journal
            .verdict
            .conflicts
            .iter()
            .any(|c| c == STALE_JOURNAL_SHUTDOWN_CONFLICT));

        // 2. Same-boot blackbox telemetry continued > 15s after OS_JOURNAL_SHUTDOWN -> rejected!
        let f_after = make_frame(1, "boot-1", 120); // wall_s = 1_700_000_120 (+20s > 15s)
        let out_bb = classify_incident_with_journal_tail(
            &ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: std::slice::from_ref(&js),
                blackbox_frames: &[f_after],
                prev_boot_id: Some("boot-1"),
                current_boot_id: "boot-2",
                boot_changed: true,
            },
            None,
        );
        assert_eq!(out_bb.verdict.priority, VerdictPriority::P4);
        assert!(out_bb
            .verdict
            .conflicts
            .iter()
            .any(|c| c == STALE_JOURNAL_SHUTDOWN_CONFLICT));

        // 3. Genuine terminal OS_JOURNAL_SHUTDOWN within tolerances (+10s journal, +5s blackbox) -> P0!
        let f_near = make_frame(1, "boot-1", 105); // wall_s = 1_700_000_105 (+5s <= 15s)
        let out_valid = classify_incident_with_journal_tail(
            &ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: &[js],
                blackbox_frames: &[f_near],
                prev_boot_id: Some("boot-1"),
                current_boot_id: "boot-2",
                boot_changed: true,
            },
            Some(1_700_000_110),
        );
        assert_eq!(out_valid.verdict.priority, VerdictPriority::P0);
        assert_eq!(out_valid.verdict.category, RebootCategory::GracefulShutdown);
        assert!(out_valid.verdict.conflicts.is_empty());
        assert!(out_valid.blackbox_tail_summary.is_some());
    }

    #[test]
    fn fix2_amd_triple_fault_p2_and_non_fault_s5_reset_info_stays_p4() {
        use crate::chipset_reset::{
            amd_chipset_reset_to_fault_events_with_raw, decode_amd_fch_s5_reset_status,
            CODE_CHIPSET_AMD_S5_RESET_INFO, CODE_CHIPSET_AMD_TRIPLE_FAULT,
        };

        // Bit 23 triple_fault -> P2 HwMceFatal
        let tf = decode_amd_fch_s5_reset_status(1 << 23);
        let tf_evs = amd_chipset_reset_to_fault_events_with_raw(
            "0000:00:14.0",
            0x1022,
            0x790B,
            Some(&tf),
            None,
            None,
            "kmsg_boot0",
            Some("x86/amd: Previous system reset reason [0x00800000]: triple fault"),
        );
        assert_eq!(tf_evs[0].code, CODE_CHIPSET_AMD_TRIPLE_FAULT);
        let out_tf = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &tf_evs,
            blackbox_frames: &[],
            prev_boot_id: Some("b-1"),
            current_boot_id: "b-2",
            boot_changed: true,
        });
        assert_eq!(out_tf.verdict.priority, VerdictPriority::P2);
        assert_eq!(out_tf.verdict.category, RebootCategory::HwMceFatal);

        // Non-fault 0x00300800 -> Info CHIPSET_AMD_S5_RESET_INFO -> stays P4 SilentHardReset!
        let nf = decode_amd_fch_s5_reset_status(0x0030_0800);
        let nf_evs = amd_chipset_reset_to_fault_events_with_raw(
            "0000:00:14.0",
            0x1022,
            0x790B,
            Some(&nf),
            None,
            None,
            "kmsg_boot0",
            Some("x86/amd: Previous system reset reason [0x00300800]: ..."),
        );
        assert_eq!(nf_evs.len(), 1);
        assert_eq!(nf_evs[0].code, CODE_CHIPSET_AMD_S5_RESET_INFO);
        let out_nf = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &nf_evs,
            blackbox_frames: &[],
            prev_boot_id: Some("b-1"),
            current_boot_id: "b-2",
            boot_changed: true,
        });
        assert_eq!(out_nf.verdict.priority, VerdictPriority::P4);
        assert_eq!(out_nf.verdict.category, RebootCategory::SilentHardReset);
        assert!(out_nf
            .verdict
            .secondary_evidence_ids
            .contains(&nf_evs[0].event_id));
    }

    #[test]
    fn fix3_p1_p2_beat_remote_bmc_reset_with_recovered_via_and_demote_latched_ac_failed() {
        let bmc_reset = FaultEvent::new(
            "ipmi-restart-cause",
            Subsystem::BmcIpmi,
            Severity::Info,
            "IPMI_RESTART_CHASSIS_CONTROL",
            "System restart caused by IPMI chassis control command",
        );
        let latched_ac = FaultEvent::new(
            "ipmi-chassis-ac-failed",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_CHASSIS_AC_FAILED",
            "Chassis last power event: AC power failed",
        );
        let mut caterr = FaultEvent::new(
            "ipmi-sel-0003",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_SEL_CATERR",
            "Processor IERR / CATERR",
        );
        caterr.aligned_ts_s = Some(1_796_263_736);

        // 1. Timestamped CATERR + untimestamped latched AC_FAILED + BMC ChassisControl
        //    -> P2 HwMceFatal wins, recovered_via = Some("remote_bmc_reset"), latched AC demoted!
        let out_caterr = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[bmc_reset.clone(), latched_ac.clone(), caterr.clone()],
            blackbox_frames: &[],
            prev_boot_id: Some("b-1"),
            current_boot_id: "b-2",
            boot_changed: true,
        });
        assert_eq!(out_caterr.verdict.priority, VerdictPriority::P2);
        assert_eq!(out_caterr.verdict.category, RebootCategory::HwMceFatal);
        assert_eq!(
            out_caterr.verdict.recovered_via.as_deref(),
            Some("remote_bmc_reset")
        );
        assert!(out_caterr
            .verdict
            .summary
            .ends_with(" (recovered via remote_bmc_reset)"));
        assert!(out_caterr
            .verdict
            .secondary_evidence_ids
            .contains(&"ipmi-restart-cause".to_string()));
        assert!(out_caterr
            .verdict
            .secondary_evidence_ids
            .contains(&"ipmi-chassis-ac-failed".to_string()));
        assert!(out_caterr
            .verdict
            .conflicts
            .iter()
            .any(|c| c.contains("IPMI_CHASSIS_AC_FAILED")));

        // 2. Timestamped P1 SEL AC_LOST alongside timestamped CATERR + BMC reset -> P1 still wins!
        let mut ac_sel = FaultEvent::new(
            "ipmi-sel-0004",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_SEL_PSU_AC_LOST",
            "Power Supply AC lost",
        );
        ac_sel.aligned_ts_s = Some(1_796_263_737);
        let out_p1 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[bmc_reset.clone(), latched_ac, ac_sel, caterr],
            blackbox_frames: &[],
            prev_boot_id: Some("b-1"),
            current_boot_id: "b-2",
            boot_changed: true,
        });
        assert_eq!(out_p1.verdict.priority, VerdictPriority::P1);
        assert_eq!(out_p1.verdict.category, RebootCategory::PowerLoss);
        assert_eq!(
            out_p1.verdict.recovered_via.as_deref(),
            Some("remote_bmc_reset")
        );

        // 3. Standalone BMC ChassisControl (no P1/P2) -> P0 RemoteBmcReset with recovered_via = None
        let out_only_bmc = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[bmc_reset],
            blackbox_frames: &[],
            prev_boot_id: Some("b-1"),
            current_boot_id: "b-2",
            boot_changed: true,
        });
        assert_eq!(out_only_bmc.verdict.priority, VerdictPriority::P0);
        assert_eq!(
            out_only_bmc.verdict.category,
            RebootCategory::RemoteBmcReset
        );
        assert_eq!(out_only_bmc.verdict.recovered_via, None);
    }

    #[test]
    fn fix5_blackbox_tail_summary_populated_for_all_priorities_with_throttle_and_missing_metrics() {
        use hwbox_proto::ingest::{PROVIDER_EXEC_JSON, PROVIDER_STATE_OK};

        // Frame without throttle presence bit and without dimm/vrm/psu/vcore
        let mut f1 = make_frame(10, "boot-prev", 98);
        f1.provider_kind = PROVIDER_EXEC_JSON;
        f1.provider_state = PROVIDER_STATE_OK;
        f1.set_pkg_power_mw(Some(210_000));
        f1.set_cpu_temp_max_mc(Some(77_500));
        f1.set_core_mhz_max(Some(4900));
        f1.set_cpu_busy_bp(Some(5000));

        let mut f2 = make_frame(11, "boot-prev", 100);
        f2.provider_kind = PROVIDER_EXEC_JSON;
        f2.provider_state = PROVIDER_STATE_OK;
        f2.set_pkg_power_mw(Some(260_000));
        f2.set_cpu_temp_max_mc(Some(81_000));
        f2.set_core_mhz_max(Some(5100));
        f2.set_cpu_busy_bp(Some(8500));

        // P2 incident with blackbox frames -> blackbox_tail_summary MUST be Some!
        let cper = FaultEvent::new(
            "cper-1",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_IA32_MCA_FATAL",
            "Fatal CPU MCA",
        );
        let out_p2 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[cper],
            blackbox_frames: &[f1.clone(), f2.clone()],
            prev_boot_id: Some("boot-prev"),
            current_boot_id: "boot-curr",
            boot_changed: true,
        });
        assert_eq!(out_p2.verdict.priority, VerdictPriority::P2);
        let tail = out_p2
            .blackbox_tail_summary
            .expect("P2 must include blackbox_tail_summary");
        assert_eq!(tail.matched_frames, 2);
        assert_eq!(tail.window_sec, 10);
        assert_eq!(tail.window_frames, 2);
        assert_eq!(tail.provider_kind.as_deref(), Some("exec_json"));
        assert_eq!(tail.provider_state.as_deref(), Some("ok"));
        assert_eq!(tail.pkg_power_w, Some(260.0));
        assert_eq!(tail.cpu_temp_c, Some(81.0));
        assert_eq!(tail.core_freq_mhz, Some(5100));
        assert_eq!(tail.delta_pkg_power_w, Some(50.0));
        assert_eq!(tail.delta_cpu_busy_pct, Some(35.0));
        assert!(!tail.throttle_reported);
        assert_eq!(tail.throttle_flags, 0);
        assert!(tail.missing_metrics.contains(&"psu_input_w".to_string()));
        assert!(tail.missing_metrics.contains(&"dimm_temp_c".to_string()));
        assert!(tail.missing_metrics.contains(&"vrm_temp_c".to_string()));
        assert!(tail.missing_metrics.contains(&"vcore_mv".to_string()));
        assert!(tail.missing_metrics.contains(&"throttle_flags".to_string()));
        assert!(!tail.missing_metrics.contains(&"pkg_power_w".to_string()));
        assert!(!tail.missing_metrics.contains(&"cpu_busy_pct".to_string()));

        // When throttle_flags IS reported as 0, throttle_reported == true and not in missing_metrics!
        let mut f3 = f2;
        f3.set_throttle_flags(Some(0));
        let direct = compute_blackbox_tail_summary(&[], &[&f1, &f3], 30).expect("tail summary");
        assert_eq!(direct.window_sec, 30);
        assert!(direct.throttle_reported);
        assert_eq!(direct.throttle_flags, 0);
        assert!(!direct
            .missing_metrics
            .contains(&"throttle_flags".to_string()));
    }

    #[test]
    fn fix_a_same_boot_force_anchors_prev_boot_and_runtime_fault_stays_current_boot() {
        let mut f_prev = make_frame(10, "boot-prev", 90);
        f_prev.set_pkg_power_mw(Some(315_000));
        let mut f_curr = make_frame(20, "boot-curr", 15);
        f_curr.set_pkg_power_mw(Some(85_000));

        // 1. Same-boot --force with distinct prev_boot_id matching ring -> anchors boot-prev.
        let out_p1 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[f_prev.clone(), f_curr.clone()],
            prev_boot_id: Some("boot-prev"),
            current_boot_id: "boot-curr",
            boot_changed: false,
        });
        let tail_p1 = out_p1
            .blackbox_tail_summary
            .expect("anchored prev boot tail summary");
        assert_eq!(tail_p1.boot_id_hash, boot_id_hash("boot-prev"));
        assert_eq!(tail_p1.pkg_power_w, Some(315.0));

        // 2. Caller already anchored a historical boot (no cur_hash in blackbox_frames) -> newest group present.
        let mut f_hist = make_frame(5, "boot-hist", 50);
        f_hist.set_pkg_power_mw(Some(275_000));
        let out_p2 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[f_hist],
            prev_boot_id: Some("boot-unmatched"),
            current_boot_id: "boot-curr",
            boot_changed: false,
        });
        let tail_p2 = out_p2
            .blackbox_tail_summary
            .expect("pre-anchored historical boot tail summary");
        assert_eq!(tail_p2.boot_id_hash, boot_id_hash("boot-hist"));
        assert_eq!(tail_p2.pkg_power_w, Some(275.0));

        // 3. Missing/unmatched prev_boot_id with 2-boot ring (newest == cur_hash) -> second-newest boot.
        let out_p3 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: &[f_prev.clone(), f_curr.clone()],
            prev_boot_id: None,
            current_boot_id: "boot-curr",
            boot_changed: false,
        });
        let tail_p3 = out_p3
            .blackbox_tail_summary
            .expect("second-newest boot tail summary");
        assert_eq!(tail_p3.boot_id_hash, boot_id_hash("boot-prev"));
        assert_eq!(tail_p3.pkg_power_w, Some(315.0));

        // 4. Single-boot ring containing ONLY current_boot_id -> selects cur_hash.
        let out_p4 = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[],
            blackbox_frames: std::slice::from_ref(&f_curr),
            prev_boot_id: None,
            current_boot_id: "boot-curr",
            boot_changed: false,
        });
        let tail_p4 = out_p4
            .blackbox_tail_summary
            .expect("single-boot current tail summary");
        assert_eq!(tail_p4.boot_id_hash, boot_id_hash("boot-curr"));
        assert_eq!(tail_p4.pkg_power_w, Some(85.0));

        // 5. RuntimeFault ALWAYS strictly selects current_boot_id, even when prev_boot_id matches.
        let rt_ev = FaultEvent::new(
            "pcie-aer-1",
            Subsystem::PcieAer,
            Severity::Fatal,
            "PCIE_AER_FATAL",
            "Runtime PCIe AER fatal",
        );
        let out_rt = classify_incident(&ClassificationInput {
            kind: IncidentKind::RuntimeFault,
            events: &[rt_ev],
            blackbox_frames: &[f_prev, f_curr],
            prev_boot_id: Some("boot-prev"),
            current_boot_id: "boot-curr",
            boot_changed: false,
        });
        let tail_rt = out_rt
            .blackbox_tail_summary
            .expect("runtime fault tail summary");
        assert_eq!(tail_rt.boot_id_hash, boot_id_hash("boot-curr"));
        assert_eq!(tail_rt.pkg_power_w, Some(85.0));
    }

    #[test]
    fn v040_software_fault_beats_remote_bmc_reset_and_sysrq_is_p0_and_oom_never_overrides() {
        let bmc_reset = FaultEvent::new(
            "ipmi-restart-cause",
            Subsystem::BmcIpmi,
            Severity::Info,
            "IPMI_RESTART_CHASSIS_CONTROL",
            "Restart caused by IPMI chassis control",
        );
        let sw_lockup = FaultEvent::new(
            "swfault-1",
            Subsystem::KernelCrash,
            Severity::Fatal,
            CODE_KERNEL_SOFTWARE_FAULT,
            "Kernel software fault (hard_lockup [module=net_drv])",
        );

        // 1. P3 KernelSoftwareFault beats remote_bmc_reset and annotates recovered_via!
        let out_sw = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[bmc_reset.clone(), sw_lockup.clone()],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_sw.verdict.priority, VerdictPriority::P3);
        assert_eq!(out_sw.verdict.category, RebootCategory::KernelSoftwareFault);
        assert_eq!(
            out_sw.verdict.recovered_via.as_deref(),
            Some("remote_bmc_reset")
        );
        assert!(out_sw
            .verdict
            .summary
            .ends_with(" (recovered via remote_bmc_reset)"));
        assert!(out_sw
            .verdict
            .secondary_evidence_ids
            .contains(&"ipmi-restart-cause".to_string()));

        // 2. When both KERNEL_PANIC and KERNEL_SOFTWARE_FAULT exist, P3 prefers KernelPanic.
        let panic_ev = FaultEvent::new(
            "pstore-panic-1",
            Subsystem::KernelCrash,
            Severity::Fatal,
            "KERNEL_PANIC",
            "Kernel panic - not syncing",
        );
        let out_panic = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[sw_lockup, panic_ev, bmc_reset],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_panic.verdict.priority, VerdictPriority::P3);
        assert_eq!(out_panic.verdict.category, RebootCategory::KernelPanic);
        assert_eq!(
            out_panic.verdict.recovered_via.as_deref(),
            Some("remote_bmc_reset")
        );

        // 3. OS_SYSRQ_RESET enters P0 GracefulShutdown.
        let sysrq = FaultEvent::new(
            "swfault-sysrq",
            Subsystem::OsShutdown,
            Severity::Info,
            CODE_OS_SYSRQ_RESET,
            "OS SysRq reset requested",
        );
        let out_sysrq = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[sysrq],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_sysrq.verdict.priority, VerdictPriority::P0);
        assert_eq!(out_sysrq.verdict.category, RebootCategory::GracefulShutdown);

        // 4. OS_OOM_KILLER stays Warning secondary evidence and never overrides P4 or P2.
        let oom = FaultEvent::new(
            "swfault-oom",
            Subsystem::KernelCrash,
            Severity::Warning,
            CODE_OS_OOM_KILLER,
            "Kernel OOM killer invoked",
        );
        let out_oom = classify_incident(&ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &[oom],
            blackbox_frames: &[],
            prev_boot_id: Some("boot-1"),
            current_boot_id: "boot-2",
            boot_changed: true,
        });
        assert_eq!(out_oom.verdict.priority, VerdictPriority::P4);
        assert_eq!(out_oom.verdict.category, RebootCategory::SilentHardReset);
        assert!(out_oom
            .verdict
            .secondary_evidence_ids
            .contains(&"swfault-oom".to_string()));
    }

    #[test]
    fn v040_adaptive_slope_window_handles_slow_provider_cadence() {
        // 3.5-second provider cadence (e.g. slow exec-json) -> slope window adapts to 7s and captures delta!
        let mut frames = Vec::new();
        for i in 0..4u64 {
            let t_ns = (100_000 + i * 3_500) * 1_000_000;
            let wall_ns = (1_700_000_000_000i64 + (i as i64) * 3_500) * 1_000_000;
            let mut f = IngestFrameV1::new_telemetry(i + 1, "boot-slow", t_ns, wall_ns);
            f.set_pkg_power_mw(Some(200_000 + (i as u32) * 50_000));
            f.set_cpu_busy_bp(Some(9_500));
            frames.push(f);
        }
        let refs: Vec<&IngestFrameV1> = frames.iter().collect();
        assert_eq!(compute_adaptive_slope_window_s(&refs), 7);

        let tail = compute_blackbox_tail_summary(&[], &refs, 10).expect("tail");
        assert_eq!(tail.slope_window_s, Some(7));
        assert_eq!(tail.delta_pkg_power_w, Some(100.0)); // frames at t+3.5s, t+7.0s, t+10.5s -> 350 - 250 = 100
        assert_eq!(tail.load_waveform, Some(LoadWaveform::SteadyHighLoad));

        // 1s cadence -> 3s; 8s cadence -> clamped to 10s
        let f_1s = [make_frame(1, "b", 10), make_frame(2, "b", 11)];
        let r_1s: Vec<&IngestFrameV1> = f_1s.iter().collect();
        assert_eq!(compute_adaptive_slope_window_s(&r_1s), 3);

        let f_8s = [make_frame(1, "b", 10), make_frame(2, "b", 18)];
        let r_8s: Vec<&IngestFrameV1> = f_8s.iter().collect();
        assert_eq!(compute_adaptive_slope_window_s(&r_8s), 10);
    }

    #[test]
    fn v040_load_waveform_priority_and_states() {
        // 1. ThermalSaturation beats TransientLoadDrop
        let mut t1 = make_frame(1, "b", 10);
        t1.set_cpu_busy_bp(Some(9_800));
        t1.set_cpu_temp_max_mc(Some(99_200));
        t1.set_tjmax_mc(Some(100_000));
        let mut t2 = make_frame(2, "b", 11);
        t2.set_cpu_busy_bp(Some(2_000));
        assert_eq!(
            classify_load_waveform(&[&t1, &t2], WINDOW_10S_NS, Some(-150.0), Some(-78.0)),
            LoadWaveform::ThermalSaturation
        );

        // 2. TransientLoadDrop via prior peak -> last drop >= 80W
        let mut d1 = make_frame(1, "b", 10);
        d1.set_pkg_power_mw(Some(350_000));
        d1.set_cpu_busy_bp(Some(9_600));
        let mut d2 = make_frame(2, "b", 11);
        d2.set_pkg_power_mw(Some(220_000));
        d2.set_cpu_busy_bp(Some(9_200));
        assert_eq!(
            classify_load_waveform(&[&d1, &d2], WINDOW_10S_NS, None, None),
            LoadWaveform::TransientLoadDrop
        );

        // 3. SteadyHighLoad
        let mut h1 = make_frame(1, "b", 10);
        h1.set_cpu_busy_bp(Some(9_200));
        let mut h2 = make_frame(2, "b", 11);
        h2.set_cpu_busy_bp(Some(9_400));
        assert_eq!(
            classify_load_waveform(&[&h1, &h2], WINDOW_10S_NS, Some(5.0), Some(2.0)),
            LoadWaveform::SteadyHighLoad
        );

        // 4. LowLoad
        let mut l1 = make_frame(1, "b", 10);
        l1.set_cpu_busy_bp(Some(500));
        let mut l2 = make_frame(2, "b", 11);
        l2.set_cpu_busy_bp(Some(1_200));
        assert_eq!(
            classify_load_waveform(&[&l1, &l2], WINDOW_10S_NS, Some(0.0), Some(7.0)),
            LoadWaveform::LowLoad
        );

        // 5. Normal
        let mut n1 = make_frame(1, "b", 10);
        n1.set_cpu_busy_bp(Some(4_500));
        let mut n2 = make_frame(2, "b", 11);
        n2.set_cpu_busy_bp(Some(5_000));
        assert_eq!(
            classify_load_waveform(&[&n1, &n2], WINDOW_10S_NS, Some(10.0), Some(5.0)),
            LoadWaveform::Normal
        );
    }

    #[test]
    fn v040_hardware_health_exclusion_checklist_and_hest_firmware_first() {
        let mut f1 = make_frame(1, "boot-prev", 98);
        f1.set_cpu_temp_max_mc(Some(74_000));
        f1.set_tjmax_mc(Some(100_000));
        f1.set_psu_input_mw(Some(520_000));
        f1.set_throttle_flags(Some(0));

        let tail = compute_blackbox_tail_summary(&[], &[&f1], 10).expect("tail");
        let collectors = vec![
            CollectorStatus {
                name: "edac".to_string(),
                status: CollectorState::Ok,
                detail: None,
            },
            CollectorStatus {
                name: "nvme".to_string(),
                status: CollectorState::Ok,
                detail: None,
            },
            CollectorStatus {
                name: "pcie_aer".to_string(),
                status: CollectorState::Ok,
                detail: None,
            },
        ];

        let health = build_hardware_health(&HardwareHealthInput {
            events: &[],
            mca_faults: &[],
            collectors_status: &collectors,
            blackbox_frames: &[f1],
            blackbox_tail: Some(&tail),
            has_acpi_hest: true,
            pcie_aer_sysfs_devices: None,
            psu_redundancy_ok_reported: Some(true),
        });
        assert_eq!(health.ecc, HealthState::Clean);
        assert_eq!(health.nvme, HealthState::Clean);
        assert_eq!(health.pcie_aer, HealthState::FirmwareFirst);
        assert_eq!(health.psu, HealthState::Redundant);
        assert_eq!(health.thermal_margin_c, Some(26.0));
        assert_eq!(
            health.summary_line,
            "ECC=clean | NVMe=clean | PCIe=firmware_first | PSU=redundant | ThermalMargin=+26.0C"
        );

        // Errors, Degraded PSU, and Unavailable/Unknown states with no thermal margin
        let evs = vec![
            FaultEvent::new(
                "edac-ue-1",
                Subsystem::MemoryEdac,
                Severity::Fatal,
                "EDAC_MEM_UE",
                "EDAC UE on DIMM_A1",
            ),
            FaultEvent::new(
                "nvme-err-1",
                Subsystem::StorageNvme,
                Severity::Error,
                "NVME_MEDIA_ERRORS",
                "NVMe media error",
            ),
            FaultEvent::new(
                "pcie-fat-1",
                Subsystem::PcieAer,
                Severity::Fatal,
                "PCIE_AER_FATAL",
                "PCIe AER fatal",
            ),
            FaultEvent::new(
                "psu-fail-1",
                Subsystem::BmcIpmi,
                Severity::Fatal,
                "IPMI_SEL_OEM_PSU_FAIL",
                "PSU failure",
            ),
        ];
        let err_health = build_hardware_health(&HardwareHealthInput {
            events: &evs,
            mca_faults: &[],
            collectors_status: &[],
            blackbox_frames: &[],
            blackbox_tail: None,
            has_acpi_hest: false,
            pcie_aer_sysfs_devices: None,
            psu_redundancy_ok_reported: None,
        });
        assert_eq!(err_health.ecc, HealthState::Errors);
        assert_eq!(err_health.nvme, HealthState::Errors);
        assert_eq!(err_health.pcie_aer, HealthState::Errors);
        assert_eq!(err_health.psu, HealthState::Degraded);
        assert_eq!(err_health.thermal_margin_c, None);
        assert_eq!(
            err_health.summary_line,
            "ECC=errors | NVMe=errors | PCIe=errors | PSU=degraded | ThermalMargin=n/a"
        );

        // Unavailable / Unknown when no collectors or events present
        let empty_health = build_hardware_health(&HardwareHealthInput::default());
        assert_eq!(empty_health.ecc, HealthState::Unavailable);
        assert_eq!(empty_health.nvme, HealthState::Unavailable);
        assert_eq!(empty_health.pcie_aer, HealthState::Unavailable);
        assert_eq!(empty_health.psu, HealthState::Unknown);
    }

    #[test]
    fn v041_idle_poll_waveform_guard_degrades_only_when_pkg_power_absent() {
        // 1. High CPU busy (>= 90%) WITHOUT pkg_power_w under idle=poll -> Normal!
        let mut no_pwr_1 = make_frame(1, "boot-el7", 10);
        no_pwr_1.set_cpu_busy_bp(Some(9_950));
        let mut no_pwr_2 = make_frame(2, "boot-el7", 11);
        no_pwr_2.set_cpu_busy_bp(Some(9_980));

        assert_eq!(
            classify_load_waveform_with_idle_poll(
                &[&no_pwr_1, &no_pwr_2],
                WINDOW_10S_NS,
                None,
                Some(0.3),
                false,
            ),
            LoadWaveform::SteadyHighLoad
        );
        assert_eq!(
            classify_load_waveform_with_idle_poll(
                &[&no_pwr_1, &no_pwr_2],
                WINDOW_10S_NS,
                None,
                Some(0.3),
                true,
            ),
            LoadWaveform::Normal
        );

        // Through compute_blackbox_tail_summary_with_idle_poll and classify_incident_with_journal_tail_and_cmdline
        let tail_idle_poll =
            compute_blackbox_tail_summary_with_idle_poll(&[], &[&no_pwr_1, &no_pwr_2], 10, true)
                .expect("tail summary");
        assert_eq!(tail_idle_poll.load_waveform, Some(LoadWaveform::Normal));

        let out_idle_poll = classify_incident_with_journal_tail_and_cmdline(
            &ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: &[],
                blackbox_frames: &[no_pwr_1.clone(), no_pwr_2.clone()],
                prev_boot_id: Some("boot-el7"),
                current_boot_id: "boot-next",
                boot_changed: true,
            },
            None,
            true,
        );
        assert_eq!(
            out_idle_poll
                .blackbox_tail_summary
                .as_ref()
                .and_then(|t| t.load_waveform),
            Some(LoadWaveform::Normal)
        );

        // 2. High CPU busy WITH real pkg_power_w telemetry under idle=poll -> stays SteadyHighLoad!
        let mut with_pwr_1 = no_pwr_1;
        with_pwr_1.set_pkg_power_mw(Some(280_000));
        let mut with_pwr_2 = no_pwr_2;
        with_pwr_2.set_pkg_power_mw(Some(285_000));
        assert_eq!(
            classify_load_waveform_with_idle_poll(
                &[&with_pwr_1, &with_pwr_2],
                WINDOW_10S_NS,
                Some(5.0),
                Some(0.3),
                true,
            ),
            LoadWaveform::SteadyHighLoad
        );
    }

    #[test]
    fn v041_hest_pcie_aer_sysfs_device_count_alignment() {
        let ok_collectors = vec![CollectorStatus {
            name: "pcie_aer".to_string(),
            status: CollectorState::Ok,
            detail: None,
        }];
        let mut static_aer = FaultEvent::new(
            "pcie-static-zero",
            Subsystem::PcieAer,
            Severity::Info,
            "PCIE_AER_BASELINE",
            "Static zero AER",
        );
        static_aer.details = json!({"static_zero_aer": true});

        // 1. HEST present + 0 sysfs AER devices -> FirmwareFirst even if static_zero_aer/collector ok!
        let ff = build_hardware_health(&HardwareHealthInput {
            events: std::slice::from_ref(&static_aer),
            collectors_status: &ok_collectors,
            has_acpi_hest: true,
            pcie_aer_sysfs_devices: Some(0),
            ..HardwareHealthInput::default()
        });
        assert_eq!(ff.pcie_aer, HealthState::FirmwareFirst);

        // 2. HEST present + >0 sysfs AER devices -> Clean (OS-native AER exposed despite HEST).
        let clean_hest = build_hardware_health(&HardwareHealthInput {
            has_acpi_hest: true,
            pcie_aer_sysfs_devices: Some(4),
            ..HardwareHealthInput::default()
        });
        assert_eq!(clean_hest.pcie_aer, HealthState::Clean);

        // 3. No HEST + >0 sysfs AER devices (even without collector status) -> Clean.
        let clean_no_hest = build_hardware_health(&HardwareHealthInput {
            has_acpi_hest: false,
            pcie_aer_sysfs_devices: Some(2),
            ..HardwareHealthInput::default()
        });
        assert_eq!(clean_no_hest.pcie_aer, HealthState::Clean);

        // 4. Errors ALWAYS beat FirmwareFirst.
        let fatal_aer = FaultEvent::new(
            "cper-pcie-1",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_PCIE_FATAL",
            "CPER PCIe fatal",
        );
        let errs = build_hardware_health(&HardwareHealthInput {
            events: &[fatal_aer],
            has_acpi_hest: true,
            pcie_aer_sysfs_devices: Some(0),
            ..HardwareHealthInput::default()
        });
        assert_eq!(errs.pcie_aer, HealthState::Errors);

        // 5. RT-03: No HEST + 0 sysfs AER devices -> Unavailable even when pcie_aer collector is Ok!
        let unavail_no_hest = build_hardware_health(&HardwareHealthInput {
            collectors_status: &ok_collectors,
            has_acpi_hest: false,
            pcie_aer_sysfs_devices: Some(0),
            ..HardwareHealthInput::default()
        });
        assert_eq!(unavail_no_hest.pcie_aer, HealthState::Unavailable);
    }

    #[test]
    fn v070_hest_ecc_firmware_first_when_sysfs_edac_absent() {
        let edac_unavailable = vec![CollectorStatus {
            name: "edac".to_string(),
            status: CollectorState::Unavailable,
            detail: Some("no EDAC dimm*/csrow* entries".to_string()),
        }];
        let edac_ok = vec![CollectorStatus {
            name: "edac".to_string(),
            status: CollectorState::Ok,
            detail: Some("4 DIMM entries, 0 events".to_string()),
        }];

        // 1. HEST present + sysfs EDAC absent/unavailable -> FirmwareFirst.
        let ff_unavail = build_hardware_health(&HardwareHealthInput {
            collectors_status: &edac_unavailable,
            has_acpi_hest: true,
            ..HardwareHealthInput::default()
        });
        assert_eq!(ff_unavail.ecc, HealthState::FirmwareFirst);
        assert!(ff_unavail.summary_line.starts_with("ECC=firmware_first |"));

        // HEST present + empty collectors_status -> FirmwareFirst.
        let ff_empty = build_hardware_health(&HardwareHealthInput {
            has_acpi_hest: true,
            ..HardwareHealthInput::default()
        });
        assert_eq!(ff_empty.ecc, HealthState::FirmwareFirst);

        // 2. HEST present + sysfs EDAC Ok -> Clean (OS-native EDAC is active).
        let clean = build_hardware_health(&HardwareHealthInput {
            collectors_status: &edac_ok,
            has_acpi_hest: true,
            ..HardwareHealthInput::default()
        });
        assert_eq!(clean.ecc, HealthState::Clean);

        // 3. ECC error ALWAYS beats FirmwareFirst (via CPER/SEL event or memory-channel MCA).
        let cper_mem_ue = FaultEvent::new(
            "cper-mem-ue-1",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_MEM_UE",
            "CPER uncorrectable memory error",
        );
        let errs_event = build_hardware_health(&HardwareHealthInput {
            events: &[cper_mem_ue],
            collectors_status: &edac_unavailable,
            has_acpi_hest: true,
            ..HardwareHealthInput::default()
        });
        assert_eq!(errs_event.ecc, HealthState::Errors);

        let mca_mem = McaFaultRecord {
            vendor: "Intel".to_string(),
            bank: Some(13),
            status_hex: Some("0xfe00000000010090".to_string()),
            mcacod: Some(0x0090),
            mscod: Some(0x0001),
            uncorrected: true,
            cpu_id: Some(0),
            socket_id: Some(0),
            apic_id: Some(0),
            dimm_slot: Some("DIMM_A1".to_string()),
            pcie_bdf: None,
            domain: McaDomain::MemoryChannel,
            source: "rasdaemon_db".to_string(),
            raw_excerpt: "MCE memory channel error".to_string(),
        };
        let errs_mca = build_hardware_health(&HardwareHealthInput {
            mca_faults: &[mca_mem],
            collectors_status: &edac_unavailable,
            has_acpi_hest: true,
            ..HardwareHealthInput::default()
        });
        assert_eq!(errs_mca.ecc, HealthState::Errors);

        // 4. HEST absent + sysfs EDAC absent -> Unavailable.
        let unavail = build_hardware_health(&HardwareHealthInput {
            collectors_status: &edac_unavailable,
            has_acpi_hest: false,
            ..HardwareHealthInput::default()
        });
        assert_eq!(unavail.ecc, HealthState::Unavailable);
    }

    #[test]
    fn v091_out_of_boot_window_bmc_sel_helper_and_filtering() {
        let mut stale_psu = FaultEvent::new(
            "ipmi-sel-0001",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_SEL_PSU_FAILURE",
            "Power Supply Failure detected",
        );
        stale_psu.aligned_ts_s = Some(1_000_000);

        let window = Some((Some(1_010_000), Some(1_020_000)));
        // Helper bounds & safety checks:
        assert!(is_out_of_boot_window_bmc_sel(
            &stale_psu,
            window,
            Some(true)
        ));
        assert!(!is_out_of_boot_window_bmc_sel(
            &stale_psu,
            window,
            Some(false)
        ));
        assert!(!is_out_of_boot_window_bmc_sel(&stale_psu, window, None));
        assert!(!is_out_of_boot_window_bmc_sel(&stale_psu, None, Some(true)));
        assert!(!is_out_of_boot_window_bmc_sel(
            &stale_psu,
            Some((Some(1_020_000), Some(1_010_000))),
            Some(true)
        ));
        // Exact margin boundaries [start - 300, end + 300] are inclusive; +/-301 excluded.
        let mut at_lower = stale_psu.clone();
        at_lower.aligned_ts_s = Some(1_010_000 - BMC_SEL_BOOT_WINDOW_MARGIN_S);
        assert!(!is_out_of_boot_window_bmc_sel(
            &at_lower,
            window,
            Some(true)
        ));
        at_lower.aligned_ts_s = Some(1_010_000 - BMC_SEL_BOOT_WINDOW_MARGIN_S - 1);
        assert!(is_out_of_boot_window_bmc_sel(&at_lower, window, Some(true)));
        let mut at_upper = stale_psu.clone();
        at_upper.aligned_ts_s = Some(1_020_000 + BMC_SEL_BOOT_WINDOW_MARGIN_S);
        assert!(!is_out_of_boot_window_bmc_sel(
            &at_upper,
            window,
            Some(true)
        ));
        at_upper.aligned_ts_s = Some(1_020_000 + BMC_SEL_BOOT_WINDOW_MARGIN_S + 1);
        assert!(is_out_of_boot_window_bmc_sel(&at_upper, window, Some(true)));
        // One-sided end-only bound skips lower check and enforces upper bound only.
        assert!(!is_out_of_boot_window_bmc_sel(
            &stale_psu,
            Some((None, Some(1_020_000))),
            Some(true)
        ));
        assert!(is_out_of_boot_window_bmc_sel(
            &at_upper,
            Some((None, Some(1_020_000))),
            Some(true)
        ));
        // Explicit out_of_boot_window tag works even without clock/window args.
        let mut tagged = stale_psu.clone();
        tagged.aligned_ts_s = None;
        tagged.details = json!({"out_of_boot_window": true});
        assert!(is_out_of_boot_window_bmc_sel(&tagged, None, None));
        // Non-BmcIpmi events are never filtered by this helper.
        let mut non_bmc = FaultEvent::new(
            "cper-1",
            Subsystem::AcpiCper,
            Severity::Fatal,
            "CPER_MEM_UE",
            "Fatal memory UE",
        );
        non_bmc.aligned_ts_s = Some(1_000_000);
        non_bmc.details = json!({"out_of_boot_window": true});
        assert!(!is_out_of_boot_window_bmc_sel(&non_bmc, window, Some(true)));

        // Build 30 stale out-of-window SEL events (incl. 4 PSU failures + deasserted temp) + graceful shutdown.
        let mut events_stale: Vec<FaultEvent> = Vec::with_capacity(31);
        for i in 0..4u16 {
            let mut ev = FaultEvent::new(
                format!("ipmi-sel-{:04x}", i + 1),
                Subsystem::BmcIpmi,
                Severity::Fatal,
                "IPMI_SEL_PSU_FAILURE",
                "Power Supply Failure detected",
            );
            ev.aligned_ts_s = Some(1_000_000 + i64::from(i) * 10);
            events_stale.push(ev);
        }
        let mut deassert_temp = FaultEvent::new(
            "ipmi-sel-0005",
            Subsystem::BmcIpmi,
            Severity::Info,
            "IPMI_SEL_TEMP_UC",
            "Temperature sensor 0x05 Upper Critical going high (deasserted)",
        );
        deassert_temp.aligned_ts_s = Some(1_000_050);
        deassert_temp.details = json!({"sensor_num": 5, "is_deassert": true});
        events_stale.push(deassert_temp);
        for i in 5..30u16 {
            let mut ev = FaultEvent::new(
                format!("ipmi-sel-{:04x}", i + 1),
                Subsystem::BmcIpmi,
                Severity::Warning,
                "IPMI_SEL_SENSOR",
                "Historical sensor event",
            );
            ev.aligned_ts_s = Some(1_000_100 + i64::from(i));
            events_stale.push(ev);
        }
        let mut wtmp = FaultEvent::new(
            "wtmp-graceful-shutdown",
            Subsystem::OsShutdown,
            Severity::Info,
            "OS_GRACEFUL_SHUTDOWN",
            "Graceful shutdown recorded in wtmp",
        );
        wtmp.aligned_ts_s = Some(1_020_000);
        events_stale.push(wtmp.clone());

        let out_stale = classify_incident_with_boot_window(
            &ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: &events_stale,
                blackbox_frames: &[],
                prev_boot_id: Some("boot-prev"),
                current_boot_id: "boot-curr",
                boot_changed: true,
            },
            None,
            false,
            window,
            Some(true),
        );
        assert_eq!(out_stale.verdict.priority, VerdictPriority::P0);
        assert_eq!(out_stale.verdict.category, RebootCategory::GracefulShutdown);
        assert!(out_stale.verdict.secondary_evidence_ids.is_empty());
        assert!(
            !out_stale
                .verdict
                .conflicts
                .iter()
                .any(|c| c.contains("P1 (psu_failure)")),
            "stale PSU SEL must not emit P1 conflict: {:?}",
            out_stale.verdict.conflicts
        );
        assert!(out_stale
            .verdict
            .conflicts
            .iter()
            .any(|c| c.contains("30 out-of-boot-window bmc_sel event(s) excluded")));

        let health_stale = build_hardware_health_with_window(
            &HardwareHealthInput {
                events: &events_stale,
                ..HardwareHealthInput::default()
            },
            window,
            Some(true),
        );
        assert_ne!(health_stale.psu, HealthState::Degraded);

        // In-window asserted PSU failure alongside wtmp-graceful-shutdown STILL triggers P1 conflict & Degraded PSU.
        let mut in_window_psu = FaultEvent::new(
            "ipmi-sel-00ff",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_SEL_PSU_FAILURE",
            "Power Supply Failure detected",
        );
        in_window_psu.aligned_ts_s = Some(1_015_000);
        let events_in_win = vec![in_window_psu, wtmp];
        let out_in_win = classify_incident_with_boot_window(
            &ClassificationInput {
                kind: IncidentKind::BootCollect,
                events: &events_in_win,
                blackbox_frames: &[],
                prev_boot_id: Some("boot-prev"),
                current_boot_id: "boot-curr",
                boot_changed: true,
            },
            None,
            false,
            window,
            Some(true),
        );
        assert_eq!(out_in_win.verdict.priority, VerdictPriority::P0);
        assert_eq!(
            out_in_win.verdict.category,
            RebootCategory::GracefulShutdown
        );
        assert!(out_in_win
            .verdict
            .conflicts
            .iter()
            .any(|c| c.contains("P1 (psu_failure)") && c.contains("ipmi-sel-00ff")));
        assert!(out_in_win
            .verdict
            .secondary_evidence_ids
            .contains(&"ipmi-sel-00ff".to_string()));
        let health_in_win = build_hardware_health_with_window(
            &HardwareHealthInput {
                events: &events_in_win,
                ..HardwareHealthInput::default()
            },
            window,
            Some(true),
        );
        assert_eq!(health_in_win.psu, HealthState::Degraded);
    }
}

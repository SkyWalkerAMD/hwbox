//! Bounded read-only cross-boot incident history pattern aggregation.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use hwbox_os::read_regular_file_bounded;
use hwbox_proto::fault::{CorrelationKey, Severity, Subsystem};
use hwbox_proto::report::{
    HistoryPattern, IncidentReport, LoadWaveform, McaDomain, RebootCategory,
};

use crate::store::validate_incident_id;

pub const MAX_HISTORY_INCIDENTS: usize = 10;
pub const MAX_HISTORY_REPORT_BYTES: u64 = 256 * 1024;

fn crash_boot_key(rep: &IncidentReport) -> &str {
    rep.prev_boot_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| rep.boot_id.trim())
}

fn read_bounded_report(report_path: &Path) -> Option<IncidentReport> {
    let buf = read_regular_file_bounded(report_path, MAX_HISTORY_REPORT_BYTES as usize)?;
    serde_json::from_slice::<IncidentReport>(&buf).ok()
}

fn collect_incident_targets(rep: &IncidentReport) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut peripheral = BTreeSet::new();
    let mut cpu = BTreeSet::new();

    for m in &rep.mca_faults {
        if let Some(slot) = m
            .dimm_slot
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            peripheral.insert(format!("dimm:{slot}"));
        }
        if let Some(bdf) = m
            .pcie_bdf
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            peripheral.insert(format!("pcie:{}", bdf.to_ascii_lowercase()));
        }
        if matches!(
            m.domain,
            McaDomain::CoreCacheInterconnect | McaDomain::Unknown
        ) {
            if let Some(core_or_apic) = m.cpu_id.or(m.apic_id) {
                let socket = m.socket_id.unwrap_or(0);
                cpu.insert(format!("cpu:socket{socket}/core{core_or_apic}"));
            }
        }
    }

    let mut fault_event_ids: HashSet<&str> = HashSet::new();
    for ev in &rep.events {
        if ev.severity == Severity::Info {
            continue;
        }
        fault_event_ids.insert(ev.event_id.as_str());

        for key in &ev.correlation_keys {
            match key {
                CorrelationKey::DimmLocator(slot) => {
                    let s = slot.trim();
                    if !s.is_empty() {
                        peripheral.insert(format!("dimm:{s}"));
                    }
                }
                CorrelationKey::PcieBdf(bdf) => {
                    let b = bdf.trim();
                    if !b.is_empty() {
                        peripheral.insert(format!("pcie:{}", b.to_ascii_lowercase()));
                    }
                }
                _ => {}
            }
        }

        if let Some(slot) = ev
            .details
            .get("dimm_locator")
            .or_else(|| ev.details.get("dimm_slot"))
            .and_then(|v| v.as_str())
            .or_else(|| {
                ev.details
                    .get("smbios_dimm")
                    .and_then(|d| d.get("device_locator"))
                    .and_then(|v| v.as_str())
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            peripheral.insert(format!("dimm:{slot}"));
        }

        if let Some(bdf) = ev
            .details
            .get("pcie_bdf")
            .or_else(|| ev.details.get("bdf"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            peripheral.insert(format!("pcie:{}", bdf.to_ascii_lowercase()));
        }

        if ev.subsystem == Subsystem::StorageNvme {
            if let Some(dev) = ev
                .details
                .get("device")
                .or_else(|| ev.details.get("controller"))
                .or_else(|| ev.details.get("nvme_dev"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                peripheral.insert(format!("nvme:{dev}"));
            }
        }
    }

    for corr in &rep.correlations {
        let include = rep.events.is_empty()
            || corr
                .event_ids
                .iter()
                .any(|id| fault_event_ids.contains(id.as_str()));
        if !include {
            continue;
        }
        match &corr.key {
            CorrelationKey::DimmLocator(slot) => {
                let s = slot.trim();
                if !s.is_empty() {
                    peripheral.insert(format!("dimm:{s}"));
                }
            }
            CorrelationKey::PcieBdf(bdf) => {
                let b = bdf.trim();
                if !b.is_empty() {
                    peripheral.insert(format!("pcie:{}", b.to_ascii_lowercase()));
                }
            }
            _ => {}
        }
    }

    (peripheral, cpu)
}

fn collect_software_modules(rep: &IncidentReport) -> BTreeSet<String> {
    let mut mods = BTreeSet::new();
    for sw in &rep.software_faults {
        if let Some(m) = sw
            .culprit_module
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            mods.insert(m.to_string());
        }
    }
    mods
}

fn pick_highest_count(
    counts: &BTreeMap<String, u32>,
    preferred_set: &BTreeSet<String>,
) -> Option<String> {
    counts
        .iter()
        .filter(|(_, &cnt)| cnt >= 2)
        .max_by(|(ka, ca), (kb, cb)| {
            ca.cmp(cb)
                .then_with(|| {
                    preferred_set
                        .contains(*ka)
                        .cmp(&preferred_set.contains(*kb))
                })
                .then_with(|| kb.cmp(ka))
        })
        .map(|(k, _)| k.clone())
}

/// Read-only scan of up to [`MAX_HISTORY_INCIDENTS`] (10) recent stored incidents under
/// `<state_dir>/incidents`, deduplicating by crash boot key and aggregating recurrence, load
/// waveform, pinned hardware targets, multi-core OC patterns, and recurring kernel modules.
pub fn scan_history_pattern(state_dir: &Path, current_snapshot: &IncidentReport) -> HistoryPattern {
    let incidents_root = state_dir.join("incidents");
    let mut candidate_ids: Vec<String> = Vec::new();

    if let Ok(entries) = fs::read_dir(&incidents_root) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name == current_snapshot.incident_id || validate_incident_id(&name).is_err() {
                continue;
            }
            candidate_ids.push(name);
        }
    }

    // Sort newest-first (incident IDs are lexicographically chronological).
    candidate_ids.sort();
    candidate_ids.reverse();

    let current_boot_key = crash_boot_key(current_snapshot).to_string();
    let mut seen_boot_keys: HashSet<String> = HashSet::new();
    if !current_boot_key.is_empty() {
        seen_boot_keys.insert(current_boot_key);
    }

    let mut historical: Vec<IncidentReport> = Vec::new();
    let mut inspected = 0usize;

    for id in candidate_ids {
        if inspected >= MAX_HISTORY_INCIDENTS {
            break;
        }
        let report_path = incidents_root.join(&id).join("report.json");
        if fs::symlink_metadata(&report_path).is_err() {
            continue;
        }
        inspected += 1;

        let Some(rep) = read_bounded_report(&report_path) else {
            continue;
        };
        let key = crash_boot_key(&rep);
        if key.is_empty() || !seen_boot_keys.insert(key.to_string()) {
            continue;
        }
        historical.push(rep);
    }

    let examined_incidents = historical.len() as u32;
    let mut all_incidents: Vec<&IncidentReport> = Vec::with_capacity(1 + historical.len());
    all_incidents.push(current_snapshot);
    all_incidents.extend(historical.iter());

    let mut same_category_count = 0u32;
    let mut high_load_crash_count = 0u32;
    let mut low_load_crash_count = 0u32;

    let mut peripheral_counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut cpu_counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut distinct_cpu_targets: BTreeSet<String> = BTreeSet::new();
    let mut core_mca_boots = 0u32;
    let mut sw_module_counts: BTreeMap<String, u32> = BTreeMap::new();

    let mut has_silent_hard_reset = false;
    let mut has_core_mce_or_sync_flood = false;

    let (curr_periph, curr_cpu) = collect_incident_targets(current_snapshot);
    let curr_modules = collect_software_modules(current_snapshot);

    for rep in &all_incidents {
        if rep.verdict.category == current_snapshot.verdict.category {
            same_category_count += 1;
        }

        if rep.verdict.category != RebootCategory::GracefulShutdown {
            match rep
                .blackbox_tail_summary
                .as_ref()
                .and_then(|b| b.load_waveform)
            {
                Some(LoadWaveform::SteadyHighLoad | LoadWaveform::TransientLoadDrop) => {
                    high_load_crash_count += 1;
                }
                Some(LoadWaveform::LowLoad) => {
                    low_load_crash_count += 1;
                }
                _ => {}
            }
        }

        if rep.verdict.category == RebootCategory::SilentHardReset {
            has_silent_hard_reset = true;
        }
        if matches!(
            rep.verdict.category,
            RebootCategory::HwMceFatal | RebootCategory::SyncFlood
        ) || rep
            .mca_faults
            .iter()
            .any(|m| m.domain == McaDomain::CoreCacheInterconnect)
        {
            has_core_mce_or_sync_flood = true;
        }

        let (periph_targets, cpu_targets) = collect_incident_targets(rep);
        for target in periph_targets {
            *peripheral_counts.entry(target).or_insert(0) += 1;
        }
        if !cpu_targets.is_empty() {
            core_mca_boots += 1;
        }
        for target in cpu_targets {
            distinct_cpu_targets.insert(target.clone());
            *cpu_counts.entry(target).or_insert(0) += 1;
        }

        for module in collect_software_modules(rep) {
            *sw_module_counts.entry(module).or_insert(0) += 1;
        }
    }

    let pinned_hardware_target =
        pick_highest_count(&peripheral_counts, &curr_periph).or_else(|| {
            if distinct_cpu_targets.len() == 1 {
                pick_highest_count(&cpu_counts, &curr_cpu)
            } else {
                None
            }
        });

    let random_core_or_mixed_oc_pattern = examined_incidents >= 1
        && ((core_mca_boots >= 2 && distinct_cpu_targets.len() >= 2)
            || (high_load_crash_count >= 2 && has_silent_hard_reset && has_core_mce_or_sync_flood));

    let recurring_software_module = pick_highest_count(&sw_module_counts, &curr_modules);

    let summary = if examined_incidents == 0 {
        "no prior distinct boot history (current boot only)".to_string()
    } else {
        let mut parts = vec![
            format!("{examined_incidents} prior boot(s)"),
            format!("same_category={same_category_count}"),
            format!("high_load={high_load_crash_count}"),
            format!("low_load={low_load_crash_count}"),
        ];
        if let Some(ref target) = pinned_hardware_target {
            parts.push(format!("pinned={target}"));
        }
        if random_core_or_mixed_oc_pattern {
            parts.push("random_core_or_mixed_oc=true".to_string());
        }
        if let Some(ref module) = recurring_software_module {
            parts.push(format!("recurring_module={module}"));
        }
        parts.join("; ")
    };

    HistoryPattern {
        examined_incidents,
        same_category_count,
        high_load_crash_count,
        low_load_crash_count,
        pinned_hardware_target,
        random_core_or_mixed_oc_pattern,
        recurring_software_module,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_proto::fault::FaultEvent;
    use hwbox_proto::report::{
        BlackboxTailSummary, BmcClockInfo, Confidence, HostSummary, IncidentKind, McaFaultRecord,
        SoftwareFaultKind, SoftwareFaultRecord, Verdict, VerdictPriority, REPORT_SCHEMA_VERSION,
    };
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static HIST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state_dir(tag: &str) -> PathBuf {
        let id = HIST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-history-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("incidents")).expect("create incidents dir");
        dir
    }

    fn base_report(
        incident_id: &str,
        boot_id: &str,
        prev_boot_id: Option<&str>,
        category: RebootCategory,
        waveform: Option<LoadWaveform>,
    ) -> IncidentReport {
        IncidentReport {
            schema_version: REPORT_SCHEMA_VERSION,
            incident_id: incident_id.to_string(),
            kind: IncidentKind::BootCollect,
            created_at_s: 1_700_000_000,
            boot_id: boot_id.to_string(),
            prev_boot_id: prev_boot_id.map(str::to_string),
            host: HostSummary {
                hostname: "node-sim-01".to_string(),
                kernel: "6.8.0-sim".to_string(),
                arch: "x86_64".to_string(),
                lockdown: "none".to_string(),
                secure_boot: Some(false),
            },
            verdict: Verdict {
                priority: VerdictPriority::P2,
                category,
                confidence: Confidence::High,
                summary: "synthetic".to_string(),
                primary_evidence_ids: Vec::new(),
                secondary_evidence_ids: Vec::new(),
                conflicts: Vec::new(),
                recovered_via: None,
            },
            bmc_clock: BmcClockInfo::default(),
            silent_reset_summary: None,
            blackbox_tail_summary: waveform.map(|wf| BlackboxTailSummary {
                load_waveform: Some(wf),
                ..BlackboxTailSummary::default()
            }),
            same_boot_force: false,
            boot_continuity: None,
            raw_snapshots: Vec::new(),
            baseline_snapshot: None,
            correlations: Vec::new(),
            timeline: Vec::new(),
            events: Vec::new(),
            collectors_status: Vec::new(),
            attribution: None,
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

    fn write_incident(state_dir: &Path, report: &IncidentReport) {
        let dir = state_dir.join("incidents").join(&report.incident_id);
        fs::create_dir_all(&dir).expect("mkdir incident");
        let bytes = serde_json::to_vec_pretty(report).expect("serialize");
        fs::write(dir.join("report.json"), bytes).expect("write report");
    }

    fn make_mca_core(socket: u8, core: u32) -> McaFaultRecord {
        McaFaultRecord {
            vendor: "amd".to_string(),
            bank: Some(1),
            status_hex: Some("be00000000800400".to_string()),
            mcacod: Some(0x0400),
            mscod: Some(0x0080),
            uncorrected: true,
            cpu_id: Some(core),
            socket_id: Some(socket),
            apic_id: None,
            dimm_slot: None,
            pcie_bdf: None,
            domain: McaDomain::CoreCacheInterconnect,
            source: "mcelog".to_string(),
            raw_excerpt: "mce error".to_string(),
        }
    }

    #[test]
    fn enforces_ten_incident_cap_256k_cap_and_corrupt_skip() {
        let dir = temp_state_dir("caps");
        // Write 13 older valid distinct boots (seq 0001..0013)
        for i in 1u32..=13 {
            let id = format!("20261205T0000{i:02}Z-0000-boot{i:02}");
            let rep = base_report(
                &id,
                &format!("boot-{i:02}"),
                Some(&format!("crash-{i:02}")),
                RebootCategory::SilentHardReset,
                Some(LoadWaveform::SteadyHighLoad),
            );
            write_incident(&dir, &rep);
        }
        // Add 1 corrupt report and 1 oversized (>256 KiB) report as the two newest historical entries
        let corrupt_dir = dir.join("incidents/20261205T000050Z-0000-corrupt");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("report.json"), b"{invalid json").unwrap();

        let big_dir = dir.join("incidents/20261205T000051Z-0000-oversize");
        fs::create_dir_all(&big_dir).unwrap();
        fs::write(
            big_dir.join("report.json"),
            vec![b' '; (MAX_HISTORY_REPORT_BYTES as usize) + 1024],
        )
        .unwrap();

        let current = base_report(
            "20261205T000099Z-0000-curr",
            "boot-99",
            Some("crash-99"),
            RebootCategory::SilentHardReset,
            Some(LoadWaveform::SteadyHighLoad),
        );

        let pat = scan_history_pattern(&dir, &current);
        // 10 inspected files total: 2 skipped (oversize + corrupt) + 8 valid distinct boots!
        assert_eq!(pat.examined_incidents, 8);
        assert_eq!(pat.same_category_count, 9);
        assert_eq!(pat.high_load_crash_count, 9);
        assert_eq!(pat.low_load_crash_count, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deduplicates_same_boot_force_collects() {
        let dir = temp_state_dir("force-dedup");
        // Two historical incidents from the SAME crash boot as current (should be ignored!)
        for seq in 0..2 {
            let mut rep = base_report(
                &format!("20261205T01000{seq}Z-000{seq}-same"),
                "boot-curr",
                Some("crash-current"),
                RebootCategory::MemoryEccUe,
                Some(LoadWaveform::LowLoad),
            );
            let mut ev = FaultEvent::new(
                "edac-ue",
                Subsystem::MemoryEdac,
                Severity::Fatal,
                "EDAC_UE",
                "UE on DIMM_A1",
            );
            ev.correlation_keys
                .push(CorrelationKey::DimmLocator("DIMM_A1".to_string()));
            rep.events.push(ev);
            write_incident(&dir, &rep);
        }

        // Two historical incidents from ONE distinct prior boot (should count ONLY once!)
        for seq in 0..2 {
            let rep = base_report(
                &format!("20261205T00000{seq}Z-000{seq}-old"),
                "boot-old",
                Some("crash-old-1"),
                RebootCategory::MemoryEccUe,
                Some(LoadWaveform::LowLoad),
            );
            write_incident(&dir, &rep);
        }

        let mut current = base_report(
            "20261205T020000Z-0000-curr",
            "boot-curr",
            Some("crash-current"),
            RebootCategory::MemoryEccUe,
            Some(LoadWaveform::LowLoad),
        );
        let mut ev = FaultEvent::new(
            "edac-ue-curr",
            Subsystem::MemoryEdac,
            Severity::Fatal,
            "EDAC_UE",
            "UE on DIMM_A1",
        );
        ev.correlation_keys
            .push(CorrelationKey::DimmLocator("DIMM_A1".to_string()));
        current.events.push(ev);

        let pat = scan_history_pattern(&dir, &current);
        assert_eq!(pat.examined_incidents, 1);
        assert_eq!(pat.same_category_count, 2);
        assert_eq!(pat.low_load_crash_count, 2);
        // DIMM_A1 only appeared in crash-current (deduped), NOT in crash-old-1 -> not pinned
        assert_eq!(pat.pinned_hardware_target, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn distinguishes_pinned_dimm_vs_multi_core_oc_and_recurring_software_module() {
        // Case 1: Pinned DIMM across 2 distinct boots
        let dir1 = temp_state_dir("pinned-dimm");
        let mut prev_dimm = base_report(
            "20261205T010000Z-0000-b1",
            "boot-1",
            Some("crash-1"),
            RebootCategory::MemoryEccUe,
            Some(LoadWaveform::LowLoad),
        );
        let mut ev1 = FaultEvent::new(
            "edac-1",
            Subsystem::MemoryEdac,
            Severity::Fatal,
            "EDAC_UE",
            "UE",
        );
        ev1.details = json!({"dimm_locator": "DIMM_B2"});
        prev_dimm.events.push(ev1);
        write_incident(&dir1, &prev_dimm);

        let mut curr_dimm = base_report(
            "20261205T020000Z-0000-b2",
            "boot-2",
            Some("crash-2"),
            RebootCategory::MemoryEccUe,
            Some(LoadWaveform::LowLoad),
        );
        let mut ev2 = FaultEvent::new(
            "edac-2",
            Subsystem::MemoryEdac,
            Severity::Fatal,
            "EDAC_UE",
            "UE",
        );
        ev2.correlation_keys
            .push(CorrelationKey::DimmLocator("DIMM_B2".to_string()));
        curr_dimm.events.push(ev2);

        let pat1 = scan_history_pattern(&dir1, &curr_dimm);
        assert_eq!(pat1.pinned_hardware_target.as_deref(), Some("dimm:DIMM_B2"));
        assert!(!pat1.random_core_or_mixed_oc_pattern);

        // Case 2: Multi-core random OC errors across 2 distinct boots (core 2 and core 14)
        let dir2 = temp_state_dir("multi-core-oc");
        let mut prev_oc = base_report(
            "20261205T010000Z-0000-oc1",
            "boot-oc1",
            Some("crash-oc1"),
            RebootCategory::HwMceFatal,
            Some(LoadWaveform::SteadyHighLoad),
        );
        prev_oc.mca_faults.push(make_mca_core(0, 2));
        write_incident(&dir2, &prev_oc);

        let mut curr_oc = base_report(
            "20261205T020000Z-0000-oc2",
            "boot-oc2",
            Some("crash-oc2"),
            RebootCategory::HwMceFatal,
            Some(LoadWaveform::TransientLoadDrop),
        );
        curr_oc.mca_faults.push(make_mca_core(0, 14));

        let pat2 = scan_history_pattern(&dir2, &curr_oc);
        assert_eq!(pat2.pinned_hardware_target, None);
        assert!(pat2.random_core_or_mixed_oc_pattern);
        assert_eq!(pat2.high_load_crash_count, 2);

        // Case 3: Single CPU core pinned across 2 boots (100% same core -> pinned, not random OC)
        let dir3 = temp_state_dir("pinned-core");
        let mut prev_core = base_report(
            "20261205T010000Z-0000-c1",
            "boot-c1",
            Some("crash-c1"),
            RebootCategory::HwMceFatal,
            Some(LoadWaveform::LowLoad),
        );
        prev_core.mca_faults.push(make_mca_core(0, 5));
        write_incident(&dir3, &prev_core);

        let mut curr_core = base_report(
            "20261205T020000Z-0000-c2",
            "boot-c2",
            Some("crash-c2"),
            RebootCategory::HwMceFatal,
            Some(LoadWaveform::LowLoad),
        );
        curr_core.mca_faults.push(make_mca_core(0, 5));

        let pat3 = scan_history_pattern(&dir3, &curr_core);
        assert_eq!(
            pat3.pinned_hardware_target.as_deref(),
            Some("cpu:socket0/core5")
        );
        assert!(!pat3.random_core_or_mixed_oc_pattern);

        // Case 4: Alternating SilentHardReset + SyncFlood with high_load >= 2 -> mixed OC pattern
        let dir4 = temp_state_dir("mixed-oc");
        let prev_silent = base_report(
            "20261205T010000Z-0000-s1",
            "boot-s1",
            Some("crash-s1"),
            RebootCategory::SilentHardReset,
            Some(LoadWaveform::SteadyHighLoad),
        );
        write_incident(&dir4, &prev_silent);
        let curr_sync = base_report(
            "20261205T020000Z-0000-s2",
            "boot-s2",
            Some("crash-s2"),
            RebootCategory::SyncFlood,
            Some(LoadWaveform::TransientLoadDrop),
        );
        let pat4 = scan_history_pattern(&dir4, &curr_sync);
        assert!(pat4.random_core_or_mixed_oc_pattern);
        assert_eq!(pat4.high_load_crash_count, 2);

        // Case 5: Recurring software module across 2 distinct boots
        let dir5 = temp_state_dir("sw-mod");
        let mut prev_sw = base_report(
            "20261205T010000Z-0000-sw1",
            "boot-sw1",
            Some("crash-sw1"),
            RebootCategory::KernelSoftwareFault,
            None,
        );
        prev_sw.software_faults.push(SoftwareFaultRecord {
            kind: SoftwareFaultKind::HardLockup,
            culprit_module: Some("net_drv".to_string()),
            rip_symbol: Some("net_drv_poll+0x10/0x40".to_string()),
            cpu_id: Some(3),
            task_comm: None,
            source: "journald".to_string(),
            raw_excerpt: "hard lockup".to_string(),
            suspected_hw_corruption: false,
            hw_corruption_reason: None,
            cr2_hex: None,
            rsp_hex: None,
        });
        write_incident(&dir5, &prev_sw);

        let mut curr_sw = base_report(
            "20261205T020000Z-0000-sw2",
            "boot-sw2",
            Some("crash-sw2"),
            RebootCategory::KernelSoftwareFault,
            None,
        );
        curr_sw.software_faults.push(SoftwareFaultRecord {
            kind: SoftwareFaultKind::SoftLockup,
            culprit_module: Some("net_drv".to_string()),
            rip_symbol: Some("net_drv_xmit+0x18/0x50".to_string()),
            cpu_id: Some(7),
            task_comm: None,
            source: "journald".to_string(),
            raw_excerpt: "soft lockup".to_string(),
            suspected_hw_corruption: false,
            hw_corruption_reason: None,
            cr2_hex: None,
            rsp_hex: None,
        });
        let pat5 = scan_history_pattern(&dir5, &curr_sw);
        assert_eq!(pat5.recurring_software_module.as_deref(), Some("net_drv"));

        let _ = fs::remove_dir_all(&dir1);
        let _ = fs::remove_dir_all(&dir2);
        let _ = fs::remove_dir_all(&dir3);
        let _ = fs::remove_dir_all(&dir4);
        let _ = fs::remove_dir_all(&dir5);
    }

    #[test]
    fn single_boot_broadcast_mce_and_memory_channel_mcas_do_not_trigger_random_core_oc() {
        // 1. Single-boot broadcast MCE across two CPUs with zero prior history must NOT set
        // random_core_or_mixed_oc_pattern.
        let dir_single = temp_state_dir("single-boot-broadcast");
        let mut curr = base_report(
            "20261205T030000Z-0000-bcast",
            "boot-bcast",
            Some("crash-bcast"),
            RebootCategory::HwMceFatal,
            None,
        );
        for cpu in [0u32, 4u32] {
            curr.mca_faults.push(McaFaultRecord {
                vendor: "amd".to_string(),
                bank: Some(2),
                status_hex: Some("0xbe00000000800400".to_string()),
                mcacod: Some(0x0400),
                mscod: Some(0x0080),
                uncorrected: true,
                cpu_id: Some(cpu),
                socket_id: Some(0),
                apic_id: Some(cpu),
                dimm_slot: None,
                pcie_bdf: None,
                domain: McaDomain::CoreCacheInterconnect,
                source: "mcelog".to_string(),
                raw_excerpt: format!("cpu {cpu} broadcast mce"),
            });
        }
        let pat_single = scan_history_pattern(&dir_single, &curr);
        assert_eq!(pat_single.examined_incidents, 0);
        assert!(
            !pat_single.random_core_or_mixed_oc_pattern,
            "0 prior boots must never set random_core_or_mixed_oc_pattern"
        );

        // 2. Recurring MemoryChannel MCAs reported by different CPUs across boots must pin the
        // DIMM target and must NOT falsely trigger random_core_or_mixed_oc_pattern.
        let dir_mem = temp_state_dir("mem-channel-cpus");
        for (idx, cpu) in [(1usize, 1u32), (2usize, 7u32)] {
            let mut prev = base_report(
                &format!("20261205T0{idx}0000Z-0000-mem{idx}"),
                &format!("boot-mem-{idx}"),
                Some(&format!("crash-mem-{idx}")),
                RebootCategory::MemoryEccUe,
                Some(LoadWaveform::LowLoad),
            );
            prev.mca_faults.push(McaFaultRecord {
                vendor: "intel".to_string(),
                bank: Some(13),
                status_hex: Some("0xb200000000010090".to_string()),
                mcacod: Some(0x0090),
                mscod: Some(0x0001),
                uncorrected: true,
                cpu_id: Some(cpu),
                socket_id: Some(0),
                apic_id: Some(cpu),
                dimm_slot: Some("DIMM_B1".to_string()),
                pcie_bdf: None,
                domain: McaDomain::MemoryChannel,
                source: "mcelog".to_string(),
                raw_excerpt: "DIMM_B1 memory channel UE".to_string(),
            });
            write_incident(&dir_mem, &prev);
        }
        let mut curr_mem = base_report(
            "20261205T030000Z-0000-mem3",
            "boot-mem-3",
            Some("crash-mem-3"),
            RebootCategory::MemoryEccUe,
            Some(LoadWaveform::LowLoad),
        );
        curr_mem.mca_faults.push(McaFaultRecord {
            vendor: "intel".to_string(),
            bank: Some(13),
            status_hex: Some("0xb200000000010090".to_string()),
            mcacod: Some(0x0090),
            mscod: Some(0x0001),
            uncorrected: true,
            cpu_id: Some(11),
            socket_id: Some(0),
            apic_id: Some(11),
            dimm_slot: Some("DIMM_B1".to_string()),
            pcie_bdf: None,
            domain: McaDomain::MemoryChannel,
            source: "mcelog".to_string(),
            raw_excerpt: "DIMM_B1 memory channel UE".to_string(),
        });
        let pat_mem = scan_history_pattern(&dir_mem, &curr_mem);
        assert_eq!(pat_mem.examined_incidents, 2);
        assert_eq!(
            pat_mem.pinned_hardware_target.as_deref(),
            Some("dimm:DIMM_B1")
        );
        assert!(
            !pat_mem.random_core_or_mixed_oc_pattern,
            "MemoryChannel MCAs handled by different CPUs must not trigger random_core_or_mixed_oc_pattern"
        );

        let _ = fs::remove_dir_all(&dir_single);
        let _ = fs::remove_dir_all(&dir_mem);
    }

    #[cfg(unix)]
    #[test]
    fn skips_symlink_report_json() {
        let dir = temp_state_dir("symlink-skip");
        let outside = dir.join("outside.json");
        let rep = base_report(
            "20261205T010000Z-0000-sym",
            "boot-1",
            Some("crash-1"),
            RebootCategory::SilentHardReset,
            None,
        );
        fs::write(&outside, serde_json::to_vec(&rep).unwrap()).unwrap();
        let sym_dir = dir.join("incidents/20261205T010000Z-0000-sym");
        fs::create_dir_all(&sym_dir).unwrap();
        std::os::unix::fs::symlink(&outside, sym_dir.join("report.json")).unwrap();

        let current = base_report(
            "20261205T020000Z-0000-curr",
            "boot-2",
            Some("crash-2"),
            RebootCategory::SilentHardReset,
            None,
        );
        let pat = scan_history_pattern(&dir, &current);
        assert_eq!(pat.examined_incidents, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}

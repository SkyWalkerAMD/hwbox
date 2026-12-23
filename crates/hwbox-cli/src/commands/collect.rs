//! `hwbox collect` subcommand: early-boot oneshot forensic collector and P0-P4 classifier.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hwbox_decode::attribution::{assess_attribution, AttributionInput};
use hwbox_decode::chipset_reset::{
    amd_chipset_reset_to_fault_events_with_raw, decode_amd_fch_s5_reset_status,
    decode_intel_gen_pmcon, intel_chipset_reset_to_fault_events,
};
use hwbox_decode::classifier::{
    build_hardware_health_with_window, classify_incident_with_boot_window,
    is_out_of_boot_window_bmc_sel, ClassificationInput, HardwareHealthInput,
};
use hwbox_decode::cper::{
    cper_block_to_fault_events, parse_bert_table_header, parse_cper_status_block,
};
use hwbox_decode::cursor::DecodeError;
use hwbox_decode::edac::{EdacDimmSample, EdacMonitorState};
use hwbox_decode::ipmi::{
    calibrate_bmc_clock, decode_chassis_status, decode_device_id, decode_restart_cause,
    decode_sel_entry_response, decode_sel_info, decode_sel_record, decode_sel_time,
    ipmi_to_fault_events_with_clock_check, walk_sel_chain, SelRecord,
};
use hwbox_decode::kmsg::{extract_last_journal_timestamp_s, parse_kernel_logs};
use hwbox_decode::mca::{dedup_mca_faults, parse_mca_from_cper_events, parse_mca_from_text};
use hwbox_decode::nvme::{
    evaluate_block_ioerr_snapshot, is_filtered_virtual_or_removable_block, nvme_to_fault_events,
    parse_block_ioerr_cnt, parse_nvme_error_log, parse_nvme_identify_elpe, parse_nvme_smart_log,
    BlockDeviceSample,
};
use hwbox_decode::oc_posture::{evaluate_oc_posture, OcPostureInput};
use hwbox_decode::pcie_aer::{
    parse_aer_kv_text, PcieAerCounters, PcieAerMonitorState, PcieDeviceSample,
};
use hwbox_decode::pstore::{
    decode_pstore_file, decompress_pstore_zlib, pstore_to_fault_events,
    MAX_PSTORE_DECOMPRESSED_BYTES,
};
use hwbox_decode::smbios::{parse_smbios_dmi, summarize_dimm_speeds, SmbiosDimm, SmbiosTable};
use hwbox_decode::software_fault::{
    parse_software_faults, parse_userspace_crashes_multi, software_faults_to_events,
};
use hwbox_decode::timeline::{build_correlations, build_timeline};
use hwbox_decode::watchdog::{parse_bootstatus_str, watchdog_to_fault_events};
use hwbox_decode::wtmp::{
    compute_boot_continuity, parse_wtmp_binary, recent_wtmp_records, wtmp_to_fault_events,
    WtmpSummary,
};
use hwbox_os::chipset_reset::{
    detect_lockdown_mode, extract_amd_s5_from_log_lines, probe_chipset_reset_with_logs_and_source,
    ChipsetPlatform, ChipsetResetStatus,
};
use hwbox_os::cmd_exec::os_error_to_collector_health;
use hwbox_os::ipmi_ioctl::{LinuxIpmiDevice, IPMI_SESSION_DEADLINE_MS};
use hwbox_os::kmsg_reader::read_boot_kmsg_head;
use hwbox_os::nvme_ioctl::LinuxNvmeDevice;
use hwbox_os::pstore_kdump::{
    probe_block_devices, probe_host_power_freq_baseline, probe_hwmon_snapshot,
    probe_kdump_entries_with_mtime, probe_kernel_cmdline, probe_thermal_throttle,
    probe_watchdog_bootstatus, read_current_boot_kernel_journal_head, read_mcelog_tail,
    read_previous_journald_kernel_err, read_previous_journald_kernel_logs,
    read_previous_journald_last_line, read_previous_journald_logs,
    read_previous_journald_pid1_logs, read_previous_journald_tail, read_wtmp_bytes, salvage_pstore,
    truncate_utf8_bytes,
};
use hwbox_os::sysfs::{
    count_sysfs_pcie_aer_devices, has_acpi_hest, read_pcie_parent_max_link_width, RealSysfs,
};
use hwbox_os::{
    Clock, IpmiTransport, NvmeTransport, OsError, ReadOnlyIpmiCmd, SysfsAccess, SystemClock,
};
use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::diagnostics::{
    DiagnosticsOptions, MAX_COLLECTOR_TIMEOUT_MS, MAX_TOTAL_TIMEOUT_MS, MIN_COLLECTOR_TIMEOUT_MS,
    MIN_TOTAL_TIMEOUT_MS,
};
use hwbox_proto::fault::{FaultEvent, Severity, Subsystem};
use hwbox_proto::ingest::{
    boot_id_hash, IngestFrameV1, FRAME_TYPE_TELEMETRY, PRESENCE_PSU_INPUT, PRESENCE_THROTTLE,
    THROTTLE_PSU_REDUNDANCY_LOST,
};
use hwbox_proto::report::{
    BmcClockInfo, CollectorState, CollectorStatus, HostSummary, IncidentKind, IncidentReport,
    RawSnapshotEntry, SoftwareFaultRecord, REPORT_SCHEMA_VERSION,
};
use serde_json::json;

use crate::blackbox::ring::RingBuffer;
use crate::config::HwboxConfig;
use crate::forensics::{
    parse_collectors_arg, parse_since_boots, parse_since_days, parse_since_utc, parse_timeout_ms,
    parse_until_utc, run_diagnostics_with_clock, validate_time_window_bounds,
};
use crate::history::scan_history_pattern;
use crate::kdump_ownership::{lookup_kdump_owner, record_kdump_owners};
use crate::oc_baseline::lookup_boot_oc_metadata;
use crate::store::IncidentStore;
use crate::telemetry::TelemetryManager;

#[derive(Debug, Clone)]
pub enum CollectOutcome {
    SkippedAlreadyCollected {
        boot_id: String,
    },
    Saved {
        report: Box<IncidentReport>,
        path: PathBuf,
    },
}

const NEW_RAW_SNAPSHOTS_BUDGET_BYTES: usize = 512 * 1024;
const SNAPSHOT_BLACKBOX_MAX_FRAMES: usize = 600;
const SNAPSHOT_BLACKBOX_WINDOW_NS: u64 = 300 * 1_000_000_000;
const SNAPSHOT_JOURNAL_TAIL_LINES: usize = 120;
const SNAPSHOT_JOURNAL_TAIL_BYTES: usize = 64 * 1024;
const SNAPSHOT_KERNEL_ERR_LINES: usize = 100;
const SNAPSHOT_KERNEL_ERR_BYTES: usize = 64 * 1024;
const SNAPSHOT_BOOT0_HEAD_LINES: usize = 250;
const SNAPSHOT_BOOT0_HEAD_BYTES: usize = 64 * 1024;
const SNAPSHOT_WTMP_RECENT_BYTES: usize = 32 * 1024;
const SNAPSHOT_HWMON_BYTES: usize = 32 * 1024;

pub fn run(args: &[String]) -> i32 {
    let mut config_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut force = false;
    let mut no_raw_snapshots = false;
    let mut diag_opts = DiagnosticsOptions::default();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox collect [--config PATH] [--force] [--no-raw-snapshots]\n\
                 \x20                    [--history|--include-pre-install] [--since-boots <1..50>]\n\
                 \x20                    [--since-days <1..365>] [--collector-timeout <sec|Ns|Nms>]\n\
                 \x20                    [--total-timeout <sec|Ns|Nms>] [--state-dir DIR]"
            );
            return 0;
        }
        if arg == "--force" {
            force = true;
        } else if arg == "--no-raw-snapshots" {
            no_raw_snapshots = true;
        } else if arg == "--history" || arg == "--include-pre-install" {
            diag_opts.history_included = true;
        } else if let Some(val) = arg.strip_prefix("--since-boots=") {
            match parse_since_boots(val) {
                Ok(v) => diag_opts.since_boots = v,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if arg == "--since-boots" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --since-boots requires <1..50>");
                return 1;
            };
            match parse_since_boots(val) {
                Ok(v) => diag_opts.since_boots = v,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--since-days=") {
            match parse_since_days(val) {
                Ok(v) => diag_opts.since_days = v,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if arg == "--since-days" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --since-days requires <1..365>");
                return 1;
            };
            match parse_since_days(val) {
                Ok(v) => diag_opts.since_days = v,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--since-utc=") {
            match parse_since_utc(val) {
                Ok(v) => diag_opts.since_utc_s = Some(v),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if arg == "--since-utc" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --since-utc requires an RFC3339 UTC timestamp");
                return 1;
            };
            match parse_since_utc(val) {
                Ok(v) => diag_opts.since_utc_s = Some(v),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--until-utc=") {
            match parse_until_utc(val) {
                Ok(v) => diag_opts.until_utc_s = Some(v),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if arg == "--until-utc" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --until-utc requires an RFC3339 UTC timestamp");
                return 1;
            };
            match parse_until_utc(val) {
                Ok(v) => diag_opts.until_utc_s = Some(v),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--collectors=") {
            match parse_collectors_arg(val) {
                Ok(v) => diag_opts.collector_filter = Some(v),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if arg == "--collectors" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --collectors requires a comma-separated list");
                return 1;
            };
            match parse_collectors_arg(val) {
                Ok(v) => diag_opts.collector_filter = Some(v),
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--collector-timeout=") {
            match parse_timeout_ms(
                val,
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout",
            ) {
                Ok(v) => diag_opts.collector_timeout_ms = v,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if arg == "--collector-timeout" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --collector-timeout requires <sec|Ns|Nms>");
                return 1;
            };
            match parse_timeout_ms(
                val,
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout",
            ) {
                Ok(v) => diag_opts.collector_timeout_ms = v,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--total-timeout=") {
            match parse_timeout_ms(
                val,
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout",
            ) {
                Ok(v) => diag_opts.total_timeout_ms = v,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if arg == "--total-timeout" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --total-timeout requires <sec|Ns|Nms>");
                return 1;
            };
            match parse_timeout_ms(
                val,
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout",
            ) {
                Ok(v) => diag_opts.total_timeout_ms = v,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 1;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--config=") {
            config_path = Some(PathBuf::from(val));
        } else if arg == "--config" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --config requires <PATH>");
                return 1;
            };
            config_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            state_dir = Some(PathBuf::from(val));
        } else if arg == "--state-dir" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("error: --state-dir requires <DIR>");
                return 1;
            };
            state_dir = Some(PathBuf::from(val));
        } else {
            eprintln!("error: unknown argument '{arg}' for collect");
            return 1;
        }
        i += 1;
    }

    if let Err(msg) = validate_time_window_bounds(diag_opts.since_utc_s, diag_opts.until_utc_s) {
        eprintln!("error: {msg}");
        return 1;
    }

    let mut cfg = match HwboxConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to load config: {e}");
            return 1;
        }
    };
    if let Some(dir) = state_dir {
        cfg.state_dir = dir;
    }

    let sysfs = RealSysfs::from_env();
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    match run_collect_with_diagnostics(&cfg, &sysfs, clock, force, no_raw_snapshots, &diag_opts) {
        Ok(CollectOutcome::SkippedAlreadyCollected { boot_id }) => {
            println!(
                "hwbox collect: boot_id {boot_id} already collected; skipping (hint: run 'hwbox triage' to inspect or '--force' to re-collect)"
            );
            0
        }
        Ok(CollectOutcome::Saved { report, path }) => {
            println!(
                "hwbox collect: saved {} [{} {}] events={} path={}",
                report.incident_id,
                report.verdict.priority.as_str(),
                report.verdict.category.as_str(),
                report.events.len(),
                path.display()
            );
            0
        }
        Err(e) => {
            eprintln!("error: collect failed: {e}");
            1
        }
    }
}

/// Core testable collector executing all forensic pipelines against `sysfs` and `clock`.
pub fn run_collect_with(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    force: bool,
) -> Result<CollectOutcome, String> {
    run_collect_with_options(cfg, sysfs, clock, force, false)
}

/// Core testable collector with explicit control over raw snapshot capture (`--no-raw-snapshots`).
pub fn run_collect_with_options(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    force: bool,
    no_raw_snapshots: bool,
) -> Result<CollectOutcome, String> {
    run_collect_with_diagnostics(
        cfg,
        sysfs,
        clock,
        force,
        no_raw_snapshots,
        &DiagnosticsOptions::default(),
    )
}

/// Core testable collector with explicit raw snapshot and v0.7.0 diagnostic history/timeout options.
pub fn run_collect_with_diagnostics(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    clock: Arc<dyn Clock>,
    force: bool,
    no_raw_snapshots: bool,
    diag_opts: &DiagnosticsOptions,
) -> Result<CollectOutcome, String> {
    let store = IncidentStore::new(cfg.state_dir.clone(), cfg.retention_max_incidents);
    let boot_id = read_boot_id(sysfs, clock.as_ref());
    let last_boot_id = store.read_last_boot_id();
    let boot_changed = last_boot_id.as_deref() != Some(boot_id.as_str());

    if !boot_changed && !force {
        return Ok(CollectOutcome::SkippedAlreadyCollected { boot_id });
    }

    let same_boot_force = !boot_changed && force;
    let effective_prev_boot_id = if boot_changed {
        last_boot_id.filter(|p| p != &boot_id)
    } else {
        store.resolve_prev_distinct_boot_id(&boot_id)
    };

    let host = read_host_summary(sysfs);
    let mut events: Vec<FaultEvent> = Vec::new();
    let mut collectors_status: Vec<CollectorStatus> = Vec::new();
    let mut raw_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut bmc_clock = BmcClockInfo::default();
    let mut max_sel_record_id: Option<u16> = None;

    // 1. SMBIOS DMI (Type 4 Processors + Type 17 DIMMs + Type 38 IPMI)
    let smbios_table = collect_smbios(sysfs, &mut raw_files, &mut collectors_status);
    let dimms = &smbios_table.dimms;

    // 2. ACPI BERT & data/BERT (NEVER reads raw physical memory)
    collect_acpi_bert(
        sysfs,
        dimms,
        &mut events,
        &mut raw_files,
        &mut collectors_status,
    );

    // 3. pstore (ERST CPER + dmesg/console including *.enc.z)
    let pstore_texts = collect_pstore(
        sysfs,
        dimms,
        &mut events,
        &mut raw_files,
        &mut collectors_status,
    );

    // 4. wtmp (kdump runs after boot_continuity so stale /var/crash entries can be filtered)
    let wtmp_summary = collect_wtmp(sysfs, &mut events, &mut collectors_status);

    // 6. journald -b -1 (PID 1 + kernel logs, or var/log/journal_prev.log under custom sysfs root)
    let (journal_prev_lines, journal_prev_text, last_journal_ts_s) =
        collect_journald(sysfs, &mut events, &mut raw_files, &mut collectors_status);

    // Acquire previous-boot kernel warning..emerg log once (reused for software/MCA parsing and snapshot #3).
    let prev_boot_kernel_err_raw = if sysfs.is_custom_root() {
        sysfs
            .read_to_string("var/log/journal_prev_kernel_err.log")
            .ok()
    } else {
        read_previous_journald_kernel_err(
            SNAPSHOT_KERNEL_ERR_LINES,
            SNAPSHOT_KERNEL_ERR_BYTES,
            2_000,
        )
        .ok()
    };

    // 6b. Bounded /var/log/mcelog tail (<= 64 KiB, regular non-symlink file only)
    let mcelog_tail = read_mcelog_tail(sysfs);
    if let Some(ref text) = mcelog_tail {
        raw_files.push(("mcelog_tail.log".to_string(), text.as_bytes().to_vec()));
        collectors_status.push(CollectorStatus {
            name: "mcelog".to_string(),
            status: CollectorState::Ok,
            detail: Some(format!("{} bytes read", text.len())),
        });
    } else {
        collectors_status.push(CollectorStatus {
            name: "mcelog".to_string(),
            status: CollectorState::Unavailable,
            detail: Some("var/log/mcelog unavailable or empty".to_string()),
        });
    }

    // 7. Watchdog bootstatus
    collect_watchdog(sysfs, &mut events, &mut collectors_status);

    // 8. Thermal throttle counts
    collect_thermal_throttle(sysfs, &mut events, &mut collectors_status);

    // 9. EDAC (dimm* preferred, csrow* fallback)
    collect_edac(sysfs, dimms, &mut events, &mut collectors_status);

    // 10. PCIe AER
    collect_pcie_aer(sysfs, &mut events, &mut collectors_status);

    // 11. NVMe & block ioerr_cnt
    let nvme_ioctl_err =
        collect_nvme_and_block(sysfs, &mut events, &mut raw_files, &mut collectors_status);

    // 12. IPMI (Linux ioctl or hermetic binary fixtures under custom root)
    let prev_sel_id = store.read_last_sel_record_id();
    let ipmi_ioctl_err = collect_ipmi(
        sysfs,
        clock.as_ref(),
        prev_sel_id,
        &mut bmc_clock,
        &mut max_sel_record_id,
        &mut events,
        &mut raw_files,
        &mut collectors_status,
    );

    // 13. Shared boot0 kernel head + Chipset reset (lockdown-aware Intel PCH / AMD FCH probe)
    let boot0_probe = acquire_boot0_kernel_head(sysfs);
    let (chipset_lines, chipset_log_source): (&[String], &str) = if boot0_probe.kmsg_matched_amd {
        (&boot0_probe.kmsg_lines, "boot0_kmsg")
    } else if boot0_probe.journal_matched_amd {
        (&boot0_probe.journal_lines, "boot0_journalctl")
    } else if extract_amd_s5_from_log_lines(&journal_prev_lines).is_some() {
        (&journal_prev_lines, "amd_kmsg_log")
    } else if !boot0_probe.kmsg_lines.is_empty() {
        (&boot0_probe.kmsg_lines, "boot0_kmsg")
    } else if !boot0_probe.journal_lines.is_empty() {
        (&boot0_probe.journal_lines, "boot0_journalctl")
    } else {
        (&journal_prev_lines, "amd_kmsg_log")
    };

    collect_chipset_reset_with_source(
        sysfs,
        chipset_lines,
        chipset_log_source,
        &mut events,
        &mut collectors_status,
    );

    // 14. Blackbox ring frames (3-tier previous-boot anchoring for boot_changed & same_boot_force)
    let ring_path = cfg.state_dir.join("blackbox.ring");
    let (blackbox_frames, anchored_to_prev_boot) = if ring_path.is_file() {
        match RingBuffer::read_valid_frames(&ring_path) {
            Ok(frames) => {
                let total_valid = frames.len();
                let (matched, anchored) = select_blackbox_frames_for_collect(
                    frames,
                    effective_prev_boot_id.as_deref(),
                    &boot_id,
                    boot_changed,
                    same_boot_force,
                );
                collectors_status.push(CollectorStatus {
                    name: "blackbox_ring".to_string(),
                    status: CollectorState::Ok,
                    detail: Some(format!(
                        "{total_valid} valid frames ({} matched boot)",
                        matched.len()
                    )),
                });
                (matched, anchored)
            }
            Err(e) => {
                collectors_status.push(CollectorStatus {
                    name: "blackbox_ring".to_string(),
                    status: CollectorState::Degraded,
                    detail: Some(e),
                });
                (Vec::new(), false)
            }
        }
    } else {
        collectors_status.push(CollectorStatus {
            name: "blackbox_ring".to_string(),
            status: CollectorState::Unavailable,
            detail: Some("blackbox.ring not found".to_string()),
        });
        (Vec::new(), false)
    };

    // 14b. Boot continuity summary (wtmp + strictly anchored prev-boot blackbox/journal tail)
    // Computed prior to kdump collection so temporal causality bounds filter stale /var/crash dumps.
    let created_at_s = clock.now_realtime_s();
    let curr_boot_start_hint_s = wtmp_summary
        .as_ref()
        .and_then(|s| s.last_boot_s)
        .or_else(|| read_proc_stat_btime(sysfs));
    let curr_boot_fallback_s = read_proc_stat_btime(sysfs).or(Some(created_at_s));

    let blackbox_tail_wall_s = if anchored_to_prev_boot {
        blackbox_frames
            .iter()
            .max_by_key(|f| (f.seq, f.mono_ns))
            .and_then(|f| (f.wall_ns > 0).then(|| f.wall_ns.div_euclid(1_000_000_000)))
            .filter(|&ts| curr_boot_start_hint_s.is_none_or(|curr| ts <= curr))
    } else {
        None
    };
    let valid_journal_tail_s =
        last_journal_ts_s.filter(|&ts| curr_boot_start_hint_s.is_none_or(|curr| ts <= curr));
    let (prev_tail_s, prev_tail_src) = match (blackbox_tail_wall_s, valid_journal_tail_s) {
        (Some(ts), _) => (Some(ts), Some("blackbox_ring")),
        (None, Some(ts)) => (Some(ts), Some("journald")),
        (None, None) => (None, None),
    };
    let boot_continuity = if wtmp_summary.is_some() || prev_tail_s.is_some() {
        let empty = WtmpSummary::default();
        let wtmp_ref = wtmp_summary.as_ref().unwrap_or(&empty);
        Some(compute_boot_continuity(
            wtmp_ref,
            prev_tail_s,
            prev_tail_src,
            curr_boot_fallback_s,
        ))
    } else {
        None
    };

    // 15. Optional drop-in baseline snapshot (read-only: never touch live watch ingest socket)
    let tm = TelemetryManager::new_readonly(cfg, clock.clone());
    let (baseline_snapshot, baseline_oc_meta, baseline_errors) =
        tm.collect_baseline_snapshot_and_oc_meta_with_status();
    if baseline_snapshot.is_some() {
        collectors_status.push(CollectorStatus {
            name: "dropin_baseline".to_string(),
            status: CollectorState::Ok,
            detail: Some("drop-in baseline snapshot captured".to_string()),
        });
    } else if !baseline_errors.is_empty() {
        collectors_status.push(CollectorStatus {
            name: "dropin_baseline".to_string(),
            status: CollectorState::Degraded,
            detail: Some(baseline_errors.join("; ")),
        });
    }

    // 15a. kdump (/var/crash) with cross-boot ownership ledger & temporal causality stale filtering
    let prev_boot_start_s = boot_continuity.as_ref().and_then(|bc| bc.prev_boot_start_s);
    let prev_boot_end_s = boot_continuity.as_ref().and_then(|bc| bc.prev_boot_end_s);
    let kdump_out = collect_kdump(
        sysfs,
        &cfg.state_dir,
        &boot_id,
        prev_boot_start_s,
        prev_boot_end_s,
        &mut events,
        &mut raw_files,
        &mut collectors_status,
    );

    // 15b. Probe kernel cmdline & host CPU/RAPL baseline + parse software faults & MCA records BEFORE classification
    let cmdline_flags = probe_kernel_cmdline(sysfs);
    let host_baseline = probe_host_power_freq_baseline(sysfs);
    let mut text_sources: Vec<(&str, &str)> = Vec::new();
    if let Some(ref kerr) = prev_boot_kernel_err_raw {
        text_sources.push(("journal_kernel_err", kerr.as_str()));
    }
    if let Some(ref jprev) = journal_prev_text {
        text_sources.push(("journald", jprev.as_str()));
    }
    for (src, txt) in &pstore_texts {
        text_sources.push((src.as_str(), txt.as_str()));
    }
    for (src, txt) in &kdump_out.texts {
        text_sources.push((src.as_str(), txt.as_str()));
    }

    let software_faults = merge_software_faults(&text_sources);
    events.extend(software_faults_to_events(&software_faults));
    let userspace_crashes = parse_userspace_crashes_multi(&text_sources);

    let vendor_hint = host_baseline.cpu_vendor.as_deref();
    let mut raw_mca_faults = Vec::new();
    for &(src, txt) in &text_sources {
        raw_mca_faults.extend(parse_mca_from_text(src, txt, vendor_hint));
    }
    if let Some(ref mce_txt) = mcelog_tail {
        raw_mca_faults.extend(parse_mca_from_text("mcelog", mce_txt, vendor_hint));
    }
    raw_mca_faults.extend(parse_mca_from_cper_events(&events, vendor_hint));
    let mca_faults = dedup_mca_faults(raw_mca_faults);

    // 15b2. Tag out-of-boot-window bmc_sel events (preserving every event in report.events for
    // full auditability) so classifier, hardware_health, and attribution share one boundary.
    let bmc_boot_window = boot_continuity
        .as_ref()
        .map(|bc| (bc.prev_boot_start_s, bc.prev_boot_end_s));
    let bmc_clock_valid = Some(bmc_clock.bmc_clock_valid);
    for ev in &mut events {
        if is_out_of_boot_window_bmc_sel(ev, bmc_boot_window, bmc_clock_valid) {
            if !ev.details.is_object() {
                ev.details = json!({});
            }
            if let Some(obj) = ev.details.as_object_mut() {
                obj.insert("out_of_boot_window".to_string(), json!(true));
            }
        }
    }

    // Correlate, build timeline, classify P0-P4
    let correlations = build_correlations(&events, dimms);
    let timeline = build_timeline(&events);
    let mut class_out = classify_incident_with_boot_window(
        &ClassificationInput {
            kind: IncidentKind::BootCollect,
            events: &events,
            blackbox_frames: &blackbox_frames,
            prev_boot_id: effective_prev_boot_id.as_deref(),
            current_boot_id: &boot_id,
            boot_changed,
        },
        last_journal_ts_s,
        cmdline_flags.idle_poll,
        bmc_boot_window,
        bmc_clock_valid,
    );

    if bmc_clock.dual_clock_detected
        && !class_out
            .verdict
            .conflicts
            .iter()
            .any(|c| c == "bmc_sel_dual_clock_detected")
    {
        class_out
            .verdict
            .conflicts
            .push("bmc_sel_dual_clock_detected".to_string());
    }
    for note in &kdump_out.stale_notes {
        if !class_out.verdict.conflicts.iter().any(|c| c == note) {
            class_out.verdict.conflicts.push(note.clone());
        }
    }

    // 15c. Evaluate OC posture & hardware health exclusion checklist
    let (mem_rated_mts, mem_configured_mts) = summarize_dimm_speeds(&smbios_table.dimms);
    let base_freq_mhz = host_baseline.base_freq_mhz.or_else(|| {
        smbios_table
            .processors
            .iter()
            .filter_map(|p| p.current_speed_mhz)
            .max()
    });
    let current_boot_hash = boot_id_hash(&boot_id);
    let target_oc_boot_hash = class_out
        .blackbox_tail_summary
        .as_ref()
        .filter(|b| b.boot_id_hash != 0)
        .map(|b| b.boot_id_hash)
        .or_else(|| effective_prev_boot_id.as_deref().map(boot_id_hash))
        .unwrap_or(current_boot_hash);
    let mut provider_meta = lookup_boot_oc_metadata(&cfg.state_dir, target_oc_boot_hash);
    if provider_meta.is_none() && target_oc_boot_hash == current_boot_hash {
        provider_meta = baseline_oc_meta;
    }
    let peak_observed_pkg_w = class_out
        .silent_reset_summary
        .as_ref()
        .and_then(|s| s.peak_pkg_power_w)
        .or_else(|| {
            class_out
                .blackbox_tail_summary
                .as_ref()
                .and_then(|b| b.pkg_power_w)
        })
        .map(|w| w as f32);
    let peak_observed_freq_mhz = class_out
        .silent_reset_summary
        .as_ref()
        .and_then(|s| s.peak_core_mhz)
        .or_else(|| {
            class_out
                .blackbox_tail_summary
                .as_ref()
                .and_then(|b| b.core_freq_mhz)
        });
    let oc_posture = Some(evaluate_oc_posture(&OcPostureInput {
        spec_tdp_w: host_baseline.spec_tdp_w,
        pl1_w: host_baseline.pl1_w,
        pl2_w: host_baseline.pl2_w,
        peak_observed_pkg_w,
        mem_rated_mts,
        mem_configured_mts,
        base_freq_mhz,
        peak_observed_freq_mhz,
        provider_meta,
    }));

    let has_acpi_hest_flag = has_acpi_hest(sysfs);
    let pcie_aer_sysfs_devices = Some(count_sysfs_pcie_aer_devices(sysfs));
    let psu_redundancy_ok_reported =
        detect_psu_redundancy_reported(&blackbox_frames, baseline_snapshot.is_some());
    let hardware_health = Some(build_hardware_health_with_window(
        &HardwareHealthInput {
            events: &events,
            mca_faults: &mca_faults,
            collectors_status: &collectors_status,
            blackbox_frames: &blackbox_frames,
            blackbox_tail: class_out.blackbox_tail_summary.as_ref(),
            has_acpi_hest: has_acpi_hest_flag,
            psu_redundancy_ok_reported,
            pcie_aer_sysfs_devices,
        },
        bmc_boot_window,
        bmc_clock_valid,
    ));

    // 16. Feature 7.1: 6 bounded raw snapshots (independent <= 512 KiB budget)
    let raw_snapshots = if no_raw_snapshots {
        Vec::new()
    } else {
        collect_bounded_raw_snapshots(
            sysfs,
            &blackbox_frames,
            journal_prev_text.as_deref(),
            prev_boot_kernel_err_raw.as_deref(),
            boot0_probe.snapshot_text(),
            wtmp_summary.as_ref(),
            &mut raw_files,
        )
    };

    let incident_id = store.allocate_incident_id(created_at_s, &boot_id);

    // 17. v0.7.0 unified host resources, structured collector health map, and optional history timeline.
    let sysfs_root = sysfs.is_custom_root().then(|| sysfs.root());
    let mut diag = run_diagnostics_with_clock(
        sysfs,
        sysfs_root,
        Some(&cfg.state_dir),
        clock.as_ref(),
        diag_opts,
    );
    // Guarantee IPMI/NVMe ioctl errors observed during collect are never silently swallowed as Ok.
    if let Some(ref err) = ipmi_ioctl_err {
        if diag
            .collectors
            .get("bmc_sel")
            .is_none_or(|c| !c.status.is_degraded())
        {
            diag.collectors
                .insert("bmc_sel".to_string(), os_error_to_collector_health(err, 0));
        }
    }
    if let Some(ref err) = nvme_ioctl_err {
        if diag
            .collectors
            .get("storage_smart")
            .is_none_or(|c| !c.status.is_degraded())
        {
            diag.collectors.insert(
                "storage_smart".to_string(),
                os_error_to_collector_health(err, 0),
            );
        }
    }
    let (boot_history, fault_timeline) = if diag_opts.history_included {
        (diag.boot_history, diag.fault_timeline)
    } else {
        (Vec::new(), Vec::new())
    };

    let mut report = IncidentReport {
        schema_version: REPORT_SCHEMA_VERSION,
        incident_id,
        kind: IncidentKind::BootCollect,
        created_at_s,
        boot_id: boot_id.clone(),
        prev_boot_id: effective_prev_boot_id.clone(),
        host,
        verdict: class_out.verdict,
        bmc_clock,
        silent_reset_summary: class_out.silent_reset_summary,
        blackbox_tail_summary: class_out.blackbox_tail_summary,
        same_boot_force,
        boot_continuity,
        raw_snapshots,
        baseline_snapshot,
        correlations,
        timeline,
        events,
        collectors_status,
        attribution: None,
        software_faults,
        mca_faults,
        oc_posture,
        hardware_health,
        history_pattern: None,
        kernel_cmdline_flags: cmdline_flags
            .has_diagnostic_flags()
            .then_some(cmdline_flags),
        stale_kdump_ignored: kdump_out.stale_ignored,
        userspace_crashes,
        host_resources: Some(diag.host_resources),
        collectors: diag.collectors,
        boot_history,
        fault_timeline,
    };

    let history_pattern = Some(scan_history_pattern(&cfg.state_dir, &report));
    let attribution = Some(assess_attribution(&AttributionInput {
        verdict: &report.verdict,
        events: &report.events,
        software_faults: &report.software_faults,
        mca_faults: &report.mca_faults,
        oc_posture: report.oc_posture.as_ref(),
        hardware_health: report.hardware_health.as_ref(),
        blackbox_tail: report.blackbox_tail_summary.as_ref(),
        history_pattern: history_pattern.as_ref(),
        userspace_crashes: report.userspace_crashes.as_ref(),
    }));
    report.history_pattern = history_pattern;
    report.attribution = attribution;

    let path = store.save_incident(&report, &raw_files)?;
    if !kdump_out.accepted_entries.is_empty() {
        let _ = record_kdump_owners(&cfg.state_dir, &kdump_out.accepted_entries, &boot_id);
    }
    if boot_changed {
        if let Some(ref prev) = effective_prev_boot_id {
            store.write_prev_boot_id(prev)?;
        }
    }
    store.write_last_boot_id(&boot_id)?;
    if let Some(sel_id) = max_sel_record_id {
        let _ = store.write_last_sel_record_id(sel_id);
    }

    Ok(CollectOutcome::Saved {
        report: Box::new(report),
        path,
    })
}

fn group_ring_frames_by_boot_newest_first(
    frames: Vec<IngestFrameV1>,
) -> Vec<(u64, Vec<IngestFrameV1>)> {
    let mut by_boot: BTreeMap<u64, Vec<IngestFrameV1>> = BTreeMap::new();
    for frame in frames {
        by_boot.entry(frame.boot_id_hash).or_default().push(frame);
    }

    let mut groups: Vec<(u64, Vec<IngestFrameV1>)> = by_boot
        .into_iter()
        .map(|(h, mut group)| {
            group.sort_by_key(|f| (f.seq, f.mono_ns));
            (h, group)
        })
        .collect();

    // Sort newest-first by max (seq, mono_ns) in each boot group (consistent with `analyze.rs`).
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

/// Select blackbox ring frames for `hwbox collect` with 3-tier previous-boot anchoring.
///
/// Returns `(selected_frames, anchored_to_prev_boot)`:
/// - Priority 1: If `prev_boot_id` is distinct from `current_boot_id` and matches frames in the
///   ring -> `(matched, true)`. On `boot_changed == true`, if `prev_boot_id` has 0 frames while
///   the ring only holds `current_boot_id`, returns `(Vec::new(), false)` (strict zero-bleed).
/// - Priority 2: If `prev_boot_id` is missing or unmatched in the ring and historical boot frames
///   exist (`>= 2` distinct boots with newest == `current_boot_id`, or any non-current boot
///   group) -> anchors the newest previous boot group and returns `(prev_group, true)`.
/// - Priority 3: Only when the ring genuinely holds only `current_boot_id` (or caller explicitly
///   passed `prev_boot_id == Some(current_boot_id)`) -> returns `(current_boot_frames, false)` as
///   a snapshot reference only.
pub(crate) fn select_blackbox_frames_for_collect(
    frames: Vec<IngestFrameV1>,
    prev_boot_id: Option<&str>,
    current_boot_id: &str,
    boot_changed: bool,
    same_boot_force: bool,
) -> (Vec<IngestFrameV1>, bool) {
    if frames.is_empty() {
        return (frames, false);
    }

    let cur_trimmed = current_boot_id.trim();
    let cur_hash = boot_id_hash(cur_trimmed);
    let prev_trimmed = prev_boot_id.map(str::trim).filter(|s| !s.is_empty());
    let groups = group_ring_frames_by_boot_newest_first(frames);

    if boot_changed || same_boot_force {
        // Priority 1: Explicit distinct prev_boot_id matching frames in the ring.
        if let Some(prev) = prev_trimmed.filter(|&p| p != cur_trimmed) {
            let prev_hash = boot_id_hash(prev);
            if let Some((_, matched)) = groups.iter().find(|(h, _)| *h == prev_hash) {
                return (matched.clone(), true);
            }
            if boot_changed && groups.iter().all(|(h, _)| *h == cur_hash) {
                return (Vec::new(), false);
            }
        }

        // Priority 2: prev_boot_id missing or unmatched; anchor newest non-current boot group
        // (second-newest boot when ring has >= 2 distinct boots with newest == current_boot_id).
        if boot_changed {
            if let Some((_, prev_group)) = groups.iter().find(|(h, _)| *h != cur_hash) {
                return (prev_group.clone(), true);
            }
        } else if prev_trimmed != Some(cur_trimmed) {
            if groups.len() >= 2 && groups[0].0 == cur_hash {
                return (groups[1].1.clone(), true);
            }
            if let Some((_, prev_group)) = groups.iter().find(|(h, _)| *h != cur_hash) {
                return (prev_group.clone(), true);
            }
        }

        // Priority 3: Only current_boot_id frames exist (or explicit prev_boot_id == current).
        if let Some((_, cur_group)) = groups.into_iter().find(|(h, _)| *h == cur_hash) {
            return (cur_group, false);
        }
        return (Vec::new(), false);
    }

    if let Some((_, cur_group)) = groups.into_iter().find(|(h, _)| *h == cur_hash) {
        return (cur_group, false);
    }
    (Vec::new(), false)
}

#[cfg(test)]
pub(crate) fn filter_blackbox_frames_for_collect(
    frames: Vec<IngestFrameV1>,
    prev_boot_id: Option<&str>,
    current_boot_id: &str,
    boot_changed: bool,
) -> Vec<IngestFrameV1> {
    select_blackbox_frames_for_collect(
        frames,
        prev_boot_id,
        current_boot_id,
        boot_changed,
        !boot_changed,
    )
    .0
}

pub(crate) fn read_boot_id(sysfs: &dyn SysfsAccess, clock: &dyn Clock) -> String {
    if let Ok(raw) = sysfs.read_to_string("proc/sys/kernel/random/boot_id") {
        let clean = sanitize_control_chars(raw.trim());
        if !clean.is_empty() {
            return clean;
        }
    }
    let host = sysfs
        .read_to_string("proc/sys/kernel/hostname")
        .ok()
        .map(|s| sanitize_control_chars(s.trim()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    format!("synthetic-{host}-{}", clock.now_realtime_s())
}

pub(crate) fn read_host_summary(sysfs: &dyn SysfsAccess) -> HostSummary {
    let hostname = sysfs
        .read_to_string("proc/sys/kernel/hostname")
        .ok()
        .map(|s| sanitize_control_chars(s.trim()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let kernel = sysfs
        .read_to_string("proc/sys/kernel/osrelease")
        .ok()
        .map(|s| sanitize_control_chars(s.trim()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    let lockdown = detect_lockdown_mode(sysfs);
    let secure_boot = sysfs
        .read_bytes("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
        .ok()
        .and_then(|b| (b.len() >= 5).then_some(b[4] == 1));

    HostSummary {
        hostname,
        kernel,
        arch: std::env::consts::ARCH.to_string(),
        lockdown,
        secure_boot,
    }
}

pub(crate) fn read_smbios_dimms(sysfs: &dyn SysfsAccess) -> Vec<SmbiosDimm> {
    let Ok(bytes) = sysfs.read_bytes("sys/firmware/dmi/tables/DMI") else {
        return Vec::new();
    };
    parse_smbios_dmi(&bytes)
        .map(|t| t.dimms)
        .unwrap_or_default()
}

fn collect_smbios(
    sysfs: &dyn SysfsAccess,
    raw_files: &mut Vec<(String, Vec<u8>)>,
    status: &mut Vec<CollectorStatus>,
) -> SmbiosTable {
    match sysfs.read_bytes("sys/firmware/dmi/tables/DMI") {
        Ok(bytes) => {
            raw_files.push(("smbios_dmi.bin".to_string(), bytes.clone()));
            match parse_smbios_dmi(&bytes) {
                Ok(table) => {
                    status.push(CollectorStatus {
                        name: "smbios".to_string(),
                        status: CollectorState::Ok,
                        detail: Some(format!(
                            "{} DIMMs, {} processors, {} IPMI entries",
                            table.dimms.len(),
                            table.processors.len(),
                            table.ipmi_devices.len()
                        )),
                    });
                    table
                }
                Err(e) => {
                    status.push(CollectorStatus {
                        name: "smbios".to_string(),
                        status: CollectorState::Degraded,
                        detail: Some(format!("DMI parse failed: {e}")),
                    });
                    SmbiosTable::default()
                }
            }
        }
        Err(_) => {
            status.push(CollectorStatus {
                name: "smbios".to_string(),
                status: CollectorState::Unavailable,
                detail: Some("sys/firmware/dmi/tables/DMI not readable".to_string()),
            });
            SmbiosTable::default()
        }
    }
}

fn collect_acpi_bert(
    sysfs: &dyn SysfsAccess,
    dimms: &[SmbiosDimm],
    events: &mut Vec<FaultEvent>,
    raw_files: &mut Vec<(String, Vec<u8>)>,
    status: &mut Vec<CollectorStatus>,
) {
    let Ok(bert_hdr) = sysfs.read_bytes("sys/firmware/acpi/tables/BERT") else {
        status.push(CollectorStatus {
            name: "acpi_bert".to_string(),
            status: CollectorState::Unavailable,
            detail: Some("no ACPI BERT table".to_string()),
        });
        return;
    };

    raw_files.push(("acpi_bert_header.bin".to_string(), bert_hdr.clone()));
    let hdr_detail = match parse_bert_table_header(&bert_hdr) {
        Ok(h) => format!("region_len={}", h.boot_error_region_length),
        Err(e) => format!("header_warn={e}"),
    };

    match sysfs.read_bytes("sys/firmware/acpi/tables/data/BERT") {
        Ok(bert_data) => {
            raw_files.push(("acpi_bert_data.bin".to_string(), bert_data.clone()));
            match parse_cper_status_block(&bert_data) {
                Ok(block) => {
                    let evs = cper_block_to_fault_events(&block, "acpi_bert", dimms);
                    let count = evs.len();
                    let mut matched_dimms: Vec<String> = Vec::new();
                    for ev in &evs {
                        if let Some(dimm_val) =
                            ev.details.get("smbios_dimm").filter(|v| !v.is_null())
                        {
                            let loc = ev
                                .details
                                .get("dimm_locator")
                                .and_then(|v| v.as_str())
                                .or_else(|| dimm_val.get("device_locator").and_then(|v| v.as_str()))
                                .filter(|s| !s.is_empty())
                                .unwrap_or("unknown");
                            if !matched_dimms.iter().any(|existing| existing == loc) {
                                matched_dimms.push(loc.to_string());
                            }
                        }
                    }
                    let detail = if matched_dimms.is_empty() {
                        format!("{hdr_detail}, decoded {count} events")
                    } else {
                        format!(
                            "{hdr_detail}, decoded {count} events ({} SMBIOS DIMM match(es): {})",
                            matched_dimms.len(),
                            matched_dimms.join(", ")
                        )
                    };
                    events.extend(evs);
                    status.push(CollectorStatus {
                        name: "acpi_bert".to_string(),
                        status: CollectorState::Ok,
                        detail: Some(detail),
                    });
                }
                Err(e) => {
                    status.push(CollectorStatus {
                        name: "acpi_bert".to_string(),
                        status: CollectorState::Degraded,
                        detail: Some(format!("{hdr_detail}, CPER parse error: {e}")),
                    });
                }
            }
        }
        Err(_) => {
            // Strictly never fall back to raw physical memory; report old-kernel condition.
            status.push(CollectorStatus {
                name: "acpi_bert".to_string(),
                status: CollectorState::Degraded,
                detail: Some("bert_data_unavailable_old_kernel".to_string()),
            });
        }
    }
}

fn collect_pstore(
    sysfs: &dyn SysfsAccess,
    dimms: &[SmbiosDimm],
    events: &mut Vec<FaultEvent>,
    raw_files: &mut Vec<(String, Vec<u8>)>,
    status: &mut Vec<CollectorStatus>,
) -> Vec<(String, String)> {
    let mut texts = Vec::new();
    match salvage_pstore(sysfs, None) {
        Ok(files) => {
            let mut decoded_events = 0usize;
            let mut parse_errors = 0usize;
            for f in &files {
                raw_files.push((format!("pstore/{}", f.filename), f.bytes.clone()));
                if f.filename.starts_with("erst-") {
                    match parse_cper_status_block(&f.bytes) {
                        Ok(block) => {
                            let evs = cper_block_to_fault_events(
                                &block,
                                &format!("pstore:{}", f.filename),
                                dimms,
                            );
                            decoded_events += evs.len();
                            events.extend(evs);
                        }
                        Err(_) => parse_errors += 1,
                    }
                } else {
                    let decompressed =
                        if f.filename.ends_with(".enc.z") || f.filename.ends_with(".z") {
                            decompress_pstore_zlib(&f.bytes).ok()
                        } else if f.bytes.len() <= MAX_PSTORE_DECOMPRESSED_BYTES {
                            Some(f.bytes.clone())
                        } else {
                            None
                        };
                    if let Some(raw_bytes) = decompressed {
                        let text = String::from_utf8_lossy(&raw_bytes).into_owned();
                        if !text.trim().is_empty() {
                            texts.push((format!("pstore:{}", f.filename), text));
                        }
                    }

                    match decode_pstore_file(&f.filename, &f.bytes) {
                        Ok(decoded) => {
                            let evs = pstore_to_fault_events(&decoded);
                            decoded_events += evs.len();
                            events.extend(evs);
                        }
                        Err(_) => parse_errors += 1,
                    }
                }
            }
            let st = if parse_errors > 0 && decoded_events == 0 {
                CollectorState::Degraded
            } else {
                CollectorState::Ok
            };
            status.push(CollectorStatus {
                name: "pstore".to_string(),
                status: st,
                detail: Some(format!(
                    "salvaged {} files, {} events, {} parse errors",
                    files.len(),
                    decoded_events,
                    parse_errors
                )),
            });
        }
        Err(_) => {
            status.push(CollectorStatus {
                name: "pstore".to_string(),
                status: CollectorState::Unavailable,
                detail: Some("sys/fs/pstore unavailable".to_string()),
            });
        }
    }
    texts
}

#[derive(Debug, Default)]
struct KdumpCollectOutput {
    texts: Vec<(String, String)>,
    accepted_entries: Vec<(String, Option<i64>)>,
    stale_ignored: Vec<String>,
    stale_notes: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn collect_kdump(
    sysfs: &RealSysfs,
    state_dir: &Path,
    current_boot_id: &str,
    prev_boot_start_s: Option<i64>,
    prev_boot_end_s: Option<i64>,
    events: &mut Vec<FaultEvent>,
    raw_files: &mut Vec<(String, Vec<u8>)>,
    status: &mut Vec<CollectorStatus>,
) -> KdumpCollectOutput {
    let mut out = KdumpCollectOutput::default();
    let entries = probe_kdump_entries_with_mtime(sysfs);
    if entries.is_empty() {
        status.push(CollectorStatus {
            name: "kdump".to_string(),
            status: if sysfs.exists("var/crash") {
                CollectorState::Ok
            } else {
                CollectorState::Unavailable
            },
            detail: Some("0 crash dumps".to_string()),
        });
        return out;
    }

    for (idx, entry) in entries.iter().enumerate() {
        let stale_reason: Option<&'static str> =
            match lookup_kdump_owner(state_dir, &entry.name, entry.mtime_s) {
                Some(owner) if owner != current_boot_id => Some("already owned by earlier boot"),
                Some(_) => None, // Already owned by current_boot_id (same-boot --force) -> allowed
                None => {
                    if let (Some(ts), Some(prev_start)) = (entry.mtime_s, prev_boot_start_s) {
                        if ts.saturating_add(60) < prev_start {
                            Some("predates prev boot start")
                        } else if let Some(prev_end) = prev_boot_end_s {
                            if ts.saturating_add(600) < prev_end {
                                Some("predates prev boot end by >10m")
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else if let (Some(ts), Some(prev_end)) = (entry.mtime_s, prev_boot_end_s) {
                        if ts.saturating_add(600) < prev_end {
                            Some("predates prev boot end by >10m")
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            };

        if let Some(reason) = stale_reason {
            let clean_name = sanitize_control_chars(&entry.name);
            out.stale_ignored.push(clean_name.clone());
            out.stale_notes.push(format!(
                "stale kdump entry ignored ({reason}): {clean_name}"
            ));
            continue;
        }

        out.accepted_entries
            .push((entry.name.clone(), entry.mtime_s));
        let mut extracted_panic = false;
        if entry.has_vmcore_dmesg {
            let dmesg_rel = format!("var/crash/{}/vmcore-dmesg.txt", entry.name);
            if let Ok(bytes) = sysfs.read_bytes(&dmesg_rel) {
                raw_files.push((
                    format!("kdump/{}-vmcore-dmesg.txt", entry.name),
                    bytes.clone(),
                ));
                let lossy = String::from_utf8_lossy(&bytes).into_owned();
                if !lossy.trim().is_empty() {
                    out.texts.push((format!("kdump:{}", entry.name), lossy));
                }
                if let Ok(decoded) = decode_pstore_file("vmcore-dmesg.txt", &bytes) {
                    let evs = pstore_to_fault_events(&decoded);
                    if !evs.is_empty() {
                        extracted_panic = true;
                        events.extend(evs);
                    }
                }
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    events.extend(parse_kernel_logs("kdump", text, None));
                }
            }
        }
        if !extracted_panic {
            let mut ev = FaultEvent::new(
                format!("kdump-{idx}"),
                Subsystem::KernelCrash,
                Severity::Fatal,
                "KERNEL_PANIC",
                format!("kdump crash artifact present: {}", entry.name),
            );
            ev.details = json!({
                "source": "kdump",
                "crash_entry": entry.name,
            });
            events.push(ev);
        }
    }

    let detail = if out.stale_ignored.is_empty() {
        format!("{} crash entries detected", out.accepted_entries.len())
    } else {
        format!(
            "{} crash entries detected ({} stale ignored)",
            out.accepted_entries.len(),
            out.stale_ignored.len()
        )
    };
    status.push(CollectorStatus {
        name: "kdump".to_string(),
        status: CollectorState::Ok,
        detail: Some(detail),
    });
    out
}

fn collect_wtmp(
    sysfs: &dyn SysfsAccess,
    events: &mut Vec<FaultEvent>,
    status: &mut Vec<CollectorStatus>,
) -> Option<WtmpSummary> {
    match read_wtmp_bytes(sysfs) {
        Ok(bytes) => {
            let summary = parse_wtmp_binary(&bytes);
            let evs = wtmp_to_fault_events(&summary);
            let graceful = summary.graceful_shutdown_before_boot;
            events.extend(evs);
            status.push(CollectorStatus {
                name: "wtmp".to_string(),
                status: CollectorState::Ok,
                detail: Some(format!(
                    "{} records, graceful_shutdown={graceful}",
                    summary.records.len()
                )),
            });
            Some(summary)
        }
        Err(_) => {
            status.push(CollectorStatus {
                name: "wtmp".to_string(),
                status: CollectorState::Unavailable,
                detail: Some("var/log/wtmp unavailable".to_string()),
            });
            None
        }
    }
}

fn collect_journald(
    sysfs: &RealSysfs,
    events: &mut Vec<FaultEvent>,
    raw_files: &mut Vec<(String, Vec<u8>)>,
    status: &mut Vec<CollectorStatus>,
) -> (Vec<String>, Option<String>, Option<i64>) {
    if sysfs.is_custom_root() {
        if let Ok(text) = sysfs.read_to_string("var/log/journal_prev.log") {
            let last_ts = extract_last_journal_timestamp_s(&text);
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            let evs = parse_kernel_logs("journald", &text, None);
            let count = evs.len();
            events.extend(evs);
            raw_files.push(("journal_prev.log".to_string(), text.as_bytes().to_vec()));
            status.push(CollectorStatus {
                name: "journald".to_string(),
                status: CollectorState::Ok,
                detail: Some(format!("fixture journal_prev.log ({count} events)")),
            });
            return (lines, Some(text), last_ts);
        } else {
            status.push(CollectorStatus {
                name: "journald".to_string(),
                status: CollectorState::Unavailable,
                detail: Some("no fixture var/log/journal_prev.log".to_string()),
            });
            return (Vec::new(), None, None);
        }
    }

    let pid1 = read_previous_journald_pid1_logs().ok();
    let kernel = read_previous_journald_kernel_logs().ok();
    let last_line = read_previous_journald_last_line().ok();

    let combined = match (pid1, kernel) {
        (Some(p), Some(k)) => Some(format!("{p}\n{k}")),
        (Some(p), None) => Some(p),
        (None, Some(k)) => Some(k),
        (None, None) => read_previous_journald_logs().ok(),
    };

    match combined {
        Some(text) => {
            let last_ts = last_line
                .as_deref()
                .and_then(extract_last_journal_timestamp_s)
                .or_else(|| extract_last_journal_timestamp_s(&text));
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            let evs = parse_kernel_logs("journald", &text, None);
            let count = evs.len();
            events.extend(evs);
            status.push(CollectorStatus {
                name: "journald".to_string(),
                status: CollectorState::Ok,
                detail: Some(format!("journalctl -b -1 _PID=1 + -k ({count} events)")),
            });
            (lines, Some(text), last_ts)
        }
        None => {
            status.push(CollectorStatus {
                name: "journald".to_string(),
                status: CollectorState::Unavailable,
                detail: Some("previous boot journal unavailable".to_string()),
            });
            (Vec::new(), None, None)
        }
    }
}

fn collect_watchdog(
    sysfs: &dyn SysfsAccess,
    events: &mut Vec<FaultEvent>,
    status: &mut Vec<CollectorStatus>,
) {
    let entries = probe_watchdog_bootstatus(sysfs);
    if entries.is_empty() {
        status.push(CollectorStatus {
            name: "watchdog".to_string(),
            status: CollectorState::Unavailable,
            detail: Some("no watchdog bootstatus entries".to_string()),
        });
        return;
    }

    let mut ev_count = 0usize;
    for (dev, raw) in &entries {
        if let Ok(parsed) = parse_bootstatus_str(raw) {
            let evs = watchdog_to_fault_events(dev, &parsed);
            ev_count += evs.len();
            events.extend(evs);
        }
    }
    status.push(CollectorStatus {
        name: "watchdog".to_string(),
        status: CollectorState::Ok,
        detail: Some(format!("{} devices, {} events", entries.len(), ev_count)),
    });
}

fn collect_thermal_throttle(
    sysfs: &dyn SysfsAccess,
    events: &mut Vec<FaultEvent>,
    status: &mut Vec<CollectorStatus>,
) {
    let counts = probe_thermal_throttle(sysfs);
    if counts.is_empty() {
        status.push(CollectorStatus {
            name: "thermal_throttle".to_string(),
            status: CollectorState::Unavailable,
            detail: Some("no thermal_throttle counters".to_string()),
        });
        return;
    }

    let nonzero: Vec<(String, u64)> = counts.into_iter().filter(|(_, c)| *c > 0).collect();
    if !nonzero.is_empty() {
        let total: u64 = nonzero.iter().map(|(_, c)| *c).sum();
        let mut ev = FaultEvent::new(
            "thermal-throttle-boot",
            Subsystem::ThermalPower,
            Severity::Warning,
            "CPU_THERMAL_THROTTLE",
            format!(
                "CPU thermal throttle counters non-zero across {} entries (total={total})",
                nonzero.len()
            ),
        );
        ev.details = json!({
            "total": total,
            "counters": nonzero.iter().map(|(k, v)| json!({"path": k, "count": v})).collect::<Vec<_>>(),
        });
        events.push(ev);
    }

    status.push(CollectorStatus {
        name: "thermal_throttle".to_string(),
        status: CollectorState::Ok,
        detail: Some(format!("{} non-zero counters", nonzero.len())),
    });
}

pub(crate) fn collect_edac_samples(sysfs: &dyn SysfsAccess) -> Vec<EdacDimmSample> {
    let Ok(mcs) = sysfs.list_dir("sys/devices/system/edac/mc") else {
        return Vec::new();
    };
    let mut samples = Vec::new();
    for mc in mcs {
        if !mc.starts_with("mc") {
            continue;
        }
        let mc_rel = format!("sys/devices/system/edac/mc/{mc}");
        let Ok(children) = sysfs.list_dir(&mc_rel) else {
            continue;
        };

        let dimm_dirs: Vec<&String> = children.iter().filter(|c| c.starts_with("dimm")).collect();
        if !dimm_dirs.is_empty() {
            for dimm_id in dimm_dirs {
                let base = format!("{mc_rel}/{dimm_id}");
                let label = sysfs
                    .read_to_string(&format!("{base}/dimm_label"))
                    .ok()
                    .map(|s| sanitize_control_chars(s.trim()))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("{mc}/{dimm_id}"));
                let ce_count = read_u64_sysfs(sysfs, &format!("{base}/dimm_ce_count")).unwrap_or(0);
                let ue_count = read_u64_sysfs(sysfs, &format!("{base}/dimm_ue_count")).unwrap_or(0);
                let size_mb = read_u64_sysfs(sysfs, &format!("{base}/size"));
                let mem_type = sysfs
                    .read_to_string(&format!("{base}/dimm_mem_type"))
                    .ok()
                    .map(|s| sanitize_control_chars(s.trim()))
                    .filter(|s| !s.is_empty());

                samples.push(EdacDimmSample {
                    mc: mc.clone(),
                    dimm_id: dimm_id.clone(),
                    label,
                    ce_count,
                    ue_count,
                    size_mb,
                    mem_type,
                });
            }
        } else {
            for csrow_id in children.iter().filter(|c| c.starts_with("csrow")) {
                let base = format!("{mc_rel}/{csrow_id}");
                let label = sysfs
                    .read_to_string(&format!("{base}/ch0_dimm_label"))
                    .ok()
                    .or_else(|| sysfs.read_to_string(&format!("{base}/ch1_dimm_label")).ok())
                    .map(|s| sanitize_control_chars(s.trim()))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("{mc}/{csrow_id}"));
                let ce_count = read_u64_sysfs(sysfs, &format!("{base}/ce_count")).unwrap_or(0);
                let ue_count = read_u64_sysfs(sysfs, &format!("{base}/ue_count")).unwrap_or(0);
                let size_mb = read_u64_sysfs(sysfs, &format!("{base}/size_mb"));
                let mem_type = sysfs
                    .read_to_string(&format!("{base}/mem_type"))
                    .ok()
                    .map(|s| sanitize_control_chars(s.trim()))
                    .filter(|s| !s.is_empty());

                samples.push(EdacDimmSample {
                    mc: mc.clone(),
                    dimm_id: csrow_id.clone(),
                    label,
                    ce_count,
                    ue_count,
                    size_mb,
                    mem_type,
                });
            }
        }
    }
    samples
}

pub(crate) fn collect_edac(
    sysfs: &dyn SysfsAccess,
    dimms: &[SmbiosDimm],
    events: &mut Vec<FaultEvent>,
    status: &mut Vec<CollectorStatus>,
) {
    let samples = collect_edac_samples(sysfs);
    if samples.is_empty() {
        status.push(CollectorStatus {
            name: "edac".to_string(),
            status: CollectorState::Unavailable,
            detail: Some("no EDAC dimm*/csrow* entries".to_string()),
        });
        return;
    }

    let evs = EdacMonitorState::snapshot_initial_events(&samples, dimms);
    let ev_count = evs.len();
    events.extend(evs);
    status.push(CollectorStatus {
        name: "edac".to_string(),
        status: CollectorState::Ok,
        detail: Some(format!(
            "{} DIMM entries, {} events",
            samples.len(),
            ev_count
        )),
    });
}

pub(crate) fn collect_pcie_samples(sysfs: &dyn SysfsAccess) -> Vec<PcieDeviceSample> {
    let Ok(devs) = sysfs.list_dir("sys/bus/pci/devices") else {
        return Vec::new();
    };
    let mut samples = Vec::new();
    for entry in devs {
        let base = format!("sys/bus/pci/devices/{entry}");
        let bdf = normalize_pcie_bdf_entry(&entry);
        let vendor = read_trimmed(sysfs, &format!("{base}/vendor")).unwrap_or_default();
        let device = read_trimmed(sysfs, &format!("{base}/device")).unwrap_or_default();
        let class = read_trimmed(sysfs, &format!("{base}/class")).unwrap_or_default();

        let current_link_speed = read_trimmed(sysfs, &format!("{base}/current_link_speed"))
            .filter(|s| !s.eq_ignore_ascii_case("unknown"));
        let max_link_speed = read_trimmed(sysfs, &format!("{base}/max_link_speed"))
            .filter(|s| !s.eq_ignore_ascii_case("unknown"));

        let current_link_width = read_link_width(sysfs, &format!("{base}/current_link_width"));
        let max_link_width = read_link_width(sysfs, &format!("{base}/max_link_width"));

        let correctable = sysfs
            .read_to_string(&format!("{base}/aer_dev_correctable"))
            .map(|t| parse_aer_kv_text(&t))
            .unwrap_or_default();
        let nonfatal = sysfs
            .read_to_string(&format!("{base}/aer_dev_nonfatal"))
            .map(|t| parse_aer_kv_text(&t))
            .unwrap_or_default();
        let fatal = sysfs
            .read_to_string(&format!("{base}/aer_dev_fatal"))
            .map(|t| parse_aer_kv_text(&t))
            .unwrap_or_default();

        let root_port_bdf = sysfs
            .read_link(&base)
            .ok()
            .and_then(|target| extract_parent_bdf(&target, &bdf))
            .or_else(|| {
                read_trimmed(sysfs, &format!("{base}/parent_bdf"))
                    .map(|p| normalize_pcie_bdf_entry(&p))
                    .filter(|p| !p.is_empty() && *p != bdf)
            });

        let parent_max_link_width = root_port_bdf.as_deref().and_then(|parent_bdf| {
            read_pcie_parent_max_link_width(sysfs, parent_bdf).or_else(|| {
                let win_safe = parent_bdf.replace(':', "_");
                if win_safe != parent_bdf {
                    read_pcie_parent_max_link_width(sysfs, &win_safe)
                } else {
                    None
                }
            })
        });

        samples.push(PcieDeviceSample {
            bdf,
            root_port_bdf,
            vendor,
            device,
            class,
            current_link_speed,
            max_link_speed,
            current_link_width,
            max_link_width,
            parent_max_link_width,
            aer: PcieAerCounters {
                correctable,
                nonfatal,
                fatal,
            },
        });
    }
    samples
}

/// Probe `/sys/block/*` devices into structured `BlockDeviceSample` records for `collect` and `watch`.
pub(crate) fn collect_block_samples(sysfs: &dyn SysfsAccess) -> Vec<BlockDeviceSample> {
    probe_block_devices(sysfs)
        .into_iter()
        .map(|raw| {
            let ioerr_cnt = raw
                .ioerr_cnt_raw
                .as_deref()
                .and_then(|s| parse_block_ioerr_cnt(s).ok())
                .unwrap_or(0);
            let iodone_cnt = raw
                .iodone_cnt_raw
                .as_deref()
                .and_then(|s| parse_block_ioerr_cnt(s).ok());
            let pcie_bdf = raw
                .pcie_address
                .as_deref()
                .map(|s| normalize_pcie_bdf_entry(s.trim()))
                .filter(|s| !s.is_empty());
            BlockDeviceSample {
                name: raw.name,
                pcie_bdf,
                ioerr_cnt,
                iodone_cnt,
                removable: raw.removable,
                size_sectors: raw.size_sectors,
                scsi_type: raw.scsi_type,
            }
        })
        .collect()
}

pub(crate) fn collect_pcie_aer(
    sysfs: &dyn SysfsAccess,
    events: &mut Vec<FaultEvent>,
    status: &mut Vec<CollectorStatus>,
) {
    let samples = collect_pcie_samples(sysfs);
    if samples.is_empty() {
        status.push(CollectorStatus {
            name: "pcie_aer".to_string(),
            status: CollectorState::Unavailable,
            detail: Some("no PCIe devices under sys/bus/pci/devices".to_string()),
        });
        return;
    }

    let evs = PcieAerMonitorState::evaluate_snapshot(&samples);
    let ev_count = evs.len();
    events.extend(evs);
    status.push(CollectorStatus {
        name: "pcie_aer".to_string(),
        status: CollectorState::Ok,
        detail: Some(format!("{} devices, {} events", samples.len(), ev_count)),
    });
}

pub(crate) fn collect_nvme_and_block(
    sysfs: &RealSysfs,
    events: &mut Vec<FaultEvent>,
    raw_files: &mut Vec<(String, Vec<u8>)>,
    status: &mut Vec<CollectorStatus>,
) -> Option<OsError> {
    // 1. Probe structured /sys/block/* metadata and build non-filtered NVMe ioerr_cnt map
    let block_samples = collect_block_samples(sysfs);
    let total_block_devs = block_samples.len();
    let mut block_ioerrs: BTreeMap<String, u64> = BTreeMap::new();
    for sample in &block_samples {
        if !is_filtered_virtual_or_removable_block(sample) {
            block_ioerrs.insert(sample.name.clone(), sample.ioerr_cnt);
        }
    }

    let mut covered_blocks: HashSet<String> = HashSet::new();
    let mut nvme_devs_checked = 0usize;
    let mut nvme_ioctl_ok = 0usize;
    let mut first_nvme_err: Option<OsError> = None;

    // 2. Hermetic binary fixtures under custom root
    if sysfs.is_custom_root() && sysfs.exists("hwbox_fixture/nvme") {
        if let Ok(devs) = sysfs.list_dir("hwbox_fixture/nvme") {
            for dev in devs {
                let base = format!("hwbox_fixture/nvme/{dev}");
                let _elpe = sysfs
                    .read_bytes(&format!("{base}/identify.bin"))
                    .ok()
                    .and_then(|b| {
                        raw_files.push((format!("nvme/{dev}/identify.bin"), b.clone()));
                        parse_nvme_identify_elpe(&b).ok()
                    });
                let smart = sysfs
                    .read_bytes(&format!("{base}/smart.bin"))
                    .ok()
                    .and_then(|b| {
                        raw_files.push((format!("nvme/{dev}/smart.bin"), b.clone()));
                        parse_nvme_smart_log(&b).ok()
                    });
                let errors = sysfs
                    .read_bytes(&format!("{base}/error_log.bin"))
                    .ok()
                    .and_then(|b| {
                        raw_files.push((format!("nvme/{dev}/error_log.bin"), b.clone()));
                        parse_nvme_error_log(&b).ok()
                    })
                    .unwrap_or_default();
                let bdf = read_trimmed(sysfs, &format!("{base}/bdf.txt"));
                let ioerr =
                    find_nvme_ioerr(&dev, &block_ioerrs, &mut covered_blocks).or_else(|| {
                        sysfs
                            .read_to_string(&format!("{base}/ioerr_cnt.txt"))
                            .ok()
                            .and_then(|s| parse_block_ioerr_cnt(&s).ok())
                    });

                events.extend(nvme_to_fault_events(
                    &dev,
                    bdf.as_deref(),
                    smart.as_ref(),
                    &errors,
                    ioerr,
                ));
                nvme_devs_checked += 1;
            }
        }
    } else if !sysfs.is_custom_root() {
        // 3. Real Linux NVMe controllers via LinuxNvmeDevice (RAE=1)
        if let Ok(devs) = sysfs.list_dir("sys/class/nvme") {
            let transport = LinuxNvmeDevice;
            for dev in devs {
                if !dev.starts_with("nvme") {
                    continue;
                }
                let dev_path = format!("/dev/{dev}");
                let elpe = match transport.identify_controller(&dev_path) {
                    Ok(b) => parse_nvme_identify_elpe(&b).ok().unwrap_or(0),
                    Err(e) => {
                        if first_nvme_err.is_none()
                            && !matches!(e, OsError::NotFound(_) | OsError::UnsupportedPlatform(_))
                        {
                            first_nvme_err = Some(e);
                        }
                        0
                    }
                };
                let smart = match transport.get_log_page(&dev_path, 0x02, 512) {
                    Ok(b) => {
                        nvme_ioctl_ok += 1;
                        parse_nvme_smart_log(&b).ok()
                    }
                    Err(e) => {
                        if first_nvme_err.is_none()
                            && !matches!(e, OsError::NotFound(_) | OsError::UnsupportedPlatform(_))
                        {
                            first_nvme_err = Some(e);
                        }
                        None
                    }
                };
                let err_entries = (usize::from(elpe) + 1).min(64);
                let errors = match transport.get_log_page(&dev_path, 0x01, err_entries * 64) {
                    Ok(b) => parse_nvme_error_log(&b).ok().unwrap_or_default(),
                    Err(e) => {
                        if first_nvme_err.is_none()
                            && !matches!(e, OsError::NotFound(_) | OsError::UnsupportedPlatform(_))
                        {
                            first_nvme_err = Some(e);
                        }
                        Vec::new()
                    }
                };
                let bdf = read_trimmed(sysfs, &format!("sys/class/nvme/{dev}/address"));
                let ioerr = find_nvme_ioerr(&dev, &block_ioerrs, &mut covered_blocks);

                if smart.is_some() || !errors.is_empty() || ioerr.unwrap_or(0) > 0 {
                    events.extend(nvme_to_fault_events(
                        &dev,
                        bdf.as_deref(),
                        smart.as_ref(),
                        &errors,
                        ioerr,
                    ));
                }
                nvme_devs_checked += 1;
            }
        }
    }

    // 4. Evaluate remaining uncovered block devices via static baseline filter (skipping removable/virtual)
    let remaining_samples: Vec<BlockDeviceSample> = block_samples
        .into_iter()
        .filter(|s| !covered_blocks.contains(&s.name))
        .collect();
    let (blk_events, skipped_removable_or_virtual) =
        evaluate_block_ioerr_snapshot(&remaining_samples);
    events.extend(blk_events);

    let nvme_degraded = first_nvme_err.is_some() && nvme_ioctl_ok == 0;
    let st = if nvme_degraded {
        CollectorState::Degraded
    } else if nvme_devs_checked > 0 || total_block_devs > 0 {
        CollectorState::Ok
    } else {
        CollectorState::Unavailable
    };
    let mut detail = format!(
        "{nvme_devs_checked} nvme controllers, {total_block_devs} block devices, skipped_removable_or_virtual={skipped_removable_or_virtual}"
    );
    if let Some(ref err) = first_nvme_err {
        detail.push_str(&format!("; nvme_ioctl_err={err}"));
    }
    status.push(CollectorStatus {
        name: "nvme".to_string(),
        status: st,
        detail: Some(detail),
    });
    if nvme_degraded {
        first_nvme_err
    } else {
        None
    }
}

fn find_nvme_ioerr(
    nvme_ctrl: &str,
    block_ioerrs: &BTreeMap<String, u64>,
    covered: &mut HashSet<String>,
) -> Option<u64> {
    let mut sum = 0u64;
    let mut found = false;
    let ns_prefix = format!("{nvme_ctrl}n");
    for (blk, &cnt) in block_ioerrs {
        if blk == nvme_ctrl || blk.starts_with(&ns_prefix) {
            sum = sum.saturating_add(cnt);
            found = true;
            covered.insert(blk.clone());
        }
    }
    found.then_some(sum)
}

#[allow(clippy::too_many_arguments)]
fn collect_ipmi(
    sysfs: &RealSysfs,
    clock: &dyn Clock,
    prev_sel_record_id: Option<u16>,
    bmc_clock: &mut BmcClockInfo,
    max_sel_record_id: &mut Option<u16>,
    events: &mut Vec<FaultEvent>,
    raw_files: &mut Vec<(String, Vec<u8>)>,
    status: &mut Vec<CollectorStatus>,
) -> Option<OsError> {
    if sysfs.is_custom_root() {
        if !sysfs.exists("hwbox_fixture/ipmi") {
            status.push(CollectorStatus {
                name: "ipmi".to_string(),
                status: CollectorState::Unavailable,
                detail: Some("no fixture hwbox_fixture/ipmi".to_string()),
            });
            return None;
        }

        let mut any_fixture = false;
        let iana_mfg_id = sysfs
            .read_bytes("hwbox_fixture/ipmi/device_id.bin")
            .ok()
            .and_then(|b| {
                any_fixture = true;
                raw_files.push(("ipmi/device_id.bin".to_string(), b.clone()));
                decode_device_id(&b).ok().map(|d| d.iana_mfg_id)
            });

        let chassis = sysfs
            .read_bytes("hwbox_fixture/ipmi/chassis_status.bin")
            .ok()
            .and_then(|b| {
                any_fixture = true;
                raw_files.push(("ipmi/chassis_status.bin".to_string(), b.clone()));
                decode_chassis_status(&b).ok()
            });

        let cause = sysfs
            .read_bytes("hwbox_fixture/ipmi/restart_cause.bin")
            .ok()
            .and_then(|b| {
                any_fixture = true;
                raw_files.push(("ipmi/restart_cause.bin".to_string(), b.clone()));
                decode_restart_cause(&b).ok()
            });

        let _sel_info = sysfs
            .read_bytes("hwbox_fixture/ipmi/sel_info.bin")
            .ok()
            .and_then(|b| {
                any_fixture = true;
                raw_files.push(("ipmi/sel_info.bin".to_string(), b.clone()));
                decode_sel_info(&b).ok()
            });

        if let Ok(b) = sysfs.read_bytes("hwbox_fixture/ipmi/sel_time.bin") {
            any_fixture = true;
            raw_files.push(("ipmi/sel_time.bin".to_string(), b.clone()));
            if let Ok(bmc_now_s) = decode_sel_time(&b) {
                *bmc_clock = calibrate_bmc_clock(clock.now_realtime_s(), bmc_now_s);
            }
        } else if any_fixture {
            bmc_clock.bmc_present = true;
        }

        let sel_records = sysfs
            .read_bytes("hwbox_fixture/ipmi/sel_entries.bin")
            .ok()
            .map(|b| {
                any_fixture = true;
                raw_files.push(("ipmi/sel_entries.bin".to_string(), b.clone()));
                decode_sel_entries_fixture(&b, iana_mfg_id)
            })
            .unwrap_or_default();

        if any_fixture && !bmc_clock.bmc_present {
            bmc_clock.bmc_present = true;
        }
        *max_sel_record_id = sel_records.iter().map(|r| r.record_id).max();

        let evs = ipmi_to_fault_events_with_clock_check(
            chassis.as_ref(),
            cause,
            &sel_records,
            bmc_clock,
            prev_sel_record_id,
        );
        let ev_count = evs.len();
        events.extend(evs);
        let mut detail = format!(
            "fixture IPMI: {} SEL records, {} events",
            sel_records.len(),
            ev_count
        );
        if bmc_clock.dual_clock_detected {
            detail.push_str("; bmc_sel_dual_clock_detected");
        }
        status.push(CollectorStatus {
            name: "ipmi".to_string(),
            status: CollectorState::Ok,
            detail: Some(detail),
        });
        return None;
    }

    // Real Linux IPMI device with 15s deadline and 6-command read-only whitelist.
    let device = match LinuxIpmiDevice::open_default() {
        Ok(d) => d,
        Err(e) => {
            let legacy_state = match e {
                OsError::PermissionDenied(_) | OsError::Timeout(_) => CollectorState::Degraded,
                _ => CollectorState::Unavailable,
            };
            status.push(CollectorStatus {
                name: "ipmi".to_string(),
                status: legacy_state,
                detail: Some(e.to_string()),
            });
            return (!matches!(e, OsError::NotFound(_) | OsError::UnsupportedPlatform(_)))
                .then_some(e);
        }
    };

    let deadline = clock
        .now_monotonic_ns()
        .saturating_add(IPMI_SESSION_DEADLINE_MS * 1_000_000);

    let mut first_ipmi_err: Option<OsError> = None;

    let iana_mfg_id = match device.execute(ReadOnlyIpmiCmd::GetDeviceId, deadline) {
        Ok(b) => decode_device_id(&b).ok().map(|d| d.iana_mfg_id),
        Err(e) => {
            if matches!(e, OsError::Timeout(_) | OsError::PermissionDenied(_)) {
                first_ipmi_err = Some(e);
            }
            None
        }
    };

    let chassis = match device.execute(ReadOnlyIpmiCmd::GetChassisStatus, deadline) {
        Ok(b) => decode_chassis_status(&b).ok(),
        Err(e) => {
            if first_ipmi_err.is_none()
                && matches!(e, OsError::Timeout(_) | OsError::PermissionDenied(_))
            {
                first_ipmi_err = Some(e);
            }
            None
        }
    };

    let cause = match device.execute(ReadOnlyIpmiCmd::GetSystemRestartCause, deadline) {
        Ok(b) => decode_restart_cause(&b).ok(),
        Err(e) => {
            if first_ipmi_err.is_none()
                && matches!(e, OsError::Timeout(_) | OsError::PermissionDenied(_))
            {
                first_ipmi_err = Some(e);
            }
            None
        }
    };

    let _sel_info = device
        .execute(ReadOnlyIpmiCmd::GetSelInfo, deadline)
        .ok()
        .and_then(|b| decode_sel_info(&b).ok());

    if let Ok(b) = device.execute(ReadOnlyIpmiCmd::GetSelTime, deadline) {
        if let Ok(bmc_now_s) = decode_sel_time(&b) {
            *bmc_clock = calibrate_bmc_clock(clock.now_realtime_s(), bmc_now_s);
        }
    } else {
        bmc_clock.bmc_present = true;
    }

    let sel_records = walk_sel_chain(iana_mfg_id, |rec_id| {
        device
            .execute(ReadOnlyIpmiCmd::GetSelEntry { record_id: rec_id }, deadline)
            .map_err(|e| {
                let msg = e.to_string();
                if first_ipmi_err.is_none() {
                    first_ipmi_err = Some(e);
                }
                DecodeError::InvalidFormat {
                    context: "ipmi_sel_fetch",
                    detail: msg,
                }
            })
    })
    .unwrap_or_default();

    *max_sel_record_id = sel_records.iter().map(|r| r.record_id).max();
    let evs = ipmi_to_fault_events_with_clock_check(
        chassis.as_ref(),
        cause,
        &sel_records,
        bmc_clock,
        prev_sel_record_id,
    );
    let ev_count = evs.len();
    events.extend(evs);
    let mut detail = format!("{} SEL records, {} events", sel_records.len(), ev_count);
    if bmc_clock.dual_clock_detected {
        detail.push_str("; bmc_sel_dual_clock_detected");
    }
    if let Some(ref err) = first_ipmi_err {
        detail.push_str(&format!("; ipmi_err={err}"));
        status.push(CollectorStatus {
            name: "ipmi".to_string(),
            status: CollectorState::Degraded,
            detail: Some(detail),
        });
        return first_ipmi_err;
    }
    status.push(CollectorStatus {
        name: "ipmi".to_string(),
        status: CollectorState::Ok,
        detail: Some(detail),
    });
    None
}

fn decode_sel_entries_fixture(bytes: &[u8], iana_mfg_id: Option<u32>) -> Vec<SelRecord> {
    if bytes.is_empty() {
        return Vec::new();
    }
    // Concatenated 19-byte GetSelEntry IPMI responses (cc=0x00, 2B next_id, 16B record).
    let looks_like_19b = bytes.len() % 19 == 0
        && bytes
            .chunks_exact(19)
            .all(|c| c[0] == 0x00 && (c[5] == 0x02 || c[5] >= 0xC0));
    if looks_like_19b {
        let mut out = Vec::new();
        for chunk in bytes.chunks_exact(19) {
            if let Ok(entry) = decode_sel_entry_response(chunk, iana_mfg_id) {
                out.push(entry.record);
            }
        }
        return out;
    }

    // Concatenated 16-byte raw SEL records.
    if bytes.len() % 16 == 0 {
        let mut out = Vec::new();
        for chunk in bytes.chunks_exact(16) {
            if let Ok(rec) = decode_sel_record(chunk, iana_mfg_id) {
                out.push(rec);
            }
        }
        return out;
    }

    // Single GetSelEntry response buffer.
    if bytes.len() >= 19 && bytes[0] == 0x00 {
        if let Ok(entry) = decode_sel_entry_response(bytes, iana_mfg_id) {
            return vec![entry.record];
        }
    }

    Vec::new()
}

struct Boot0KernelHead {
    kmsg_text: Option<String>,
    kmsg_lines: Vec<String>,
    kmsg_matched_amd: bool,
    journal_text: Option<String>,
    journal_lines: Vec<String>,
    journal_matched_amd: bool,
}

impl Boot0KernelHead {
    fn snapshot_text(&self) -> Option<&str> {
        if self.journal_matched_amd && !self.kmsg_matched_amd {
            return self.journal_text.as_deref();
        }
        self.kmsg_text.as_deref().or(self.journal_text.as_deref())
    }
}

fn acquire_boot0_kernel_head(sysfs: &RealSysfs) -> Boot0KernelHead {
    let kmsg_text = read_boot_kmsg_head(sysfs, SNAPSHOT_BOOT0_HEAD_BYTES)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let kmsg_lines: Vec<String> = kmsg_text
        .as_deref()
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default();
    let kmsg_matched_amd = extract_amd_s5_from_log_lines(&kmsg_lines).is_some();

    let journal_text = if !kmsg_matched_amd {
        if sysfs.is_custom_root() {
            sysfs
                .read_bytes_bounded(
                    "hwbox_fixture/journal_boot0_kernel.log",
                    SNAPSHOT_BOOT0_HEAD_BYTES.saturating_add(4),
                )
                .ok()
                .map(|b| {
                    let s = String::from_utf8_lossy(&b);
                    truncate_utf8_bytes(&s, SNAPSHOT_BOOT0_HEAD_BYTES)
                })
                .filter(|s| !s.trim().is_empty())
        } else {
            read_current_boot_kernel_journal_head(400, SNAPSHOT_BOOT0_HEAD_BYTES, 1_000)
                .ok()
                .filter(|s| !s.trim().is_empty())
        }
    } else {
        None
    };

    let journal_lines: Vec<String> = journal_text
        .as_deref()
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default();
    let journal_matched_amd = extract_amd_s5_from_log_lines(&journal_lines).is_some();

    Boot0KernelHead {
        kmsg_text,
        kmsg_lines,
        kmsg_matched_amd,
        journal_text,
        journal_lines,
        journal_matched_amd,
    }
}

fn is_amd_fault_flag(flag: &str) -> bool {
    matches!(
        flag,
        "THERMAL_TRIP"
            | "INT_THERMAL_TRIP"
            | "SYNC_FLOOD"
            | "TRIPLE_FAULT"
            | "WATCHDOG_RST"
            | "PWR_GOOD_FAIL"
    )
}

#[cfg(test)]
fn collect_chipset_reset(
    sysfs: &dyn SysfsAccess,
    log_lines: &[String],
    events: &mut Vec<FaultEvent>,
    status: &mut Vec<CollectorStatus>,
) {
    collect_chipset_reset_with_source(sysfs, log_lines, "amd_kmsg_log", events, status);
}

fn collect_chipset_reset_with_source(
    sysfs: &dyn SysfsAccess,
    log_lines: &[String],
    log_source: &str,
    events: &mut Vec<FaultEvent>,
    status: &mut Vec<CollectorStatus>,
) {
    match probe_chipset_reset_with_logs_and_source(sysfs, log_lines, log_source) {
        ChipsetResetStatus::Ok(reading) => {
            let emitted = match reading.platform {
                ChipsetPlatform::IntelPch => {
                    let decoded = match (reading.gen_pmcon_a, reading.gen_pmcon_b) {
                        (Some(pmcon_a), Some(pmcon_b)) => {
                            Some(decode_intel_gen_pmcon(pmcon_a, pmcon_b))
                        }
                        _ => None,
                    };
                    intel_chipset_reset_to_fault_events(
                        &reading.bdf,
                        reading.vendor_id,
                        reading.device_id,
                        decoded.as_ref(),
                        reading.watchdog_identity.as_deref(),
                        reading.watchdog_bootstatus,
                    )
                }
                ChipsetPlatform::AmdFch => {
                    let decoded = reading
                        .amd_s5_reset_status
                        .map(decode_amd_fch_s5_reset_status);
                    amd_chipset_reset_to_fault_events_with_raw(
                        &reading.bdf,
                        reading.vendor_id,
                        reading.device_id,
                        decoded.as_ref(),
                        reading.watchdog_identity.as_deref(),
                        reading.watchdog_bootstatus,
                        &reading.source,
                        reading.raw_line.as_deref(),
                    )
                }
            };
            let emitted_count = emitted.len();
            events.extend(emitted);
            let detail = match reading.platform {
                ChipsetPlatform::IntelPch => format!(
                    "platform=intel_pch bdf={} source={} status_reg=0x{:08x} events={emitted_count}",
                    reading.bdf, reading.source, reading.status_reg
                ),
                ChipsetPlatform::AmdFch => {
                    let mut fault_flags: Vec<String> = Vec::new();
                    let mut info_flags: Vec<String> = Vec::new();
                    for f in &reading.flags {
                        if is_amd_fault_flag(f) {
                            fault_flags.push(f.to_ascii_lowercase());
                        } else {
                            info_flags.push(f.to_ascii_lowercase());
                        }
                    }
                    let fault_desc = if fault_flags.is_empty() {
                        if info_flags.is_empty() {
                            "fault_bits=none".to_string()
                        } else {
                            format!("fault_bits=none ({})", info_flags.join(","))
                        }
                    } else {
                        format!("fault_bits={}", fault_flags.join(","))
                    };
                    format!(
                        "platform=amd_fch bdf={} source={} status_reg=0x{:08x} {fault_desc} events={emitted_count}",
                        reading.bdf, reading.source, reading.status_reg
                    )
                }
            };
            status.push(CollectorStatus {
                name: "chipset_reset".to_string(),
                status: CollectorState::Ok,
                detail: Some(detail),
            });
        }
        ChipsetResetStatus::PermissionDenied { bdf, reason } => {
            status.push(CollectorStatus {
                name: "chipset_reset".to_string(),
                status: CollectorState::Degraded,
                detail: Some(format!(
                    "permission_denied bdf={bdf}: {reason} (run as root to read PCI config space)"
                )),
            });
        }
        ChipsetResetStatus::SkippedLockdown { mode } => {
            status.push(CollectorStatus {
                name: "chipset_reset".to_string(),
                status: CollectorState::Skipped,
                detail: Some(format!("skipped_lockdown:{mode}")),
            });
        }
        ChipsetResetStatus::SkippedRequiresKernelInterface { reason } => {
            status.push(CollectorStatus {
                name: "chipset_reset".to_string(),
                status: CollectorState::Skipped,
                detail: Some(reason),
            });
        }
        ChipsetResetStatus::Unavailable { reason } => {
            status.push(CollectorStatus {
                name: "chipset_reset".to_string(),
                status: CollectorState::Unavailable,
                detail: Some(reason),
            });
        }
    }
}

fn read_proc_stat_btime(sysfs: &dyn SysfsAccess) -> Option<i64> {
    let text = sysfs.read_to_string("proc/stat").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            if let Ok(ts) = rest.trim().parse::<i64>() {
                if ts > 0 {
                    return Some(ts);
                }
            }
        }
    }
    None
}

pub(crate) fn slice_blackbox_tail_ring_bytes(frames: &[IngestFrameV1]) -> (Vec<u8>, usize) {
    if frames.is_empty() {
        return (Vec::new(), 0);
    }

    let mut ordered: Vec<&IngestFrameV1> = frames.iter().collect();
    ordered.sort_by_key(|f| (f.seq, f.mono_ns));

    let anchor = ordered[ordered.len() - 1];
    let mut picked: Vec<&IngestFrameV1> =
        Vec::with_capacity(ordered.len().min(SNAPSHOT_BLACKBOX_MAX_FRAMES));
    picked.push(anchor);

    const WALL_SKEW_NS: i64 = 2_000_000_000;
    let mut prev_mono = anchor.mono_ns;

    for &f in ordered[..ordered.len() - 1].iter().rev() {
        if picked.len() >= SNAPSHOT_BLACKBOX_MAX_FRAMES {
            break;
        }
        if anchor.wall_ns > 0 {
            if f.wall_ns <= 0 {
                continue;
            }
            if f.wall_ns > anchor.wall_ns {
                if f.wall_ns.saturating_sub(anchor.wall_ns) <= WALL_SKEW_NS {
                    picked.push(f);
                }
                continue;
            }
            let delta = u64::try_from(anchor.wall_ns.saturating_sub(f.wall_ns)).unwrap_or(u64::MAX);
            if delta <= SNAPSHOT_BLACKBOX_WINDOW_NS {
                picked.push(f);
            } else {
                break;
            }
        } else {
            if f.mono_ns > prev_mono {
                break;
            }
            if anchor.mono_ns.saturating_sub(f.mono_ns) <= SNAPSHOT_BLACKBOX_WINDOW_NS {
                picked.push(f);
                prev_mono = f.mono_ns;
            } else {
                break;
            }
        }
    }

    picked.reverse();
    let count = picked.len();
    let mut bytes = Vec::with_capacity(count * hwbox_proto::ingest::FRAME_SIZE);
    for f in picked {
        bytes.extend_from_slice(&f.encode());
    }
    (bytes, count)
}

fn take_first_lines_utf8(text: &str, max_lines: usize, max_bytes: usize) -> String {
    if max_lines == 0 || max_bytes == 0 {
        return String::new();
    }
    let mut out = String::new();
    for line in text.lines().take(max_lines) {
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        if line.len() < remaining {
            out.push_str(line);
            out.push('\n');
        } else {
            out.push_str(&truncate_utf8_bytes(line, remaining));
            break;
        }
    }
    out
}

fn take_last_lines_utf8(text: &str, max_lines: usize, max_bytes: usize) -> String {
    if max_lines == 0 || max_bytes == 0 {
        return String::new();
    }
    let all_lines: Vec<&str> = text.lines().collect();
    let start = all_lines.len().saturating_sub(max_lines);
    let tail = &all_lines[start..];

    let mut chosen_rev: Vec<&str> = Vec::with_capacity(tail.len());
    let mut used = 0usize;
    for &line in tail.iter().rev() {
        let line_bytes = line.len().saturating_add(1);
        if used + line_bytes > max_bytes {
            if chosen_rev.is_empty() {
                return truncate_utf8_bytes(line, max_bytes);
            }
            break;
        }
        chosen_rev.push(line);
        used += line_bytes;
    }
    chosen_rev.reverse();
    let mut out = String::with_capacity(used);
    for line in chosen_rev {
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn record_raw_snapshot(
    entries: &mut Vec<RawSnapshotEntry>,
    remaining_budget: &mut usize,
    raw_files: &mut Vec<(String, Vec<u8>)>,
    filename: &str,
    data: Option<Vec<u8>>,
    ok_detail: Option<String>,
    unavail_detail: &str,
) {
    match data {
        Some(bytes) if !bytes.is_empty() => {
            if bytes.len() <= *remaining_budget {
                let len = bytes.len();
                *remaining_budget -= len;
                raw_files.push((filename.to_string(), bytes));
                entries.push(RawSnapshotEntry {
                    filename: filename.to_string(),
                    status: CollectorState::Ok,
                    bytes: len,
                    detail: ok_detail,
                });
            } else {
                entries.push(RawSnapshotEntry {
                    filename: filename.to_string(),
                    status: CollectorState::Skipped,
                    bytes: 0,
                    detail: Some("512 KiB raw snapshot budget exhausted".to_string()),
                });
            }
        }
        _ => {
            entries.push(RawSnapshotEntry {
                filename: filename.to_string(),
                status: CollectorState::Unavailable,
                bytes: 0,
                detail: Some(unavail_detail.to_string()),
            });
        }
    }
}

fn merge_software_faults(sources: &[(&str, &str)]) -> Vec<SoftwareFaultRecord> {
    let mut out: Vec<SoftwareFaultRecord> = Vec::new();
    for &(src, text) in sources {
        if text.trim().is_empty() {
            continue;
        }
        for rec in parse_software_faults(src, text) {
            if let Some(existing) = out.iter_mut().find(|e| {
                e.kind == rec.kind
                    && (e.cpu_id == rec.cpu_id || e.cpu_id.is_none() || rec.cpu_id.is_none())
                    && (e.task_comm == rec.task_comm
                        || e.task_comm.is_none()
                        || rec.task_comm.is_none())
                    && (e.culprit_module == rec.culprit_module
                        || e.culprit_module.is_none()
                        || rec.culprit_module.is_none())
                    && (e.rip_symbol == rec.rip_symbol
                        || e.rip_symbol.is_none()
                        || rec.rip_symbol.is_none())
                    && (e.cr2_hex == rec.cr2_hex || e.cr2_hex.is_none() || rec.cr2_hex.is_none())
            }) {
                if existing.cpu_id.is_none() && rec.cpu_id.is_some() {
                    existing.cpu_id = rec.cpu_id;
                }
                if existing.task_comm.is_none() && rec.task_comm.is_some() {
                    existing.task_comm = rec.task_comm;
                }
                if existing.culprit_module.is_none() && rec.culprit_module.is_some() {
                    existing.culprit_module = rec.culprit_module;
                    existing.suspected_hw_corruption = false;
                    existing.hw_corruption_reason = None;
                }
                if existing.rip_symbol.is_none() && rec.rip_symbol.is_some() {
                    existing.rip_symbol = rec.rip_symbol;
                }
                if existing.cr2_hex.is_none() && rec.cr2_hex.is_some() {
                    existing.cr2_hex = rec.cr2_hex;
                }
                if existing.rsp_hex.is_none() && rec.rsp_hex.is_some() {
                    existing.rsp_hex = rec.rsp_hex;
                }
                if !existing.suspected_hw_corruption
                    && existing.culprit_module.is_none()
                    && rec.suspected_hw_corruption
                {
                    existing.suspected_hw_corruption = true;
                    existing.hw_corruption_reason = rec.hw_corruption_reason;
                }
                continue;
            }
            if out.len() < 16 {
                out.push(rec);
            }
        }
    }
    out
}

pub(crate) fn detect_psu_redundancy_reported(
    blackbox_frames: &[IngestFrameV1],
    has_provider_baseline: bool,
) -> Option<bool> {
    let mut saw_ok_with_psu_context = false;
    for f in blackbox_frames {
        if f.frame_type != FRAME_TYPE_TELEMETRY || !f.has_presence(PRESENCE_THROTTLE) {
            continue;
        }
        if (f.throttle_flags & THROTTLE_PSU_REDUNDANCY_LOST) != 0 {
            return Some(false);
        }
        if f.has_presence(PRESENCE_PSU_INPUT) || has_provider_baseline {
            saw_ok_with_psu_context = true;
        }
    }
    saw_ok_with_psu_context.then_some(true)
}

fn collect_bounded_raw_snapshots(
    sysfs: &RealSysfs,
    blackbox_frames: &[IngestFrameV1],
    journal_prev_text: Option<&str>,
    prev_boot_kernel_err_raw: Option<&str>,
    boot0_text: Option<&str>,
    wtmp_summary: Option<&WtmpSummary>,
    raw_files: &mut Vec<(String, Vec<u8>)>,
) -> Vec<RawSnapshotEntry> {
    let mut entries = Vec::with_capacity(6);
    let mut remaining_budget = NEW_RAW_SNAPSHOTS_BUDGET_BYTES;

    // 1. blackbox_prev_tail.ring (<= 600 frames within 300s, <= 153,600 B)
    let (ring_bytes, ring_count) = slice_blackbox_tail_ring_bytes(blackbox_frames);
    record_raw_snapshot(
        &mut entries,
        &mut remaining_budget,
        raw_files,
        "blackbox_prev_tail.ring",
        (!ring_bytes.is_empty()).then_some(ring_bytes),
        Some(format!("{ring_count} frames")),
        "no matched blackbox frames",
    );

    // 2. prev_boot_journal_tail.log (last 120 lines, <= 64 KiB)
    let tail_cap = remaining_budget.min(SNAPSHOT_JOURNAL_TAIL_BYTES);
    let journal_tail_raw = if sysfs.is_custom_root() {
        sysfs
            .read_to_string("var/log/journal_prev_tail.log")
            .ok()
            .or_else(|| journal_prev_text.map(str::to_string))
    } else {
        read_previous_journald_tail(SNAPSHOT_JOURNAL_TAIL_LINES, tail_cap, 2_000).ok()
    };
    let journal_tail_bytes = journal_tail_raw
        .map(|s| take_last_lines_utf8(&s, SNAPSHOT_JOURNAL_TAIL_LINES, tail_cap))
        .filter(|s| !s.is_empty())
        .map(String::into_bytes);
    record_raw_snapshot(
        &mut entries,
        &mut remaining_budget,
        raw_files,
        "prev_boot_journal_tail.log",
        journal_tail_bytes,
        Some("previous boot trailing journal lines".to_string()),
        "previous boot journal tail unavailable",
    );

    // 3. prev_boot_kernel_err.log (last 100 warning..emerg lines, <= 64 KiB)
    let kerr_cap = remaining_budget.min(SNAPSHOT_KERNEL_ERR_BYTES);
    let kerr_bytes = prev_boot_kernel_err_raw
        .map(|s| take_last_lines_utf8(s, SNAPSHOT_KERNEL_ERR_LINES, kerr_cap))
        .filter(|s| !s.is_empty())
        .map(String::into_bytes);
    record_raw_snapshot(
        &mut entries,
        &mut remaining_budget,
        raw_files,
        "prev_boot_kernel_err.log",
        kerr_bytes,
        Some("previous boot warning..emerg kernel journal".to_string()),
        "previous boot kernel error journal unavailable",
    );

    // 4. curr_boot_kernel_head.log (first 250 lines, <= 64 KiB, shared with boot0 AMD probe)
    let boot0_cap = remaining_budget.min(SNAPSHOT_BOOT0_HEAD_BYTES);
    let boot0_bytes = boot0_text
        .map(|s| take_first_lines_utf8(s, SNAPSHOT_BOOT0_HEAD_LINES, boot0_cap))
        .filter(|s| !s.is_empty())
        .map(String::into_bytes);
    record_raw_snapshot(
        &mut entries,
        &mut remaining_budget,
        raw_files,
        "curr_boot_kernel_head.log",
        boot0_bytes,
        Some("current boot early kernel log head".to_string()),
        "current boot kernel log head unavailable",
    );

    // 5. wtmp_recent.json (last 10 wtmp lifecycle records, <= 32 KiB)
    let wtmp_cap = remaining_budget.min(SNAPSHOT_WTMP_RECENT_BYTES);
    let wtmp_bytes = wtmp_summary.and_then(|summary| {
        let mut limit = 10usize;
        while limit > 0 {
            let recs = recent_wtmp_records(summary, limit);
            if recs.is_empty() {
                return None;
            }
            if let Ok(mut buf) = serde_json::to_vec_pretty(&recs) {
                buf.push(b'\n');
                if buf.len() <= wtmp_cap {
                    return Some(buf);
                }
            }
            limit /= 2;
        }
        None
    });
    record_raw_snapshot(
        &mut entries,
        &mut remaining_budget,
        raw_files,
        "wtmp_recent.json",
        wtmp_bytes,
        Some("recent wtmp boot/shutdown lifecycle records".to_string()),
        "wtmp records unavailable",
    );

    // 6. hwmon_snapshot.txt (pure sysfs walk, <= 32 KiB, 0 subprocesses)
    let hwmon_cap = remaining_budget.min(SNAPSHOT_HWMON_BYTES);
    let hwmon_bytes = probe_hwmon_snapshot(sysfs, hwmon_cap).map(String::into_bytes);
    record_raw_snapshot(
        &mut entries,
        &mut remaining_budget,
        raw_files,
        "hwmon_snapshot.txt",
        hwmon_bytes,
        Some("sysfs hwmon sensor snapshot".to_string()),
        "sys/class/hwmon sensors unavailable",
    );

    entries
}

fn read_u64_sysfs(sysfs: &dyn SysfsAccess, rel: &str) -> Option<u64> {
    sysfs.read_to_string(rel).ok()?.trim().parse::<u64>().ok()
}

fn read_trimmed(sysfs: &dyn SysfsAccess, rel: &str) -> Option<String> {
    let s = sysfs.read_to_string(rel).ok()?;
    let clean = sanitize_control_chars(s.trim());
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn read_link_width(sysfs: &dyn SysfsAccess, rel: &str) -> Option<u32> {
    let raw = read_trimmed(sysfs, rel)?;
    let stripped = raw
        .strip_prefix('x')
        .or_else(|| raw.strip_prefix('X'))
        .unwrap_or(&raw);
    let w = stripped.parse::<u32>().ok()?;
    if w == 0 || w == 255 {
        None
    } else {
        Some(w)
    }
}

fn normalize_pcie_bdf_entry(raw: &str) -> String {
    let trimmed = raw.trim();
    if is_pci_bdf(trimmed) {
        return trimmed.to_ascii_lowercase();
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 12
        && bytes[4] == b'_'
        && bytes[7] == b'_'
        && bytes[10] == b'.'
        && bytes[0..4].iter().all(u8::is_ascii_hexdigit)
        && bytes[5..7].iter().all(u8::is_ascii_hexdigit)
        && bytes[8..10].iter().all(u8::is_ascii_hexdigit)
        && bytes[11].is_ascii_hexdigit()
    {
        return format!(
            "{}:{}:{}.{}",
            &trimmed[0..4],
            &trimmed[5..7],
            &trimmed[8..10],
            &trimmed[11..12]
        )
        .to_ascii_lowercase();
    }
    trimmed.to_string()
}

fn extract_parent_bdf(link_target: &str, self_bdf: &str) -> Option<String> {
    let self_norm = normalize_pcie_bdf_entry(self_bdf);
    let mut parent = None;
    for seg in link_target.split(['/', '\\']) {
        let norm = normalize_pcie_bdf_entry(seg);
        if norm == self_norm {
            break;
        }
        if is_pci_bdf(&norm) {
            parent = Some(norm);
        }
    }
    parent
}

fn is_pci_bdf(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 12 {
        return false;
    }
    bytes[4] == b':'
        && bytes[7] == b':'
        && bytes[10] == b'.'
        && bytes[0..4].iter().all(u8::is_ascii_hexdigit)
        && bytes[5..7].iter().all(u8::is_ascii_hexdigit)
        && bytes[8..10].iter().all(u8::is_ascii_hexdigit)
        && bytes[11].is_ascii_hexdigit()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hwbox_os::MockClock;
    use hwbox_proto::report::{RebootCategory, VerdictPriority};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COLLECT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COLLECT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-collect-test-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_fixture(root: &std::path::Path, rel: &str, bytes: &[u8]) {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(full, bytes).expect("write fixture");
    }

    #[test]
    fn collect_idempotent_lockdown_bert_degraded_and_watchdog_p3() {
        let base = temp_dir("idempotent");
        let sysfs_root = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(&sysfs_root).expect("mkdir sysroot");

        write_fixture(
            &sysfs_root,
            "proc/sys/kernel/random/boot_id",
            b"11111111-2222-3333-4444-555555555555\n",
        );
        write_fixture(&sysfs_root, "proc/sys/kernel/hostname", b"node-sim-01\n");
        write_fixture(&sysfs_root, "proc/sys/kernel/osrelease", b"6.6.0-sim\n");
        write_fixture(
            &sysfs_root,
            "sys/kernel/security/lockdown",
            b"none [integrity] confidentiality\n",
        );
        write_fixture(
            &sysfs_root,
            "sys/class/watchdog/watchdog0/bootstatus",
            b"0x20\n",
        );
        // BERT header present WITHOUT data/BERT -> must mark bert_data_unavailable_old_kernel
        let mut bert = vec![0u8; 48];
        bert[0..4].copy_from_slice(b"BERT");
        bert[4..8].copy_from_slice(&48u32.to_le_bytes());
        let sum: u8 = bert.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        bert[9] = 0u8.wrapping_sub(sum);
        write_fixture(&sysfs_root, "sys/firmware/acpi/tables/BERT", &bert);

        let sysfs = RealSysfs::with_root(&sysfs_root);
        let run_dir = base.join("run");
        fs::create_dir_all(&run_dir).expect("mkdir run");
        let sentinel_sock = run_dir.join("ingest.sock");
        fs::write(&sentinel_sock, b"live-watch-socket-sentinel").expect("write sentinel");

        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 100));
        let cfg = HwboxConfig {
            state_dir,
            run_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };

        // First collect saves incident
        let first = run_collect_with(&cfg, &sysfs, clock.clone(), false).expect("first collect");
        assert!(
            sentinel_sock.is_file(),
            "hwbox collect must never unlink or delete an existing ingest.sock"
        );
        let CollectOutcome::Saved { report, .. } = first else {
            panic!("expected Saved on first collect");
        };
        assert_eq!(report.host.hostname, "node-sim-01");
        assert_eq!(report.host.lockdown, "integrity");
        assert_eq!(report.verdict.priority, VerdictPriority::P3);
        assert_eq!(report.verdict.category, RebootCategory::WatchdogTimeout);
        assert!(report.collectors_status.iter().any(|c| {
            c.name == "acpi_bert"
                && c.status == CollectorState::Degraded
                && c.detail.as_deref() == Some("bert_data_unavailable_old_kernel")
        }));
        assert!(report
            .collectors_status
            .iter()
            .any(|c| { c.name == "chipset_reset" && c.status == CollectorState::Skipped }));

        // Second collect with same boot_id and force=false skips idempotently
        let second = run_collect_with(&cfg, &sysfs, clock.clone(), false).expect("second collect");
        assert!(matches!(
            second,
            CollectOutcome::SkippedAlreadyCollected { .. }
        ));

        // Third collect with force=true saves a second distinct incident
        let third = run_collect_with(&cfg, &sysfs, clock, true).expect("third collect");
        let CollectOutcome::Saved {
            report: report2, ..
        } = third
        else {
            panic!("expected Saved on --force collect");
        };
        assert_ne!(report.incident_id, report2.incident_id);
        assert!(report.incident_id < report2.incident_id);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sel_fixture_decoder_handles_19b_responses_and_16b_raw_records() {
        // 16-byte standard SEL record: record_id=1, type=0x02, sensor_type=0x07 (Processor), offset=0x01 (Thermal Trip)
        let mut rec16 = [0u8; 16];
        rec16[0..2].copy_from_slice(&1u16.to_le_bytes());
        rec16[2] = 0x02;
        rec16[3..7].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        rec16[10] = 0x07;
        rec16[11] = 0x01;
        rec16[12] = 0x6F;
        rec16[13] = 0x01;

        let from_16 = decode_sel_entries_fixture(&rec16, None);
        assert_eq!(from_16.len(), 1);
        assert_eq!(from_16[0].record_id, 1);

        let mut resp19 = Vec::with_capacity(19);
        resp19.push(0x00); // completion code OK
        resp19.extend_from_slice(&0xFFFFu16.to_le_bytes());
        resp19.extend_from_slice(&rec16);

        let from_19 = decode_sel_entries_fixture(&resp19, None);
        assert_eq!(from_19.len(), 1);
        assert_eq!(from_19[0].record_id, 1);
    }

    #[test]
    fn collect_pcie_samples_normalizes_underscore_bdf_and_reads_parent_max_width() {
        let base = temp_dir("pcie-parent");
        let sysroot = base.join("sysroot");
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_16_00.0/class",
            b"0x060400\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_16_00.0/max_link_width",
            b"4\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_16_00.0/current_link_width",
            b"4\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_17_00.0/class",
            b"0x020000\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_17_00.0/max_link_width",
            b"8\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_17_00.0/current_link_width",
            b"4\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_17_00.0/parent_bdf",
            b"0000_16_00.0\n",
        );

        let sysfs = RealSysfs::with_root(&sysroot);
        let samples = collect_pcie_samples(&sysfs);
        assert_eq!(samples.len(), 2);

        let ep = samples
            .iter()
            .find(|s| s.bdf == "0000:17:00.0")
            .expect("normalized endpoint BDF");
        assert_eq!(ep.root_port_bdf.as_deref(), Some("0000:16:00.0"));
        assert_eq!(ep.max_link_width, Some(8));
        assert_eq!(ep.current_link_width, Some(4));
        assert_eq!(ep.parent_max_link_width, Some(4));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn filter_blackbox_frames_strict_boot_id_isolation() {
        let f_a1 =
            IngestFrameV1::new_telemetry(1, "boot-a", 10_000_000_000, 1_700_000_010_000_000_000);
        let f_a2 =
            IngestFrameV1::new_telemetry(2, "boot-a", 20_000_000_000, 1_700_000_020_000_000_000);
        let f_b1 =
            IngestFrameV1::new_telemetry(3, "boot-b", 5_000_000_000, 1_700_000_105_000_000_000);
        let f_c1 =
            IngestFrameV1::new_telemetry(4, "boot-c", 8_000_000_000, 1_700_000_208_000_000_000);

        // 1. boot_changed=true with known prev_boot_id -> strictly keeps ONLY prev_boot_id
        let matched_prev = filter_blackbox_frames_for_collect(
            vec![f_a1.clone(), f_a2.clone(), f_b1.clone()],
            Some("boot-a"),
            "boot-b",
            true,
        );
        assert_eq!(matched_prev.len(), 2);
        assert!(matched_prev
            .iter()
            .all(|f| f.boot_id_hash == boot_id_hash("boot-a")));

        // 2. boot_changed=true with prev_boot_id having 0 frames -> empty (ZERO bleed from current boot!)
        let zero_bleed =
            filter_blackbox_frames_for_collect(vec![f_b1.clone()], Some("boot-a"), "boot-b", true);
        assert!(zero_bleed.is_empty());

        // 3. boot_changed=true with prev_boot_id=None -> selects latest non-current boot group (boot-b)
        let latest_non_curr = filter_blackbox_frames_for_collect(
            vec![f_a1.clone(), f_b1.clone(), f_c1.clone()],
            None,
            "boot-c",
            true,
        );
        assert_eq!(latest_non_curr.len(), 1);
        assert_eq!(latest_non_curr[0].boot_id_hash, boot_id_hash("boot-b"));

        // 4. boot_changed=false (same-boot --force) -> keeps ONLY current_boot_id
        let same_boot =
            filter_blackbox_frames_for_collect(vec![f_a1, f_b1], Some("boot-b"), "boot-b", false);
        assert_eq!(same_boot.len(), 1);
        assert_eq!(same_boot[0].boot_id_hash, boot_id_hash("boot-b"));
    }

    #[test]
    fn collect_records_dropin_baseline_degraded_when_ok_pointer_false() {
        let base = temp_dir("baseline-degraded");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        let providers_dir = base.join("providers.d");
        fs::create_dir_all(&providers_dir).expect("mkdir providers.d");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            b"33333333-4444-5555-6666-777777777777\n",
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-01\n");

        let bad_json = base.join("baseline_not_ok.json");
        fs::write(&bad_json, r#"{"ok":false,"error":"sensor_unavailable"}"#)
            .expect("write baseline json");

        let cmd_args: Vec<String> = {
            #[cfg(windows)]
            {
                let sys_root =
                    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
                let cmd = PathBuf::from(sys_root).join("System32").join("cmd.exe");
                vec![
                    cmd.to_string_lossy().into_owned(),
                    "/C".to_string(),
                    "type".to_string(),
                    bad_json.to_string_lossy().into_owned(),
                ]
            }
            #[cfg(not(windows))]
            {
                let cat = fs::canonicalize("/bin/cat")
                    .or_else(|_| fs::canonicalize("/usr/bin/cat"))
                    .expect("locate cat");
                vec![
                    cat.to_string_lossy().into_owned(),
                    bad_json.to_string_lossy().into_owned(),
                ]
            }
        };

        let toml_cmd: Vec<String> = cmd_args
            .iter()
            .map(|s| serde_json::to_string(s).unwrap())
            .collect();
        let toml_body = format!(
            "name = \"sim-baseline-notok\"\npriority = 10\nenabled = true\nrequire_root_owned = false\ntimeout_ms = 2000\nok_pointer = \"/ok\"\ncommand = [{}]\nbaseline_command = [{}]\n\n[map]\npkg_power_w = \"/pkg_w\"\n",
            toml_cmd.join(", "),
            toml_cmd.join(", ")
        );
        fs::write(providers_dir.join("10-sim.toml"), toml_body).expect("write provider toml");

        let cfg = HwboxConfig {
            state_dir,
            run_dir: base.join("run"),
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 100));

        let out = run_collect_with(&cfg, &sysfs, clock, false).expect("collect");
        let CollectOutcome::Saved { report, .. } = out else {
            panic!("expected Saved outcome");
        };

        assert!(
            report.baseline_snapshot.is_none(),
            "ok_pointer == false must not populate baseline_snapshot"
        );
        let status = report
            .collectors_status
            .iter()
            .find(|c| c.name == "dropin_baseline")
            .expect("expected dropin_baseline CollectorStatus");
        assert_eq!(status.status, CollectorState::Degraded);
        assert!(
            status
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("sim-baseline-notok"),
            "expected provider error detail, got {:?}",
            status.detail
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_chipset_reset_intel_pch_and_amd_fch_end_to_end() {
        // 1a. Intel C620 PMC (00:1f.2, 0xA1A1, class 0x058000) with GEN_PMCON_B PWR_FLR -> P1 PowerLoss
        let base_intel = temp_dir("chipset-intel-c620-pwrflr");
        let sysroot = base_intel.join("sysroot");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            b"44444444-5555-6666-7777-888888888888\n",
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-01\n");
        write_fixture(
            &sysroot,
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_1f.2/vendor",
            b"0x8086\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_1f.2/device",
            b"0xa1a1\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_1f.2/class",
            b"0x058000\n",
        );
        let mut cfg_space = vec![0u8; 256];
        cfg_space[0xA4..0xA8].copy_from_slice(&(1u32 << 1).to_le_bytes()); // PWR_FLR
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_1f.2/config",
            &cfg_space,
        );

        let cfg = HwboxConfig {
            state_dir: base_intel.join("state"),
            run_dir: base_intel.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 100));
        let CollectOutcome::Saved { report, .. } =
            run_collect_with(&cfg, &sysfs, clock, false).expect("intel c620 collect")
        else {
            panic!("expected Saved for Intel C620 PMC");
        };
        assert_eq!(report.verdict.priority, VerdictPriority::P1);
        assert_eq!(report.verdict.category, RebootCategory::PowerLoss);
        assert!(report.events.iter().any(|e| e.code == "CHIPSET_PWR_FLR"));
        assert!(report
            .collectors_status
            .iter()
            .any(|c| c.name == "chipset_reset" && c.status == CollectorState::Ok));
        let _ = fs::remove_dir_all(&base_intel);

        // 1b. Intel Legacy C610 (00:1f.0, 0x8D44, class 0x060100) with PWR_FLR -> P1 PowerLoss
        let base_c610 = temp_dir("chipset-intel-c610-pwrflr");
        let sysroot_c610 = base_c610.join("sysroot");
        write_fixture(
            &sysroot_c610,
            "proc/sys/kernel/random/boot_id",
            b"44444444-5555-6666-7777-888888888889\n",
        );
        write_fixture(&sysroot_c610, "proc/sys/kernel/hostname", b"node-sim-01\n");
        write_fixture(
            &sysroot_c610,
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );
        write_fixture(
            &sysroot_c610,
            "sys/bus/pci/devices/0000_00_1f.0/vendor",
            b"0x8086\n",
        );
        write_fixture(
            &sysroot_c610,
            "sys/bus/pci/devices/0000_00_1f.0/device",
            b"0x8d44\n",
        );
        write_fixture(
            &sysroot_c610,
            "sys/bus/pci/devices/0000_00_1f.0/class",
            b"0x060100\n",
        );
        let mut c610_cfg = vec![0u8; 256];
        c610_cfg[0xA4..0xA6].copy_from_slice(&0x0002u16.to_le_bytes()); // PWR_FLR
        c610_cfg[0xA6..0xA8].copy_from_slice(&0x0006u16.to_le_bytes()); // GEN_PMCON_LOCK
        write_fixture(
            &sysroot_c610,
            "sys/bus/pci/devices/0000_00_1f.0/config",
            &c610_cfg,
        );
        let cfg_c610 = HwboxConfig {
            state_dir: base_c610.join("state"),
            run_dir: base_c610.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs_c610 = RealSysfs::with_root(&sysroot_c610);
        let clock_c610: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 100));
        let CollectOutcome::Saved {
            report: c610_report,
            ..
        } = run_collect_with(&cfg_c610, &sysfs_c610, clock_c610, false)
            .expect("intel c610 collect")
        else {
            panic!("expected Saved for Intel C610");
        };
        assert_eq!(c610_report.verdict.priority, VerdictPriority::P1);
        assert_eq!(c610_report.verdict.category, RebootCategory::PowerLoss);
        assert!(c610_report
            .events
            .iter()
            .any(|e| e.code == "CHIPSET_PWR_FLR"));
        assert!(!c610_report
            .events
            .iter()
            .any(|e| e.code == "CHIPSET_THERMAL_TRIP"));
        let _ = fs::remove_dir_all(&base_c610);

        // 1c. Modern Intel W790 eSPI (00:1f.0, 0x7A8A) + SPI (00:1f.5, 0x7AA4) -> Skipped, 0 events
        let base_w790 = temp_dir("chipset-intel-w790-espi-skip");
        let sysroot_w790 = base_w790.join("sysroot");
        write_fixture(
            &sysroot_w790,
            "proc/sys/kernel/random/boot_id",
            b"44444444-5555-6666-7777-88888888888a\n",
        );
        write_fixture(&sysroot_w790, "proc/sys/kernel/hostname", b"node-sim-01\n");
        write_fixture(
            &sysroot_w790,
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );
        write_fixture(
            &sysroot_w790,
            "sys/bus/pci/devices/0000_00_1f.0/vendor",
            b"0x8086\n",
        );
        write_fixture(
            &sysroot_w790,
            "sys/bus/pci/devices/0000_00_1f.0/device",
            b"0x7a8a\n",
        );
        write_fixture(
            &sysroot_w790,
            "sys/bus/pci/devices/0000_00_1f.0/class",
            b"0x060100\n",
        );
        let mut w790_cfg = vec![0u8; 256];
        w790_cfg[0x84..0x88].copy_from_slice(&0x00fc_0a01u32.to_le_bytes());
        w790_cfg[0x88..0x8C].copy_from_slice(&0x000c_0291u32.to_le_bytes());
        w790_cfg[0xA4..0xA8].copy_from_slice(&0x000c_0ca1u32.to_le_bytes());
        write_fixture(
            &sysroot_w790,
            "sys/bus/pci/devices/0000_00_1f.0/config",
            &w790_cfg,
        );
        write_fixture(
            &sysroot_w790,
            "sys/bus/pci/devices/0000_00_1f.5/vendor",
            b"0x8086\n",
        );
        write_fixture(
            &sysroot_w790,
            "sys/bus/pci/devices/0000_00_1f.5/device",
            b"0x7aa4\n",
        );
        write_fixture(
            &sysroot_w790,
            "sys/bus/pci/devices/0000_00_1f.5/class",
            b"0x0c8000\n",
        );
        let cfg_w790 = HwboxConfig {
            state_dir: base_w790.join("state"),
            run_dir: base_w790.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs_w790 = RealSysfs::with_root(&sysroot_w790);
        let clock_w790: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 100));
        let CollectOutcome::Saved {
            report: w790_report,
            ..
        } = run_collect_with(&cfg_w790, &sysfs_w790, clock_w790, false)
            .expect("intel w790 collect")
        else {
            panic!("expected Saved for Intel W790 eSPI");
        };
        assert!(w790_report.events.is_empty());
        assert_ne!(w790_report.verdict.priority, VerdictPriority::P1);
        assert_ne!(w790_report.verdict.category, RebootCategory::ThermalTrip);
        assert!(w790_report
            .collectors_status
            .iter()
            .any(|c| c.name == "chipset_reset" && c.status == CollectorState::Skipped));
        let _ = fs::remove_dir_all(&base_w790);

        // 2. AMD FCH (0x790B) with SyncFlood via journal_prev.log -> P2 SyncFlood
        let base_amd = temp_dir("chipset-amd-syncflood");
        let sysroot_amd = base_amd.join("sysroot");
        write_fixture(
            &sysroot_amd,
            "proc/sys/kernel/random/boot_id",
            b"55555555-6666-7777-8888-999999999999\n",
        );
        write_fixture(&sysroot_amd, "proc/sys/kernel/hostname", b"node-sim-01\n");
        write_fixture(
            &sysroot_amd,
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );
        write_fixture(
            &sysroot_amd,
            "sys/bus/pci/devices/0000_00_14.0/vendor",
            b"0x1022\n",
        );
        write_fixture(
            &sysroot_amd,
            "sys/bus/pci/devices/0000_00_14.0/device",
            b"0x790b\n",
        );
        write_fixture(
            &sysroot_amd,
            "sys/bus/pci/devices/0000_00_14.0/class",
            b"0x0c0500\n",
        );
        write_fixture(
            &sysroot_amd,
            "var/log/journal_prev.log",
            b"amd_fch: S5_RESET_STATUS=0x08000000\n",
        );

        let cfg_amd = HwboxConfig {
            state_dir: base_amd.join("state"),
            run_dir: base_amd.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs_amd = RealSysfs::with_root(&sysroot_amd);
        let clock_amd: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 100));
        let CollectOutcome::Saved {
            report: amd_report, ..
        } = run_collect_with(&cfg_amd, &sysfs_amd, clock_amd, false).expect("amd collect")
        else {
            panic!("expected Saved for AMD FCH");
        };
        assert_eq!(amd_report.verdict.priority, VerdictPriority::P2);
        assert_eq!(amd_report.verdict.category, RebootCategory::SyncFlood);
        assert!(amd_report
            .events
            .iter()
            .any(|e| e.code == "CHIPSET_AMD_SYNC_FLOOD"));
        assert!(amd_report
            .collectors_status
            .iter()
            .any(|c| c.name == "chipset_reset" && c.status == CollectorState::Ok));
        let _ = fs::remove_dir_all(&base_amd);

        // 3. AMD FCH without any safe kernel interface -> CollectorState::Skipped
        let base_skip = temp_dir("chipset-amd-skipped");
        let sysroot_skip = base_skip.join("sysroot");
        write_fixture(
            &sysroot_skip,
            "proc/sys/kernel/random/boot_id",
            b"66666666-7777-8888-9999-aaaaaaaaaaaa\n",
        );
        write_fixture(&sysroot_skip, "proc/sys/kernel/hostname", b"node-sim-01\n");
        write_fixture(
            &sysroot_skip,
            "sys/bus/pci/devices/0000_00_14.0/vendor",
            b"0x1022\n",
        );
        write_fixture(
            &sysroot_skip,
            "sys/bus/pci/devices/0000_00_14.0/device",
            b"0x790b\n",
        );
        let cfg_skip = HwboxConfig {
            state_dir: base_skip.join("state"),
            run_dir: base_skip.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs_skip = RealSysfs::with_root(&sysroot_skip);
        let clock_skip: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 100));
        let CollectOutcome::Saved {
            report: skip_report,
            ..
        } = run_collect_with(&cfg_skip, &sysfs_skip, clock_skip, false).expect("amd skip collect")
        else {
            panic!("expected Saved for AMD FCH skipped");
        };
        assert!(skip_report
            .collectors_status
            .iter()
            .any(|c| c.name == "chipset_reset" && c.status == CollectorState::Skipped));
        let _ = fs::remove_dir_all(&base_skip);
    }

    #[test]
    fn collect_chipset_reset_permission_denied_reports_degraded() {
        use hwbox_os::OsError;

        struct DeniedConfigSysfs;

        impl SysfsAccess for DeniedConfigSysfs {
            fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
                let bytes = self.read_bytes(rel_path)?;
                Ok(String::from_utf8_lossy(&bytes).into_owned())
            }

            fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
                match rel_path {
                    "sys/kernel/security/lockdown" => {
                        Ok(b"[none] integrity confidentiality\n".to_vec())
                    }
                    "sys/bus/pci/devices/0000:00:1f.2/vendor" => Ok(b"0x8086\n".to_vec()),
                    "sys/bus/pci/devices/0000:00:1f.2/device" => Ok(b"0xa1a1\n".to_vec()),
                    "sys/bus/pci/devices/0000:00:1f.2/class" => Ok(b"0x058000\n".to_vec()),
                    "sys/bus/pci/devices/0000:00:1f.2/config" => {
                        Err(OsError::PermissionDenied(rel_path.to_string()))
                    }
                    _ => Err(OsError::NotFound(rel_path.to_string())),
                }
            }

            fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
                Err(OsError::NotFound(rel_path.to_string()))
            }

            fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError> {
                match rel_path {
                    "sys/bus/pci/devices" => Ok(vec!["0000:00:1f.2".to_string()]),
                    _ => Err(OsError::NotFound(rel_path.to_string())),
                }
            }

            fn exists(&self, rel_path: &str) -> bool {
                matches!(
                    rel_path,
                    "sys/kernel/security/lockdown"
                        | "sys/bus/pci/devices"
                        | "sys/bus/pci/devices/0000:00:1f.2/vendor"
                        | "sys/bus/pci/devices/0000:00:1f.2/device"
                        | "sys/bus/pci/devices/0000:00:1f.2/class"
                        | "sys/bus/pci/devices/0000:00:1f.2/config"
                )
            }
        }

        let mut events = Vec::new();
        let mut status = Vec::new();
        collect_chipset_reset(&DeniedConfigSysfs, &[], &mut events, &mut status);
        assert!(events.is_empty());
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].name, "chipset_reset");
        assert_eq!(status[0].status, CollectorState::Degraded);
        let detail = status[0].detail.as_deref().unwrap_or("");
        assert!(detail.contains("permission_denied"));
        assert!(detail.contains("root"));
    }

    #[test]
    fn collect_bert_memory_error_correlates_smbios_type17_dimm() {
        use hwbox_decode::cper::GUID_PLATFORM_MEMORY;
        use hwbox_proto::fault::CorrelationKey;

        fn guid_mixed_endian(guid: &str) -> [u8; 16] {
            let parts: Vec<&str> = guid.split('-').collect();
            assert_eq!(parts.len(), 5);
            let d1 = u32::from_str_radix(parts[0], 16).expect("d1");
            let d2 = u16::from_str_radix(parts[1], 16).expect("d2");
            let d3 = u16::from_str_radix(parts[2], 16).expect("d3");
            let d4_hi = u16::from_str_radix(parts[3], 16).expect("d4_hi");
            let d4_lo = u64::from_str_radix(parts[4], 16).expect("d4_lo");
            let mut out = [0u8; 16];
            out[0..4].copy_from_slice(&d1.to_le_bytes());
            out[4..6].copy_from_slice(&d2.to_le_bytes());
            out[6..8].copy_from_slice(&d3.to_le_bytes());
            out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
            let lo_be = d4_lo.to_be_bytes();
            out[10..16].copy_from_slice(&lo_be[2..8]);
            out
        }

        let base = temp_dir("bert-smbios-dimm");
        let sysfs_root = base.join("sysroot");
        let state_dir = base.join("state");
        let run_dir = base.join("run");
        fs::create_dir_all(&sysfs_root).expect("mkdir sysroot");

        write_fixture(
            &sysfs_root,
            "proc/sys/kernel/random/boot_id",
            b"77777777-8888-9999-aaaa-bbbbbbbbbbbb\n",
        );
        write_fixture(&sysfs_root, "proc/sys/kernel/hostname", b"node-sim-01\n");
        write_fixture(&sysfs_root, "proc/sys/kernel/osrelease", b"6.8.0-sim\n");

        // Build SMBIOS Type 17 Memory Device (handle = 0x001A, DIMM_B2, SN-SIM-001A)
        let mut dmi = vec![0u8; 34];
        dmi[0] = 17; // Type 17 Memory Device
        dmi[1] = 34; // Formatted length
        dmi[2..4].copy_from_slice(&0x001Au16.to_le_bytes());
        dmi[12..14].copy_from_slice(&0x7FFFu16.to_le_bytes());
        dmi[16] = 1; // device_locator
        dmi[17] = 2; // bank_locator
        dmi[21..23].copy_from_slice(&4800u16.to_le_bytes());
        dmi[23] = 3; // manufacturer
        dmi[24] = 4; // serial
        dmi[26] = 5; // part_number
        dmi[28..32].copy_from_slice(&65536u32.to_le_bytes());
        dmi[32..34].copy_from_slice(&4800u16.to_le_bytes());
        for s in [
            "DIMM_B2",
            "NODE 0 CHANNEL B",
            "SimRAM",
            "SN-SIM-001A",
            "SIM-DDR5-64G",
        ] {
            dmi.extend_from_slice(s.as_bytes());
            dmi.push(0);
        }
        dmi.push(0);
        // SMBIOS Type 127 End-of-Table
        dmi.extend_from_slice(&[127, 4, 0xFE, 0x00, 0x00, 0x00]);
        write_fixture(&sysfs_root, "sys/firmware/dmi/tables/DMI", &dmi);

        // Build UEFI 2.10 Table N.30 Platform Memory Error section (80B) with module_handle=0x001A
        let mut mem_payload = vec![0u8; 80];
        let val_bits: u64 = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 14) | (1 << 16) | (1 << 17);
        mem_payload[0..8].copy_from_slice(&val_bits.to_le_bytes());
        mem_payload[8..16].copy_from_slice(&0x0000_0400u64.to_le_bytes());
        mem_payload[16..24].copy_from_slice(&0x0000_0002_4680_0000u64.to_le_bytes());
        mem_payload[32..34].copy_from_slice(&0u16.to_le_bytes());
        mem_payload[72] = 3; // Multi-bit ECC (UE)
        mem_payload[76..78].copy_from_slice(&0x0001u16.to_le_bytes());
        mem_payload[78..80].copy_from_slice(&0x001Au16.to_le_bytes());

        let mut entry = Vec::with_capacity(72 + mem_payload.len());
        entry.extend_from_slice(&guid_mixed_endian(GUID_PLATFORM_MEMORY));
        entry.extend_from_slice(&1u32.to_le_bytes()); // Fatal
        entry.extend_from_slice(&0x0300u16.to_le_bytes()); // Rev 3 (72B header)
        entry.push(0x02); // fru_text valid
        entry.push(0x01); // primary flag
        entry.extend_from_slice(&(mem_payload.len() as u32).to_le_bytes());
        entry.extend_from_slice(&[0u8; 16]); // fru_id
        let mut fru_text = [0u8; 20];
        fru_text[..7].copy_from_slice(b"DIMM_B2");
        entry.extend_from_slice(&fru_text);
        entry.extend_from_slice(&[0x00, 0x00, 0x08, 0x00, 0x03, 0x12, 0x26, 0x20]);
        entry.extend_from_slice(&mem_payload);

        let mut bert_data = Vec::with_capacity(20 + entry.len());
        let block_status: u32 = 0x01 | (1 << 4); // Uncorrectable + 1 entry
        bert_data.extend_from_slice(&block_status.to_le_bytes());
        bert_data.extend_from_slice(&0u32.to_le_bytes());
        bert_data.extend_from_slice(&0u32.to_le_bytes());
        bert_data.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        bert_data.extend_from_slice(&1u32.to_le_bytes());
        bert_data.extend_from_slice(&entry);

        let mut bert_hdr = vec![0u8; 48];
        bert_hdr[0..4].copy_from_slice(b"BERT");
        bert_hdr[4..8].copy_from_slice(&48u32.to_le_bytes());
        bert_hdr[36..40].copy_from_slice(&(bert_data.len() as u32).to_le_bytes());
        bert_hdr[40..48].copy_from_slice(&0x0000_0000_7F00_0000u64.to_le_bytes());
        let sum = bert_hdr.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        bert_hdr[9] = 0u8.wrapping_sub(sum);

        write_fixture(&sysfs_root, "sys/firmware/acpi/tables/BERT", &bert_hdr);
        write_fixture(
            &sysfs_root,
            "sys/firmware/acpi/tables/data/BERT",
            &bert_data,
        );

        let cfg = HwboxConfig {
            state_dir,
            run_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysfs_root);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_000_000, 100));

        let CollectOutcome::Saved { report, .. } =
            run_collect_with(&cfg, &sysfs, clock, false).expect("collect BERT+SMBIOS")
        else {
            panic!("expected Saved outcome");
        };

        assert_eq!(report.verdict.priority, VerdictPriority::P2);
        assert_eq!(report.verdict.category, RebootCategory::MemoryEccUe);

        let mem_ev = report
            .events
            .iter()
            .find(|e| e.code == "CPER_MEM_UE")
            .expect("expected CPER_MEM_UE event");
        assert_eq!(mem_ev.details["module_handle"], 0x001A);
        assert_eq!(mem_ev.details["dimm_locator"], "DIMM_B2");
        assert_eq!(mem_ev.details["serial_number"], "SN-SIM-001A");
        assert_eq!(mem_ev.details["smbios_dimm"]["handle"], 0x001A);
        assert_eq!(mem_ev.details["smbios_dimm"]["device_locator"], "DIMM_B2");
        assert_eq!(mem_ev.details["smbios_dimm"]["serial"], "SN-SIM-001A");
        assert!(mem_ev
            .correlation_keys
            .contains(&CorrelationKey::SmbiosHandle(0x001A)));
        assert!(mem_ev
            .correlation_keys
            .contains(&CorrelationKey::DimmLocator("DIMM_B2".to_string())));

        let bert_status = report
            .collectors_status
            .iter()
            .find(|c| c.name == "acpi_bert")
            .expect("acpi_bert status");
        assert_eq!(bert_status.status, CollectorState::Ok);
        assert!(
            bert_status
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("DIMM_B2"),
            "acpi_bert detail should include matched DIMM locator: {:?}",
            bert_status.detail
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_v032_same_boot_force_preserves_prev_boot_id_and_captures_six_snapshots() {
        let base = temp_dir("v032-snapshots-and-force");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        let run_dir = base.join("run");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let boot_a = "aaaa1111-2222-3333-4444-555566667777";
        let boot_b = "bbbb1111-2222-3333-4444-555566667777";

        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-amd\n");
        write_fixture(&sysroot, "proc/sys/kernel/osrelease", b"6.8.0-sim\n");
        write_fixture(&sysroot, "proc/stat", b"cpu 0 0 0 0\nbtime 1700001000\n");
        write_fixture(
            &sysroot,
            "sys/kernel/security/lockdown",
            b"[none] integrity confidentiality\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_14.0/vendor",
            b"0x1022\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_14.0/device",
            b"0x790b\n",
        );
        // Boot0 kmsg with AMD info-only reset status 0x00300800 (SW_CF9 + ACPI_PWR_STATE)
        write_fixture(
            &sysroot,
            "hwbox_fixture/kmsg_boot0.log",
            b"6,10,1200,-;x86/amd: Previous system reset reason [0x00300800]: ACPI power state\n6,11,1500,-;ipmi_si: Unable to find any System Interface(s)\n",
        );
        // Previous boot journal with non-PID-1 user session shutdown (MUST be ignored!) + real activity
        write_fixture(
            &sysroot,
            "var/log/journal_prev.log",
            b"1700000500.000 node-sim-amd systemd[3444]: Reached target Shutdown.\n1700000900.000 node-sim-amd kernel: workload running\n",
        );
        write_fixture(
            &sysroot,
            "var/log/journal_prev_kernel_err.log",
            b"1700000899.000 node-sim-amd kernel: thermal warning test\n",
        );
        // hwmon sensor fixture
        write_fixture(&sysroot, "sys/class/hwmon/hwmon0/name", b"k10temp\n");
        write_fixture(&sysroot, "sys/class/hwmon/hwmon0/temp1_label", b"Tctl\n");
        write_fixture(&sysroot, "sys/class/hwmon/hwmon0/temp1_input", b"58250\n");

        // Write a 384B UTMP boot record into wtmp (BOOT_TIME=2 at ts=1700000100, and current BOOT_TIME at 1700001000)
        let mut wtmp = vec![0u8; 384 * 2];
        wtmp[0..4].copy_from_slice(&2i32.to_le_bytes()); // BOOT_TIME
        wtmp[8..10].copy_from_slice(b"~~");
        wtmp[44..50].copy_from_slice(b"reboot");
        wtmp[340..344].copy_from_slice(&1_700_000_100i32.to_le_bytes());
        wtmp[384..388].copy_from_slice(&2i32.to_le_bytes()); // BOOT_TIME
        wtmp[384 + 8..384 + 10].copy_from_slice(b"~~");
        wtmp[384 + 44..384 + 50].copy_from_slice(b"reboot");
        wtmp[384 + 340..384 + 344].copy_from_slice(&1_700_001_000i32.to_le_bytes());
        write_fixture(&sysroot, "var/log/wtmp", &wtmp);

        // Seed blackbox.ring with boot_a telemetry frames
        let ring_path = state_dir.join("blackbox.ring");
        let mut ring = RingBuffer::open_or_create(&ring_path, 64 * 1024).expect("ring");
        for i in 0..5u64 {
            let mut f = IngestFrameV1::new_telemetry(
                i + 1,
                boot_a,
                (100 + i) * 1_000_000_000,
                (1_700_000_895 + i as i64) * 1_000_000_000,
            );
            f.pkg_power_mw = 250_000;
            f.presence_mask = hwbox_proto::ingest::PRESENCE_PKG_POWER;
            ring.write_frame(&f).expect("write frame");
        }
        drop(ring);

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_001_050, 50));

        // 1. Collect on boot_a first
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            format!("{boot_a}\n").as_bytes(),
        );
        let CollectOutcome::Saved { report: rep_a, .. } =
            run_collect_with_options(&cfg, &sysfs, clock.clone(), false, false)
                .expect("collect boot_a")
        else {
            panic!("expected Saved on boot_a");
        };
        assert!(!rep_a.same_boot_force);
        assert_eq!(rep_a.prev_boot_id, None);

        // 2. Reboot to boot_b and collect -> prev_boot_id == boot_a, AMD 0x00300800 info-only stays P4,
        //    systemd[3444] shutdown ignored, all 6 raw snapshots written within 512 KiB budget
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            format!("{boot_b}\n").as_bytes(),
        );
        let CollectOutcome::Saved {
            report: rep_b,
            path: dir_b,
        } = run_collect_with_options(&cfg, &sysfs, clock.clone(), false, false)
            .expect("collect boot_b")
        else {
            panic!("expected Saved on boot_b");
        };
        assert!(!rep_b.same_boot_force);
        assert_eq!(rep_b.prev_boot_id.as_deref(), Some(boot_a));
        assert_eq!(rep_b.verdict.priority, VerdictPriority::P4);
        assert_eq!(rep_b.verdict.category, RebootCategory::SilentHardReset);
        assert!(
            !rep_b.events.iter().any(|e| e.code == "OS_JOURNAL_SHUTDOWN"),
            "non-PID-1 systemd[3444] shutdown must not emit OS_JOURNAL_SHUTDOWN"
        );
        let cs = rep_b
            .collectors_status
            .iter()
            .find(|c| c.name == "chipset_reset")
            .expect("chipset_reset status");
        assert_eq!(cs.status, CollectorState::Ok);
        let cs_detail = cs.detail.as_deref().unwrap_or("");
        assert!(cs_detail.contains("platform=amd_fch"), "detail={cs_detail}");
        assert!(
            cs_detail.contains("source=boot0_kmsg"),
            "detail={cs_detail}"
        );
        assert!(
            cs_detail.contains("status_reg=0x00300800"),
            "detail={cs_detail}"
        );
        assert!(cs_detail.contains("fault_bits=none"), "detail={cs_detail}");

        assert!(rep_b.boot_continuity.is_some());
        assert_eq!(rep_b.raw_snapshots.len(), 6);
        let snap_total: usize = rep_b.raw_snapshots.iter().map(|s| s.bytes).sum();
        assert!(snap_total <= NEW_RAW_SNAPSHOTS_BUDGET_BYTES);
        for name in [
            "blackbox_prev_tail.ring",
            "prev_boot_journal_tail.log",
            "prev_boot_kernel_err.log",
            "curr_boot_kernel_head.log",
            "wtmp_recent.json",
            "hwmon_snapshot.txt",
        ] {
            assert!(
                dir_b.join("raw").join(name).is_file(),
                "missing raw snapshot {name}"
            );
        }
        // Verify blackbox_prev_tail.ring is valid 256B ring readable by RingBuffer::read_valid_frames
        let tail_frames = RingBuffer::read_valid_frames(&dir_b.join("raw/blackbox_prev_tail.ring"))
            .expect("read tail ring");
        assert_eq!(tail_frames.len(), 5);

        // 3. Same-boot `collect --force --no-raw-snapshots` on boot_b:
        //    must set same_boot_force=true, preserve prev_boot_id == boot_a (NEVER boot_b!),
        //    and skip the 6 new raw snapshots cleanly.
        let CollectOutcome::Saved {
            report: rep_b_force,
            path: dir_b_force,
        } = run_collect_with_options(&cfg, &sysfs, clock, true, true)
            .expect("force collect boot_b")
        else {
            panic!("expected Saved on force collect boot_b");
        };
        assert!(rep_b_force.same_boot_force);
        assert_eq!(rep_b_force.prev_boot_id.as_deref(), Some(boot_a));
        assert!(rep_b_force.raw_snapshots.is_empty());
        assert!(!dir_b_force.join("raw/hwmon_snapshot.txt").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_v032_amd_falls_back_to_boot0_journalctl_when_kmsg_lacks_reason() {
        let base = temp_dir("v032-amd-journal-fallback");
        let sysroot = base.join("sysroot");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            b"cccc1111-2222-3333-4444-555566667777\n",
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-amd\n");
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_14.0/vendor",
            b"0x1022\n",
        );
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_14.0/device",
            b"0x790b\n",
        );
        // kmsg_boot0 exists but rolled over (no reset reason)
        write_fixture(
            &sysroot,
            "hwbox_fixture/kmsg_boot0.log",
            b"6,500,5000000,-;later runtime line only\n",
        );
        // journal_boot0_kernel has the early boot AMD reset reason (bit 23 TripleFault)
        write_fixture(
            &sysroot,
            "hwbox_fixture/journal_boot0_kernel.log",
            b"x86/amd: Previous system reset reason [0x00800000]: triple fault\n",
        );

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_002_000, 50));

        let CollectOutcome::Saved { report, .. } =
            run_collect_with(&cfg, &sysfs, clock, false).expect("collect")
        else {
            panic!("expected Saved");
        };
        assert_eq!(report.verdict.priority, VerdictPriority::P2);
        assert_eq!(report.verdict.category, RebootCategory::HwMceFatal);
        let cs = report
            .collectors_status
            .iter()
            .find(|c| c.name == "chipset_reset")
            .expect("chipset_reset status");
        assert!(
            cs.detail
                .as_deref()
                .unwrap_or("")
                .contains("source=boot0_journalctl"),
            "expected boot0_journalctl fallback, got {:?}",
            cs.detail
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_v032_ipmi_dual_clock_flags_status_and_verdict_conflict() {
        let base = temp_dir("v032-ipmi-dual-clock");
        let sysroot = base.join("sysroot");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            b"dddd1111-2222-3333-4444-555566667777\n",
        );
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-w790\n");

        // IPMI sel_time response (cc=0x00, 4B LE bmc_now = 1_796_259_484; host clock = 1_796_277_480 -> delta = +17_996s)
        let mut sel_time_resp = vec![0x00u8];
        sel_time_resp.extend_from_slice(&1_796_259_484u32.to_le_bytes());
        write_fixture(&sysroot, "hwbox_fixture/ipmi/sel_time.bin", &sel_time_resp);

        // Two 16-byte SEL records:
        // - record 1 at raw BMC-clock time (1_796_259_400 + 17_996 <= host+300 -> delta_aligned)
        // - record 2 at host UTC time (1_796_277_400 + 17_996 > host+300 -> raw_utc_fallback)
        // Mixed alignment modes -> dual_clock_detected == true.
        let mut rec1 = [0u8; 16];
        rec1[0..2].copy_from_slice(&1u16.to_le_bytes());
        rec1[2] = 0x02;
        rec1[3..7].copy_from_slice(&1_796_259_400u32.to_le_bytes());
        rec1[10] = 0x07; // Processor
        rec1[11] = 0x01;
        rec1[12] = 0x6F;
        rec1[13] = 0x00; // IERR/CATERR

        let mut rec2 = [0u8; 16];
        rec2[0..2].copy_from_slice(&2u16.to_le_bytes());
        rec2[2] = 0x02;
        rec2[3..7].copy_from_slice(&1_796_277_400u32.to_le_bytes());
        rec2[10] = 0x07;
        rec2[11] = 0x01;
        rec2[12] = 0x6F;
        rec2[13] = 0x00;

        let mut sel_entries = Vec::with_capacity(32);
        sel_entries.extend_from_slice(&rec1);
        sel_entries.extend_from_slice(&rec2);
        write_fixture(&sysroot, "hwbox_fixture/ipmi/sel_entries.bin", &sel_entries);

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_277_480, 100));

        let CollectOutcome::Saved { report, .. } =
            run_collect_with(&cfg, &sysfs, clock, false).expect("collect ipmi dual clock")
        else {
            panic!("expected Saved");
        };

        assert!(report.bmc_clock.dual_clock_detected);
        assert!(
            report
                .verdict
                .conflicts
                .iter()
                .any(|c| c == "bmc_sel_dual_clock_detected"),
            "expected bmc_sel_dual_clock_detected in conflicts: {:?}",
            report.verdict.conflicts
        );
        let ipmi_st = report
            .collectors_status
            .iter()
            .find(|c| c.name == "ipmi")
            .expect("ipmi status");
        assert!(
            ipmi_st
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("bmc_sel_dual_clock_detected"),
            "expected dual clock marker in ipmi detail: {:?}",
            ipmi_st.detail
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn select_blackbox_frames_v033_three_tier_priority() {
        let f_a1 =
            IngestFrameV1::new_telemetry(1, "boot-a", 10_000_000_000, 1_700_000_010_000_000_000);
        let f_a2 =
            IngestFrameV1::new_telemetry(2, "boot-a", 20_000_000_000, 1_700_000_020_000_000_000);
        let f_b1 =
            IngestFrameV1::new_telemetry(3, "boot-b", 5_000_000_000, 1_700_000_105_000_000_000);
        let f_c1 =
            IngestFrameV1::new_telemetry(4, "boot-c", 8_000_000_000, 1_700_000_208_000_000_000);

        // Priority 1 on same_boot_force: distinct prev_boot_id matches frames in ring -> anchored=true
        let (p1, anchored1) = select_blackbox_frames_for_collect(
            vec![f_a1.clone(), f_a2.clone(), f_b1.clone()],
            Some("boot-a"),
            "boot-b",
            false,
            true,
        );
        assert!(anchored1);
        assert_eq!(p1.len(), 2);
        assert!(p1.iter().all(|f| f.boot_id_hash == boot_id_hash("boot-a")));

        // Priority 2 on same_boot_force: prev_boot_id missing -> 2nd newest boot (boot-b) in 3-boot ring
        let (p2_none, anchored2a) = select_blackbox_frames_for_collect(
            vec![f_a1.clone(), f_b1.clone(), f_c1.clone()],
            None,
            "boot-c",
            false,
            true,
        );
        assert!(anchored2a);
        assert_eq!(p2_none.len(), 1);
        assert_eq!(p2_none[0].boot_id_hash, boot_id_hash("boot-b"));

        // Priority 2 on same_boot_force: prev_boot_id unmatched -> falls back to 2nd newest boot (boot-a)
        let (p2_unmatched, anchored2b) = select_blackbox_frames_for_collect(
            vec![f_a1.clone(), f_a2.clone(), f_b1.clone()],
            Some("boot-evicted"),
            "boot-b",
            false,
            true,
        );
        assert!(anchored2b);
        assert_eq!(p2_unmatched.len(), 2);
        assert!(p2_unmatched
            .iter()
            .all(|f| f.boot_id_hash == boot_id_hash("boot-a")));

        // Priority 3 on same_boot_force: single-boot ring holding ONLY current_boot_id -> anchored=false
        let (p3, anchored3) = select_blackbox_frames_for_collect(
            vec![f_b1.clone()],
            Some("boot-a"),
            "boot-b",
            false,
            true,
        );
        assert!(!anchored3);
        assert_eq!(p3.len(), 1);
        assert_eq!(p3[0].boot_id_hash, boot_id_hash("boot-b"));

        // Strict zero-bleed preserved when boot_changed=true & prev_boot_id has 0 frames while ring only has current
        let (zero_bleed, anchored_zb) =
            select_blackbox_frames_for_collect(vec![f_b1], Some("boot-a"), "boot-b", true, false);
        assert!(!anchored_zb);
        assert!(zero_bleed.is_empty());
    }

    #[test]
    fn collect_v033_same_boot_force_anchors_prev_boot_and_guards_monotonic_continuity() {
        let make_wtmp = |boots: &[i32]| -> Vec<u8> {
            let mut out = vec![0u8; 384 * boots.len()];
            for (idx, &ts) in boots.iter().enumerate() {
                let off = idx * 384;
                out[off..off + 4].copy_from_slice(&2i32.to_le_bytes()); // BOOT_TIME
                out[off + 8..off + 10].copy_from_slice(b"~~");
                out[off + 44..off + 50].copy_from_slice(b"reboot");
                out[off + 340..off + 344].copy_from_slice(&ts.to_le_bytes());
            }
            out
        };

        // Case A (Priority 1): boot_a -> boot_b collect -> watch writes boot_b frames -> collect --force
        // MUST anchor boot_a (355W) in both blackbox_tail_summary & raw/blackbox_prev_tail.ring,
        // and keep prev_boot_end_s <= curr_boot_start_s!
        {
            let base = temp_dir("v033-force-p1");
            let sysroot = base.join("sysroot");
            let state_dir = base.join("state");
            let run_dir = base.join("run");
            fs::create_dir_all(&sysroot).unwrap();
            fs::create_dir_all(&state_dir).unwrap();

            let boot_a = "aaaa0330-1111-2222-3333-444455556666";
            let boot_b = "bbbb0330-1111-2222-3333-444455556666";
            write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-amd\n");
            write_fixture(
                &sysroot,
                "proc/sys/kernel/random/boot_id",
                format!("{boot_b}\n").as_bytes(),
            );
            write_fixture(&sysroot, "proc/stat", b"cpu 0 0 0 0\nbtime 1700001000\n");
            write_fixture(
                &sysroot,
                "var/log/wtmp",
                &make_wtmp(&[1_700_000_100, 1_700_001_000]),
            );
            fs::write(state_dir.join("last_boot_id"), format!("{boot_a}\n")).unwrap();

            let ring_path = state_dir.join("blackbox.ring");
            let mut ring = RingBuffer::open_or_create(&ring_path, 64 * 1024).unwrap();
            for i in 0..3u64 {
                let mut fa = IngestFrameV1::new_telemetry(
                    1 + i,
                    boot_a,
                    (100 + i) * 1_000_000_000,
                    (1_700_000_800 + i as i64) * 1_000_000_000,
                );
                fa.set_pkg_power_mw(Some(355_000));
                ring.write_frame(&fa).unwrap();
            }
            for i in 0..4u64 {
                let mut fb = IngestFrameV1::new_telemetry(
                    10 + i,
                    boot_b,
                    (20 + i) * 1_000_000_000,
                    (1_700_005_000 + i as i64) * 1_000_000_000,
                );
                fb.set_pkg_power_mw(Some(95_000));
                ring.write_frame(&fb).unwrap();
            }
            drop(ring);

            let cfg = HwboxConfig {
                state_dir: state_dir.clone(),
                run_dir,
                providers_dirs: Vec::new(),
                enable_turbostat: false,
                enable_sensors: false,
                ..HwboxConfig::default()
            };
            let sysfs = RealSysfs::with_root(&sysroot);
            let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_005_100, 120));

            let CollectOutcome::Saved { .. } =
                run_collect_with_options(&cfg, &sysfs, clock.clone(), false, false).unwrap()
            else {
                panic!("expected initial collect Saved");
            };

            let CollectOutcome::Saved { report, path } =
                run_collect_with_options(&cfg, &sysfs, clock, true, false).unwrap()
            else {
                panic!("expected force collect Saved");
            };

            assert!(report.same_boot_force);
            assert_eq!(report.prev_boot_id.as_deref(), Some(boot_a));
            let tail = report
                .blackbox_tail_summary
                .as_ref()
                .expect("blackbox_tail_summary");
            assert_eq!(tail.boot_id_hash, boot_id_hash(boot_a));
            assert!((tail.pkg_power_w.unwrap_or(0.0) - 355.0).abs() < 0.1);

            let snap_frames =
                RingBuffer::read_valid_frames(&path.join("raw/blackbox_prev_tail.ring")).unwrap();
            assert_eq!(snap_frames.len(), 3);
            assert!(snap_frames
                .iter()
                .all(|f| f.boot_id_hash == boot_id_hash(boot_a)));

            let bc = report.boot_continuity.as_ref().expect("boot_continuity");
            assert_eq!(bc.prev_boot_end_s, Some(1_700_000_802));
            assert_eq!(bc.curr_boot_start_s, Some(1_700_001_000));
            assert_eq!(bc.downtime_s, Some(198));
            assert!(bc.prev_boot_end_s.unwrap() <= bc.curr_boot_start_s.unwrap());

            let _ = fs::remove_dir_all(&base);
        }

        // Case B (Priority 2): same_boot_force with missing prev_boot_id + 2-boot ring -> anchors 2nd newest boot
        {
            let base = temp_dir("v033-force-p2");
            let sysroot = base.join("sysroot");
            let state_dir = base.join("state");
            let run_dir = base.join("run");
            fs::create_dir_all(&sysroot).unwrap();
            fs::create_dir_all(&state_dir).unwrap();

            let boot_a = "aaaa0332-1111-2222-3333-444455556666";
            let boot_b = "bbbb0332-1111-2222-3333-444455556666";
            write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-amd\n");
            write_fixture(
                &sysroot,
                "proc/sys/kernel/random/boot_id",
                format!("{boot_b}\n").as_bytes(),
            );
            write_fixture(&sysroot, "proc/stat", b"cpu 0 0 0 0\nbtime 1700002000\n");
            write_fixture(
                &sysroot,
                "var/log/wtmp",
                &make_wtmp(&[1_700_001_000, 1_700_002_000]),
            );
            // last_boot_id == boot_b, no prev_boot_id file, no prior incidents -> same_boot_force with prev_boot_id=None
            fs::write(state_dir.join("last_boot_id"), format!("{boot_b}\n")).unwrap();

            let ring_path = state_dir.join("blackbox.ring");
            let mut ring = RingBuffer::open_or_create(&ring_path, 64 * 1024).unwrap();
            let mut fa =
                IngestFrameV1::new_telemetry(1, boot_a, 50_000_000_000, 1_700_001_900_000_000_000);
            fa.set_pkg_power_mw(Some(410_000));
            ring.write_frame(&fa).unwrap();
            let mut fb =
                IngestFrameV1::new_telemetry(2, boot_b, 50_000_000_000, 1_700_006_000_000_000_000);
            fb.set_pkg_power_mw(Some(85_000));
            ring.write_frame(&fb).unwrap();
            drop(ring);

            let cfg = HwboxConfig {
                state_dir: state_dir.clone(),
                run_dir,
                providers_dirs: Vec::new(),
                enable_turbostat: false,
                enable_sensors: false,
                ..HwboxConfig::default()
            };
            let sysfs = RealSysfs::with_root(&sysroot);
            let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_006_100, 120));

            let CollectOutcome::Saved { report, path } =
                run_collect_with_options(&cfg, &sysfs, clock, true, false).unwrap()
            else {
                panic!("expected force collect Saved");
            };
            assert!(report.same_boot_force);
            assert_eq!(report.prev_boot_id, None);
            let tail = report
                .blackbox_tail_summary
                .as_ref()
                .expect("Priority 2 blackbox_tail_summary");
            assert_eq!(tail.boot_id_hash, boot_id_hash(boot_a));
            assert!((tail.pkg_power_w.unwrap_or(0.0) - 410.0).abs() < 0.1);
            let snap_frames =
                RingBuffer::read_valid_frames(&path.join("raw/blackbox_prev_tail.ring")).unwrap();
            assert_eq!(snap_frames.len(), 1);
            assert_eq!(snap_frames[0].boot_id_hash, boot_id_hash(boot_a));

            let bc = report.boot_continuity.as_ref().expect("boot_continuity");
            assert_eq!(bc.prev_boot_end_s, Some(1_700_001_900));
            assert_eq!(bc.curr_boot_start_s, Some(1_700_002_000));
            assert_eq!(bc.downtime_s, Some(100));

            let _ = fs::remove_dir_all(&base);
        }

        // Case C (Priority 3): single-boot ring holding ONLY current_boot_id -> current frames as
        // snapshot reference only, and boot_continuity.prev_boot_end_s NEVER > curr_boot_start_s!
        {
            let base = temp_dir("v033-force-p3");
            let sysroot = base.join("sysroot");
            let state_dir = base.join("state");
            let run_dir = base.join("run");
            fs::create_dir_all(&sysroot).unwrap();
            fs::create_dir_all(&state_dir).unwrap();

            let boot_b = "bbbb0333-1111-2222-3333-444455556666";
            write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-amd\n");
            write_fixture(
                &sysroot,
                "proc/sys/kernel/random/boot_id",
                format!("{boot_b}\n").as_bytes(),
            );
            write_fixture(&sysroot, "proc/stat", b"cpu 0 0 0 0\nbtime 1700002000\n");
            write_fixture(
                &sysroot,
                "var/log/wtmp",
                &make_wtmp(&[1_700_001_000, 1_700_002_000]),
            );
            fs::write(state_dir.join("last_boot_id"), format!("{boot_b}\n")).unwrap();

            let ring_path = state_dir.join("blackbox.ring");
            let mut ring = RingBuffer::open_or_create(&ring_path, 64 * 1024).unwrap();
            // Current boot frame timestamp (1_700_010_000) is way AFTER curr_boot_start_s (1_700_002_000)
            let mut fb =
                IngestFrameV1::new_telemetry(1, boot_b, 80_000_000_000, 1_700_010_000_000_000_000);
            fb.set_pkg_power_mw(Some(120_000));
            ring.write_frame(&fb).unwrap();
            drop(ring);

            let cfg = HwboxConfig {
                state_dir: state_dir.clone(),
                run_dir,
                providers_dirs: Vec::new(),
                enable_turbostat: false,
                enable_sensors: false,
                ..HwboxConfig::default()
            };
            let sysfs = RealSysfs::with_root(&sysroot);
            let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_010_100, 120));

            let CollectOutcome::Saved { report, path } =
                run_collect_with_options(&cfg, &sysfs, clock, true, false).unwrap()
            else {
                panic!("expected force collect Saved");
            };
            assert!(report.same_boot_force);
            let snap_frames =
                RingBuffer::read_valid_frames(&path.join("raw/blackbox_prev_tail.ring")).unwrap();
            assert_eq!(snap_frames.len(), 1);
            assert_eq!(snap_frames[0].boot_id_hash, boot_id_hash(boot_b));

            let bc = report.boot_continuity.as_ref().expect("boot_continuity");
            assert_eq!(bc.curr_boot_start_s, Some(1_700_002_000));
            assert!(
                bc.prev_boot_end_s
                    .is_none_or(|end| end <= bc.curr_boot_start_s.unwrap()),
                "prev_boot_end_s ({:?}) must NEVER exceed curr_boot_start_s ({:?})",
                bc.prev_boot_end_s,
                bc.curr_boot_start_s
            );
            assert_eq!(bc.prev_boot_end_s, None);
            assert_eq!(bc.prev_boot_end_source, None);

            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn collect_v040_wires_mcelog_oc_sidecar_hardware_health_history_and_attribution() {
        use crate::oc_baseline::record_boot_oc_metadata;
        use hwbox_proto::report::{
            AttributionClass, HealthState, LoadWaveform, McaDomain, OcPostureStatus,
            ProviderOcMetadata,
        };

        let base = temp_dir("v040-full-wiring");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        let run_dir = base.join("run");
        fs::create_dir_all(&sysroot).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let prev_boot = "a4000000-1111-2222-3333-444444444441";
        let curr_boot = "a4000000-1111-2222-3333-444444444442";
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-amd\n");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            format!("{curr_boot}\n").as_bytes(),
        );
        write_fixture(
            &sysroot,
            "proc/cpuinfo",
            b"processor\t: 0\nvendor_id\t: AuthenticAMD\n",
        );
        write_fixture(
            &sysroot,
            "sys/devices/system/cpu/cpu0/cpufreq/base_frequency",
            b"3000000\n",
        );
        write_fixture(
            &sysroot,
            "sys/class/powercap/intel-rapl_0/constraint_0_max_power_uw",
            b"350000000\n",
        );
        write_fixture(
            &sysroot,
            "sys/class/powercap/intel-rapl_0/constraint_0_power_limit_uw",
            b"450000000\n",
        );
        write_fixture(&sysroot, "sys/firmware/acpi/tables/HEST", b"HEST");
        write_fixture(
            &sysroot,
            "var/log/mcelog",
            b"Hardware event. This is not a software error.\n\
              MCE 0\n\
              CPU 4 BANK 1\n\
              STATUS be00000000800400 MCGSTATUS 0\n\
              SOCKET 0 APIC 8\n\
              PROCESSOR 2:00a10f11\n",
        );
        fs::write(state_dir.join("last_boot_id"), format!("{prev_boot}\n")).unwrap();

        // Persist cross-boot OC metadata for prev_boot
        let oc_meta = ProviderOcMetadata {
            oc_active: Some(true),
            vcore_offset_mv: Some(-25),
            co_profile: Some("all-core -25".to_string()),
            bclk_mhz: Some(100.0),
            fclk_mhz: Some(2100),
            ppt_limit_w: Some(460.0),
            provider_name: Some("sim-probe".to_string()),
            observed_wall_s: Some(1_700_000_990),
        };
        record_boot_oc_metadata(&state_dir, boot_id_hash(prev_boot), &oc_meta)
            .expect("record prev boot oc meta");

        // Write high-load pre-death ring frames for prev_boot with healthy PSU & cool CPU
        let ring_path = state_dir.join("blackbox.ring");
        let mut ring = RingBuffer::open_or_create(&ring_path, 64 * 1024).unwrap();
        for idx in 0..4u64 {
            let mut f = IngestFrameV1::new_telemetry(
                idx + 1,
                prev_boot,
                (100 + idx) * 1_000_000_000,
                (1_700_000_995 + idx as i64) * 1_000_000_000,
            );
            f.set_pkg_power_mw(Some(430_000));
            f.set_psu_input_mw(Some(680_000));
            f.set_cpu_temp_max_mc(Some(68_000));
            f.set_tjmax_mc(Some(95_000));
            f.set_core_mhz_max(Some(5_100));
            f.set_cpu_busy_bp(Some(9_800));
            f.set_throttle_flags(Some(0));
            ring.write_frame(&f).unwrap();
        }
        drop(ring);

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_001_050, 30));

        let CollectOutcome::Saved { report, path } =
            run_collect_with_options(&cfg, &sysfs, clock, false, false).expect("collect v040")
        else {
            panic!("expected Saved");
        };

        assert!(path.join("raw/mcelog_tail.log").is_file());
        assert!(report
            .collectors_status
            .iter()
            .any(|c| c.name == "mcelog" && c.status == CollectorState::Ok));
        assert!(!report.mca_faults.is_empty());
        assert_eq!(
            report.mca_faults[0].domain,
            McaDomain::CoreCacheInterconnect
        );
        assert_eq!(report.mca_faults[0].cpu_id, Some(4));

        let oc = report.oc_posture.as_ref().expect("oc_posture");
        assert_eq!(oc.status, OcPostureStatus::Overclocked);
        assert_eq!(
            oc.provider_meta.as_ref().and_then(|m| m.vcore_offset_mv),
            Some(-25)
        );

        let health = report.hardware_health.as_ref().expect("hardware_health");
        assert_eq!(health.pcie_aer, HealthState::FirmwareFirst);
        assert_eq!(health.psu, HealthState::Redundant);

        let tail = report
            .blackbox_tail_summary
            .as_ref()
            .expect("blackbox_tail_summary");
        assert_eq!(tail.load_waveform, Some(LoadWaveform::SteadyHighLoad));

        let hist = report.history_pattern.as_ref().expect("history_pattern");
        assert_eq!(hist.examined_incidents, 0);

        let attr = report.attribution.as_ref().expect("attribution");
        assert_eq!(attr.primary, AttributionClass::HardwareOcSuspected);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_v041_stale_kdump_rule_a_cross_boot_and_same_boot_force() {
        use crate::kdump_ownership::{lookup_kdump_owner, KDUMP_OWNERSHIP_FILENAME};
        use std::time::{Duration, UNIX_EPOCH};

        let make_wtmp_records = |records: &[(i32, &str, i32)]| -> Vec<u8> {
            let mut out = vec![0u8; 384 * records.len()];
            for (idx, &(ut_type, user, ts)) in records.iter().enumerate() {
                let off = idx * 384;
                out[off..off + 4].copy_from_slice(&ut_type.to_le_bytes());
                out[off + 8..off + 10].copy_from_slice(b"~~");
                let ub = user.as_bytes();
                out[off + 44..off + 44 + ub.len()].copy_from_slice(ub);
                out[off + 340..off + 344].copy_from_slice(&ts.to_le_bytes());
            }
            out
        };

        let base = temp_dir("v041-kdump-rule-a");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        let run_dir = base.join("run");
        fs::create_dir_all(&sysroot).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let boot_1 = "e0410001-1111-2222-3333-444455556666";
        let boot_2 = "e0410002-1111-2222-3333-444455556666";
        let crash_entry = "192.0.2.10-2026-12-05-01_02_03";
        let crash_ts_s = 1_700_000_900i64;

        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-el7\n");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            format!("{boot_1}\n").as_bytes(),
        );
        write_fixture(&sysroot, "proc/stat", b"cpu 0 0 0 0\nbtime 1700001000\n");
        write_fixture(
            &sysroot,
            "var/log/wtmp",
            &make_wtmp_records(&[(2, "reboot", 1_700_000_100), (2, "reboot", 1_700_001_000)]),
        );

        let dmesg_dir = sysroot.join("var/crash").join(crash_entry);
        fs::create_dir_all(&dmesg_dir).unwrap();
        let dmesg_path = dmesg_dir.join("vmcore-dmesg.txt");
        fs::write(
            &dmesg_path,
            b"[  800.100000] BUG: unable to handle kernel paging request at 00000000deadbeef\n\
              [  800.100010] RIP: 0010:net_accel_tx+0x14/0x40 [net_accel_drv]\n\
              [  800.100020] CPU: 2 PID: 400 Comm: worker\n\
              [  800.100030] Kernel panic - not syncing: Fatal exception\n\
              [  800.100040] mce: [Hardware Error]: CPU 2: Machine Check Exception: 5 Bank 4: be00000000800400\n",
        )
        .unwrap();
        fs::File::options()
            .write(true)
            .open(&dmesg_path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(crash_ts_s as u64))
            .unwrap();

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_001_050, 50));

        // 1. Boot 1 collects valid kdump and records ownership in kdump_ownership.json
        let CollectOutcome::Saved {
            report: rep1,
            path: path1,
        } = run_collect_with_options(&cfg, &sysfs, clock.clone(), false, true)
            .expect("boot 1 collect")
        else {
            panic!("expected Saved on boot 1");
        };
        assert!(rep1.stale_kdump_ignored.is_empty());
        assert!(path1
            .join(format!("raw/kdump/{crash_entry}-vmcore-dmesg.txt"))
            .is_file());
        assert!(state_dir.join(KDUMP_OWNERSHIP_FILENAME).is_file());
        assert_eq!(
            lookup_kdump_owner(&state_dir, crash_entry, Some(crash_ts_s)).as_deref(),
            Some(boot_1)
        );
        assert!(!rep1.software_faults.is_empty());
        assert!(!rep1.mca_faults.is_empty());

        // 2. Same-boot --force on boot 1 still allows its own kdump entry
        let CollectOutcome::Saved {
            report: rep1_force,
            path: path1_force,
        } = run_collect_with_options(&cfg, &sysfs, clock.clone(), true, true)
            .expect("boot 1 force collect")
        else {
            panic!("expected Saved on boot 1 force");
        };
        assert!(rep1_force.stale_kdump_ignored.is_empty());
        assert!(path1_force
            .join(format!("raw/kdump/{crash_entry}-vmcore-dmesg.txt"))
            .is_file());

        // 3. Boot 2 after graceful shutdown with the same untouched /var/crash entry on disk:
        //    Rule A MUST completely filter it across raw_files, events, software_faults, and mca_faults!
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            format!("{boot_2}\n").as_bytes(),
        );
        write_fixture(&sysroot, "proc/stat", b"cpu 0 0 0 0\nbtime 1700005000\n");
        write_fixture(
            &sysroot,
            "var/log/wtmp",
            &make_wtmp_records(&[
                (2, "reboot", 1_700_000_100),
                (2, "reboot", 1_700_001_000),
                (1, "shutdown", 1_700_004_900),
                (2, "reboot", 1_700_005_000),
            ]),
        );

        let clock2: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_005_050, 50));
        let CollectOutcome::Saved {
            report: rep2,
            path: path2,
        } = run_collect_with_options(&cfg, &sysfs, clock2, false, true).expect("boot 2 collect")
        else {
            panic!("expected Saved on boot 2");
        };

        assert_eq!(rep2.stale_kdump_ignored, vec![crash_entry.to_string()]);
        assert_eq!(rep2.verdict.priority, VerdictPriority::P0);
        assert_eq!(rep2.verdict.category, RebootCategory::GracefulShutdown);
        assert!(!path2
            .join(format!("raw/kdump/{crash_entry}-vmcore-dmesg.txt"))
            .exists());
        assert!(
            !rep2.events.iter().any(|e| {
                e.event_id.starts_with("kdump-")
                    || e.event_id.starts_with("pstore-vmcore-dmesg")
                    || e.event_id.starts_with("swfault-kdump")
                    || e.details.get("source").and_then(|v| v.as_str()) == Some("kdump")
            }),
            "stale kdump leaked into events: {:?}",
            rep2.events
        );
        assert!(
            rep2.software_faults.is_empty(),
            "stale kdump leaked into software_faults: {:?}",
            rep2.software_faults
        );
        assert!(
            rep2.mca_faults.is_empty(),
            "stale kdump leaked into mca_faults: {:?}",
            rep2.mca_faults
        );
        assert!(
            rep2.verdict.conflicts.iter().any(|c| {
                c.contains("already owned by earlier boot") && c.contains(crash_entry)
            }),
            "expected stale kdump note in conflicts: {:?}",
            rep2.verdict.conflicts
        );
        assert!(
            !rep2.verdict.conflicts.iter().any(|c| c.contains("P3")),
            "stale kdump note must not contain P3: {:?}",
            rep2.verdict.conflicts
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_v041_stale_kdump_rule_b_and_rule_c_temporal_causality() {
        use crate::kdump_ownership::KDUMP_OWNERSHIP_FILENAME;
        use std::time::{Duration, UNIX_EPOCH};

        let make_wtmp = |boots: &[i32]| -> Vec<u8> {
            let mut out = vec![0u8; 384 * boots.len()];
            for (idx, &ts) in boots.iter().enumerate() {
                let off = idx * 384;
                out[off..off + 4].copy_from_slice(&2i32.to_le_bytes());
                out[off + 8..off + 10].copy_from_slice(b"~~");
                out[off + 44..off + 50].copy_from_slice(b"reboot");
                out[off + 340..off + 344].copy_from_slice(&ts.to_le_bytes());
            }
            out
        };

        let base = temp_dir("v041-kdump-rule-bc");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        let run_dir = base.join("run");
        fs::create_dir_all(&sysroot).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let prev_boot = "e041bc01-1111-2222-3333-444455556666";
        let curr_boot = "e041bc02-1111-2222-3333-444455556666";
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-el7\n");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            format!("{curr_boot}\n").as_bytes(),
        );
        write_fixture(&sysroot, "proc/stat", b"cpu 0 0 0 0\nbtime 1700020000\n");
        // prev_boot_start_s = 1_700_010_000, curr_boot_start_s = 1_700_020_000
        write_fixture(
            &sysroot,
            "var/log/wtmp",
            &make_wtmp(&[1_700_010_000, 1_700_020_000]),
        );
        fs::write(state_dir.join("last_boot_id"), format!("{prev_boot}\n")).unwrap();

        // Prev boot blackbox tail ends at 1_700_019_500 -> prev_boot_end_s = 1_700_019_500
        let ring_path = state_dir.join("blackbox.ring");
        let mut ring = RingBuffer::open_or_create(&ring_path, 64 * 1024).unwrap();
        let f = IngestFrameV1::new_telemetry(
            1,
            prev_boot,
            9_500 * 1_000_000_000,
            1_700_019_500 * 1_000_000_000,
        );
        ring.write_frame(&f).unwrap();
        drop(ring);

        let create_crash = |name: &str, mtime_s: u64| {
            let dir = sysroot.join("var/crash").join(name);
            fs::create_dir_all(&dir).unwrap();
            let p = dir.join("vmcore-dmesg.txt");
            fs::write(
                &p,
                b"[  500.000000] Kernel panic - not syncing: Fatal exception\n",
            )
            .unwrap();
            fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(mtime_s))
                .unwrap();
        };

        // Rule B: 1_700_009_000 + 60 < 1_700_010_000 (predates prev boot start)
        create_crash("192.0.2.10-old-start", 1_700_009_000);
        // Rule C: 1_700_018_000 + 600 < 1_700_019_500 (predates prev boot end by >10m)
        create_crash("192.0.2.10-old-end", 1_700_018_000);

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_020_050, 50));

        let CollectOutcome::Saved { report, path } =
            run_collect_with_options(&cfg, &sysfs, clock.clone(), false, true)
                .expect("collect rule b+c")
        else {
            panic!("expected Saved");
        };

        assert_eq!(
            report.stale_kdump_ignored,
            vec![
                "192.0.2.10-old-end".to_string(),
                "192.0.2.10-old-start".to_string(),
            ]
        );
        assert_eq!(report.verdict.priority, VerdictPriority::P4);
        assert_eq!(report.verdict.category, RebootCategory::SilentHardReset);
        assert!(!path.join("raw/kdump").exists());
        assert!(report.software_faults.is_empty());
        assert!(report.mca_faults.is_empty());
        assert!(!state_dir.join(KDUMP_OWNERSHIP_FILENAME).exists());
        assert!(report
            .verdict
            .conflicts
            .iter()
            .any(|c| c.contains("predates prev boot start") && c.contains("192.0.2.10-old-start")));
        assert!(report.verdict.conflicts.iter().any(|c| {
            c.contains("predates prev boot end by >10m") && c.contains("192.0.2.10-old-end")
        }));
        assert!(!report.verdict.conflicts.iter().any(|c| c.contains("P3")));

        // Add a fresh crash matching prev boot end (1_700_019_480) -> accepted on --force!
        create_crash("192.0.2.10-fresh", 1_700_019_480);
        let CollectOutcome::Saved {
            report: rep_fresh,
            path: path_fresh,
        } = run_collect_with_options(&cfg, &sysfs, clock, true, true).expect("collect fresh")
        else {
            panic!("expected Saved");
        };
        assert_eq!(
            rep_fresh.stale_kdump_ignored,
            vec![
                "192.0.2.10-old-end".to_string(),
                "192.0.2.10-old-start".to_string(),
            ]
        );
        assert!(path_fresh
            .join("raw/kdump/192.0.2.10-fresh-vmcore-dmesg.txt")
            .is_file());
        assert_eq!(rep_fresh.verdict.priority, VerdictPriority::P3);
        assert!(state_dir.join(KDUMP_OWNERSHIP_FILENAME).is_file());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_v041_wires_kernel_cmdline_idle_poll_and_hest_pcie_aer_alignment() {
        use hwbox_proto::report::{HealthState, LoadWaveform};

        let base = temp_dir("v041-cmdline-hest");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        let run_dir = base.join("run");
        fs::create_dir_all(&sysroot).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        let prev_boot = "e0415601-1111-2222-3333-444455556666";
        let curr_boot = "e0415602-1111-2222-3333-444455556666";
        write_fixture(&sysroot, "proc/sys/kernel/hostname", b"node-sim-el7\n");
        write_fixture(
            &sysroot,
            "proc/sys/kernel/random/boot_id",
            format!("{curr_boot}\n").as_bytes(),
        );
        write_fixture(
            &sysroot,
            "proc/cmdline",
            b"BOOT_IMAGE=/vmlinuz root=/dev/mapper/root ro idle=poll mce=ignore_ce nmi_watchdog=0\n",
        );
        // HEST present + PCI device present WITHOUT aer_dev_fatal/aer_dev_correctable -> FirmwareFirst
        write_fixture(&sysroot, "sys/firmware/acpi/tables/HEST", b"HEST");
        write_fixture(
            &sysroot,
            "sys/bus/pci/devices/0000_00_01.0/vendor",
            b"0x8086\n",
        );
        fs::write(state_dir.join("last_boot_id"), format!("{prev_boot}\n")).unwrap();

        // Prev-boot frames with 99.5% busy (due to idle=poll) and NO pkg_power_w
        let ring_path = state_dir.join("blackbox.ring");
        let mut ring = RingBuffer::open_or_create(&ring_path, 64 * 1024).unwrap();
        for idx in 0..4u64 {
            let mut f = IngestFrameV1::new_telemetry(
                idx + 1,
                prev_boot,
                (100 + idx) * 1_000_000_000,
                (1_700_000_995 + idx as i64) * 1_000_000_000,
            );
            f.set_cpu_busy_bp(Some(9_950));
            ring.write_frame(&f).unwrap();
        }
        drop(ring);

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_700_001_050, 30));

        let CollectOutcome::Saved { report, .. } =
            run_collect_with_options(&cfg, &sysfs, clock.clone(), false, true)
                .expect("collect v041 cmdline+hest")
        else {
            panic!("expected Saved");
        };

        let cmd = report
            .kernel_cmdline_flags
            .as_ref()
            .expect("kernel_cmdline_flags populated");
        assert!(cmd.idle_poll);
        assert!(cmd.mce_ignore_ce);
        assert!(cmd.nmi_watchdog_disabled);
        assert!(!cmd.nosoftlockup);
        assert!(!cmd.noht);
        assert_eq!(
            cmd.flags,
            vec![
                "idle=poll".to_string(),
                "mce=ignore_ce".to_string(),
                "nmi_watchdog=0".to_string(),
            ]
        );

        let tail = report
            .blackbox_tail_summary
            .as_ref()
            .expect("blackbox_tail_summary");
        assert_eq!(
            tail.load_waveform,
            Some(LoadWaveform::Normal),
            "idle=poll with no pkg_power_w must degrade SteadyHighLoad to Normal"
        );

        let health = report.hardware_health.as_ref().expect("hardware_health");
        assert_eq!(
            health.pcie_aer,
            HealthState::FirmwareFirst,
            "HEST + 0 sysfs AER devices must report FirmwareFirst even when pcie_aer collector is Ok"
        );

        // Standard cmdline (no diagnostic flags) -> kernel_cmdline_flags omitted (None)
        write_fixture(
            &sysroot,
            "proc/cmdline",
            b"BOOT_IMAGE=/vmlinuz root=/dev/mapper/root ro quiet\n",
        );
        let CollectOutcome::Saved {
            report: rep_clean, ..
        } = run_collect_with_options(&cfg, &sysfs, clock, true, true)
            .expect("collect clean cmdline")
        else {
            panic!("expected Saved");
        };
        assert_eq!(rep_clean.kernel_cmdline_flags, None);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn merge_software_faults_merges_partial_journald_with_full_kdump_sdc_record() {
        // RT-02: journald flushes only the opening BUG line (cpu_id=None, task_comm=None, sdc=false)
        // before the crash; kdump captures the full EL7 core-kernel Oops with SDC registers.
        let partial_journal =
            "[ 1200.100000] BUG: unable to handle kernel paging request at 000000001e033df8\n";
        let full_kdump = "\
[ 1200.100000] BUG: unable to handle kernel paging request at 000000001e033df8
[ 1200.100001] IP: [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[ 1200.100002] PGD 0
[ 1200.100003] Oops: 0000 [#1] SMP
[ 1200.100004] Modules linked in: net_accel_drv(OE) nic_sim
[ 1200.100005] CPU: 7 PID: 4123 Comm: sim_worker Tainted: G           OE
[ 1200.100006] task: ffffa060c3fc3180 ti: ffffa0431e030000 task.ti: ffffa0431e030000
[ 1200.100007] RIP: 0010:[<ffffffff857ef64a>]  [<ffffffff857ef64a>] __tlb_remove_page+0xa/0xa0
[ 1200.100008] RSP: 0018:ffffa0431e033c60  EFLAGS: 00010246
[ 1200.100009] CR2: 000000001e033df8
[ 1200.100010] Call Trace:
[ 1200.100011]  [<ffffffff857f0123>] unmap_page_range+0x420/0x9a0
[ 1200.100012] Kernel panic - not syncing: Fatal exception
";

        let merged = merge_software_faults(&[
            ("journal_kernel_err", partial_journal),
            ("kdump:192.0.2.10-2026-12-06", full_kdump),
        ]);
        assert_eq!(
            merged.len(),
            1,
            "partial journald + full kdump must merge into 1 record: {merged:?}"
        );
        let rec = &merged[0];
        assert_eq!(rec.cpu_id, Some(7));
        assert_eq!(rec.task_comm.as_deref(), Some("sim_worker"));
        assert_eq!(rec.culprit_module, None);
        assert_eq!(
            rec.rip_symbol.as_deref(),
            Some("__tlb_remove_page+0xa/0xa0")
        );
        assert_eq!(rec.cr2_hex.as_deref(), Some("0x000000001e033df8"));
        assert_eq!(rec.rsp_hex.as_deref(), Some("0xffffa0431e033c60"));
        assert!(rec.suspected_hw_corruption);
        assert_eq!(
            rec.hw_corruption_reason.as_deref(),
            Some("upper_32bit_zeroed_stack_ptr")
        );

        // Distinct CR2 addresses MUST NOT falsely merge even when one record lacks cpu_id/task_comm
        let distinct_null =
            "[ 1200.200000] BUG: unable to handle kernel NULL pointer dereference at 0000000000000028\n";
        let kept_separate = merge_software_faults(&[
            ("journald", distinct_null),
            ("kdump:192.0.2.10-2026-12-06", full_kdump),
        ]);
        assert_eq!(
            kept_separate.len(),
            2,
            "different CR2 addresses must remain distinct records: {kept_separate:?}"
        );
    }

    #[test]
    fn collect_v050_populates_userspace_crashes_and_wires_attribution() {
        let base = temp_dir("v050-userspace-crashes");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(sysroot.join("proc/sys/kernel/random")).expect("mkdir proc");
        fs::create_dir_all(sysroot.join("var/log")).expect("mkdir var/log");

        fs::write(
            sysroot.join("proc/sys/kernel/random/boot_id"),
            "55556666-7777-8888-9999-aaaabbbbcccc\n",
        )
        .expect("write boot_id");
        fs::write(sysroot.join("proc/sys/kernel/hostname"), "node-sim-sdc\n").expect("write host");
        fs::write(
            sysroot.join("var/log/journal_prev.log"),
            "\
1796550100.000 node-sim-sdc kernel: worker_a[1001]: segfault at 7f1234560000 ip 00007f0000001000 sp 00007fff12345678 error 4 in worker_a[400000+10000]
1796550101.000 node-sim-sdc kernel: worker_b[1002]: trap invalid opcode ip:401234 sp:7fff12345600 error:0 in worker_b[400000+10000]
1796550102.000 node-sim-sdc kernel: worker_c[1003]: segfault at 000000005166fd48 ip 00007f0000002000 sp 00007fff5166fd38 error 4 in worker_c[400000+10000]
",
        )
        .expect("write journal_prev");

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let clock: Arc<dyn Clock> = Arc::new(MockClock::from_secs(1_796_550_200, 100));

        let outcome = run_collect_with(&cfg, &sysfs, clock, false).expect("collect ok");
        let CollectOutcome::Saved { report, .. } = outcome else {
            panic!("expected CollectOutcome::Saved");
        };

        let uc = report
            .userspace_crashes
            .as_ref()
            .expect("userspace_crashes must be populated");
        assert_eq!(uc.total_crashes, 3);
        assert!(uc.suspected_hw_storm);
        let attr = report
            .attribution
            .as_ref()
            .expect("attribution must be populated");
        assert!(
            attr.evidence
                .iter()
                .any(|e| e.code == "oc_userspace_crash_storm"),
            "expected oc_userspace_crash_storm in attribution evidence: {:?}",
            attr.evidence
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_v091_excludes_stale_out_of_boot_window_bmc_sel_and_keeps_in_window_fault() {
        use hwbox_proto::report::{AttributionClass, HealthState};

        let make_sel16 = |rec_id: u16,
                          ts: u32,
                          sensor_type: u8,
                          sensor_num: u8,
                          dir_type: u8,
                          data: [u8; 3]|
         -> [u8; 16] {
            let mut b = [0u8; 16];
            b[0..2].copy_from_slice(&rec_id.to_le_bytes());
            b[2] = 0x02;
            b[3..7].copy_from_slice(&ts.to_le_bytes());
            b[7..9].copy_from_slice(&0x0020u16.to_le_bytes());
            b[9] = 0x04;
            b[10] = sensor_type;
            b[11] = sensor_num;
            b[12] = dir_type;
            b[13..16].copy_from_slice(&data);
            b
        };

        let build_wtmp = || -> Vec<u8> {
            let mut wtmp = vec![0u8; 384 * 3];
            // prev boot at 1_796_500_000
            wtmp[0..4].copy_from_slice(&2i32.to_le_bytes());
            wtmp[8..10].copy_from_slice(b"~~");
            wtmp[44..50].copy_from_slice(b"reboot");
            wtmp[340..344].copy_from_slice(&1_796_500_000i32.to_le_bytes());
            // graceful shutdown at 1_796_510_000
            wtmp[384..388].copy_from_slice(&1i32.to_le_bytes());
            wtmp[384 + 8..384 + 10].copy_from_slice(b"~~");
            wtmp[384 + 44..384 + 52].copy_from_slice(b"shutdown");
            wtmp[384 + 340..384 + 344].copy_from_slice(&1_796_510_000i32.to_le_bytes());
            // current boot at 1_796_510_100
            wtmp[768..772].copy_from_slice(&2i32.to_le_bytes());
            wtmp[768 + 8..768 + 10].copy_from_slice(b"~~");
            wtmp[768 + 44..768 + 50].copy_from_slice(b"reboot");
            wtmp[768 + 340..768 + 344].copy_from_slice(&1_796_510_100i32.to_le_bytes());
            wtmp
        };

        // Part A: 30 stale out-of-window SEL entries (incl. 4 PSU failures + deasserted temp) + graceful shutdown.
        let base_a = temp_dir("v091-bmc-sel-stale-window");
        let sysroot_a = base_a.join("sysroot");
        let state_a = base_a.join("state");
        fs::create_dir_all(&state_a).expect("mkdir state_a");
        fs::write(
            state_a.join("last_boot_id"),
            b"00001111-2222-3333-4444-555566667777\n",
        )
        .expect("write last_boot_id");
        write_fixture(
            &sysroot_a,
            "proc/sys/kernel/random/boot_id",
            b"aaaa1111-2222-3333-4444-555566667777\n",
        );
        write_fixture(&sysroot_a, "proc/sys/kernel/hostname", b"node-sim-win\n");
        write_fixture(&sysroot_a, "var/log/wtmp", &build_wtmp());

        let now_s = 1_796_510_200i64;
        let mut sel_time = vec![0x00u8];
        sel_time.extend_from_slice(&(now_s as u32).to_le_bytes());
        write_fixture(&sysroot_a, "hwbox_fixture/ipmi/sel_time.bin", &sel_time);

        let mut stale_sel = Vec::with_capacity(30 * 16);
        for i in 0..4u16 {
            stale_sel.extend_from_slice(&make_sel16(
                i + 1,
                1_796_400_000 + u32::from(i) * 10,
                0x08,
                0x20,
                0x6F,
                [0x01, 0x00, 0x00], // Power Supply Failure detected
            ));
        }
        stale_sel.extend_from_slice(&make_sel16(
            5,
            1_796_400_050,
            0x01,
            0x05,
            0x81,
            [0x09, 0x00, 0x00], // Temp Upper Critical going high (deasserted)
        ));
        for i in 5..30u16 {
            stale_sel.extend_from_slice(&make_sel16(
                i + 1,
                1_796_400_100 + u32::from(i),
                0x01,
                0x06,
                0x01,
                [0x07, 0x00, 0x00], // Temp Upper Non-Critical going high
            ));
        }
        write_fixture(&sysroot_a, "hwbox_fixture/ipmi/sel_entries.bin", &stale_sel);

        let cfg_a = HwboxConfig {
            state_dir: state_a,
            run_dir: base_a.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let CollectOutcome::Saved {
            report: report_a, ..
        } = run_collect_with(
            &cfg_a,
            &RealSysfs::with_root(&sysroot_a),
            Arc::new(MockClock::from_secs(now_s, 100)),
            false,
        )
        .expect("collect stale window")
        else {
            panic!("expected Saved");
        };

        assert!(report_a.bmc_clock.bmc_clock_valid);
        assert_eq!(report_a.verdict.priority, VerdictPriority::P0);
        assert_eq!(report_a.verdict.category, RebootCategory::GracefulShutdown);
        assert!(!report_a
            .verdict
            .conflicts
            .iter()
            .any(|c| c.contains("P1 (psu_failure)")));
        assert!(report_a
            .verdict
            .conflicts
            .iter()
            .any(|c| c.contains("30 out-of-boot-window bmc_sel event(s) excluded")));
        assert_ne!(
            report_a.hardware_health.as_ref().expect("health").psu,
            HealthState::Degraded
        );
        let attr_a = report_a.attribution.as_ref().expect("attribution");
        assert_eq!(attr_a.primary, AttributionClass::ExternalOps);
        assert!(!attr_a
            .evidence
            .iter()
            .any(|e| e.code == "ops_contradicted_by_fault"));
        let sel_events_a: Vec<_> = report_a
            .events
            .iter()
            .filter(|e| e.event_id.starts_with("ipmi-sel-"))
            .collect();
        assert_eq!(
            sel_events_a.len(),
            30,
            "all 30 stale SEL events kept for audit"
        );
        assert!(sel_events_a.iter().all(|e| e
            .details
            .get("out_of_boot_window")
            .and_then(|v| v.as_bool())
            == Some(true)));

        // Part B: In-window asserted PSU failure alongside graceful shutdown still triggers P1 conflict & Degraded PSU.
        let base_b = temp_dir("v091-bmc-sel-in-window");
        let sysroot_b = base_b.join("sysroot");
        let state_b = base_b.join("state");
        fs::create_dir_all(&state_b).expect("mkdir state_b");
        fs::write(
            state_b.join("last_boot_id"),
            b"00001111-2222-3333-4444-555566667777\n",
        )
        .expect("write last_boot_id");
        write_fixture(
            &sysroot_b,
            "proc/sys/kernel/random/boot_id",
            b"bbbb1111-2222-3333-4444-555566667777\n",
        );
        write_fixture(&sysroot_b, "proc/sys/kernel/hostname", b"node-sim-win\n");
        write_fixture(&sysroot_b, "var/log/wtmp", &build_wtmp());
        write_fixture(&sysroot_b, "hwbox_fixture/ipmi/sel_time.bin", &sel_time);
        let in_win_sel = make_sel16(1, 1_796_505_000, 0x08, 0x20, 0x6F, [0x01, 0x00, 0x00]);
        write_fixture(
            &sysroot_b,
            "hwbox_fixture/ipmi/sel_entries.bin",
            &in_win_sel,
        );

        let cfg_b = HwboxConfig {
            state_dir: state_b,
            run_dir: base_b.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let CollectOutcome::Saved {
            report: report_b, ..
        } = run_collect_with(
            &cfg_b,
            &RealSysfs::with_root(&sysroot_b),
            Arc::new(MockClock::from_secs(now_s, 100)),
            false,
        )
        .expect("collect in-window")
        else {
            panic!("expected Saved");
        };

        assert_eq!(report_b.verdict.priority, VerdictPriority::P0);
        assert_eq!(report_b.verdict.category, RebootCategory::GracefulShutdown);
        assert!(report_b
            .verdict
            .conflicts
            .iter()
            .any(|c| c.contains("P1 (psu_failure)") && c.contains("ipmi-sel-0001")));
        assert_eq!(
            report_b.hardware_health.as_ref().expect("health").psu,
            HealthState::Degraded
        );
        assert!(report_b
            .attribution
            .as_ref()
            .expect("attribution")
            .evidence
            .iter()
            .any(|e| e.code == "ops_contradicted_by_fault"));
        let ev_b = report_b
            .events
            .iter()
            .find(|e| e.event_id == "ipmi-sel-0001")
            .expect("in-window SEL event");
        assert_ne!(
            ev_b.details
                .get("out_of_boot_window")
                .and_then(|v| v.as_bool()),
            Some(true)
        );

        let _ = fs::remove_dir_all(&base_a);
        let _ = fs::remove_dir_all(&base_b);
    }
}

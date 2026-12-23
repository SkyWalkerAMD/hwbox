//! Unified v0.7.0 strictly read-only historical & live forensic orchestrator.
//!
//! Coordinates all 17 canonical diagnostic collectors under a shared [`DeadlineBudget`],
//! synthesizes a deterministic cross-source deduplicated [`DiagnosticFault`] timeline via
//! [`ForensicTimelineBuilder`], and never panics or fails fatally on partial collector errors,
//! permission blocks, missing tools, or timeouts.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant};

use hwbox_decode::amd_gpu::{
    correlate_amdgpu_ras_log_line, parse_amd_gpu_sysfs, AmdGpuLogFaultKind, AmdGpuSysfsInput,
};
use hwbox_decode::cper::{cper_block_to_fault_events, parse_cper_status_block};
use hwbox_decode::cursor::DecodeError;
use hwbox_decode::forensic_timeline::{
    sanitize_and_truncate_utf8, ForensicTimelineBuilder, RawForensicSignal,
};
use hwbox_decode::gpu::{
    correlate_nvidia_xid_line, merge_remapped_rows, normalize_pci_bdf, parse_nvidia_smi_csv,
    parse_nvidia_smi_remapped_csv,
};
use hwbox_decode::ipmi::{
    calibrate_bmc_clock, decode_chassis_status, decode_device_id, decode_restart_cause,
    decode_sel_entry_response, decode_sel_record, decode_sel_time,
    ipmi_to_fault_events_with_clock_check, walk_sel_chain, SelRecord,
};
use hwbox_decode::ipmi_text::{parse_ipmitool_sel_elist, IpmiSelFaultKind};
use hwbox_decode::mca::parse_mca_from_text_with_timestamps_and_remainder;
use hwbox_decode::nvme::parse_nvme_smart_log;
use hwbox_decode::pcie_aer::{parse_aer_kv_text, PcieAerCounters};
use hwbox_decode::pstore::{
    decode_pstore_file, decompress_pstore_zlib, pstore_to_fault_events,
    MAX_PSTORE_DECOMPRESSED_BYTES,
};
use hwbox_decode::rasdaemon::{decode_rasdaemon_db, RasEventKind};
use hwbox_decode::smart_text::{parse_nvme_smart_log_text, parse_smartctl_text, NvmeSmartSummary};
use hwbox_decode::sqlite_ro::{SqliteByteSource, SqliteError};
use hwbox_decode::syslog_hist::{
    parse_journalctl_list_boots, scan_log_stream, HistoricalLogKind, HistoricalLogMatch,
    JournalBootRecord, LogScanLimits,
};
use hwbox_decode::taint::{
    has_hardware_or_crash_taint, taint_flag_names, TAINT_BIT_DIE, TAINT_BIT_MACHINE_CHECK,
};
use hwbox_decode::time_window::{parse_rfc3339_utc, TimeWindow};
use hwbox_decode::tzif::TzifData;
use hwbox_decode::wtmp::{
    parse_last_x_text, parse_wtmp_binary, WtmpSummary, UT_BOOT_TIME, UT_RUN_LVL,
};
use hwbox_os::amd_gpu::probe_amd_gpus;
use hwbox_os::cmd_exec::{
    is_sandbox_root, isolated_error_to_collector_health, os_error_to_collector_health,
    DeadlineBudget, IsolatedExecError, COLLECTOR_STATUS_TIMEOUT_ISOLATED,
};
use hwbox_os::hist_logs::{
    collect_rotated_var_logs, has_persistent_journal_dir,
    probe_journal_boot_logs_windowed_isolated, probe_journal_list_boots_isolated,
    read_localtime_tzif,
};
use hwbox_os::host_resources::{probe_host_resources, probe_last_x_reboots_isolated};
use hwbox_os::ipmi_ioctl::LinuxIpmiDevice;
use hwbox_os::nvme_ioctl::LinuxNvmeDevice;
use hwbox_os::oob_probes::{
    enumerate_storage_devices, nvidia_gpu_present, probe_ipmitool_sel_elist_isolated,
    probe_nvidia_smi_health_isolated, probe_nvidia_smi_remapped_isolated,
    probe_nvme_smart_cli_isolated, probe_smartctl_device_isolated,
};
use hwbox_os::pstore_kdump::{
    probe_thermal_throttle, read_kdump_vmcore_dmesg_head_tail, read_mcelog_tail, read_wtmp_bytes,
    salvage_pstore, salvage_systemd_pstore, RasdaemonDbReader,
};
use hwbox_os::sysfs::{has_acpi_hest, RealSysfs};
use hwbox_os::{
    Clock, IpmiTransport, NvmeTransport, OsError, ReadOnlyIpmiCmd, SysfsAccess, SystemClock,
};
use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::collector_filter::CollectorFilter;
use hwbox_proto::diagnostics::{
    BootHistoryEntry, CollectorHealth, CollectorHealthStatus, DiagnosticCategory, DiagnosticScope,
    DiagnosticSeverity, DiagnosticsOptions, DiagnosticsSummaryV1, HostResourcesV1,
    DIAGNOSTICS_SCHEMA_VERSION, MAX_SINCE_BOOTS, MAX_SINCE_DAYS,
};
use hwbox_proto::report::{format_utc_iso8601, BmcClockInfo};
use hwbox_proto::PRODUCT_VERSION;

const MAX_JOURNAL_LINES_PER_BOOT: usize = 2_000;
const MAX_ROTATED_LOG_FILES: usize = 16;
const MAX_ROTATED_LOG_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ROTATED_LOG_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_RASDAEMON_DB_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RASDAEMON_ROWS_PER_TABLE: usize = 500;
const MAX_KDUMP_DIRS: usize = 10;
const MAX_KDUMP_HEAD_BYTES: usize = 64 * 1024;
const MAX_KDUMP_TAIL_BYTES: usize = 64 * 1024;
const NVME_ELEVATED_UNSAFE_SHUTDOWNS: u64 = 20;

/// Parse a CLI duration string into milliseconds with explicit `[min_ms, max_ms]` bounds.
///
/// - Bare positive integers (e.g. `"5"`, `"20"`) are interpreted as **seconds** (`5_000`, `20_000`).
/// - `"5s"` / `"5S"` are interpreted as seconds.
/// - `"5000ms"` / `"5000MS"` are interpreted as milliseconds.
/// - Rejects zero, negative values, overflow, trailing garbage, and out-of-range durations.
pub fn parse_timeout_ms(
    raw: &str,
    min_ms: u64,
    max_ms: u64,
    flag_name: &str,
) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "invalid {flag_name} value '{raw}': expected positive seconds (e.g. 5, 5s) or milliseconds (e.g. 5000ms)"
        ));
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "invalid {flag_name} value '{raw}': duration must be positive"
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    let ms = if let Some(num_str) = lower.strip_suffix("ms") {
        parse_strict_digits_u64(num_str, raw, flag_name)?
    } else if let Some(num_str) = lower.strip_suffix('s') {
        let secs = parse_strict_digits_u64(num_str, raw, flag_name)?;
        secs.checked_mul(1_000).ok_or_else(|| {
            format!("invalid {flag_name} value '{raw}': duration overflows milliseconds")
        })?
    } else {
        let secs = parse_strict_digits_u64(&lower, raw, flag_name)?;
        secs.checked_mul(1_000).ok_or_else(|| {
            format!("invalid {flag_name} value '{raw}': duration overflows milliseconds")
        })?
    };

    if ms == 0 {
        return Err(format!(
            "invalid {flag_name} value '{raw}': duration must be greater than 0"
        ));
    }
    if ms < min_ms || ms > max_ms {
        return Err(format!(
            "{flag_name} must be between {min_ms}ms and {max_ms}ms (got {ms}ms from '{raw}')"
        ));
    }
    Ok(ms)
}

fn parse_strict_digits_u64(digits: &str, raw: &str, flag_name: &str) -> Result<u64, String> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid {flag_name} value '{raw}': expected integer seconds (e.g. 5, 5s) or milliseconds (e.g. 5000ms)"
        ));
    }
    digits
        .parse::<u64>()
        .map_err(|_| format!("invalid {flag_name} value '{raw}': numeric overflow"))
}

/// Parse `--since-boots <1..=50>`.
pub fn parse_since_boots(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid --since-boots value '{raw}' (expected integer 1..={MAX_SINCE_BOOTS})"
        ));
    }
    let val = trimmed.parse::<u32>().map_err(|_| {
        format!("invalid --since-boots value '{raw}' (expected integer 1..={MAX_SINCE_BOOTS})")
    })?;
    if val == 0 || val > MAX_SINCE_BOOTS {
        return Err(format!(
            "--since-boots must be between 1 and {MAX_SINCE_BOOTS} (got {val})"
        ));
    }
    Ok(val)
}

/// Parse `--since-days <1..=365>`.
pub fn parse_since_days(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "invalid --since-days value '{raw}' (expected integer 1..={MAX_SINCE_DAYS})"
        ));
    }
    let val = trimmed.parse::<u32>().map_err(|_| {
        format!("invalid --since-days value '{raw}' (expected integer 1..={MAX_SINCE_DAYS})")
    })?;
    if val == 0 || val > MAX_SINCE_DAYS {
        return Err(format!(
            "--since-days must be between 1 and {MAX_SINCE_DAYS} (got {val})"
        ));
    }
    Ok(val)
}

/// Parse `--since-utc <RFC3339>` into UTC epoch seconds.
pub fn parse_since_utc(raw: &str) -> Result<i64, String> {
    parse_rfc3339_utc(raw).map_err(|e| format!("invalid --since-utc value '{raw}': {e}"))
}

/// Parse `--until-utc <RFC3339>` into UTC epoch seconds.
pub fn parse_until_utc(raw: &str) -> Result<i64, String> {
    parse_rfc3339_utc(raw).map_err(|e| format!("invalid --until-utc value '{raw}': {e}"))
}

/// Validate that `--since-utc <= --until-utc` when both bounds are provided.
pub fn validate_time_window_bounds(
    since_utc_s: Option<i64>,
    until_utc_s: Option<i64>,
) -> Result<TimeWindow, String> {
    if let (Some(s), Some(u)) = (since_utc_s, until_utc_s) {
        if s > u {
            return Err(format!(
                "--since-utc ({}) must be <= --until-utc ({})",
                format_utc_iso8601(s),
                format_utc_iso8601(u)
            ));
        }
    }
    Ok(TimeWindow {
        since_utc_s,
        until_utc_s,
    })
}

/// Parse `--collectors <list>` allowlist/group specification.
pub fn parse_collectors_arg(raw: &str) -> Result<CollectorFilter, String> {
    CollectorFilter::parse(raw)
}

/// Execute all 18 canonical read-only diagnostic collectors under a shared timeout budget using
/// the system wall-clock. Never fails or panics.
pub fn run_diagnostics(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    state_dir: Option<&Path>,
    opts: &DiagnosticsOptions,
) -> DiagnosticsSummaryV1 {
    run_diagnostics_with_clock(sysfs, sysfs_root, state_dir, &SystemClock, opts)
}

/// Execute all 18 canonical read-only diagnostic collectors with an explicit [`Clock`] for
/// deterministic timestamps in tests and archives. Never fails or panics.
pub fn run_diagnostics_with_clock(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    state_dir: Option<&Path>,
    clock: &dyn Clock,
    opts: &DiagnosticsOptions,
) -> DiagnosticsSummaryV1 {
    let budget = DeadlineBudget::new(
        Duration::from_millis(opts.total_timeout_ms),
        Duration::from_millis(opts.collector_timeout_ms),
    );
    let now_s = clock.now_realtime_s();
    let generated_at = format_utc_iso8601(now_s);
    let window = TimeWindow {
        since_utc_s: opts.since_utc_s,
        until_utc_s: opts.until_utc_s,
    };
    let allows = |name: &str| -> bool {
        opts.collector_filter
            .as_ref()
            .is_none_or(|f| f.allows(name))
    };

    let mut collectors: BTreeMap<String, CollectorHealth> = BTreeMap::new();
    let mut builder = ForensicTimelineBuilder::default().with_time_window(window);

    // 1..3. Host memory, disk, uptime, boot_id, and kernel taint.
    let want_mem = allows("host_memory");
    let want_disk = allows("host_disk");
    let want_taint = allows("kernel_taint");
    let host_resources = if !want_mem && !want_disk && !want_taint {
        collectors.insert(
            "host_memory".to_string(),
            CollectorFilter::skipped_collector_health("host_memory"),
        );
        collectors.insert(
            "host_disk".to_string(),
            CollectorFilter::skipped_collector_health("host_disk"),
        );
        collectors.insert(
            "kernel_taint".to_string(),
            CollectorFilter::skipped_collector_health("kernel_taint"),
        );
        let boot_id = sysfs
            .read_to_string("proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        HostResourcesV1 {
            mem_source: "skipped".to_string(),
            disk_path: "/".to_string(),
            boot_id,
            ..HostResourcesV1::default()
        }
    } else if budget.is_exhausted() {
        collectors.insert(
            "host_memory".to_string(),
            if want_mem {
                skipped_budget_exhausted()
            } else {
                CollectorFilter::skipped_collector_health("host_memory")
            },
        );
        collectors.insert(
            "host_disk".to_string(),
            if want_disk {
                skipped_budget_exhausted()
            } else {
                CollectorFilter::skipped_collector_health("host_disk")
            },
        );
        collectors.insert(
            "kernel_taint".to_string(),
            if want_taint {
                skipped_budget_exhausted()
            } else {
                CollectorFilter::skipped_collector_health("kernel_taint")
            },
        );
        HostResourcesV1 {
            mem_source: "unavailable".to_string(),
            disk_path: "/".to_string(),
            ..HostResourcesV1::default()
        }
    } else {
        let mut probe = probe_host_resources(sysfs, state_dir);
        collectors.insert(
            "host_memory".to_string(),
            if want_mem {
                probe.mem_status
            } else {
                CollectorFilter::skipped_collector_health("host_memory")
            },
        );
        collectors.insert(
            "host_disk".to_string(),
            if want_disk {
                probe.disk_status
            } else {
                CollectorFilter::skipped_collector_health("host_disk")
            },
        );

        if want_taint {
            if let Some(mask) = probe.resources.kernel_tainted {
                let flags = taint_flag_names(mask);
                probe.resources.kernel_taint_flags = flags.clone();
                if has_hardware_or_crash_taint(mask) {
                    let has_mce = (mask & (1u64 << TAINT_BIT_MACHINE_CHECK)) != 0;
                    let has_die = (mask & (1u64 << TAINT_BIT_DIE)) != 0;
                    let category = if has_mce {
                        DiagnosticCategory::HardwareError
                    } else {
                        DiagnosticCategory::StabilityFault
                    };
                    let severity = if has_mce || has_die {
                        DiagnosticSeverity::Critical
                    } else {
                        DiagnosticSeverity::Warning
                    };
                    builder.push(RawForensicSignal {
                        category,
                        severity,
                        scope: DiagnosticScope::CurrentBoot,
                        boot_id: probe.resources.boot_id.clone(),
                        boot_offset: Some(0),
                        source: "kernel_taint".to_string(),
                        timestamp: None,
                        count: 1,
                        dedup_domain: format!("kernel:taint:{mask}"),
                        summary: format!(
                            "Kernel tainted with hardware/crash flag(s): {}",
                            flags.join(", ")
                        ),
                        raw_excerpt: format!(
                            "/proc/sys/kernel/tainted={mask} flags=[{}]",
                            flags.join(",")
                        ),
                        probable_cause: None,
                        suggested_action: None,
                    });
                }
            }
            collectors.insert("kernel_taint".to_string(), probe.taint_status);
        } else {
            collectors.insert(
                "kernel_taint".to_string(),
                CollectorFilter::skipped_collector_health("kernel_taint"),
            );
        }
        probe.resources
    };

    let current_boot_id = host_resources.boot_id.as_deref();

    // 4. edac_sysfs
    let h_edac = if !allows("edac_sysfs") {
        CollectorFilter::skipped_collector_health("edac_sysfs")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_edac_sysfs(sysfs, current_boot_id, &mut builder)
    };
    collectors.insert("edac_sysfs".to_string(), h_edac);

    // 5. pcie_aer_sysfs
    let h_aer = if !allows("pcie_aer_sysfs") {
        CollectorFilter::skipped_collector_health("pcie_aer_sysfs")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_pcie_aer_sysfs(sysfs, current_boot_id, &mut builder)
    };
    collectors.insert("pcie_aer_sysfs".to_string(), h_aer);

    // 6. thermal_sysfs
    let h_thermal = if !allows("thermal_sysfs") {
        CollectorFilter::skipped_collector_health("thermal_sysfs")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_thermal_sysfs(sysfs, current_boot_id, &mut builder)
    };
    collectors.insert("thermal_sysfs".to_string(), h_thermal);

    // 7. acpi_bert
    let h_bert = if !allows("acpi_bert") {
        CollectorFilter::skipped_collector_health("acpi_bert")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_acpi_bert(sysfs, &mut builder)
    };
    collectors.insert("acpi_bert".to_string(), h_bert);

    // 8. bmc_sel
    let h_bmc = if !allows("bmc_sel") {
        CollectorFilter::skipped_collector_health("bmc_sel")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_bmc_sel(sysfs, sysfs_root, clock, opts, &budget, &mut builder)
    };
    collectors.insert("bmc_sel".to_string(), h_bmc);

    let need_local_tz = !budget.is_exhausted()
        && (allows("journald_history")
            || allows("syslog_rotated")
            || allows("mcelog")
            || allows("pstore")
            || allows("kdump"));
    let local_tz = if need_local_tz {
        read_localtime_tzif(sysfs_root).and_then(|bytes| TzifData::parse(&bytes).ok())
    } else {
        None
    };

    // 9. journald_history
    let (h_journal, journal_boots) = if !allows("journald_history") {
        (
            CollectorFilter::skipped_collector_health("journald_history"),
            Vec::new(),
        )
    } else if budget.is_exhausted() {
        (skipped_budget_exhausted(), Vec::new())
    } else {
        collect_journald_history(
            sysfs,
            sysfs_root,
            now_s,
            local_tz.as_ref(),
            opts,
            &window,
            &budget,
            &mut builder,
        )
    };
    collectors.insert("journald_history".to_string(), h_journal);

    // 10. syslog_rotated
    let h_syslog = if !allows("syslog_rotated") {
        CollectorFilter::skipped_collector_health("syslog_rotated")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_syslog_rotated(
            sysfs,
            sysfs_root,
            now_s,
            local_tz.as_ref(),
            opts,
            &budget,
            &mut builder,
        )
    };
    collectors.insert("syslog_rotated".to_string(), h_syslog);

    // 11. rasdaemon_db
    let h_ras = if !allows("rasdaemon_db") {
        CollectorFilter::skipped_collector_health("rasdaemon_db")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_rasdaemon_db(sysfs_root, opts, &mut builder)
    };
    collectors.insert("rasdaemon_db".to_string(), h_ras);

    // 12. mcelog
    let h_mcelog = if !allows("mcelog") {
        CollectorFilter::skipped_collector_health("mcelog")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_mcelog(
            sysfs,
            sysfs_root,
            now_s,
            local_tz.as_ref(),
            opts,
            &mut builder,
        )
    };
    collectors.insert("mcelog".to_string(), h_mcelog);

    // 13. pstore
    let h_pstore = if !allows("pstore") {
        CollectorFilter::skipped_collector_health("pstore")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_pstore(sysfs, now_s, local_tz.as_ref(), opts, &mut builder)
    };
    collectors.insert("pstore".to_string(), h_pstore);

    // 14. kdump
    let h_kdump = if !allows("kdump") {
        CollectorFilter::skipped_collector_health("kdump")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_kdump(
            sysfs,
            sysfs_root,
            now_s,
            local_tz.as_ref(),
            opts,
            &mut builder,
        )
    };
    collectors.insert("kdump".to_string(), h_kdump);

    // 15. storage_smart
    let h_smart = if !allows("storage_smart") {
        CollectorFilter::skipped_collector_health("storage_smart")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_storage_smart(sysfs, sysfs_root, opts, &budget, &mut builder)
    };
    collectors.insert("storage_smart".to_string(), h_smart);

    // 16. nvidia_gpu
    let h_gpu = if !allows("nvidia_gpu") {
        CollectorFilter::skipped_collector_health("nvidia_gpu")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_nvidia_gpu(sysfs, sysfs_root, opts, &budget, &mut builder)
    };
    collectors.insert("nvidia_gpu".to_string(), h_gpu);

    // 17. amd_gpu (pure read-only sysfs/RAS with BMC integrated VGA filter)
    let h_amd_gpu = if !allows("amd_gpu") {
        CollectorFilter::skipped_collector_health("amd_gpu")
    } else if budget.is_exhausted() {
        skipped_budget_exhausted()
    } else {
        collect_amd_gpu(sysfs, current_boot_id, &mut builder)
    };
    collectors.insert("amd_gpu".to_string(), h_amd_gpu);

    // 18. boot_history
    let (h_boot, mut boot_history) = if !allows("boot_history") {
        (
            CollectorFilter::skipped_collector_health("boot_history"),
            Vec::new(),
        )
    } else if budget.is_exhausted() {
        (skipped_budget_exhausted(), Vec::new())
    } else {
        collect_boot_history(
            sysfs,
            sysfs_root,
            &host_resources,
            now_s,
            opts,
            &budget,
            &journal_boots,
            &mut builder,
        )
    };
    collectors.insert("boot_history".to_string(), h_boot);

    let mut fault_timeline = builder.build();
    if window.is_active() {
        boot_history = window.filter_boot_history(boot_history);
        fault_timeline = window.filter_fault_timeline(fault_timeline);
    }

    let partial_degraded = collectors.values().any(|c| c.status.is_degraded());
    let total_duration_ms = budget.elapsed_ms();
    let requested_collectors = opts
        .collector_filter
        .as_ref()
        .map(CollectorFilter::requested_collectors)
        .unwrap_or_default();
    let skipped_collectors = opts
        .collector_filter
        .as_ref()
        .map(CollectorFilter::skipped_collectors)
        .unwrap_or_default();
    let correlation_id = opts.context.as_ref().and_then(|c| c.correlation_id.clone());
    let context = opts.context.clone().filter(|c| !c.is_empty());

    DiagnosticsSummaryV1 {
        schema_version: DIAGNOSTICS_SCHEMA_VERSION.to_string(),
        hwbox_version: PRODUCT_VERSION.to_string(),
        generated_at,
        history_included: opts.history_included,
        since_boots: opts.since_boots,
        since_days: opts.since_days,
        collector_timeout_ms: opts.collector_timeout_ms,
        total_timeout_ms: opts.total_timeout_ms,
        total_duration_ms,
        partial_degraded,
        host_resources,
        collectors,
        boot_history,
        fault_timeline,
        since_utc: window.since_rfc3339(),
        until_utc: window.until_rfc3339(),
        requested_collectors,
        skipped_collectors,
        correlation_id,
        context,
        baseline_delta: None,
    }
}

fn skipped_budget_exhausted() -> CollectorHealth {
    CollectorHealth::with_metrics(
        CollectorHealthStatus::Timeout,
        "skipped: total timeout budget exhausted",
        0,
        0,
    )
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------
// Collector 4: edac_sysfs
// ---------------------------------------------------------------------------

fn read_u64_sysfs(sysfs: &dyn SysfsAccess, rel_path: &str) -> Result<u64, OsError> {
    let raw = sysfs.read_to_string(rel_path)?;
    raw.trim()
        .parse::<u64>()
        .map_err(|_| OsError::InvalidResponse(format!("non-integer sysfs value in {rel_path}")))
}

fn collect_edac_sysfs(
    sysfs: &dyn SysfsAccess,
    current_boot_id: Option<&str>,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    let hest_present = has_acpi_hest(sysfs);

    let mc_entries = match sysfs.list_dir("sys/devices/system/edac/mc") {
        Ok(list) => list,
        Err(OsError::PermissionDenied(msg)) => {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                msg,
                elapsed_ms(started),
                0,
            );
        }
        Err(OsError::NotFound(_)) => {
            if hest_present {
                return CollectorHealth::with_metrics(
                    CollectorHealthStatus::Disabled,
                    "ACPI HEST firmware-first active (EDAC sysfs mc* absent)",
                    elapsed_ms(started),
                    0,
                );
            }
            if sysfs.exists("sys/devices/system/edac") {
                return CollectorHealth::with_metrics(
                    CollectorHealthStatus::Disabled,
                    "/sys/devices/system/edac present without mc* controllers",
                    elapsed_ms(started),
                    0,
                );
            }
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/sys/devices/system/edac/mc not present",
                elapsed_ms(started),
                0,
            );
        }
        Err(err) => return os_error_to_collector_health(&err, elapsed_ms(started)),
    };

    let mcs: Vec<String> = mc_entries
        .into_iter()
        .filter(|e| e.starts_with("mc"))
        .collect();
    if mcs.is_empty() {
        let detail = if hest_present {
            "ACPI HEST firmware-first active (0 mc* controllers under EDAC sysfs)"
        } else {
            "/sys/devices/system/edac/mc present with 0 mc* controllers"
        };
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::Disabled,
            detail,
            elapsed_ms(started),
            0,
        );
    }

    let mut total_ce: u64 = 0;
    let mut total_ue: u64 = 0;
    let mut slots_scanned: u64 = 0;
    let mut records_emitted: u64 = 0;
    let mut perm_denied = false;

    for mc in &mcs {
        let mc_rel = format!("sys/devices/system/edac/mc/{mc}");
        let children = match sysfs.list_dir(&mc_rel) {
            Ok(c) => c,
            Err(OsError::PermissionDenied(_)) => {
                perm_denied = true;
                continue;
            }
            Err(_) => continue,
        };

        let dimm_dirs: Vec<&String> = children.iter().filter(|c| c.starts_with("dimm")).collect();
        let mut mc_ce_sum: u64 = 0;
        let mut mc_ue_sum: u64 = 0;
        let mut mc_labels_ce: Vec<String> = Vec::new();
        let mut mc_labels_ue: Vec<String> = Vec::new();

        if !dimm_dirs.is_empty() {
            for dimm_id in dimm_dirs {
                slots_scanned += 1;
                let base = format!("{mc_rel}/{dimm_id}");
                let label = sysfs
                    .read_to_string(&format!("{base}/dimm_label"))
                    .ok()
                    .map(|s| sanitize_control_chars(s.trim()))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("{mc}/{dimm_id}"));

                let ce = match read_u64_sysfs(sysfs, &format!("{base}/dimm_ce_count")) {
                    Ok(v) => v,
                    Err(OsError::PermissionDenied(_)) => {
                        perm_denied = true;
                        0
                    }
                    Err(_) => 0,
                };
                let ue = match read_u64_sysfs(sysfs, &format!("{base}/dimm_ue_count")) {
                    Ok(v) => v,
                    Err(OsError::PermissionDenied(_)) => {
                        perm_denied = true;
                        0
                    }
                    Err(_) => 0,
                };

                if ce > 0 {
                    mc_ce_sum = mc_ce_sum.saturating_add(ce);
                    mc_labels_ce.push(format!("{label}={ce}"));
                }
                if ue > 0 {
                    mc_ue_sum = mc_ue_sum.saturating_add(ue);
                    mc_labels_ue.push(format!("{label}={ue}"));
                }
            }
        } else {
            let csrow_dirs: Vec<&String> =
                children.iter().filter(|c| c.starts_with("csrow")).collect();
            if !csrow_dirs.is_empty() {
                for csrow_id in csrow_dirs {
                    slots_scanned += 1;
                    let base = format!("{mc_rel}/{csrow_id}");
                    let label = sysfs
                        .read_to_string(&format!("{base}/ch0_dimm_label"))
                        .ok()
                        .or_else(|| sysfs.read_to_string(&format!("{base}/ch1_dimm_label")).ok())
                        .map(|s| sanitize_control_chars(s.trim()))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("{mc}/{csrow_id}"));
                    let ce = read_u64_sysfs(sysfs, &format!("{base}/ce_count")).unwrap_or(0);
                    let ue = read_u64_sysfs(sysfs, &format!("{base}/ue_count")).unwrap_or(0);
                    if ce > 0 {
                        mc_ce_sum = mc_ce_sum.saturating_add(ce);
                        mc_labels_ce.push(format!("{label}={ce}"));
                    }
                    if ue > 0 {
                        mc_ue_sum = mc_ue_sum.saturating_add(ue);
                        mc_labels_ue.push(format!("{label}={ue}"));
                    }
                }
            } else {
                // Controller-level fallback counters (`mcN/ce_count`, `mcN/ue_count`).
                let ce = read_u64_sysfs(sysfs, &format!("{mc_rel}/ce_count")).unwrap_or(0);
                let ue = read_u64_sysfs(sysfs, &format!("{mc_rel}/ue_count")).unwrap_or(0);
                if ce > 0 {
                    mc_ce_sum = mc_ce_sum.saturating_add(ce);
                    mc_labels_ce.push(format!("{mc}={ce}"));
                }
                if ue > 0 {
                    mc_ue_sum = mc_ue_sum.saturating_add(ue);
                    mc_labels_ue.push(format!("{mc}={ue}"));
                }
            }
        }

        total_ce = total_ce.saturating_add(mc_ce_sum);
        total_ue = total_ue.saturating_add(mc_ue_sum);

        let mc_lower = mc.to_ascii_lowercase();
        if mc_ue_sum > 0 {
            records_emitted += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "edac_sysfs".to_string(),
                timestamp: None,
                count: mc_ue_sum,
                dedup_domain: format!("edac:ue:{mc_lower}"),
                summary: format!("EDAC uncorrectable ECC errors on {mc} (UE={mc_ue_sum})"),
                raw_excerpt: format!(
                    "edac/{mc} ue_count={mc_ue_sum} [{}]",
                    mc_labels_ue.join(", ")
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
        if mc_ce_sum > 0 {
            records_emitted += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "edac_sysfs".to_string(),
                timestamp: None,
                count: mc_ce_sum,
                dedup_domain: format!("edac:ce:{mc_lower}"),
                summary: format!("EDAC corrected ECC errors on {mc} (CE={mc_ce_sum})"),
                raw_excerpt: format!(
                    "edac/{mc} ce_count={mc_ce_sum} [{}]",
                    mc_labels_ce.join(", ")
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
    }

    if perm_denied && slots_scanned == 0 && total_ce == 0 && total_ue == 0 {
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::PermissionDenied,
            "permission denied reading EDAC sysfs counters",
            elapsed_ms(started),
            0,
        );
    }

    CollectorHealth::ok(
        format!(
            "{} mc controller(s), {slots_scanned} DIMM/csrow slot(s) scanned (CE={total_ce}, UE={total_ue})",
            mcs.len()
        ),
        elapsed_ms(started),
        records_emitted,
    )
}

// ---------------------------------------------------------------------------
// Collector 5: pcie_aer_sysfs
// ---------------------------------------------------------------------------

fn collect_pcie_aer_sysfs(
    sysfs: &dyn SysfsAccess,
    current_boot_id: Option<&str>,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    let hest_present = has_acpi_hest(sysfs);
    let devs = match sysfs.list_dir("sys/bus/pci/devices") {
        Ok(list) => list,
        Err(OsError::PermissionDenied(msg)) => {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                msg,
                elapsed_ms(started),
                0,
            );
        }
        Err(OsError::NotFound(_)) => {
            if hest_present {
                return CollectorHealth::with_metrics(
                    CollectorHealthStatus::Disabled,
                    "ACPI HEST firmware-first active; zero PCIe AER sysfs devices",
                    elapsed_ms(started),
                    0,
                );
            }
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/sys/bus/pci/devices not present",
                elapsed_ms(started),
                0,
            );
        }
        Err(err) => return os_error_to_collector_health(&err, elapsed_ms(started)),
    };

    let mut aer_devices: u64 = 0;
    let mut perm_denied_count: u64 = 0;
    let mut faults_emitted: u64 = 0;

    for entry in devs {
        let base = format!("sys/bus/pci/devices/{entry}");
        let mut dev_has_aer = false;

        let mut read_aer = |fname: &str| -> BTreeMap<String, u64> {
            match sysfs.read_to_string(&format!("{base}/{fname}")) {
                Ok(text) => {
                    dev_has_aer = true;
                    parse_aer_kv_text(&text)
                }
                Err(OsError::PermissionDenied(_)) => {
                    perm_denied_count += 1;
                    BTreeMap::new()
                }
                Err(_) => BTreeMap::new(),
            }
        };

        let counters = PcieAerCounters {
            correctable: read_aer("aer_dev_correctable"),
            nonfatal: read_aer("aer_dev_nonfatal"),
            fatal: read_aer("aer_dev_fatal"),
        };

        if !dev_has_aer {
            continue;
        }
        aer_devices += 1;

        let bdf = normalize_pci_bdf(&entry.replace('_', ":"));
        let fatal_total = counters.fatal_total();
        let nonfatal_total = counters.nonfatal_total();
        let cor_total = counters.correctable_total();

        if fatal_total > 0 {
            faults_emitted += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "pcie_aer_sysfs".to_string(),
                timestamp: None,
                count: fatal_total,
                dedup_domain: format!("pcie_aer:fatal:{bdf}"),
                summary: format!("PCIe AER fatal errors on {bdf} (total={fatal_total})"),
                raw_excerpt: format!(
                    "{bdf}/aer_dev_fatal: {}",
                    format_nonzero_aer_map(&counters.fatal)
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
        if nonfatal_total > 0 {
            faults_emitted += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "pcie_aer_sysfs".to_string(),
                timestamp: None,
                count: nonfatal_total,
                dedup_domain: format!("pcie_aer:uncorrected:{bdf}"),
                summary: format!(
                    "PCIe AER uncorrected non-fatal errors on {bdf} (total={nonfatal_total})"
                ),
                raw_excerpt: format!(
                    "{bdf}/aer_dev_nonfatal: {}",
                    format_nonzero_aer_map(&counters.nonfatal)
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
        if cor_total > 0 {
            faults_emitted += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "pcie_aer_sysfs".to_string(),
                timestamp: None,
                count: cor_total,
                dedup_domain: format!("pcie_aer:corrected:{bdf}"),
                summary: format!("PCIe AER corrected errors on {bdf} (total={cor_total})"),
                raw_excerpt: format!(
                    "{bdf}/aer_dev_correctable: {}",
                    format_nonzero_aer_map(&counters.correctable)
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
    }

    if aer_devices == 0 && perm_denied_count > 0 {
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::PermissionDenied,
            "permission denied reading PCIe AER sysfs counters",
            elapsed_ms(started),
            0,
        );
    }
    if aer_devices == 0 {
        if hest_present {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::Disabled,
                "ACPI HEST firmware-first active; zero PCIe AER sysfs devices",
                elapsed_ms(started),
                0,
            );
        }
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "no PCIe AER sysfs counters exposed",
            elapsed_ms(started),
            0,
        );
    }

    CollectorHealth::ok(
        format!(
            "{aer_devices} PCIe AER device(s) scanned, {faults_emitted} non-zero error group(s)"
        ),
        elapsed_ms(started),
        faults_emitted,
    )
}

fn format_nonzero_aer_map(map: &BTreeMap<String, u64>) -> String {
    let parts: Vec<String> = map
        .iter()
        .filter(|(k, v)| **v > 0 && !k.starts_with("TOTAL_ERR_"))
        .take(6)
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if parts.is_empty() {
        map.iter()
            .filter(|(_, v)| **v > 0)
            .take(4)
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        parts.join(" ")
    }
}

// ---------------------------------------------------------------------------
// Collector 6: thermal_sysfs
// ---------------------------------------------------------------------------

fn collect_thermal_sysfs(
    sysfs: &dyn SysfsAccess,
    current_boot_id: Option<&str>,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    if let Err(err) = sysfs.list_dir("sys/devices/system/cpu") {
        return os_error_to_collector_health(&err, elapsed_ms(started));
    }

    let counts = probe_thermal_throttle(sysfs);
    if counts.is_empty() {
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "no CPU thermal_throttle sysfs counters exposed",
            elapsed_ms(started),
            0,
        );
    }

    let mut thermal_total: u64 = 0;
    let mut thermal_samples: Vec<String> = Vec::new();
    let mut power_total: u64 = 0;
    let mut power_samples: Vec<String> = Vec::new();

    for (path, val) in &counts {
        if *val == 0 {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains("power_limit") {
            power_total = power_total.saturating_add(*val);
            if power_samples.len() < 6 {
                power_samples.push(format!("{path}={val}"));
            }
        } else {
            thermal_total = thermal_total.saturating_add(*val);
            if thermal_samples.len() < 6 {
                thermal_samples.push(format!("{path}={val}"));
            }
        }
    }

    let mut emitted = 0u64;
    if thermal_total > 0 {
        emitted += 1;
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::ThermalThrottle,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: current_boot_id.map(str::to_string),
            boot_offset: Some(0),
            source: "thermal_sysfs".to_string(),
            timestamp: None,
            count: thermal_total,
            dedup_domain: "thermal:pkg_throttle".to_string(),
            summary: format!("CPU thermal throttle counters non-zero (total={thermal_total})"),
            raw_excerpt: thermal_samples.join(", "),
            probable_cause: None,
            suggested_action: None,
        });
    }
    if power_total > 0 {
        emitted += 1;
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::PowerLimit,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::CurrentBoot,
            boot_id: current_boot_id.map(str::to_string),
            boot_offset: Some(0),
            source: "thermal_sysfs".to_string(),
            timestamp: None,
            count: power_total,
            dedup_domain: "power:limit".to_string(),
            summary: format!("CPU power limit throttle counters non-zero (total={power_total})"),
            raw_excerpt: power_samples.join(", "),
            probable_cause: None,
            suggested_action: None,
        });
    }

    CollectorHealth::ok(
        format!(
            "{} thermal/power counter(s) checked (thermal_throttle={thermal_total}, power_limit={power_total})",
            counts.len()
        ),
        elapsed_ms(started),
        emitted,
    )
}

// ---------------------------------------------------------------------------
// Collector 7: acpi_bert
// ---------------------------------------------------------------------------

fn collect_acpi_bert(
    sysfs: &dyn SysfsAccess,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    match sysfs.read_bytes("sys/firmware/acpi/tables/BERT") {
        Ok(_) => {}
        Err(OsError::NotFound(_)) => {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "no ACPI BERT table exposed",
                elapsed_ms(started),
                0,
            );
        }
        Err(err) => return os_error_to_collector_health(&err, elapsed_ms(started)),
    }

    let bert_data = match sysfs.read_bytes("sys/firmware/acpi/tables/data/BERT") {
        Ok(b) => b,
        Err(OsError::NotFound(_)) => {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "ACPI BERT header present without data/BERT region",
                elapsed_ms(started),
                0,
            );
        }
        Err(err) => return os_error_to_collector_health(&err, elapsed_ms(started)),
    };

    match parse_cper_status_block(&bert_data) {
        Ok(block) => {
            let evs = cper_block_to_fault_events(&block, "acpi_bert", &[]);
            let count = evs.len() as u64;
            for ev in &evs {
                builder.push_legacy_fault_event(
                    ev,
                    None,
                    None,
                    DiagnosticScope::FirmwarePersistent,
                );
            }
            CollectorHealth::ok(
                format!("ACPI BERT CPER decoded: {count} error section(s)"),
                elapsed_ms(started),
                count,
            )
        }
        Err(err) => CollectorHealth::with_metrics(
            CollectorHealthStatus::Error,
            format!("ACPI BERT CPER parse error: {err}"),
            elapsed_ms(started),
            0,
        ),
    }
}

// ---------------------------------------------------------------------------
// Collector 8: bmc_sel
// ---------------------------------------------------------------------------

fn check_ipmi_device_lightweight(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    started: Instant,
) -> CollectorHealth {
    if is_sandbox_root(sysfs_root) {
        if let Some(root) = sysfs_root {
            let dev_path = root.join("dev/ipmi0");
            match fs::symlink_metadata(&dev_path) {
                Ok(_) => match OpenOptions::new().read(true).open(&dev_path) {
                    Ok(_) => {
                        return CollectorHealth::ok(
                            "/dev/ipmi0 accessible (lightweight check; pass --history to read SEL)",
                            elapsed_ms(started),
                            0,
                        );
                    }
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                        return CollectorHealth::with_metrics(
                            CollectorHealthStatus::PermissionDenied,
                            "permission denied opening /dev/ipmi0",
                            elapsed_ms(started),
                            0,
                        );
                    }
                    Err(e) => {
                        return CollectorHealth::with_metrics(
                            CollectorHealthStatus::Error,
                            format!("/dev/ipmi0 open check failed: {e}"),
                            elapsed_ms(started),
                            0,
                        );
                    }
                },
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    return CollectorHealth::with_metrics(
                        CollectorHealthStatus::PermissionDenied,
                        "permission denied inspecting /dev/ipmi0",
                        elapsed_ms(started),
                        0,
                    );
                }
                Err(_) => {}
            }
        }
        if sysfs.exists("hwbox_fixture/ipmi/sel_entries.bin")
            || sysfs.exists("hwbox_fixture/cmd/ipmitool_sel_elist.txt")
            || sysfs.exists("hwbox_fixture/cmd/ipmitool_sel_elist.json")
        {
            return CollectorHealth::ok(
                "BMC SEL fixture present (lightweight check; pass --history to read SEL)",
                elapsed_ms(started),
                0,
            );
        }
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "/dev/ipmi0 not present",
            elapsed_ms(started),
            0,
        );
    }

    #[cfg(unix)]
    {
        match fs::metadata("/dev/ipmi0") {
            Ok(_) => match OpenOptions::new().read(true).open("/dev/ipmi0") {
                Ok(_) => CollectorHealth::ok(
                    "/dev/ipmi0 ready (pass --history to read BMC SEL)",
                    elapsed_ms(started),
                    0,
                ),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => CollectorHealth::with_metrics(
                    CollectorHealthStatus::PermissionDenied,
                    "permission denied opening /dev/ipmi0",
                    elapsed_ms(started),
                    0,
                ),
                Err(e) if e.kind() == ErrorKind::NotFound => CollectorHealth::with_metrics(
                    CollectorHealthStatus::NotSupported,
                    "/dev/ipmi0 not present",
                    elapsed_ms(started),
                    0,
                ),
                Err(e) => CollectorHealth::with_metrics(
                    CollectorHealthStatus::Error,
                    format!("/dev/ipmi0 check failed: {e}"),
                    elapsed_ms(started),
                    0,
                ),
            },
            Err(e) if e.kind() == ErrorKind::NotFound => CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/dev/ipmi0 not present",
                elapsed_ms(started),
                0,
            ),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                "permission denied accessing /dev/ipmi0",
                elapsed_ms(started),
                0,
            ),
            Err(e) => CollectorHealth::with_metrics(
                CollectorHealthStatus::Error,
                format!("/dev/ipmi0 stat failed: {e}"),
                elapsed_ms(started),
                0,
            ),
        }
    }

    #[cfg(not(unix))]
    {
        CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "/dev/ipmi0 unsupported on non-Linux hosts",
            elapsed_ms(started),
            0,
        )
    }
}

fn ipmi_sel_fault_kind_category(kind: IpmiSelFaultKind) -> DiagnosticCategory {
    match kind {
        IpmiSelFaultKind::CpuThermalOrProchot | IpmiSelFaultKind::FanOrTemperatureThreshold => {
            DiagnosticCategory::ThermalThrottle
        }
        IpmiSelFaultKind::PowerSupplyFailureOrRedundancy => DiagnosticCategory::PowerLimit,
        IpmiSelFaultKind::Watchdog2Reset => DiagnosticCategory::TimeoutOrComm,
        IpmiSelFaultKind::MemoryEccUncorrectable
        | IpmiSelFaultKind::MemoryEccCorrectable
        | IpmiSelFaultKind::CpuIerrOrMcerr
        | IpmiSelFaultKind::BiosPostError
        | IpmiSelFaultKind::PcieError
        | IpmiSelFaultKind::OtherCritical => DiagnosticCategory::HardwareError,
    }
}

fn emit_ipmitool_sel_entries(stdout_text: &str, builder: &mut ForensicTimelineBuilder) -> u64 {
    let entries = parse_ipmitool_sel_elist(stdout_text);
    let count = entries.len() as u64;
    for entry in entries {
        builder.push(RawForensicSignal {
            category: ipmi_sel_fault_kind_category(entry.fault_kind),
            severity: entry.severity,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "bmc_sel".to_string(),
            timestamp: entry.timestamp,
            count: 1,
            dedup_domain: entry.dedup_key,
            summary: format!("BMC SEL [{}]: {}", entry.sensor, entry.description),
            raw_excerpt: format!(
                "SEL #{} | {} | {}",
                entry.record_id, entry.sensor, entry.description
            ),
            probable_cause: None,
            suggested_action: None,
        });
    }
    count
}

fn decode_binary_sel_entries_fixture(bytes: &[u8], iana_mfg_id: Option<u32>) -> Vec<SelRecord> {
    if bytes.is_empty() {
        return Vec::new();
    }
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
    let mut out = Vec::new();
    for chunk in bytes.chunks_exact(16) {
        if let Ok(rec) = decode_sel_record(chunk, iana_mfg_id) {
            out.push(rec);
        }
    }
    out
}

fn collect_bmc_sel(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    clock: &dyn Clock,
    opts: &DiagnosticsOptions,
    budget: &DeadlineBudget,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    if !opts.history_included {
        return check_ipmi_device_lightweight(sysfs, sysfs_root, started);
    }

    let Some(eff_timeout) = budget.effective_timeout() else {
        return skipped_budget_exhausted();
    };

    if is_sandbox_root(sysfs_root) {
        // 1. Check binary IPMI fixture if present.
        if let Ok(sel_bytes) = sysfs.read_bytes("hwbox_fixture/ipmi/sel_entries.bin") {
            let iana_mfg_id = sysfs
                .read_bytes("hwbox_fixture/ipmi/device_id.bin")
                .ok()
                .and_then(|b| decode_device_id(&b).ok().map(|d| d.iana_mfg_id));
            let chassis = sysfs
                .read_bytes("hwbox_fixture/ipmi/chassis_status.bin")
                .ok()
                .and_then(|b| decode_chassis_status(&b).ok());
            let cause = sysfs
                .read_bytes("hwbox_fixture/ipmi/restart_cause.bin")
                .ok()
                .and_then(|b| decode_restart_cause(&b).ok());
            let mut bmc_clock = BmcClockInfo {
                bmc_present: true,
                ..BmcClockInfo::default()
            };
            if let Ok(b) = sysfs.read_bytes("hwbox_fixture/ipmi/sel_time.bin") {
                if let Ok(bmc_now_s) = decode_sel_time(&b) {
                    bmc_clock = calibrate_bmc_clock(clock.now_realtime_s(), bmc_now_s);
                }
            }
            let records = decode_binary_sel_entries_fixture(&sel_bytes, iana_mfg_id);
            let evs = ipmi_to_fault_events_with_clock_check(
                chassis.as_ref(),
                cause,
                &records,
                &mut bmc_clock,
                None,
            );
            let count = evs.len() as u64;
            for ev in &evs {
                builder.push_legacy_fault_event(
                    ev,
                    None,
                    None,
                    DiagnosticScope::FirmwarePersistent,
                );
            }
            return CollectorHealth::ok(
                format!(
                    "fixture IPMI SEL: {} records, {count} fault(s)",
                    records.len()
                ),
                elapsed_ms(started),
                count,
            );
        }

        // 2. Check ipmitool_sel_elist command fixture.
        match probe_ipmitool_sel_elist_isolated(sysfs_root, eff_timeout) {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                let count = emit_ipmitool_sel_entries(&text, builder);
                return CollectorHealth::ok(
                    format!("ipmitool sel elist: {count} persistent fault record(s)"),
                    elapsed_ms(started),
                    count,
                );
            }
            Err(IsolatedExecError::Os(OsError::NotFound(_))) => {
                return CollectorHealth::with_metrics(
                    CollectorHealthStatus::NotSupported,
                    "not available: neither /dev/ipmi0 nor ipmitool present",
                    elapsed_ms(started),
                    0,
                );
            }
            Err(err) => return isolated_error_to_collector_health(&err, elapsed_ms(started)).0,
        }
    }

    // Live host: try `/dev/ipmi0` ioctl first (NEVER swallowing Timeout or PermissionDenied as Ok!).
    match LinuxIpmiDevice::open_default() {
        Ok(device) => {
            let timeout_ns = u64::try_from(eff_timeout.as_nanos()).unwrap_or(u64::MAX);
            let deadline = clock.now_monotonic_ns().saturating_add(timeout_ns);

            let iana_mfg_id = match device.execute(ReadOnlyIpmiCmd::GetDeviceId, deadline) {
                Ok(b) => decode_device_id(&b).ok().map(|d| d.iana_mfg_id),
                Err(OsError::Timeout(_)) => {
                    return CollectorHealth::with_metrics(
                        CollectorHealthStatus::Timeout,
                        "/dev/ipmi0 GetDeviceId timed out",
                        elapsed_ms(started),
                        0,
                    );
                }
                Err(_) => None,
            };

            let chassis = match device.execute(ReadOnlyIpmiCmd::GetChassisStatus, deadline) {
                Ok(b) => decode_chassis_status(&b).ok(),
                Err(OsError::Timeout(_)) => {
                    return CollectorHealth::with_metrics(
                        CollectorHealthStatus::Timeout,
                        "/dev/ipmi0 GetChassisStatus timed out",
                        elapsed_ms(started),
                        0,
                    );
                }
                Err(_) => None,
            };

            let cause = match device.execute(ReadOnlyIpmiCmd::GetSystemRestartCause, deadline) {
                Ok(b) => decode_restart_cause(&b).ok(),
                Err(OsError::Timeout(_)) => {
                    return CollectorHealth::with_metrics(
                        CollectorHealthStatus::Timeout,
                        "/dev/ipmi0 GetSystemRestartCause timed out",
                        elapsed_ms(started),
                        0,
                    );
                }
                Err(_) => None,
            };

            let mut bmc_clock = BmcClockInfo {
                bmc_present: true,
                ..BmcClockInfo::default()
            };
            if let Ok(b) = device.execute(ReadOnlyIpmiCmd::GetSelTime, deadline) {
                if let Ok(bmc_now_s) = decode_sel_time(&b) {
                    bmc_clock = calibrate_bmc_clock(clock.now_realtime_s(), bmc_now_s);
                }
            }

            let mut ioctl_err: Option<OsError> = None;
            let sel_res = walk_sel_chain(iana_mfg_id, |rec_id| {
                device
                    .execute(ReadOnlyIpmiCmd::GetSelEntry { record_id: rec_id }, deadline)
                    .map_err(|e| {
                        let msg = e.to_string();
                        if ioctl_err.is_none() {
                            ioctl_err = Some(e);
                        }
                        DecodeError::InvalidFormat {
                            context: "ipmi_sel_fetch",
                            detail: msg,
                        }
                    })
            });

            if let Some(err) = ioctl_err {
                return os_error_to_collector_health(&err, elapsed_ms(started));
            }
            match sel_res {
                Ok(records) => {
                    let evs = ipmi_to_fault_events_with_clock_check(
                        chassis.as_ref(),
                        cause,
                        &records,
                        &mut bmc_clock,
                        None,
                    );
                    let count = evs.len() as u64;
                    for ev in &evs {
                        builder.push_legacy_fault_event(
                            ev,
                            None,
                            None,
                            DiagnosticScope::FirmwarePersistent,
                        );
                    }
                    CollectorHealth::ok(
                        format!(
                            "/dev/ipmi0: {} SEL records, {count} fault(s)",
                            records.len()
                        ),
                        elapsed_ms(started),
                        count,
                    )
                }
                Err(e) => CollectorHealth::with_metrics(
                    CollectorHealthStatus::Error,
                    format!("/dev/ipmi0 SEL decode failed: {e}"),
                    elapsed_ms(started),
                    0,
                ),
            }
        }
        Err(ioctl_open_err) => {
            // Fallback to `ipmitool sel elist` when /dev/ipmi0 is absent/unsupported/inaccessible.
            let Some(rem_timeout) = budget.effective_timeout() else {
                return skipped_budget_exhausted();
            };
            match probe_ipmitool_sel_elist_isolated(None, rem_timeout) {
                Ok(out) => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    let count = emit_ipmitool_sel_entries(&text, builder);
                    CollectorHealth::ok(
                        format!("ipmitool sel elist fallback: {count} persistent fault record(s)"),
                        elapsed_ms(started),
                        count,
                    )
                }
                Err(IsolatedExecError::Os(OsError::NotFound(_))) => match ioctl_open_err {
                    OsError::PermissionDenied(_) | OsError::Timeout(_) => {
                        os_error_to_collector_health(&ioctl_open_err, elapsed_ms(started))
                    }
                    _ => CollectorHealth::with_metrics(
                        CollectorHealthStatus::NotSupported,
                        "not available: neither /dev/ipmi0 nor ipmitool present",
                        elapsed_ms(started),
                        0,
                    ),
                },
                Err(fallback_err) => {
                    isolated_error_to_collector_health(&fallback_err, elapsed_ms(started)).0
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Collector 9: journald_history
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn collect_journald_history(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    now_s: i64,
    local_tz: Option<&TzifData>,
    opts: &DiagnosticsOptions,
    window: &TimeWindow,
    budget: &DeadlineBudget,
    builder: &mut ForensicTimelineBuilder,
) -> (CollectorHealth, Vec<JournalBootRecord>) {
    let started = Instant::now();
    let persistent_dir = has_persistent_journal_dir(sysfs);

    if !opts.history_included {
        let health = if persistent_dir {
            CollectorHealth::ok(
                "persistent /var/log/journal present (pass --history to scan multi-boot journald)",
                elapsed_ms(started),
                0,
            )
        } else {
            CollectorHealth::with_metrics(
                CollectorHealthStatus::Disabled,
                "volatile journald (/var/log/journal absent; cross-boot history unavailable)",
                elapsed_ms(started),
                0,
            )
        };
        return (health, Vec::new());
    }

    let Some(list_timeout) = budget.effective_timeout() else {
        return (skipped_budget_exhausted(), Vec::new());
    };

    let list_res = match probe_journal_list_boots_isolated(sysfs, list_timeout) {
        Ok(res) => res,
        Err(IsolatedExecError::Os(OsError::NotFound(msg))) => {
            let lower = msg.to_ascii_lowercase();
            let health = if lower.contains("no persistent") {
                CollectorHealth::with_metrics(
                    CollectorHealthStatus::Disabled,
                    format!("volatile journald: {msg}"),
                    elapsed_ms(started),
                    0,
                )
            } else {
                CollectorHealth::with_metrics(
                    CollectorHealthStatus::NotSupported,
                    format!("journalctl --list-boots unavailable: {msg}"),
                    elapsed_ms(started),
                    0,
                )
            };
            return (health, Vec::new());
        }
        Err(err) => {
            return (
                isolated_error_to_collector_health(&err, elapsed_ms(started)).0,
                Vec::new(),
            );
        }
    };

    let mut boots = parse_journalctl_list_boots(&list_res.stdout);
    // Sort newest first: 0, -1, -2, ...
    boots.sort_by_key(|a| std::cmp::Reverse(a.boot_offset));

    let max_boots = (opts.since_boots as usize).max(1);
    let cutoff_s = now_s.saturating_sub(i64::from(opts.since_days) * 86_400);
    let effective_since_s = window.effective_since_s(now_s, opts.since_days);

    let mut boots_scanned: u64 = 0;
    let mut total_matches: u64 = 0;
    let mut any_timeout_isolated = false;
    let mut last_isolated_detail: Option<String> = None;
    let mut budget_exhausted = false;
    let mut any_perm_denied = false;
    let mut any_error = false;

    for rec in boots.iter().take(max_boots) {
        if window.is_active() {
            let start_s = rec.start_utc.as_deref().and_then(parse_iso_utc_epoch);
            let end_s = rec.end_utc.as_deref().and_then(parse_iso_utc_epoch);
            if !window.overlaps_span(start_s, end_s) {
                continue;
            }
        } else if rec.boot_offset < 0 {
            // Respect since_days cutoff for historical boots (never skip current boot 0).
            if let Some(ts_epoch) = rec
                .end_utc
                .as_deref()
                .or(rec.start_utc.as_deref())
                .and_then(parse_iso_utc_epoch)
            {
                if ts_epoch < cutoff_s {
                    continue;
                }
            }
        }

        let Some(boot_timeout) = budget.effective_timeout() else {
            budget_exhausted = true;
            break;
        };

        match probe_journal_boot_logs_windowed_isolated(
            sysfs_root,
            rec.boot_offset,
            effective_since_s,
            window.until_utc_s,
            MAX_JOURNAL_LINES_PER_BOOT,
            boot_timeout,
        ) {
            Ok(out) => {
                boots_scanned += 1;
                if let Ok(scan) = scan_log_stream(
                    &out.stdout,
                    false,
                    Some(rec.boot_offset),
                    &LogScanLimits::default(),
                ) {
                    let scope = match rec.boot_offset {
                        0 => DiagnosticScope::CurrentBoot,
                        -1 => DiagnosticScope::PreviousBoot,
                        _ => DiagnosticScope::PreInstallHistory,
                    };
                    let source = if rec.boot_offset == 0 {
                        "journald_current_boot"
                    } else {
                        "journald_prev_boot"
                    };
                    for m in scan.matches {
                        total_matches += 1;
                        builder.push(historical_log_match_to_signal(
                            m,
                            scope,
                            Some(rec.boot_id.as_str()),
                            Some(rec.boot_offset),
                            source,
                            now_s,
                            local_tz,
                        ));
                    }
                }
            }
            Err(IsolatedExecError::TimeoutIsolated(report)) => {
                any_timeout_isolated = true;
                last_isolated_detail = Some(report.to_string());
            }
            Err(IsolatedExecError::Os(OsError::Timeout(_))) => {
                any_timeout_isolated = true;
            }
            Err(IsolatedExecError::Os(OsError::PermissionDenied(_))) => {
                any_perm_denied = true;
            }
            Err(IsolatedExecError::Os(OsError::NotFound(_))) => {
                // Individual historical boot log may be absent/vacuumed.
            }
            Err(_) => {
                any_error = true;
            }
        }
    }

    let volatile_note = if list_res.persistent_journal_dir_present {
        ""
    } else {
        " (volatile journald: /var/log/journal absent)"
    };

    let health = if any_timeout_isolated {
        let detail = if let Some(iso_detail) = last_isolated_detail {
            format!(
                "partial: scanned {boots_scanned}/{} boot(s), {total_matches} match(es) before timeout ({iso_detail}){volatile_note}",
                boots.len().min(max_boots)
            )
        } else {
            format!(
                "partial: scanned {boots_scanned}/{} boot(s), {total_matches} match(es) before timeout (collector_status={COLLECTOR_STATUS_TIMEOUT_ISOLATED}){volatile_note}",
                boots.len().min(max_boots)
            )
        };
        CollectorHealth::with_metrics(
            CollectorHealthStatus::Timeout,
            detail,
            elapsed_ms(started),
            total_matches,
        )
        .with_collector_status(COLLECTOR_STATUS_TIMEOUT_ISOLATED)
    } else if budget_exhausted {
        CollectorHealth::with_metrics(
            CollectorHealthStatus::Timeout,
            format!(
                "partial: scanned {boots_scanned}/{} boot(s), {total_matches} match(es) before total timeout budget exhausted{volatile_note}",
                boots.len().min(max_boots)
            ),
            elapsed_ms(started),
            total_matches,
        )
    } else if boots_scanned == 0 && any_perm_denied {
        CollectorHealth::with_metrics(
            CollectorHealthStatus::PermissionDenied,
            format!("permission denied reading journald boot logs{volatile_note}"),
            elapsed_ms(started),
            0,
        )
    } else if boots_scanned == 0 && any_error {
        CollectorHealth::with_metrics(
            CollectorHealthStatus::Error,
            format!("failed reading journald boot logs{volatile_note}"),
            elapsed_ms(started),
            0,
        )
    } else {
        CollectorHealth::ok(
            format!(
                "scanned {boots_scanned} boot(s) ({} listed), {total_matches} fault match(es){volatile_note}",
                boots.len()
            ),
            elapsed_ms(started),
            total_matches,
        )
    };

    (health, boots)
}

// ---------------------------------------------------------------------------
// Collector 10: syslog_rotated
// ---------------------------------------------------------------------------

fn collect_syslog_rotated(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    now_s: i64,
    local_tz: Option<&TzifData>,
    opts: &DiagnosticsOptions,
    budget: &DeadlineBudget,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    if !opts.history_included {
        return match sysfs.list_dir("var/log") {
            Ok(_) => CollectorHealth::ok(
                "/var/log readable (pass --history to scan rotated plain/.gz logs)",
                elapsed_ms(started),
                0,
            ),
            Err(OsError::NotFound(_)) => CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/var/log not present",
                elapsed_ms(started),
                0,
            ),
            Err(err) => os_error_to_collector_health(&err, elapsed_ms(started)),
        };
    }

    let (files, mut warnings) = match collect_rotated_var_logs(
        sysfs_root,
        MAX_ROTATED_LOG_FILES,
        MAX_ROTATED_LOG_FILE_BYTES,
        MAX_ROTATED_LOG_TOTAL_BYTES,
    ) {
        Ok(res) => res,
        Err(err) => return os_error_to_collector_health(&err, elapsed_ms(started)),
    };

    let mut files_scanned = 0u64;
    let mut total_matches = 0u64;
    let mut timed_out = false;

    for file in files {
        if budget.is_exhausted() {
            timed_out = true;
            break;
        }
        match scan_log_stream(&file.bytes, file.is_gzip, None, &LogScanLimits::default()) {
            Ok(res) => {
                files_scanned += 1;
                for m in res.matches {
                    total_matches += 1;
                    builder.push(historical_log_match_to_signal(
                        m,
                        DiagnosticScope::PreInstallHistory,
                        None,
                        None,
                        "syslog_rotated",
                        now_s,
                        local_tz,
                    ));
                }
            }
            Err(err) => {
                warnings.push(format!("failed scanning {}: {err}", file.path));
            }
        }
    }

    if timed_out {
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::Timeout,
            format!(
                "partial: scanned {files_scanned} rotated log(s) before total budget exhausted"
            ),
            elapsed_ms(started),
            total_matches,
        );
    }

    let warn_note = if warnings.is_empty() {
        String::new()
    } else {
        format!(" ({} warning(s))", warnings.len())
    };
    CollectorHealth::ok(
        format!(
            "scanned {files_scanned} rotated /var/log file(s), {total_matches} fault match(es){warn_note}"
        ),
        elapsed_ms(started),
        total_matches,
    )
}

// ---------------------------------------------------------------------------
// Collector 11: rasdaemon_db
// ---------------------------------------------------------------------------

struct RasdaemonByteSource<'a>(&'a RasdaemonDbReader);

impl SqliteByteSource for RasdaemonByteSource<'_> {
    fn len(&self) -> u64 {
        self.0.db_len()
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SqliteError> {
        self.0
            .read_db_exact_at(offset, buf)
            .map_err(|e| SqliteError::Io(e.to_string()))
    }
}

fn collect_rasdaemon_db(
    sysfs_root: Option<&Path>,
    opts: &DiagnosticsOptions,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    let reader = match RasdaemonDbReader::open(sysfs_root, MAX_RASDAEMON_DB_BYTES) {
        Ok(r) => r,
        Err(OsError::NotFound(_)) => {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/var/lib/rasdaemon/ras-mc_event.db not present",
                elapsed_ms(started),
                0,
            );
        }
        Err(err) => return os_error_to_collector_health(&err, elapsed_ms(started)),
    };

    if !opts.history_included {
        return CollectorHealth::ok(
            format!(
                "/var/lib/rasdaemon/ras-mc_event.db readable ({} bytes; pass --history to decode)",
                reader.db_len()
            ),
            elapsed_ms(started),
            0,
        );
    }

    let source = RasdaemonByteSource(&reader);
    match decode_rasdaemon_db(&source, reader.wal_bytes(), MAX_RASDAEMON_ROWS_PER_TABLE) {
        Ok(report) => {
            let count = report.events.len() as u64;
            for ev in report.events {
                let category = match ev.event_kind {
                    RasEventKind::DiskError
                        if ev.summary.to_ascii_lowercase().contains("timeout") =>
                    {
                        DiagnosticCategory::TimeoutOrComm
                    }
                    RasEventKind::MemoryCorrected
                    | RasEventKind::MemoryUncorrected
                    | RasEventKind::Mce
                    | RasEventKind::PcieAer
                    | RasEventKind::Extlog
                    | RasEventKind::MemoryFailure
                    | RasEventKind::DiskError
                    | RasEventKind::NonStandard => DiagnosticCategory::HardwareError,
                };
                let dedup_domain = normalize_cross_source_dedup_domain(&ev.dedup_key);
                builder.push(RawForensicSignal {
                    category,
                    severity: ev.severity,
                    scope: DiagnosticScope::PreInstallHistory,
                    boot_id: None,
                    boot_offset: None,
                    source: "rasdaemon_db".to_string(),
                    timestamp: ev.timestamp,
                    count: 1,
                    dedup_domain,
                    summary: ev.summary,
                    raw_excerpt: ev.raw_excerpt,
                    probable_cause: None,
                    suggested_action: None,
                });
            }
            let trunc_note = if report.truncated { " (truncated)" } else { "" };
            CollectorHealth::ok(
                format!(
                    "decoded {count} rasdaemon event(s) from {} table(s){trunc_note}",
                    report.tables_found.len()
                ),
                elapsed_ms(started),
                count,
            )
        }
        Err(err) => CollectorHealth::with_metrics(
            CollectorHealthStatus::Error,
            format!("rasdaemon SQLite decode failed: {err}"),
            elapsed_ms(started),
            0,
        ),
    }
}

// ---------------------------------------------------------------------------
// Collector 12: mcelog
// ---------------------------------------------------------------------------

fn collect_mcelog(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    now_s: i64,
    local_tz: Option<&TzifData>,
    opts: &DiagnosticsOptions,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    if !opts.history_included {
        return match sysfs.read_bytes_bounded("var/log/mcelog", 1) {
            Ok(_) => CollectorHealth::ok(
                "/var/log/mcelog readable (pass --history to decode)",
                elapsed_ms(started),
                0,
            ),
            Err(OsError::NotFound(_)) => CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/var/log/mcelog not present",
                elapsed_ms(started),
                0,
            ),
            Err(err) => os_error_to_collector_health(&err, elapsed_ms(started)),
        };
    }

    // Check access errors cleanly before reading tail via RealSysfs.
    if let Err(err) = sysfs.read_bytes_bounded("var/log/mcelog", 1) {
        return match err {
            OsError::NotFound(_) => CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/var/log/mcelog not present",
                elapsed_ms(started),
                0,
            ),
            other => os_error_to_collector_health(&other, elapsed_ms(started)),
        };
    }

    let real_sysfs = match sysfs_root {
        Some(root) => RealSysfs::with_root(root),
        None => RealSysfs::from_env(),
    };
    let text = match read_mcelog_tail(&real_sysfs) {
        Some(t) => t,
        None => match sysfs.read_to_string("var/log/mcelog") {
            Ok(t) if !t.trim().is_empty() => t,
            Ok(_) => {
                return CollectorHealth::ok("/var/log/mcelog empty", elapsed_ms(started), 0);
            }
            Err(err) => return os_error_to_collector_health(&err, elapsed_ms(started)),
        },
    };

    let mut records = 0u64;

    // 1. Structured MCA block decoder (preserves `TIME <epoch>` and ISO-8601 line timestamps
    //    and returns unconsumed lines so dated MCE lines are never double-counted).
    let (mca_records, unconsumed_mcelog) =
        parse_mca_from_text_with_timestamps_and_remainder("mcelog", &text, None);
    for timed in &mca_records {
        let rec = &timed.record;
        records += 1;
        let domain = match rec.bank {
            Some(b) => format!("mce:bank{b}"),
            None => "mce:hardware_error".to_string(),
        };
        let severity = if rec.uncorrected {
            DiagnosticSeverity::Critical
        } else {
            DiagnosticSeverity::Warning
        };
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity,
            scope: DiagnosticScope::PreInstallHistory,
            boot_id: None,
            boot_offset: None,
            source: "mcelog".to_string(),
            timestamp: timed.timestamp_utc.clone(),
            count: 1,
            dedup_domain: domain,
            summary: format!(
                "mcelog {} {} MCA ({})",
                rec.vendor,
                if rec.uncorrected { "UE" } else { "CE" },
                rec.domain.as_str()
            ),
            raw_excerpt: rec.raw_excerpt.clone(),
            probable_cause: None,
            suggested_action: None,
        });
    }

    // 2. Line-level stream scan on unconsumed lines only (captures non-bank dated hardware error
    //    messages without duplicating structured MCA records already emitted above).
    if !unconsumed_mcelog.trim().is_empty() {
        if let Ok(scan) = scan_log_stream(
            unconsumed_mcelog.as_bytes(),
            false,
            None,
            &LogScanLimits::default(),
        ) {
            for m in scan.matches {
                records += 1;
                builder.push(historical_log_match_to_signal(
                    m,
                    DiagnosticScope::PreInstallHistory,
                    None,
                    None,
                    "mcelog",
                    now_s,
                    local_tz,
                ));
            }
        }
    }

    CollectorHealth::ok(
        format!(
            "/var/log/mcelog tail decoded ({} bytes, {records} match(es))",
            text.len()
        ),
        elapsed_ms(started),
        records,
    )
}

// ---------------------------------------------------------------------------
// Collector 13: pstore
// ---------------------------------------------------------------------------

fn collect_pstore(
    sysfs: &dyn SysfsAccess,
    now_s: i64,
    local_tz: Option<&TzifData>,
    opts: &DiagnosticsOptions,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();

    let live_dir = sysfs.list_dir("sys/fs/pstore");
    let systemd_dir = sysfs.list_dir("var/lib/systemd/pstore");

    if !opts.history_included {
        return match (&live_dir, &systemd_dir) {
            (Ok(l), Ok(s)) => CollectorHealth::ok(
                format!(
                    "pstore readable (sysfs={} file(s), systemd={} entries; pass --history to decode)",
                    l.len(),
                    s.len()
                ),
                elapsed_ms(started),
                0,
            ),
            (Ok(l), _) => CollectorHealth::ok(
                format!(
                    "/sys/fs/pstore readable ({} file(s); pass --history to decode)",
                    l.len()
                ),
                elapsed_ms(started),
                0,
            ),
            (_, Ok(s)) => CollectorHealth::ok(
                format!(
                    "/var/lib/systemd/pstore readable ({} entries; pass --history to decode)",
                    s.len()
                ),
                elapsed_ms(started),
                0,
            ),
            (Err(OsError::PermissionDenied(m)), _) | (_, Err(OsError::PermissionDenied(m))) => {
                CollectorHealth::with_metrics(
                    CollectorHealthStatus::PermissionDenied,
                    m.clone(),
                    elapsed_ms(started),
                    0,
                )
            }
            _ => CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "neither /sys/fs/pstore nor /var/lib/systemd/pstore present",
                elapsed_ms(started),
                0,
            ),
        };
    }

    let live_exists = live_dir.is_ok();
    let systemd_exists = systemd_dir.is_ok();
    if !live_exists && !systemd_exists {
        if let Err(OsError::PermissionDenied(m)) = live_dir {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                m,
                elapsed_ms(started),
                0,
            );
        }
        if let Err(OsError::PermissionDenied(m)) = systemd_dir {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                m,
                elapsed_ms(started),
                0,
            );
        }
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "neither /sys/fs/pstore nor /var/lib/systemd/pstore present",
            elapsed_ms(started),
            0,
        );
    }

    let mut records = 0u64;
    let mut parse_errors = 0u64;
    let mut seen_hashes: HashSet<String> = HashSet::new();

    // 1. Live `/sys/fs/pstore` -> PreviousBoot
    let live_files = match salvage_pstore(sysfs, None) {
        Ok(files) => files,
        Err(OsError::PermissionDenied(m)) if !systemd_exists => {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::PermissionDenied,
                m,
                elapsed_ms(started),
                0,
            );
        }
        Err(_) => Vec::new(),
    };
    let live_count = live_files.len();
    for f in live_files {
        seen_hashes.insert(f.sha256);
        let (r, e) = process_pstore_payload(
            &f.filename,
            &f.bytes,
            DiagnosticScope::PreviousBoot,
            Some(-1),
            now_s,
            local_tz,
            builder,
        );
        records += r;
        parse_errors += e;
    }

    // 2. Archived `/var/lib/systemd/pstore` -> PreInstallHistory
    let systemd_files = salvage_systemd_pstore(sysfs);
    let systemd_count = systemd_files.len();
    for art in systemd_files {
        if !seen_hashes.insert(art.sha256) {
            continue;
        }
        let (r, e) = process_pstore_payload(
            &art.filename,
            &art.bytes,
            DiagnosticScope::PreInstallHistory,
            None,
            now_s,
            local_tz,
            builder,
        );
        records += r;
        parse_errors += e;
    }

    if parse_errors > 0 && records == 0 && (live_count + systemd_count) > 0 {
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::Error,
            format!(
                "salvaged {} pstore file(s) with {parse_errors} decode error(s)",
                live_count + systemd_count
            ),
            elapsed_ms(started),
            0,
        );
    }

    CollectorHealth::ok(
        format!(
            "salvaged {live_count} sysfs + {systemd_count} systemd pstore file(s), {records} fault(s)"
        ),
        elapsed_ms(started),
        records,
    )
}

fn process_pstore_payload(
    filename: &str,
    bytes: &[u8],
    scope: DiagnosticScope,
    boot_offset: Option<i32>,
    now_s: i64,
    local_tz: Option<&TzifData>,
    builder: &mut ForensicTimelineBuilder,
) -> (u64, u64) {
    let mut records = 0u64;
    let mut parse_errors = 0u64;

    if filename.starts_with("erst-") {
        match parse_cper_status_block(bytes) {
            Ok(block) => {
                let evs = cper_block_to_fault_events(&block, "pstore", &[]);
                for ev in &evs {
                    records += 1;
                    builder.push_legacy_fault_event(ev, None, boot_offset, scope);
                }
            }
            Err(_) => parse_errors += 1,
        }
        return (records, parse_errors);
    }

    match decode_pstore_file(filename, bytes) {
        Ok(decoded) => {
            let evs = pstore_to_fault_events(&decoded);
            for mut ev in evs {
                if let Some(obj) = ev.details.as_object_mut() {
                    obj.insert("source".to_string(), serde_json::json!("pstore"));
                }
                records += 1;
                builder.push_legacy_fault_event(&ev, None, boot_offset, scope);
            }
        }
        Err(_) => parse_errors += 1,
    }

    let plain = if filename.ends_with(".enc.z") || filename.ends_with(".z") {
        decompress_pstore_zlib(bytes).ok()
    } else if bytes.len() <= MAX_PSTORE_DECOMPRESSED_BYTES {
        Some(bytes.to_vec())
    } else {
        None
    };

    if let Some(text_bytes) = plain {
        if let Ok(scan) =
            scan_log_stream(&text_bytes, false, boot_offset, &LogScanLimits::default())
        {
            for m in scan.matches {
                records += 1;
                builder.push(historical_log_match_to_signal(
                    m,
                    scope,
                    None,
                    boot_offset,
                    "pstore",
                    now_s,
                    local_tz,
                ));
            }
        }
    }

    (records, parse_errors)
}

// ---------------------------------------------------------------------------
// Collector 14: kdump
// ---------------------------------------------------------------------------

fn collect_kdump(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    now_s: i64,
    local_tz: Option<&TzifData>,
    opts: &DiagnosticsOptions,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    if !opts.history_included {
        return match sysfs.list_dir("var/crash") {
            Ok(entries) => CollectorHealth::ok(
                format!(
                    "/var/crash readable ({} entries; pass --history to scan vmcore-dmesg)",
                    entries.len()
                ),
                elapsed_ms(started),
                0,
            ),
            Err(OsError::NotFound(_)) => CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/var/crash not present",
                elapsed_ms(started),
                0,
            ),
            Err(err) => os_error_to_collector_health(&err, elapsed_ms(started)),
        };
    }

    let excerpts = match read_kdump_vmcore_dmesg_head_tail(
        sysfs_root,
        MAX_KDUMP_DIRS,
        MAX_KDUMP_HEAD_BYTES,
        MAX_KDUMP_TAIL_BYTES,
    ) {
        Ok(list) => list,
        Err(OsError::NotFound(_)) => {
            return CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "/var/crash not present",
                elapsed_ms(started),
                0,
            );
        }
        Err(err) => return os_error_to_collector_health(&err, elapsed_ms(started)),
    };

    let mut records = 0u64;
    for ex in &excerpts {
        let combined = if ex.tail.is_empty() {
            ex.head.clone()
        } else if ex.head.is_empty() {
            ex.tail.clone()
        } else {
            format!("{}\n{}", ex.head, ex.tail)
        };

        let mut dir_matches = 0u64;
        if let Ok(scan) =
            scan_log_stream(combined.as_bytes(), false, None, &LogScanLimits::default())
        {
            for mut m in scan.matches {
                if m.timestamp.is_none() {
                    m.timestamp = ex.mtime_utc.clone();
                }
                dir_matches += 1;
                records += 1;
                builder.push(historical_log_match_to_signal(
                    m,
                    DiagnosticScope::PreInstallHistory,
                    None,
                    None,
                    "kdump",
                    now_s,
                    local_tz,
                ));
            }
        }

        if dir_matches == 0 {
            let excerpt_text = decode_pstore_file("vmcore-dmesg.txt", combined.as_bytes())
                .ok()
                .and_then(|d| d.panic.and_then(|p| p.headline))
                .unwrap_or_else(|| sanitize_and_truncate_utf8(&combined, 200));
            records += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::StabilityFault,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::PreInstallHistory,
                boot_id: None,
                boot_offset: None,
                source: "kdump".to_string(),
                timestamp: ex.mtime_utc.clone(),
                count: 1,
                dedup_domain: format!("kdump:crash:{}", ex.crash_dir.to_ascii_lowercase()),
                summary: format!("kdump vmcore-dmesg captured in /var/crash/{}", ex.crash_dir),
                raw_excerpt: if excerpt_text.is_empty() {
                    format!(
                        "/var/crash/{}/vmcore-dmesg.txt ({} bytes)",
                        ex.crash_dir, ex.total_bytes
                    )
                } else {
                    excerpt_text
                },
                probable_cause: None,
                suggested_action: None,
            });
        }
    }

    CollectorHealth::ok(
        format!(
            "scanned {} kdump vmcore-dmesg excerpt(s), {records} fault(s)",
            excerpts.len()
        ),
        elapsed_ms(started),
        records,
    )
}

// ---------------------------------------------------------------------------
// Collector 15: storage_smart
// ---------------------------------------------------------------------------

fn nvme_controller_dev_path(ns_name: &str) -> String {
    if let Some(rest) = ns_name.strip_prefix("nvme") {
        if let Some((ctrl, _)) = rest.split_once('n') {
            if !ctrl.is_empty() && ctrl.bytes().all(|b| b.is_ascii_digit()) {
                return format!("/dev/nvme{ctrl}");
            }
        }
    }
    format!("/dev/{ns_name}")
}

fn emit_nvme_smart_faults(
    summary: &NvmeSmartSummary,
    builder: &mut ForensicTimelineBuilder,
) -> u64 {
    let mut emitted = 0u64;
    let dev = summary.device.to_ascii_lowercase();

    if summary.critical_warning != 0 {
        let thermal_only = summary.critical_warning == 0x02;
        emitted += 1;
        builder.push(RawForensicSignal {
            category: if thermal_only {
                DiagnosticCategory::ThermalThrottle
            } else {
                DiagnosticCategory::HardwareError
            },
            severity: if thermal_only {
                DiagnosticSeverity::Warning
            } else {
                DiagnosticSeverity::Critical
            },
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "nvme_smart".to_string(),
            timestamp: None,
            count: 1,
            dedup_domain: format!("nvme:critical_warning:{dev}"),
            summary: format!(
                "NVMe {} SMART critical_warning=0x{:02x}",
                summary.device, summary.critical_warning
            ),
            raw_excerpt: format!(
                "nvme={} critical_warning=0x{:02x} avail_spare={:?}% pct_used={:?}% media_errors={}",
                summary.device,
                summary.critical_warning,
                summary.available_spare_pct,
                summary.percentage_used,
                summary.media_errors
            ),
            probable_cause: None,
            suggested_action: None,
        });
    }

    if summary.media_errors > 0 {
        emitted += 1;
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: DiagnosticSeverity::Critical,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "nvme_smart".to_string(),
            timestamp: None,
            count: summary.media_errors,
            dedup_domain: format!("nvme:media_errors:{dev}"),
            summary: format!(
                "NVMe {} persistent SMART media_errors={}",
                summary.device, summary.media_errors
            ),
            raw_excerpt: format!(
                "nvme={} media_errors={} num_err_log_entries={}",
                summary.device, summary.media_errors, summary.num_err_log_entries
            ),
            probable_cause: None,
            suggested_action: None,
        });
    }

    if summary.critical_temp_time_min > 0
        || summary.warning_temp_time_min > 0
        || summary.thermal_mgmt_t1_count > 0
        || summary.thermal_mgmt_t2_count > 0
    {
        emitted += 1;
        let sev = if summary.critical_temp_time_min > 0 {
            DiagnosticSeverity::Critical
        } else {
            DiagnosticSeverity::Warning
        };
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::ThermalThrottle,
            severity: sev,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "nvme_smart".to_string(),
            timestamp: None,
            count: summary
                .critical_temp_time_min
                .saturating_add(summary.warning_temp_time_min)
                .saturating_add(summary.thermal_mgmt_t1_count)
                .saturating_add(summary.thermal_mgmt_t2_count)
                .max(1),
            dedup_domain: format!("nvme:thermal_throttle:{dev}"),
            summary: format!(
                "NVMe {} persistent thermal throttle history (warn_min={}, crit_min={}, t1={}, t2={})",
                summary.device,
                summary.warning_temp_time_min,
                summary.critical_temp_time_min,
                summary.thermal_mgmt_t1_count,
                summary.thermal_mgmt_t2_count
            ),
            raw_excerpt: format!(
                "nvme={} temp_c={:?} warn_temp_min={} crit_temp_min={} t1={} t2={}",
                summary.device,
                summary.temperature_c,
                summary.warning_temp_time_min,
                summary.critical_temp_time_min,
                summary.thermal_mgmt_t1_count,
                summary.thermal_mgmt_t2_count
            ),
            probable_cause: None,
            suggested_action: None,
        });
    }

    if summary.unsafe_shutdowns >= NVME_ELEVATED_UNSAFE_SHUTDOWNS {
        emitted += 1;
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::StabilityFault,
            severity: DiagnosticSeverity::Warning,
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "nvme_smart".to_string(),
            timestamp: None,
            count: summary.unsafe_shutdowns,
            dedup_domain: format!("nvme:unsafe_shutdowns:{dev}"),
            summary: format!(
                "NVMe {} elevated persistent unsafe_shutdowns={}",
                summary.device, summary.unsafe_shutdowns
            ),
            raw_excerpt: format!(
                "nvme={} unsafe_shutdowns={}",
                summary.device, summary.unsafe_shutdowns
            ),
            probable_cause: None,
            suggested_action: None,
        });
    }

    if summary.available_spare_pct.is_some_and(|s| s <= 10)
        || summary.percentage_used.is_some_and(|u| u >= 95)
    {
        emitted += 1;
        let crit = summary.available_spare_pct.is_some_and(|s| s <= 5)
            || summary.percentage_used.is_some_and(|u| u >= 100);
        builder.push(RawForensicSignal {
            category: DiagnosticCategory::HardwareError,
            severity: if crit {
                DiagnosticSeverity::Critical
            } else {
                DiagnosticSeverity::Warning
            },
            scope: DiagnosticScope::FirmwarePersistent,
            boot_id: None,
            boot_offset: None,
            source: "nvme_smart".to_string(),
            timestamp: None,
            count: 1,
            dedup_domain: format!("nvme:wear:{dev}"),
            summary: format!(
                "NVMe {} flash endurance warning (avail_spare={:?}%, pct_used={:?}%)",
                summary.device, summary.available_spare_pct, summary.percentage_used
            ),
            raw_excerpt: format!(
                "nvme={} available_spare={:?}% percentage_used={:?}%",
                summary.device, summary.available_spare_pct, summary.percentage_used
            ),
            probable_cause: None,
            suggested_action: None,
        });
    }

    emitted
}

fn collect_storage_smart(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    opts: &DiagnosticsOptions,
    budget: &DeadlineBudget,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    let devs = enumerate_storage_devices(sysfs);
    if devs.is_empty() {
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "no physical storage devices detected under /sys/block",
            elapsed_ms(started),
            0,
        );
    }

    if !opts.history_included {
        return CollectorHealth::ok(
            format!(
                "{} physical storage device(s) enumerated (pass --history for persistent SMART)",
                devs.len()
            ),
            elapsed_ms(started),
            devs.len() as u64,
        );
    }

    let mut probed_ok: u64 = 0;
    let mut faults_emitted: u64 = 0;
    let mut any_timeout_isolated = false;
    let mut last_isolated_detail: Option<String> = None;
    let mut budget_exhausted = false;
    let mut any_perm_denied = false;
    let mut any_error = false;
    let sandbox = is_sandbox_root(sysfs_root);

    for dev in &devs {
        let Some(dev_timeout) = budget.effective_timeout() else {
            budget_exhausted = true;
            break;
        };

        if dev.is_nvme {
            let mut handled_via_ioctl = false;
            if !sandbox {
                let ctrl_path = nvme_controller_dev_path(&dev.name);
                let transport = LinuxNvmeDevice;
                match transport.get_log_page(&ctrl_path, 0x02, 512) {
                    Ok(raw) => {
                        if let Ok(parsed) = parse_nvme_smart_log(&raw) {
                            let summary = NvmeSmartSummary {
                                device: dev.name.clone(),
                                critical_warning: parsed.critical_warning,
                                temperature_c: Some(parsed.composite_temp_c),
                                available_spare_pct: Some(parsed.avail_spare),
                                percentage_used: Some(parsed.pct_used),
                                media_errors: u64::try_from(parsed.media_errors)
                                    .unwrap_or(u64::MAX),
                                num_err_log_entries: u64::try_from(parsed.num_err_log_entries)
                                    .unwrap_or(u64::MAX),
                                unsafe_shutdowns: 0,
                                warning_temp_time_min: u64::from(parsed.warn_temp_time_min),
                                critical_temp_time_min: u64::from(parsed.crit_temp_time_min),
                                thermal_mgmt_t1_count: 0,
                                thermal_mgmt_t2_count: 0,
                            };
                            probed_ok += 1;
                            faults_emitted += emit_nvme_smart_faults(&summary, builder);
                            handled_via_ioctl = true;
                        }
                    }
                    Err(OsError::Timeout(_)) => {
                        any_timeout_isolated = true;
                        handled_via_ioctl = true;
                    }
                    Err(OsError::PermissionDenied(_)) => {
                        any_perm_denied = true;
                    }
                    Err(_) => {}
                }
            }

            if !handled_via_ioctl {
                let cli_res = probe_nvme_smart_cli_isolated(sysfs_root, &dev.dev_path, dev_timeout)
                    .or_else(|err| match err {
                        IsolatedExecError::Os(
                            OsError::NotFound(_) | OsError::UnsupportedPlatform(_),
                        ) => {
                            let Some(t2) = budget.effective_timeout() else {
                                return Err(IsolatedExecError::Os(OsError::Timeout("smartctl")));
                            };
                            probe_smartctl_device_isolated(sysfs_root, &dev.dev_path, t2)
                        }
                        other => Err(other),
                    });

                match cli_res {
                    Ok(out) => {
                        let text = String::from_utf8_lossy(&out.stdout);
                        if let Some(summary) = parse_nvme_smart_log_text(&dev.name, &text) {
                            probed_ok += 1;
                            faults_emitted += emit_nvme_smart_faults(&summary, builder);
                        } else {
                            probed_ok += 1;
                        }
                    }
                    Err(IsolatedExecError::TimeoutIsolated(report)) => {
                        any_timeout_isolated = true;
                        last_isolated_detail = Some(report.to_string());
                    }
                    Err(IsolatedExecError::Os(OsError::Timeout(_))) => {
                        any_timeout_isolated = true;
                    }
                    Err(IsolatedExecError::Os(OsError::PermissionDenied(_))) => {
                        any_perm_denied = true
                    }
                    Err(IsolatedExecError::Os(
                        OsError::NotFound(_) | OsError::UnsupportedPlatform(_),
                    )) => {}
                    Err(_) => any_error = true,
                }
            }
        } else {
            match probe_smartctl_device_isolated(sysfs_root, &dev.dev_path, dev_timeout) {
                Ok(out) => {
                    let text = String::from_utf8_lossy(&out.stdout);
                    probed_ok += 1;
                    if let Some(s) = parse_smartctl_text(&dev.name, &text) {
                        let dev_l = s.device.to_ascii_lowercase();
                        if s.health_passed == Some(false) {
                            faults_emitted += 1;
                            builder.push(RawForensicSignal {
                                category: DiagnosticCategory::HardwareError,
                                severity: DiagnosticSeverity::Critical,
                                scope: DiagnosticScope::FirmwarePersistent,
                                boot_id: None,
                                boot_offset: None,
                                source: "sata_smart".to_string(),
                                timestamp: None,
                                count: 1,
                                dedup_domain: format!("sata:health_failed:{dev_l}"),
                                summary: format!(
                                    "Storage device {} SMART overall health FAILED",
                                    s.device
                                ),
                                raw_excerpt: format!(
                                    "dev={} health_passed=false reallocated={} pending={} offline_uncorr={}",
                                    s.device, s.reallocated_sectors, s.pending_sectors, s.offline_uncorrectable
                                ),
                                probable_cause: None,
                                suggested_action: None,
                            });
                        }
                        if s.reallocated_sectors > 0 {
                            faults_emitted += 1;
                            builder.push(RawForensicSignal {
                                category: DiagnosticCategory::HardwareError,
                                severity: if s.reallocated_sectors >= 10 {
                                    DiagnosticSeverity::Critical
                                } else {
                                    DiagnosticSeverity::Warning
                                },
                                scope: DiagnosticScope::FirmwarePersistent,
                                boot_id: None,
                                boot_offset: None,
                                source: "sata_smart".to_string(),
                                timestamp: None,
                                count: s.reallocated_sectors,
                                dedup_domain: format!("sata:reallocated:{dev_l}"),
                                summary: format!(
                                    "Storage device {} SMART reallocated_sectors={}",
                                    s.device, s.reallocated_sectors
                                ),
                                raw_excerpt: format!(
                                    "dev={} Reallocated_Sector_Ct={}",
                                    s.device, s.reallocated_sectors
                                ),
                                probable_cause: None,
                                suggested_action: None,
                            });
                        }
                        if s.pending_sectors > 0 || s.offline_uncorrectable > 0 {
                            faults_emitted += 1;
                            let total = s.pending_sectors.saturating_add(s.offline_uncorrectable);
                            builder.push(RawForensicSignal {
                                category: DiagnosticCategory::HardwareError,
                                severity: DiagnosticSeverity::Critical,
                                scope: DiagnosticScope::FirmwarePersistent,
                                boot_id: None,
                                boot_offset: None,
                                source: "sata_smart".to_string(),
                                timestamp: None,
                                count: total,
                                dedup_domain: format!("sata:uncorrectable_sectors:{dev_l}"),
                                summary: format!(
                                    "Storage device {} SMART pending={} offline_uncorrectable={}",
                                    s.device, s.pending_sectors, s.offline_uncorrectable
                                ),
                                raw_excerpt: format!(
                                    "dev={} Current_Pending_Sector={} Offline_Uncorrectable={}",
                                    s.device, s.pending_sectors, s.offline_uncorrectable
                                ),
                                probable_cause: None,
                                suggested_action: None,
                            });
                        }
                        if s.udma_crc_errors > 0 {
                            faults_emitted += 1;
                            builder.push(RawForensicSignal {
                                category: DiagnosticCategory::TimeoutOrComm,
                                severity: DiagnosticSeverity::Warning,
                                scope: DiagnosticScope::FirmwarePersistent,
                                boot_id: None,
                                boot_offset: None,
                                source: "sata_smart".to_string(),
                                timestamp: None,
                                count: s.udma_crc_errors,
                                dedup_domain: format!("sata:udma_crc:{dev_l}"),
                                summary: format!(
                                    "Storage device {} SMART UDMA_CRC_Error_Count={}",
                                    s.device, s.udma_crc_errors
                                ),
                                raw_excerpt: format!(
                                    "dev={} UDMA_CRC_Error_Count={}",
                                    s.device, s.udma_crc_errors
                                ),
                                probable_cause: None,
                                suggested_action: None,
                            });
                        }
                        if !s.failed_self_tests.is_empty() {
                            faults_emitted += 1;
                            builder.push(RawForensicSignal {
                                category: DiagnosticCategory::HardwareError,
                                severity: DiagnosticSeverity::Critical,
                                scope: DiagnosticScope::FirmwarePersistent,
                                boot_id: None,
                                boot_offset: None,
                                source: "sata_smart".to_string(),
                                timestamp: None,
                                count: s.failed_self_tests.len() as u64,
                                dedup_domain: format!("sata:selftest_failed:{dev_l}"),
                                summary: format!(
                                    "Storage device {} has {} failed SMART self-test(s)",
                                    s.device,
                                    s.failed_self_tests.len()
                                ),
                                raw_excerpt: s.failed_self_tests.join("; "),
                                probable_cause: None,
                                suggested_action: None,
                            });
                        }
                        if s.sas_grown_defects > 0
                            || s.sas_uncorrected_read > 0
                            || s.sas_uncorrected_write > 0
                        {
                            faults_emitted += 1;
                            let total = s
                                .sas_grown_defects
                                .saturating_add(s.sas_uncorrected_read)
                                .saturating_add(s.sas_uncorrected_write);
                            builder.push(RawForensicSignal {
                                category: DiagnosticCategory::HardwareError,
                                severity: DiagnosticSeverity::Critical,
                                scope: DiagnosticScope::FirmwarePersistent,
                                boot_id: None,
                                boot_offset: None,
                                source: "sata_smart".to_string(),
                                timestamp: None,
                                count: total,
                                dedup_domain: format!("sata:sas_media_errors:{dev_l}"),
                                summary: format!(
                                    "SAS device {} persistent errors (grown_defects={}, uncorr_rd={}, uncorr_wr={})",
                                    s.device,
                                    s.sas_grown_defects,
                                    s.sas_uncorrected_read,
                                    s.sas_uncorrected_write
                                ),
                                raw_excerpt: format!(
                                    "dev={} grown_defects={} uncorr_read={} uncorr_write={}",
                                    s.device,
                                    s.sas_grown_defects,
                                    s.sas_uncorrected_read,
                                    s.sas_uncorrected_write
                                ),
                                probable_cause: None,
                                suggested_action: None,
                            });
                        }
                    }
                }
                Err(IsolatedExecError::TimeoutIsolated(report)) => {
                    any_timeout_isolated = true;
                    last_isolated_detail = Some(report.to_string());
                }
                Err(IsolatedExecError::Os(OsError::Timeout(_))) => {
                    any_timeout_isolated = true;
                }
                Err(IsolatedExecError::Os(OsError::PermissionDenied(_))) => any_perm_denied = true,
                Err(IsolatedExecError::Os(
                    OsError::NotFound(_) | OsError::UnsupportedPlatform(_),
                )) => {}
                Err(_) => any_error = true,
            }
        }
    }

    if any_timeout_isolated {
        let detail = if let Some(iso_detail) = last_isolated_detail {
            format!(
                "partial: probed {probed_ok}/{} storage device(s) before timeout ({iso_detail})",
                devs.len()
            )
        } else {
            format!(
                "partial: probed {probed_ok}/{} storage device(s) before timeout (collector_status={COLLECTOR_STATUS_TIMEOUT_ISOLATED})",
                devs.len()
            )
        };
        CollectorHealth::with_metrics(
            CollectorHealthStatus::Timeout,
            detail,
            elapsed_ms(started),
            faults_emitted,
        )
        .with_collector_status(COLLECTOR_STATUS_TIMEOUT_ISOLATED)
    } else if budget_exhausted {
        CollectorHealth::with_metrics(
            CollectorHealthStatus::Timeout,
            format!(
                "partial: probed {probed_ok}/{} storage device(s) before total timeout budget exhausted",
                devs.len()
            ),
            elapsed_ms(started),
            faults_emitted,
        )
    } else if probed_ok == 0 && any_perm_denied {
        CollectorHealth::with_metrics(
            CollectorHealthStatus::PermissionDenied,
            "permission denied probing storage SMART devices",
            elapsed_ms(started),
            0,
        )
    } else if probed_ok == 0 && any_error {
        CollectorHealth::with_metrics(
            CollectorHealthStatus::Error,
            "error probing storage SMART devices",
            elapsed_ms(started),
            0,
        )
    } else if probed_ok == 0 {
        CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "SMART tools (nvme/smartctl) unavailable or devices unsupported",
            elapsed_ms(started),
            0,
        )
    } else {
        CollectorHealth::ok(
            format!(
                "probed {probed_ok}/{} storage device(s), {faults_emitted} persistent SMART fault(s)",
                devs.len()
            ),
            elapsed_ms(started),
            faults_emitted,
        )
    }
}

// ---------------------------------------------------------------------------
// Collector 16: nvidia_gpu
// ---------------------------------------------------------------------------

fn collect_nvidia_gpu(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    opts: &DiagnosticsOptions,
    budget: &DeadlineBudget,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    if !nvidia_gpu_present(sysfs) {
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "no NVIDIA GPU detected",
            elapsed_ms(started),
            0,
        );
    }

    if !opts.history_included {
        return CollectorHealth::ok(
            "NVIDIA GPU detected via sysfs/procfs (pass --history for nvidia-smi health)",
            elapsed_ms(started),
            0,
        );
    }

    let Some(eff_timeout) = budget.effective_timeout() else {
        return skipped_budget_exhausted();
    };

    let health_out = match probe_nvidia_smi_health_isolated(sysfs_root, eff_timeout) {
        Ok(out) => out,
        Err(err) => return isolated_error_to_collector_health(&err, elapsed_ms(started)).0,
    };

    let mut gpus = parse_nvidia_smi_csv(&String::from_utf8_lossy(&health_out.stdout));
    let mut remapped_timeout_isolated = false;
    let mut remapped_isolated_detail: Option<String> = None;
    if !gpus.is_empty() {
        if let Some(rem_timeout) = budget.effective_timeout() {
            match probe_nvidia_smi_remapped_isolated(sysfs_root, rem_timeout) {
                Ok(rem_out) => {
                    let remapped =
                        parse_nvidia_smi_remapped_csv(&String::from_utf8_lossy(&rem_out.stdout));
                    merge_remapped_rows(&mut gpus, &remapped);
                }
                Err(IsolatedExecError::TimeoutIsolated(report)) => {
                    remapped_timeout_isolated = true;
                    remapped_isolated_detail = Some(report.to_string());
                }
                Err(IsolatedExecError::Os(OsError::Timeout(_))) => {
                    remapped_timeout_isolated = true;
                }
                Err(_) => {}
            }
        }
    }

    let mut faults = 0u64;
    for gpu in &gpus {
        let bdf = normalize_pci_bdf(&gpu.pci_bus_id);
        let uncorr = gpu
            .ecc_aggregate_uncorrected
            .max(gpu.ecc_volatile_uncorrected);
        if uncorr > 0 {
            faults += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::FirmwarePersistent,
                boot_id: None,
                boot_offset: None,
                source: "nvidia_gpu".to_string(),
                timestamp: None,
                count: uncorr,
                dedup_domain: format!("nvidia:ecc_uncorrected:{bdf}"),
                summary: format!(
                    "NVIDIA GPU {} ({}) uncorrected ECC errors (volatile={}, aggregate={})",
                    gpu.index, bdf, gpu.ecc_volatile_uncorrected, gpu.ecc_aggregate_uncorrected
                ),
                raw_excerpt: format!(
                    "gpu={} bdf={} name={} ecc_volatile_uncorr={} ecc_aggregate_uncorr={}",
                    gpu.index,
                    bdf,
                    gpu.name,
                    gpu.ecc_volatile_uncorrected,
                    gpu.ecc_aggregate_uncorrected
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
        if gpu.retired_pages_dbe > 0 {
            faults += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::FirmwarePersistent,
                boot_id: None,
                boot_offset: None,
                source: "nvidia_gpu".to_string(),
                timestamp: None,
                count: gpu.retired_pages_dbe,
                dedup_domain: format!("nvidia:retired_dbe:{bdf}"),
                summary: format!(
                    "NVIDIA GPU {} ({}) retired DBE pages={}",
                    gpu.index, bdf, gpu.retired_pages_dbe
                ),
                raw_excerpt: format!(
                    "gpu={} bdf={} retired_pages_dbe={} retired_pages_sbe={}",
                    gpu.index, bdf, gpu.retired_pages_dbe, gpu.retired_pages_sbe
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
        if gpu.remapped_rows_failure
            || gpu.remapped_rows_uncorrectable > 0
            || gpu.remapped_rows_pending
        {
            faults += 1;
            let sev = if gpu.remapped_rows_failure || gpu.remapped_rows_uncorrectable > 0 {
                DiagnosticSeverity::Critical
            } else {
                DiagnosticSeverity::Warning
            };
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: sev,
                scope: DiagnosticScope::FirmwarePersistent,
                boot_id: None,
                boot_offset: None,
                source: "nvidia_gpu".to_string(),
                timestamp: None,
                count: gpu.remapped_rows_uncorrectable.max(1),
                dedup_domain: format!("nvidia:remapped_rows:{bdf}"),
                summary: format!(
                    "NVIDIA GPU {} ({}) row remapping (uncorr={}, pending={}, failure={})",
                    gpu.index,
                    bdf,
                    gpu.remapped_rows_uncorrectable,
                    gpu.remapped_rows_pending,
                    gpu.remapped_rows_failure
                ),
                raw_excerpt: format!(
                    "gpu={} bdf={} remapped_uncorr={} pending={} failure={}",
                    gpu.index,
                    bdf,
                    gpu.remapped_rows_uncorrectable,
                    gpu.remapped_rows_pending,
                    gpu.remapped_rows_failure
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
    }

    if remapped_timeout_isolated {
        let detail = if let Some(iso_detail) = remapped_isolated_detail {
            format!(
                "queried {} NVIDIA GPU(s) health ({faults} persistent fault(s)), but remapped-rows probe timed out ({iso_detail})",
                gpus.len()
            )
        } else {
            format!(
                "queried {} NVIDIA GPU(s) health ({faults} persistent fault(s)), but remapped-rows probe timed out (collector_status={COLLECTOR_STATUS_TIMEOUT_ISOLATED})",
                gpus.len()
            )
        };
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::Timeout,
            detail,
            elapsed_ms(started),
            faults,
        )
        .with_collector_status(COLLECTOR_STATUS_TIMEOUT_ISOLATED);
    }

    CollectorHealth::ok(
        format!(
            "queried {} NVIDIA GPU(s) via nvidia-smi, {faults} persistent fault(s)",
            gpus.len()
        ),
        elapsed_ms(started),
        faults,
    )
}

// ---------------------------------------------------------------------------
// Collector 17: amd_gpu (pure read-only sysfs/RAS + BMC display filter)
// ---------------------------------------------------------------------------

fn collect_amd_gpu(
    sysfs: &dyn SysfsAccess,
    current_boot_id: Option<&str>,
    builder: &mut ForensicTimelineBuilder,
) -> CollectorHealth {
    let started = Instant::now();
    let probe = probe_amd_gpus(sysfs);
    if probe.gpus.is_empty() {
        let detail = if probe.filtered_bmc_display_count > 0 {
            format!(
                "no discrete AMD GPU detected (filtered {} BMC display device(s))",
                probe.filtered_bmc_display_count
            )
        } else {
            "no discrete AMD GPU detected".to_string()
        };
        return CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            detail,
            elapsed_ms(started),
            0,
        );
    }

    let mut faults = 0u64;
    for raw in &probe.gpus {
        let input = AmdGpuSysfsInput {
            pci_bdf: raw.pci_bdf.clone(),
            drm_card: raw.drm_card.clone(),
            vendor_id: raw.vendor_id,
            device_id: raw.device_id,
            driver_name: raw.driver_name.clone(),
            ras_err_files: raw.ras_err_files.clone(),
            ras_features: raw.ras_features.clone(),
            gpu_vram_bad_pages: raw.gpu_vram_bad_pages.clone(),
            gpu_reset_count: raw.gpu_reset_count.clone(),
            hwmon_temps_mc: raw.hwmon_temps_mc.clone(),
            hwmon_power_uw: raw.hwmon_power_uw.clone(),
            hwmon_power_cap_uw: raw.hwmon_power_cap_uw.clone(),
            throttle_status: raw.throttle_status.clone(),
            current_link_speed: raw.current_link_speed.clone(),
            current_link_width: raw.current_link_width.clone(),
            max_link_speed: raw.max_link_speed.clone(),
            max_link_width: raw.max_link_width.clone(),
        };
        let summary = parse_amd_gpu_sysfs(&input);
        let bdf = summary.pci_bdf.clone();

        if summary.total_ue > 0 {
            faults += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Critical,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "amd_gpu".to_string(),
                timestamp: None,
                count: summary.total_ue,
                dedup_domain: format!("amdgpu:ras_ue:{bdf}"),
                summary: format!(
                    "AMD GPU ({bdf}) RAS uncorrectable errors detected (umc_ue={}, total_ue={})",
                    summary.umc_ue, summary.total_ue
                ),
                raw_excerpt: format!(
                    "bdf={bdf} device=0x{:04x} umc_ue={} umc_ce={} total_ue={} total_ce={} bad_pages={}",
                    summary.device_id,
                    summary.umc_ue,
                    summary.umc_ce,
                    summary.total_ue,
                    summary.total_ce,
                    summary.vram_bad_pages
                ),
                probable_cause: Some(
                    "Uncorrectable AMD GPU HBM/VRAM or compute block ECC/RAS hardware error"
                        .to_string(),
                ),
                suggested_action: Some(
                    "Drain GPU workloads, inspect HBM/VRAM bad pages and cooling, and schedule hardware RMA if UMC UE recurs"
                        .to_string(),
                ),
            });
        }

        if summary.total_ce > 0 {
            faults += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "amd_gpu".to_string(),
                timestamp: None,
                count: summary.total_ce,
                dedup_domain: format!("amdgpu:ras_ce:{bdf}"),
                summary: format!(
                    "AMD GPU ({bdf}) RAS correctable errors detected (umc_ce={}, total_ce={})",
                    summary.umc_ce, summary.total_ce
                ),
                raw_excerpt: format!(
                    "bdf={bdf} device=0x{:04x} umc_ce={} total_ce={} bad_pages={}",
                    summary.device_id, summary.umc_ce, summary.total_ce, summary.vram_bad_pages
                ),
                probable_cause: Some(
                    "Correctable AMD GPU memory/fabric ECC error under sustained stress".to_string(),
                ),
                suggested_action: Some(
                    "Monitor UMC correctable error rate and verify GPU memory temperature and voltage stability"
                        .to_string(),
                ),
            });
        }

        if summary.vram_bad_pages > 0 {
            faults += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::FirmwarePersistent,
                boot_id: None,
                boot_offset: None,
                source: "amd_gpu".to_string(),
                timestamp: None,
                count: summary.vram_bad_pages,
                dedup_domain: format!("amdgpu:vram_bad_pages:{bdf}"),
                summary: format!(
                    "AMD GPU ({bdf}) persistent VRAM bad pages={}",
                    summary.vram_bad_pages
                ),
                raw_excerpt: format!(
                    "bdf={bdf} gpu_vram_bad_pages={}",
                    summary.vram_bad_pages
                ),
                probable_cause: Some(
                    "Retired VRAM pages recorded in AMD GPU EEPROM due to memory errors"
                        .to_string(),
                ),
                suggested_action: Some(
                    "Track VRAM bad page growth across stress cycles and verify vendor RMA threshold"
                        .to_string(),
                ),
            });
        }

        if summary.gpu_reset_count > 0 {
            faults += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::TimeoutOrComm,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "amd_gpu".to_string(),
                timestamp: None,
                count: summary.gpu_reset_count,
                dedup_domain: format!("amdgpu:gpu_reset:{bdf}"),
                summary: format!(
                    "AMD GPU ({bdf}) recorded {} GPU reset(s)",
                    summary.gpu_reset_count
                ),
                raw_excerpt: format!(
                    "bdf={bdf} gpu_reset_count={}",
                    summary.gpu_reset_count
                ),
                probable_cause: Some(
                    "AMD GPU hang, ring timeout, or unrecoverable hardware fault triggered driver reset"
                        .to_string(),
                ),
                suggested_action: Some(
                    "Correlate with amdgpu kernel logs, RAS counters, and PCIe link health"
                        .to_string(),
                ),
            });
        }

        if summary.throttled {
            faults += 1;
            let has_thermal_reason = summary.throttle_reasons.iter().any(|r| {
                let rl = r.to_ascii_lowercase();
                rl.contains("therm") || rl.contains("temp") || rl.contains("hot")
            });
            let has_power_reason = summary.throttle_reasons.iter().any(|r| {
                let rl = r.to_ascii_lowercase();
                rl.contains("power")
                    || rl.contains("ppt")
                    || rl.contains("tdp")
                    || rl.contains("tdc")
                    || rl.contains("edc")
                    || rl.contains("current")
            });
            let (throttle_category, throttle_label) = if has_power_reason && !has_thermal_reason {
                (DiagnosticCategory::PowerLimit, "power")
            } else if has_thermal_reason && !has_power_reason {
                (DiagnosticCategory::ThermalThrottle, "thermal")
            } else {
                (DiagnosticCategory::ThermalThrottle, "thermal/power")
            };
            builder.push(RawForensicSignal {
                category: throttle_category,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "amd_gpu".to_string(),
                timestamp: None,
                count: 1,
                dedup_domain: format!("amdgpu:throttle:{bdf}"),
                summary: format!(
                    "AMD GPU ({bdf}) {throttle_label} throttling active ({})",
                    summary.throttle_reasons.join(", ")
                ),
                raw_excerpt: format!(
                    "bdf={bdf} temp_edge_c={:?} temp_junction_c={:?} power_w={:?} cap_w={:?} reasons=[{}]",
                    summary.temp_edge_c,
                    summary.temp_junction_c,
                    summary.power_watts,
                    summary.power_cap_watts,
                    summary.throttle_reasons.join(",")
                ),
                probable_cause: Some(
                    "GPU reached thermal or board power ceiling under load".to_string(),
                ),
                suggested_action: Some(
                    "Inspect GPU cooling, chassis airflow, and power delivery headroom".to_string(),
                ),
            });
        }

        if summary.pcie_link_degraded {
            faults += 1;
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: DiagnosticSeverity::Warning,
                scope: DiagnosticScope::CurrentBoot,
                boot_id: current_boot_id.map(str::to_string),
                boot_offset: Some(0),
                source: "amd_gpu".to_string(),
                timestamp: None,
                count: 1,
                dedup_domain: format!("amdgpu:pcie_link_degraded:{bdf}"),
                summary: format!(
                    "AMD GPU ({bdf}) PCIe link downgraded (current={}/x{}, max={}/x{})",
                    summary.pcie_current_speed.as_deref().unwrap_or("?"),
                    summary
                        .pcie_current_width
                        .map(|w| w.to_string())
                        .unwrap_or_else(|| "?".to_string()),
                    summary.pcie_max_speed.as_deref().unwrap_or("?"),
                    summary
                        .pcie_max_width
                        .map(|w| w.to_string())
                        .unwrap_or_else(|| "?".to_string()),
                ),
                raw_excerpt: format!(
                    "bdf={bdf} cur_speed={:?} cur_width={:?} max_speed={:?} max_width={:?}",
                    summary.pcie_current_speed,
                    summary.pcie_current_width,
                    summary.pcie_max_speed,
                    summary.pcie_max_width,
                ),
                probable_cause: Some(
                    "PCIe slot seating, riser signal integrity, or link retraining degraded GPU bandwidth"
                        .to_string(),
                ),
                suggested_action: Some(
                    "Reseat GPU/riser, check PCIe AER counters, and verify BIOS link speed policy"
                        .to_string(),
                ),
            });
        }
    }

    CollectorHealth::ok(
        format!(
            "probed {} discrete AMD GPU(s) via sysfs (filtered {} BMC display device(s)), {faults} fault(s)",
            probe.gpus.len(),
            probe.filtered_bmc_display_count
        ),
        elapsed_ms(started),
        faults,
    )
}

// ---------------------------------------------------------------------------
// Collector 17: boot_history
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct WtmpBootSpan {
    start_s: Option<i64>,
    end_s: Option<i64>,
    clean_shutdown: Option<bool>,
}

fn extract_wtmp_spans_clean(summary: &WtmpSummary) -> Vec<WtmpBootSpan> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Ev {
        Boot,
        Shutdown,
    }

    let mut events: Vec<(Ev, Option<i64>)> = Vec::new();
    for rec in &summary.records {
        let ev = if rec.ut_type == UT_BOOT_TIME || rec.ut_user == "reboot" {
            Some(Ev::Boot)
        } else if rec.ut_type == UT_RUN_LVL
            && (rec.ut_user == "shutdown"
                || (rec.ut_user == "runlevel" && matches!((rec.ut_pid & 0xFF) as u8, b'0' | b'6')))
        {
            Some(Ev::Shutdown)
        } else {
            None
        };
        if let Some(kind) = ev {
            let ts = (rec.tv_sec > 0).then(|| i64::from(rec.tv_sec));
            events.push((kind, ts));
        }
    }

    let mut spans = Vec::new();
    let mut i = 0;
    while i < events.len() {
        if events[i].0 == Ev::Boot {
            let start_s = events[i].1;
            let mut j = i + 1;
            let mut shutdown_s: Option<i64> = None;
            let mut saw_next_boot = false;
            while j < events.len() {
                match events[j].0 {
                    Ev::Shutdown => {
                        if shutdown_s.is_none() {
                            shutdown_s = events[j].1;
                        }
                        j += 1;
                    }
                    Ev::Boot => {
                        saw_next_boot = true;
                        break;
                    }
                }
            }
            let clean_shutdown = if shutdown_s.is_some() {
                Some(true)
            } else if saw_next_boot {
                Some(false)
            } else {
                None
            };
            spans.push(WtmpBootSpan {
                start_s,
                end_s: shutdown_s,
                clean_shutdown,
            });
            i = j;
        } else {
            i += 1;
        }
    }
    spans.reverse();
    spans
}

#[allow(clippy::too_many_arguments)]
fn collect_boot_history(
    sysfs: &dyn SysfsAccess,
    sysfs_root: Option<&Path>,
    resources: &HostResourcesV1,
    now_s: i64,
    opts: &DiagnosticsOptions,
    budget: &DeadlineBudget,
    journal_boots: &[JournalBootRecord],
    builder: &mut ForensicTimelineBuilder,
) -> (CollectorHealth, Vec<BootHistoryEntry>) {
    let started = Instant::now();
    let curr_start_utc = resources
        .uptime_s
        .map(|up| format_utc_iso8601(now_s.saturating_sub(up.min(i64::MAX as u64) as i64)));

    if !opts.history_included {
        if resources.boot_id.is_some() || resources.uptime_s.is_some() {
            let entry = BootHistoryEntry {
                boot_offset: 0,
                boot_id: resources.boot_id.clone(),
                start_utc: curr_start_utc,
                end_utc: None,
                clean_shutdown: None,
                source: "proc_boot_id".to_string(),
            };
            return (
                CollectorHealth::ok(
                    "current boot_id/uptime captured (pass --history for multi-boot history)",
                    elapsed_ms(started),
                    1,
                ),
                vec![entry],
            );
        }
        return (
            CollectorHealth::with_metrics(
                CollectorHealthStatus::NotSupported,
                "boot_id and uptime unavailable",
                elapsed_ms(started),
                0,
            ),
            Vec::new(),
        );
    }

    let max_boots = (opts.since_boots as usize).max(1);

    // 1. Read binary `/var/log/wtmp` (pure Rust, 0 subprocesses).
    let mut wtmp_source_label = "wtmp";
    let mut wtmp_summary = read_wtmp_bytes(sysfs).ok().map(|b| parse_wtmp_binary(&b));

    // 2. Fall back to `last -x -F` when wtmp binary is unavailable or has no boot records.
    let mut last_x_err: Option<IsolatedExecError> = None;
    let wtmp_has_boots = wtmp_summary
        .as_ref()
        .is_some_and(|s| !extract_wtmp_spans_clean(s).is_empty());
    if !wtmp_has_boots {
        if let Some(eff_timeout) = budget.effective_timeout() {
            match probe_last_x_reboots_isolated(sysfs_root, eff_timeout) {
                Ok(text) => {
                    let parsed = parse_last_x_text(&text);
                    if !extract_wtmp_spans_clean(&parsed).is_empty() {
                        wtmp_summary = Some(parsed);
                        wtmp_source_label = "last_x";
                    }
                }
                Err(err) => {
                    last_x_err = Some(err);
                }
            }
        }
    }

    let wtmp_spans = wtmp_summary
        .as_ref()
        .map(extract_wtmp_spans_clean)
        .unwrap_or_default();

    let mut entries: Vec<BootHistoryEntry> = Vec::new();
    if !journal_boots.is_empty() {
        for (idx, jb) in journal_boots.iter().take(max_boots).enumerate() {
            // Try matching a wtmp span by start timestamp (within 180s), or positional alignment.
            let matched_span = jb
                .start_utc
                .as_deref()
                .and_then(parse_iso_utc_epoch)
                .and_then(|jb_start| {
                    wtmp_spans
                        .iter()
                        .find(|sp| sp.start_s.is_some_and(|ws| (ws - jb_start).abs() <= 180))
                })
                .or_else(|| wtmp_spans.get(idx));

            let clean_shutdown = if jb.boot_offset == 0 {
                None
            } else {
                matched_span.and_then(|sp| sp.clean_shutdown)
            };
            let end_utc = jb
                .end_utc
                .clone()
                .or_else(|| matched_span.and_then(|sp| sp.end_s).map(format_utc_iso8601));

            entries.push(BootHistoryEntry {
                boot_offset: jb.boot_offset,
                boot_id: Some(jb.boot_id.clone()),
                start_utc: jb.start_utc.clone(),
                end_utc,
                clean_shutdown,
                source: "journald".to_string(),
            });
        }
    } else if !wtmp_spans.is_empty() {
        for (idx, sp) in wtmp_spans.iter().take(max_boots).enumerate() {
            let offset = -(idx as i32);
            entries.push(BootHistoryEntry {
                boot_offset: offset,
                boot_id: if offset == 0 {
                    resources.boot_id.clone()
                } else {
                    None
                },
                start_utc: sp.start_s.map(format_utc_iso8601),
                end_utc: sp.end_s.map(format_utc_iso8601),
                clean_shutdown: if offset == 0 { None } else { sp.clean_shutdown },
                source: wtmp_source_label.to_string(),
            });
        }
    } else if resources.boot_id.is_some() || resources.uptime_s.is_some() {
        entries.push(BootHistoryEntry {
            boot_offset: 0,
            boot_id: resources.boot_id.clone(),
            start_utc: curr_start_utc,
            end_utc: None,
            clean_shutdown: None,
            source: "proc_boot_id".to_string(),
        });
    }

    // Emit StabilityFault for any unclean shutdown detected in boot history.
    let mut unclean_count = 0u64;
    for entry in &entries {
        if entry.clean_shutdown == Some(false) {
            unclean_count += 1;
            let scope = if entry.boot_offset == -1 {
                DiagnosticScope::PreviousBoot
            } else {
                DiagnosticScope::PreInstallHistory
            };
            let ts = entry.end_utc.clone().or_else(|| entry.start_utc.clone());
            builder.push(RawForensicSignal {
                category: DiagnosticCategory::StabilityFault,
                severity: DiagnosticSeverity::Warning,
                scope,
                boot_id: entry.boot_id.clone(),
                boot_offset: Some(entry.boot_offset),
                source: "wtmp_reboot".to_string(),
                timestamp: ts,
                count: 1,
                dedup_domain: format!("wtmp:unclean_reboot:boot_{}", entry.boot_offset),
                summary: format!(
                    "Unclean shutdown / unexpected reboot detected on boot offset {}",
                    entry.boot_offset
                ),
                raw_excerpt: format!(
                    "boot_offset={} start_utc={:?} clean_shutdown=false source={}",
                    entry.boot_offset, entry.start_utc, entry.source
                ),
                probable_cause: None,
                suggested_action: None,
            });
        }
    }

    // Surface isolated `last -x` subprocess timeouts even when fallback `proc_boot_id` or
    // `journal_boots` supplied partial entries, so a hung subprocess is never silently masked.
    if let Some(ref err) = last_x_err {
        if matches!(
            err,
            IsolatedExecError::TimeoutIsolated(_) | IsolatedExecError::Os(OsError::Timeout(_))
        ) {
            let mut health = isolated_error_to_collector_health(err, elapsed_ms(started)).0;
            health.records_found = entries.len() as u64;
            if !entries.is_empty() {
                health.detail = format!(
                    "partial: {} boot record(s) from fallback while last -x timed out ({})",
                    entries.len(),
                    health.detail
                );
            }
            return (health, entries);
        }
    }

    if !entries.is_empty() {
        return (
            CollectorHealth::ok(
                format!(
                    "merged {} boot record(s) (unclean_shutdowns={unclean_count})",
                    entries.len()
                ),
                elapsed_ms(started),
                entries.len() as u64,
            ),
            entries,
        );
    }

    if let Some(err) = last_x_err {
        if matches!(
            err,
            IsolatedExecError::TimeoutIsolated(_)
                | IsolatedExecError::Os(OsError::PermissionDenied(_) | OsError::Timeout(_))
        ) {
            return (
                isolated_error_to_collector_health(&err, elapsed_ms(started)).0,
                Vec::new(),
            );
        }
    }

    (
        CollectorHealth::with_metrics(
            CollectorHealthStatus::NotSupported,
            "no boot history available from journald, wtmp, or last -x",
            elapsed_ms(started),
            0,
        ),
        Vec::new(),
    )
}

// ---------------------------------------------------------------------------
// Cross-source dedup domain normalization & historical log match adaptation
// ---------------------------------------------------------------------------

/// Canonicalize `dedup_domain` strings across `journald_history`, `syslog_rotated`,
/// `rasdaemon_db`, and `mcelog` so identical faults in the same 1-minute UTC bucket hash to the
/// exact same fingerprint and merge cleanly into one [`DiagnosticFault`].
pub(crate) fn normalize_cross_source_dedup_domain(raw: &str) -> String {
    let lower = sanitize_and_truncate_utf8(raw, 256).to_ascii_lowercase();

    // 1. MCE normalization:
    //    - `mce:bank4:addr1234abcd` (syslog_hist) & `mce:bank4:addr0x1234abcd` (rasdaemon) ->
    //      `mce:bank4:addr0x1234abcd` (leading zeroes stripped)
    //    - `mce:bank4:status0x...` / `mce:bank4:rowid...` -> `mce:bank4`
    if let Some(rest) = lower.strip_prefix("mce:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if let Some(&first) = parts.first() {
            if first.starts_with("bank") {
                if let Some(&second) = parts.get(1) {
                    if let Some(addr_raw) = second.strip_prefix("addr") {
                        let hex = addr_raw.strip_prefix("0x").unwrap_or(addr_raw);
                        let trimmed = hex.trim_start_matches('0');
                        let norm_hex = if trimmed.is_empty() { "0" } else { trimmed };
                        return format!("mce:{first}:addr0x{norm_hex}");
                    }
                    if second.starts_with("status") || second.starts_with("rowid") {
                        return format!("mce:{first}");
                    }
                }
                return format!("mce:{first}");
            }
            if let Some(addr_raw) = first.strip_prefix("addr") {
                let hex = addr_raw.strip_prefix("0x").unwrap_or(addr_raw);
                let trimmed = hex.trim_start_matches('0');
                let norm_hex = if trimmed.is_empty() { "0" } else { trimmed };
                return format!("mce:addr0x{norm_hex}");
            }
        }
        return lower;
    }

    // 2. EDAC normalization:
    //    `edac:ue:mc0:dimm_a1` (rasdaemon) & `edac:ue:mc0` (syslog_hist) -> `edac:ue:mc0`
    if let Some(rest) = lower.strip_prefix("edac:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() >= 3 && matches!(parts[0], "ce" | "ue") && parts[1].starts_with("mc") {
            return format!("edac:{}:{}", parts[0], parts[1]);
        }
        return lower;
    }

    // 3. Hardware memory failure / HWPoison alignment:
    //    `memory_failure:pfn_...` (rasdaemon) & `edac:ue:hwpoison` (syslog_hist)
    if lower.starts_with("memory_failure:") {
        return "edac:ue:hwpoison".to_string();
    }

    // 4. PCIe AER BDF alignment:
    //    `pcie_aer:<sev>:<bdf>` -> normalize BDF via `normalize_pci_bdf`.
    if let Some(rest) = lower.strip_prefix("pcie_aer:") {
        if let Some((sev, bdf)) = rest.split_once(':') {
            return format!("pcie_aer:{sev}:{}", normalize_pci_bdf(bdf));
        }
    }

    // 5. Disk error alignment:
    //    `disk_error:<dev>:<err>` (rasdaemon) & `storage:io:<dev>` (syslog_hist) -> `storage:io:<dev>`
    if let Some(rest) = lower.strip_prefix("disk_error:") {
        if let Some((dev, _)) = rest.split_once(':') {
            if !dev.is_empty() {
                return format!("storage:io:{dev}");
            }
        }
    }

    lower
}

fn historical_log_match_to_signal(
    m: HistoricalLogMatch,
    scope: DiagnosticScope,
    boot_id: Option<&str>,
    boot_offset: Option<i32>,
    source: &str,
    now_s: i64,
    tz: Option<&TzifData>,
) -> RawForensicSignal {
    let timestamp = m
        .timestamp
        .as_deref()
        .map(|ts| normalize_log_timestamp_with_tz(ts, now_s, tz));

    // Enrich NVIDIA Xid / fallen-off-bus lines via `correlate_nvidia_xid_line`.
    if matches!(
        m.kind,
        HistoricalLogKind::NvidiaXid | HistoricalLogKind::NvidiaFallenOffBus
    ) {
        if let Some(corr) = correlate_nvidia_xid_line(&m.line) {
            let bdf = corr
                .pci_bdf
                .as_deref()
                .map(normalize_pci_bdf)
                .unwrap_or_else(|| "unknown".to_string());
            let dedup_domain = if corr.fallen_off_bus {
                format!("nvidia:fallen_off_bus:{bdf}")
            } else if let Some(code) = corr.xid_code {
                format!("nvidia:xid:{code}:{bdf}")
            } else {
                normalize_cross_source_dedup_domain(&m.dedup_key)
            };
            return RawForensicSignal {
                category: DiagnosticCategory::HardwareError,
                severity: corr.severity,
                scope,
                boot_id: boot_id.map(str::to_string),
                boot_offset,
                source: source.to_string(),
                timestamp,
                count: 1,
                dedup_domain,
                summary: corr.summary,
                raw_excerpt: m.line,
                probable_cause: Some(corr.probable_cause),
                suggested_action: Some(corr.suggested_action),
            };
        }
    }

    // Enrich AMD amdgpu RAS / reset / ring-timeout lines via `correlate_amdgpu_ras_log_line`.
    if m.kind == HistoricalLogKind::AmdgpuRas {
        if let Some(corr) = correlate_amdgpu_ras_log_line(&m.line) {
            let bdf = corr.pci_bdf.unwrap_or_else(|| "unknown".to_string());
            let block = corr.ras_block.unwrap_or_else(|| "general".to_string());
            let category = match corr.kind {
                AmdGpuLogFaultKind::GpuReset | AmdGpuLogFaultKind::RingTimeout => {
                    DiagnosticCategory::TimeoutOrComm
                }
                AmdGpuLogFaultKind::ThermalThrottle => DiagnosticCategory::ThermalThrottle,
                AmdGpuLogFaultKind::RasUncorrectable | AmdGpuLogFaultKind::RasCorrectable => {
                    DiagnosticCategory::HardwareError
                }
            };
            let dedup_domain = format!("amdgpu:{block}:{bdf}");
            return RawForensicSignal {
                category,
                severity: corr.severity,
                scope,
                boot_id: boot_id.map(str::to_string),
                boot_offset,
                source: source.to_string(),
                timestamp,
                count: 1,
                dedup_domain,
                summary: corr.summary,
                raw_excerpt: m.line,
                probable_cause: Some(corr.probable_cause),
                suggested_action: Some(corr.suggested_action),
            };
        }
    }

    let (category, severity, summary) = classify_historical_match(m.kind, &m.line);
    let dedup_domain = normalize_cross_source_dedup_domain(&m.dedup_key);

    RawForensicSignal {
        category,
        severity,
        scope,
        boot_id: boot_id.map(str::to_string),
        boot_offset,
        source: source.to_string(),
        timestamp,
        count: 1,
        dedup_domain,
        summary,
        raw_excerpt: m.line,
        probable_cause: None,
        suggested_action: None,
    }
}

fn classify_historical_match(
    kind: HistoricalLogKind,
    line: &str,
) -> (DiagnosticCategory, DiagnosticSeverity, String) {
    let lower = line.to_ascii_lowercase();
    match kind {
        HistoricalLogKind::MceHardwareError => {
            let is_ce = lower.contains("corrected")
                && !lower.contains("uncorrected")
                && !lower.contains("uncorrectable")
                && !lower.contains("fatal");
            (
                DiagnosticCategory::HardwareError,
                if is_ce {
                    DiagnosticSeverity::Warning
                } else {
                    DiagnosticSeverity::Critical
                },
                format!(
                    "Machine Check / Hardware Error logged: {}",
                    sanitize_and_truncate_utf8(line, 160)
                ),
            )
        }
        HistoricalLogKind::EdacCe => (
            DiagnosticCategory::HardwareError,
            DiagnosticSeverity::Warning,
            format!(
                "EDAC corrected memory error: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::EdacUe => (
            DiagnosticCategory::HardwareError,
            DiagnosticSeverity::Critical,
            format!(
                "EDAC uncorrectable memory error / HWPoison: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::PcieAer => {
            let is_corr = lower.contains("corrected")
                && !lower.contains("uncorrected")
                && !lower.contains("uncorrectable")
                && !lower.contains("fatal");
            (
                DiagnosticCategory::HardwareError,
                if is_corr {
                    DiagnosticSeverity::Warning
                } else {
                    DiagnosticSeverity::Critical
                },
                format!(
                    "PCIe AER error logged: {}",
                    sanitize_and_truncate_utf8(line, 160)
                ),
            )
        }
        HistoricalLogKind::PcieLinkDown => (
            DiagnosticCategory::HardwareError,
            DiagnosticSeverity::Critical,
            format!(
                "PCIe link down / DPC containment: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::StorageIoResetOrMedia => {
            let is_timeout = lower.contains("timeout")
                || lower.contains("resetting")
                || lower.contains("aborting command");
            (
                if is_timeout {
                    DiagnosticCategory::TimeoutOrComm
                } else {
                    DiagnosticCategory::HardwareError
                },
                DiagnosticSeverity::Critical,
                format!(
                    "Storage I/O or media error: {}",
                    sanitize_and_truncate_utf8(line, 160)
                ),
            )
        }
        HistoricalLogKind::KernelPanicOrBug => (
            DiagnosticCategory::StabilityFault,
            DiagnosticSeverity::Critical,
            format!(
                "Kernel panic / BUG / Oops: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::SoftLockupOrHungTask => (
            DiagnosticCategory::StabilityFault,
            DiagnosticSeverity::Warning,
            format!(
                "Kernel lockup / hung task: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::RcuStall => (
            DiagnosticCategory::StabilityFault,
            DiagnosticSeverity::Warning,
            format!(
                "Kernel RCU stall detected: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::OomKiller => (
            DiagnosticCategory::ResourceExhaustion,
            DiagnosticSeverity::Critical,
            format!(
                "Kernel OOM-killer invoked: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::ThermalThrottle => (
            DiagnosticCategory::ThermalThrottle,
            DiagnosticSeverity::Warning,
            format!(
                "CPU thermal throttling logged: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::PowerLimit => (
            DiagnosticCategory::PowerLimit,
            DiagnosticSeverity::Warning,
            format!(
                "CPU power limit / PROCHOT logged: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::NvidiaXid => (
            DiagnosticCategory::HardwareError,
            DiagnosticSeverity::Warning,
            format!(
                "NVIDIA Xid event: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::NvidiaFallenOffBus => (
            DiagnosticCategory::HardwareError,
            DiagnosticSeverity::Critical,
            format!(
                "NVIDIA GPU fallen off the bus: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::AmdgpuRas => (
            DiagnosticCategory::HardwareError,
            DiagnosticSeverity::Warning,
            format!(
                "AMD GPU RAS / reset event: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
        HistoricalLogKind::WatchdogReset => (
            DiagnosticCategory::TimeoutOrComm,
            DiagnosticSeverity::Critical,
            format!(
                "Watchdog timeout / lockup event: {}",
                sanitize_and_truncate_utf8(line, 160)
            ),
        ),
    }
}

/// Normalize a log timestamp into canonical UTC RFC 3339 (`...Z`) when an explicit timezone
/// offset or parsed local [`TzifData`] is available.
///
/// - Timestamps already carrying an explicit timezone offset (`Z`, `+HH:MM`, `-HH:MM`, `+HHMM`,
///   `-HHMM`) are converted to UTC RFC 3339 regardless of `tz`.
/// - Bare RFC 3164 timestamps (`"Dec 22 17:40:51"`) are converted via `tz.local_to_utc_epoch(...)`
///   using the local year inferred from `now_s` (handling Dec 31 / Jan 1 rollovers). When `tz` is
///   `None`, bare RFC 3164 timestamps are returned untouched without fabricating a fake `Z` suffix
///   so `--since-utc` / `--until-utc` never mis-filters them with +8h/+9h drift.
/// - Other formats (e.g. monotonic `[12345.678]`) are returned trimmed as-is.
pub(crate) fn normalize_log_timestamp_with_tz(
    raw: &str,
    now_s: i64,
    tz: Option<&TzifData>,
) -> String {
    let trimmed = raw.trim();

    if let Ok(epoch_s) = parse_rfc3339_utc(trimmed) {
        return format_utc_iso8601(epoch_s);
    }
    if let Some(epoch_s) = parse_rfc3339_compact_offset_utc(trimmed) {
        return format_utc_iso8601(epoch_s);
    }

    if trimmed.len() == 15
        && trimmed.is_ascii()
        && trimmed.as_bytes()[3] == b' '
        && trimmed.as_bytes()[6] == b' '
        && trimmed.as_bytes()[9] == b':'
        && trimmed.as_bytes()[12] == b':'
    {
        let Some(tz_data) = tz else {
            return trimmed.to_string();
        };
        let month_opt = match &trimmed[0..3] {
            "Jan" => Some(1u32),
            "Feb" => Some(2),
            "Mar" => Some(3),
            "Apr" => Some(4),
            "May" => Some(5),
            "Jun" => Some(6),
            "Jul" => Some(7),
            "Aug" => Some(8),
            "Sep" => Some(9),
            "Oct" => Some(10),
            "Nov" => Some(11),
            "Dec" => Some(12),
            _ => None,
        };
        if let Some(month) = month_opt {
            if let (Ok(day), Ok(hh), Ok(mm), Ok(ss)) = (
                trimmed[4..6].trim().parse::<u32>(),
                trimmed[7..9].parse::<i64>(),
                trimmed[10..12].parse::<i64>(),
                trimmed[13..15].parse::<i64>(),
            ) {
                let local_now_s = now_s.saturating_add(i64::from(tz_data.utc_offset_at(now_s)));
                let now_iso = format_utc_iso8601(local_now_s);
                if let Ok(mut year) = now_iso[0..4].parse::<i64>() {
                    if let Some(candidate_s) =
                        tz_data.local_to_utc_epoch(year, month, day, hh, mm, ss)
                    {
                        // Guard year rollover (e.g. Dec 31 local log read on Jan 1 local).
                        if candidate_s > now_s.saturating_add(2 * 86_400) {
                            year -= 1;
                            if let Some(prev_s) =
                                tz_data.local_to_utc_epoch(year, month, day, hh, mm, ss)
                            {
                                return format_utc_iso8601(prev_s);
                            }
                            return trimmed.to_string();
                        }
                        return format_utc_iso8601(candidate_s);
                    }
                }
            }
        }
    }
    trimmed.to_string()
}

fn parse_rfc3339_compact_offset_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 24 || !b.is_ascii() {
        return None;
    }
    let sign_idx = b.len() - 5;
    if (b[sign_idx] != b'+' && b[sign_idx] != b'-')
        || !b[sign_idx + 1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let expanded = format!("{}:{}", &s[..sign_idx + 3], &s[sign_idx + 3..]);
    parse_rfc3339_utc(&expanded).ok()
}

/// Wrapper delegating to [`normalize_log_timestamp_with_tz`] with no local timezone (`None`),
/// so bare RFC 3164 timestamps never receive a fabricated `Z` suffix.
#[cfg(test)]
fn normalize_log_timestamp(raw: &str, now_s: i64) -> String {
    normalize_log_timestamp_with_tz(raw, now_s, None)
}

fn civil_to_epoch_s(year: i64, month: u32, day: u32, hour: i64, min: i64, sec: i64) -> Option<i64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    days.checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec.min(59))
}

fn parse_iso_utc_epoch(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    let b = trimmed.as_bytes();
    if b.len() < 19
        || !b[..19].is_ascii()
        || b[4] != b'-'
        || b[7] != b'-'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = trimmed[0..4].parse().ok()?;
    let month: u32 = trimmed[5..7].parse().ok()?;
    let day: u32 = trimmed[8..10].parse().ok()?;
    let hour: i64 = trimmed[11..13].parse().ok()?;
    let min: i64 = trimmed[14..16].parse().ok()?;
    let sec: i64 = trimmed[17..19].parse().ok()?;
    civil_to_epoch_s(year, month, day, hour, min, sec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use hwbox_os::MockClock;
    use hwbox_proto::diagnostics::{
        MAX_COLLECTOR_TIMEOUT_MS, MAX_TOTAL_TIMEOUT_MS, MIN_COLLECTOR_TIMEOUT_MS,
        MIN_TOTAL_TIMEOUT_MS,
    };
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-forensics-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    // Minimal valid SQLite 3 database generator for hermetic unit tests (zero external deps).
    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        if v <= 0x7f {
            out.push(v as u8);
            return;
        }
        let mut chunks = [0u8; 9];
        let mut n = 0usize;
        while v > 0 {
            chunks[n] = (v & 0x7f) as u8;
            v >>= 7;
            n += 1;
        }
        for i in (0..n).rev() {
            let mut b = chunks[i];
            if i > 0 {
                b |= 0x80;
            }
            out.push(b);
        }
    }

    enum TestCol<'a> {
        Null,
        Int(i64),
        Text(&'a str),
    }

    fn build_sqlite_record(cols: &[TestCol<'_>]) -> Vec<u8> {
        let mut header_body = Vec::new();
        let mut payload_body = Vec::new();
        for c in cols {
            match c {
                TestCol::Null => encode_varint(0, &mut header_body),
                TestCol::Int(v) => {
                    if *v == 0 {
                        encode_varint(8, &mut header_body);
                    } else if *v == 1 {
                        encode_varint(9, &mut header_body);
                    } else if let Ok(v8) = i8::try_from(*v) {
                        encode_varint(1, &mut header_body);
                        payload_body.push(v8 as u8);
                    } else if let Ok(v32) = i32::try_from(*v) {
                        encode_varint(4, &mut header_body);
                        payload_body.extend_from_slice(&v32.to_be_bytes());
                    } else {
                        encode_varint(6, &mut header_body);
                        payload_body.extend_from_slice(&v.to_be_bytes());
                    }
                }
                TestCol::Text(s) => {
                    let b = s.as_bytes();
                    encode_varint((b.len() as u64) * 2 + 13, &mut header_body);
                    payload_body.extend_from_slice(b);
                }
            }
        }
        let mut hdr_len_varint = Vec::new();
        let mut total_hdr_len = header_body.len() + 1;
        loop {
            hdr_len_varint.clear();
            encode_varint(total_hdr_len as u64, &mut hdr_len_varint);
            if hdr_len_varint.len() + header_body.len() == total_hdr_len {
                break;
            }
            total_hdr_len = hdr_len_varint.len() + header_body.len();
        }
        let mut out = hdr_len_varint;
        out.extend_from_slice(&header_body);
        out.extend_from_slice(&payload_body);
        out
    }

    fn build_leaf_page(page_size: usize, is_page_one: bool, rows: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        let hdr_off = if is_page_one { 100 } else { 0 };
        if is_page_one {
            page[0..16].copy_from_slice(b"SQLite format 3\0");
            page[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
            page[18] = 1;
            page[19] = 1;
            page[21] = 64;
            page[22] = 32;
            page[23] = 32;
            page[28..32].copy_from_slice(&2u32.to_be_bytes());
            page[44..48].copy_from_slice(&4u32.to_be_bytes());
            page[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
        }

        let mut cell_ptrs = Vec::with_capacity(rows.len());
        let mut content_end = page_size;
        for (rowid, rec) in rows {
            let mut cell = Vec::new();
            encode_varint(rec.len() as u64, &mut cell);
            encode_varint(*rowid, &mut cell);
            cell.extend_from_slice(rec);
            content_end -= cell.len();
            page[content_end..content_end + cell.len()].copy_from_slice(&cell);
            cell_ptrs.push(content_end as u16);
        }

        page[hdr_off] = 0x0d; // leaf table B-tree page
        page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(rows.len() as u16).to_be_bytes());
        page[hdr_off + 5..hdr_off + 7].copy_from_slice(&(content_end as u16).to_be_bytes());
        let ptr_start = hdr_off + 8;
        for (idx, ptr) in cell_ptrs.iter().enumerate() {
            let off = ptr_start + idx * 2;
            page[off..off + 2].copy_from_slice(&ptr.to_be_bytes());
        }
        page
    }

    fn build_synthetic_rasdaemon_mce_db(timestamp: &str, bank: i64, addr: i64) -> Vec<u8> {
        let page_size = 4096usize;
        let ddl = "CREATE TABLE mce_record (id INTEGER PRIMARY KEY, timestamp TEXT, bank INTEGER, status INTEGER, addr INTEGER, error_msg TEXT)";
        let schema_rec = build_sqlite_record(&[
            TestCol::Text("table"),
            TestCol::Text("mce_record"),
            TestCol::Text("mce_record"),
            TestCol::Int(2),
            TestCol::Text(ddl),
        ]);
        let page1 = build_leaf_page(page_size, true, &[(1, schema_rec)]);

        let row_rec = build_sqlite_record(&[
            TestCol::Null,
            TestCol::Text(timestamp),
            TestCol::Int(bank),
            TestCol::Int(0xbe00_0000_0080_0400_u64 as i64),
            TestCol::Int(addr),
            TestCol::Text("Uncorrected memory controller MCE"),
        ]);
        let page2 = build_leaf_page(page_size, false, &[(1, row_rec)]);

        let mut db = page1;
        db.extend_from_slice(&page2);
        db
    }

    #[test]
    fn parse_timeout_ms_parses_seconds_suffixes_and_rejects_invalid_values() {
        // Bare integers MUST parse as seconds
        assert_eq!(
            parse_timeout_ms(
                "5",
                MIN_COLLECTOR_TIMEOUT_MS,
                MAX_COLLECTOR_TIMEOUT_MS,
                "--collector-timeout"
            ),
            Ok(5_000)
        );
        assert_eq!(
            parse_timeout_ms(
                "20",
                MIN_TOTAL_TIMEOUT_MS,
                MAX_TOTAL_TIMEOUT_MS,
                "--total-timeout"
            ),
            Ok(20_000)
        );

        // Explicit s / ms suffixes
        assert_eq!(
            parse_timeout_ms("5s", 500, 60_000, "--collector-timeout"),
            Ok(5_000)
        );
        assert_eq!(
            parse_timeout_ms("5000ms", 500, 60_000, "--collector-timeout"),
            Ok(5_000)
        );
        assert_eq!(
            parse_timeout_ms("750MS", 500, 60_000, "--collector-timeout"),
            Ok(750)
        );

        // Invalid / zero / negative / out-of-range / overflow
        assert!(parse_timeout_ms("0", 500, 60_000, "--collector-timeout").is_err());
        assert!(parse_timeout_ms("0ms", 500, 60_000, "--collector-timeout").is_err());
        assert!(parse_timeout_ms("-5", 500, 60_000, "--collector-timeout").is_err());
        assert!(parse_timeout_ms("100ms", 500, 60_000, "--collector-timeout").is_err());
        assert!(parse_timeout_ms("120s", 500, 60_000, "--collector-timeout").is_err());
        assert!(
            parse_timeout_ms("99999999999999999999s", 500, 60_000, "--collector-timeout").is_err()
        );
        assert!(parse_timeout_ms("5m", 500, 60_000, "--collector-timeout").is_err());
        assert!(parse_timeout_ms("", 500, 60_000, "--collector-timeout").is_err());

        // Bounds helpers
        assert_eq!(parse_since_boots("5"), Ok(5));
        assert_eq!(parse_since_boots("50"), Ok(50));
        assert!(parse_since_boots("0").is_err());
        assert!(parse_since_boots("51").is_err());
        assert_eq!(parse_since_days("30"), Ok(30));
        assert_eq!(parse_since_days("365"), Ok(365));
        assert!(parse_since_days("0").is_err());
        assert!(parse_since_days("366").is_err());
    }

    #[test]
    fn run_diagnostics_verifies_resources_17_collectors_and_cross_source_dedup() {
        let root = temp_root("full-dedup");
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("hwbox_fixture/cmd")).unwrap();
        fs::create_dir_all(root.join("var/log/journal/0123456789abcdef0123456789abcdef")).unwrap();
        fs::create_dir_all(root.join("var/lib/rasdaemon")).unwrap();
        fs::create_dir_all(root.join("var/crash/192.0.2.10-2026-12-14")).unwrap();
        fs::create_dir_all(root.join("sys/block/nvme0n1")).unwrap();
        fs::create_dir_all(root.join("sys/block/sda")).unwrap();
        fs::create_dir_all(root.join("proc/driver/nvidia/gpus/0000_81_00.0")).unwrap();

        // Accurate host memory + disk + taint + boot_id
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal: 134217728 kB\nMemFree: 20971520 kB\nMemAvailable: 121241600 kB\n",
        )
        .unwrap();
        fs::write(root.join("proc/uptime"), "7200.50 14400.00\n").unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
        )
        .unwrap();
        fs::write(root.join("proc/sys/kernel/tainted"), "16\n").unwrap(); // bit 4 = M:machine_check
        fs::write(
            root.join("hwbox_fixture/statvfs.json"),
            r#"{"root":{"path":"/","total_mib":512000,"avail_mib":310200},"state":{"path":"/var/lib/hwbox","avail_mib":250000}}"#,
        )
        .unwrap();

        // Cross-source MCE at 2026-12-14T10:15:xx UTC across:
        // 1) journald_prev_boot (`boot -1`)
        // 2) rotated gzipped `/var/log/syslog.1.gz`
        // 3) `/var/lib/rasdaemon/ras-mc_event.db`
        fs::write(
            root.join("hwbox_fixture/cmd/journalctl_list_boots.txt"),
            "-1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa Mon 2026-12-14 01:00:00 UTC — Mon 2026-12-14 10:20:00 UTC\n\
              0 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb Mon 2026-12-14 10:25:00 UTC — Tue 2026-12-15 04:00:00 UTC\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/cmd/journalctl_boot_-1.txt"),
            "2026-12-14T10:15:10Z node01 kernel: mce: [Hardware Error]: CPU 0: Machine Check: 0 Bank 4: be00000000800400 ADDR 0x1234abcd\n\
             2026-12-14T10:18:00Z node01 kernel: NVRM: Xid (PCI:0000:81:00): 79, GPU has fallen off the bus.\n",
        )
        .unwrap();
        fs::write(root.join("hwbox_fixture/cmd/journalctl_boot_0.txt"), "").unwrap();

        // Gzipped rotated syslog with the EXACT same MCE event 2 seconds later!
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(
            b"2026-12-14T10:15:12Z node01 kernel: mce: [Hardware Error]: Bank 4 ADDR 0x1234abcd uncorrected error\n",
        )
        .unwrap();
        fs::write(root.join("var/log/syslog.1.gz"), gz.finish().unwrap()).unwrap();

        // Synthetic rasdaemon SQLite DB with the EXACT same MCE event in JST (+0900 = 19:15:11)!
        let ras_db = build_synthetic_rasdaemon_mce_db("2026-12-14 19:15:11 +0900", 4, 0x1234_abcd);
        fs::write(root.join("var/lib/rasdaemon/ras-mc_event.db"), ras_db).unwrap();

        // Persistent BMC SEL + NVMe SMART + SATA SMART + NVIDIA GPU + kdump vmcore-dmesg
        fs::write(
            root.join("hwbox_fixture/cmd/ipmitool_sel_elist.txt"),
            " 1 | 12/14/2026 | 09:00:00 | Memory #0x51 | Uncorrectable ECC DIMM_A1 | Asserted\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/cmd/nvme_smart_log_nvme0n1.txt"),
            "critical_warning : 0x04\nmedia_errors : 5\nunsafe_shutdowns : 25\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/cmd/smartctl_sda.txt"),
            "SMART overall-health self-assessment test result: PASSED\n  5 Reallocated_Sector_Ct 0x0033 100 100 010 Pre-fail Always - 4\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/cmd/nvidia_smi_health.txt"),
            "0, 00000000:81:00.0, NVIDIA H100, 48, 0, 3, 1, 0\n",
        )
        .unwrap();
        fs::write(
            root.join("var/crash/192.0.2.10-2026-12-14/vmcore-dmesg.txt"),
            "[  100.000000] Kernel panic - not syncing: Fatal machine check\n",
        )
        .unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let clock = MockClock::from_secs(1_797_307_200, 0); // 2026-12-15T04:00:00Z
        let opts = DiagnosticsOptions {
            history_included: true,
            ..DiagnosticsOptions::default()
        };

        let summary = run_diagnostics_with_clock(
            &sysfs,
            Some(&root),
            Some(Path::new("/var/lib/hwbox")),
            &clock,
            &opts,
        );

        // Accurate non-zero host resources
        assert_eq!(summary.host_resources.total_mem_mib, 131_072);
        assert_eq!(summary.host_resources.avail_mem_mib, 118_400);
        assert!(summary.host_resources.avail_mem_mib > 0);
        assert_eq!(summary.host_resources.total_disk_mib, 512_000);
        assert_eq!(summary.host_resources.avail_disk_mib, 310_200);
        assert!(summary.host_resources.avail_disk_mib > 0);
        assert_eq!(
            summary.host_resources.kernel_taint_flags,
            vec!["M:machine_check"]
        );

        // Exact 17 canonical collector keys
        let expected_keys = [
            "acpi_bert",
            "amd_gpu",
            "bmc_sel",
            "boot_history",
            "edac_sysfs",
            "host_disk",
            "host_memory",
            "journald_history",
            "kdump",
            "kernel_taint",
            "mcelog",
            "nvidia_gpu",
            "pcie_aer_sysfs",
            "pstore",
            "rasdaemon_db",
            "storage_smart",
            "syslog_rotated",
            "thermal_sysfs",
        ];
        assert_eq!(summary.collectors.len(), 18);
        for key in expected_keys {
            assert!(
                summary.collectors.contains_key(key),
                "missing collector key: {key}"
            );
        }
        assert!(!summary.partial_degraded);

        // Cross-source MCE dedup: journald_prev_boot + syslog_rotated + rasdaemon_db -> ONE fault!
        let mce_faults: Vec<_> = summary
            .fault_timeline
            .iter()
            .filter(|f| {
                f.source == "rasdaemon_db"
                    || f.corroborating_sources.iter().any(|s| s == "rasdaemon_db")
            })
            .collect();
        assert_eq!(
            mce_faults.len(),
            1,
            "expected exactly 1 merged MCE fault, got: {mce_faults:?}"
        );
        let mce = mce_faults[0];
        assert_eq!(mce.source, "rasdaemon_db");
        assert!(mce
            .corroborating_sources
            .contains(&"journald_prev_boot".to_string()));
        assert!(mce
            .corroborating_sources
            .contains(&"syslog_rotated".to_string()));
        assert_eq!(mce.count, 1, "cross-source dedup must not inflate count 3x");
        assert_eq!(mce.severity, DiagnosticSeverity::Critical);
        assert_eq!(mce.scope, DiagnosticScope::PreviousBoot);

        // FirmwarePersistent faults must have boot_id == None and boot_offset == None
        let bmc_fault = summary
            .fault_timeline
            .iter()
            .find(|f| f.source == "bmc_sel")
            .expect("bmc_sel fault");
        assert_eq!(bmc_fault.scope, DiagnosticScope::FirmwarePersistent);
        assert_eq!(bmc_fault.boot_id, None);
        assert_eq!(bmc_fault.boot_offset, None);

        // Correlated Xid 79 fault enriched with PCI BDF
        let xid_fault = summary
            .fault_timeline
            .iter()
            .find(|f| f.summary.contains("Xid 79"))
            .expect("enriched Xid 79 fault");
        assert!(xid_fault.summary.contains("0000:81:00.0"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn run_diagnostics_records_partial_degradation_and_budget_exhaustion_without_failing() {
        let root = temp_root("degraded");
        fs::create_dir_all(root.join("hwbox_fixture/cmd")).unwrap();
        fs::create_dir_all(root.join("proc")).unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal: 16777216 kB\nMemAvailable: 12582912 kB\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/statvfs.json"),
            r#"{"root":{"path":"/","total_mib":100000,"avail_mib":50000}}"#,
        )
        .unwrap();
        // Simulated timeout on journald + permission_denied on ipmitool
        fs::write(
            root.join("hwbox_fixture/cmd/journalctl_list_boots.json"),
            r#"{"status":"timeout"}"#,
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/cmd/ipmitool_sel_elist.json"),
            r#"{"status":"permission_denied","detail":"EACCES /dev/ipmi0"}"#,
        )
        .unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let opts = DiagnosticsOptions {
            history_included: true,
            ..DiagnosticsOptions::default()
        };
        let summary = run_diagnostics(&sysfs, Some(&root), None, &opts);

        assert!(summary.partial_degraded);
        assert_eq!(
            summary.collectors["journald_history"].status,
            CollectorHealthStatus::Timeout
        );
        assert_eq!(
            summary.collectors["bmc_sel"].status,
            CollectorHealthStatus::PermissionDenied
        );
        assert_eq!(
            summary.collectors["nvidia_gpu"].status,
            CollectorHealthStatus::NotSupported
        );
        assert_eq!(
            summary.collectors["rasdaemon_db"].status,
            CollectorHealthStatus::NotSupported
        );
        assert_eq!(summary.collectors.len(), 18);

        // Exhausted total timeout budget skips all collectors cleanly as Timeout
        let exhausted_opts = DiagnosticsOptions {
            history_included: true,
            total_timeout_ms: 0,
            ..DiagnosticsOptions::default()
        };
        let skipped = run_diagnostics(&sysfs, Some(&root), None, &exhausted_opts);
        assert!(skipped.partial_degraded);
        assert_eq!(skipped.collectors.len(), 18);
        for (name, h) in &skipped.collectors {
            assert_eq!(
                h.status,
                CollectorHealthStatus::Timeout,
                "collector {name} should be marked Timeout when budget exhausted"
            );
            assert_eq!(h.detail, "skipped: total timeout budget exhausted");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn run_diagnostics_covers_edac_hest_aer_thermal_pstore_and_wtmp_unclean_reboot() {
        let root = temp_root("sysfs-pstore-wtmp");
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("hwbox_fixture/cmd")).unwrap();
        fs::create_dir_all(root.join("sys/firmware/acpi/tables")).unwrap();
        fs::create_dir_all(root.join("sys/bus/pci/devices/0000_81_00.0")).unwrap();
        fs::create_dir_all(root.join("sys/devices/system/cpu/cpu0/thermal_throttle")).unwrap();
        fs::create_dir_all(root.join("sys/fs/pstore")).unwrap();
        fs::create_dir_all(root.join("var/lib/systemd/pstore/2026-12-10")).unwrap();

        fs::write(
            root.join("proc/meminfo"),
            "MemTotal: 67108864 kB\nMemFree: 10485760 kB\nBuffers: 2097152 kB\nCached: 31457280 kB\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/statvfs.json"),
            r#"{"root":{"path":"/","total_mib":100000,"avail_mib":75000}}"#,
        )
        .unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "cccccccccccccccccccccccccccccccc\n",
        )
        .unwrap();
        // ACPI HEST present while /sys/devices/system/edac/mc is absent => edac_sysfs Disabled
        fs::write(root.join("sys/firmware/acpi/tables/HEST"), b"HEST").unwrap();
        // PCIe AER non-zero nonfatal counter
        fs::write(
            root.join("sys/bus/pci/devices/0000_81_00.0/aer_dev_nonfatal"),
            "CompTime 2\nTOTAL_ERR_NONFATAL 2\n",
        )
        .unwrap();
        // Thermal throttle & power limit sysfs counters
        fs::write(
            root.join("sys/devices/system/cpu/cpu0/thermal_throttle/package_throttle_count"),
            "5\n",
        )
        .unwrap();
        fs::write(
            root.join("sys/devices/system/cpu/cpu0/thermal_throttle/package_power_limit_count"),
            "3\n",
        )
        .unwrap();
        // Live pstore (PreviousBoot) + archived systemd pstore (PreInstallHistory)
        fs::write(
            root.join("sys/fs/pstore/dmesg-efi-1"),
            "Kernel panic - not syncing: Attempted to kill init!\n",
        )
        .unwrap();
        fs::write(
            root.join("var/lib/systemd/pstore/2026-12-10/dmesg-efi-old"),
            "2026-12-10T01:02:03Z node01 kernel: Out of memory: Killed process 4242 (stress)\n",
        )
        .unwrap();
        // Unclean reboot in last -x (two consecutive reboots with no intervening shutdown)
        fs::write(
            root.join("hwbox_fixture/cmd/last_x.txt"),
            "reboot   system boot  6.8.0  Tue Dec 15 03:00:00 2026   still running\n\
             reboot   system boot  6.8.0  Mon Dec 14 12:00:00 2026 - Tue Dec 15 03:00:00 2026\n",
        )
        .unwrap();

        let sysfs = RealSysfs::with_root(&root);
        let opts = DiagnosticsOptions {
            history_included: true,
            ..DiagnosticsOptions::default()
        };
        let summary = run_diagnostics(&sysfs, Some(&root), None, &opts);

        assert_eq!(summary.host_resources.mem_source, "proc_meminfo_fallback");
        assert_eq!(summary.host_resources.avail_mem_mib, 43_008);
        assert_eq!(
            summary.collectors["edac_sysfs"].status,
            CollectorHealthStatus::Disabled
        );
        assert_eq!(
            summary.collectors["pcie_aer_sysfs"].status,
            CollectorHealthStatus::Ok
        );
        assert_eq!(
            summary.collectors["thermal_sysfs"].status,
            CollectorHealthStatus::Ok
        );
        assert_eq!(
            summary.collectors["pstore"].status,
            CollectorHealthStatus::Ok
        );
        assert_eq!(
            summary.collectors["boot_history"].status,
            CollectorHealthStatus::Ok
        );
        assert!(!summary.partial_degraded);

        assert!(summary
            .fault_timeline
            .iter()
            .any(|f| f.category == DiagnosticCategory::ThermalThrottle));
        assert!(summary
            .fault_timeline
            .iter()
            .any(|f| f.category == DiagnosticCategory::PowerLimit));
        assert!(summary
            .fault_timeline
            .iter()
            .any(|f| f.category == DiagnosticCategory::ResourceExhaustion && f.source == "pstore"));
        assert!(
            summary
                .fault_timeline
                .iter()
                .any(|f| f.source == "wtmp_reboot"
                    && f.category == DiagnosticCategory::StabilityFault)
        );
        assert!(summary
            .boot_history
            .iter()
            .any(|b| b.boot_offset == -1 && b.clean_shutdown == Some(false)));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hest_marks_pcie_aer_disabled_and_non_ascii_inputs_never_panic() {
        let root = temp_root("hest-aer-utf8");
        fs::create_dir_all(root.join("proc")).unwrap();
        fs::create_dir_all(root.join("hwbox_fixture/cmd")).unwrap();
        fs::create_dir_all(root.join("sys/firmware/acpi/tables")).unwrap();
        fs::create_dir_all(root.join("sys/block/sda")).unwrap();
        fs::create_dir_all(root.join("var/log")).unwrap();

        fs::write(
            root.join("proc/meminfo"),
            "MemTotal: 16777216 kB\nMemAvailable: 12582912 kB\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/statvfs.json"),
            r#"{"root":{"path":"/","total_mib":100000,"avail_mib":50000}}"#,
        )
        .unwrap();
        fs::write(root.join("sys/firmware/acpi/tables/HEST"), b"HEST").unwrap();
        fs::write(
            root.join("var/log/messages"),
            b"a\xff\xff\xff\xff\xff\xff\xff\n2026-12-14T12:34:\xe3\x81\x82Z host kernel: mce\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/cmd/journalctl_list_boots.txt"),
            "-1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \u{6708}\u{6708}\u{6708}\u{6708}\u{6708}\u{6708}\u{6708} 2026-12-14 01:00:00 UTC\n",
        )
        .unwrap();
        fs::write(
            root.join("hwbox_fixture/cmd/smartctl_sda.txt"),
            "Error counter log:\na\u{3042}\u{3044}\u{3046}\n",
        )
        .unwrap();

        assert_eq!(parse_iso_utc_epoch("2026-12-14 12:34:\u{3042}"), None);
        assert_eq!(
            normalize_log_timestamp("Dec \u{3042}\u{3044} 12:34:56", 1_797_307_200),
            "Dec \u{3042}\u{3044} 12:34:56"
        );
        assert_eq!(
            hwbox_decode::forensic_timeline::source_authority_rank("journald_current_boot"),
            40
        );

        let sysfs = RealSysfs::with_root(&root);
        let opts = DiagnosticsOptions {
            history_included: true,
            ..DiagnosticsOptions::default()
        };
        let summary = run_diagnostics(&sysfs, Some(&root), None, &opts);
        assert_eq!(
            summary.collectors["edac_sysfs"].status,
            CollectorHealthStatus::Disabled
        );
        assert_eq!(
            summary.collectors["pcie_aer_sysfs"].status,
            CollectorHealthStatus::Disabled
        );
        assert!(!summary.partial_degraded);

        let _ = fs::remove_dir_all(&root);
    }

    fn build_fixed_tzif_v2(utoff_s: i32, abbrev: &[u8], posix_footer: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for (ver, _) in [(b'2', 4usize), (b'2', 8usize)] {
            out.extend_from_slice(b"TZif");
            out.push(ver);
            out.extend_from_slice(&[0u8; 15]);
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(&(abbrev.len() as u32).to_be_bytes());
            out.extend_from_slice(&utoff_s.to_be_bytes());
            out.push(0);
            out.push(0);
            out.extend_from_slice(abbrev);
        }
        out.push(b'\n');
        out.extend_from_slice(posix_footer.as_bytes());
        out.push(b'\n');
        out
    }

    #[test]
    fn normalize_log_timestamp_with_tz_converts_rfc3164_or_preserves_bare_without_fake_z() {
        let cst_bytes = build_fixed_tzif_v2(8 * 3_600, b"CST\0", "CST-8");
        let cst = TzifData::parse(&cst_bytes).expect("parse CST-8");
        let now_s = 1_797_940_800i64; // 2026-12-22T12:00:00Z

        // With CST-8 TZif: 17:40:51 CST -> 09:40:51Z
        assert_eq!(
            normalize_log_timestamp_with_tz("Dec 22 17:40:51", now_s, Some(&cst)),
            "2026-12-22T09:40:51Z"
        );
        // Without TZif: bare RFC 3164 stays bare (no fabricated Z!)
        assert_eq!(
            normalize_log_timestamp_with_tz("Dec 22 17:40:51", now_s, None),
            "Dec 22 17:40:51"
        );
        assert_eq!(
            normalize_log_timestamp("Dec 22 17:40:51", now_s),
            "Dec 22 17:40:51"
        );
        // Explicit offset timestamps convert to UTC even without local TZif
        assert_eq!(
            normalize_log_timestamp_with_tz("2026-12-22T17:40:51+08:00", now_s, None),
            "2026-12-22T09:40:51Z"
        );
        assert_eq!(
            normalize_log_timestamp_with_tz("2026-12-22T17:40:51+0800", now_s, None),
            "2026-12-22T09:40:51Z"
        );
        // Year rollover using local date: 2026-12-31T20:00:00Z is 2027-01-01 04:00:00 CST
        let ny_now_s = 1_798_747_200i64;
        assert_eq!(
            normalize_log_timestamp_with_tz("Jan 01 03:00:00", ny_now_s, Some(&cst)),
            "2026-12-31T19:00:00Z"
        );
        assert_eq!(
            normalize_log_timestamp_with_tz("Dec 31 23:00:00", ny_now_s, Some(&cst)),
            "2026-12-31T15:00:00Z"
        );
        // Monotonic dmesg prefix untouched
        assert_eq!(
            normalize_log_timestamp_with_tz("[12345.678]", now_s, Some(&cst)),
            "[12345.678]"
        );
    }

    #[test]
    fn syslog_rotated_uses_localtime_tzif_and_avoids_fake_z_when_absent() {
        let root = temp_root("syslog-tzif");
        fs::create_dir_all(root.join("var/log")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("var/log/messages"),
            b"Dec 22 17:40:51 node-a kernel: Out of memory: Killed process 42 (app)\n\
              Dec 22 17:40:52 node-a kernel: sp5100_tco: SP5100/SB800 TCO WatchDog Timer Driver\n\
              Dec 22 17:40:53 node-a kernel: sd 13:0:0:0: Power-on or device reset occurred\n",
        )
        .unwrap();

        let clock = MockClock::from_secs(1_797_940_800, 0); // 2026-12-22T12:00:00Z
        let sysfs = RealSysfs::with_root(&root);
        let opts = DiagnosticsOptions {
            history_included: true,
            ..DiagnosticsOptions::default()
        };

        // 1. Without etc/localtime: bare RFC 3164 has no fake Z, and benign lines are ignored.
        let no_tz = run_diagnostics_with_clock(&sysfs, Some(&root), None, &clock, &opts);
        assert_eq!(no_tz.fault_timeline.len(), 1);
        assert_eq!(
            no_tz.fault_timeline[0].first_seen_at.as_deref(),
            Some("Dec 22 17:40:51")
        );

        // Active UTC time window must NOT match un-zoned PreInstallHistory under fake +8h drift.
        let windowed_no_tz = run_diagnostics_with_clock(
            &sysfs,
            Some(&root),
            None,
            &clock,
            &DiagnosticsOptions {
                history_included: true,
                since_utc_s: Some(1_797_932_400), // 2026-12-22T09:40:00Z
                until_utc_s: Some(1_797_932_520), // 2026-12-22T09:42:00Z
                ..DiagnosticsOptions::default()
            },
        );
        assert!(windowed_no_tz.fault_timeline.is_empty());

        // 2. With CST-8 etc/localtime: timestamp converts to 2026-12-22T09:40:51Z and matches UTC window.
        let cst_bytes = build_fixed_tzif_v2(8 * 3_600, b"CST\0", "CST-8");
        fs::write(root.join("etc/localtime"), &cst_bytes).unwrap();

        let with_tz = run_diagnostics_with_clock(
            &sysfs,
            Some(&root),
            None,
            &clock,
            &DiagnosticsOptions {
                history_included: true,
                since_utc_s: Some(1_797_932_400), // 2026-12-22T09:40:00Z
                until_utc_s: Some(1_797_932_520), // 2026-12-22T09:42:00Z
                ..DiagnosticsOptions::default()
            },
        );
        assert_eq!(with_tz.fault_timeline.len(), 1);
        assert_eq!(
            with_tz.fault_timeline[0].first_seen_at.as_deref(),
            Some("2026-12-22T09:40:51Z")
        );

        let _ = fs::remove_dir_all(&root);
    }
}

//! `hwbox doctor` subcommand: readiness checks, remediation hints, and optional `--test-providers`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hwbox_os::chipset_reset::{detect_lockdown_mode, is_lockdown_enforced};
use hwbox_os::fs_atomic::verify_trusted_executable;
use hwbox_os::pstore_kdump::{probe_kdump_dir, probe_rasdaemon_status, probe_watchdog_bootstatus};
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{
    count_sysfs_pcie_aer_devices, has_acpi_hest, probe_kernel_cmdline, Clock, SysfsAccess,
    SystemClock,
};
use hwbox_proto::ingest::{
    IngestFrameV1, THROTTLE_FAN_FAULT, THROTTLE_POWER_LIMIT, THROTTLE_PROCHOT,
    THROTTLE_PSU_REDUNDANCY_LOST, THROTTLE_THERMAL, THROTTLE_VRM_ALERT,
};
use hwbox_proto::report::ProviderOcMetadata;
use hwbox_proto::udp::sanitize_remote_hostname;
use serde::{Deserialize, Serialize};

use crate::config::{
    discover_all_dropin_providers, load_psk_file, DiscoveredDropin, HwboxConfig,
    DEFAULT_DROPIN_TIMEOUT_MS, MAX_REMOTE_UDP_TARGETS,
};
use crate::telemetry::dropin_exec::{
    apply_json_map_to_frame, execute_dropin, extract_provider_oc_metadata,
    run_baseline_command_checked, DropinExecError,
};
use crate::telemetry::{ProviderStatusInfo, TelemetryManager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub hint: Option<String>,
}

/// Concise extracted physical metrics summary returned by `hwbox doctor --test-providers`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderMetricsSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkg_power_w: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dram_power_w: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psu_input_w: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ppt_limit_w: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_temp_max_c: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tjmax_c: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dimm_temp_max_c: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrm_temp_max_c: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_mhz_avg: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_mhz_max: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncore_mhz: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_mts: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vcore_mv: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_busy_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub throttle_flags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psu_redundancy_lost: Option<bool>,
}

/// Live probe diagnostic for a single discovered `providers.d/*.toml` file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderTestResult {
    pub path: String,
    pub filename: String,
    pub name: String,
    pub priority: Option<i32>,
    pub enabled: bool,
    pub security_ok: bool,
    pub security_detail: String,
    pub status: String,
    pub elapsed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headroom_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cadence_note: Option<String>,
    pub fields_populated: usize,
    pub metrics_summary: Option<ProviderMetricsSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oc_meta: Option<ProviderOcMetadata>,
    pub baseline_status: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub sysfs_root: String,
    pub state_dir: String,
    pub checks: Vec<DoctorCheck>,
    pub providers: Vec<ProviderStatusInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_tests: Option<Vec<ProviderTestResult>>,
}

pub fn run(args: &[String]) -> i32 {
    let mut config_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut as_json = false;
    let mut test_providers = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!(
                "Usage: hwbox doctor [--config PATH] [--json] [--state-dir DIR] [--test-providers]"
            );
            return 0;
        }
        if arg == "--json" {
            as_json = true;
        } else if arg == "--test-providers" {
            test_providers = true;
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
            eprintln!("error: unknown argument '{arg}' for doctor");
            return 1;
        }
        i += 1;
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
    let report = if test_providers {
        run_doctor_with_options(&cfg, &sysfs, true, &SystemClock)
    } else {
        run_doctor(&cfg, &sysfs)
    };

    if as_json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("error: failed to serialize doctor report: {e}");
                return 1;
            }
        }
    } else {
        print_human_report(&report);
    }
    0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PskReadPolicy {
    ReadContents,
    MetadataOnlyBundle,
    MetadataOnlyCheck,
}

/// Fast, zero-subprocess read-only readiness check (`test_providers = false`).
pub fn run_doctor(cfg: &HwboxConfig, sysfs: &RealSysfs) -> DoctorReport {
    run_doctor_internal(cfg, sysfs, false, &SystemClock, PskReadPolicy::ReadContents)
}

/// Fast, zero-subprocess read-only readiness check for `hwbox bundle` that NEVER opens or
/// reads `remote_udp.psk_file` contents (inspects `symlink_metadata` only).
pub fn run_doctor_no_secret_read(cfg: &HwboxConfig, sysfs: &RealSysfs) -> DoctorReport {
    run_doctor_internal(
        cfg,
        sysfs,
        false,
        &SystemClock,
        PskReadPolicy::MetadataOnlyBundle,
    )
}

/// Full readiness check with optional live drop-in provider verification (`test_providers`).
///
/// When `test_providers` is `false`, NO external drop-in command or `baseline_command` is
/// spawned and `DoctorReport::provider_tests` remains `None` (omitted from JSON).
pub fn run_doctor_with_options(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    test_providers: bool,
    clock: &dyn Clock,
) -> DoctorReport {
    run_doctor_internal(
        cfg,
        sysfs,
        test_providers,
        clock,
        PskReadPolicy::ReadContents,
    )
}

/// Full readiness check with optional live drop-in provider verification that NEVER opens
/// or reads `remote_udp.psk_file` contents (inspects `symlink_metadata` only).
pub fn run_doctor_no_secret_read_with_options(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    test_providers: bool,
    clock: &dyn Clock,
) -> DoctorReport {
    run_doctor_internal(
        cfg,
        sysfs,
        test_providers,
        clock,
        PskReadPolicy::MetadataOnlyCheck,
    )
}

fn run_doctor_internal(
    cfg: &HwboxConfig,
    sysfs: &RealSysfs,
    test_providers: bool,
    clock: &dyn Clock,
    psk_policy: PskReadPolicy,
) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. IPMI (/dev/ipmi0 or fixture)
    let has_ipmi_dev = sysfs.exists("dev/ipmi0")
        || (!sysfs.is_custom_root() && std::path::Path::new("/dev/ipmi0").exists());
    let has_ipmi_fixture = sysfs.is_custom_root() && sysfs.exists("hwbox_fixture/ipmi");
    if has_ipmi_dev {
        checks.push(DoctorCheck {
            name: "ipmi".to_string(),
            status: "ok".to_string(),
            detail: "/dev/ipmi0 present".to_string(),
            hint: None,
        });
    } else if has_ipmi_fixture {
        checks.push(DoctorCheck {
            name: "ipmi".to_string(),
            status: "ok".to_string(),
            detail: "hermetic IPMI fixture directory present".to_string(),
            hint: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "ipmi".to_string(),
            status: "warn".to_string(),
            detail: "/dev/ipmi0 not found".to_string(),
            hint: Some(
                "Load ipmi_si and ipmi_devintf kernel modules if this host has a BMC".to_string(),
            ),
        });
    }

    // 2. ACPI BERT & data/BERT
    let has_bert = sysfs.exists("sys/firmware/acpi/tables/BERT");
    let has_bert_data = sysfs.exists("sys/firmware/acpi/tables/data/BERT");
    if has_bert && has_bert_data {
        checks.push(DoctorCheck {
            name: "acpi_bert".to_string(),
            status: "ok".to_string(),
            detail: "ACPI BERT table (/sys/firmware/acpi/tables/BERT) and /sys/firmware/acpi/tables/data/BERT available".to_string(),
            hint: None,
        });
    } else if has_bert {
        checks.push(DoctorCheck {
            name: "acpi_bert".to_string(),
            status: "warn".to_string(),
            detail:
                "ACPI BERT table (/sys/firmware/acpi/tables/BERT) present but /sys/firmware/acpi/tables/data/BERT missing (bert_data_unavailable_old_kernel)"
                    .to_string(),
            hint: Some(
                "Upgrade to Linux >= 5.10 with CONFIG_ACPI_APEI_BERT to expose /sys/firmware/acpi/tables/data/BERT"
                    .to_string(),
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "acpi_bert".to_string(),
            status: "info".to_string(),
            detail:
                "no /sys/firmware/acpi/tables/BERT table exposed (normal if no previous boot error)"
                    .to_string(),
            hint: Some(
                "Ensure WHEA/APEI BERT reporting is enabled in BIOS RAS settings".to_string(),
            ),
        });
    }

    // 3. pstore
    match sysfs.list_dir("sys/fs/pstore") {
        Ok(entries) => checks.push(DoctorCheck {
            name: "pstore".to_string(),
            status: "ok".to_string(),
            detail: format!("/sys/fs/pstore mounted ({} entries)", entries.len()),
            hint: None,
        }),
        Err(_) => checks.push(DoctorCheck {
            name: "pstore".to_string(),
            status: "warn".to_string(),
            detail: "/sys/fs/pstore not accessible".to_string(),
            hint: Some(
                "Mount pstorefs (`mount -t pstore pstore /sys/fs/pstore`) and enable EFI/ERST pstore"
                    .to_string(),
            ),
        }),
    }

    // 4. kdump (/var/crash)
    let crash_entries = probe_kdump_dir(sysfs);
    let kexec_loaded = sysfs
        .read_to_string("sys/kernel/kexec_crash_loaded")
        .ok()
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    let has_var_crash = sysfs.exists("var/crash");
    if kexec_loaded || !crash_entries.is_empty() {
        checks.push(DoctorCheck {
            name: "kdump".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "kexec_crash_loaded={kexec_loaded}, /var/crash entries={}",
                crash_entries.len()
            ),
            hint: None,
        });
    } else if has_var_crash {
        checks.push(DoctorCheck {
            name: "kdump".to_string(),
            status: "warn".to_string(),
            detail: "/var/crash exists but kdump crash kernel is not loaded".to_string(),
            hint: Some(
                "Configure crashkernel=auto and enable kdump.service to capture panic vmcores"
                    .to_string(),
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "kdump".to_string(),
            status: "warn".to_string(),
            detail: "/var/crash not found and kdump inactive".to_string(),
            hint: Some(
                "Install kexec-tools/kdump-tools and reserve crashkernel memory".to_string(),
            ),
        });
    }

    // 5. journald persistent storage (/var/log/journal)
    match sysfs.list_dir("var/log/journal") {
        Ok(entries) if !entries.is_empty() => checks.push(DoctorCheck {
            name: "journald".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "persistent /var/log/journal active ({} machine dirs)",
                entries.len()
            ),
            hint: None,
        }),
        _ => checks.push(DoctorCheck {
            name: "journald".to_string(),
            status: "warn".to_string(),
            detail: "persistent /var/log/journal not populated".to_string(),
            hint: Some(
                "Set Storage=persistent in /etc/systemd/journald.conf and create /var/log/journal so `journalctl -b -1` survives reboots"
                    .to_string(),
            ),
        }),
    }

    // 6. EDAC (/sys/devices/system/edac/mc)
    let rasdaemon_state = probe_rasdaemon_status(sysfs);
    match sysfs.list_dir("sys/devices/system/edac/mc") {
        Ok(entries) => {
            let mcs: Vec<&String> = entries.iter().filter(|e| e.starts_with("mc")).collect();
            if !mcs.is_empty() {
                checks.push(DoctorCheck {
                    name: "edac".to_string(),
                    status: "ok".to_string(),
                    detail: format!(
                        "{} memory controller(s) exposed; rasdaemon={rasdaemon_state}",
                        mcs.len()
                    ),
                    hint: None,
                });
            } else {
                checks.push(DoctorCheck {
                    name: "edac".to_string(),
                    status: "warn".to_string(),
                    detail: format!(
                        "/sys/devices/system/edac/mc exists with 0 controllers; rasdaemon={rasdaemon_state}"
                    ),
                    hint: Some(
                        "Ensure ECC is enabled in BIOS and platform EDAC driver is loaded"
                            .to_string(),
                    ),
                });
            }
        }
        Err(_) => checks.push(DoctorCheck {
            name: "edac".to_string(),
            status: "warn".to_string(),
            detail: format!("/sys/devices/system/edac/mc not found; rasdaemon={rasdaemon_state}"),
            hint: Some(
                "Load platform EDAC kernel module (e.g., i10nm_edac, skx_edac, amd64_edac)"
                    .to_string(),
            ),
        }),
    }

    // 7. PCIe AER
    let aer_count = count_sysfs_pcie_aer_devices(sysfs);
    if aer_count > 0 {
        checks.push(DoctorCheck {
            name: "pcie_aer".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "{aer_count} PCIe device(s) under /sys/bus/pci/devices exposing AER counters"
            ),
            hint: None,
        });
    } else if has_acpi_hest(sysfs) {
        checks.push(DoctorCheck {
            name: "pcie_aer".to_string(),
            status: "info".to_string(),
            detail: "no PCIe AER counters in sysfs (APEI/HEST firmware-first; PCIe AER counters typically owned by firmware)".to_string(),
            hint: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "pcie_aer".to_string(),
            status: "warn".to_string(),
            detail: "no PCIe devices under /sys/bus/pci/devices with AER counters detected"
                .to_string(),
            hint: Some(
                "Verify CONFIG_PCIEAER=y, remove pci=noaer, and check BIOS PCIe AER ownership"
                    .to_string(),
            ),
        });
    }

    // 8. Watchdog bootstatus
    let wd = probe_watchdog_bootstatus(sysfs);
    if !wd.is_empty() {
        let summary = wd
            .iter()
            .map(|(n, v)| format!("{n}={}", v.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        checks.push(DoctorCheck {
            name: "watchdog".to_string(),
            status: "ok".to_string(),
            detail: format!("/sys/class/watchdog/watchdog*/bootstatus available: {summary}"),
            hint: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "watchdog".to_string(),
            status: "info".to_string(),
            detail: "no /sys/class/watchdog/watchdog*/bootstatus entries found".to_string(),
            hint: Some(
                "Enable hardware watchdog driver (iTCO_wdt / sp5100_tco / ipmi_watchdog)"
                    .to_string(),
            ),
        });
    }

    // 9. Kernel lockdown
    let lockdown_mode = detect_lockdown_mode(sysfs);
    if is_lockdown_enforced(&lockdown_mode) {
        checks.push(DoctorCheck {
            name: "lockdown".to_string(),
            status: "info".to_string(),
            detail: format!("/sys/kernel/security/lockdown active: [{lockdown_mode}]"),
            hint: Some(
                "Chipset PCI config probing is automatically skipped under enforced lockdown; all standard sysfs/APEI/IPMI/NVMe collectors remain active"
                    .to_string(),
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "lockdown".to_string(),
            status: "ok".to_string(),
            detail: format!("/sys/kernel/security/lockdown mode: [{lockdown_mode}]"),
            hint: None,
        });
    }

    // 10. Kernel boot parameters (/proc/cmdline, strictly zero-subprocess)
    let cmdline = probe_kernel_cmdline(sysfs);
    if cmdline.has_diagnostic_flags() {
        let mut impacts = Vec::new();
        if cmdline.mce_ignore_ce {
            impacts.push("mce=ignore_ce suppresses correctable MCE warnings");
        }
        if cmdline.idle_poll {
            impacts.push("idle=poll pins Busy% near 100%");
        }
        if cmdline.nmi_watchdog_disabled {
            impacts.push("nmi_watchdog=0 disables hard-lockup NMI detector");
        }
        if cmdline.nosoftlockup {
            impacts.push("nosoftlockup disables soft-lockup detector");
        }
        if cmdline.noht {
            impacts.push("noht disables SMT/hyper-threading");
        }
        let flags_str = if cmdline.flags.is_empty() {
            "diagnostic flags set".to_string()
        } else {
            cmdline.flags.join(" ")
        };
        let detail = if impacts.is_empty() {
            format!("diagnostic kernel boot parameters active: {flags_str}")
        } else {
            format!(
                "diagnostic kernel boot parameters active ({flags_str}): {}",
                impacts.join("; ")
            )
        };
        checks.push(DoctorCheck {
            name: "kernel_cmdline".to_string(),
            status: "info".to_string(),
            detail,
            hint: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "kernel_cmdline".to_string(),
            status: "ok".to_string(),
            detail: "standard kernel boot parameters (no diagnostic-suppressing flags)".to_string(),
            hint: None,
        });
    }

    // 11. Blackbox state_dir & ring (strict symlink_metadata, never follow symlinks)
    let ring_path = cfg.state_dir.join("blackbox.ring");
    match std::fs::symlink_metadata(&ring_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            checks.push(DoctorCheck {
                name: "blackbox_ring".to_string(),
                status: "warn".to_string(),
                detail: format!(
                    "ring path {} is a symlink (refused by O_NOFOLLOW policy)",
                    ring_path.display()
                ),
                hint: Some(format!(
                    "Remove the symlink at {} and restart `hwbox-watch.service` to create a regular ring file",
                    ring_path.display()
                )),
            });
        }
        Ok(meta) if meta.file_type().is_file() => {
            checks.push(DoctorCheck {
                name: "blackbox_ring".to_string(),
                status: "ok".to_string(),
                detail: format!("ring file present at {}", ring_path.display()),
                hint: None,
            });
        }
        Ok(_) => {
            checks.push(DoctorCheck {
                name: "blackbox_ring".to_string(),
                status: "warn".to_string(),
                detail: format!("ring path {} is not a regular file", ring_path.display()),
                hint: Some(format!(
                    "Replace {} with a regular blackbox ring file via `hwbox-watch.service`",
                    ring_path.display()
                )),
            });
        }
        Err(_) => {
            checks.push(DoctorCheck {
                name: "blackbox_ring".to_string(),
                status: "info".to_string(),
                detail: format!("ring file not yet created at {}", ring_path.display()),
                hint: Some("Start `hwbox-watch.service` or run `hwbox watch --once`".to_string()),
            });
        }
    }

    // 12. Remote UDP blackbox mirroring configuration (`[remote_udp]`)
    checks.push(check_remote_udp_config(cfg, psk_policy));

    // 13. Systemd unit enablement (pure sysfs/root check, strictly zero-subprocess)
    checks.push(check_systemd_units(sysfs));

    // 14. Telemetry provider discovery chain (read-only: never touch live watch ingest socket,
    //     and never probe host /usr/bin/{turbostat,sensors} under custom sysfs_root)
    let tm_clock = Arc::new(SystemClock);
    let tm = TelemetryManager::new_readonly_for_sysfs(cfg, sysfs, tm_clock);
    let providers = tm.discover_status_with_sysfs(sysfs);

    // 15. Optional live drop-in provider verification (`--test-providers` only)
    let provider_tests = if test_providers {
        Some(run_provider_tests(&cfg.providers_dirs, clock))
    } else {
        None
    };

    DoctorReport {
        sysfs_root: sysfs.root().to_string_lossy().to_string(),
        state_dir: cfg.state_dir.to_string_lossy().to_string(),
        checks,
        providers,
        provider_tests,
    }
}

fn is_dev_null_target(target: &str) -> bool {
    let t = target.trim();
    t == "/dev/null" || t.ends_with("/dev/null")
}

fn is_unit_masked(sysfs: &dyn SysfsAccess, unit: &str) -> bool {
    for mask_dir in ["etc/systemd/system", "run/systemd/system"] {
        let path = format!("{mask_dir}/{unit}");
        if let Ok(target) = sysfs.read_link(&path) {
            if is_dev_null_target(&target) {
                return true;
            }
        }
    }
    false
}

fn is_unit_enabled(sysfs: &dyn SysfsAccess, unit: &str) -> bool {
    if is_unit_masked(sysfs, unit) {
        return false;
    }
    let wants = format!("etc/systemd/system/multi-user.target.wants/{unit}");
    match sysfs.read_link(&wants) {
        Ok(target) => {
            if is_dev_null_target(&target) {
                return false;
            }
            if target.starts_with('/') {
                let rel = target.trim_start_matches('/');
                !rel.is_empty() && sysfs.exists(rel)
            } else {
                sysfs.exists(&wants)
            }
        }
        Err(_) => sysfs.exists(&wants),
    }
}

fn check_systemd_units(sysfs: &dyn SysfsAccess) -> DoctorCheck {
    const WATCH_UNIT_PATHS: [&str; 3] = [
        "usr/lib/systemd/system/hwbox-watch.service",
        "lib/systemd/system/hwbox-watch.service",
        "etc/systemd/system/hwbox-watch.service",
    ];
    let installed = WATCH_UNIT_PATHS.iter().any(|p| sysfs.exists(p));
    if !installed {
        return DoctorCheck {
            name: "systemd_units".to_string(),
            status: "info".to_string(),
            detail: "hwbox systemd units not installed".to_string(),
            hint: None,
        };
    }

    let watch_enabled = is_unit_enabled(sysfs, "hwbox-watch.service");
    let collect_enabled = is_unit_enabled(sysfs, "hwbox-collect.service");

    if watch_enabled && collect_enabled {
        DoctorCheck {
            name: "systemd_units".to_string(),
            status: "ok".to_string(),
            detail: "hwbox-watch.service and hwbox-collect.service enabled in /etc/systemd/system/multi-user.target.wants"
                .to_string(),
            hint: None,
        }
    } else {
        let mut missing = Vec::new();
        if !watch_enabled {
            missing.push("hwbox-watch.service");
        }
        if !collect_enabled {
            missing.push("hwbox-collect.service");
        }
        DoctorCheck {
            name: "systemd_units".to_string(),
            status: "warn".to_string(),
            detail: format!(
                "systemd unit(s) installed but not enabled in /etc/systemd/system/multi-user.target.wants: {}",
                missing.join(", ")
            ),
            hint: Some(
                "systemctl enable hwbox-watch.service hwbox-collect.service && systemctl start hwbox-watch.service"
                    .to_string(),
            ),
        }
    }
}

fn check_remote_udp_config(cfg: &HwboxConfig, psk_policy: PskReadPolicy) -> DoctorCheck {
    let ru = &cfg.remote_udp;
    if !ru.enabled {
        return DoctorCheck {
            name: "remote_udp".to_string(),
            status: "info".to_string(),
            detail: "remote_udp mirroring disabled".to_string(),
            hint: None,
        };
    }

    let mut issues: Vec<String> = Vec::new();
    let mut hints: Vec<String> = Vec::new();

    let non_empty_targets: Vec<&str> = ru
        .targets
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty_targets.is_empty() {
        issues.push("targets list is empty".to_string());
        hints.push(format!(
            "Configure 1 to {MAX_REMOTE_UDP_TARGETS} host:port endpoints under [remote_udp] targets"
        ));
    } else if non_empty_targets.len() > MAX_REMOTE_UDP_TARGETS {
        issues.push(format!(
            "{} targets configured (exceeds max {})",
            non_empty_targets.len(),
            MAX_REMOTE_UDP_TARGETS
        ));
        hints.push(format!(
            "Limit [remote_udp] targets to at most {MAX_REMOTE_UDP_TARGETS} endpoints"
        ));
    }

    if let Some(ref override_name) = ru.hostname_override {
        let trimmed = override_name.trim();
        if !trimmed.is_empty() {
            if let Err(e) = sanitize_remote_hostname(trimmed) {
                issues.push(format!("invalid hostname_override '{trimmed}': {e}"));
                hints.push(
                    "Set [remote_udp] hostname_override to 1..=64 ASCII [A-Za-z0-9._-] without '..' or leading '.'"
                        .to_string(),
                );
            }
        }
    }

    enum PskCheckOutcome {
        NoneConfigured,
        LoadedBytes(usize),
        MetadataOnlyPresent(&'static str),
    }

    let mut psk_outcome = PskCheckOutcome::NoneConfigured;
    if let Some(ref psk_path) = ru.psk_file {
        match psk_policy {
            PskReadPolicy::ReadContents => match load_psk_file(psk_path) {
                Ok(bytes) => {
                    psk_outcome = PskCheckOutcome::LoadedBytes(bytes.len());
                }
                Err(e) => {
                    issues.push(format!("psk_file invalid: {e}"));
                    hints.push(format!(
                        "Ensure {} is a regular file with >= 16 bytes and owner-only permissions (`chmod 600 {}`)",
                        psk_path.display(),
                        psk_path.display()
                    ));
                }
            },
            PskReadPolicy::MetadataOnlyBundle | PskReadPolicy::MetadataOnlyCheck => {
                // Strict metadata-only inspection: ZERO open()/read() calls on psk_file.
                let context_label = match psk_policy {
                    PskReadPolicy::MetadataOnlyCheck => "check",
                    _ => "bundle",
                };
                match check_psk_metadata_only(psk_path) {
                    Ok(()) => {
                        psk_outcome = PskCheckOutcome::MetadataOnlyPresent(context_label);
                    }
                    Err(e) => {
                        issues.push(format!("psk_file invalid: {e}"));
                        hints.push(format!(
                            "Ensure {} is a regular file with owner-only permissions (`chmod 600 {}`)",
                            psk_path.display(),
                            psk_path.display()
                        ));
                    }
                }
            }
        }
    }

    if !issues.is_empty() {
        return DoctorCheck {
            name: "remote_udp".to_string(),
            status: "warn".to_string(),
            detail: format!("enabled with issues: {}", issues.join("; ")),
            hint: Some(hints.join("; ")),
        };
    }

    match psk_outcome {
        PskCheckOutcome::LoadedBytes(len) => DoctorCheck {
            name: "remote_udp".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "enabled with {} target(s), HMAC-SHA256 PSK loaded ({len} bytes)",
                non_empty_targets.len()
            ),
            hint: None,
        },
        PskCheckOutcome::MetadataOnlyPresent(ctx) => DoctorCheck {
            name: "remote_udp".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "enabled with {} target(s), HMAC-SHA256 PSK path present (contents not read during {ctx})",
                non_empty_targets.len()
            ),
            hint: None,
        },
        PskCheckOutcome::NoneConfigured => DoctorCheck {
            name: "remote_udp".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "enabled with {} target(s), unauthenticated (no psk_file)",
                non_empty_targets.len()
            ),
            hint: Some(
                "Configure [remote_udp] psk_file (`chmod 600`, >= 16 bytes) and start receiver with `--require-auth` for HMAC-SHA256 authentication"
                    .to_string(),
            ),
        },
    }
}

/// Strictly inspect `psk_file` using `fs::symlink_metadata` ONLY (zero `open`/`read` syscalls).
fn check_psk_metadata_only(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat PSK file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("PSK file {} must not be a symlink", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "PSK file {} must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        crate::config::check_psk_unix_mode(meta.permissions().mode(), path)?;
    }
    Ok(())
}

fn run_provider_tests(dirs: &[PathBuf], clock: &dyn Clock) -> Vec<ProviderTestResult> {
    let discovered = discover_all_dropin_providers(dirs);
    discovered
        .into_iter()
        .map(|item| test_single_dropin(item, clock))
        .collect()
}

/// Evaluate drop-in probe latency against configured `timeout_ms` for headroom and cadence diagnostics.
pub(crate) fn evaluate_provider_latency(
    elapsed_ms: u64,
    configured_timeout_ms: u64,
) -> (u64, u64, Option<u64>, Option<String>, Option<String>) {
    let t = if configured_timeout_ms == 0 {
        DEFAULT_DROPIN_TIMEOUT_MS
    } else {
        configured_timeout_ms
    };
    let headroom = t.saturating_sub(elapsed_ms);

    let (recommended_timeout_ms, latency_warning) = if elapsed_ms.saturating_mul(100)
        >= t.saturating_mul(55)
        || headroom < 1500
    {
        let rec = (((elapsed_ms.saturating_mul(25) / 10).saturating_add(499)) / 500)
            .saturating_mul(500)
            .max(DEFAULT_DROPIN_TIMEOUT_MS);
        let pct = elapsed_ms.saturating_mul(100).checked_div(t).unwrap_or(100);
        (
                Some(rec),
                Some(format!(
                    "[WARN] tight timeout headroom (elapsed={elapsed_ms}ms vs timeout_ms={t}, {pct}% used); recommend timeout_ms >= {rec}"
                )),
            )
    } else {
        (None, None)
    };

    let cadence_note = if elapsed_ms >= 1400 {
        let period_ms = elapsed_ms.saturating_add(1000).max(elapsed_ms).max(1);
        let approx_frames = (10_000u64 / period_ms).max(1);
        Some(format!(
            "low sampling density (~{approx_frames} frames/10s; near 3s slope 2-frame floor)"
        ))
    } else {
        None
    };

    (
        t,
        headroom,
        recommended_timeout_ms,
        latency_warning,
        cadence_note,
    )
}

fn test_single_dropin(item: DiscoveredDropin, clock: &dyn Clock) -> ProviderTestResult {
    let path_str = item.path.to_string_lossy().to_string();
    let fallback_name = item
        .path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| item.filename.clone());

    let Some(pcfg) = item.config else {
        let err_msg = item
            .parse_error
            .unwrap_or_else(|| "invalid drop-in provider TOML".to_string());
        return ProviderTestResult {
            path: path_str,
            filename: item.filename,
            name: fallback_name,
            priority: None,
            enabled: false,
            security_ok: false,
            security_detail: err_msg.clone(),
            status: "FAILED".to_string(),
            elapsed_ms: None,
            timeout_ms: None,
            headroom_ms: None,
            recommended_timeout_ms: None,
            latency_warning: None,
            cadence_note: None,
            fields_populated: 0,
            metrics_summary: None,
            oc_meta: None,
            baseline_status: None,
            detail: err_msg,
        };
    };

    let (security_ok, security_detail) = if pcfg.command.is_empty() {
        (
            false,
            "security check failed: command must not be empty".to_string(),
        )
    } else {
        match verify_trusted_executable(Path::new(&pcfg.command[0]), pcfg.require_root_owned) {
            Ok(()) => (true, format!("trusted executable {}", pcfg.command[0])),
            Err(e) => (false, format!("security check failed: {e}")),
        }
    };

    if !pcfg.enabled {
        return ProviderTestResult {
            path: path_str,
            filename: item.filename,
            name: pcfg.name,
            priority: Some(pcfg.priority),
            enabled: false,
            security_ok,
            security_detail,
            status: "DISABLED".to_string(),
            elapsed_ms: None,
            timeout_ms: None,
            headroom_ms: None,
            recommended_timeout_ms: None,
            latency_warning: None,
            cadence_note: None,
            fields_populated: 0,
            metrics_summary: None,
            oc_meta: None,
            baseline_status: None,
            detail: "provider disabled (enabled = false)".to_string(),
        };
    }

    if !security_ok {
        return ProviderTestResult {
            path: path_str,
            filename: item.filename,
            name: pcfg.name,
            priority: Some(pcfg.priority),
            enabled: true,
            security_ok: false,
            security_detail: security_detail.clone(),
            status: "FAILED".to_string(),
            elapsed_ms: None,
            timeout_ms: None,
            headroom_ms: None,
            recommended_timeout_ms: None,
            latency_warning: None,
            cadence_note: None,
            fields_populated: 0,
            metrics_summary: None,
            oc_meta: None,
            baseline_status: None,
            detail: security_detail,
        };
    }

    let start_ms = clock.now_monotonic_ms();
    let probe_res = execute_dropin(&pcfg, clock);
    let elapsed_val = clock.now_monotonic_ms().saturating_sub(start_ms);
    let elapsed_ms = Some(elapsed_val);
    let (eff_timeout, headroom, recommended_timeout_ms, latency_warning, cadence_note) =
        evaluate_provider_latency(elapsed_val, pcfg.timeout_ms);

    let mut oc_meta: Option<ProviderOcMetadata> = None;
    let (status, fields_populated, metrics_summary, detail) = match probe_res {
        Ok(val) => {
            oc_meta =
                extract_provider_oc_metadata(&val, &pcfg.map, &pcfg.name, clock.now_realtime_s());
            let mut frame = IngestFrameV1::default();
            let _ = apply_json_map_to_frame(&val, &pcfg.map, &mut frame);
            let populated = frame.presence_mask.count_ones() as usize;
            if populated > 0 {
                (
                    "OK".to_string(),
                    populated,
                    Some(summarize_frame_metrics(&frame)),
                    format!("populated {populated} mapped field(s)"),
                )
            } else {
                (
                    "DEGRADED".to_string(),
                    0,
                    None,
                    "JSON payload populated 0 mapped fields".to_string(),
                )
            }
        }
        Err(DropinExecError::NotOk) => (
            "DEGRADED".to_string(),
            0,
            None,
            DropinExecError::NotOk.to_string(),
        ),
        Err(err) => ("FAILED".to_string(), 0, None, err.to_string()),
    };

    let baseline_status = if pcfg
        .baseline_command
        .as_ref()
        .is_some_and(|cmd| !cmd.is_empty())
    {
        match run_baseline_command_checked(&pcfg, clock) {
            Ok(Some(bval)) => {
                if oc_meta.is_none() {
                    oc_meta = extract_provider_oc_metadata(
                        &bval,
                        &pcfg.map,
                        &pcfg.name,
                        clock.now_realtime_s(),
                    );
                }
                Some("ok".to_string())
            }
            Ok(None) => None,
            Err(e) => Some(format!("degraded: {e}")),
        }
    } else {
        None
    };

    ProviderTestResult {
        path: path_str,
        filename: item.filename,
        name: pcfg.name,
        priority: Some(pcfg.priority),
        enabled: true,
        security_ok: true,
        security_detail,
        status,
        elapsed_ms,
        timeout_ms: Some(eff_timeout),
        headroom_ms: Some(headroom),
        recommended_timeout_ms,
        latency_warning,
        cadence_note,
        fields_populated,
        metrics_summary,
        oc_meta,
        baseline_status,
        detail,
    }
}

fn summarize_frame_metrics(frame: &IngestFrameV1) -> ProviderMetricsSummary {
    let (throttle_flags, psu_redundancy_lost) = match frame.throttle_flags_opt() {
        Some(bits) => {
            let mut names = Vec::new();
            if (bits & THROTTLE_PROCHOT) != 0 {
                names.push("PROCHOT".to_string());
            }
            if (bits & THROTTLE_THERMAL) != 0 {
                names.push("THERMAL".to_string());
            }
            if (bits & THROTTLE_POWER_LIMIT) != 0 {
                names.push("POWER_LIMIT".to_string());
            }
            if (bits & THROTTLE_PSU_REDUNDANCY_LOST) != 0 {
                names.push("PSU_REDUNDANCY_LOST".to_string());
            }
            if (bits & THROTTLE_VRM_ALERT) != 0 {
                names.push("VRM_ALERT".to_string());
            }
            if (bits & THROTTLE_FAN_FAULT) != 0 {
                names.push("FAN_FAULT".to_string());
            }
            (
                Some(names),
                Some((bits & THROTTLE_PSU_REDUNDANCY_LOST) != 0),
            )
        }
        None => (None, None),
    };

    ProviderMetricsSummary {
        pkg_power_w: frame.pkg_power_mw_opt().map(|v| f64::from(v) / 1000.0),
        dram_power_w: frame.dram_power_mw_opt().map(|v| f64::from(v) / 1000.0),
        psu_input_w: frame.psu_input_mw_opt().map(|v| f64::from(v) / 1000.0),
        ppt_limit_w: frame.ppt_limit_mw_opt().map(|v| f64::from(v) / 1000.0),
        cpu_temp_max_c: frame.cpu_temp_max_mc_opt().map(|v| f64::from(v) / 1000.0),
        tjmax_c: frame.tjmax_mc_opt().map(|v| f64::from(v) / 1000.0),
        dimm_temp_max_c: frame.dimm_temp_max_mc_opt().map(|v| f64::from(v) / 1000.0),
        vrm_temp_max_c: frame.vrm_temp_max_mc_opt().map(|v| f64::from(v) / 1000.0),
        core_mhz_avg: frame.core_mhz_avg_opt(),
        core_mhz_max: frame.core_mhz_max_opt(),
        uncore_mhz: frame.uncore_mhz_opt(),
        mem_mts: frame.mem_mts_opt(),
        vcore_mv: frame.vcore_mv_opt(),
        cpu_busy_pct: frame.cpu_busy_bp_opt().map(|v| f64::from(v) / 100.0),
        mem_used_pct: frame.mem_used_bp_opt().map(|v| f64::from(v) / 100.0),
        throttle_flags,
        psu_redundancy_lost,
    }
}

pub(crate) fn format_metrics_compact(m: &ProviderMetricsSummary) -> String {
    let mut parts = Vec::new();
    if let Some(v) = m.pkg_power_w {
        parts.push(format!("pkg={v:.1}W"));
    }
    if let Some(v) = m.dram_power_w {
        parts.push(format!("dram={v:.1}W"));
    }
    if let Some(v) = m.psu_input_w {
        parts.push(format!("psu={v:.1}W"));
    }
    if let Some(v) = m.ppt_limit_w {
        parts.push(format!("ppt={v:.1}W"));
    }
    if let Some(v) = m.cpu_temp_max_c {
        parts.push(format!("cpu={v:.1}C"));
    }
    if let Some(v) = m.tjmax_c {
        parts.push(format!("tjmax={v:.1}C"));
    }
    if let Some(v) = m.dimm_temp_max_c {
        parts.push(format!("dimm={v:.1}C"));
    }
    if let Some(v) = m.vrm_temp_max_c {
        parts.push(format!("vrm={v:.1}C"));
    }
    if let Some(v) = m.core_mhz_avg {
        parts.push(format!("core_avg={v}MHz"));
    }
    if let Some(v) = m.core_mhz_max {
        parts.push(format!("core_max={v}MHz"));
    }
    if let Some(v) = m.uncore_mhz {
        parts.push(format!("uncore={v}MHz"));
    }
    if let Some(v) = m.mem_mts {
        parts.push(format!("mem={v}MT/s"));
    }
    if let Some(v) = m.vcore_mv {
        parts.push(format!("vcore={v}mV"));
    }
    if let Some(v) = m.cpu_busy_pct {
        parts.push(format!("busy={v:.1}%"));
    }
    if let Some(v) = m.mem_used_pct {
        parts.push(format!("mem_used={v:.1}%"));
    }
    if let Some(ref flags) = m.throttle_flags {
        if flags.is_empty() {
            parts.push("throttle=none".to_string());
        } else {
            parts.push(format!("throttle={}", flags.join("|")));
        }
    }
    if let Some(lost) = m.psu_redundancy_lost {
        parts.push(format!("psu_redundancy_lost={lost}"));
    }
    parts.join(" ")
}

pub(crate) fn format_oc_meta_compact(oc: &ProviderOcMetadata) -> String {
    let mut parts = Vec::new();
    if let Some(active) = oc.oc_active {
        parts.push(format!("oc_active={active}"));
    }
    if let Some(mv) = oc.vcore_offset_mv {
        parts.push(format!("vcore_offset={mv:+}mV"));
    }
    if let Some(ref co) = oc.co_profile {
        parts.push(format!("co_profile={co}"));
    }
    if let Some(bclk) = oc.bclk_mhz {
        parts.push(format!("bclk={bclk:.1}MHz"));
    }
    if let Some(fclk) = oc.fclk_mhz {
        parts.push(format!("fclk={fclk}MHz"));
    }
    if let Some(ppt) = oc.ppt_limit_w {
        parts.push(format!("ppt={ppt:.1}W"));
    }
    parts.join(" ")
}

fn print_human_report(report: &DoctorReport) {
    println!("hwbox doctor");
    println!("  sysfs_root: {}", report.sysfs_root);
    println!("  state_dir:  {}", report.state_dir);
    println!("\n=== SUBSYSTEM READINESS ===");
    for c in &report.checks {
        println!(
            "  [{:<4}] {:<16} {}",
            c.status.to_ascii_uppercase(),
            c.name,
            c.detail
        );
        if let Some(ref hint) = c.hint {
            println!("         hint: {hint}");
        }
    }
    println!("\n=== TELEMETRY PROVIDER CHAIN ===");
    for p in &report.providers {
        let state = if p.active {
            "ACTIVE"
        } else if p.available {
            "READY "
        } else {
            "UNAVAIL"
        };
        println!("  [{state}] kind={} {:<20} {}", p.kind, p.name, p.detail);
    }
    if let Some(ref tests) = report.provider_tests {
        println!("\n=== Drop-in Provider Tests (providers.d) ===");
        if tests.is_empty() {
            println!("  no *.toml drop-in files discovered");
        } else {
            for t in tests {
                let prio = t
                    .priority
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string());
                let sec = if t.security_ok { "PASS" } else { "FAIL" };
                let elapsed = t
                    .elapsed_ms
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "  [{:<8}] {} (prio={}, enabled={}, file={})",
                    t.status, t.name, prio, t.enabled, t.filename
                );
                println!("             path:     {}", t.path);
                println!("             security: [{sec}] {}", t.security_detail);
                println!(
                    "             probe:    {} (elapsed={}, fields={})",
                    t.detail, elapsed, t.fields_populated
                );
                if let Some(ref metrics) = t.metrics_summary {
                    let compact = format_metrics_compact(metrics);
                    if !compact.is_empty() {
                        println!("             metrics:  {compact}");
                    }
                }
                if let Some(ref oc) = t.oc_meta {
                    let compact = format_oc_meta_compact(oc);
                    if !compact.is_empty() {
                        println!("             oc_meta:  {compact}");
                    }
                }
                if let Some(ref baseline) = t.baseline_status {
                    println!("             baseline: {baseline}");
                }
                if let Some(ref warn) = t.latency_warning {
                    println!("             latency:  {warn}");
                }
                if let Some(ref note) = t.cadence_note {
                    println!("             cadence:  {note}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DOC_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = DOC_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-doctor-test-{}-{tag}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn toml_quote(s: &str) -> String {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn toml_cmd_array(args: &[String]) -> String {
        let items: Vec<String> = args.iter().map(|s| toml_quote(s)).collect();
        format!("[{}]", items.join(", "))
    }

    fn print_file_command(file: &Path) -> Vec<String> {
        #[cfg(windows)]
        {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let cmd_exe = PathBuf::from(sys_root).join("System32").join("cmd.exe");
            vec![
                cmd_exe.to_string_lossy().into_owned(),
                "/C".to_string(),
                "type".to_string(),
                file.to_string_lossy().into_owned(),
            ]
        }
        #[cfg(not(windows))]
        {
            let cat = fs::canonicalize("/bin/cat")
                .or_else(|_| fs::canonicalize("/usr/bin/cat"))
                .expect("locate cat binary");
            vec![
                cat.to_string_lossy().into_owned(),
                file.to_string_lossy().into_owned(),
            ]
        }
    }

    fn touch_sentinel_command(sentinel: &Path) -> Vec<String> {
        #[cfg(windows)]
        {
            let sys_root =
                std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let cmd_exe = PathBuf::from(sys_root).join("System32").join("cmd.exe");
            vec![
                cmd_exe.to_string_lossy().into_owned(),
                "/C".to_string(),
                format!("echo ran > \"{}\"", sentinel.display()),
            ]
        }
        #[cfg(not(windows))]
        {
            let sh = fs::canonicalize("/bin/sh")
                .or_else(|_| fs::canonicalize("/usr/bin/sh"))
                .expect("locate sh binary");
            vec![
                sh.to_string_lossy().into_owned(),
                "-c".to_string(),
                format!("touch '{}'", sentinel.display()),
            ]
        }
    }

    #[test]
    fn doctor_checks_all_subsystems_and_providers_on_fixture() {
        let base = temp_dir("subsystems");
        let sysroot = base.join("sysroot");
        fs::create_dir_all(sysroot.join("sys/firmware/acpi/tables")).expect("mkdir");
        fs::create_dir_all(sysroot.join("sys/kernel/security")).expect("mkdir");
        fs::write(sysroot.join("sys/firmware/acpi/tables/BERT"), b"BERT").expect("write bert");
        fs::write(
            sysroot.join("sys/kernel/security/lockdown"),
            "[integrity]\n",
        )
        .expect("write lockdown");

        let run_dir = base.join("run");
        fs::create_dir_all(&run_dir).expect("mkdir run");
        let sentinel_sock = run_dir.join("ingest.sock");
        fs::write(&sentinel_sock, b"live-watch-socket-sentinel").expect("write sentinel");

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir,
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let report = run_doctor(&cfg, &sysfs);

        assert!(
            sentinel_sock.is_file(),
            "hwbox doctor must never unlink or delete an existing ingest.sock"
        );
        assert!(report.provider_tests.is_none());
        let json_val = serde_json::to_value(&report).expect("serialize doctor report");
        assert!(
            json_val.get("provider_tests").is_none(),
            "provider_tests must be omitted from JSON when --test-providers is false"
        );
        assert!(report.checks.iter().any(|c| c.name == "ipmi"));
        assert!(report.checks.iter().any(|c| {
            c.name == "acpi_bert" && c.detail.contains("bert_data_unavailable_old_kernel")
        }));
        assert!(report
            .checks
            .iter()
            .any(|c| c.name == "lockdown" && c.detail.contains("integrity")));
        assert!(!report.providers.is_empty());

        // Missing pstore must use leading `/sys/fs/pstore`
        let pstore_missing = report
            .checks
            .iter()
            .find(|c| c.name == "pstore")
            .expect("pstore check");
        assert_eq!(pstore_missing.detail, "/sys/fs/pstore not accessible");
        assert!(!pstore_missing.detail.starts_with("sys/fs/pstore"));

        // Verify zero bare `sys/fs/pstore` or `edac/mc` paths across all check details & hints
        for check in &report.checks {
            assert_no_bare_linux_paths(&check.detail);
            if let Some(ref hint) = check.hint {
                assert_no_bare_linux_paths(hint);
            }
        }

        // Mounted pstore + empty edac/mc must ALSO carry canonical leading `/`
        fs::create_dir_all(sysroot.join("sys/fs/pstore")).expect("mkdir pstore");
        fs::write(sysroot.join("sys/fs/pstore/dmesg-0"), b"ok").expect("write pstore");
        fs::create_dir_all(sysroot.join("sys/devices/system/edac/mc")).expect("mkdir edac/mc");
        let report_mounted = run_doctor(&cfg, &sysfs);
        let pstore_ok = report_mounted
            .checks
            .iter()
            .find(|c| c.name == "pstore")
            .expect("pstore mounted check");
        assert_eq!(pstore_ok.detail, "/sys/fs/pstore mounted (1 entries)");
        let edac_empty = report_mounted
            .checks
            .iter()
            .find(|c| c.name == "edac")
            .expect("edac check");
        assert!(edac_empty
            .detail
            .starts_with("/sys/devices/system/edac/mc exists with 0 controllers"));
        for check in &report_mounted.checks {
            assert_no_bare_linux_paths(&check.detail);
            if let Some(ref hint) = check.hint {
                assert_no_bare_linux_paths(hint);
            }
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_default_off_never_executes_enabled_provider_command() {
        let base = temp_dir("default-off");
        let sysroot = base.join("sysroot");
        let providers_dir = base.join("providers.d");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&providers_dir).expect("mkdir providers.d");

        let sentinel = base.join("should-not-run.marker");
        let cmd = toml_cmd_array(&touch_sentinel_command(&sentinel));
        let toml_body = format!(
            "name = \"sentinel-enabled\"\n\
             priority = 10\n\
             enabled = true\n\
             require_root_owned = false\n\
             command = {cmd}\n\
             baseline_command = {cmd}\n"
        );
        fs::write(providers_dir.join("10-sentinel.toml"), toml_body).expect("write toml");

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let report = run_doctor(&cfg, &sysfs);

        assert!(report.provider_tests.is_none());
        assert!(
            !sentinel.exists(),
            "ordinary `hwbox doctor` must NEVER execute enabled drop-in commands"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_test_providers_covers_disabled_malformed_security_ok_degraded_and_json() {
        let base = temp_dir("test-providers");
        let sysroot = base.join("sysroot");
        let providers_dir = base.join("providers.d");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&providers_dir).expect("mkdir providers.d");

        // 1. Disabled provider (trusted command touching sentinel -> MUST NOT spawn!)
        let disabled_sentinel = base.join("disabled-should-not-run.marker");
        let disabled_cmd = toml_cmd_array(&touch_sentinel_command(&disabled_sentinel));
        fs::write(
            providers_dir.join("10-disabled.toml"),
            format!(
                "name = \"sim-disabled\"\n\
                 priority = 10\n\
                 enabled = false\n\
                 require_root_owned = false\n\
                 command = {disabled_cmd}\n"
            ),
        )
        .expect("write disabled toml");

        // 2. Valid working drop-in with metrics + valid baseline_command
        let ok_json = base.join("ok.json");
        fs::write(
            &ok_json,
            r#"{"ok":true,"metrics":{"pkg_w":285.5,"cpu_c":84.25,"vcore_v":1.185,"prochot":true,"psu":"redundancy_lost"}}"#,
        )
        .expect("write ok.json");
        let baseline_ok_json = base.join("baseline_ok.json");
        fs::write(
            &baseline_ok_json,
            r#"{"ok":true,"host":"node-sim-01","bios":"1.0-sim"}"#,
        )
        .expect("write baseline_ok.json");
        let ok_cmd = toml_cmd_array(&print_file_command(&ok_json));
        let baseline_ok_cmd = toml_cmd_array(&print_file_command(&baseline_ok_json));
        fs::write(
            providers_dir.join("20-working.toml"),
            format!(
                "name = \"sim-working\"\n\
                 priority = 20\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 timeout_ms = 2000\n\
                 ok_pointer = \"/ok\"\n\
                 command = {ok_cmd}\n\
                 baseline_command = {baseline_ok_cmd}\n\
                 [map]\n\
                 pkg_power_w = \"/metrics/pkg_w\"\n\
                 cpu_temp_max_c = \"/metrics/cpu_c\"\n\
                 vcore_v = \"/metrics/vcore_v\"\n\
                 prochot_bool = \"/metrics/prochot\"\n\
                 psu_arrangement_kind = \"/metrics/psu\"\n"
            ),
        )
        .expect("write working toml");

        // 3. ok_pointer == false drop-in + ok_pointer == false baseline -> DEGRADED
        let not_ok_json = base.join("not_ok.json");
        fs::write(&not_ok_json, r#"{"ok":false,"error":"locked"}"#).expect("write not_ok.json");
        let not_ok_cmd = toml_cmd_array(&print_file_command(&not_ok_json));
        fs::write(
            providers_dir.join("30-not-ok.toml"),
            format!(
                "name = \"sim-not-ok\"\n\
                 priority = 30\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 timeout_ms = 2000\n\
                 ok_pointer = \"/ok\"\n\
                 command = {not_ok_cmd}\n\
                 baseline_command = {not_ok_cmd}\n\
                 [map]\n\
                 pkg_power_w = \"/metrics/pkg_w\"\n"
            ),
        )
        .expect("write not-ok toml");

        // 4. Security-rejected relative executable path -> FAILED (security_ok == false)
        fs::write(
            providers_dir.join("40-relative.toml"),
            "name = \"sim-relative\"\n\
             priority = 40\n\
             enabled = true\n\
             require_root_owned = false\n\
             command = [\"relative/example-monitor\"]\n",
        )
        .expect("write relative toml");

        // 5. Malformed TOML -> FAILED (security_ok == false, parse error)
        fs::write(
            providers_dir.join("50-broken.toml"),
            "name = \"broken\nthis is not valid toml [[[\n",
        )
        .expect("write broken toml");

        // 6. Valid JSON with ok:true but 0 mapped fields populated -> DEGRADED
        let empty_json = base.join("empty_fields.json");
        fs::write(&empty_json, r#"{"ok":true,"metrics":{"pkg_w":null}}"#)
            .expect("write empty_fields.json");
        let empty_cmd = toml_cmd_array(&print_file_command(&empty_json));
        fs::write(
            providers_dir.join("60-empty-fields.toml"),
            format!(
                "name = \"sim-empty-fields\"\n\
                 priority = 60\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 timeout_ms = 2000\n\
                 ok_pointer = \"/ok\"\n\
                 command = {empty_cmd}\n\
                 [map]\n\
                 pkg_power_w = \"/metrics/pkg_w\"\n"
            ),
        )
        .expect("write empty-fields toml");

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let report = run_doctor_with_options(&cfg, &sysfs, true, &SystemClock);

        let tests = report
            .provider_tests
            .as_ref()
            .expect("provider_tests must be Some when test_providers=true");
        assert_eq!(tests.len(), 6);

        // Verify JSON serialization includes provider_tests when enabled
        let json_val = serde_json::to_value(&report).expect("serialize doctor report");
        assert_eq!(json_val["provider_tests"].as_array().map(Vec::len), Some(6));

        // 1. Disabled
        let t_dis = tests
            .iter()
            .find(|t| t.filename == "10-disabled.toml")
            .expect("disabled result");
        assert_eq!(t_dis.status, "DISABLED");
        assert!(!t_dis.enabled);
        assert!(t_dis.security_ok);
        assert!(t_dis.elapsed_ms.is_none());
        assert!(
            !disabled_sentinel.exists(),
            "disabled drop-in must never be spawned"
        );

        // 2. Working OK
        let t_ok = tests
            .iter()
            .find(|t| t.filename == "20-working.toml")
            .expect("working result");
        assert_eq!(t_ok.status, "OK");
        assert!(t_ok.enabled);
        assert!(t_ok.security_ok);
        assert!(t_ok.elapsed_ms.is_some());
        assert_eq!(t_ok.fields_populated, 4);
        assert_eq!(t_ok.baseline_status.as_deref(), Some("ok"));
        let summary = t_ok.metrics_summary.as_ref().expect("metrics_summary");
        assert_eq!(summary.pkg_power_w, Some(285.5));
        assert_eq!(summary.cpu_temp_max_c, Some(84.25));
        assert_eq!(summary.vcore_mv, Some(1185));
        assert_eq!(summary.psu_redundancy_lost, Some(true));
        let flags = summary.throttle_flags.as_ref().expect("throttle_flags");
        assert!(flags.contains(&"PROCHOT".to_string()));
        assert!(flags.contains(&"PSU_REDUNDANCY_LOST".to_string()));

        // 3. NotOk DEGRADED
        let t_deg = tests
            .iter()
            .find(|t| t.filename == "30-not-ok.toml")
            .expect("not-ok result");
        assert_eq!(t_deg.status, "DEGRADED");
        assert!(t_deg.security_ok);
        assert_eq!(t_deg.fields_populated, 0);
        assert!(t_deg.metrics_summary.is_none());
        assert!(t_deg
            .baseline_status
            .as_deref()
            .is_some_and(|s| s.starts_with("degraded:")));

        // 4. Security-rejected relative path
        let t_rel = tests
            .iter()
            .find(|t| t.filename == "40-relative.toml")
            .expect("relative result");
        assert_eq!(t_rel.status, "FAILED");
        assert!(!t_rel.security_ok);
        assert!(t_rel.elapsed_ms.is_none());

        // 5. Malformed TOML
        let t_bad = tests
            .iter()
            .find(|t| t.filename == "50-broken.toml")
            .expect("broken result");
        assert_eq!(t_bad.status, "FAILED");
        assert!(!t_bad.security_ok);
        assert!(t_bad.priority.is_none());
        assert!(t_bad.detail.contains("TOML parse error"));

        // 6. Valid JSON populating 0 mapped fields -> DEGRADED
        let t_empty = tests
            .iter()
            .find(|t| t.filename == "60-empty-fields.toml")
            .expect("empty-fields result");
        assert_eq!(t_empty.status, "DEGRADED");
        assert!(t_empty.security_ok);
        assert_eq!(t_empty.fields_populated, 0);
        assert!(t_empty.metrics_summary.is_none());
        assert_eq!(t_empty.detail, "JSON payload populated 0 mapped fields");

        // Exercise human renderer cleanly
        print_human_report(&report);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_remote_udp_check_validates_disabled_ok_and_misconfigurations() {
        use crate::config::RemoteUdpConfig;

        let base = temp_dir("remote-udp-doc");
        let sysroot = base.join("sysroot");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        let sysfs = RealSysfs::with_root(&sysroot);

        // 1. Disabled -> info
        let cfg_dis = HwboxConfig {
            state_dir: base.join("state"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let r_dis = run_doctor(&cfg_dis, &sysfs);
        let c_dis = r_dis
            .checks
            .iter()
            .find(|c| c.name == "remote_udp")
            .expect("remote_udp check");
        assert_eq!(c_dis.status, "info");
        assert!(c_dis.detail.contains("disabled"));

        // 2. Enabled with valid targets + valid PSK -> ok
        let psk_path = base.join("good.psk");
        fs::write(&psk_path, b"0123456789abcdef0123456789abcdef\n").expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }
        let cfg_ok = HwboxConfig {
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(psk_path),
                hostname_override: Some("node-sim-01".to_string()),
                send_every_n_frames: 1,
            },
            ..cfg_dis.clone()
        };
        let r_ok = run_doctor(&cfg_ok, &sysfs);
        let c_ok = r_ok
            .checks
            .iter()
            .find(|c| c.name == "remote_udp")
            .expect("remote_udp ok");
        assert_eq!(c_ok.status, "ok");
        assert!(c_ok.detail.contains("HMAC-SHA256 PSK loaded (32 bytes)"));
        assert!(c_ok.hint.is_none());

        // 3. Enabled with >4 targets, traversal hostname_override, and short PSK -> warn with chmod 600 hint
        let short_psk = base.join("short.psk");
        fs::write(&short_psk, b"too-short\n").expect("write short psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&short_psk, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }
        let cfg_bad = HwboxConfig {
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec![
                    "192.0.2.10:51400".to_string(),
                    "192.0.2.11:51400".to_string(),
                    "192.0.2.12:51400".to_string(),
                    "192.0.2.13:51400".to_string(),
                    "192.0.2.14:51400".to_string(),
                ],
                psk_file: Some(short_psk),
                hostname_override: Some("../evil".to_string()),
                send_every_n_frames: 1,
            },
            ..cfg_dis
        };
        let r_bad = run_doctor(&cfg_bad, &sysfs);
        let c_bad = r_bad
            .checks
            .iter()
            .find(|c| c.name == "remote_udp")
            .expect("remote_udp bad");
        assert_eq!(c_bad.status, "warn");
        assert!(c_bad.detail.contains("exceeds max 4"));
        assert!(c_bad.detail.contains("invalid hostname_override"));
        assert!(c_bad.detail.contains("psk_file invalid"));
        assert!(c_bad.hint.as_deref().unwrap_or("").contains("chmod 600"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_latency_headroom_and_cadence_thresholds() {
        // Comfortable headroom: 500ms vs 4000ms -> 12% used, 3500ms headroom -> no warnings
        let (t, hr, rec, warn, note) = evaluate_provider_latency(500, 4000);
        assert_eq!(t, 4000);
        assert_eq!(hr, 3500);
        assert!(rec.is_none());
        assert!(warn.is_none());
        assert!(note.is_none());

        // >= 55% used (2200ms / 4000ms = 55%) + >= 1400ms cadence note
        let (t2, hr2, rec2, warn2, note2) = evaluate_provider_latency(2200, 4000);
        assert_eq!(t2, 4000);
        assert_eq!(hr2, 1800);
        assert_eq!(rec2, Some(5500));
        let w2 = warn2.expect("tight headroom warning");
        assert!(w2.contains("[WARN] tight timeout headroom"));
        assert!(w2.contains("55% used"));
        assert!(w2.contains("timeout_ms >= 5500"));
        let n2 = note2.expect("low cadence note");
        assert!(n2.contains("low sampling density"));
        assert!(n2.contains("frames/10s"));

        // < 1500ms headroom (1000ms vs 2000ms = 50% used, headroom 1000ms < 1500ms) -> rec floored to 4000
        let (_t3, hr3, rec3, warn3, note3) = evaluate_provider_latency(1000, 2000);
        assert_eq!(hr3, 1000);
        assert_eq!(rec3, Some(4000));
        assert!(warn3.is_some());
        assert!(note3.is_none());

        // High timeout (10000ms) with 1400ms elapsed -> no headroom warning, but cadence note triggers
        let (_t4, hr4, rec4, warn4, note4) = evaluate_provider_latency(1400, 10_000);
        assert_eq!(hr4, 8600);
        assert!(rec4.is_none());
        assert!(warn4.is_none());
        assert!(note4.is_some());
    }

    #[test]
    fn doctor_pcie_aer_downgrades_to_info_under_apei_hest_firmware_first() {
        let base = temp_dir("hest-aer");
        let sysroot = base.join("sysroot");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };

        // Without HEST -> warn
        let sysfs_no_hest = RealSysfs::with_root(&sysroot);
        let r_no = run_doctor(&cfg, &sysfs_no_hest);
        let aer_no = r_no
            .checks
            .iter()
            .find(|c| c.name == "pcie_aer")
            .expect("pcie_aer check");
        assert_eq!(aer_no.status, "warn");
        assert!(aer_no.hint.is_some());

        // With ACPI HEST table -> info, hint = None
        let acpi_dir = sysroot.join("sys/firmware/acpi/tables");
        fs::create_dir_all(&acpi_dir).expect("mkdir acpi tables");
        fs::write(acpi_dir.join("HEST"), b"HEST\x28\x00\x00\x00").expect("write HEST");
        let sysfs_hest = RealSysfs::with_root(&sysroot);
        let r_yes = run_doctor(&cfg, &sysfs_hest);
        let aer_yes = r_yes
            .checks
            .iter()
            .find(|c| c.name == "pcie_aer")
            .expect("pcie_aer check");
        assert_eq!(aer_yes.status, "info");
        assert!(aer_yes.detail.contains("APEI/HEST firmware-first"));
        assert!(aer_yes.hint.is_none());

        // With sysfs PCIe AER counters -> ok (overrides HEST firmware-first fallback)
        let pci_dev = sysroot.join("sys/bus/pci/devices/0000_00_01.0");
        fs::create_dir_all(&pci_dev).expect("mkdir pci dev");
        fs::write(pci_dev.join("aer_dev_fatal"), "TOTAL_ERR_FATAL 0\n").expect("write aer");
        let r_ok = run_doctor(&cfg, &sysfs_hest);
        let aer_ok = r_ok
            .checks
            .iter()
            .find(|c| c.name == "pcie_aer")
            .expect("pcie_aer ok check");
        assert_eq!(aer_ok.status, "ok");
        assert!(aer_ok.detail.contains("1 PCIe device(s)"));
        assert!(aer_ok.hint.is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_kernel_cmdline_check_reports_ok_and_diagnostic_info_impacts() {
        let base = temp_dir("cmdline-check");
        let sysroot = base.join("sysroot");
        fs::create_dir_all(sysroot.join("proc")).expect("mkdir proc");
        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);

        // 1. Missing /proc/cmdline -> ok
        let r_missing = run_doctor(&cfg, &sysfs);
        let c_missing = r_missing
            .checks
            .iter()
            .find(|c| c.name == "kernel_cmdline")
            .expect("kernel_cmdline missing check");
        assert_eq!(c_missing.status, "ok");
        assert_eq!(
            c_missing.detail,
            "standard kernel boot parameters (no diagnostic-suppressing flags)"
        );
        assert!(c_missing.hint.is_none());

        // 2. Standard /proc/cmdline -> ok
        fs::write(
            sysroot.join("proc/cmdline"),
            "BOOT_IMAGE=/vmlinuz-sim root=/dev/mapper/root ro crashkernel=auto quiet\n",
        )
        .expect("write standard cmdline");
        let r_std = run_doctor(&cfg, &sysfs);
        let c_std = r_std
            .checks
            .iter()
            .find(|c| c.name == "kernel_cmdline")
            .expect("kernel_cmdline std check");
        assert_eq!(c_std.status, "ok");
        assert_eq!(
            c_std.detail,
            "standard kernel boot parameters (no diagnostic-suppressing flags)"
        );
        assert!(c_std.hint.is_none());

        // 3. Diagnostic-suppressing flags present -> info with concrete impacts
        fs::write(
            sysroot.join("proc/cmdline"),
            "root=/dev/sda1 idle=poll mce=ignore_ce nmi_watchdog=0 nosoftlockup noht\n",
        )
        .expect("write diagnostic cmdline");
        let r_diag = run_doctor(&cfg, &sysfs);
        let c_diag = r_diag
            .checks
            .iter()
            .find(|c| c.name == "kernel_cmdline")
            .expect("kernel_cmdline diag check");
        assert_eq!(c_diag.status, "info");
        assert!(c_diag.hint.is_none());
        for expected in [
            "idle=poll",
            "mce=ignore_ce",
            "nmi_watchdog=0",
            "nosoftlockup",
            "noht",
            "mce=ignore_ce suppresses correctable MCE warnings",
            "idle=poll pins Busy% near 100%",
            "nmi_watchdog=0 disables hard-lockup NMI detector",
            "nosoftlockup disables soft-lockup detector",
            "noht disables SMT/hyper-threading",
        ] {
            assert!(
                c_diag.detail.contains(expected),
                "kernel_cmdline detail missing '{expected}': {}",
                c_diag.detail
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_test_providers_extracts_oc_meta_from_telemetry_and_baseline_fallback() {
        let base = temp_dir("oc-meta-doc");
        let sysroot = base.join("sysroot");
        let providers_dir = base.join("providers.d");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&providers_dir).expect("mkdir providers");

        // 1. Telemetry payload directly carries OC metadata
        let tel_oc_json = base.join("tel_oc.json");
        fs::write(
            &tel_oc_json,
            r#"{"ok":true,"pkg_w":310.0,"oc":{"active":true,"vcore_offset_mv":-30,"co_profile":"all-core -25","bclk_mhz":102.0,"fclk_mhz":2100,"ppt_limit_w":450.0}}"#,
        )
        .expect("write tel_oc");
        let tel_oc_cmd = toml_cmd_array(&print_file_command(&tel_oc_json));
        fs::write(
            providers_dir.join("10-tel-oc.toml"),
            format!(
                "name = \"sim-tel-oc\"\n\
                 priority = 10\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 ok_pointer = \"/ok\"\n\
                 command = {tel_oc_cmd}\n\
                 [map]\n\
                 pkg_power_w = \"/pkg_w\"\n\
                 oc_active = \"/oc/active\"\n\
                 vcore_offset_mv = \"/oc/vcore_offset_mv\"\n\
                 co_profile = \"/oc/co_profile\"\n\
                 bclk_mhz = \"/oc/bclk_mhz\"\n\
                 fclk_mhz = \"/oc/fclk_mhz\"\n\
                 ppt_limit_w = \"/oc/ppt_limit_w\"\n"
            ),
        )
        .expect("write 10-tel-oc");

        // 2. Telemetry has NO OC metadata, but baseline_command DOES -> fallback extracts it
        let tel_plain = base.join("tel_plain.json");
        fs::write(&tel_plain, r#"{"ok":true,"pkg_w":240.0}"#).expect("write tel_plain");
        let base_oc = base.join("base_oc.json");
        fs::write(
            &base_oc,
            r#"{"ok":true,"oc":{"active":false,"vcore_offset_mv":-15,"co_profile":"per-core"}}"#,
        )
        .expect("write base_oc");
        let tel_plain_cmd = toml_cmd_array(&print_file_command(&tel_plain));
        let base_oc_cmd = toml_cmd_array(&print_file_command(&base_oc));
        fs::write(
            providers_dir.join("20-base-oc.toml"),
            format!(
                "name = \"sim-base-oc\"\n\
                 priority = 20\n\
                 enabled = true\n\
                 require_root_owned = false\n\
                 ok_pointer = \"/ok\"\n\
                 command = {tel_plain_cmd}\n\
                 baseline_command = {base_oc_cmd}\n\
                 [map]\n\
                 pkg_power_w = \"/pkg_w\"\n\
                 oc_active = \"/oc/active\"\n\
                 vcore_offset_mv = \"/oc/vcore_offset_mv\"\n\
                 co_profile = \"/oc/co_profile\"\n"
            ),
        )
        .expect("write 20-base-oc");

        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: vec![providers_dir],
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);
        let report = run_doctor_with_options(&cfg, &sysfs, true, &SystemClock);
        let tests = report.provider_tests.as_ref().expect("provider_tests");
        assert_eq!(tests.len(), 2);

        let t1 = tests
            .iter()
            .find(|t| t.name == "sim-tel-oc")
            .expect("sim-tel-oc");
        let oc1 = t1.oc_meta.as_ref().expect("telemetry oc_meta");
        assert_eq!(oc1.oc_active, Some(true));
        assert_eq!(oc1.vcore_offset_mv, Some(-30));
        assert_eq!(oc1.co_profile.as_deref(), Some("all-core -25"));
        assert_eq!(oc1.bclk_mhz, Some(102.0));
        assert_eq!(oc1.fclk_mhz, Some(2100));
        assert_eq!(oc1.ppt_limit_w, Some(450.0));
        let compact1 = format_oc_meta_compact(oc1);
        for tok in [
            "oc_active=true",
            "vcore_offset=-30mV",
            "co_profile=all-core -25",
            "bclk=102.0MHz",
            "fclk=2100MHz",
            "ppt=450.0W",
        ] {
            assert!(compact1.contains(tok), "missing {tok} in {compact1}");
        }

        let t2 = tests
            .iter()
            .find(|t| t.name == "sim-base-oc")
            .expect("sim-base-oc");
        let oc2 = t2.oc_meta.as_ref().expect("baseline fallback oc_meta");
        assert_eq!(oc2.oc_active, Some(false));
        assert_eq!(oc2.vcore_offset_mv, Some(-15));
        assert_eq!(oc2.co_profile.as_deref(), Some("per-core"));

        // Exercise human renderer cleanly
        print_human_report(&report);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_systemd_units_check_reports_info_warn_and_ok_zero_subprocess() {
        let base = temp_dir("systemd-units");
        let sysroot = base.join("sysroot");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        let cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);

        // 1. Not installed -> info, hint = None (never false-warns!)
        let r_none = run_doctor(&cfg, &sysfs);
        let c_none = r_none
            .checks
            .iter()
            .find(|c| c.name == "systemd_units")
            .expect("systemd_units check");
        assert_eq!(c_none.status, "info");
        assert_eq!(c_none.detail, "hwbox systemd units not installed");
        assert!(c_none.hint.is_none());

        // 2. Installed under usr/lib/systemd/system, neither enabled -> warn listing both units
        let unit_dir = sysroot.join("usr/lib/systemd/system");
        fs::create_dir_all(&unit_dir).expect("mkdir unit dir");
        fs::write(unit_dir.join("hwbox-watch.service"), "[Unit]\n").expect("write watch unit");

        let r_both_missing = run_doctor(&cfg, &sysfs);
        let c_both = r_both_missing
            .checks
            .iter()
            .find(|c| c.name == "systemd_units")
            .expect("systemd_units warn");
        assert_eq!(c_both.status, "warn");
        assert!(c_both.detail.contains("hwbox-watch.service"));
        assert!(c_both.detail.contains("hwbox-collect.service"));
        assert_eq!(
            c_both.hint.as_deref(),
            Some("systemctl enable hwbox-watch.service hwbox-collect.service && systemctl start hwbox-watch.service")
        );
        assert!(
            !c_both.hint.as_deref().unwrap_or("").contains("--now"),
            "EL7 systemd 219 lacks --now"
        );

        // 3. Only hwbox-watch.service enabled -> warn listing hwbox-collect.service only
        let wants_dir = sysroot.join("etc/systemd/system/multi-user.target.wants");
        fs::create_dir_all(&wants_dir).expect("mkdir wants dir");
        #[cfg(unix)]
        {
            // Absolute symlink into sysroot target verifies hermetic sandbox resolution.
            std::os::unix::fs::symlink(
                "/usr/lib/systemd/system/hwbox-watch.service",
                wants_dir.join("hwbox-watch.service"),
            )
            .expect("symlink watch wants");
        }
        #[cfg(not(unix))]
        {
            fs::write(wants_dir.join("hwbox-watch.service"), "").expect("write watch wants");
        }

        let r_partial = run_doctor(&cfg, &sysfs);
        let c_partial = r_partial
            .checks
            .iter()
            .find(|c| c.name == "systemd_units")
            .expect("systemd_units partial warn");
        assert_eq!(c_partial.status, "warn");
        assert!(!c_partial.detail.contains("hwbox-watch.service"));
        assert!(c_partial.detail.contains("hwbox-collect.service"));
        assert_eq!(
            c_partial.hint.as_deref(),
            Some("systemctl enable hwbox-watch.service hwbox-collect.service && systemctl start hwbox-watch.service")
        );

        // 4. Both enabled -> ok, hint = None
        fs::write(wants_dir.join("hwbox-collect.service"), "").expect("write collect wants");
        let r_ok = run_doctor(&cfg, &sysfs);
        let c_ok = r_ok
            .checks
            .iter()
            .find(|c| c.name == "systemd_units")
            .expect("systemd_units ok");
        assert_eq!(c_ok.status, "ok");
        assert!(c_ok.hint.is_none());

        #[cfg(unix)]
        {
            // 4b. Real Unix dangling symlink in wants/ must be rejected (warn, not ok!)
            let _ = fs::remove_file(wants_dir.join("hwbox-collect.service"));
            std::os::unix::fs::symlink(
                "/usr/lib/systemd/system/nonexistent-collect.service",
                wants_dir.join("hwbox-collect.service"),
            )
            .expect("symlink dangling collect");
            let r_dang = run_doctor(&cfg, &sysfs);
            let c_dang = r_dang
                .checks
                .iter()
                .find(|c| c.name == "systemd_units")
                .expect("systemd_units dangling");
            assert_eq!(c_dang.status, "warn");
            assert!(c_dang.detail.contains("hwbox-collect.service"));

            // 4c. Real Unix /dev/null mask on etc/systemd/system/hwbox-watch.service -> warn!
            let _ = fs::remove_file(wants_dir.join("hwbox-collect.service"));
            fs::write(wants_dir.join("hwbox-collect.service"), "").expect("restore collect");
            std::os::unix::fs::symlink(
                "/dev/null",
                sysroot.join("etc/systemd/system/hwbox-watch.service"),
            )
            .expect("mask watch unit");
            let r_mask = run_doctor(&cfg, &sysfs);
            let c_mask = r_mask
                .checks
                .iter()
                .find(|c| c.name == "systemd_units")
                .expect("systemd_units masked");
            assert_eq!(c_mask.status, "warn");
            assert!(c_mask.detail.contains("hwbox-watch.service"));
        }

        for check in &r_ok.checks {
            assert_no_bare_linux_paths(&check.detail);
            if let Some(ref hint) = check.hint {
                assert_no_bare_linux_paths(hint);
            }
        }

        // 5. Verify alternate systemd unit install locations (/lib and /etc) also trigger detection
        for alt_rel in [
            "lib/systemd/system/hwbox-watch.service",
            "etc/systemd/system/hwbox-watch.service",
        ] {
            let alt_root = base.join(alt_rel.replace('/', "_"));
            let alt_unit = alt_root.join(alt_rel);
            fs::create_dir_all(alt_unit.parent().expect("parent")).expect("mkdir alt unit");
            fs::write(&alt_unit, "[Unit]\n").expect("write alt unit");
            let alt_sysfs = RealSysfs::with_root(&alt_root);
            let r_alt = run_doctor(&cfg, &alt_sysfs);
            let c_alt = r_alt
                .checks
                .iter()
                .find(|c| c.name == "systemd_units")
                .expect("alt systemd_units");
            assert_eq!(c_alt.status, "warn", "expected warn for {alt_rel}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_systemd_units_rejects_dangling_symlinks_and_dev_null_masks_cross_platform() {
        use hwbox_os::OsError;
        use std::collections::{BTreeMap, BTreeSet};

        #[derive(Default)]
        struct LinkSysfs {
            files: BTreeSet<String>,
            links: BTreeMap<String, String>,
        }
        impl SysfsAccess for LinkSysfs {
            fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
                Err(OsError::NotFound(rel_path.to_string()))
            }
            fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
                Err(OsError::NotFound(rel_path.to_string()))
            }
            fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError> {
                Err(OsError::NotFound(rel_path.to_string()))
            }
            fn exists(&self, rel_path: &str) -> bool {
                let key = rel_path.trim_start_matches('/');
                self.files.contains(key)
            }
            fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
                let key = rel_path.trim_start_matches('/');
                self.links
                    .get(key)
                    .cloned()
                    .ok_or_else(|| OsError::NotFound(key.to_string()))
            }
        }

        let mut sysfs = LinkSysfs::default();
        sysfs
            .files
            .insert("usr/lib/systemd/system/hwbox-watch.service".to_string());
        sysfs
            .files
            .insert("usr/lib/systemd/system/hwbox-collect.service".to_string());

        // 1. Valid absolute symlinks inside sysfs root -> ok
        sysfs.links.insert(
            "etc/systemd/system/multi-user.target.wants/hwbox-watch.service".to_string(),
            "/usr/lib/systemd/system/hwbox-watch.service".to_string(),
        );
        sysfs.links.insert(
            "etc/systemd/system/multi-user.target.wants/hwbox-collect.service".to_string(),
            "/usr/lib/systemd/system/hwbox-collect.service".to_string(),
        );
        let ok = check_systemd_units(&sysfs);
        assert_eq!(ok.status, "ok");

        // 2. Dangling wants/ symlink pointing to nonexistent target -> warn!
        sysfs.links.insert(
            "etc/systemd/system/multi-user.target.wants/hwbox-collect.service".to_string(),
            "/usr/lib/systemd/system/deleted-unit.service".to_string(),
        );
        let dangling = check_systemd_units(&sysfs);
        assert_eq!(dangling.status, "warn");
        assert!(dangling.detail.contains("hwbox-collect.service"));
        assert!(!dangling.detail.contains("hwbox-watch.service"));

        // 3. wants/ symlink pointing to /dev/null -> warn!
        sysfs.links.insert(
            "etc/systemd/system/multi-user.target.wants/hwbox-collect.service".to_string(),
            "/dev/null".to_string(),
        );
        let wants_null = check_systemd_units(&sysfs);
        assert_eq!(wants_null.status, "warn");
        assert!(wants_null.detail.contains("hwbox-collect.service"));

        // 4. Relative wants/ symlink to ../../../dev/null -> warn!
        sysfs.links.insert(
            "etc/systemd/system/multi-user.target.wants/hwbox-collect.service".to_string(),
            "../../../dev/null".to_string(),
        );
        let wants_rel_null = check_systemd_units(&sysfs);
        assert_eq!(wants_rel_null.status, "warn");
        assert!(wants_rel_null.detail.contains("hwbox-collect.service"));

        // 5. Masked unit (`etc/systemd/system/hwbox-watch.service -> /dev/null`) overrides valid wants/!
        sysfs.links.insert(
            "etc/systemd/system/multi-user.target.wants/hwbox-collect.service".to_string(),
            "/usr/lib/systemd/system/hwbox-collect.service".to_string(),
        );
        sysfs.links.insert(
            "etc/systemd/system/hwbox-watch.service".to_string(),
            "/dev/null".to_string(),
        );
        let masked = check_systemd_units(&sysfs);
        assert_eq!(masked.status, "warn");
        assert!(masked.detail.contains("hwbox-watch.service"));
        assert!(!masked.detail.contains("hwbox-collect.service"));
        assert_eq!(
            masked.hint.as_deref(),
            Some("systemctl enable hwbox-watch.service hwbox-collect.service && systemctl start hwbox-watch.service")
        );
    }

    #[test]
    fn doctor_native_linux_provider_includes_sysfs_sensor_summary_and_backfill_flag() {
        let base = temp_dir("native-sensor-summary");
        let sysroot = base.join("sysroot");
        fs::create_dir_all(sysroot.join("sys/class/hwmon/hwmon0")).expect("mkdir hwmon0");
        fs::write(sysroot.join("sys/class/hwmon/hwmon0/name"), "k10temp\n").expect("write name");
        fs::write(
            sysroot.join("sys/class/hwmon/hwmon0/temp1_input"),
            "68500\n",
        )
        .expect("write temp1_input");
        fs::create_dir_all(sysroot.join("sys/devices/system/cpu/cpu0/cpufreq"))
            .expect("mkdir cpufreq");
        fs::write(
            sysroot.join("sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq"),
            "4200000\n",
        )
        .expect("write scaling_cur_freq");

        let sysfs = RealSysfs::with_root(&sysroot);
        let mut cfg = HwboxConfig {
            state_dir: base.join("state"),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: false,
            enable_sensors: false,
            ..HwboxConfig::default()
        };

        let r_en = run_doctor(&cfg, &sysfs);
        let nat_en = r_en
            .providers
            .iter()
            .find(|p| p.name == "native-linux")
            .expect("native-linux provider");
        assert_eq!(
            nat_en.detail,
            "pure-rust sysfs (hwmon_temp=k10temp, powercap=absent, cpufreq=ok; backfill_from_native_linux=enabled)"
        );

        cfg.telemetry.backfill_from_native_linux = false;
        let r_dis = run_doctor(&cfg, &sysfs);
        let nat_dis = r_dis
            .providers
            .iter()
            .find(|p| p.name == "native-linux")
            .expect("native-linux provider");
        assert_eq!(
            nat_dis.detail,
            "pure-rust sysfs (hwmon_temp=k10temp, powercap=absent, cpufreq=ok; backfill_from_native_linux=disabled)"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn doctor_blackbox_ring_rejects_non_regular_and_symlink_and_distinguishes_no_secret_read_context(
    ) {
        use crate::config::RemoteUdpConfig;

        let base = temp_dir("ring-and-psk-ctx");
        let sysroot = base.join("sysroot");
        let state_dir = base.join("state");
        fs::create_dir_all(&sysroot).expect("mkdir sysroot");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        // 0o600 short PSK file (proves zero open()/read() in both bundle and check contexts)
        let psk_path = base.join("ctx.psk");
        fs::write(&psk_path, b"SHORT").expect("write psk");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&psk_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let cfg = HwboxConfig {
            state_dir: state_dir.clone(),
            run_dir: base.join("run"),
            providers_dirs: Vec::new(),
            enable_turbostat: true,
            enable_sensors: true,
            remote_udp: RemoteUdpConfig {
                enabled: true,
                targets: vec!["192.0.2.10:51400".to_string()],
                psk_file: Some(psk_path),
                hostname_override: None,
                send_every_n_frames: 1,
            },
            ..HwboxConfig::default()
        };
        let sysfs = RealSysfs::with_root(&sysroot);

        // 1. P2-5c context distinction + P2-1 hermetic custom sysfs_root isolation
        let rep_bundle = run_doctor_no_secret_read(&cfg, &sysfs);
        let udp_bundle = rep_bundle
            .checks
            .iter()
            .find(|c| c.name == "remote_udp")
            .expect("remote_udp bundle");
        assert_eq!(udp_bundle.status, "ok");
        assert!(udp_bundle
            .detail
            .contains("contents not read during bundle"));

        let rep_check = run_doctor_no_secret_read_with_options(&cfg, &sysfs, false, &SystemClock);
        let udp_check = rep_check
            .checks
            .iter()
            .find(|c| c.name == "remote_udp")
            .expect("remote_udp check");
        assert_eq!(udp_check.status, "ok");
        assert!(udp_check.detail.contains("contents not read during check"));
        for pname in ["turbostat", "sensors"] {
            let p = rep_check
                .providers
                .iter()
                .find(|p| p.name == pname)
                .expect("provider entry");
            assert!(
                !p.available,
                "{pname} must be unavailable under custom root"
            );
            assert!(p.detail.contains("custom sysfs_root"));
        }

        // 2. P1-2: blackbox.ring directory -> warn; regular file -> ok; Unix symlink -> warn
        let ring_path = state_dir.join("blackbox.ring");
        fs::create_dir_all(&ring_path).expect("mkdir dir ring");
        let rep_dir = run_doctor_no_secret_read(&cfg, &sysfs);
        let ring_dir = rep_dir
            .checks
            .iter()
            .find(|c| c.name == "blackbox_ring")
            .expect("blackbox_ring dir");
        assert_eq!(ring_dir.status, "warn");
        assert!(ring_dir.detail.contains("not a regular file"));
        fs::remove_dir_all(&ring_path).expect("rm dir ring");

        fs::write(&ring_path, b"regular-ring").expect("write regular ring");
        let rep_reg = run_doctor_no_secret_read(&cfg, &sysfs);
        let ring_reg = rep_reg
            .checks
            .iter()
            .find(|c| c.name == "blackbox_ring")
            .expect("blackbox_ring reg");
        assert_eq!(ring_reg.status, "ok");
        fs::remove_file(&ring_path).expect("rm regular ring");

        #[cfg(unix)]
        {
            let target = base.join("real.ring");
            fs::write(&target, b"real").expect("write target");
            std::os::unix::fs::symlink(&target, &ring_path).expect("symlink ring");
            let rep_sym = run_doctor_no_secret_read(&cfg, &sysfs);
            let ring_sym = rep_sym
                .checks
                .iter()
                .find(|c| c.name == "blackbox_ring")
                .expect("blackbox_ring symlink");
            assert_eq!(ring_sym.status, "warn");
            assert!(ring_sym.detail.contains("symlink"));
            assert!(ring_sym.hint.is_some());
        }

        let _ = fs::remove_dir_all(&base);
    }

    fn assert_no_bare_linux_paths(text: &str) {
        for bare in [
            "sys/fs/pstore",
            "sys/firmware/",
            "sys/devices/",
            "sys/bus/",
            "sys/class/",
        ] {
            let mut search_from = 0;
            while let Some(pos) = text[search_from..].find(bare) {
                let abs = search_from + pos;
                let preceded_by_slash = abs > 0 && text.as_bytes()[abs - 1] == b'/';
                assert!(
                    preceded_by_slash,
                    "found bare Linux path '{bare}' without leading '/' in: {text}"
                );
                search_from = abs + bare.len();
            }
        }
    }
}

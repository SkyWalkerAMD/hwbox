//! `hwbox doctor` subcommand: readiness checks and actionable remediation hints.

use std::path::PathBuf;
use std::sync::Arc;

use hwbox_os::chipset_reset::{detect_lockdown_mode, is_lockdown_enforced};
use hwbox_os::pstore_kdump::{probe_kdump_dir, probe_rasdaemon_status, probe_watchdog_bootstatus};
use hwbox_os::sysfs::RealSysfs;
use hwbox_os::{SysfsAccess, SystemClock};
use serde::{Deserialize, Serialize};

use crate::config::HwboxConfig;
use crate::telemetry::{ProviderStatusInfo, TelemetryManager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub sysfs_root: String,
    pub state_dir: String,
    pub checks: Vec<DoctorCheck>,
    pub providers: Vec<ProviderStatusInfo>,
}

pub fn run(args: &[String]) -> i32 {
    let mut config_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            println!("Usage: hwbox doctor [--config PATH] [--json] [--state-dir DIR]");
            return 0;
        }
        if arg == "--json" {
            as_json = true;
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
    let report = run_doctor(&cfg, &sysfs);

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

pub fn run_doctor(cfg: &HwboxConfig, sysfs: &RealSysfs) -> DoctorReport {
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
    let aer_count = sysfs
        .list_dir("sys/bus/pci/devices")
        .map(|devs| {
            devs.into_iter()
                .filter(|bdf| {
                    sysfs.exists(&format!("sys/bus/pci/devices/{bdf}/aer_dev_fatal"))
                        || sysfs.exists(&format!("sys/bus/pci/devices/{bdf}/aer_dev_correctable"))
                })
                .count()
        })
        .unwrap_or(0);
    if aer_count > 0 {
        checks.push(DoctorCheck {
            name: "pcie_aer".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "{aer_count} PCIe device(s) under /sys/bus/pci/devices exposing AER counters"
            ),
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

    // 10. Blackbox state_dir & ring
    let ring_path = cfg.state_dir.join("blackbox.ring");
    if ring_path.is_file() {
        checks.push(DoctorCheck {
            name: "blackbox_ring".to_string(),
            status: "ok".to_string(),
            detail: format!("ring file present at {}", ring_path.display()),
            hint: None,
        });
    } else {
        checks.push(DoctorCheck {
            name: "blackbox_ring".to_string(),
            status: "info".to_string(),
            detail: format!("ring file not yet created at {}", ring_path.display()),
            hint: Some("Start `hwbox-watch.service` or run `hwbox watch --once`".to_string()),
        });
    }

    // 11. Telemetry provider discovery chain (read-only: never touch live watch ingest socket)
    let clock = Arc::new(SystemClock);
    let tm = TelemetryManager::new_readonly(cfg, clock);
    let providers = tm.discover_status();

    DoctorReport {
        sysfs_root: sysfs.root().to_string_lossy().to_string(),
        state_dir: cfg.state_dir.to_string_lossy().to_string(),
        checks,
        providers,
    }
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DOC_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn doctor_checks_all_subsystems_and_providers_on_fixture() {
        let n = DOC_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let base =
            std::env::temp_dir().join(format!("hwbox-doctor-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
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

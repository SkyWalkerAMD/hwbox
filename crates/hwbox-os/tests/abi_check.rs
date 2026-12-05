#![forbid(unsafe_code)]
//! ABI layout, ioctl encoding, security policy, and lockdown regression checks for `hwbox-os`.

use std::collections::BTreeMap;
use std::path::Path;

use hwbox_os::chipset_reset::{
    detect_lockdown_mode, is_lockdown_enforced, probe_chipset_reset, ChipsetPlatform,
    ChipsetResetReading, ChipsetResetStatus,
};
use hwbox_os::fs_atomic::{validate_exec_metadata, verify_trusted_executable, write_file_atomic};
use hwbox_os::ipmi_ioctl::{
    check_ipmi_open_policy, IPMI_BMC_CHANNEL, IPMI_CMD_TIMEOUT_MS, IPMI_IOC_MAGIC,
    IPMI_SESSION_DEADLINE_MS, IPMI_SYSTEM_INTERFACE_ADDR_TYPE, SET_GETS_EVENTS_DISABLE_VALUE,
};
use hwbox_os::nvme_ioctl::{
    build_get_log_page_cdw10, normalize_nvme_device_path, validate_log_page_len, NvmeAdminCmd,
    NVME_IOCTL_ADMIN_CMD, NVME_LOG_PAGE_RAE_BIT,
};
use hwbox_os::{OsError, ReadOnlyIpmiCmd, SysfsAccess};

#[derive(Default)]
struct MockSysfs {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeMap<String, Vec<String>>,
}

impl MockSysfs {
    fn put_text(&mut self, path: &str, text: &str) {
        self.files
            .insert(path.to_string(), text.as_bytes().to_vec());
    }

    fn put_bytes(&mut self, path: &str, bytes: Vec<u8>) {
        self.files.insert(path.to_string(), bytes);
    }

    fn put_dir(&mut self, path: &str, entries: &[&str]) {
        let mut sorted: Vec<String> = entries.iter().map(|s| (*s).to_string()).collect();
        sorted.sort();
        self.dirs.insert(path.to_string(), sorted);
    }
}

impl SysfsAccess for MockSysfs {
    fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
        let bytes = self.read_bytes(rel_path)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
        self.files
            .get(rel_path)
            .cloned()
            .ok_or_else(|| OsError::NotFound(rel_path.to_string()))
    }

    fn list_dir(&self, rel_path: &str) -> Result<Vec<String>, OsError> {
        self.dirs
            .get(rel_path)
            .cloned()
            .ok_or_else(|| OsError::NotFound(rel_path.to_string()))
    }

    fn exists(&self, rel_path: &str) -> bool {
        self.files.contains_key(rel_path) || self.dirs.contains_key(rel_path)
    }

    fn read_link(&self, rel_path: &str) -> Result<String, OsError> {
        Err(OsError::NotFound(rel_path.to_string()))
    }
}

#[test]
fn nvme_admin_cmd_abi_is_72_bytes_and_ioctl_matches_linux() {
    assert_eq!(std::mem::size_of::<NvmeAdminCmd>(), 72);
    assert_eq!(NVME_IOCTL_ADMIN_CMD, 0xC048_4E41);
}

#[test]
fn nvme_get_log_page_cdw10_always_enforces_rae_bit_15() {
    for lid in 0u8..=255u8 {
        for num_bytes in [4usize, 512, 4096, 65_536] {
            let cdw10 = build_get_log_page_cdw10(lid, num_bytes);
            assert_eq!(
                cdw10 & NVME_LOG_PAGE_RAE_BIT,
                1u32 << 15,
                "RAE=1 bit must always be set for lid={lid:#04x} num_bytes={num_bytes}"
            );
            assert_eq!((cdw10 & 0xFF) as u8, lid);
            assert_eq!((cdw10 >> 16) as usize, (num_bytes / 4) - 1);
        }
    }
    assert!(validate_log_page_len(0).is_err());
    assert!(validate_log_page_len(6).is_err());
    assert!(validate_log_page_len(65_540).is_err());
    assert!(validate_log_page_len(512).is_ok());

    assert_eq!(
        normalize_nvme_device_path("/dev/nvme0n1").unwrap(),
        "/dev/nvme0n1"
    );
    assert!(matches!(
        normalize_nvme_device_path("/dev/nvme0/sub"),
        Err(OsError::SecurityViolation(_))
    ));
    assert!(matches!(
        normalize_nvme_device_path("/dev/nvme/0"),
        Err(OsError::SecurityViolation(_))
    ));
}

#[test]
fn ipmi_whitelist_permits_only_6_readonly_commands_and_enforces_policy() {
    assert_eq!(IPMI_IOC_MAGIC, b'i');
    assert_eq!(IPMI_SYSTEM_INTERFACE_ADDR_TYPE, 0x0c);
    assert_eq!(IPMI_BMC_CHANNEL, 0x0f);
    assert_eq!(IPMI_CMD_TIMEOUT_MS, 2_000);
    assert_eq!(IPMI_SESSION_DEADLINE_MS, 15_000);
    assert_eq!(SET_GETS_EVENTS_DISABLE_VALUE, 0);

    let allowed = [
        ReadOnlyIpmiCmd::GetDeviceId,
        ReadOnlyIpmiCmd::GetChassisStatus,
        ReadOnlyIpmiCmd::GetSystemRestartCause,
        ReadOnlyIpmiCmd::GetSelInfo,
        ReadOnlyIpmiCmd::GetSelTime,
        ReadOnlyIpmiCmd::GetSelEntry { record_id: 0x0000 },
    ];
    for cmd in allowed {
        let (netfn, cmd_id, _) = check_ipmi_open_policy(0, cmd).unwrap();
        assert!(ReadOnlyIpmiCmd::is_whitelisted_pair(netfn, cmd_id));
        assert!(matches!(
            check_ipmi_open_policy(1, cmd),
            Err(OsError::SecurityViolation(_))
        ));
    }

    // Dangerous mutating IPMI commands must always be rejected.
    assert!(!ReadOnlyIpmiCmd::is_whitelisted_pair(0x00, 0x02)); // Chassis Control
    assert!(!ReadOnlyIpmiCmd::is_whitelisted_pair(0x0A, 0x47)); // Clear SEL
    assert!(!ReadOnlyIpmiCmd::is_whitelisted_pair(0x06, 0x02)); // Cold Reset BMC
    assert!(!ReadOnlyIpmiCmd::is_whitelisted_pair(0x06, 0x24)); // Set Watchdog Timer

    // Exhaustive scan over all 65,536 (netfn, cmd) pairs must match exactly 6 pairs.
    let mut allowed_count = 0usize;
    for netfn in 0u8..=255u8 {
        for cmd in 0u8..=255u8 {
            if ReadOnlyIpmiCmd::is_whitelisted_pair(netfn, cmd) {
                allowed_count += 1;
            }
        }
    }
    assert_eq!(allowed_count, 6);
}

#[test]
fn exec_metadata_enforces_root_mode_symlink_and_abs_rules() {
    assert!(validate_exec_metadata(true, false, true, 0, 0o755, true).is_ok());
    assert!(validate_exec_metadata(true, false, true, 0, 0o750, true).is_ok());
    assert!(validate_exec_metadata(true, false, true, 1001, 0o777, false).is_ok());

    assert!(matches!(
        validate_exec_metadata(false, false, true, 0, 0o755, true),
        Err(OsError::SecurityViolation(msg)) if msg.contains("absolute")
    ));
    assert!(matches!(
        validate_exec_metadata(true, true, false, 0, 0o755, true),
        Err(OsError::SecurityViolation(msg)) if msg.contains("symlink")
    ));
    assert!(matches!(
        validate_exec_metadata(true, false, false, 0, 0o755, true),
        Err(OsError::SecurityViolation(msg)) if msg.contains("regular file")
    ));
    assert!(matches!(
        validate_exec_metadata(true, false, true, 1000, 0o755, true),
        Err(OsError::SecurityViolation(msg)) if msg.contains("uid 0")
    ));
    assert!(matches!(
        validate_exec_metadata(true, false, true, 0, 0o775, true),
        Err(OsError::SecurityViolation(msg)) if msg.contains("0o022")
    ));
    assert!(matches!(
        validate_exec_metadata(true, false, true, 0, 0o757, true),
        Err(OsError::SecurityViolation(msg)) if msg.contains("0o022")
    ));

    // Relative path rejected immediately by verify_trusted_executable.
    assert!(matches!(
        verify_trusted_executable(Path::new("relative/bin"), false),
        Err(OsError::SecurityViolation(_))
    ));

    // Real temp regular file check.
    let tmp = std::env::temp_dir().join(format!("hwbox-exec-check-{}.bin", std::process::id()));
    write_file_atomic(&tmp, b"#!/bin/sh\n").unwrap();
    assert!(verify_trusted_executable(&tmp, false).is_ok());
    #[cfg(not(unix))]
    assert!(matches!(
        verify_trusted_executable(&tmp, true),
        Err(OsError::SecurityViolation(_))
    ));
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn chipset_reset_skips_on_integrity_and_confidentiality_lockdown() {
    for (raw, expected) in [
        ("none [integrity] confidentiality\n", "integrity"),
        ("none integrity [confidentiality]\n", "confidentiality"),
    ] {
        let mut sysfs = MockSysfs::default();
        sysfs.put_text("sys/kernel/security/lockdown", raw);
        sysfs.put_dir("sys/bus/pci/devices", &["0000:00:1f.0"]);
        sysfs.put_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        sysfs.put_text("sys/bus/pci/devices/0000:00:1f.0/device", "0x7a84\n");

        assert_eq!(detect_lockdown_mode(&sysfs), expected);
        assert!(is_lockdown_enforced(expected));
        assert_eq!(
            probe_chipset_reset(&sysfs),
            ChipsetResetStatus::SkippedLockdown {
                mode: expected.to_string(),
            }
        );
    }

    // When lockdown is [none], standalone Intel C620 PMC (00:1f.2, 0xA1A1) config decodes cleanly.
    let mut sysfs = MockSysfs::default();
    sysfs.put_text(
        "sys/kernel/security/lockdown",
        "[none] integrity confidentiality\n",
    );
    sysfs.put_dir("sys/bus/pci/devices", &["0000:00:1f.2"]);
    sysfs.put_text("sys/bus/pci/devices/0000:00:1f.2/vendor", "0x8086\n");
    sysfs.put_text("sys/bus/pci/devices/0000:00:1f.2/device", "0xa1a1\n");
    sysfs.put_text("sys/bus/pci/devices/0000:00:1f.2/class", "0x058000\n");
    let mut cfg = vec![0u8; 256];
    let reg: u32 = (1 << 1) | (1 << 17);
    cfg[0xA4..0xA8].copy_from_slice(&reg.to_le_bytes());
    sysfs.put_bytes("sys/bus/pci/devices/0000:00:1f.2/config", cfg);

    assert_eq!(
        probe_chipset_reset(&sysfs),
        ChipsetResetStatus::Ok(ChipsetResetReading {
            platform: ChipsetPlatform::IntelPch,
            bdf: "0000:00:1f.2".to_string(),
            vendor_id: 0x8086,
            device_id: 0xA1A1,
            status_reg: reg,
            gen_pmcon_a: Some(0),
            gen_pmcon_b: Some(reg),
            amd_s5_reset_status: None,
            watchdog_identity: None,
            watchdog_bootstatus: None,
            source: "pci_config_sysfs".to_string(),
            flags: vec!["PWR_FLR".to_string(), "SYSPWR_FLR".to_string()],
            raw_line: None,
        })
    );

    // Modern Intel eSPI 00:1f.0 (W790 0x7A8A, C741 Emmitsburg 0x1B81, Birch Stream 0x5795)
    // returns SkippedRequiresKernelInterface.
    for did in ["0x7a8a\n", "0x1b81\n", "0x5795\n"] {
        let mut espi = MockSysfs::default();
        espi.put_text(
            "sys/kernel/security/lockdown",
            "[none] integrity confidentiality\n",
        );
        espi.put_dir("sys/bus/pci/devices", &["0000:00:1f.0", "0000:00:1f.5"]);
        espi.put_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        espi.put_text("sys/bus/pci/devices/0000:00:1f.0/device", did);
        espi.put_text("sys/bus/pci/devices/0000:00:1f.0/class", "0x060100\n");
        espi.put_text("sys/bus/pci/devices/0000:00:1f.5/vendor", "0x8086\n");
        espi.put_text("sys/bus/pci/devices/0000:00:1f.5/device", "0x7aa4\n");
        espi.put_text("sys/bus/pci/devices/0000:00:1f.5/class", "0x0c8000\n");
        assert!(matches!(
            probe_chipset_reset(&espi),
            ChipsetResetStatus::SkippedRequiresKernelInterface { .. }
        ));
    }

    // AMD FCH MMIO-only device returns SkippedRequiresKernelInterface.
    let mut amd = MockSysfs::default();
    amd.put_text(
        "sys/kernel/security/lockdown",
        "[none] integrity confidentiality\n",
    );
    amd.put_dir("sys/bus/pci/devices", &["0000:00:14.0"]);
    amd.put_text("sys/bus/pci/devices/0000:00:14.0/vendor", "0x1022\n");
    amd.put_text("sys/bus/pci/devices/0000:00:14.0/device", "0x790b\n");
    assert!(matches!(
        probe_chipset_reset(&amd),
        ChipsetResetStatus::SkippedRequiresKernelInterface { .. }
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_ipmi_abi_sizes_and_ioctls_match_kernel_uapi() {
    use hwbox_os::ipmi_ioctl::{
        IpmiMsg, IpmiRecv, IpmiReq, IpmiSystemInterfaceAddr, IPMICTL_RECEIVE_MSG_TRUNC,
        IPMICTL_SEND_COMMAND, IPMICTL_SET_GETS_EVENTS_CMD,
    };

    #[cfg(target_arch = "x86_64")]
    {
        assert_eq!(std::mem::size_of::<IpmiSystemInterfaceAddr>(), 8);
        assert_eq!(std::mem::size_of::<IpmiMsg>(), 16);
        assert_eq!(std::mem::size_of::<IpmiReq>(), 40);
        assert_eq!(std::mem::size_of::<IpmiRecv>(), 48);
        assert_eq!(IPMICTL_SET_GETS_EVENTS_CMD, 0x8004_6910);
        assert_eq!(IPMICTL_SEND_COMMAND, 0x8028_690D);
        assert_eq!(IPMICTL_RECEIVE_MSG_TRUNC, 0xC030_690B);
    }

    let flag = hwbox_os::install_shutdown_signal_flag().unwrap();
    assert!(!flag.load(std::sync::atomic::Ordering::Acquire));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn non_linux_stubs_return_unsupported_platform() {
    use hwbox_os::ipmi_ioctl::LinuxIpmiDevice;
    use hwbox_os::kmsg_reader::KmsgReader;
    use hwbox_os::nvme_ioctl::LinuxNvmeDevice;
    use hwbox_os::NvmeTransport;

    assert_eq!(
        LinuxIpmiDevice::open_default().unwrap_err(),
        OsError::UnsupportedPlatform("ipmi_ioctl")
    );
    assert_eq!(
        LinuxNvmeDevice
            .identify_controller("/dev/nvme0")
            .unwrap_err(),
        OsError::UnsupportedPlatform("nvme_ioctl")
    );
    assert_eq!(
        LinuxNvmeDevice
            .get_log_page("/dev/nvme0", 0x02, 512)
            .unwrap_err(),
        OsError::UnsupportedPlatform("nvme_ioctl")
    );
    assert_eq!(
        KmsgReader::open().unwrap_err(),
        OsError::UnsupportedPlatform("kmsg_reader")
    );

    let flag = hwbox_os::install_shutdown_signal_flag().unwrap();
    assert!(!flag.load(std::sync::atomic::Ordering::Acquire));
}

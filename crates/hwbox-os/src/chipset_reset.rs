//! Lockdown-aware read-only Intel PCH and AMD FCH chipset reset status probe.
//!
//! Strictly uses read-only sysfs PCI configuration space (bounded to 256 bytes on whitelisted
//! Intel PCH devices), read-only sysfs attributes, watchdog bootstatus, and kernel logs; never
//! accesses raw physical memory or legacy I/O ports.

use serde::{Deserialize, Serialize};

use crate::sysfs::probe_watchdog_devices;
use crate::traits::{OsError, SysfsAccess};

const VENDOR_INTEL: u16 = 0x8086;
const VENDOR_AMD: u16 = 0x1022;

/// Bounded read cap for Intel PCH PCI configuration space (`GEN_PMCON_A`/`GEN_PMCON_B` reside at
/// offsets `0xA0..0xA8`).
pub const PCI_CONFIG_BOUNDED_READ_BYTES: usize = 256;

/// Minimum PCI configuration space size needed to read `GEN_PMCON_A` (`0xA0..0xA4`) and
/// `GEN_PMCON_B` (`0xA4..0xA8`).
const MIN_PMC_CONFIG_LEN: usize = 0xA8;

/// Chipset hardware platform family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChipsetPlatform {
    IntelPch,
    AmdFch,
}

/// Decoded read-only chipset reset status register snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChipsetResetReading {
    pub platform: ChipsetPlatform,
    pub bdf: String,
    pub vendor_id: u16,
    pub device_id: u16,
    pub status_reg: u32,
    pub gen_pmcon_a: Option<u32>,
    pub gen_pmcon_b: Option<u32>,
    pub amd_s5_reset_status: Option<u32>,
    pub watchdog_identity: Option<String>,
    pub watchdog_bootstatus: Option<u32>,
    pub source: String,
    pub flags: Vec<String>,
}

/// Outcome of probing chipset reset registers in read-only mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChipsetResetStatus {
    Ok(ChipsetResetReading),
    PermissionDenied { bdf: String, reason: String },
    SkippedLockdown { mode: String },
    SkippedRequiresKernelInterface { reason: String },
    Unavailable { reason: String },
}

/// Read `sys/kernel/security/lockdown` and return the active bracketed mode (`"none"`,
/// `"integrity"`, `"confidentiality"`). Defaults to `"none"` when unavailable.
pub fn detect_lockdown_mode(sysfs: &dyn SysfsAccess) -> String {
    let Ok(content) = sysfs.read_to_string("sys/kernel/security/lockdown") else {
        return "none".to_string();
    };
    for token in content.split_whitespace() {
        if let Some(inner) = token.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if !inner.is_empty() {
                return inner.to_ascii_lowercase();
            }
        }
    }
    "none".to_string()
}

/// Return `true` when kernel lockdown is enforced (`integrity` or `confidentiality`).
pub fn is_lockdown_enforced(mode: &str) -> bool {
    matches!(
        mode.trim().to_ascii_lowercase().as_str(),
        "integrity" | "confidentiality"
    )
}

fn parse_hex_u16(text: &str) -> Option<u16> {
    let trimmed = text.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u16::from_str_radix(hex, 16).ok()
}

fn parse_hex_u32(text: &str) -> Option<u32> {
    let trimmed = text.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u32::from_str_radix(hex, 16).ok()
}

fn parse_u32_hex_or_dec(text: &str) -> Option<u32> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

/// Return `true` when `(vendor_id, device_id, pci_class)` matches a whitelisted Intel PCH LPC/eSPI
/// or PMC device whose `GEN_PMCON_A`/`GEN_PMCON_B` registers are safely readable from PCI config
/// space (`0xA0..0xA8`).
pub fn is_whitelisted_intel_pch(vendor_id: u16, device_id: u16, pci_class: Option<u32>) -> bool {
    if vendor_id != VENDOR_INTEL {
        return false;
    }
    if let Some(cls) = pci_class {
        let base_sub = cls & 0xFFFF00;
        if base_sub != 0x060100 && base_sub != 0x0C8000 {
            return false;
        }
    }
    matches!(
        device_id,
        0x8D40..=0x8D5F                                             // C610/X99 Wellsburg
            | 0xA1C0..=0xA1DF | 0xA1A1                              // C620 Lewisburg
            | 0x1BC0..=0x1BDF | 0x1B81 | 0x1BA1                     // C741 Emmitsburg / Eagle Stream
            | 0xE400..=0xE41F | 0xE421                              // Birch Stream
            | 0x4380..=0x439F | 0x43A1                              // 500-series
            | 0x7A80..=0x7A9F | 0x7AA1 | 0x5180..=0x519F | 0x51A1   // 600-series (includes 0x7A84)
            | 0x7A00..=0x7A1F | 0x7A21                              // 700-series / W790
            | 0xAE00..=0xAE1F | 0xAE21 | 0x7F00..=0x7F1F | 0x7F21   // 800-series / W890
    )
}

/// Return `true` when `(vendor_id, device_id)` matches a whitelisted AMD FCH SMBus/LPC device.
pub fn is_whitelisted_amd_fch(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == VENDOR_AMD && matches!(device_id, 0x790B | 0x790E | 0x780B | 0x780E)
}

fn decode_intel_pmcon_flags(gen_pmcon_a: u32, gen_pmcon_b: u32) -> Vec<String> {
    let mut flags = Vec::new();
    if (gen_pmcon_b & (1 << 1)) != 0 {
        flags.push("PWR_FLR".to_string());
    }
    if (gen_pmcon_b & (1 << 5)) != 0 || (gen_pmcon_a & (1 << 14)) != 0 {
        flags.push("SUS_PWR_FLR".to_string());
    }
    if (gen_pmcon_b & (1 << 2)) != 0 {
        flags.push("RTC_PWR_STS".to_string());
    }
    if (gen_pmcon_b & (1 << 16)) != 0 || (gen_pmcon_a & (1 << 9)) != 0 {
        flags.push("HOST_RST_STS".to_string());
    }
    if (gen_pmcon_b & (1 << 9)) != 0 || (gen_pmcon_a & (1 << 16)) != 0 {
        flags.push("GEN_RST_STS".to_string());
    }
    if (gen_pmcon_a & (1 << 23)) != 0 {
        flags.push("DISB".to_string());
    }
    if (gen_pmcon_b & (1 << 17)) != 0 {
        flags.push("SYSPWR_FLR".to_string());
    }
    if (gen_pmcon_b & (1 << 18)) != 0 {
        flags.push("GLOBAL_RST_OR_THERMTRIP".to_string());
    }
    flags
}

fn decode_amd_s5_flags(raw: u32) -> Vec<String> {
    let bits: [(u32, &str); 12] = [
        (2, "THERMAL_TRIP"),
        (4, "USER_RESET"),
        (9, "FAIL_BOOT_RST"),
        (16, "PIN_RST"),
        (17, "POWER_BTN"),
        (18, "SHUTDOWN"),
        (21, "WATCHDOG_RST"),
        (22, "SOFTWARE_RST"),
        (24, "SYNC_FLOOD"),
        (25, "MP1_WDT"),
        (27, "PWR_GOOD_FAIL"),
        (29, "INT_THERMAL_TRIP"),
    ];
    let mut flags = Vec::new();
    for (bit, name) in bits {
        if (raw & (1u32 << bit)) != 0 {
            flags.push(name.to_string());
        }
    }
    flags
}

fn extract_hex_after_marker(line: &str, marker_lower: &str) -> Option<u32> {
    let lower = line.to_ascii_lowercase();
    let idx = lower.find(marker_lower)?;
    let rest = &line[idx + marker_lower.len()..];
    let trimmed = rest.trim_start_matches([' ', '\t', '=', ':']);
    let token: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_hexdigit() || *c == 'x' || *c == 'X')
        .collect();
    if token.is_empty() {
        return None;
    }
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(&token);
    if hex.is_empty() {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

fn extract_amd_s5_from_log_lines(lines: &[String]) -> Option<u32> {
    let mut saw_sync_flood = false;
    for line in lines {
        if let Some(val) = extract_hex_after_marker(line, "s5_reset_status")
            .or_else(|| extract_hex_after_marker(line, "pmxc0"))
        {
            if val != u32::MAX {
                return Some(val);
            }
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("syncflood")
            || lower.contains("sync flood")
            || lower.contains("sync_flood")
        {
            saw_sync_flood = true;
        }
    }
    saw_sync_flood.then_some(1u32 << 24)
}

fn read_amd_s5_sysfs_attr(sysfs: &dyn SysfsAccess, bdf: &str) -> Option<u32> {
    let candidates = [
        format!("sys/bus/pci/devices/{bdf}/s5_reset_status"),
        "sys/firmware/acpi/s5_reset_status".to_string(),
        "hwbox_fixture/chipset/amd_s5_reset_status".to_string(),
    ];
    for path in &candidates {
        if let Ok(raw) = sysfs.read_to_string(path) {
            if let Some(val) = parse_u32_hex_or_dec(&raw) {
                if val != u32::MAX {
                    return Some(val);
                }
            }
        }
    }
    if let Ok(entries) = sysfs.list_dir("sys/devices/platform") {
        for entry in entries {
            if !entry.starts_with("AMDI") {
                continue;
            }
            let path = format!("sys/devices/platform/{entry}/s5_reset_status");
            if let Ok(raw) = sysfs.read_to_string(&path) {
                if let Some(val) = parse_u32_hex_or_dec(&raw) {
                    if val != u32::MAX {
                        return Some(val);
                    }
                }
            }
        }
    }
    None
}

/// Probe chipset reset status registers through safe read-only sysfs/watchdog/log sources only.
///
/// Immediately returns [`ChipsetResetStatus::SkippedLockdown`] when Linux kernel lockdown is
/// enforced (`integrity` or `confidentiality`).
pub fn probe_chipset_reset(sysfs: &dyn SysfsAccess) -> ChipsetResetStatus {
    probe_chipset_reset_with_logs(sysfs, &[])
}

/// Probe chipset reset status registers with optional kernel/journal log lines (used to extract
/// AMD FCH `S5_RESET_STATUS` / `PMxC0` / `SyncFlood` messages without accessing raw physical
/// memory or legacy I/O ports).
pub fn probe_chipset_reset_with_logs(
    sysfs: &dyn SysfsAccess,
    log_lines: &[String],
) -> ChipsetResetStatus {
    // STEP 1: Enforce kernel lockdown gate before touching any PCI device files.
    let mode = detect_lockdown_mode(sysfs);
    if is_lockdown_enforced(&mode) {
        return ChipsetResetStatus::SkippedLockdown { mode };
    }

    // STEP 2: Scan PCI devices via read-only sysfs.
    let devices = match sysfs.list_dir("sys/bus/pci/devices") {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => {
            return ChipsetResetStatus::Unavailable {
                reason: "no PCI devices present under sys/bus/pci/devices".to_string(),
            };
        }
        Err(err) => {
            return ChipsetResetStatus::Unavailable {
                reason: format!("unable to enumerate PCI devices: {err}"),
            };
        }
    };

    let watchdogs = probe_watchdog_devices(sysfs);
    let mut fallback_kernel_interface_reason: Option<String> = None;

    for bdf in devices {
        let vendor_str = match sysfs.read_to_string(&format!("sys/bus/pci/devices/{bdf}/vendor")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let device_str = match sysfs.read_to_string(&format!("sys/bus/pci/devices/{bdf}/device")) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let (Some(vendor_id), Some(device_id)) =
            (parse_hex_u16(&vendor_str), parse_hex_u16(&device_str))
        else {
            continue;
        };
        let pci_class = sysfs
            .read_to_string(&format!("sys/bus/pci/devices/{bdf}/class"))
            .ok()
            .and_then(|s| parse_hex_u32(&s));

        if is_whitelisted_intel_pch(vendor_id, device_id, pci_class) {
            let cfg_path = format!("sys/bus/pci/devices/{bdf}/config");
            let config = match sysfs.read_bytes_bounded(&cfg_path, PCI_CONFIG_BOUNDED_READ_BYTES) {
                Ok(bytes) => bytes,
                Err(OsError::PermissionDenied(_)) => {
                    return ChipsetResetStatus::PermissionDenied {
                        bdf: bdf.clone(),
                        reason: format!(
                            "permission denied reading PCI config for {bdf}; run as root for Intel PCH reset status"
                        ),
                    };
                }
                Err(err) => {
                    return ChipsetResetStatus::Unavailable {
                        reason: format!("failed to read PCI config for {bdf}: {err}"),
                    };
                }
            };

            if config.len() < MIN_PMC_CONFIG_LEN {
                return ChipsetResetStatus::SkippedRequiresKernelInterface {
                    reason: format!(
                        "PCI config for {bdf} has only {} bytes (< {MIN_PMC_CONFIG_LEN}); extended PMC registers require privileged or kernel interface",
                        config.len()
                    ),
                };
            }

            let gen_pmcon_a =
                u32::from_le_bytes([config[0xA0], config[0xA1], config[0xA2], config[0xA3]]);
            let gen_pmcon_b =
                u32::from_le_bytes([config[0xA4], config[0xA5], config[0xA6], config[0xA7]]);

            if gen_pmcon_b == u32::MAX {
                return ChipsetResetStatus::Unavailable {
                    reason: format!("invalid PCI config register value 0xffffffff for {bdf}"),
                };
            }

            let itco = watchdogs
                .iter()
                .find(|w| w.identity.to_ascii_lowercase().contains("itco"));
            let watchdog_identity = itco.map(|w| w.identity.clone());
            let watchdog_bootstatus = itco.and_then(|w| w.bootstatus);
            let flags = decode_intel_pmcon_flags(gen_pmcon_a, gen_pmcon_b);

            return ChipsetResetStatus::Ok(ChipsetResetReading {
                platform: ChipsetPlatform::IntelPch,
                bdf,
                vendor_id,
                device_id,
                status_reg: gen_pmcon_b,
                gen_pmcon_a: Some(gen_pmcon_a),
                gen_pmcon_b: Some(gen_pmcon_b),
                amd_s5_reset_status: None,
                watchdog_identity,
                watchdog_bootstatus,
                source: "pci_config_sysfs".to_string(),
                flags,
            });
        }

        if is_whitelisted_amd_fch(vendor_id, device_id) {
            let sysfs_s5 = read_amd_s5_sysfs_attr(sysfs, &bdf);

            let sp5100 = watchdogs
                .iter()
                .find(|w| w.identity.to_ascii_lowercase().contains("sp5100"));
            let watchdog_identity = sp5100.map(|w| w.identity.clone());
            let watchdog_bootstatus = sp5100.and_then(|w| w.bootstatus);
            let has_wdt_status = watchdog_bootstatus.is_some_and(|v| v != 0);

            let mut combined_logs: Vec<String> = log_lines.to_vec();
            if let Ok(fixture_log) = sysfs.read_to_string("hwbox_fixture/chipset/amd_kmsg.log") {
                combined_logs.extend(fixture_log.lines().map(ToOwned::to_owned));
            }
            let log_s5 = extract_amd_s5_from_log_lines(&combined_logs);

            let (amd_s5, source) = if let Some(val) = sysfs_s5 {
                (Some(val), Some("amd_sysfs"))
            } else if let Some(val) = log_s5 {
                (Some(val), Some("amd_kmsg_log"))
            } else if has_wdt_status {
                (None, Some("watchdog_bootstatus"))
            } else {
                (None, None)
            };

            if let Some(src) = source {
                let flags = amd_s5.map(decode_amd_s5_flags).unwrap_or_default();
                return ChipsetResetStatus::Ok(ChipsetResetReading {
                    platform: ChipsetPlatform::AmdFch,
                    bdf,
                    vendor_id,
                    device_id,
                    status_reg: amd_s5.unwrap_or(0),
                    gen_pmcon_a: None,
                    gen_pmcon_b: None,
                    amd_s5_reset_status: amd_s5,
                    watchdog_identity,
                    watchdog_bootstatus,
                    source: src.to_string(),
                    flags,
                });
            }

            if fallback_kernel_interface_reason.is_none() {
                fallback_kernel_interface_reason = Some(format!(
                    "AMD FCH device {bdf} ({vendor_id:#06x}:{device_id:#06x}) exposes S5 reset status via MMIO only; requires dedicated kernel interface"
                ));
            }
        }
    }

    if let Some(reason) = fallback_kernel_interface_reason {
        return ChipsetResetStatus::SkippedRequiresKernelInterface { reason };
    }

    ChipsetResetStatus::Unavailable {
        reason: "no whitelisted chipset PMC/LPC device found".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemSysfs {
        files: BTreeMap<String, Vec<u8>>,
        dirs: BTreeMap<String, Vec<String>>,
        denied_paths: BTreeSet<String>,
        opened_paths: Mutex<Vec<String>>,
    }

    impl MemSysfs {
        fn insert_text(&mut self, path: &str, text: &str) {
            self.files
                .insert(path.to_string(), text.as_bytes().to_vec());
        }

        fn insert_bytes(&mut self, path: &str, bytes: Vec<u8>) {
            self.files.insert(path.to_string(), bytes);
        }

        fn insert_dir(&mut self, path: &str, entries: &[&str]) {
            let mut list: Vec<String> = entries.iter().map(|s| (*s).to_string()).collect();
            list.sort();
            self.dirs.insert(path.to_string(), list);
        }

        fn deny(&mut self, path: &str) {
            self.denied_paths.insert(path.to_string());
        }

        fn was_opened(&self, path: &str) -> bool {
            self.opened_paths
                .lock()
                .expect("lock")
                .iter()
                .any(|p| p == path)
        }
    }

    impl SysfsAccess for MemSysfs {
        fn read_to_string(&self, rel_path: &str) -> Result<String, OsError> {
            let bytes = self.read_bytes(rel_path)?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }

        fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, OsError> {
            self.opened_paths
                .lock()
                .expect("lock")
                .push(rel_path.to_string());
            if self.denied_paths.contains(rel_path) {
                return Err(OsError::PermissionDenied(rel_path.to_string()));
            }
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
    fn whitelist_checks_intel_families_and_amd_fch_strictly() {
        // Intel C610/C620/C741/Birch/500/600/700/800 families
        for did in [
            0x8D44, 0xA1C1, 0xA1A1, 0x1BC8, 0x1B81, 0x1BA1, 0xE401, 0xE421, 0x4385, 0x43A1, 0x7A84,
            0x7AA1, 0x51A1, 0x7A04, 0x7A21, 0xAE01, 0x7F21,
        ] {
            assert!(is_whitelisted_intel_pch(0x8086, did, Some(0x060100)));
            assert!(is_whitelisted_intel_pch(0x8086, did, Some(0x0C8000)));
            assert!(is_whitelisted_intel_pch(0x8086, did, None));
            // Wrong PCI class (e.g. Ethernet controller 0x020000) must be rejected
            assert!(!is_whitelisted_intel_pch(0x8086, did, Some(0x020000)));
        }
        assert!(!is_whitelisted_intel_pch(0x8086, 0x1234, Some(0x060100)));
        assert!(!is_whitelisted_intel_pch(0x1022, 0x7A84, Some(0x060100)));

        // AMD FCH SMBus/LPC IDs
        for did in [0x790B, 0x790E, 0x780B, 0x780E] {
            assert!(is_whitelisted_amd_fch(0x1022, did));
        }
        assert!(!is_whitelisted_amd_fch(0x1022, 0x1480));
        assert!(!is_whitelisted_amd_fch(0x8086, 0x790B));
    }

    #[test]
    fn skips_immediately_under_lockdown() {
        let mut fs = MemSysfs::default();
        fs.insert_text(
            "sys/kernel/security/lockdown",
            "none [integrity] confidentiality\n",
        );
        fs.insert_dir("sys/bus/pci/devices", &["0000:00:1f.0"]);
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", "0x7a84\n");

        assert_eq!(detect_lockdown_mode(&fs), "integrity");
        assert!(is_lockdown_enforced("integrity"));
        assert!(is_lockdown_enforced("confidentiality"));
        assert!(!is_lockdown_enforced("none"));
        assert_eq!(
            probe_chipset_reset(&fs),
            ChipsetResetStatus::SkippedLockdown {
                mode: "integrity".to_string()
            }
        );
        assert!(!fs.was_opened("sys/bus/pci/devices/0000:00:1f.0/config"));
    }

    #[test]
    fn decodes_intel_c620_c741_700_series_disb_pwr_flr_and_itco_wdt() {
        let mut fs = MemSysfs::default();
        fs.insert_text(
            "sys/kernel/security/lockdown",
            "[none] integrity confidentiality\n",
        );
        fs.insert_dir("sys/bus/pci/devices", &["0000:00:1f.0"]);
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", "0x1bc8\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/class", "0x060100\n");

        let mut cfg = vec![0u8; 4096];
        let pmcon_a: u32 = 1 << 23; // DISB
        let pmcon_b: u32 = (1 << 1) | (1 << 16); // PWR_FLR | HOST_RST_STS
        cfg[0xA0..0xA4].copy_from_slice(&pmcon_a.to_le_bytes());
        cfg[0xA4..0xA8].copy_from_slice(&pmcon_b.to_le_bytes());
        fs.insert_bytes("sys/bus/pci/devices/0000:00:1f.0/config", cfg);

        fs.insert_dir("sys/class/watchdog", &["watchdog0"]);
        fs.insert_text("sys/class/watchdog/watchdog0/identity", "iTCO_wdt\n");
        fs.insert_text("sys/class/watchdog/watchdog0/bootstatus", "0x20\n");

        let status = probe_chipset_reset(&fs);
        assert_eq!(
            status,
            ChipsetResetStatus::Ok(ChipsetResetReading {
                platform: ChipsetPlatform::IntelPch,
                bdf: "0000:00:1f.0".to_string(),
                vendor_id: 0x8086,
                device_id: 0x1BC8,
                status_reg: pmcon_b,
                gen_pmcon_a: Some(pmcon_a),
                gen_pmcon_b: Some(pmcon_b),
                amd_s5_reset_status: None,
                watchdog_identity: Some("iTCO_wdt".to_string()),
                watchdog_bootstatus: Some(0x20),
                source: "pci_config_sysfs".to_string(),
                flags: vec![
                    "PWR_FLR".to_string(),
                    "HOST_RST_STS".to_string(),
                    "DISB".to_string(),
                ],
            })
        );
    }

    #[test]
    fn non_whitelisted_device_config_is_never_opened_and_permission_denied_degrades() {
        let mut fs = MemSysfs::default();
        fs.insert_dir("sys/bus/pci/devices", &["0000:01:00.0"]);
        fs.insert_text("sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n");
        fs.insert_text("sys/bus/pci/devices/0000:01:00.0/device", "0x26b5\n");
        fs.insert_text("sys/bus/pci/devices/0000:01:00.0/class", "0x030200\n");
        fs.insert_bytes("sys/bus/pci/devices/0000:01:00.0/config", vec![0u8; 256]);

        assert!(matches!(
            probe_chipset_reset(&fs),
            ChipsetResetStatus::Unavailable { .. }
        ));
        assert!(
            !fs.was_opened("sys/bus/pci/devices/0000:01:00.0/config"),
            "non-whitelisted PCI config must NEVER be opened"
        );

        // Whitelisted Intel PCH with EACCES -> PermissionDenied
        let mut denied = MemSysfs::default();
        denied.insert_dir("sys/bus/pci/devices", &["0000:00:1f.0"]);
        denied.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        denied.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", "0xa1c1\n");
        denied.insert_text("sys/bus/pci/devices/0000:00:1f.0/class", "0x060100\n");
        denied.deny("sys/bus/pci/devices/0000:00:1f.0/config");

        assert!(matches!(
            probe_chipset_reset(&denied),
            ChipsetResetStatus::PermissionDenied { ref bdf, .. } if bdf == "0000:00:1f.0"
        ));
    }

    #[test]
    fn amd_fch_supports_sysfs_logs_sp5100_tco_and_mmio_only_skipped() {
        // 1. AMD FCH MMIO-only (no sysfs attr, no logs, no sp5100 bootstatus) -> SkippedRequiresKernelInterface
        let mut mmio = MemSysfs::default();
        mmio.insert_dir("sys/bus/pci/devices", &["0000:00:14.0"]);
        mmio.insert_text("sys/bus/pci/devices/0000:00:14.0/vendor", "0x1022\n");
        mmio.insert_text("sys/bus/pci/devices/0000:00:14.0/device", "0x790b\n");
        assert!(matches!(
            probe_chipset_reset(&mmio),
            ChipsetResetStatus::SkippedRequiresKernelInterface { .. }
        ));
        assert!(
            !mmio.was_opened("sys/bus/pci/devices/0000:00:14.0/config"),
            "AMD FCH config must not be opened"
        );

        // 2. AMD FCH with read-only sysfs attribute (SyncFlood + ThermalTrip)
        let mut sysfs_amd = MemSysfs::default();
        sysfs_amd.insert_dir("sys/bus/pci/devices", &["0000:00:14.3"]);
        sysfs_amd.insert_text("sys/bus/pci/devices/0000:00:14.3/vendor", "0x1022\n");
        sysfs_amd.insert_text("sys/bus/pci/devices/0000:00:14.3/device", "0x790e\n");
        sysfs_amd.insert_text(
            "sys/bus/pci/devices/0000:00:14.3/s5_reset_status",
            "0x01000004\n",
        );
        let ChipsetResetStatus::Ok(reading) = probe_chipset_reset(&sysfs_amd) else {
            panic!("expected Ok from AMD sysfs attr");
        };
        assert_eq!(reading.platform, ChipsetPlatform::AmdFch);
        assert_eq!(reading.source, "amd_sysfs");
        assert_eq!(reading.amd_s5_reset_status, Some(0x0100_0004));
        assert!(reading.flags.contains(&"SYNC_FLOOD".to_string()));
        assert!(reading.flags.contains(&"THERMAL_TRIP".to_string()));

        // 3. AMD FCH with kmsg/journal log extraction
        let logs = vec!["kernel: amd_fch: S5_RESET_STATUS=0x28000000".to_string()];
        let ChipsetResetStatus::Ok(log_reading) = probe_chipset_reset_with_logs(&mmio, &logs)
        else {
            panic!("expected Ok from AMD kmsg log");
        };
        assert_eq!(log_reading.source, "amd_kmsg_log");
        assert_eq!(log_reading.amd_s5_reset_status, Some(0x2800_0000));
        assert!(log_reading.flags.contains(&"PWR_GOOD_FAIL".to_string()));
        assert!(log_reading.flags.contains(&"INT_THERMAL_TRIP".to_string()));

        // 4. AMD FCH with sp5100_tco watchdog bootstatus fallback
        let mut wdt_amd = MemSysfs::default();
        wdt_amd.insert_dir("sys/bus/pci/devices", &["0000:00:14.0"]);
        wdt_amd.insert_text("sys/bus/pci/devices/0000:00:14.0/vendor", "0x1022\n");
        wdt_amd.insert_text("sys/bus/pci/devices/0000:00:14.0/device", "0x790b\n");
        wdt_amd.insert_dir("sys/class/watchdog", &["watchdog0"]);
        wdt_amd.insert_text("sys/class/watchdog/watchdog0/identity", "sp5100_tco\n");
        wdt_amd.insert_text("sys/class/watchdog/watchdog0/bootstatus", "0x20\n");
        let ChipsetResetStatus::Ok(wdt_reading) = probe_chipset_reset(&wdt_amd) else {
            panic!("expected Ok from sp5100_tco");
        };
        assert_eq!(wdt_reading.source, "watchdog_bootstatus");
        assert_eq!(wdt_reading.watchdog_identity.as_deref(), Some("sp5100_tco"));
        assert_eq!(wdt_reading.watchdog_bootstatus, Some(0x20));
    }
}

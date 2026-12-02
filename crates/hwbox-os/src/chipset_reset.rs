//! Lockdown-aware PCI config space read-only chipset reset probe.
//!
//! Strictly uses sysfs PCI configuration space reads only; never accesses raw physical memory or
//! legacy I/O ports.

use serde::{Deserialize, Serialize};

use crate::traits::{OsError, SysfsAccess};

const VENDOR_INTEL: u16 = 0x8086;
const VENDOR_AMD: u16 = 0x1022;

/// Minimum PCI configuration space size needed to read `GEN_PMCON_B` at offset `0xA4..0xA8`.
const MIN_PMC_CONFIG_LEN: usize = 0xA8;

/// Decoded read-only chipset reset status register snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChipsetResetReading {
    pub bdf: String,
    pub vendor_id: u16,
    pub device_id: u16,
    pub status_reg: u32,
    pub flags: Vec<String>,
}

/// Outcome of probing chipset reset registers in read-only mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChipsetResetStatus {
    Ok(ChipsetResetReading),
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

fn is_whitelisted_intel_pch_pci_config(vendor_id: u16, device_id: u16) -> bool {
    if vendor_id != VENDOR_INTEL {
        return false;
    }
    matches!(
        device_id,
        0xA1C1
            ..=0xA1CA // Intel C620 / Lewisburg PCH LPC/eSPI
            | 0x1BC8    // Intel C740 / Emmitsburg PCH PMC/LPC
            | 0x7A84    // Intel W790 / 700-series PCH eSPI/LPC
            | 0x7A21    // Intel 700-series PCH PMC
            | 0x51A1 // Intel 600/700-series mobile/workstation PCH PMC
    )
}

fn is_amd_fch_mmio_only(vendor_id: u16, device_id: u16) -> bool {
    vendor_id == VENDOR_AMD && matches!(device_id, 0x790B | 0x790E)
}

fn decode_intel_pmcon_b_flags(status_reg: u32) -> Vec<String> {
    let mut flags = Vec::new();
    if (status_reg & (1 << 1)) != 0 {
        flags.push("PWR_FLR".to_string());
    }
    if (status_reg & (1 << 2)) != 0 {
        flags.push("RTC_PWR_STS".to_string());
    }
    if (status_reg & (1 << 5)) != 0 {
        flags.push("SUS_PWR_FLR".to_string());
    }
    if (status_reg & (1 << 16)) != 0 {
        flags.push("HOST_RST_STS".to_string());
    }
    if (status_reg & (1 << 17)) != 0 {
        flags.push("SYSPWR_FLR".to_string());
    }
    if (status_reg & (1 << 18)) != 0 {
        flags.push("GLOBAL_RST_OR_THERMTRIP".to_string());
    }
    flags
}

/// Probe chipset reset status registers through sysfs PCI configuration space only.
///
/// Immediately returns [`ChipsetResetStatus::SkippedLockdown`] when Linux kernel lockdown is
/// enforced (`integrity` or `confidentiality`).
pub fn probe_chipset_reset(sysfs: &dyn SysfsAccess) -> ChipsetResetStatus {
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

        if is_whitelisted_intel_pch_pci_config(vendor_id, device_id) {
            let cfg_path = format!("sys/bus/pci/devices/{bdf}/config");
            let config = match sysfs.read_bytes(&cfg_path) {
                Ok(bytes) => bytes,
                Err(OsError::PermissionDenied(_)) => {
                    return ChipsetResetStatus::Unavailable {
                        reason: format!("permission denied reading PCI config for {bdf}"),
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

            let status_reg =
                u32::from_le_bytes([config[0xA4], config[0xA5], config[0xA6], config[0xA7]]);

            if status_reg == u32::MAX {
                return ChipsetResetStatus::Unavailable {
                    reason: format!("invalid PCI config register value 0xffffffff for {bdf}"),
                };
            }

            let flags = decode_intel_pmcon_b_flags(status_reg);
            return ChipsetResetStatus::Ok(ChipsetResetReading {
                bdf,
                vendor_id,
                device_id,
                status_reg,
                flags,
            });
        }

        if is_amd_fch_mmio_only(vendor_id, device_id) && fallback_kernel_interface_reason.is_none()
        {
            fallback_kernel_interface_reason = Some(format!(
                "AMD FCH device {bdf} ({vendor_id:#06x}:{device_id:#06x}) exposes S5 reset status via MMIO only; requires dedicated kernel interface"
            ));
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
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemSysfs {
        files: BTreeMap<String, Vec<u8>>,
        dirs: BTreeMap<String, Vec<String>>,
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
    }

    impl SysfsAccess for MemSysfs {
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
    }

    #[test]
    fn decodes_whitelisted_intel_pch_config() {
        let mut fs = MemSysfs::default();
        fs.insert_text(
            "sys/kernel/security/lockdown",
            "[none] integrity confidentiality\n",
        );
        fs.insert_dir("sys/bus/pci/devices", &["0000:00:1f.0"]);
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", "0x7a84\n");
        let mut cfg = vec![0u8; 256];
        let val: u32 = (1 << 1) | (1 << 16);
        cfg[0xA4..0xA8].copy_from_slice(&val.to_le_bytes());
        fs.insert_bytes("sys/bus/pci/devices/0000:00:1f.0/config", cfg);

        let status = probe_chipset_reset(&fs);
        assert_eq!(
            status,
            ChipsetResetStatus::Ok(ChipsetResetReading {
                bdf: "0000:00:1f.0".to_string(),
                vendor_id: 0x8086,
                device_id: 0x7A84,
                status_reg: val,
                flags: vec!["PWR_FLR".to_string(), "HOST_RST_STS".to_string()],
            })
        );
    }
}

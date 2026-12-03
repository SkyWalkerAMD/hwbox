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

/// Linux `WDIOF_CARDRESET` bit indicating a hardware watchdog timeout reset.
const WDIOF_CARDRESET_BIT: u32 = 0x0020;

/// PCI class base/subclass masks used to validate Intel PCH function roles.
const PCI_CLASS_ISA_BRIDGE: u32 = 0x060100;
const PCI_CLASS_MEMORY_CTRL: u32 = 0x058000;
const PCI_CLASS_SERIAL_OTHER: u32 = 0x0C8000;

/// Classification of a recognized Intel PCH LPC/eSPI or PMC PCI function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntelPchKind {
    /// Legacy Intel PCH LPC bridge (`00:1f.0`, `func == 0`, class `0x0601xx`) where
    /// `GEN_PMCON_1/2/3` reside directly in PCI configuration space (`0xA0..0xA6`).
    IntelLegacyLpcPciConfig,
    /// Standalone Intel PCH Power Management Controller (`00:1f.2`, `func == 2`, class `0x0580xx`
    /// or `0x0C80xx`) where `GEN_PMCON_A`/`GEN_PMCON_B` reside in PCI config (`0xA0..0xA8`).
    IntelPmcPciConfig,
    /// Modern Intel PCH eSPI/LPC controller (`00:1f.0`, `func == 0`, class `0x0601xx`) whose
    /// PCI config offsets `0xA0`/`0xA4` hold eSPI/LPC I/O decode registers rather than
    /// `GEN_PMCON_A/B`; PMC reset status is MMIO-only (or exposed on a separate `00:1f.2` PMC).
    IntelModernEspiMmioOnly,
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_line: Option<String>,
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

/// Extract the PCI function number (`0..=7`) from the trailing `.f` of a PCI BDF
/// (supporting canonical Linux `"0000:00:1f.2"` / `"00:1f.2"` and Windows fixture
/// `"0000_00_1f.2"` / `"00_1f.2"` formats while rejecting malformed strings).
pub fn parse_pci_function(bdf: &str) -> Option<u8> {
    let trimmed = bdf.trim();
    let (prefix, func_str) = trimmed.rsplit_once('.')?;
    if func_str.len() != 1 {
        return None;
    }
    let func_byte = func_str.as_bytes()[0];
    if !(b'0'..=b'7').contains(&func_byte) {
        return None;
    }

    let sep = if prefix.contains(':') && !prefix.contains('_') {
        ':'
    } else if prefix.contains('_') && !prefix.contains(':') {
        '_'
    } else {
        return None;
    };

    let mut parts = prefix.split(sep);
    let p0 = parts.next()?;
    let p1 = parts.next()?;
    let (bus, dev) = match (parts.next(), parts.next()) {
        (None, _) => (p0, p1),
        (Some(p2), None) => {
            if !(1..=8).contains(&p0.len()) || !p0.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            (p1, p2)
        }
        (Some(_), Some(_)) => return None,
    };

    if bus.len() != 2
        || dev.len() != 2
        || !bus.bytes().all(|b| b.is_ascii_hexdigit())
        || !dev.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let dev_num = u8::from_str_radix(dev, 16).ok()?;
    if dev_num > 0x1F {
        return None;
    }

    Some(func_byte - b'0')
}

/// Strictly classify an Intel PCH PCI device by `vendor_id == 0x8086`, exact PCI function number
/// parsed from `bdf`, exact `device_id`, and compatible PCI class.
///
/// Never grants PCI config access based solely on `class == 0x060100` or `class == 0x0C8000`.
pub fn classify_intel_pch(
    bdf: &str,
    vendor_id: u16,
    device_id: u16,
    pci_class: Option<u32>,
) -> Option<IntelPchKind> {
    if vendor_id != VENDOR_INTEL {
        return None;
    }
    let func = parse_pci_function(bdf)?;
    let base_sub = pci_class.map(|cls| cls & 0xFFFF00);

    match func {
        0 => {
            if let Some(cls) = base_sub {
                if cls != PCI_CLASS_ISA_BRIDGE {
                    return None;
                }
            }
            if matches!(
                device_id,
                0x1C40..=0x1C5F         // 6-series / C200 Cougar Point
                    | 0x1D40..=0x1D5F   // C600/X79 Patsburg
                    | 0x1E40..=0x1E5F   // 7-series / C216 Panther Point
                    | 0x8C40..=0x8C5F   // 8-series Lynx Point
                    | 0x8CC0..=0x8CCF   // 9-series Wildcat Point
                    | 0x8D40..=0x8D5F   // C610/X99 Wellsburg
                    | 0x9C40..=0x9C5F   // 8-series Lynx Point-LP
                    | 0x9CC0..=0x9CCF   // 9-series Wildcat Point-LP
            ) {
                return Some(IntelPchKind::IntelLegacyLpcPciConfig);
            }
            if matches!(
                device_id,
                0xA140..=0xA15F         // 100-series / C230 Sunrise Point-H LPC
                    | 0x9D40..=0x9D5F   // 100/200-series Sunrise Point-LP LPC
                    | 0xA2C0..=0xA2DF   // 200-series / Z370 / C422 Union Point LPC
                    | 0xA1C0..=0xA1DF   // C620 Lewisburg LPC/eSPI
                    | 0xA240..=0xA25F   // C620 Lewisburg SuperSKU LPC/eSPI
                    | 0xA300..=0xA31F   // 300-series / C240 Cannon Point-H eSPI
                    | 0x9D80..=0x9D9F   // 300-series Cannon Point-LP eSPI
                    | 0xA3C0..=0xA3DF   // 300-series Cannon Point-V eSPI
                    | 0x0680..=0x069F   // 400-series / C250 Comet Point-H eSPI
                    | 0x0280..=0x029F   // 400-series Comet Point-LP eSPI
                    | 0xA380..=0xA39F   // 400-series Comet Point-V eSPI
                    | 0x4380..=0x439F   // 500-series Tiger Point-H eSPI
                    | 0xA080..=0xA09F   // 500-series Tiger Point-LP eSPI
                    | 0xF080..=0xF09F   // 500-series Rocket Lake / W580 eSPI
                    | 0x7A80..=0x7A9F   // 600-series Alder Point-S & W790 (incl. 0x7A8A, 0x7A84)
                    | 0x5180..=0x519F   // 600-series Alder Point-P/M eSPI
                    | 0x5480..=0x549F   // 600-series Alder Point-N eSPI
                    | 0x7A00..=0x7A1F   // 700-series Raptor Point-S / C260 (incl. 0x7A13, 0x7A14) eSPI
                    | 0xAE00..=0xAE1F   // 800-series Arrow Point / Alder-N eSPI
                    | 0x7F00..=0x7F1F   // 800-series Arrow Lake-S (Z890 0x7F04, W880 0x7F08) eSPI
                    | 0x7E00..=0x7E1F   // Meteor Lake-P eSPI
                    | 0x1B80..=0x1B9F   // C740/C741 Emmitsburg / Eagle Stream eSPI (incl. 0x1B81)
                    | 0x1BC0..=0x1BDF   // C741 Emmitsburg alternate eSPI range
                    | 0x5780..=0x579F   // Birch Stream / Granite Rapids / W890 eSPI (incl. 0x5795)
                    | 0xE400..=0xE41F   // Birch Stream alternate eSPI range
            ) {
                return Some(IntelPchKind::IntelModernEspiMmioOnly);
            }
            None
        }
        2 => {
            // Standalone PMC at 00:1f.2 exposes class 0x0580xx (Memory controller) on real
            // hardware (and occasionally 0x0C80xx on custom/virtual platforms). Requiring both
            // func == 2 and exact PMC Device ID ensures 00:1f.5 SPI (0x0C8000) and 00:1f.0
            // LPC/eSPI (0x060100) are never matched.
            if let Some(cls) = base_sub {
                if cls != PCI_CLASS_MEMORY_CTRL && cls != PCI_CLASS_SERIAL_OTHER {
                    return None;
                }
            }
            if matches!(
                device_id,
                0xA1A1      // C620 Lewisburg PMC
                    | 0xA221 // C620 Lewisburg SuperSKU PMC
                    | 0xA121 // 100-series / C230 Sunrise Point-H PMC
                    | 0x9D21 // 100/200-series Sunrise Point-LP PMC
                    | 0xA2A1 // 200-series / Z370 / C422 Union Point PMC
            ) {
                Some(IntelPchKind::IntelPmcPciConfig)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Return `true` ONLY when `(bdf, vendor_id, device_id, pci_class)` matches an Intel PCH device
/// whose `GEN_PMCON` reset registers are safely readable from PCI config space (`0xA0..0xA8`).
pub fn is_whitelisted_intel_pch(
    bdf: &str,
    vendor_id: u16,
    device_id: u16,
    pci_class: Option<u32>,
) -> bool {
    matches!(
        classify_intel_pch(bdf, vendor_id, device_id, pci_class),
        Some(IntelPchKind::IntelLegacyLpcPciConfig | IntelPchKind::IntelPmcPciConfig)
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

/// Decode AMD FCH `S5_RESET_STATUS` bits calibrated to Linux `arch/x86/kernel/cpu/amd.c`.
pub fn decode_amd_s5_flags(raw: u32) -> Vec<String> {
    let bits: [(u32, &str); 13] = [
        (0, "THERMAL_TRIP"),
        (1, "POWER_BTN"),
        (2, "SHUTDOWN"),
        (4, "USER_RESET"),
        (9, "INT_THERMAL_TRIP"),
        (16, "PIN_RST"),
        (20, "SW_CF9"),
        (21, "ACPI_PWR_STATE"),
        (22, "SOFTWARE_RST"),
        (23, "TRIPLE_FAULT"),
        (24, "PWR_GOOD_FAIL"),
        (27, "SYNC_FLOOD"),
        (29, "WATCHDOG_RST"),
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
    let rest = line.get(idx + marker_lower.len()..)?;
    let trimmed = rest.trim_start_matches([' ', '\t', '=', ':', '[']);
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

/// Extract an AMD FCH `S5_RESET_STATUS` value and its raw kernel/journal log line (0 regex).
///
/// Supports `Previous system reset reason [0x...]`, `Previous system reset reason: 0x...`,
/// `S5_RESET_STATUS=0x...`, `PMxC0=0x...`, and a `SyncFlood` text fallback (`1 << 27`).
pub fn extract_amd_s5_from_log_lines(lines: &[String]) -> Option<(u32, String)> {
    let mut sync_flood_line: Option<String> = None;
    for line in lines {
        if let Some(val) = extract_hex_after_marker(line, "previous system reset reason")
            .or_else(|| extract_hex_after_marker(line, "s5_reset_status"))
            .or_else(|| extract_hex_after_marker(line, "pmxc0"))
        {
            if val != u32::MAX {
                return Some((val, line.trim().to_string()));
            }
        }
        if sync_flood_line.is_none() {
            let lower = line.to_ascii_lowercase();
            if lower.contains("syncflood")
                || lower.contains("sync flood")
                || lower.contains("sync_flood")
            {
                sync_flood_line = Some(line.trim().to_string());
            }
        }
    }
    sync_flood_line.map(|raw| (1u32 << 27, raw))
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
/// AMD FCH `S5_RESET_STATUS` / `PMxC0` / `Previous system reset reason` / `SyncFlood` messages
/// without accessing raw physical memory or legacy I/O ports).
pub fn probe_chipset_reset_with_logs(
    sysfs: &dyn SysfsAccess,
    log_lines: &[String],
) -> ChipsetResetStatus {
    probe_chipset_reset_with_logs_and_source(sysfs, log_lines, "amd_kmsg_log")
}

/// Probe chipset reset status registers with optional kernel/journal log lines and an explicit
/// `log_source` label (e.g. `"boot0_kmsg"`, `"boot0_journalctl"`, `"amd_kmsg_log"`).
pub fn probe_chipset_reset_with_logs_and_source(
    sysfs: &dyn SysfsAccess,
    log_lines: &[String],
    log_source: &str,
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
    let mut deferred_intel_espi: Option<(String, u16, u16)> = None;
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

        if let Some(pch_kind) = classify_intel_pch(&bdf, vendor_id, device_id, pci_class) {
            if pch_kind == IntelPchKind::IntelModernEspiMmioOnly {
                // Never read 0xA0/0xA4 PCI config on modern eSPI 00:1f.0 (holds eSPI I/O decode
                // registers). Defer reporting Skipped until the full PCI scan completes so a
                // co-located 00:1f.2 PMC (e.g. C620) can still be matched if present.
                if deferred_intel_espi.is_none() {
                    deferred_intel_espi = Some((bdf, vendor_id, device_id));
                }
                continue;
            }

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
            let raw_a4_u32 =
                u32::from_le_bytes([config[0xA4], config[0xA5], config[0xA6], config[0xA7]]);
            let gen_pmcon_b = match pch_kind {
                IntelPchKind::IntelLegacyLpcPciConfig => {
                    // Legacy LPC 00:1f.0 stores 16-bit GEN_PMCON_3 at 0xA4..0xA6 and
                    // GEN_PMCON_LOCK at 0xA6..0xA8. Mask off 0xA6..0xA8 so BIOS lock bits
                    // never masquerade as GEN_PMCON_B upper status bits.
                    let gen_pmcon_3 = u16::from_le_bytes([config[0xA4], config[0xA5]]);
                    if gen_pmcon_a == u32::MAX || gen_pmcon_3 == u16::MAX || raw_a4_u32 == u32::MAX
                    {
                        return ChipsetResetStatus::Unavailable {
                            reason: format!("invalid PCI config register value 0xffff for {bdf}"),
                        };
                    }
                    u32::from(gen_pmcon_3)
                }
                IntelPchKind::IntelPmcPciConfig => {
                    if gen_pmcon_a == u32::MAX || raw_a4_u32 == u32::MAX {
                        return ChipsetResetStatus::Unavailable {
                            reason: format!(
                                "invalid PCI config register value 0xffffffff for {bdf}"
                            ),
                        };
                    }
                    raw_a4_u32
                }
                IntelPchKind::IntelModernEspiMmioOnly => continue,
            };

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
                raw_line: None,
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

            let direct_log_s5 = extract_amd_s5_from_log_lines(log_lines);
            let fixture_log_s5 = if direct_log_s5.is_none() {
                sysfs
                    .read_to_string("hwbox_fixture/chipset/amd_kmsg.log")
                    .ok()
                    .and_then(|text| {
                        let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
                        extract_amd_s5_from_log_lines(&lines)
                    })
            } else {
                None
            };

            let (amd_s5, source, raw_line) = if let Some(val) = sysfs_s5 {
                (Some(val), Some("amd_sysfs"), None)
            } else if let Some((val, raw)) = direct_log_s5 {
                let src = if log_source.is_empty() {
                    "amd_kmsg_log"
                } else {
                    log_source
                };
                (Some(val), Some(src), Some(raw))
            } else if let Some((val, raw)) = fixture_log_s5 {
                (Some(val), Some("amd_kmsg_log"), Some(raw))
            } else if has_wdt_status {
                (None, Some("watchdog_bootstatus"), None)
            } else {
                (None, None, None)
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
                    raw_line,
                });
            }

            if fallback_kernel_interface_reason.is_none() {
                fallback_kernel_interface_reason = Some(format!(
                    "AMD FCH device {bdf} ({vendor_id:#06x}:{device_id:#06x}) exposes S5 reset status via MMIO only; requires dedicated kernel interface"
                ));
            }
        }
    }

    if let Some((bdf, vendor_id, device_id)) = deferred_intel_espi {
        let itco = watchdogs
            .iter()
            .find(|w| w.identity.to_ascii_lowercase().contains("itco"));
        let watchdog_identity = itco.map(|w| w.identity.clone());
        let watchdog_bootstatus = itco.and_then(|w| w.bootstatus);
        if watchdog_bootstatus.is_some_and(|bs| (bs & WDIOF_CARDRESET_BIT) != 0) {
            return ChipsetResetStatus::Ok(ChipsetResetReading {
                platform: ChipsetPlatform::IntelPch,
                bdf,
                vendor_id,
                device_id,
                status_reg: 0,
                gen_pmcon_a: None,
                gen_pmcon_b: None,
                amd_s5_reset_status: None,
                watchdog_identity,
                watchdog_bootstatus,
                source: "watchdog_bootstatus".to_string(),
                flags: Vec::new(),
                raw_line: None,
            });
        }
        return ChipsetResetStatus::SkippedRequiresKernelInterface {
            reason: format!(
                "Intel modern PCH eSPI device {bdf} ({vendor_id:#06x}:{device_id:#06x}) exposes PMC GEN_PMCON via MMIO only; PCI config 0xA0/0xA4 holds eSPI I/O decode registers"
            ),
        };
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
    fn whitelist_checks_intel_three_way_classification_func_guards_and_amd_fch() {
        // PCI function parsing from both Linux (:) and Windows fixture (_) BDF strings
        assert_eq!(parse_pci_function("0000:00:1f.0"), Some(0));
        assert_eq!(parse_pci_function("0000:00:1f.2"), Some(2));
        assert_eq!(parse_pci_function("0000:00:1f.5"), Some(5));
        assert_eq!(parse_pci_function("0000:80:1f.2"), Some(2));
        assert_eq!(parse_pci_function("0000_00_1f.2"), Some(2));
        assert_eq!(parse_pci_function("00:1f.7"), Some(7));
        assert_eq!(parse_pci_function("00_1f.0"), Some(0));
        assert_eq!(parse_pci_function("0000:00:1f"), None);
        assert_eq!(parse_pci_function("0000:00:1f.8"), None);
        assert_eq!(parse_pci_function("0000:00:1f.02"), None);
        assert_eq!(parse_pci_function("bad.2"), None);
        assert_eq!(parse_pci_function("not_a_bdf.2"), None);
        assert_eq!(parse_pci_function("0000:00:zz.2"), None);
        assert_eq!(parse_pci_function("0000_00:1f.2"), None);
        assert_eq!(parse_pci_function("0000:00:20.0"), None);
        assert_eq!(parse_pci_function(":.0"), None);

        // 1. IntelLegacyLpcPciConfig: func == 0 only, class 0x060100 (or None), legacy LPC IDs
        for did in [0x8D44, 0x8D5F, 0x8C44, 0x8CC4, 0x1D41] {
            assert_eq!(
                classify_intel_pch("0000:00:1f.0", 0x8086, did, Some(0x060100)),
                Some(IntelPchKind::IntelLegacyLpcPciConfig)
            );
            assert!(is_whitelisted_intel_pch(
                "0000:00:1f.0",
                0x8086,
                did,
                Some(0x060100)
            ));
            assert!(is_whitelisted_intel_pch("0000:00:1f.0", 0x8086, did, None));
            // Wrong PCI class or wrong function must be rejected
            assert_eq!(
                classify_intel_pch("0000:00:1f.0", 0x8086, did, Some(0x0C8000)),
                None
            );
            assert_eq!(
                classify_intel_pch("0000:00:1f.0", 0x8086, did, Some(0x020000)),
                None
            );
            assert_eq!(
                classify_intel_pch("0000:00:1f.2", 0x8086, did, Some(0x060100)),
                None
            );
            assert_eq!(
                classify_intel_pch("0000:00:1f.5", 0x8086, did, Some(0x060100)),
                None
            );
        }

        // 2. IntelPmcPciConfig: strictly func == 2, class 0x058000 or 0x0C8000, exact PMC IDs
        for did in [0xA1A1, 0xA221, 0xA121, 0x9D21, 0xA2A1] {
            assert_eq!(
                classify_intel_pch("0000:00:1f.2", 0x8086, did, Some(0x058000)),
                Some(IntelPchKind::IntelPmcPciConfig)
            );
            assert_eq!(
                classify_intel_pch("0000:00:1f.2", 0x8086, did, Some(0x0C8000)),
                Some(IntelPchKind::IntelPmcPciConfig)
            );
            assert!(is_whitelisted_intel_pch(
                "0000:00:1f.2",
                0x8086,
                did,
                Some(0x058000)
            ));
            // Must reject func == 0 (LPC/eSPI) and func == 5 (SPI) even with valid PMC ID
            assert_eq!(
                classify_intel_pch("0000:00:1f.0", 0x8086, did, Some(0x058000)),
                None
            );
            assert_eq!(
                classify_intel_pch("0000:00:1f.5", 0x8086, did, Some(0x0C8000)),
                None
            );
            assert_eq!(
                classify_intel_pch("0000:00:1f.2", 0x8086, did, Some(0x060100)),
                None
            );
            assert_eq!(
                classify_intel_pch("0000:00:1f.2", 0x8086, did, Some(0x020000)),
                None
            );
        }

        // 3. IntelModernEspiMmioOnly: func == 0 modern eSPI controllers -> NEVER PCI-config whitelisted
        for did in [
            0xA1C1, 0xA309, 0x0685, 0x4385, 0x7A8A, 0x7A84, 0x5182, 0x7A04, 0x7A13, 0x7A14, 0xAE01,
            0x7F04, 0x7F08, 0x1B81, 0x5795, 0xE401,
        ] {
            assert_eq!(
                classify_intel_pch("0000:00:1f.0", 0x8086, did, Some(0x060100)),
                Some(IntelPchKind::IntelModernEspiMmioOnly)
            );
            assert!(
                !is_whitelisted_intel_pch("0000:00:1f.0", 0x8086, did, Some(0x060100)),
                "modern eSPI device {did:#06x} must never be whitelisted for PCI config read"
            );
        }

        // 4. SPI controller 0000:00:1f.5 (0x7aa4, class 0x0c8000) and unknown devices rejected
        assert_eq!(
            classify_intel_pch("0000:00:1f.5", 0x8086, 0x7AA4, Some(0x0C8000)),
            None
        );
        assert!(!is_whitelisted_intel_pch(
            "0000:00:1f.5",
            0x8086,
            0x7AA4,
            Some(0x0C8000)
        ));
        assert_eq!(
            classify_intel_pch("0000:00:1f.0", 0x8086, 0x1234, Some(0x060100)),
            None
        );
        assert_eq!(
            classify_intel_pch("0000:00:1f.2", 0x1022, 0xA1A1, Some(0x058000)),
            None
        );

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
        fs.insert_dir("sys/bus/pci/devices", &["0000:00:1f.2"]);
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.2/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.2/device", "0xa1a1\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.2/class", "0x058000\n");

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
        assert!(!fs.was_opened("sys/bus/pci/devices/0000:00:1f.2/config"));
    }

    #[test]
    fn decodes_intel_c620_pmc_func2_and_legacy_c610_func0_safely() {
        // 1. Intel C620 Lewisburg layout: 00:1f.0 (LPC 0xA1C1 with poisoned 0xA4),
        //    00:1f.2 (PMC 0xA1A1, class 0x058000), and 00:1f.5 (SPI 0xA1A4, class 0x0C8000).
        //    Must read ONLY 00:1f.2/config and never touch 00:1f.0/config or 00:1f.5/config.
        let mut fs = MemSysfs::default();
        fs.insert_text(
            "sys/kernel/security/lockdown",
            "[none] integrity confidentiality\n",
        );
        fs.insert_dir(
            "sys/bus/pci/devices",
            &["0000:00:1f.0", "0000:00:1f.2", "0000:00:1f.5"],
        );
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", "0xa1c1\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/class", "0x060100\n");
        let mut lpc_poison = vec![0u8; 256];
        lpc_poison[0xA4..0xA8].copy_from_slice(&0x000c_0ca1u32.to_le_bytes());
        fs.insert_bytes("sys/bus/pci/devices/0000:00:1f.0/config", lpc_poison);

        fs.insert_text("sys/bus/pci/devices/0000:00:1f.2/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.2/device", "0xa1a1\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.2/class", "0x058000\n");
        let mut cfg = vec![0u8; 4096];
        let pmcon_a: u32 = 1 << 23; // DISB
        let pmcon_b: u32 = (1 << 1) | (1 << 16); // PWR_FLR | HOST_RST_STS
        cfg[0xA0..0xA4].copy_from_slice(&pmcon_a.to_le_bytes());
        cfg[0xA4..0xA8].copy_from_slice(&pmcon_b.to_le_bytes());
        fs.insert_bytes("sys/bus/pci/devices/0000:00:1f.2/config", cfg);

        fs.insert_text("sys/bus/pci/devices/0000:00:1f.5/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.5/device", "0xa1a4\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.5/class", "0x0c8000\n");
        fs.insert_bytes("sys/bus/pci/devices/0000:00:1f.5/config", vec![0xFFu8; 256]);

        fs.insert_dir("sys/class/watchdog", &["watchdog0"]);
        fs.insert_text("sys/class/watchdog/watchdog0/identity", "iTCO_wdt\n");
        fs.insert_text("sys/class/watchdog/watchdog0/bootstatus", "0x20\n");

        let status = probe_chipset_reset(&fs);
        assert!(!fs.was_opened("sys/bus/pci/devices/0000:00:1f.0/config"));
        assert!(fs.was_opened("sys/bus/pci/devices/0000:00:1f.2/config"));
        assert!(!fs.was_opened("sys/bus/pci/devices/0000:00:1f.5/config"));
        assert_eq!(
            status,
            ChipsetResetStatus::Ok(ChipsetResetReading {
                platform: ChipsetPlatform::IntelPch,
                bdf: "0000:00:1f.2".to_string(),
                vendor_id: 0x8086,
                device_id: 0xA1A1,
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
                raw_line: None,
            })
        );

        // 2. Legacy Intel C610/Wellsburg (00:1f.0, 0x8D44, class 0x060100):
        //    GEN_PMCON_3 (0xA4..0xA6) has PWR_FLR (bit 1); GEN_PMCON_LOCK (0xA6..0xA8) has
        //    BIOS lock bits 0x0006 (would be bits 17..18 in 32-bit view -> must be masked off).
        let mut legacy = MemSysfs::default();
        legacy.insert_text(
            "sys/kernel/security/lockdown",
            "[none] integrity confidentiality\n",
        );
        legacy.insert_dir("sys/bus/pci/devices", &["0000:00:1f.0"]);
        legacy.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        legacy.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", "0x8d44\n");
        legacy.insert_text("sys/bus/pci/devices/0000:00:1f.0/class", "0x060100\n");
        let mut legacy_cfg = vec![0u8; 256];
        legacy_cfg[0xA0..0xA4].copy_from_slice(&(1u32 << 23).to_le_bytes()); // DISB
        legacy_cfg[0xA4..0xA6].copy_from_slice(&0x0002u16.to_le_bytes()); // GEN_PMCON_3 PWR_FLR
        legacy_cfg[0xA6..0xA8].copy_from_slice(&0x0006u16.to_le_bytes()); // GEN_PMCON_LOCK
        legacy.insert_bytes("sys/bus/pci/devices/0000:00:1f.0/config", legacy_cfg);

        let ChipsetResetStatus::Ok(legacy_reading) = probe_chipset_reset(&legacy) else {
            panic!("expected Ok for legacy C610 00:1f.0");
        };
        assert_eq!(legacy_reading.bdf, "0000:00:1f.0");
        assert_eq!(legacy_reading.device_id, 0x8D44);
        assert_eq!(legacy_reading.gen_pmcon_b, Some(0x0002));
        assert!(legacy_reading.flags.contains(&"PWR_FLR".to_string()));
        assert!(legacy_reading.flags.contains(&"DISB".to_string()));
        assert!(
            !legacy_reading
                .flags
                .contains(&"GLOBAL_RST_OR_THERMTRIP".to_string()),
            "GEN_PMCON_LOCK bits at 0xA6 must never decode as GLOBAL_RST_OR_THERMTRIP"
        );
        assert!(!legacy_reading.flags.contains(&"SYSPWR_FLR".to_string()));
    }

    #[test]
    fn w790_modern_espi_and_spi_1f5_skip_cleanly_and_preserve_itco_wdt_path() {
        // Real Intel W790 server motherboard PCI layout:
        // - 0000:00:1f.0 (0x8086:0x7a8a, class 0x060100): eSPI Generic I/O Decode registers at
        //   0x84..0xA8 (0x00fc0a01, 0x000c0291, 0x000c0ca1 -> bit 18 set in 0xA4!)
        // - 0000:00:1f.2 PMC hidden by firmware
        // - 0000:00:1f.5 (0x8086:0x7aa4, class 0x0c8000): SPI Flash controller
        let mut fs = MemSysfs::default();
        fs.insert_text(
            "sys/kernel/security/lockdown",
            "[none] integrity confidentiality\n",
        );
        fs.insert_dir("sys/bus/pci/devices", &["0000:00:1f.0", "0000:00:1f.5"]);
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", "0x7a8a\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.0/class", "0x060100\n");
        let mut espi_cfg = vec![0u8; 256];
        espi_cfg[0x84..0x88].copy_from_slice(&0x00fc_0a01u32.to_le_bytes());
        espi_cfg[0x88..0x8C].copy_from_slice(&0x000c_0291u32.to_le_bytes());
        espi_cfg[0xA4..0xA8].copy_from_slice(&0x000c_0ca1u32.to_le_bytes());
        fs.insert_bytes("sys/bus/pci/devices/0000:00:1f.0/config", espi_cfg);

        fs.insert_text("sys/bus/pci/devices/0000:00:1f.5/vendor", "0x8086\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.5/device", "0x7aa4\n");
        fs.insert_text("sys/bus/pci/devices/0000:00:1f.5/class", "0x0c8000\n");
        let mut spi_cfg = vec![0u8; 256];
        spi_cfg[0xA4..0xA8].copy_from_slice(&((1u32 << 18) | (1u32 << 1)).to_le_bytes());
        fs.insert_bytes("sys/bus/pci/devices/0000:00:1f.5/config", spi_cfg);

        // 1. Without watchdog timeout -> SkippedRequiresKernelInterface, zero PCI config opens
        let status = probe_chipset_reset(&fs);
        match status {
            ChipsetResetStatus::SkippedRequiresKernelInterface { ref reason } => {
                assert!(
                    reason.contains("0000:00:1f.0") && reason.contains("0x7a8a"),
                    "unexpected skip reason: {reason}"
                );
                assert!(
                    reason.contains("MMIO only") && reason.contains("eSPI"),
                    "skip reason should explain MMIO-only eSPI layout: {reason}"
                );
            }
            other => panic!("expected SkippedRequiresKernelInterface for W790 eSPI, got {other:?}"),
        }
        assert!(
            !fs.was_opened("sys/bus/pci/devices/0000:00:1f.0/config"),
            "modern W790 eSPI 00:1f.0 config must NEVER be opened"
        );
        assert!(
            !fs.was_opened("sys/bus/pci/devices/0000:00:1f.5/config"),
            "SPI controller 00:1f.5 config must NEVER be opened"
        );

        // 2. With iTCO_wdt bootstatus == 0 (normal boot) -> still SkippedRequiresKernelInterface
        fs.insert_dir("sys/class/watchdog", &["watchdog0"]);
        fs.insert_text("sys/class/watchdog/watchdog0/identity", "iTCO_wdt\n");
        fs.insert_text("sys/class/watchdog/watchdog0/bootstatus", "0x0\n");
        assert!(matches!(
            probe_chipset_reset(&fs),
            ChipsetResetStatus::SkippedRequiresKernelInterface { .. }
        ));
        assert!(!fs.was_opened("sys/bus/pci/devices/0000:00:1f.0/config"));

        // 3. With iTCO_wdt bootstatus == 0x20 (WDIOF_CARDRESET) -> safe read-only watchdog path
        fs.insert_text("sys/class/watchdog/watchdog0/bootstatus", "0x20\n");
        let ChipsetResetStatus::Ok(wdt_reading) = probe_chipset_reset(&fs) else {
            panic!("expected Ok from iTCO_wdt cardreset on modern eSPI host");
        };
        assert_eq!(wdt_reading.platform, ChipsetPlatform::IntelPch);
        assert_eq!(wdt_reading.source, "watchdog_bootstatus");
        assert_eq!(wdt_reading.gen_pmcon_a, None);
        assert_eq!(wdt_reading.gen_pmcon_b, None);
        assert_eq!(wdt_reading.watchdog_identity.as_deref(), Some("iTCO_wdt"));
        assert_eq!(wdt_reading.watchdog_bootstatus, Some(0x20));
        assert!(wdt_reading.flags.is_empty());
        assert!(!fs.was_opened("sys/bus/pci/devices/0000:00:1f.0/config"));
        assert!(!fs.was_opened("sys/bus/pci/devices/0000:00:1f.5/config"));

        // 4. Real C741 Emmitsburg (0x1B81) and Birch Stream / Granite Rapids (0x5795) eSPI
        //    must classify as IntelModernEspiMmioOnly -> Skipped (and preserve iTCO_wdt fallback).
        for (did_str, did_val) in [("0x1b81\n", 0x1B81u16), ("0x5795\n", 0x5795u16)] {
            let mut srv = MemSysfs::default();
            srv.insert_text(
                "sys/kernel/security/lockdown",
                "[none] integrity confidentiality\n",
            );
            srv.insert_dir("sys/bus/pci/devices", &["0000:00:1f.0"]);
            srv.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
            srv.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", did_str);
            srv.insert_text("sys/bus/pci/devices/0000:00:1f.0/class", "0x060100\n");
            srv.insert_bytes("sys/bus/pci/devices/0000:00:1f.0/config", vec![0xFFu8; 256]);
            assert!(matches!(
                probe_chipset_reset(&srv),
                ChipsetResetStatus::SkippedRequiresKernelInterface { ref reason }
                    if reason.contains(&format!("{did_val:#06x}")) && reason.contains("MMIO only")
            ));
            assert!(!srv.was_opened("sys/bus/pci/devices/0000:00:1f.0/config"));

            srv.insert_dir("sys/class/watchdog", &["watchdog0"]);
            srv.insert_text("sys/class/watchdog/watchdog0/identity", "iTCO_wdt\n");
            srv.insert_text("sys/class/watchdog/watchdog0/bootstatus", "0x20\n");
            let ChipsetResetStatus::Ok(wdt_srv) = probe_chipset_reset(&srv) else {
                panic!("expected iTCO_wdt fallback Ok for {did_val:#06x}");
            };
            assert_eq!(wdt_srv.device_id, did_val);
            assert_eq!(wdt_srv.source, "watchdog_bootstatus");
            assert_eq!(wdt_srv.gen_pmcon_a, None);
            assert_eq!(wdt_srv.gen_pmcon_b, None);
            assert!(!srv.was_opened("sys/bus/pci/devices/0000:00:1f.0/config"));
        }

        // 5. Multi-socket bus 0x80 PMC (0000:80:1f.2) still matches when 0000:00:1f.0 is deferred,
        //    and Master Abort 0xFFFF_FFFF in GEN_PMCON_A (0xA0..0xA4) is rejected as Unavailable.
        let mut bus80 = MemSysfs::default();
        bus80.insert_dir("sys/bus/pci/devices", &["0000:00:1f.0", "0000:80:1f.2"]);
        bus80.insert_text("sys/bus/pci/devices/0000:00:1f.0/vendor", "0x8086\n");
        bus80.insert_text("sys/bus/pci/devices/0000:00:1f.0/device", "0xa1c1\n");
        bus80.insert_text("sys/bus/pci/devices/0000:00:1f.0/class", "0x060100\n");
        bus80.insert_text("sys/bus/pci/devices/0000:80:1f.2/vendor", "0x8086\n");
        bus80.insert_text("sys/bus/pci/devices/0000:80:1f.2/device", "0xa1a1\n");
        bus80.insert_text("sys/bus/pci/devices/0000:80:1f.2/class", "0x058000\n");
        let mut bus80_cfg = vec![0u8; 256];
        bus80_cfg[0xA4..0xA8].copy_from_slice(&(1u32 << 1).to_le_bytes());
        bus80.insert_bytes("sys/bus/pci/devices/0000:80:1f.2/config", bus80_cfg);
        let ChipsetResetStatus::Ok(bus80_reading) = probe_chipset_reset(&bus80) else {
            panic!("expected Ok from bus 0x80 C620 PMC");
        };
        assert_eq!(bus80_reading.bdf, "0000:80:1f.2");
        assert!(bus80_reading.flags.contains(&"PWR_FLR".to_string()));

        // Master Abort 0xFFFFFFFF in GEN_PMCON_A (0xA0..0xA4) must return Unavailable
        let mut abort_cfg = vec![0u8; 256];
        abort_cfg[0xA0..0xA4].copy_from_slice(&u32::MAX.to_le_bytes());
        bus80.insert_bytes("sys/bus/pci/devices/0000:80:1f.2/config", abort_cfg);
        assert!(matches!(
            probe_chipset_reset(&bus80),
            ChipsetResetStatus::Unavailable { ref reason } if reason.contains("0xffffffff")
        ));
    }

    #[test]
    fn misplaced_c620_pmc_id_on_func0_or_func5_is_rejected() {
        for (bdf, cls) in [
            ("0000:00:1f.0", "0x058000\n"),
            ("0000:00:1f.5", "0x0c8000\n"),
        ] {
            let mut fs = MemSysfs::default();
            fs.insert_dir("sys/bus/pci/devices", &[bdf]);
            fs.insert_text(&format!("sys/bus/pci/devices/{bdf}/vendor"), "0x8086\n");
            fs.insert_text(&format!("sys/bus/pci/devices/{bdf}/device"), "0xa1a1\n");
            fs.insert_text(&format!("sys/bus/pci/devices/{bdf}/class"), cls);
            let mut cfg = vec![0u8; 256];
            cfg[0xA4..0xA8].copy_from_slice(&((1u32 << 1) | (1u32 << 18)).to_le_bytes());
            fs.insert_bytes(&format!("sys/bus/pci/devices/{bdf}/config"), cfg);

            assert!(
                matches!(
                    probe_chipset_reset(&fs),
                    ChipsetResetStatus::Unavailable { .. }
                ),
                "C620 PMC ID misplaced on {bdf} must be rejected"
            );
            assert!(
                !fs.was_opened(&format!("sys/bus/pci/devices/{bdf}/config")),
                "PCI config for misplaced C620 PMC ID on {bdf} must NEVER be opened"
            );
        }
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

        // Whitelisted Intel C620 PMC (00:1f.2) with EACCES -> PermissionDenied
        let mut denied = MemSysfs::default();
        denied.insert_dir("sys/bus/pci/devices", &["0000:00:1f.2"]);
        denied.insert_text("sys/bus/pci/devices/0000:00:1f.2/vendor", "0x8086\n");
        denied.insert_text("sys/bus/pci/devices/0000:00:1f.2/device", "0xa1a1\n");
        denied.insert_text("sys/bus/pci/devices/0000:00:1f.2/class", "0x058000\n");
        denied.deny("sys/bus/pci/devices/0000:00:1f.2/config");

        assert!(matches!(
            probe_chipset_reset(&denied),
            ChipsetResetStatus::PermissionDenied { ref bdf, .. } if bdf == "0000:00:1f.2"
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

        // 2. AMD FCH with read-only sysfs attribute (SyncFlood bit 27 + ThermalTrip bit 0)
        let mut sysfs_amd = MemSysfs::default();
        sysfs_amd.insert_dir("sys/bus/pci/devices", &["0000:00:14.3"]);
        sysfs_amd.insert_text("sys/bus/pci/devices/0000:00:14.3/vendor", "0x1022\n");
        sysfs_amd.insert_text("sys/bus/pci/devices/0000:00:14.3/device", "0x790e\n");
        sysfs_amd.insert_text(
            "sys/bus/pci/devices/0000:00:14.3/s5_reset_status",
            "0x08000001\n",
        );
        let ChipsetResetStatus::Ok(reading) = probe_chipset_reset(&sysfs_amd) else {
            panic!("expected Ok from AMD sysfs attr");
        };
        assert_eq!(reading.platform, ChipsetPlatform::AmdFch);
        assert_eq!(reading.source, "amd_sysfs");
        assert_eq!(reading.amd_s5_reset_status, Some(0x0800_0001));
        assert_eq!(reading.raw_line, None);
        assert!(reading.flags.contains(&"SYNC_FLOOD".to_string()));
        assert!(reading.flags.contains(&"THERMAL_TRIP".to_string()));

        // 3. AMD FCH with kmsg/journal log extraction (Watchdog bit 29 + PwrGoodFail bit 24 + TripleFault bit 23)
        let logs = vec!["kernel: amd_fch: S5_RESET_STATUS=0x21800000".to_string()];
        let ChipsetResetStatus::Ok(log_reading) = probe_chipset_reset_with_logs(&mmio, &logs)
        else {
            panic!("expected Ok from AMD kmsg log");
        };
        assert_eq!(log_reading.source, "amd_kmsg_log");
        assert_eq!(log_reading.amd_s5_reset_status, Some(0x2180_0000));
        assert_eq!(
            log_reading.raw_line.as_deref(),
            Some("kernel: amd_fch: S5_RESET_STATUS=0x21800000")
        );
        assert!(log_reading.flags.contains(&"WATCHDOG_RST".to_string()));
        assert!(log_reading.flags.contains(&"PWR_GOOD_FAIL".to_string()));
        assert!(log_reading.flags.contains(&"TRIPLE_FAULT".to_string()));

        // 3b. Real Linux kernel x86/amd boot0 line: Previous system reset reason [0x00300800]
        let boot0_logs = vec![
            "6,120,250000,-;x86/amd: Previous system reset reason [0x00300800]: ACPI power state / SW CF9"
                .to_string(),
        ];
        let ChipsetResetStatus::Ok(boot0_reading) =
            probe_chipset_reset_with_logs_and_source(&mmio, &boot0_logs, "boot0_kmsg")
        else {
            panic!("expected Ok from boot0_kmsg");
        };
        assert_eq!(boot0_reading.source, "boot0_kmsg");
        assert_eq!(boot0_reading.amd_s5_reset_status, Some(0x0030_0800));
        assert!(boot0_reading
            .raw_line
            .as_deref()
            .unwrap_or("")
            .contains("Previous system reset reason [0x00300800]"));
        assert_eq!(
            boot0_reading.flags,
            vec!["SW_CF9".to_string(), "ACPI_PWR_STATE".to_string()]
        );

        // 3c. SyncFlood text fallback sets calibrated bit 27 (0x0800_0000)
        let sf_logs = vec!["kernel: [0.123] amd_fch: SyncFlood reset detected".to_string()];
        assert_eq!(
            extract_amd_s5_from_log_lines(&sf_logs),
            Some((
                1u32 << 27,
                "kernel: [0.123] amd_fch: SyncFlood reset detected".to_string()
            ))
        );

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

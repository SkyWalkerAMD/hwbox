//! Strictly read-only AMD `amdgpu` sysfs/RAS collector with server BMC integrated VGA/display
//! filtering.
//!
//! Uses [`SysfsAccess`] exclusively (zero `unsafe`, zero subprocesses, zero mutating writes) so
//! real Linux hosts and cross-platform Windows/Linux test fixtures behave identically.

use std::collections::BTreeMap;

use crate::traits::SysfsAccess;

/// AMD/ATI PCI Vendor ID (`0x1002`).
pub const PCI_VENDOR_AMD: u16 = 0x1002;

/// PCI Base Class `0x03` (Display controller: VGA `0x0300`, 3D `0x0302`, Display `0x0380`).
const PCI_BASE_CLASS_DISPLAY: u32 = 0x03;

/// Fixed read-only whitelist of `amdgpu` RAS error count sysfs attributes under `<dev>/ras/`.
pub const AMD_RAS_ERR_FILE_NAMES: &[&str] = &[
    "umc_err_count",
    "gfx_err_count",
    "sdma_err_count",
    "pcie_bif_err_count",
    "mmhub_err_count",
    "xgmi_wafl_err_count",
    "hdp_err_count",
    "mca_err_count",
];

/// Returns `true` when `(vendor_id, device_id)` identifies a server BMC integrated VGA/display
/// controller or virtual console VGA adapter that must be filtered out from discrete GPU probes.
pub fn is_bmc_display_pci(vendor_id: u16, device_id: u16) -> bool {
    match vendor_id {
        // ASPEED AST2400/2500/2600/2700 BMC VGA (all devices)
        0x1a03 => true,
        // Matrox G200e*/MGA BMC VGA (all devices)
        0x102b => true,
        // Silicon Motion SM750/SM768 BMC VGA (all devices)
        0x126f => true,
        // HiSilicon BMC VGA (Hi1710 / Hi1711)
        0x19e5 => matches!(device_id, 0x1710 | 0x1711),
        // Legacy ATI BMC VGA (ES1000/RN50 = 0x515e, Rage XL = 0x4752)
        0x1002 => matches!(device_id, 0x515e | 0x4752),
        // Cirrus Logic GD5446 virtual/BMC VGA
        0x1013 => true,
        // QEMU/Bochs virtual VGA
        0x1234 => device_id == 0x1111,
        _ => false,
    }
}

/// Returns `true` when `(vendor_id, device_id, class_code)` represents an AMD discrete/compute GPU
/// (PCI vendor `0x1002`, display base class `0x03` covering `0x0300`/`0x0302`/`0x0380`, and NOT a
/// server BMC integrated VGA chip such as legacy ATI ES1000/Rage XL).
pub fn is_amd_discrete_gpu_pci(vendor_id: u16, device_id: u16, class_code: u32) -> bool {
    vendor_id == PCI_VENDOR_AMD
        && (class_code >> 16) == PCI_BASE_CLASS_DISPLAY
        && !is_bmc_display_pci(vendor_id, device_id)
}

/// Raw read-only sysfs telemetry snapshot collected for a single AMD discrete GPU.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawAmdGpuSysfs {
    pub pci_bdf: String,
    pub drm_card: Option<String>,
    pub vendor_id: u16,
    pub device_id: u16,
    pub driver_name: Option<String>,
    pub ras_err_files: BTreeMap<String, String>,
    pub ras_features: Option<String>,
    pub gpu_vram_bad_pages: Option<String>,
    pub gpu_reset_count: Option<String>,
    pub hwmon_temps_mc: BTreeMap<String, String>,
    pub hwmon_power_uw: Option<String>,
    pub hwmon_power_cap_uw: Option<String>,
    pub throttle_status: Option<String>,
    pub current_link_speed: Option<String>,
    pub current_link_width: Option<String>,
    pub max_link_speed: Option<String>,
    pub max_link_width: Option<String>,
}

/// Result of scanning `/sys/bus/pci/devices` for AMD discrete GPUs via [`probe_amd_gpus`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AmdGpuProbeResult {
    pub gpus: Vec<RawAmdGpuSysfs>,
    pub filtered_bmc_display_count: usize,
}

/// Scan `sys/bus/pci/devices` (and correlate optional `sys/class/drm/card*`) strictly read-only
/// via [`SysfsAccess`], returning raw sysfs telemetry for AMD discrete GPUs while filtering out
/// server BMC display adapters (`ASPEED`, `Matrox`, `Silicon Motion`, `HiSilicon`, `ATI ES1000`,
/// `Rage XL`, `Cirrus`, `QEMU/Bochs`).
///
/// Nodes with zero GPUs or only BMC VGA controllers cleanly return `gpus: []` with zero errors.
pub fn probe_amd_gpus(sysfs: &dyn SysfsAccess) -> AmdGpuProbeResult {
    let Ok(pci_entries) = sysfs.list_dir("sys/bus/pci/devices") else {
        return AmdGpuProbeResult::default();
    };

    let drm_card_by_bdf = build_drm_card_map(sysfs);
    let mut gpus = Vec::new();
    let mut filtered_bmc_display_count = 0usize;

    for entry in pci_entries {
        if !is_safe_sysfs_name(&entry) {
            continue;
        }
        let dev_base = format!("sys/bus/pci/devices/{entry}");
        let Some(vendor_id) = read_hex_u16(sysfs, &format!("{dev_base}/vendor")) else {
            continue;
        };
        let Some(class_code) = read_hex_u32(sysfs, &format!("{dev_base}/class")) else {
            continue;
        };
        if (class_code >> 16) != PCI_BASE_CLASS_DISPLAY {
            continue;
        }

        let device_id = read_hex_u16(sysfs, &format!("{dev_base}/device")).unwrap_or(0);
        if is_bmc_display_pci(vendor_id, device_id) {
            filtered_bmc_display_count += 1;
            continue;
        }
        if !is_amd_discrete_gpu_pci(vendor_id, device_id, class_code) {
            continue;
        }

        let pci_bdf = normalize_sysfs_pci_bdf(&entry);
        let drm_card = find_device_drm_card(sysfs, &dev_base)
            .or_else(|| drm_card_by_bdf.get(&pci_bdf).cloned());
        let driver_name = read_pci_driver_name(sysfs, &dev_base);

        let mut ras_err_files = BTreeMap::new();
        for &fname in AMD_RAS_ERR_FILE_NAMES {
            if let Some(content) = read_trimmed_nonempty(sysfs, &format!("{dev_base}/ras/{fname}"))
            {
                ras_err_files.insert(fname.to_string(), content);
            }
        }

        let ras_features = read_trimmed_nonempty(sysfs, &format!("{dev_base}/ras/features"))
            .or_else(|| read_trimmed_nonempty(sysfs, &format!("{dev_base}/ras_features")));

        let gpu_vram_bad_pages =
            read_trimmed_nonempty(sysfs, &format!("{dev_base}/ras/gpu_vram_bad_pages")).or_else(
                || read_trimmed_nonempty(sysfs, &format!("{dev_base}/gpu_vram_bad_pages")),
            );

        let gpu_reset_count = read_trimmed_nonempty(sysfs, &format!("{dev_base}/gpu_reset_count"))
            .or_else(|| read_trimmed_nonempty(sysfs, &format!("{dev_base}/ras/gpu_reset_count")))
            .or_else(|| read_trimmed_nonempty(sysfs, &format!("{dev_base}/reset_counter")));

        let (hwmon_temps_mc, hwmon_power_uw, hwmon_power_cap_uw) =
            read_device_hwmon(sysfs, &dev_base);

        let throttle_status = read_trimmed_nonempty(sysfs, &format!("{dev_base}/throttle_status"))
            .or_else(|| read_trimmed_nonempty(sysfs, &format!("{dev_base}/ras/throttle_status")))
            .or_else(|| read_trimmed_nonempty(sysfs, &format!("{dev_base}/pp_throttle_status")));

        let current_link_speed =
            read_trimmed_nonempty(sysfs, &format!("{dev_base}/current_link_speed"));
        let current_link_width =
            read_trimmed_nonempty(sysfs, &format!("{dev_base}/current_link_width"));
        let max_link_speed = read_trimmed_nonempty(sysfs, &format!("{dev_base}/max_link_speed"));
        let max_link_width = read_trimmed_nonempty(sysfs, &format!("{dev_base}/max_link_width"));

        gpus.push(RawAmdGpuSysfs {
            pci_bdf,
            drm_card,
            vendor_id,
            device_id,
            driver_name,
            ras_err_files,
            ras_features,
            gpu_vram_bad_pages,
            gpu_reset_count,
            hwmon_temps_mc,
            hwmon_power_uw,
            hwmon_power_cap_uw,
            throttle_status,
            current_link_speed,
            current_link_width,
            max_link_speed,
            max_link_width,
        });
    }

    gpus.sort_by(|a, b| a.pci_bdf.cmp(&b.pci_bdf));

    AmdGpuProbeResult {
        gpus,
        filtered_bmc_display_count,
    }
}

/// Normalize a PCI BDF directory name from Linux (`0000:03:00.0`) or Windows fixtures
/// (`0000_03_00.0`) into canonical lowercase `dddd:bb:dd.f`.
pub fn normalize_sysfs_pci_bdf(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix("PCI:")
        .or_else(|| raw.trim().strip_prefix("pci:"))
        .unwrap_or(raw.trim());
    let lower = trimmed.to_ascii_lowercase();

    let parts: Vec<&str> = if lower.contains(':') {
        lower.split(':').collect()
    } else if lower.matches('_').count() == 2 {
        lower.split('_').collect()
    } else {
        return lower;
    };

    if parts.len() == 3 {
        let domain = if parts[0].len() == 8 && parts[0].starts_with("0000") {
            &parts[0][4..]
        } else {
            parts[0]
        };
        let bus = parts[1];
        let dev_fn = if parts[2].contains('.') {
            parts[2].to_string()
        } else {
            format!("{}.0", parts[2])
        };
        return format!("{domain}:{bus}:{dev_fn}");
    }

    lower
}

fn is_safe_sysfs_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn is_drm_card_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("card") {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn find_device_drm_card(sysfs: &dyn SysfsAccess, dev_base: &str) -> Option<String> {
    let entries = sysfs.list_dir(&format!("{dev_base}/drm")).ok()?;
    entries.into_iter().find(|name| is_drm_card_name(name))
}

fn build_drm_card_map(sysfs: &dyn SysfsAccess) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(entries) = sysfs.list_dir("sys/class/drm") else {
        return map;
    };

    for entry in entries {
        if !is_drm_card_name(&entry) {
            continue;
        }
        let dev_path = format!("sys/class/drm/{entry}/device");
        let bdf = sysfs
            .read_link(&dev_path)
            .ok()
            .and_then(|target| last_path_segment(&target).map(normalize_sysfs_pci_bdf))
            .or_else(|| {
                let uevent = sysfs.read_to_string(&format!("{dev_path}/uevent")).ok()?;
                parse_uevent_field(&uevent, "PCI_SLOT_NAME").map(normalize_sysfs_pci_bdf)
            });

        if let Some(bdf) = bdf {
            map.entry(bdf).or_insert(entry);
        }
    }

    map
}

fn read_pci_driver_name(sysfs: &dyn SysfsAccess, dev_base: &str) -> Option<String> {
    if let Ok(target) = sysfs.read_link(&format!("{dev_base}/driver")) {
        if let Some(name) = last_path_segment(&target) {
            return Some(name.to_string());
        }
    }
    if let Ok(uevent) = sysfs.read_to_string(&format!("{dev_base}/uevent")) {
        if let Some(driver) = parse_uevent_field(&uevent, "DRIVER") {
            return Some(driver.to_string());
        }
    }
    read_trimmed_nonempty(sysfs, &format!("{dev_base}/driver"))
}

fn read_device_hwmon(
    sysfs: &dyn SysfsAccess,
    dev_base: &str,
) -> (BTreeMap<String, String>, Option<String>, Option<String>) {
    let mut temps = BTreeMap::new();
    let mut power_uw = None;
    let mut power_cap_uw = None;

    let Ok(hwmon_entries) = sysfs.list_dir(&format!("{dev_base}/hwmon")) else {
        return (temps, power_uw, power_cap_uw);
    };

    for entry in hwmon_entries {
        if !is_safe_sysfs_name(&entry) || !entry.starts_with("hwmon") {
            continue;
        }
        let hwmon_base = format!("{dev_base}/hwmon/{entry}");

        for idx in 1..=3u8 {
            let input_key = format!("temp{idx}_input");
            if let Some(val) = read_trimmed_nonempty(sysfs, &format!("{hwmon_base}/{input_key}")) {
                let label = read_trimmed_nonempty(sysfs, &format!("{hwmon_base}/temp{idx}_label"))
                    .map(|l| l.to_ascii_lowercase())
                    .filter(|l| !l.is_empty())
                    .unwrap_or(input_key);
                temps.entry(label).or_insert(val);
            }
        }

        if power_uw.is_none() {
            power_uw = read_trimmed_nonempty(sysfs, &format!("{hwmon_base}/power1_average"))
                .or_else(|| read_trimmed_nonempty(sysfs, &format!("{hwmon_base}/power1_input")));
        }

        if power_cap_uw.is_none() {
            power_cap_uw = read_trimmed_nonempty(sysfs, &format!("{hwmon_base}/power1_cap"));
        }
    }

    (temps, power_uw, power_cap_uw)
}

fn parse_uevent_field<'a>(uevent: &'a str, key: &str) -> Option<&'a str> {
    for line in uevent.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == key {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn last_path_segment(path: &str) -> Option<&str> {
    path.trim().rsplit(['/', '\\']).find(|seg| !seg.is_empty())
}

fn read_trimmed_nonempty(sysfs: &dyn SysfsAccess, rel_path: &str) -> Option<String> {
    let raw = sysfs.read_to_string(rel_path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_hex_u32(sysfs: &dyn SysfsAccess, rel_path: &str) -> Option<u32> {
    let raw = sysfs.read_to_string(rel_path).ok()?;
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return None;
    }
    u32::from_str_radix(hex, 16).ok()
}

fn read_hex_u16(sysfs: &dyn SysfsAccess, rel_path: &str) -> Option<u16> {
    let raw = sysfs.read_to_string(rel_path).ok()?;
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return None;
    }
    u16::from_str_radix(hex, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sysfs::RealSysfs;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-amd-gpu-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    fn write_pci_device(root: &Path, entry: &str, vendor: &str, device: &str, class: &str) {
        let dev = root.join("sys/bus/pci/devices").join(entry);
        fs::create_dir_all(&dev).unwrap();
        fs::write(dev.join("vendor"), format!("{vendor}\n")).unwrap();
        fs::write(dev.join("device"), format!("{device}\n")).unwrap();
        fs::write(dev.join("class"), format!("{class}\n")).unwrap();
    }

    #[test]
    fn bmc_display_filter_matches_all_server_bmc_and_virtual_vga_chips() {
        // ASPEED AST2400/2500/2600/2700
        assert!(is_bmc_display_pci(0x1a03, 0x2000));
        assert!(is_bmc_display_pci(0x1a03, 0x2010));
        // Matrox G200e*
        assert!(is_bmc_display_pci(0x102b, 0x0536));
        assert!(is_bmc_display_pci(0x102b, 0x0538));
        // Silicon Motion SM750/SM768
        assert!(is_bmc_display_pci(0x126f, 0x0750));
        assert!(is_bmc_display_pci(0x126f, 0x0768));
        // HiSilicon BMC VGA
        assert!(is_bmc_display_pci(0x19e5, 0x1711));
        assert!(is_bmc_display_pci(0x19e5, 0x1710));
        assert!(!is_bmc_display_pci(0x19e5, 0x0200));
        // Legacy ATI BMC VGA (ES1000/RN50 & Rage XL)
        assert!(is_bmc_display_pci(0x1002, 0x515e));
        assert!(is_bmc_display_pci(0x1002, 0x4752));
        // Cirrus Logic GD5446 & QEMU/Bochs virtual VGA
        assert!(is_bmc_display_pci(0x1013, 0x00b8));
        assert!(is_bmc_display_pci(0x1234, 0x1111));
        assert!(!is_bmc_display_pci(0x1234, 0x9999));

        // Discrete AMD GPUs must NOT be filtered as BMC displays
        assert!(!is_bmc_display_pci(0x1002, 0x74a1));
        assert!(!is_bmc_display_pci(0x1002, 0x740c));
        assert!(!is_bmc_display_pci(0x1002, 0x744c));

        assert!(is_amd_discrete_gpu_pci(0x1002, 0x74a1, 0x038000));
        assert!(is_amd_discrete_gpu_pci(0x1002, 0x740c, 0x030200));
        assert!(is_amd_discrete_gpu_pci(0x1002, 0x744c, 0x030000));
        assert!(!is_amd_discrete_gpu_pci(0x1002, 0x515e, 0x030000));
        assert!(!is_amd_discrete_gpu_pci(0x1002, 0x4752, 0x030000));
        assert!(!is_amd_discrete_gpu_pci(0x1002, 0xab30, 0x040300));
        assert!(!is_amd_discrete_gpu_pci(0x10de, 0x26b5, 0x030200));
    }

    #[test]
    fn probe_amd_gpus_filters_all_bmc_vga_chips_and_handles_zero_gpu_nodes() {
        // 1. Completely empty headless node -> zero GPUs, zero BMC displays, zero errors
        let empty_root = temp_root("headless-empty");
        let empty_res = probe_amd_gpus(&RealSysfs::with_root(&empty_root));
        assert!(empty_res.gpus.is_empty());
        assert_eq!(empty_res.filtered_bmc_display_count, 0);

        // 2. Server node containing only BMC VGA adapters + ASPEED bridge + NVIDIA GPU
        let bmc_root = temp_root("bmc-only");
        write_pci_device(&bmc_root, "0000_01_00.0", "0x1a03", "0x2000", "0x030000"); // ASPEED AST2500/2600
        write_pci_device(&bmc_root, "0000_01_00.1", "0x1a03", "0x1150", "0x060400"); // ASPEED PCI bridge (not display)
        write_pci_device(&bmc_root, "0000_02_00.0", "0x102b", "0x0536", "0x030000"); // Matrox G200e
        write_pci_device(&bmc_root, "0000_03_00.0", "0x126f", "0x0750", "0x030000"); // Silicon Motion SM750
        write_pci_device(&bmc_root, "0000_04_00.0", "0x19e5", "0x1711", "0x030000"); // HiSilicon BMC
        write_pci_device(&bmc_root, "0000_05_00.0", "0x1002", "0x515e", "0x030000"); // ATI ES1000
        write_pci_device(&bmc_root, "0000_06_00.0", "0x1002", "0x4752", "0x030000"); // ATI Rage XL
        write_pci_device(&bmc_root, "0000_07_00.0", "0x1013", "0x00b8", "0x030000"); // Cirrus GD5446
        write_pci_device(&bmc_root, "0000_08_00.0", "0x1234", "0x1111", "0x030000"); // QEMU VGA
        write_pci_device(&bmc_root, "0000_81_00.0", "0x10de", "0x26b5", "0x030200"); // NVIDIA (not AMD, not BMC)

        let bmc_res = probe_amd_gpus(&RealSysfs::with_root(&bmc_root));
        assert!(bmc_res.gpus.is_empty());
        assert_eq!(bmc_res.filtered_bmc_display_count, 8);

        let _ = fs::remove_dir_all(&empty_root);
        let _ = fs::remove_dir_all(&bmc_root);
    }

    #[test]
    fn probe_amd_gpus_collects_ras_hwmon_pcie_and_drm_card_from_windows_style_bdf() {
        let root = temp_root("amd-discrete");

        // BMC ASPEED VGA alongside discrete AMD GPU
        write_pci_device(&root, "0000_01_00.0", "0x1a03", "0x2000", "0x030000");

        // Real discrete AMD GPU fixture using Windows-safe BDF directory name
        let dev = root.join("sys/bus/pci/devices/0000_03_00.0");
        write_pci_device(&root, "0000_03_00.0", "0x1002", "0x74a1", "0x038000");
        fs::write(
            dev.join("uevent"),
            "DRIVER=amdgpu\nPCI_SLOT_NAME=0000:03:00.0\n",
        )
        .unwrap();
        fs::create_dir_all(dev.join("ras")).unwrap();
        fs::write(dev.join("ras/umc_err_count"), "ue: 2\nce: 11\n").unwrap();
        fs::write(dev.join("ras/gfx_err_count"), "ue: 0\nce: 1\n").unwrap();
        fs::write(dev.join("ras/features"), "feature mask: 0x1fff\n").unwrap();
        fs::write(
            dev.join("ras/gpu_vram_bad_pages"),
            "0x00001234 : 0x00001000 : R\n0x00005678 : 0x00001000 : P\n",
        )
        .unwrap();
        fs::write(dev.join("gpu_reset_count"), "3\n").unwrap();
        fs::write(dev.join("throttle_status"), "0x0000000100000001\n").unwrap();
        fs::write(dev.join("current_link_speed"), "2.5 GT/s PCIe\n").unwrap();
        fs::write(dev.join("current_link_width"), "8\n").unwrap();
        fs::write(dev.join("max_link_speed"), "16.0 GT/s PCIe\n").unwrap();
        fs::write(dev.join("max_link_width"), "16\n").unwrap();

        let hwmon = dev.join("hwmon/hwmon2");
        fs::create_dir_all(&hwmon).unwrap();
        fs::write(hwmon.join("temp1_label"), "edge\n").unwrap();
        fs::write(hwmon.join("temp1_input"), "54000\n").unwrap();
        fs::write(hwmon.join("temp2_label"), "junction\n").unwrap();
        fs::write(hwmon.join("temp2_input"), "89000\n").unwrap();
        fs::write(hwmon.join("temp3_label"), "mem\n").unwrap();
        fs::write(hwmon.join("temp3_input"), "78000\n").unwrap();
        fs::write(hwmon.join("power1_average"), "285000000\n").unwrap();
        fs::write(hwmon.join("power1_cap"), "300000000\n").unwrap();

        // Correlate DRM card via sys/class/drm/card1/device/uevent
        let drm_card1 = root.join("sys/class/drm/card1/device");
        fs::create_dir_all(&drm_card1).unwrap();
        fs::write(drm_card1.join("uevent"), "PCI_SLOT_NAME=0000:03:00.0\n").unwrap();

        let res = probe_amd_gpus(&RealSysfs::with_root(&root));
        assert_eq!(res.filtered_bmc_display_count, 1);
        assert_eq!(res.gpus.len(), 1);

        let gpu = &res.gpus[0];
        assert_eq!(gpu.pci_bdf, "0000:03:00.0");
        assert_eq!(gpu.drm_card.as_deref(), Some("card1"));
        assert_eq!(gpu.vendor_id, 0x1002);
        assert_eq!(gpu.device_id, 0x74a1);
        assert_eq!(gpu.driver_name.as_deref(), Some("amdgpu"));
        assert_eq!(
            gpu.ras_err_files.get("umc_err_count").map(String::as_str),
            Some("ue: 2\nce: 11")
        );
        assert_eq!(
            gpu.ras_err_files.get("gfx_err_count").map(String::as_str),
            Some("ue: 0\nce: 1")
        );
        assert_eq!(gpu.ras_features.as_deref(), Some("feature mask: 0x1fff"));
        assert!(gpu
            .gpu_vram_bad_pages
            .as_deref()
            .is_some_and(|s| s.contains("0x00001234")));
        assert_eq!(gpu.gpu_reset_count.as_deref(), Some("3"));
        assert_eq!(
            gpu.hwmon_temps_mc.get("edge").map(String::as_str),
            Some("54000")
        );
        assert_eq!(
            gpu.hwmon_temps_mc.get("junction").map(String::as_str),
            Some("89000")
        );
        assert_eq!(
            gpu.hwmon_temps_mc.get("mem").map(String::as_str),
            Some("78000")
        );
        assert_eq!(gpu.hwmon_power_uw.as_deref(), Some("285000000"));
        assert_eq!(gpu.hwmon_power_cap_uw.as_deref(), Some("300000000"));
        assert_eq!(gpu.throttle_status.as_deref(), Some("0x0000000100000001"));
        assert_eq!(gpu.current_link_speed.as_deref(), Some("2.5 GT/s PCIe"));
        assert_eq!(gpu.current_link_width.as_deref(), Some("8"));
        assert_eq!(gpu.max_link_speed.as_deref(), Some("16.0 GT/s PCIe"));
        assert_eq!(gpu.max_link_width.as_deref(), Some("16"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_amd_gpus_supports_fallback_reset_counter_power_input_and_unlabeled_hwmon() {
        let root = temp_root("amd-fallbacks");
        let dev = root.join("sys/bus/pci/devices/0000_c1_00.0");
        write_pci_device(&root, "0000_c1_00.0", "0x1002", "0x740c", "0x030200");
        fs::create_dir_all(dev.join("drm/card0")).unwrap();
        fs::create_dir_all(dev.join("drm/card0-DP-1")).unwrap();
        fs::write(dev.join("reset_counter"), "7\n").unwrap();
        fs::write(dev.join("pp_throttle_status"), "thermal\n").unwrap();

        let hwmon = dev.join("hwmon/hwmon0");
        fs::create_dir_all(&hwmon).unwrap();
        fs::write(hwmon.join("temp1_input"), "48000\n").unwrap();
        fs::write(hwmon.join("temp2_input"), "65000\n").unwrap();
        fs::write(hwmon.join("power1_input"), "190000000\n").unwrap();

        let res = probe_amd_gpus(&RealSysfs::with_root(&root));
        assert_eq!(res.gpus.len(), 1);
        let gpu = &res.gpus[0];
        assert_eq!(gpu.pci_bdf, "0000:c1:00.0");
        assert_eq!(gpu.drm_card.as_deref(), Some("card0"));
        assert_eq!(gpu.gpu_reset_count.as_deref(), Some("7"));
        assert_eq!(gpu.throttle_status.as_deref(), Some("thermal"));
        assert_eq!(
            gpu.hwmon_temps_mc.get("temp1_input").map(String::as_str),
            Some("48000")
        );
        assert_eq!(
            gpu.hwmon_temps_mc.get("temp2_input").map(String::as_str),
            Some("65000")
        );
        assert_eq!(gpu.hwmon_power_uw.as_deref(), Some("190000000"));

        let _ = fs::remove_dir_all(&root);
    }
}

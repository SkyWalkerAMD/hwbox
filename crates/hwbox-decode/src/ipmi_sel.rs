//! Server motherboard OEM IPMI SEL dictionary decoder (IANA PEN lookup, dual-path Type 0x02 &
//! Type 0xC0..=0xFF OEM decoding, and zero-false-positive `IPMI_SEL_OEM_RAW` safe fallback).

use hwbox_proto::fault::Severity;
use serde::{Deserialize, Serialize};

use crate::cursor::encode_hex;

/// Canonical IANA Private Enterprise Numbers (3-byte LE in IPMI).
pub const IANA_HPE_LEGACY: u32 = 11; // 0x00000B
pub const IANA_INTEL: u32 = 343; // 0x000157
pub const IANA_DELL: u32 = 674; // 0x0002A2
pub const IANA_ASUS: u32 = 2_623; // 0x000A3F
pub const IANA_SUPERMICRO: u32 = 10_876; // 0x002A7C
pub const IANA_LENOVO_LEGACY: u32 = 19_046; // 0x004A66
pub const IANA_LENOVO: u32 = 20_301; // 0x004F4D
pub const IANA_HPE: u32 = 47_196; // 0x00B85C
pub const IANA_OPENBMC: u32 = 49_871; // 0x00C2CF

/// Canonical OEM SEL event codes wired into `classifier.rs`.
pub const CODE_IPMI_SEL_OEM_THERMAL_TRIP: &str = "IPMI_SEL_OEM_THERMAL_TRIP";
pub const CODE_IPMI_SEL_OEM_VRM_FAULT: &str = "IPMI_SEL_OEM_VRM_FAULT";
pub const CODE_IPMI_SEL_OEM_PSU_FAIL: &str = "IPMI_SEL_OEM_PSU_FAIL";
pub const CODE_IPMI_SEL_OEM_AC_LOST: &str = "IPMI_SEL_OEM_AC_LOST";
pub const CODE_IPMI_SEL_OEM_MEM_UE: &str = "IPMI_SEL_OEM_MEM_UE";
pub const CODE_IPMI_SEL_OEM_MEM_CE: &str = "IPMI_SEL_OEM_MEM_CE";
pub const CODE_IPMI_SEL_OEM_CPU_IERR: &str = "IPMI_SEL_OEM_CPU_IERR";
pub const CODE_IPMI_SEL_OEM_PCIE_FATAL: &str = "IPMI_SEL_OEM_PCIE_FATAL";
pub const CODE_IPMI_SEL_OEM_WATCHDOG_ASR: &str = "IPMI_SEL_OEM_WATCHDOG_ASR";
pub const CODE_IPMI_SEL_OEM_RAW: &str = "IPMI_SEL_OEM_RAW";

/// Recognized server BMC/motherboard OEM vendor derived from IANA Enterprise Number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OemVendor {
    Supermicro,
    Dell,
    Hpe,
    Intel,
    Lenovo,
    Asus,
    OpenBmc,
    Unknown(u32),
}

impl OemVendor {
    /// Human-readable canonical vendor string.
    pub fn label(self) -> String {
        match self {
            Self::Supermicro => "Supermicro".to_string(),
            Self::Dell => "Dell".to_string(),
            Self::Hpe => "HPE".to_string(),
            Self::Intel => "Intel".to_string(),
            Self::Lenovo => "Lenovo".to_string(),
            Self::Asus => "ASUSTeK".to_string(),
            Self::OpenBmc => "OpenBMC".to_string(),
            Self::Unknown(id) => format!("Unknown(iana={id})"),
        }
    }
}

/// Look up an OEM vendor by its 24-bit IANA Private Enterprise Number.
pub fn lookup_iana_vendor(iana: u32) -> OemVendor {
    match iana {
        IANA_SUPERMICRO => OemVendor::Supermicro,
        IANA_DELL => OemVendor::Dell,
        IANA_HPE_LEGACY | IANA_HPE => OemVendor::Hpe,
        IANA_INTEL => OemVendor::Intel,
        IANA_LENOVO_LEGACY | IANA_LENOVO => OemVendor::Lenovo,
        IANA_ASUS => OemVendor::Asus,
        IANA_OPENBMC => OemVendor::OpenBmc,
        other => OemVendor::Unknown(other),
    }
}

/// Structured result produced by OEM SEL decoders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OemSelDecoded {
    pub vendor: String,
    pub iana_id: Option<u32>,
    pub code: String,
    pub summary: String,
    pub severity: Severity,
    pub dimm_slot: Option<String>,
}

/// Decode Supermicro IPMI SEL OEM memory extension bytes (`ed2`, `ed3`) into a DIMM slot string.
///
/// Encoding:
/// - `ed3[7:4]`: 0-based CPU/node index (`0 -> CPU1`, `1 -> CPU2`, ...; `0xFF` defaults to `CPU1`)
/// - `ed2[7:4]`: 0-based memory channel (`0..=15 -> 'A'..='P'`)
/// - `ed2[3:0]`: 0-based DIMM slot (`0 -> 1`, `1 -> 2`, ...)
///
/// Example: `ed2 = 0x01, ed3 = 0x00` -> `Some("CPU1 DIMMA2")`.
/// Returns `None` when `ed2 == 0xFF` (IPMI unspecified byte sentinel).
pub fn decode_supermicro_dimm_slot(ed2: u8, ed3: u8) -> Option<String> {
    if ed2 == 0xFF {
        return None;
    }
    let cpu = if ed3 == 0xFF {
        1u8
    } else {
        ((ed3 >> 4) & 0x0F) + 1
    };
    let chan_idx = (ed2 >> 4) & 0x0F;
    let chan = (b'A' + chan_idx) as char;
    let dimm = (ed2 & 0x0F) + 1;
    Some(format!("CPU{cpu} DIMM{chan}{dimm}"))
}

fn resolve_vendor(iana_id: Option<u32>) -> (Option<OemVendor>, String) {
    match iana_id {
        Some(id) => {
            let v = lookup_iana_vendor(id);
            (Some(v), v.label())
        }
        None => (None, "Unknown".to_string()),
    }
}

fn finalize_type02(
    vendor: String,
    iana_id: Option<u32>,
    code: &str,
    summary_base: String,
    base_severity: Severity,
    is_deassert: bool,
    dimm_slot: Option<String>,
) -> OemSelDecoded {
    if is_deassert {
        OemSelDecoded {
            vendor,
            iana_id,
            code: code.to_string(),
            summary: format!("{summary_base} (deasserted)"),
            severity: Severity::Info,
            dimm_slot,
        }
    } else {
        OemSelDecoded {
            vendor,
            iana_id,
            code: code.to_string(),
            summary: summary_base,
            severity: base_severity,
            dimm_slot,
        }
    }
}

/// Path A: Decode Type `0x02` system SEL records carrying vendor-specific OEM extensions or OEM
/// sensor types (`sensor_type >= 0xC0`).
///
/// Returns `None` for standard sensors (`sensor_type < 0xC0`) without a recognized OEM extension so
/// the caller can fall back to standard IPMI 2.0 decoding. For any unrecognized OEM sensor
/// (`sensor_type >= 0xC0`) or unknown vendor, always returns `CODE_IPMI_SEL_OEM_RAW` at
/// `Severity::Info` (zero false positives).
pub fn decode_oem_sel_type02(
    iana_mfg_id: Option<u32>,
    sensor_type: u8,
    sensor_num: u8,
    is_deassert: bool,
    reading_type: u8,
    event_data: [u8; 3],
) -> Option<OemSelDecoded> {
    let (vendor_enum, vendor_label) = resolve_vendor(iana_mfg_id);
    let offset = event_data[0] & 0x0F;

    // Standard sensor (< 0xC0): only intercept Supermicro 0x0C Memory OEM DIMM slot extensions.
    if sensor_type < 0xC0 {
        if vendor_enum == Some(OemVendor::Supermicro) && sensor_type == 0x0C {
            let has_oem_ext =
                (event_data[0] & 0xF0) != 0 || event_data[1] != 0 || event_data[2] != 0;
            if has_oem_ext {
                if let Some(slot) = decode_supermicro_dimm_slot(event_data[1], event_data[2]) {
                    let mapped = match offset {
                        0x00 => Some((
                            "IPMI_SEL_MEM_CE",
                            format!("Supermicro Memory Correctable ECC error ({slot})"),
                            Severity::Warning,
                        )),
                        0x01 => Some((
                            "IPMI_SEL_MEM_UE",
                            format!("Supermicro Memory Uncorrectable ECC error ({slot})"),
                            Severity::Fatal,
                        )),
                        0x02 => Some((
                            "IPMI_SEL_MEM_PARITY",
                            format!("Supermicro Memory Parity error ({slot})"),
                            Severity::Fatal,
                        )),
                        _ => None,
                    };
                    if let Some((code, summary, sev)) = mapped {
                        return Some(finalize_type02(
                            vendor_label,
                            iana_mfg_id,
                            code,
                            summary,
                            sev,
                            is_deassert,
                            Some(slot),
                        ));
                    }
                }
            }
        }
        return None;
    }

    // OEM sensor types (0xC0..=0xFF).
    let raw_fallback = || {
        finalize_type02(
            vendor_label.clone(),
            iana_mfg_id,
            CODE_IPMI_SEL_OEM_RAW,
            format!(
                "{vendor_label} OEM SEL sensor event (sensor_type=0x{sensor_type:02x}, sensor=0x{sensor_num:02x}, reading=0x{reading_type:02x}, offset=0x{offset:02x})"
            ),
            Severity::Info,
            is_deassert,
            None,
        )
    };

    match vendor_enum {
        Some(OemVendor::Supermicro) => match (sensor_type, offset) {
            (0xC0, 0x00) => {
                let has_slot =
                    (event_data[0] & 0xF0) != 0 || event_data[1] != 0 || event_data[2] != 0;
                let slot = has_slot
                    .then(|| decode_supermicro_dimm_slot(event_data[1], event_data[2]))
                    .flatten();
                let summary = match &slot {
                    Some(s) => format!("Supermicro OEM Memory Correctable ECC error ({s})"),
                    None => "Supermicro OEM Memory Correctable ECC error".to_string(),
                };
                Some(finalize_type02(
                    vendor_label,
                    iana_mfg_id,
                    CODE_IPMI_SEL_OEM_MEM_CE,
                    summary,
                    Severity::Warning,
                    is_deassert,
                    slot,
                ))
            }
            (0xC0, 0x01 | 0x02) => {
                let has_slot =
                    (event_data[0] & 0xF0) != 0 || event_data[1] != 0 || event_data[2] != 0;
                let slot = has_slot
                    .then(|| decode_supermicro_dimm_slot(event_data[1], event_data[2]))
                    .flatten();
                let summary = match &slot {
                    Some(s) => format!("Supermicro OEM Memory Uncorrectable ECC error ({s})"),
                    None => "Supermicro OEM Memory Uncorrectable ECC error".to_string(),
                };
                Some(finalize_type02(
                    vendor_label,
                    iana_mfg_id,
                    CODE_IPMI_SEL_OEM_MEM_UE,
                    summary,
                    Severity::Fatal,
                    is_deassert,
                    slot,
                ))
            }
            (0xC2, 0x00) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_CPU_IERR,
                "Supermicro OEM CPLD/Processor CATERR / IERR".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC2, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_THERMAL_TRIP,
                "Supermicro OEM VRD Over-Temp Thermal Trip".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC2, 0x02) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_VRM_FAULT,
                "Supermicro OEM VRD/VRM Fault".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC8 | 0xD0, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_PSU_FAIL,
                "Supermicro OEM Power Supply Failure".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC8 | 0xD0, 0x02) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_AC_LOST,
                "Supermicro OEM AC Power Input Lost".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC8 | 0xD0, 0x03) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_PSU_FAIL,
                "Supermicro OEM Power Supply Redundancy Lost".to_string(),
                Severity::Error,
                is_deassert,
                None,
            )),
            _ => Some(raw_fallback()),
        },
        Some(OemVendor::Dell) => match (sensor_type, offset) {
            (0xC0, 0x00) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_MEM_CE,
                "Dell OEM Memory Correctable ECC error".to_string(),
                Severity::Warning,
                is_deassert,
                None,
            )),
            (0xC0, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_MEM_UE,
                "Dell OEM Memory Uncorrectable ECC error".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC1, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_PCIE_FATAL,
                "Dell OEM PCIe Fatal Error".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC1, 0x02) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_PCIE_FATAL,
                "Dell OEM PCIe Link Degrade Error".to_string(),
                Severity::Error,
                is_deassert,
                None,
            )),
            (0xC2, 0x00 | 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_CPU_IERR,
                "Dell OEM Processor IERR / CATERR".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC3 | 0xC4, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_PSU_FAIL,
                "Dell OEM Power Supply Failure".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC3 | 0xC4, 0x02) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_VRM_FAULT,
                "Dell OEM VRM Fault".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            _ => Some(raw_fallback()),
        },
        Some(OemVendor::Hpe) => match (sensor_type, offset) {
            (0xC0, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_MEM_UE,
                "HPE OEM Memory Uncorrectable ECC error".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC1, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_WATCHDOG_ASR,
                "HPE OEM ASR Watchdog Reset".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC2, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_PSU_FAIL,
                "HPE OEM Power Supply Failure".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC2, 0x02) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_VRM_FAULT,
                "HPE OEM VRM Fault".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            (0xC3, 0x01) => Some(finalize_type02(
                vendor_label,
                iana_mfg_id,
                CODE_IPMI_SEL_OEM_THERMAL_TRIP,
                "HPE OEM Thermal Shutdown".to_string(),
                Severity::Fatal,
                is_deassert,
                None,
            )),
            _ => Some(raw_fallback()),
        },
        _ => Some(raw_fallback()),
    }
}

fn decode_oem_payload(
    record_type: u8,
    is_timestamped: bool,
    iana_id: Option<u32>,
    oem_bytes: &[u8],
) -> OemSelDecoded {
    let (vendor_enum, vendor_label) = resolve_vendor(iana_id);
    let kind = if is_timestamped {
        "timestamped"
    } else {
        "non-timestamped"
    };

    let make_raw = || OemSelDecoded {
        vendor: vendor_label.clone(),
        iana_id,
        code: CODE_IPMI_SEL_OEM_RAW.to_string(),
        summary: format!(
            "{vendor_label} OEM {kind} SEL record (type=0x{record_type:02x}, data={})",
            encode_hex(oem_bytes)
        ),
        severity: Severity::Info,
        dimm_slot: None,
    };

    let Some(&category) = oem_bytes.first() else {
        return make_raw();
    };
    if category == 0x00 || oem_bytes.iter().all(|&b| b == 0) {
        return make_raw();
    }

    match vendor_enum {
        Some(OemVendor::Supermicro) => match category {
            0x01 => {
                let slot = match (oem_bytes.get(1).copied(), oem_bytes.get(2).copied()) {
                    (Some(ed2), Some(ed3)) if ed2 != 0 || ed3 != 0 => {
                        decode_supermicro_dimm_slot(ed2, ed3)
                    }
                    _ => None,
                };
                let summary = match &slot {
                    Some(s) => format!("Supermicro OEM Uncorrectable Memory ECC error ({s})"),
                    None => "Supermicro OEM Uncorrectable Memory ECC error".to_string(),
                };
                OemSelDecoded {
                    vendor: vendor_label,
                    iana_id,
                    code: CODE_IPMI_SEL_OEM_MEM_UE.to_string(),
                    summary,
                    severity: Severity::Fatal,
                    dimm_slot: slot,
                }
            }
            0x02 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_CPU_IERR.to_string(),
                summary: "Supermicro OEM Processor CATERR / IERR".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x03 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_THERMAL_TRIP.to_string(),
                summary: "Supermicro OEM VRD Over-Temp Thermal Trip".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x04 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_VRM_FAULT.to_string(),
                summary: "Supermicro OEM VRD Fault".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x05 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_PSU_FAIL.to_string(),
                summary: "Supermicro OEM Power Supply Failure".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x06 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_AC_LOST.to_string(),
                summary: "Supermicro OEM AC Power Lost".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            _ => make_raw(),
        },
        Some(OemVendor::Dell) => match category {
            0x01 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_MEM_UE.to_string(),
                summary: "Dell OEM Uncorrectable Memory ECC error".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x02 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_PCIE_FATAL.to_string(),
                summary: "Dell OEM PCIe Fatal Error".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x03 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_CPU_IERR.to_string(),
                summary: "Dell OEM Processor IERR / CATERR".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x04 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_PSU_FAIL.to_string(),
                summary: "Dell OEM Power Supply / VRM Fault".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x05 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_VRM_FAULT.to_string(),
                summary: "Dell OEM VRM Fault".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            _ => make_raw(),
        },
        Some(OemVendor::Hpe) => match category {
            0x01 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_MEM_UE.to_string(),
                summary: "HPE OEM Uncorrectable Memory ECC error".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x02 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_WATCHDOG_ASR.to_string(),
                summary: "HPE OEM ASR Watchdog Reset".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x03 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_PSU_FAIL.to_string(),
                summary: "HPE OEM Power Supply / VRM Fault".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            0x04 => OemSelDecoded {
                vendor: vendor_label,
                iana_id,
                code: CODE_IPMI_SEL_OEM_THERMAL_TRIP.to_string(),
                summary: "HPE OEM Thermal Shutdown".to_string(),
                severity: Severity::Fatal,
                dimm_slot: None,
            },
            _ => make_raw(),
        },
        Some(OemVendor::Intel | OemVendor::OpenBmc | OemVendor::Lenovo | OemVendor::Asus) => {
            match category {
                0x01 => OemSelDecoded {
                    vendor: vendor_label.clone(),
                    iana_id,
                    code: CODE_IPMI_SEL_OEM_MEM_UE.to_string(),
                    summary: format!("{vendor_label} OEM Uncorrectable Memory ECC error"),
                    severity: Severity::Fatal,
                    dimm_slot: None,
                },
                0x02 => OemSelDecoded {
                    vendor: vendor_label.clone(),
                    iana_id,
                    code: CODE_IPMI_SEL_OEM_CPU_IERR.to_string(),
                    summary: format!("{vendor_label} OEM Processor IERR / CATERR"),
                    severity: Severity::Fatal,
                    dimm_slot: None,
                },
                0x03 => OemSelDecoded {
                    vendor: vendor_label.clone(),
                    iana_id,
                    code: CODE_IPMI_SEL_OEM_PCIE_FATAL.to_string(),
                    summary: format!("{vendor_label} OEM PCIe Fatal Error"),
                    severity: Severity::Fatal,
                    dimm_slot: None,
                },
                0x04 => OemSelDecoded {
                    vendor: vendor_label.clone(),
                    iana_id,
                    code: CODE_IPMI_SEL_OEM_PSU_FAIL.to_string(),
                    summary: format!("{vendor_label} OEM Power Supply / Power Loss Fault"),
                    severity: Severity::Fatal,
                    dimm_slot: None,
                },
                0x05 => OemSelDecoded {
                    vendor: vendor_label.clone(),
                    iana_id,
                    code: CODE_IPMI_SEL_OEM_THERMAL_TRIP.to_string(),
                    summary: format!("{vendor_label} OEM Thermal Trip"),
                    severity: Severity::Fatal,
                    dimm_slot: None,
                },
                0x06 => OemSelDecoded {
                    vendor: vendor_label.clone(),
                    iana_id,
                    code: CODE_IPMI_SEL_OEM_WATCHDOG_ASR.to_string(),
                    summary: format!("{vendor_label} OEM Watchdog Reset"),
                    severity: Severity::Fatal,
                    dimm_slot: None,
                },
                _ => make_raw(),
            }
        }
        Some(OemVendor::Unknown(_)) | None => make_raw(),
    }
}

/// Path B (timestamped): Decode Type `0xC0..=0xDF` OEM timestamped SEL records (`raw16[10..16]`).
///
/// Unknown IANA IDs, `None` IANA IDs, all-zero payloads, and unrecognized subtypes always fall
/// back safely to `CODE_IPMI_SEL_OEM_RAW` at `Severity::Info`.
pub fn decode_oem_sel_timestamped(
    record_type: u8,
    iana_id: Option<u32>,
    oem_bytes: [u8; 6],
) -> OemSelDecoded {
    decode_oem_payload(record_type, true, iana_id, &oem_bytes)
}

/// Path B (non-timestamped): Decode Type `0xE0..=0xFF` OEM non-timestamped SEL records
/// (`raw16[3..16]`).
///
/// Unknown IANA IDs, `None` IANA IDs, all-zero payloads, and unrecognized subtypes always fall
/// back safely to `CODE_IPMI_SEL_OEM_RAW` at `Severity::Info`.
pub fn decode_oem_sel_nontimestamped(
    record_type: u8,
    iana_id: Option<u32>,
    oem_bytes: [u8; 13],
) -> OemSelDecoded {
    decode_oem_payload(record_type, false, iana_id, &oem_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iana_vendor_lookup_covers_all_nine_pens_and_unknown_fallback() {
        assert_eq!(lookup_iana_vendor(IANA_SUPERMICRO), OemVendor::Supermicro);
        assert_eq!(lookup_iana_vendor(10_876).label(), "Supermicro");

        assert_eq!(lookup_iana_vendor(IANA_DELL), OemVendor::Dell);
        assert_eq!(lookup_iana_vendor(674).label(), "Dell");

        assert_eq!(lookup_iana_vendor(IANA_HPE_LEGACY), OemVendor::Hpe);
        assert_eq!(lookup_iana_vendor(IANA_HPE), OemVendor::Hpe);
        assert_eq!(lookup_iana_vendor(11).label(), "HPE");
        assert_eq!(lookup_iana_vendor(47_196).label(), "HPE");

        assert_eq!(lookup_iana_vendor(IANA_INTEL), OemVendor::Intel);
        assert_eq!(lookup_iana_vendor(343).label(), "Intel");

        assert_eq!(lookup_iana_vendor(IANA_LENOVO_LEGACY), OemVendor::Lenovo);
        assert_eq!(lookup_iana_vendor(IANA_LENOVO), OemVendor::Lenovo);
        assert_eq!(lookup_iana_vendor(19_046).label(), "Lenovo");
        assert_eq!(lookup_iana_vendor(20_301).label(), "Lenovo");

        assert_eq!(lookup_iana_vendor(IANA_ASUS), OemVendor::Asus);
        assert_eq!(lookup_iana_vendor(2_623).label(), "ASUSTeK");

        assert_eq!(lookup_iana_vendor(IANA_OPENBMC), OemVendor::OpenBmc);
        assert_eq!(lookup_iana_vendor(49_871).label(), "OpenBMC");

        assert_eq!(lookup_iana_vendor(99_999), OemVendor::Unknown(99_999));
        assert_eq!(lookup_iana_vendor(99_999).label(), "Unknown(iana=99999)");
    }

    #[test]
    fn supermicro_dimm_slot_type02_and_oem_sensors_and_timestamped() {
        assert_eq!(
            decode_supermicro_dimm_slot(0x01, 0x00).as_deref(),
            Some("CPU1 DIMMA2")
        );
        assert_eq!(
            decode_supermicro_dimm_slot(0x20, 0x10).as_deref(),
            Some("CPU2 DIMMC1")
        );
        assert_eq!(decode_supermicro_dimm_slot(0xFF, 0xFF), None);

        // Type 0x02 standard 0x0C Memory UE with Supermicro OEM DIMM slot
        let ue = decode_oem_sel_type02(
            Some(IANA_SUPERMICRO),
            0x0C,
            0x20,
            false,
            0x6F,
            [0xA1, 0x01, 0x00],
        )
        .expect("supermicro 0x0C UE");
        assert_eq!(ue.code, "IPMI_SEL_MEM_UE");
        assert_eq!(ue.severity, Severity::Fatal);
        assert_eq!(ue.dimm_slot.as_deref(), Some("CPU1 DIMMA2"));
        assert!(ue.summary.contains("CPU1 DIMMA2"));

        // Type 0x02 standard 0x0C Memory CE + deasserted downgrade
        let ce = decode_oem_sel_type02(
            Some(IANA_SUPERMICRO),
            0x0C,
            0x20,
            false,
            0x6F,
            [0xA0, 0x01, 0x00],
        )
        .expect("supermicro 0x0C CE");
        assert_eq!(ce.code, "IPMI_SEL_MEM_CE");
        assert_eq!(ce.severity, Severity::Warning);
        assert_eq!(ce.dimm_slot.as_deref(), Some("CPU1 DIMMA2"));

        let ce_deassert = decode_oem_sel_type02(
            Some(IANA_SUPERMICRO),
            0x0C,
            0x20,
            true,
            0x6F,
            [0xA0, 0x01, 0x00],
        )
        .expect("supermicro 0x0C deassert");
        assert_eq!(ce_deassert.severity, Severity::Info);
        assert!(ce_deassert.summary.ends_with(" (deasserted)"));

        // Standard 0x0C without OEM extension bytes returns None (standard fallback)
        assert!(decode_oem_sel_type02(
            Some(IANA_SUPERMICRO),
            0x0C,
            0x20,
            false,
            0x6F,
            [0x01, 0x00, 0x00],
        )
        .is_none());

        // Supermicro OEM sensors 0xC0 / 0xC2 / 0xC8 / 0xD0
        let sm_mem = decode_oem_sel_type02(
            Some(IANA_SUPERMICRO),
            0xC0,
            0x01,
            false,
            0x6F,
            [0x01, 0x01, 0x00],
        )
        .unwrap();
        assert_eq!(sm_mem.code, CODE_IPMI_SEL_OEM_MEM_UE);
        assert_eq!(sm_mem.severity, Severity::Fatal);
        assert_eq!(sm_mem.dimm_slot.as_deref(), Some("CPU1 DIMMA2"));

        let sm_ierr =
            decode_oem_sel_type02(Some(IANA_SUPERMICRO), 0xC2, 0x02, false, 0x6F, [0x00, 0, 0])
                .unwrap();
        assert_eq!(sm_ierr.code, CODE_IPMI_SEL_OEM_CPU_IERR);
        assert_eq!(sm_ierr.severity, Severity::Fatal);

        let sm_vrd_ot =
            decode_oem_sel_type02(Some(IANA_SUPERMICRO), 0xC2, 0x02, false, 0x6F, [0x01, 0, 0])
                .unwrap();
        assert_eq!(sm_vrd_ot.code, CODE_IPMI_SEL_OEM_THERMAL_TRIP);

        let sm_vrm =
            decode_oem_sel_type02(Some(IANA_SUPERMICRO), 0xC2, 0x02, false, 0x6F, [0x02, 0, 0])
                .unwrap();
        assert_eq!(sm_vrm.code, CODE_IPMI_SEL_OEM_VRM_FAULT);

        let sm_psu =
            decode_oem_sel_type02(Some(IANA_SUPERMICRO), 0xC8, 0x03, false, 0x6F, [0x01, 0, 0])
                .unwrap();
        assert_eq!(sm_psu.code, CODE_IPMI_SEL_OEM_PSU_FAIL);
        assert_eq!(sm_psu.severity, Severity::Fatal);

        let sm_ac =
            decode_oem_sel_type02(Some(IANA_SUPERMICRO), 0xD0, 0x03, false, 0x6F, [0x02, 0, 0])
                .unwrap();
        assert_eq!(sm_ac.code, CODE_IPMI_SEL_OEM_AC_LOST);

        let sm_red =
            decode_oem_sel_type02(Some(IANA_SUPERMICRO), 0xC8, 0x03, false, 0x6F, [0x03, 0, 0])
                .unwrap();
        assert_eq!(sm_red.code, CODE_IPMI_SEL_OEM_PSU_FAIL);
        assert_eq!(sm_red.severity, Severity::Error);

        // Timestamped Supermicro OEM records (categories 0x01..=0x06)
        let ts_mem =
            decode_oem_sel_timestamped(0xC0, Some(IANA_SUPERMICRO), [0x01, 0x01, 0x00, 0, 0, 0]);
        assert_eq!(ts_mem.code, CODE_IPMI_SEL_OEM_MEM_UE);
        assert_eq!(ts_mem.dimm_slot.as_deref(), Some("CPU1 DIMMA2"));
        assert_eq!(
            decode_oem_sel_timestamped(0xC0, Some(IANA_SUPERMICRO), [0x02, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_CPU_IERR
        );
        assert_eq!(
            decode_oem_sel_timestamped(0xC0, Some(IANA_SUPERMICRO), [0x03, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_THERMAL_TRIP
        );
        assert_eq!(
            decode_oem_sel_timestamped(0xC0, Some(IANA_SUPERMICRO), [0x04, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_VRM_FAULT
        );
        assert_eq!(
            decode_oem_sel_timestamped(0xC0, Some(IANA_SUPERMICRO), [0x05, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_PSU_FAIL
        );
        assert_eq!(
            decode_oem_sel_timestamped(0xC0, Some(IANA_SUPERMICRO), [0x06, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_AC_LOST
        );
    }

    #[test]
    fn dell_hpe_intel_openbmc_lenovo_asus_decoding() {
        // Dell Type 0x02 OEM sensors
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_DELL), 0xC0, 1, false, 0x6F, [0x01, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_MEM_UE
        );
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_DELL), 0xC0, 1, false, 0x6F, [0x00, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_MEM_CE
        );
        let dell_pcie_fatal =
            decode_oem_sel_type02(Some(IANA_DELL), 0xC1, 2, false, 0x6F, [0x01, 0, 0]).unwrap();
        assert_eq!(dell_pcie_fatal.code, CODE_IPMI_SEL_OEM_PCIE_FATAL);
        assert_eq!(dell_pcie_fatal.severity, Severity::Fatal);
        let dell_pcie_deg =
            decode_oem_sel_type02(Some(IANA_DELL), 0xC1, 2, false, 0x6F, [0x02, 0, 0]).unwrap();
        assert_eq!(dell_pcie_deg.code, CODE_IPMI_SEL_OEM_PCIE_FATAL);
        assert_eq!(dell_pcie_deg.severity, Severity::Error);
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_DELL), 0xC2, 3, false, 0x6F, [0x01, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_CPU_IERR
        );
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_DELL), 0xC3, 4, false, 0x6F, [0x01, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_PSU_FAIL
        );
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_DELL), 0xC4, 4, false, 0x6F, [0x02, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_VRM_FAULT
        );

        // Dell timestamped OEM
        assert_eq!(
            decode_oem_sel_timestamped(0xC0, Some(IANA_DELL), [0x02, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_PCIE_FATAL
        );
        assert_eq!(
            decode_oem_sel_timestamped(0xC0, Some(IANA_DELL), [0x05, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_VRM_FAULT
        );

        // HPE (both 11 and 47196) Type 0x02 + timestamped
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_HPE), 0xC0, 1, false, 0x6F, [0x01, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_MEM_UE
        );
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_HPE_LEGACY), 0xC1, 2, false, 0x6F, [0x01, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_WATCHDOG_ASR
        );
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_HPE), 0xC2, 3, false, 0x6F, [0x02, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_VRM_FAULT
        );
        assert_eq!(
            decode_oem_sel_type02(Some(IANA_HPE), 0xC3, 4, false, 0x6F, [0x01, 0, 0])
                .unwrap()
                .code,
            CODE_IPMI_SEL_OEM_THERMAL_TRIP
        );
        assert_eq!(
            decode_oem_sel_timestamped(0xC1, Some(IANA_HPE), [0x02, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_WATCHDOG_ASR
        );
        assert_eq!(
            decode_oem_sel_timestamped(0xC1, Some(IANA_HPE_LEGACY), [0x04, 0, 0, 0, 0, 0]).code,
            CODE_IPMI_SEL_OEM_THERMAL_TRIP
        );

        // Intel, OpenBMC, Lenovo, ASUSTeK structured subtypes (both timestamped and non-timestamped)
        for (iana, expected_vendor) in [
            (IANA_INTEL, "Intel"),
            (IANA_OPENBMC, "OpenBMC"),
            (IANA_LENOVO_LEGACY, "Lenovo"),
            (IANA_LENOVO, "Lenovo"),
            (IANA_ASUS, "ASUSTeK"),
        ] {
            let mut buf13 = [0u8; 13];
            for (cat, expected_code) in [
                (0x01, CODE_IPMI_SEL_OEM_MEM_UE),
                (0x02, CODE_IPMI_SEL_OEM_CPU_IERR),
                (0x03, CODE_IPMI_SEL_OEM_PCIE_FATAL),
                (0x04, CODE_IPMI_SEL_OEM_PSU_FAIL),
                (0x05, CODE_IPMI_SEL_OEM_THERMAL_TRIP),
                (0x06, CODE_IPMI_SEL_OEM_WATCHDOG_ASR),
            ] {
                let ts_dec = decode_oem_sel_timestamped(0xC0, Some(iana), [cat, 0, 0, 0, 0, 0]);
                assert_eq!(ts_dec.vendor, expected_vendor);
                assert_eq!(ts_dec.code, expected_code);
                assert_eq!(ts_dec.severity, Severity::Fatal);

                buf13[0] = cat;
                let nots_dec = decode_oem_sel_nontimestamped(0xE0, Some(iana), buf13);
                assert_eq!(nots_dec.vendor, expected_vendor);
                assert_eq!(nots_dec.code, expected_code);
                assert_eq!(nots_dec.severity, Severity::Fatal);
            }
        }
    }

    #[test]
    fn unknown_iana_or_unrecognized_oem_bytes_always_fall_back_to_raw_info() {
        // Unknown IANA on timestamped and non-timestamped records (even with 0x01 byte)
        let unk_ts = decode_oem_sel_timestamped(0xC0, Some(99_999), [0x01, 0x02, 0x03, 0, 0, 0]);
        assert_eq!(unk_ts.code, CODE_IPMI_SEL_OEM_RAW);
        assert_eq!(unk_ts.severity, Severity::Info);
        assert_eq!(unk_ts.vendor, "Unknown(iana=99999)");
        assert_eq!(unk_ts.iana_id, Some(99_999));

        let unk_nots = decode_oem_sel_nontimestamped(0xE2, None, [0x01; 13]);
        assert_eq!(unk_nots.code, CODE_IPMI_SEL_OEM_RAW);
        assert_eq!(unk_nots.severity, Severity::Info);
        assert_eq!(unk_nots.vendor, "Unknown");
        assert_eq!(unk_nots.iana_id, None);

        // Known vendor with all-zeros or unknown subtype byte -> strictly IPMI_SEL_OEM_RAW Info
        let zero_ts = decode_oem_sel_timestamped(0xC0, Some(IANA_SUPERMICRO), [0u8; 6]);
        assert_eq!(zero_ts.code, CODE_IPMI_SEL_OEM_RAW);
        assert_eq!(zero_ts.severity, Severity::Info);
        assert_eq!(zero_ts.vendor, "Supermicro");

        let bad_sub = decode_oem_sel_timestamped(0xC0, Some(IANA_DELL), [0xFE, 0xAA, 0, 0, 0, 0]);
        assert_eq!(bad_sub.code, CODE_IPMI_SEL_OEM_RAW);
        assert_eq!(bad_sub.severity, Severity::Info);

        // Unrecognized OEM sensor type >= 0xC0 on Type 0x02
        let raw_t02 =
            decode_oem_sel_type02(Some(IANA_SUPERMICRO), 0xEE, 0x10, false, 0x6F, [0x09, 0, 0])
                .expect("OEM sensor always returns Some");
        assert_eq!(raw_t02.code, CODE_IPMI_SEL_OEM_RAW);
        assert_eq!(raw_t02.severity, Severity::Info);

        let unk_vendor_t02 =
            decode_oem_sel_type02(Some(99_999), 0xC0, 0x10, false, 0x6F, [0x01, 0, 0])
                .expect("unknown vendor OEM sensor");
        assert_eq!(unk_vendor_t02.code, CODE_IPMI_SEL_OEM_RAW);
        assert_eq!(unk_vendor_t02.severity, Severity::Info);
        assert_eq!(unk_vendor_t02.vendor, "Unknown(iana=99999)");
    }
}

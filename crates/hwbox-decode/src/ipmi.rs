//! IPMI 2.0 response, 16-byte SEL, and Host-BMC clock calibration decoders (Agent A).

use std::collections::HashSet;

use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use hwbox_proto::report::BmcClockInfo;
use serde::{Deserialize, Serialize};

use crate::cursor::{encode_hex, ByteCursor, DecodeError};
use crate::ipmi_sel::{
    decode_oem_sel_nontimestamped, decode_oem_sel_timestamped, decode_oem_sel_type02,
    lookup_iana_vendor,
};

/// Minimum BMC Unix timestamp considered valid (~1987-01-05; rejects uninitialized 1970 epoch clocks).
pub const BMC_CLOCK_VALID_MIN_UNIX_S: u32 = 0x2000_0000;

/// Maximum future skew tolerance (seconds) before rejecting `delta_s` on a SEL record.
pub const BMC_CLOCK_SKEW_TOLERANCE_S: i64 = 300;

/// Backward timestamp jump threshold (seconds) between adjacent SEL records indicating dual clocks.
const BMC_DUAL_CLOCK_BACKWARD_JUMP_S: i64 = 1800;

/// Hard upper bound on SEL entries walked in a single chain traversal.
pub const MAX_SEL_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdInfo {
    pub device_id: u8,
    pub fw_major: u8,
    pub fw_minor_bcd: u8,
    pub iana_mfg_id: u32,
    pub product_id: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChassisStatus {
    pub current_power_state: u8,
    pub last_power_event: u8,
    pub ac_failed: bool,
    pub power_overload: bool,
    pub power_interlock: bool,
    pub power_fault: bool,
    pub power_on_via_ipmi: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestartCause {
    Unknown,
    ChassisControl,
    ResetButton,
    PowerButton,
    Watchdog,
    Oem,
    AutoPowerUpAlwaysRestore,
    AutoPowerUpRestorePrevious,
    PefReset,
    PefPowerCycle,
    SoftReset,
    ClockWakeup,
}

impl RestartCause {
    pub fn from_byte(raw: u8) -> Self {
        match raw & 0x0F {
            0x0 => Self::Unknown,
            0x1 => Self::ChassisControl,
            0x2 => Self::ResetButton,
            0x3 => Self::PowerButton,
            0x4 => Self::Watchdog,
            0x5 => Self::Oem,
            0x6 => Self::AutoPowerUpAlwaysRestore,
            0x7 => Self::AutoPowerUpRestorePrevious,
            0x8 => Self::PefReset,
            0x9 => Self::PefPowerCycle,
            0xA => Self::SoftReset,
            0xB => Self::ClockWakeup,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelInfo {
    pub sel_version: u8,
    pub entries: u16,
    pub free_bytes: u16,
    pub most_recent_add: u32,
    pub most_recent_erase: u32,
    pub overflow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelRecord {
    pub record_id: u16,
    pub record_type: u8,
    pub timestamp: Option<u32>,
    pub sensor_type: u8,
    pub sensor_num: u8,
    pub is_deassert: bool,
    pub reading_type: u8,
    pub event_data: [u8; 3],
    pub iana_mfg_id: Option<u32>,
    pub oem_vendor: Option<String>,
    pub dimm_slot: Option<String>,
    pub code: String,
    pub summary: String,
    pub severity: Severity,
    pub raw_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelEntryResponse {
    pub next_record_id: u16,
    pub record: SelRecord,
}

fn check_completion_code<'a>(
    resp: &'a [u8],
    context: &'static str,
) -> Result<&'a [u8], DecodeError> {
    let mut cur = ByteCursor::new(resp);
    let cc = cur.read_u8(context)?;
    if cc != 0x00 {
        return Err(DecodeError::InvalidFormat {
            context,
            detail: format!("non-zero IPMI completion code 0x{cc:02x}"),
        });
    }
    Ok(cur.remaining_slice())
}

pub fn decode_device_id(resp: &[u8]) -> Result<DeviceIdInfo, DecodeError> {
    let d = check_completion_code(resp, "ipmi.device_id")?;
    let mut cur = ByteCursor::new(d);
    let device_id = cur.read_u8("ipmi.device_id")?;
    let _device_rev = cur.read_u8("ipmi.device_id")?;
    let fw_major = cur.read_u8("ipmi.device_id")? & 0x7F;
    let fw_minor_bcd = cur.read_u8("ipmi.device_id")?;
    let _ipmi_ver = cur.read_u8("ipmi.device_id")?;
    let _add_support = cur.read_u8("ipmi.device_id")?;
    let mfg = cur.read_array::<3>("ipmi.device_id")?;
    let iana_mfg_id = u32::from(mfg[0]) | (u32::from(mfg[1]) << 8) | (u32::from(mfg[2]) << 16);
    let product_id = cur.read_u16_le("ipmi.device_id")?;

    Ok(DeviceIdInfo {
        device_id,
        fw_major,
        fw_minor_bcd,
        iana_mfg_id,
        product_id,
    })
}

pub fn decode_chassis_status(resp: &[u8]) -> Result<ChassisStatus, DecodeError> {
    let d = check_completion_code(resp, "ipmi.chassis_status")?;
    let mut cur = ByteCursor::new(d);
    let current_power_state = cur.read_u8("ipmi.chassis_status")?;
    let last_power_event = cur.read_u8("ipmi.chassis_status")?;

    Ok(ChassisStatus {
        current_power_state,
        last_power_event,
        ac_failed: (last_power_event & 0x01) != 0,
        power_overload: (last_power_event & 0x02) != 0,
        power_interlock: (last_power_event & 0x04) != 0,
        power_fault: (last_power_event & 0x08) != 0,
        power_on_via_ipmi: (last_power_event & 0x10) != 0,
    })
}

pub fn decode_restart_cause(resp: &[u8]) -> Result<RestartCause, DecodeError> {
    let d = check_completion_code(resp, "ipmi.restart_cause")?;
    let mut cur = ByteCursor::new(d);
    let raw = cur.read_u8("ipmi.restart_cause")?;
    Ok(RestartCause::from_byte(raw))
}

pub fn decode_sel_info(resp: &[u8]) -> Result<SelInfo, DecodeError> {
    let d = check_completion_code(resp, "ipmi.sel_info")?;
    let mut cur = ByteCursor::new(d);
    let sel_version = cur.read_u8("ipmi.sel_info")?;
    let entries = cur.read_u16_le("ipmi.sel_info")?;
    let free_bytes = cur.read_u16_le("ipmi.sel_info")?;
    let most_recent_add = cur.read_u32_le("ipmi.sel_info")?;
    let most_recent_erase = cur.read_u32_le("ipmi.sel_info")?;
    let op_support = cur.read_u8("ipmi.sel_info")?;

    Ok(SelInfo {
        sel_version,
        entries,
        free_bytes,
        most_recent_add,
        most_recent_erase,
        overflow: (op_support & 0x80) != 0,
    })
}

pub fn decode_sel_time(resp: &[u8]) -> Result<u32, DecodeError> {
    let d = check_completion_code(resp, "ipmi.sel_time")?;
    let mut cur = ByteCursor::new(d);
    cur.read_u32_le("ipmi.sel_time")
}

fn decode_threshold_event(
    sensor_type: u8,
    sensor_num: u8,
    offset: u8,
) -> (String, String, Severity) {
    let (prefix, kind_label) = match sensor_type {
        0x01 => ("IPMI_SEL_TEMP", "Temperature"),
        0x02 => ("IPMI_SEL_VOLT", "Voltage"),
        0x03 => ("IPMI_SEL_CURR", "Current"),
        _ => ("IPMI_SEL_THRESH", "Threshold"),
    };

    match offset {
        0x00 => (
            format!("{prefix}_LNC"),
            format!("{kind_label} sensor 0x{sensor_num:02x} Lower Non-Critical going low"),
            Severity::Warning,
        ),
        0x02 => (
            format!("{prefix}_LC"),
            format!("{kind_label} sensor 0x{sensor_num:02x} Lower Critical going low"),
            Severity::Error,
        ),
        0x04 => (
            format!("{prefix}_LNR"),
            format!("{kind_label} sensor 0x{sensor_num:02x} Lower Non-Recoverable going low"),
            Severity::Fatal,
        ),
        0x07 => (
            format!("{prefix}_UNC"),
            format!("{kind_label} sensor 0x{sensor_num:02x} Upper Non-Critical going high"),
            Severity::Warning,
        ),
        0x09 => (
            format!("{prefix}_UC"),
            format!("{kind_label} sensor 0x{sensor_num:02x} Upper Critical going high"),
            Severity::Error,
        ),
        0x0B => (
            format!("{prefix}_UNR"),
            format!("{kind_label} sensor 0x{sensor_num:02x} Upper Non-Recoverable going high"),
            Severity::Fatal,
        ),
        _ => (
            format!("{prefix}_THRESHOLD"),
            format!("{kind_label} sensor 0x{sensor_num:02x} threshold offset 0x{offset:02x}"),
            Severity::Info,
        ),
    }
}

fn decode_standard_sel_meaning(
    sensor_type: u8,
    sensor_num: u8,
    is_deassert: bool,
    reading_type: u8,
    offset: u8,
) -> (String, String, Severity) {
    // Threshold reading type (0x01) for Temperature / Voltage / Current sensors.
    if reading_type == 0x01 && matches!(sensor_type, 0x01..=0x03) {
        let (code, mut summary, mut sev) = decode_threshold_event(sensor_type, sensor_num, offset);
        if is_deassert {
            summary.push_str(" (deasserted)");
            sev = Severity::Info;
        }
        return (code, summary, sev);
    }

    // Generic Redundancy reading type (0x0B) for Power Supply (0x08).
    if sensor_type == 0x08 && reading_type == 0x0B {
        let (code, summary_base, base_sev) = match offset {
            0x00 => (
                "IPMI_SEL_PSU_REDUNDANCY_OK",
                "Power Supply Fully Redundant".to_string(),
                Severity::Info,
            ),
            0x01 => (
                "IPMI_SEL_PSU_REDUNDANCY_LOST",
                "Power Supply Redundancy Lost".to_string(),
                Severity::Error,
            ),
            0x02 => (
                "IPMI_SEL_PSU_REDUNDANCY_LOST",
                "Power Supply Redundancy Degraded".to_string(),
                Severity::Warning,
            ),
            0x03 => (
                "IPMI_SEL_PSU_REDUNDANCY_LOST",
                "Power Supply Non-redundant: Sufficient Resources from Redundant".to_string(),
                Severity::Error,
            ),
            0x05 => (
                "IPMI_SEL_PSU_REDUNDANCY_LOST",
                "Power Supply Non-redundant: Insufficient Resources".to_string(),
                Severity::Fatal,
            ),
            0x06 => (
                "IPMI_SEL_PSU_REDUNDANCY_LOST",
                "Power Supply Redundancy Degraded from Fully Redundant".to_string(),
                Severity::Error,
            ),
            0x07 => (
                "IPMI_SEL_PSU_REDUNDANCY_LOST",
                "Power Supply Redundancy Degraded from Non-redundant".to_string(),
                Severity::Warning,
            ),
            _ => (
                "IPMI_SEL_PSU_REDUNDANCY",
                format!(
                    "Power Supply Redundancy event (sensor 0x{sensor_num:02x}, offset 0x{offset:02x})"
                ),
                Severity::Warning,
            ),
        };
        if is_deassert {
            return (
                code.to_string(),
                format!("{summary_base} (deasserted)"),
                Severity::Info,
            );
        }
        return (code.to_string(), summary_base, base_sev);
    }

    let (code, summary_base, base_sev) = match (sensor_type, offset) {
        // 0x07 Processor
        (0x07, 0x00) => (
            "IPMI_SEL_CATERR",
            "Processor IERR / CATERR".to_string(),
            Severity::Fatal,
        ),
        (0x07, 0x01) => (
            "IPMI_SEL_THERMTRIP",
            "Processor Thermal Trip".to_string(),
            Severity::Fatal,
        ),
        (0x07, 0x02) => (
            "IPMI_SEL_PROC_FRB1",
            "Processor FRB1/BIST failure".to_string(),
            Severity::Fatal,
        ),
        (0x07, 0x03) => (
            "IPMI_SEL_PROC_FRB2",
            "Processor FRB2/Hang in POST failure".to_string(),
            Severity::Error,
        ),
        (0x07, 0x04) => (
            "IPMI_SEL_PROC_FRB3",
            "Processor FRB3/Startup failure".to_string(),
            Severity::Fatal,
        ),
        (0x07, 0x0A) => (
            "IPMI_SEL_PROCHOT",
            "Processor Automatically Throttled (PROCHOT)".to_string(),
            Severity::Warning,
        ),
        (0x07, 0x0B) => (
            "IPMI_SEL_PROC_MCE",
            "Processor Uncorrectable Machine Check Exception".to_string(),
            Severity::Fatal,
        ),
        (0x07, _) => (
            "IPMI_SEL_PROCESSOR",
            format!("Processor event (sensor 0x{sensor_num:02x}, offset 0x{offset:02x})"),
            Severity::Warning,
        ),

        // 0x08 Power Supply
        (0x08, 0x00) => {
            if is_deassert {
                return (
                    "IPMI_SEL_PSU_PRESENCE".to_string(),
                    "Power Supply Presence lost (deasserted)".to_string(),
                    Severity::Warning,
                );
            }
            return (
                "IPMI_SEL_PSU_PRESENCE".to_string(),
                "Power Supply Presence detected".to_string(),
                Severity::Info,
            );
        }
        (0x08, 0x01) => (
            "IPMI_SEL_PSU_FAILURE",
            "Power Supply Failure detected".to_string(),
            Severity::Fatal,
        ),
        (0x08, 0x02) => (
            "IPMI_SEL_PSU_PREDICTIVE_FAIL",
            "Power Supply Predictive Failure".to_string(),
            Severity::Warning,
        ),
        (0x08, 0x03) => (
            "IPMI_SEL_PSU_AC_LOST",
            "Power Supply Input Lost (AC/DC)".to_string(),
            Severity::Fatal,
        ),
        (0x08, 0x04) => (
            "IPMI_SEL_PSU_INPUT_OUT_OF_RANGE",
            "Power Supply Input Lost or Out-of-Range".to_string(),
            Severity::Error,
        ),
        (0x08, 0x05) => (
            "IPMI_SEL_PSU_INPUT_RANGE_PRESENT",
            "Power Supply Input Out-of-Range, but present".to_string(),
            Severity::Warning,
        ),
        (0x08, 0x06) => (
            "IPMI_SEL_PSU_CONFIG_ERR",
            "Power Supply Configuration error".to_string(),
            Severity::Error,
        ),
        (0x08, _) => (
            "IPMI_SEL_PSU",
            format!("Power Supply event (sensor 0x{sensor_num:02x}, offset 0x{offset:02x})"),
            Severity::Warning,
        ),

        // 0x0C Memory
        (0x0C, 0x00) => (
            "IPMI_SEL_MEM_CE",
            "Memory Correctable ECC error".to_string(),
            Severity::Warning,
        ),
        (0x0C, 0x01) => (
            "IPMI_SEL_MEM_UE",
            "Memory Uncorrectable ECC error".to_string(),
            Severity::Fatal,
        ),
        (0x0C, 0x02) => (
            "IPMI_SEL_MEM_PARITY",
            "Memory Parity error".to_string(),
            Severity::Fatal,
        ),
        (0x0C, 0x03) => (
            "IPMI_SEL_MEM_SCRUB_FAILED",
            "Memory Scrub Failed".to_string(),
            Severity::Error,
        ),
        (0x0C, 0x05) => (
            "IPMI_SEL_MEM_ECC_LIMIT",
            "Memory Correctable ECC logging limit reached".to_string(),
            Severity::Error,
        ),
        (0x0C, 0x08) => (
            "IPMI_SEL_MEM_OVERTEMP",
            "Memory Critical Overtemperature".to_string(),
            Severity::Fatal,
        ),
        (0x0C, _) => (
            "IPMI_SEL_MEMORY",
            format!("Memory event (sensor 0x{sensor_num:02x}, offset 0x{offset:02x})"),
            Severity::Warning,
        ),

        // 0x13 Critical Interrupt
        (0x13, 0x00) => (
            "IPMI_SEL_NMI_FRONT_PANEL",
            "Front Panel NMI / Diagnostic Interrupt".to_string(),
            Severity::Error,
        ),
        (0x13, 0x01) => (
            "IPMI_SEL_BUS_TIMEOUT",
            "Critical Interrupt: Bus Timeout".to_string(),
            Severity::Fatal,
        ),
        (0x13, 0x02) => (
            "IPMI_SEL_IO_CHANNEL_CHECK",
            "Critical Interrupt: I/O Channel Check NMI".to_string(),
            Severity::Fatal,
        ),
        (0x13, 0x03) => (
            "IPMI_SEL_NMI_SOFTWARE",
            "Critical Interrupt: Software NMI".to_string(),
            Severity::Error,
        ),
        (0x13, 0x04) => (
            "IPMI_SEL_PCI_PERR",
            "Critical Interrupt: PCI PERR".to_string(),
            Severity::Error,
        ),
        (0x13, 0x05) => (
            "IPMI_SEL_PCI_SERR",
            "Critical Interrupt: PCI SERR".to_string(),
            Severity::Fatal,
        ),
        (0x13, 0x07) => (
            "IPMI_SEL_BUS_CORR_ERR",
            "Critical Interrupt: Bus Correctable Error".to_string(),
            Severity::Warning,
        ),
        (0x13, 0x08) => (
            "IPMI_SEL_BUS_UNCORR_ERR",
            "Critical Interrupt: Bus Uncorrectable Error".to_string(),
            Severity::Fatal,
        ),
        (0x13, 0x0A) => (
            "IPMI_SEL_BUS_FATAL_ERR",
            "Critical Interrupt: Bus Fatal Error".to_string(),
            Severity::Fatal,
        ),
        (0x13, _) => (
            "IPMI_SEL_CRIT_INT",
            format!("Critical Interrupt event (sensor 0x{sensor_num:02x}, offset 0x{offset:02x})"),
            Severity::Error,
        ),

        // 0x23 Watchdog 2
        (0x23, 0x00) => (
            "IPMI_SEL_WATCHDOG",
            "Watchdog 2 Timer Expired (status only)".to_string(),
            Severity::Warning,
        ),
        (0x23, 0x01) => (
            "IPMI_SEL_WATCHDOG",
            "Watchdog 2 Hard Reset".to_string(),
            Severity::Fatal,
        ),
        (0x23, 0x02) => (
            "IPMI_SEL_WATCHDOG",
            "Watchdog 2 Power Down".to_string(),
            Severity::Fatal,
        ),
        (0x23, 0x03) => (
            "IPMI_SEL_WATCHDOG",
            "Watchdog 2 Power Cycle".to_string(),
            Severity::Fatal,
        ),
        (0x23, _) => (
            "IPMI_SEL_WATCHDOG",
            format!("Watchdog 2 event (sensor 0x{sensor_num:02x}, offset 0x{offset:02x})"),
            Severity::Warning,
        ),

        _ => (
            "IPMI_SEL_GENERIC",
            format!(
                "IPMI SEL sensor_type=0x{sensor_type:02x} sensor=0x{sensor_num:02x} reading=0x{reading_type:02x} offset=0x{offset:02x}"
            ),
            Severity::Info,
        ),
    };

    if is_deassert {
        (
            code.to_string(),
            format!("{summary_base} (deasserted)"),
            Severity::Info,
        )
    } else {
        (code.to_string(), summary_base, base_sev)
    }
}

pub fn decode_sel_record(raw16: &[u8], iana_mfg_id: Option<u32>) -> Result<SelRecord, DecodeError> {
    if raw16.len() < 16 {
        return Err(DecodeError::Truncated {
            context: "ipmi.sel_record",
            offset: 0,
            needed: 16,
            remaining: raw16.len(),
        });
    }
    if raw16.len() > 16 {
        return Err(DecodeError::InvalidFormat {
            context: "ipmi.sel_record",
            detail: format!("expected 16-byte SEL record, got {} bytes", raw16.len()),
        });
    }

    let raw_hex = encode_hex(raw16);
    let mut cur = ByteCursor::new(raw16);
    let record_id = cur.read_u16_le("ipmi.sel_record")?;
    let record_type = cur.read_u8("ipmi.sel_record")?;

    match record_type {
        0x02 => {
            let timestamp = cur.read_u32_le("ipmi.sel_record")?;
            let _gen_id = cur.read_u16_le("ipmi.sel_record")?;
            let _evm_rev = cur.read_u8("ipmi.sel_record")?;
            let sensor_type = cur.read_u8("ipmi.sel_record")?;
            let sensor_num = cur.read_u8("ipmi.sel_record")?;
            let event_dir_type = cur.read_u8("ipmi.sel_record")?;
            let event_data = cur.read_array::<3>("ipmi.sel_record")?;

            let is_deassert = (event_dir_type & 0x80) != 0;
            let reading_type = event_dir_type & 0x7F;
            let offset = event_data[0] & 0x0F;

            let (code, summary, severity, oem_vendor, dimm_slot) = if let Some(dec) =
                decode_oem_sel_type02(
                    iana_mfg_id,
                    sensor_type,
                    sensor_num,
                    is_deassert,
                    reading_type,
                    event_data,
                ) {
                (
                    dec.code,
                    dec.summary,
                    dec.severity,
                    Some(dec.vendor),
                    dec.dimm_slot,
                )
            } else {
                let (code, summary, severity) = decode_standard_sel_meaning(
                    sensor_type,
                    sensor_num,
                    is_deassert,
                    reading_type,
                    offset,
                );
                let vendor = iana_mfg_id.map(|id| lookup_iana_vendor(id).label());
                (code, summary, severity, vendor, None)
            };

            Ok(SelRecord {
                record_id,
                record_type,
                timestamp: Some(timestamp),
                sensor_type,
                sensor_num,
                is_deassert,
                reading_type,
                event_data,
                iana_mfg_id,
                oem_vendor,
                dimm_slot,
                code,
                summary,
                severity,
                raw_hex,
            })
        }
        0xC0..=0xDF => {
            let timestamp = cur.read_u32_le("ipmi.sel_record")?;
            let mfg_bytes = cur.read_array::<3>("ipmi.sel_record")?;
            let rec_mfg = u32::from(mfg_bytes[0])
                | (u32::from(mfg_bytes[1]) << 8)
                | (u32::from(mfg_bytes[2]) << 16);
            let effective_mfg = (rec_mfg != 0).then_some(rec_mfg).or(iana_mfg_id);
            let oem_bytes = cur.read_array::<6>("ipmi.sel_record")?;
            let event_data = [oem_bytes[3], oem_bytes[4], oem_bytes[5]];
            let dec = decode_oem_sel_timestamped(record_type, effective_mfg, oem_bytes);

            Ok(SelRecord {
                record_id,
                record_type,
                timestamp: Some(timestamp),
                sensor_type: 0,
                sensor_num: 0,
                is_deassert: false,
                reading_type: 0,
                event_data,
                iana_mfg_id: dec.iana_id,
                oem_vendor: Some(dec.vendor),
                dimm_slot: dec.dimm_slot,
                code: dec.code,
                summary: dec.summary,
                severity: dec.severity,
                raw_hex,
            })
        }
        0xE0..=0xFF => {
            let oem_bytes = cur.read_array::<13>("ipmi.sel_record")?;
            let event_data = [oem_bytes[10], oem_bytes[11], oem_bytes[12]];
            let dec = decode_oem_sel_nontimestamped(record_type, iana_mfg_id, oem_bytes);

            Ok(SelRecord {
                record_id,
                record_type,
                timestamp: None,
                sensor_type: 0,
                sensor_num: 0,
                is_deassert: false,
                reading_type: 0,
                event_data,
                iana_mfg_id: dec.iana_id,
                oem_vendor: Some(dec.vendor),
                dimm_slot: dec.dimm_slot,
                code: dec.code,
                summary: dec.summary,
                severity: dec.severity,
                raw_hex,
            })
        }
        _ => {
            let _rest = cur.read_array::<10>("ipmi.sel_record")?;
            let event_data = cur.read_array::<3>("ipmi.sel_record")?;
            let oem_vendor = iana_mfg_id.map(|id| lookup_iana_vendor(id).label());

            Ok(SelRecord {
                record_id,
                record_type,
                timestamp: None,
                sensor_type: 0,
                sensor_num: 0,
                is_deassert: false,
                reading_type: 0,
                event_data,
                iana_mfg_id,
                oem_vendor,
                dimm_slot: None,
                code: "IPMI_SEL_UNKNOWN".to_string(),
                summary: format!("Unknown SEL record type 0x{record_type:02x}"),
                severity: Severity::Info,
                raw_hex,
            })
        }
    }
}

pub fn decode_sel_entry_response(
    resp: &[u8],
    iana_mfg_id: Option<u32>,
) -> Result<SelEntryResponse, DecodeError> {
    let d = check_completion_code(resp, "ipmi.sel_entry")?;
    let mut cur = ByteCursor::new(d);
    let next_record_id = cur.read_u16_le("ipmi.sel_entry")?;
    let raw16 = cur.read_bytes(16, "ipmi.sel_entry")?;
    let record = decode_sel_record(raw16, iana_mfg_id)?;

    Ok(SelEntryResponse {
        next_record_id,
        record,
    })
}

pub fn calibrate_bmc_clock(host_now_s: i64, bmc_now_s: u32) -> BmcClockInfo {
    if bmc_now_s < BMC_CLOCK_VALID_MIN_UNIX_S {
        BmcClockInfo {
            bmc_present: true,
            bmc_clock_valid: false,
            delta_s: None,
            host_sample_s: Some(host_now_s),
            bmc_sample_s: Some(i64::from(bmc_now_s)),
            dual_clock_detected: false,
        }
    } else {
        BmcClockInfo {
            bmc_present: true,
            bmc_clock_valid: true,
            delta_s: Some(host_now_s.saturating_sub(i64::from(bmc_now_s))),
            host_sample_s: Some(host_now_s),
            bmc_sample_s: Some(i64::from(bmc_now_s)),
            dual_clock_detected: false,
        }
    }
}

pub fn walk_sel_chain<F>(
    iana_mfg_id: Option<u32>,
    mut fetch: F,
) -> Result<Vec<SelRecord>, DecodeError>
where
    F: FnMut(u16) -> Result<Vec<u8>, DecodeError>,
{
    let mut records = Vec::new();
    let mut visited: HashSet<u16> = HashSet::new();
    let mut cur_id: u16 = 0x0000;

    loop {
        let resp = fetch(cur_id)?;
        // IPMI 0xCB on initial 0x0000 fetch indicates an empty SEL.
        if cur_id == 0x0000 && resp.first() == Some(&0xCB) {
            break;
        }

        let entry = decode_sel_entry_response(&resp, iana_mfg_id)?;
        let rec_id = entry.record.record_id;
        if !visited.insert(rec_id) {
            return Err(DecodeError::LoopDetected {
                context: "ipmi.sel_chain",
                id: u64::from(rec_id),
            });
        }

        let next_id = entry.next_record_id;
        records.push(entry.record);

        if next_id == 0xFFFF {
            break;
        }
        if visited.contains(&next_id) {
            return Err(DecodeError::LoopDetected {
                context: "ipmi.sel_chain",
                id: u64::from(next_id),
            });
        }
        if records.len() >= MAX_SEL_ENTRIES {
            break;
        }

        cur_id = next_id;
    }

    Ok(records)
}

pub fn ipmi_to_fault_events(
    chassis: Option<&ChassisStatus>,
    cause: Option<RestartCause>,
    sel: &[SelRecord],
    clock: &BmcClockInfo,
    last_sel_record_id: Option<u16>,
) -> Vec<FaultEvent> {
    let mut clock_copy = clock.clone();
    ipmi_to_fault_events_with_clock_check(chassis, cause, sel, &mut clock_copy, last_sel_record_id)
}

/// Hard penalty used in the 2-state deterministic DP for future-timestamp and inversion violations.
const BMC_DUAL_CLOCK_DP_PENALTY: i128 = 1_000_000_000;

/// O(N) 2-state deterministic DP over `record_id`-ascending valid-timestamp SEL records.
///
/// State 0 (`false`): `raw_utc_fallback` (`aligned_ts = raw_ts`, `clock_delta_s = Some(0)`).
/// State 1 (`true`):  `delta_aligned` (`aligned_ts = raw_ts + delta`, `clock_delta_s = Some(delta)`).
fn solve_dual_clock_dp(raw_ts: &[i64], delta: i64, host_sample_s: Option<i64>) -> Vec<bool> {
    let n = raw_ts.len();
    if n == 0 {
        return Vec::new();
    }

    let delta_128 = i128::from(delta);
    let tol_128 = i128::from(BMC_CLOCK_SKEW_TOLERANCE_S);
    let max_allowed_128 = host_sample_s.map(|h| i128::from(h) + tol_128);
    let switch_cost: i128 = (delta_128.abs() / 3).clamp(600, 3600);

    let state_ts = |raw: i64, state: usize| -> i128 {
        if state == 1 {
            i128::from(raw) + delta_128
        } else {
            i128::from(raw)
        }
    };

    let node_cost = |ts: i128| -> i128 {
        if max_allowed_128.is_some_and(|max_s| ts > max_s) {
            BMC_DUAL_CLOCK_DP_PENALTY
        } else {
            0
        }
    };

    let mut dp = vec![[0i128; 2]; n];
    let mut parent = vec![[0usize; 2]; n];

    dp[0][0] = node_cost(state_ts(raw_ts[0], 0));
    dp[0][1] = node_cost(state_ts(raw_ts[0], 1));

    for i in 1..n {
        for cur_state in 0..2usize {
            let cur_ts = state_ts(raw_ts[i], cur_state);
            let n_cost = node_cost(cur_ts);

            let mut best_cost = i128::MAX;
            let mut best_prev = 0usize;

            for (prev_state, &prev_dp_cost) in dp[i - 1].iter().enumerate() {
                let prev_ts = state_ts(raw_ts[i - 1], prev_state);
                let inversion_cost = if cur_ts < prev_ts - tol_128 {
                    BMC_DUAL_CLOCK_DP_PENALTY + (prev_ts - cur_ts)
                } else {
                    0
                };
                let sw_cost = if prev_state != cur_state {
                    switch_cost
                } else {
                    0
                };
                let span_cost = (cur_ts - prev_ts).max(0);
                let total = prev_dp_cost
                    .saturating_add(inversion_cost)
                    .saturating_add(sw_cost)
                    .saturating_add(span_cost)
                    .saturating_add(n_cost);

                if total < best_cost {
                    best_cost = total;
                    best_prev = prev_state;
                }
            }

            dp[i][cur_state] = best_cost;
            parent[i][cur_state] = best_prev;
        }
    }

    let mut states = vec![false; n];
    let mut cur_state = if dp[n - 1][1] <= dp[n - 1][0] { 1 } else { 0 };
    for i in (0..n).rev() {
        states[i] = cur_state == 1;
        if i > 0 {
            cur_state = parent[i][cur_state];
        }
    }

    states
}

/// Convert IPMI chassis status, restart cause, and SEL records into `FaultEvent`s while
/// validating per-record BMC clock alignment and detecting dual-clock SEL streams.
///
/// Single-clock BMCs remain 100% `delta_aligned` (`dual_clock_detected = false`). When
/// `clock.bmc_clock_valid` holds with `|delta_s| >= 1800` and either (a) a valid-timestamp SEL
/// overflows `host_sample_s + BMC_CLOCK_SKEW_TOLERANCE_S` under `delta_s` while its raw timestamp
/// is within bounds, or (b) adjacent `record_id`-ascending SELs jump backward by `> 1800s`
/// consistent with `delta_s`, sets `clock.dual_clock_detected = true` and runs an O(N) 2-state
/// deterministic DP to assign each valid-timestamp SEL to either `raw_utc_fallback` or
/// `delta_aligned` identically regardless of collection delay.
pub fn ipmi_to_fault_events_with_clock_check(
    chassis: Option<&ChassisStatus>,
    cause: Option<RestartCause>,
    sel: &[SelRecord],
    clock: &mut BmcClockInfo,
    last_sel_record_id: Option<u16>,
) -> Vec<FaultEvent> {
    let mut events = Vec::new();

    if let Some(c) = chassis {
        let details = serde_json::json!({
            "current_power_state": c.current_power_state,
            "last_power_event": c.last_power_event,
        });
        let flags: [(bool, &str, &str, &str, Severity); 5] = [
            (
                c.ac_failed,
                "ipmi-chassis-ac-failed",
                "IPMI_CHASSIS_AC_FAILED",
                "Chassis last power event: AC power failed",
                Severity::Fatal,
            ),
            (
                c.power_overload,
                "ipmi-chassis-power-overload",
                "IPMI_CHASSIS_POWER_OVERLOAD",
                "Chassis last power event: power down caused by power overload",
                Severity::Fatal,
            ),
            (
                c.power_fault,
                "ipmi-chassis-power-fault",
                "IPMI_CHASSIS_POWER_FAULT",
                "Chassis last power event: power down caused by power fault",
                Severity::Fatal,
            ),
            (
                c.power_interlock,
                "ipmi-chassis-power-interlock",
                "IPMI_CHASSIS_POWER_INTERLOCK",
                "Chassis last power event: power interlock activated",
                Severity::Warning,
            ),
            (
                c.power_on_via_ipmi,
                "ipmi-chassis-power-on-via-ipmi",
                "IPMI_CHASSIS_POWER_ON_VIA_IPMI",
                "Chassis powered on via IPMI command",
                Severity::Info,
            ),
        ];

        for (active, id, code, summary, sev) in flags {
            if active {
                let mut ev = FaultEvent::new(id, Subsystem::BmcIpmi, sev, code, summary);
                ev.details = details.clone();
                events.push(ev);
            }
        }
    }

    if let Some(rc) = cause {
        let mapped = match rc {
            RestartCause::Unknown => None,
            RestartCause::ChassisControl => Some((
                "IPMI_RESTART_CHASSIS_CONTROL",
                "System restart caused by IPMI chassis control command",
                Severity::Info,
            )),
            RestartCause::ResetButton => Some((
                "IPMI_RESTART_RESET_BUTTON",
                "System restart caused by physical reset button",
                Severity::Warning,
            )),
            RestartCause::PowerButton => Some((
                "IPMI_RESTART_POWER_BUTTON",
                "System restart caused by power button",
                Severity::Info,
            )),
            RestartCause::Watchdog => Some((
                "IPMI_RESTART_WATCHDOG",
                "System restart caused by IPMI watchdog expiration",
                Severity::Fatal,
            )),
            RestartCause::Oem => Some((
                "IPMI_RESTART_OEM",
                "System restart caused by OEM trigger",
                Severity::Warning,
            )),
            RestartCause::AutoPowerUpAlwaysRestore => Some((
                "IPMI_RESTART_AUTO_ALWAYS_RESTORE",
                "System auto power-up after AC loss (always restore)",
                Severity::Warning,
            )),
            RestartCause::AutoPowerUpRestorePrevious => Some((
                "IPMI_RESTART_AUTO_RESTORE_PREVIOUS",
                "System auto power-up after AC loss (restore previous)",
                Severity::Warning,
            )),
            RestartCause::PefReset => Some((
                "IPMI_RESTART_PEF_RESET",
                "System restart caused by PEF reset",
                Severity::Warning,
            )),
            RestartCause::PefPowerCycle => Some((
                "IPMI_RESTART_PEF_POWER_CYCLE",
                "System restart caused by PEF power cycle",
                Severity::Warning,
            )),
            RestartCause::SoftReset => Some((
                "IPMI_RESTART_SOFT_RESET",
                "System restart caused by soft reset",
                Severity::Info,
            )),
            RestartCause::ClockWakeup => Some((
                "IPMI_RESTART_CLOCK_WAKEUP",
                "System restart caused by RTC/clock wakeup",
                Severity::Info,
            )),
        };

        if let Some((code, summary, sev)) = mapped {
            let mut ev =
                FaultEvent::new("ipmi-restart-cause", Subsystem::BmcIpmi, sev, code, summary);
            ev.details = serde_json::json!({ "restart_cause": rc });
            events.push(ev);
        }
    }

    // Track (record_id, event_index, raw_ts_s) for valid-timestamp SEL events so dual-clock
    // detection and DP segmentation run in deterministic record_id-ascending order.
    let mut valid_sel_entries: Vec<(u16, usize, i64)> = Vec::new();

    for rec in sel {
        if !clock.bmc_clock_valid {
            if let Some(last_id) = last_sel_record_id {
                if rec.record_id <= last_id {
                    continue;
                }
            }
        }

        let mut ev = FaultEvent::new(
            format!("ipmi-sel-{:04x}", rec.record_id),
            Subsystem::BmcIpmi,
            rec.severity,
            rec.code.clone(),
            rec.summary.clone(),
        );
        ev.raw_hex = Some(rec.raw_hex.clone());

        if let Some(ts) = rec.timestamp {
            let raw_ts_s = i64::from(ts);
            ev.timestamp_ns = raw_ts_s.checked_mul(1_000_000_000);
            if ts >= BMC_CLOCK_VALID_MIN_UNIX_S {
                valid_sel_entries.push((rec.record_id, events.len(), raw_ts_s));
            }
        }

        if let Some(slot) = &rec.dimm_slot {
            ev.correlation_keys
                .push(CorrelationKey::DimmLocator(slot.clone()));
        }

        ev.details = serde_json::json!({
            "record_id": rec.record_id,
            "record_type": rec.record_type,
            "sensor_type": rec.sensor_type,
            "sensor_num": rec.sensor_num,
            "is_deassert": rec.is_deassert,
            "reading_type": rec.reading_type,
            "event_data": rec.event_data,
            "iana_id": rec.iana_mfg_id,
            "iana_mfg_id": rec.iana_mfg_id,
            "vendor": rec.oem_vendor,
            "dimm_slot": rec.dimm_slot,
            "raw_hex": rec.raw_hex,
            "raw_timestamp_s": rec.timestamp,
            "clock_alignment_mode": "unaligned",
            "clock_delta_applied": false,
        });
        events.push(ev);
    }

    if clock.bmc_clock_valid && !valid_sel_entries.is_empty() {
        if let Some(delta) = clock.delta_s {
            valid_sel_entries.sort_by_key(|&(rec_id, ev_idx, _)| (rec_id, ev_idx));

            let has_large_delta = delta.unsigned_abs() >= BMC_DUAL_CLOCK_BACKWARD_JUMP_S as u64;
            let has_future_overflow = clock.host_sample_s.is_some_and(|host_s| {
                let max_allowed_s = host_s.saturating_add(BMC_CLOCK_SKEW_TOLERANCE_S);
                valid_sel_entries.iter().any(|&(_, _, raw_ts_s)| {
                    raw_ts_s.saturating_add(delta) > max_allowed_s && raw_ts_s <= max_allowed_s
                })
            });
            let has_consistent_backward_jump = valid_sel_entries.windows(2).any(|w| {
                let prev_raw = w[0].2;
                let cur_raw = w[1].2;
                if cur_raw >= prev_raw.saturating_sub(BMC_DUAL_CLOCK_BACKWARD_JUMP_S) {
                    return false;
                }
                if delta > 0 {
                    cur_raw.saturating_add(delta)
                        >= prev_raw.saturating_sub(BMC_CLOCK_SKEW_TOLERANCE_S)
                } else {
                    prev_raw.saturating_add(delta)
                        <= cur_raw.saturating_add(BMC_CLOCK_SKEW_TOLERANCE_S)
                }
            });

            if has_large_delta && (has_future_overflow || has_consistent_backward_jump) {
                clock.dual_clock_detected = true;
                let raw_ts: Vec<i64> = valid_sel_entries.iter().map(|&(_, _, ts)| ts).collect();
                let apply_delta_flags = solve_dual_clock_dp(&raw_ts, delta, clock.host_sample_s);

                for (&(_, ev_idx, raw_ts_s), apply_delta) in
                    valid_sel_entries.iter().zip(apply_delta_flags)
                {
                    let ev = &mut events[ev_idx];
                    if apply_delta {
                        ev.aligned_ts_s = Some(raw_ts_s.saturating_add(delta));
                        ev.clock_delta_s = Some(delta);
                        if let Some(obj) = ev.details.as_object_mut() {
                            obj.insert(
                                "clock_alignment_mode".to_string(),
                                serde_json::json!("delta_aligned"),
                            );
                            obj.insert("clock_delta_applied".to_string(), serde_json::json!(true));
                        }
                    } else {
                        ev.aligned_ts_s = Some(raw_ts_s);
                        ev.clock_delta_s = Some(0);
                        if let Some(obj) = ev.details.as_object_mut() {
                            obj.insert(
                                "clock_alignment_mode".to_string(),
                                serde_json::json!("raw_utc_fallback"),
                            );
                            obj.insert("clock_delta_applied".to_string(), serde_json::json!(false));
                        }
                    }
                }
            } else {
                for &(_, ev_idx, raw_ts_s) in &valid_sel_entries {
                    let ev = &mut events[ev_idx];
                    ev.aligned_ts_s = Some(raw_ts_s.saturating_add(delta));
                    ev.clock_delta_s = Some(delta);
                    if let Some(obj) = ev.details.as_object_mut() {
                        obj.insert(
                            "clock_alignment_mode".to_string(),
                            serde_json::json!("delta_aligned"),
                        );
                        obj.insert("clock_delta_applied".to_string(), serde_json::json!(true));
                    }
                }
            }
        }
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_std_sel16(
        record_id: u16,
        ts: u32,
        sensor_type: u8,
        sensor_num: u8,
        dir_type: u8,
        data: [u8; 3],
    ) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&record_id.to_le_bytes());
        buf[2] = 0x02;
        buf[3..7].copy_from_slice(&ts.to_le_bytes());
        buf[7..9].copy_from_slice(&0x0020u16.to_le_bytes());
        buf[9] = 0x04;
        buf[10] = sensor_type;
        buf[11] = sensor_num;
        buf[12] = dir_type;
        buf[13..16].copy_from_slice(&data);
        buf
    }

    fn wrap_sel_entry(next_id: u16, rec16: &[u8; 16]) -> Vec<u8> {
        let mut resp = Vec::with_capacity(19);
        resp.push(0x00);
        resp.extend_from_slice(&next_id.to_le_bytes());
        resp.extend_from_slice(rec16);
        resp
    }

    #[test]
    fn decode_device_id_and_errors() {
        let resp = [
            0x00, // cc ok
            0x20, // device_id
            0x81, // device_rev
            0x83, // fw_major = 3 (bit7 masked)
            0x14, // fw_minor_bcd
            0x02, // ipmi_version 2.0
            0xBF, // additional support
            0x7C, 0x2A, 0x00, // iana_mfg_id = 0x002A7C
            0x34, 0x12, // product_id = 0x1234
        ];
        let info = decode_device_id(&resp).unwrap();
        assert_eq!(
            info,
            DeviceIdInfo {
                device_id: 0x20,
                fw_major: 0x03,
                fw_minor_bcd: 0x14,
                iana_mfg_id: 0x002A7C,
                product_id: 0x1234,
            }
        );

        // Non-zero completion code.
        assert!(matches!(
            decode_device_id(&[0xC1, 0x20]),
            Err(DecodeError::InvalidFormat { .. })
        ));
        // Truncated.
        assert!(matches!(
            decode_device_id(&[0x00, 0x20, 0x01]),
            Err(DecodeError::Truncated { .. })
        ));
    }

    #[test]
    fn decode_chassis_status_restart_cause_sel_info_and_time() {
        let cs = decode_chassis_status(&[0x00, 0x21, 0x1B, 0x00]).unwrap();
        assert_eq!(cs.current_power_state, 0x21);
        assert_eq!(cs.last_power_event, 0x1B);
        assert!(cs.ac_failed);
        assert!(cs.power_overload);
        assert!(!cs.power_interlock);
        assert!(cs.power_fault);
        assert!(cs.power_on_via_ipmi);

        for byte in 0x0u8..=0xFu8 {
            let cause = decode_restart_cause(&[0x00, byte | 0xF0, 0x01]).unwrap();
            let expected = RestartCause::from_byte(byte);
            assert_eq!(cause, expected);
        }
        assert_eq!(RestartCause::from_byte(0x01), RestartCause::ChassisControl);
        assert_eq!(RestartCause::from_byte(0x04), RestartCause::Watchdog);
        assert_eq!(RestartCause::from_byte(0x0B), RestartCause::ClockWakeup);
        assert_eq!(RestartCause::from_byte(0x0F), RestartCause::Unknown);

        let mut sel_info_resp = vec![0x00, 0x51];
        sel_info_resp.extend_from_slice(&42u16.to_le_bytes());
        sel_info_resp.extend_from_slice(&8192u16.to_le_bytes());
        sel_info_resp.extend_from_slice(&1_700_000_100u32.to_le_bytes());
        sel_info_resp.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        sel_info_resp.push(0x8F); // overflow set
        let si = decode_sel_info(&sel_info_resp).unwrap();
        assert_eq!(si.sel_version, 0x51);
        assert_eq!(si.entries, 42);
        assert_eq!(si.free_bytes, 8192);
        assert_eq!(si.most_recent_add, 1_700_000_100);
        assert_eq!(si.most_recent_erase, 1_700_000_000);
        assert!(si.overflow);

        let mut time_resp = vec![0x00];
        time_resp.extend_from_slice(&1_700_000_555u32.to_le_bytes());
        assert_eq!(decode_sel_time(&time_resp).unwrap(), 1_700_000_555);
    }

    #[test]
    fn decode_all_standard_and_oem_sel_records() {
        let ts = 1_700_000_200u32;

        // Processor CATERR / Thermal Trip / PROCHOT / MCE
        let r_caterr =
            decode_sel_record(&make_std_sel16(1, ts, 0x07, 0x01, 0x6F, [0x00, 0, 0]), None)
                .unwrap();
        assert_eq!(r_caterr.code, "IPMI_SEL_CATERR");
        assert_eq!(r_caterr.severity, Severity::Fatal);

        let r_therm =
            decode_sel_record(&make_std_sel16(2, ts, 0x07, 0x01, 0x6F, [0x01, 0, 0]), None)
                .unwrap();
        assert_eq!(r_therm.code, "IPMI_SEL_THERMTRIP");
        assert_eq!(r_therm.severity, Severity::Fatal);

        let r_prochot =
            decode_sel_record(&make_std_sel16(3, ts, 0x07, 0x01, 0x6F, [0x0A, 0, 0]), None)
                .unwrap();
        assert_eq!(r_prochot.code, "IPMI_SEL_PROCHOT");
        assert_eq!(r_prochot.severity, Severity::Warning);

        let r_mce = decode_sel_record(&make_std_sel16(4, ts, 0x07, 0x01, 0x6F, [0x0B, 0, 0]), None)
            .unwrap();
        assert_eq!(r_mce.code, "IPMI_SEL_PROC_MCE");
        assert_eq!(r_mce.severity, Severity::Fatal);

        // PSU Failure + AC Lost + Deasserted PSU Failure
        let r_psu = decode_sel_record(&make_std_sel16(5, ts, 0x08, 0x10, 0x6F, [0x01, 0, 0]), None)
            .unwrap();
        assert_eq!(r_psu.code, "IPMI_SEL_PSU_FAILURE");
        assert_eq!(r_psu.severity, Severity::Fatal);

        let r_psu_deassert =
            decode_sel_record(&make_std_sel16(6, ts, 0x08, 0x10, 0xEF, [0x01, 0, 0]), None)
                .unwrap();
        assert!(r_psu_deassert.is_deassert);
        assert_eq!(r_psu_deassert.severity, Severity::Info);

        // Memory UE + Overtemp
        let r_mem_ue =
            decode_sel_record(&make_std_sel16(7, ts, 0x0C, 0x20, 0x6F, [0x01, 0, 0]), None)
                .unwrap();
        assert_eq!(r_mem_ue.code, "IPMI_SEL_MEM_UE");
        assert_eq!(r_mem_ue.severity, Severity::Fatal);

        let r_mem_ot =
            decode_sel_record(&make_std_sel16(8, ts, 0x0C, 0x20, 0x6F, [0x08, 0, 0]), None)
                .unwrap();
        assert_eq!(r_mem_ot.code, "IPMI_SEL_MEM_OVERTEMP");
        assert_eq!(r_mem_ot.severity, Severity::Fatal);

        // Critical Interrupt PCI SERR + Bus Fatal
        let r_serr =
            decode_sel_record(&make_std_sel16(9, ts, 0x13, 0x30, 0x6F, [0x05, 0, 0]), None)
                .unwrap();
        assert_eq!(r_serr.code, "IPMI_SEL_PCI_SERR");
        assert_eq!(r_serr.severity, Severity::Fatal);

        let r_bf = decode_sel_record(
            &make_std_sel16(10, ts, 0x13, 0x30, 0x6F, [0x0A, 0, 0]),
            None,
        )
        .unwrap();
        assert_eq!(r_bf.code, "IPMI_SEL_BUS_FATAL_ERR");
        assert_eq!(r_bf.severity, Severity::Fatal);

        // Watchdog 2 Hard Reset
        let r_wdt = decode_sel_record(
            &make_std_sel16(11, ts, 0x23, 0x40, 0x6F, [0x01, 0, 0]),
            None,
        )
        .unwrap();
        assert_eq!(r_wdt.code, "IPMI_SEL_WATCHDOG");
        assert_eq!(r_wdt.severity, Severity::Fatal);

        // Threshold Temperature UNR (0x0B) & Voltage LNR (0x04) & Current UC (0x09)
        let r_t_unr = decode_sel_record(
            &make_std_sel16(12, ts, 0x01, 0x05, 0x01, [0x0B, 0x60, 0x5A]),
            None,
        )
        .unwrap();
        assert_eq!(r_t_unr.code, "IPMI_SEL_TEMP_UNR");
        assert_eq!(r_t_unr.severity, Severity::Fatal);

        let r_v_lnr = decode_sel_record(
            &make_std_sel16(13, ts, 0x02, 0x06, 0x01, [0x04, 0, 0]),
            None,
        )
        .unwrap();
        assert_eq!(r_v_lnr.code, "IPMI_SEL_VOLT_LNR");
        assert_eq!(r_v_lnr.severity, Severity::Fatal);

        let r_c_uc = decode_sel_record(
            &make_std_sel16(14, ts, 0x03, 0x07, 0x01, [0x09, 0, 0]),
            None,
        )
        .unwrap();
        assert_eq!(r_c_uc.code, "IPMI_SEL_CURR_UC");
        assert_eq!(r_c_uc.severity, Severity::Error);

        // OEM timestamped (0xC0..=0xDF): non-zero embedded IANA takes precedence over fallback;
        // zero embedded IANA falls back to Get Device ID IANA.
        let mut oem_ts_embedded = [0u8; 16];
        oem_ts_embedded[0..2].copy_from_slice(&15u16.to_le_bytes());
        oem_ts_embedded[2] = 0xC1;
        oem_ts_embedded[3..7].copy_from_slice(&ts.to_le_bytes());
        oem_ts_embedded[7..10].copy_from_slice(&[0x34, 0x12, 0x00]); // unknown IANA 0x001234
        let r_oem_ts_emb = decode_sel_record(&oem_ts_embedded, Some(0x002A7C)).unwrap();
        assert_eq!(r_oem_ts_emb.timestamp, Some(ts));
        assert_eq!(r_oem_ts_emb.iana_mfg_id, Some(0x001234));
        assert_eq!(r_oem_ts_emb.code, "IPMI_SEL_OEM_RAW");
        assert_eq!(r_oem_ts_emb.severity, Severity::Info);
        assert_eq!(r_oem_ts_emb.raw_hex.len(), 32);

        let mut oem_ts_fallback = [0u8; 16];
        oem_ts_fallback[0..2].copy_from_slice(&17u16.to_le_bytes());
        oem_ts_fallback[2] = 0xC1;
        oem_ts_fallback[3..7].copy_from_slice(&ts.to_le_bytes());
        oem_ts_fallback[7..10].copy_from_slice(&[0x00, 0x00, 0x00]); // zero -> fallback
        let r_oem_ts_fb = decode_sel_record(&oem_ts_fallback, Some(0x002A7C)).unwrap();
        assert_eq!(r_oem_ts_fb.iana_mfg_id, Some(0x002A7C));
        assert_eq!(r_oem_ts_fb.oem_vendor.as_deref(), Some("Supermicro"));
        assert_eq!(r_oem_ts_fb.code, "IPMI_SEL_OEM_RAW");
        assert_eq!(r_oem_ts_fb.severity, Severity::Info);

        let mut oem_nots = [0u8; 16];
        oem_nots[0..2].copy_from_slice(&16u16.to_le_bytes());
        oem_nots[2] = 0xE2;
        let r_oem_nots = decode_sel_record(&oem_nots, Some(0x002A7C)).unwrap();
        assert_eq!(r_oem_nots.timestamp, None);
        assert_eq!(r_oem_nots.iana_mfg_id, Some(0x002A7C));
        assert_eq!(r_oem_nots.oem_vendor.as_deref(), Some("Supermicro"));
        assert_eq!(r_oem_nots.code, "IPMI_SEL_OEM_RAW");
        assert_eq!(r_oem_nots.severity, Severity::Info);
        assert_eq!(r_oem_nots.raw_hex.len(), 32);
    }

    #[test]
    fn walk_sel_chain_normal_cycle_and_hard_cap() {
        let ts = 1_700_000_000u32;
        // Empty SEL (0xCB)
        let empty = walk_sel_chain(None, |_| Ok(vec![0xCB])).unwrap();
        assert!(empty.is_empty());

        // Normal 2-entry chain
        let r1 = make_std_sel16(1, ts, 0x07, 1, 0x6F, [0x01, 0, 0]);
        let r2 = make_std_sel16(2, ts + 5, 0x08, 2, 0x6F, [0x01, 0, 0]);
        let res = walk_sel_chain(None, |id| match id {
            0x0000 => Ok(wrap_sel_entry(0x0002, &r1)),
            0x0002 => Ok(wrap_sel_entry(0xFFFF, &r2)),
            other => panic!("unexpected record fetch {other}"),
        })
        .unwrap();
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].record_id, 1);
        assert_eq!(res[1].record_id, 2);

        // Cycle 1 -> 2 -> 1
        let err = walk_sel_chain(None, |id| match id {
            0x0000 => Ok(wrap_sel_entry(0x0002, &r1)),
            0x0002 => Ok(wrap_sel_entry(0x0001, &r2)),
            _ => Ok(wrap_sel_entry(0x0002, &r1)),
        })
        .unwrap_err();
        assert_eq!(
            err,
            DecodeError::LoopDetected {
                context: "ipmi.sel_chain",
                id: 1,
            }
        );

        // Hard cap at MAX_SEL_ENTRIES (4096)
        let capped = walk_sel_chain(None, |req_id| {
            let rec_id = if req_id == 0 { 1 } else { req_id };
            let next_id = rec_id.saturating_add(1);
            let rec = make_std_sel16(rec_id, ts, 0x0C, 1, 0x6F, [0x00, 0, 0]);
            Ok(wrap_sel_entry(next_id, &rec))
        })
        .unwrap();
        assert_eq!(capped.len(), MAX_SEL_ENTRIES);
    }

    #[test]
    fn clock_calibration_and_fault_event_mapping() {
        // Valid BMC clock (delta = +120s)
        let clk_ok = calibrate_bmc_clock(1_700_000_120, 1_700_000_000);
        assert!(clk_ok.bmc_present);
        assert!(clk_ok.bmc_clock_valid);
        assert_eq!(clk_ok.delta_s, Some(120));

        // Invalid BMC clock (stuck near 1970)
        let clk_bad = calibrate_bmc_clock(1_700_000_120, 3600);
        assert!(clk_bad.bmc_present);
        assert!(!clk_bad.bmc_clock_valid);
        assert_eq!(clk_bad.delta_s, None);

        let chassis = ChassisStatus {
            current_power_state: 0x01,
            last_power_event: 0x09,
            ac_failed: true,
            power_overload: false,
            power_interlock: false,
            power_fault: true,
            power_on_via_ipmi: false,
        };
        let sel = vec![
            decode_sel_record(
                &make_std_sel16(10, 1_700_000_010, 0x07, 1, 0x6F, [0x01, 0, 0]),
                None,
            )
            .unwrap(),
            decode_sel_record(
                &make_std_sel16(11, 1_700_000_020, 0x23, 1, 0x6F, [0x01, 0, 0]),
                None,
            )
            .unwrap(),
        ];

        // With valid clock: aligned_ts_s = ts + 120
        let evs = ipmi_to_fault_events(
            Some(&chassis),
            Some(RestartCause::ChassisControl),
            &sel,
            &clk_ok,
            Some(10),
        );
        assert!(evs.iter().any(|e| e.code == "IPMI_CHASSIS_AC_FAILED"));
        assert!(evs.iter().any(|e| e.code == "IPMI_CHASSIS_POWER_FAULT"));
        assert!(evs.iter().any(|e| e.code == "IPMI_RESTART_CHASSIS_CONTROL"));
        let therm = evs.iter().find(|e| e.code == "IPMI_SEL_THERMTRIP").unwrap();
        assert_eq!(therm.aligned_ts_s, Some(1_700_000_130));
        assert_eq!(therm.clock_delta_s, Some(120));

        // With invalid clock: incremental filter record_id > 10 keeps only record 11, aligned_ts_s = None
        let evs_bad = ipmi_to_fault_events(None, None, &sel, &clk_bad, Some(10));
        assert_eq!(evs_bad.len(), 1);
        assert_eq!(evs_bad[0].code, "IPMI_SEL_WATCHDOG");
        assert_eq!(evs_bad[0].aligned_ts_s, None);
        assert_eq!(evs_bad[0].clock_delta_s, None);

        // Even when BMC clock is valid now, a pre-NTP record (ts < BMC_CLOCK_VALID_MIN_UNIX_S)
        // must remain unaligned (aligned_ts_s == None, clock_delta_s == None).
        let pre_ntp_sel = vec![
            decode_sel_record(&make_std_sel16(20, 120, 0x07, 1, 0x6F, [0x01, 0, 0]), None).unwrap(),
            decode_sel_record(
                &make_std_sel16(21, 1_700_000_050, 0x07, 1, 0x6F, [0x00, 0, 0]),
                None,
            )
            .unwrap(),
        ];
        let evs_mixed = ipmi_to_fault_events(None, None, &pre_ntp_sel, &clk_ok, None);
        assert_eq!(evs_mixed.len(), 2);
        assert_eq!(evs_mixed[0].aligned_ts_s, None);
        assert_eq!(evs_mixed[0].clock_delta_s, None);
        assert_eq!(evs_mixed[1].aligned_ts_s, Some(1_700_000_170));
        assert_eq!(evs_mixed[1].clock_delta_s, Some(120));
    }

    #[test]
    fn sel_record_length_validation_and_additional_offsets() {
        let ts = 1_700_000_500u32;
        assert!(matches!(
            decode_sel_record(&[0u8; 15], None),
            Err(DecodeError::Truncated { .. })
        ));
        assert!(matches!(
            decode_sel_record(&[0u8; 17], None),
            Err(DecodeError::InvalidFormat { .. })
        ));

        // PSU presence asserted (Info) vs deasserted (Warning)
        let psu_present =
            decode_sel_record(&make_std_sel16(1, ts, 0x08, 1, 0x6F, [0x00, 0, 0]), None).unwrap();
        assert_eq!(psu_present.code, "IPMI_SEL_PSU_PRESENCE");
        assert_eq!(psu_present.severity, Severity::Info);

        let psu_removed =
            decode_sel_record(&make_std_sel16(2, ts, 0x08, 1, 0xEF, [0x00, 0, 0]), None).unwrap();
        assert_eq!(psu_removed.code, "IPMI_SEL_PSU_PRESENCE");
        assert_eq!(psu_removed.severity, Severity::Warning);

        // Processor FRB1/FRB2/FRB3
        assert_eq!(
            decode_sel_record(&make_std_sel16(3, ts, 0x07, 1, 0x6F, [0x02, 0, 0]), None)
                .unwrap()
                .code,
            "IPMI_SEL_PROC_FRB1"
        );
        assert_eq!(
            decode_sel_record(&make_std_sel16(4, ts, 0x07, 1, 0x6F, [0x03, 0, 0]), None)
                .unwrap()
                .code,
            "IPMI_SEL_PROC_FRB2"
        );
        assert_eq!(
            decode_sel_record(&make_std_sel16(5, ts, 0x07, 1, 0x6F, [0x04, 0, 0]), None)
                .unwrap()
                .code,
            "IPMI_SEL_PROC_FRB3"
        );

        // Memory Parity, Scrub Failed, ECC Limit
        assert_eq!(
            decode_sel_record(&make_std_sel16(6, ts, 0x0C, 1, 0x6F, [0x02, 0, 0]), None)
                .unwrap()
                .code,
            "IPMI_SEL_MEM_PARITY"
        );
        assert_eq!(
            decode_sel_record(&make_std_sel16(7, ts, 0x0C, 1, 0x6F, [0x03, 0, 0]), None)
                .unwrap()
                .code,
            "IPMI_SEL_MEM_SCRUB_FAILED"
        );
        assert_eq!(
            decode_sel_record(&make_std_sel16(8, ts, 0x0C, 1, 0x6F, [0x05, 0, 0]), None)
                .unwrap()
                .code,
            "IPMI_SEL_MEM_ECC_LIMIT"
        );

        // PSU Redundancy Lost via reading_type 0x0B (offset 0x01 and 0x06)
        let psu_red_lost =
            decode_sel_record(&make_std_sel16(9, ts, 0x08, 2, 0x0B, [0x01, 0, 0]), None).unwrap();
        assert_eq!(psu_red_lost.code, "IPMI_SEL_PSU_REDUNDANCY_LOST");
        assert_eq!(psu_red_lost.severity, Severity::Error);

        let psu_red_deg =
            decode_sel_record(&make_std_sel16(10, ts, 0x08, 2, 0x0B, [0x06, 0, 0]), None).unwrap();
        assert_eq!(psu_red_deg.code, "IPMI_SEL_PSU_REDUNDANCY_LOST");
        assert_eq!(psu_red_deg.severity, Severity::Error);
    }

    #[test]
    fn oem_sel_integration_populates_vendor_dimm_slot_details_and_correlation_keys() {
        use crate::ipmi_sel::{
            CODE_IPMI_SEL_OEM_MEM_UE, CODE_IPMI_SEL_OEM_PCIE_FATAL, CODE_IPMI_SEL_OEM_RAW,
            CODE_IPMI_SEL_OEM_WATCHDOG_ASR, IANA_DELL, IANA_HPE, IANA_SUPERMICRO,
        };

        let ts = 1_700_000_600u32;
        let clk = calibrate_bmc_clock(1_700_000_600, ts);

        // 1. Supermicro Type 0x02 0x0C Memory UE with DIMM slot CPU1 DIMMA2
        let sm_mem_raw = make_std_sel16(100, ts, 0x0C, 0x20, 0x6F, [0xA1, 0x01, 0x00]);
        let sm_mem_rec = decode_sel_record(&sm_mem_raw, Some(IANA_SUPERMICRO)).unwrap();
        assert_eq!(sm_mem_rec.code, "IPMI_SEL_MEM_UE");
        assert_eq!(sm_mem_rec.severity, Severity::Fatal);
        assert_eq!(sm_mem_rec.oem_vendor.as_deref(), Some("Supermicro"));
        assert_eq!(sm_mem_rec.dimm_slot.as_deref(), Some("CPU1 DIMMA2"));

        // 2. Dell Type 0xC0 timestamped OEM PCIe Fatal (embedded Dell IANA 674 = 0x0002A2)
        let mut dell_ts = [0u8; 16];
        dell_ts[0..2].copy_from_slice(&101u16.to_le_bytes());
        dell_ts[2] = 0xC0;
        dell_ts[3..7].copy_from_slice(&ts.to_le_bytes());
        dell_ts[7..10].copy_from_slice(&[0xA2, 0x02, 0x00]);
        dell_ts[10] = 0x02; // PCIe Fatal
        let dell_rec = decode_sel_record(&dell_ts, Some(IANA_SUPERMICRO)).unwrap();
        assert_eq!(dell_rec.iana_mfg_id, Some(IANA_DELL));
        assert_eq!(dell_rec.oem_vendor.as_deref(), Some("Dell"));
        assert_eq!(dell_rec.code, CODE_IPMI_SEL_OEM_PCIE_FATAL);
        assert_eq!(dell_rec.severity, Severity::Fatal);

        // 3. HPE Type 0xE0 non-timestamped OEM ASR Watchdog Reset
        let mut hpe_nots = [0u8; 16];
        hpe_nots[0..2].copy_from_slice(&102u16.to_le_bytes());
        hpe_nots[2] = 0xE0;
        hpe_nots[3] = 0x02; // ASR Watchdog
        let hpe_rec = decode_sel_record(&hpe_nots, Some(IANA_HPE)).unwrap();
        assert_eq!(hpe_rec.iana_mfg_id, Some(IANA_HPE));
        assert_eq!(hpe_rec.oem_vendor.as_deref(), Some("HPE"));
        assert_eq!(hpe_rec.code, CODE_IPMI_SEL_OEM_WATCHDOG_ASR);
        assert_eq!(hpe_rec.severity, Severity::Fatal);

        // 4. Supermicro Type 0xC0 timestamped Memory UE with embedded DIMM slot
        let mut sm_ts = [0u8; 16];
        sm_ts[0..2].copy_from_slice(&103u16.to_le_bytes());
        sm_ts[2] = 0xC0;
        sm_ts[3..7].copy_from_slice(&ts.to_le_bytes());
        sm_ts[7..10].copy_from_slice(&[0x7C, 0x2A, 0x00]);
        sm_ts[10..13].copy_from_slice(&[0x01, 0x01, 0x00]); // MEM_UE + CPU1 DIMMA2
        let sm_ts_rec = decode_sel_record(&sm_ts, None).unwrap();
        assert_eq!(sm_ts_rec.code, CODE_IPMI_SEL_OEM_MEM_UE);
        assert_eq!(sm_ts_rec.dimm_slot.as_deref(), Some("CPU1 DIMMA2"));

        // 5. Unknown IANA OEM record -> strictly IPMI_SEL_OEM_RAW Info
        let mut unk_ts = [0u8; 16];
        unk_ts[0..2].copy_from_slice(&104u16.to_le_bytes());
        unk_ts[2] = 0xC0;
        unk_ts[3..7].copy_from_slice(&ts.to_le_bytes());
        unk_ts[7..10].copy_from_slice(&[0x9F, 0x86, 0x01]); // 99999
        unk_ts[10] = 0x01;
        let unk_rec = decode_sel_record(&unk_ts, None).unwrap();
        assert_eq!(unk_rec.code, CODE_IPMI_SEL_OEM_RAW);
        assert_eq!(unk_rec.severity, Severity::Info);

        let evs = ipmi_to_fault_events(
            None,
            None,
            &[sm_mem_rec, dell_rec, hpe_rec, sm_ts_rec, unk_rec],
            &clk,
            None,
        );
        assert_eq!(evs.len(), 5);

        assert!(evs[0]
            .correlation_keys
            .contains(&CorrelationKey::DimmLocator("CPU1 DIMMA2".to_string())));
        assert_eq!(evs[0].details["vendor"], "Supermicro");
        assert_eq!(evs[0].details["iana_id"], IANA_SUPERMICRO);
        assert_eq!(evs[0].details["record_type"], 0x02);
        assert_eq!(evs[0].details["dimm_slot"], "CPU1 DIMMA2");
        assert!(evs[0].details["raw_hex"].as_str().unwrap().len() == 32);

        assert_eq!(evs[1].details["vendor"], "Dell");
        assert_eq!(evs[1].details["iana_id"], IANA_DELL);
        assert_eq!(evs[1].details["record_type"], 0xC0);

        assert_eq!(evs[2].details["vendor"], "HPE");
        assert_eq!(evs[2].details["record_type"], 0xE0);

        assert!(evs[3]
            .correlation_keys
            .contains(&CorrelationKey::DimmLocator("CPU1 DIMMA2".to_string())));

        assert_eq!(evs[4].code, CODE_IPMI_SEL_OEM_RAW);
        assert_eq!(evs[4].severity, Severity::Info);
        assert_eq!(evs[4].details["vendor"], "Unknown(iana=99999)");
    }

    fn decode_hex_16(hex_str: &str) -> [u8; 16] {
        assert_eq!(hex_str.len(), 32);
        let bytes = hex_str.as_bytes();
        let mut out = [0u8; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            let pair = std::str::from_utf8(&bytes[i * 2..i * 2 + 2]).expect("ascii hex");
            *slot = u8::from_str_radix(pair, 16).expect("valid hex byte");
        }
        out
    }

    #[test]
    fn dual_clock_bmc_sel_rejects_future_delta_preserves_order_and_flags_dual_clock() {
        let host_sample_s: i64 = 1_796_277_480;
        let bmc_sample_s: u32 = 1_796_259_484;
        let iana_mfg_id = Some(2623u32);
        let mut clock = calibrate_bmc_clock(host_sample_s, bmc_sample_s);
        assert!(clock.bmc_clock_valid);
        assert_eq!(clock.delta_s, Some(17_996));
        assert!(!clock.dual_clock_detected);

        let raw_hex_records: [&str; 7] = [
            "01000233ca106b2000042bf66f000000",
            "02000265cd106b2000042bf76f000000",
            "03000238cf106b20000407fd6f000000",
            "040002598a106b20000407fdef000000",
            "0500025f8a106b20000407fd6f000000",
            "0600026ae1106b2000042bf66f000000",
            "0700026ae1106b2000042bf66f000000",
        ];

        let sel_records: Vec<SelRecord> = raw_hex_records
            .iter()
            .map(|h| decode_sel_record(&decode_hex_16(h), iana_mfg_id).expect("valid 16B SEL"))
            .collect();

        let events =
            ipmi_to_fault_events_with_clock_check(None, None, &sel_records, &mut clock, None);
        assert_eq!(events.len(), 7);
        assert!(
            clock.dual_clock_detected,
            "mixed raw_utc_fallback + delta_aligned SEL stream must set dual_clock_detected"
        );

        let max_allowed_ts = host_sample_s + BMC_CLOCK_SKEW_TOLERANCE_S;
        for ev in &events {
            let ts = ev.aligned_ts_s.expect("aligned timestamp present");
            assert!(
                ts <= max_allowed_ts,
                "future timestamp detected on {}: {} > {}",
                ev.event_id,
                ts,
                max_allowed_ts
            );
        }

        // Records 1, 2, 3, 6, 7 fall back to raw UTC; records 4 and 5 apply delta_s = 17996.
        for idx in [0usize, 1, 2, 5, 6] {
            assert_eq!(
                events[idx].details["clock_alignment_mode"],
                "raw_utc_fallback"
            );
            assert_eq!(events[idx].details["clock_delta_applied"], false);
            assert_eq!(events[idx].clock_delta_s, Some(0));
        }
        for idx in [3usize, 4] {
            assert_eq!(events[idx].details["clock_alignment_mode"], "delta_aligned");
            assert_eq!(events[idx].details["clock_delta_applied"], true);
            assert_eq!(events[idx].clock_delta_s, Some(17_996));
        }
        assert_eq!(events[2].code, "IPMI_SEL_CATERR");
        assert_eq!(events[4].code, "IPMI_SEL_CATERR");

        // Timeline order must strictly follow ipmi-sel-0001..0007.
        let timeline = crate::timeline::build_timeline(&events);
        let ordered_ids: Vec<&str> = timeline.iter().map(|t| t.event_id.as_str()).collect();
        assert_eq!(
            ordered_ids,
            vec![
                "ipmi-sel-0001",
                "ipmi-sel-0002",
                "ipmi-sel-0003",
                "ipmi-sel-0004",
                "ipmi-sel-0005",
                "ipmi-sel-0006",
                "ipmi-sel-0007",
            ]
        );
    }

    #[test]
    fn dual_clock_dp_delayed_collection_positive_and_negative_delta_and_single_clock_regression() {
        let iana_mfg_id = Some(2623u32);
        let raw_hex_records: [&str; 7] = [
            "01000233ca106b2000042bf66f000000",
            "02000265cd106b2000042bf76f000000",
            "03000238cf106b20000407fd6f000000",
            "040002598a106b20000407fdef000000",
            "0500025f8a106b20000407fd6f000000",
            "0600026ae1106b2000042bf66f000000",
            "0700026ae1106b2000042bf66f000000",
        ];
        let sel_records: Vec<SelRecord> = raw_hex_records
            .iter()
            .map(|h| decode_sel_record(&decode_hex_16(h), iana_mfg_id).expect("valid 16B SEL"))
            .collect();

        // 1. Compare +0h (delta=+17996), +5.5h (delta=+17992), and +72h (delta=+17992):
        //    all three must detect dual-clock, emit 0 future timestamps, preserve strict
        //    ipmi-sel-0001..0007 order, and produce identical UTC timestamps for matching deltas.
        let scenarios: [(&str, i64, u32, i64); 3] = [
            ("+0h", 1_796_277_480, 1_796_259_484, 17_996),
            ("+5.5h", 1_796_296_375, 1_796_278_383, 17_992),
            ("+72h", 1_796_536_680, 1_796_518_688, 17_992),
        ];
        let mut delayed_ts_5_5h: Option<Vec<i64>> = None;

        for (label, host_s, bmc_s, expected_delta) in scenarios {
            let mut clk = calibrate_bmc_clock(host_s, bmc_s);
            assert_eq!(clk.delta_s, Some(expected_delta), "{label}");
            let evs =
                ipmi_to_fault_events_with_clock_check(None, None, &sel_records, &mut clk, None);
            assert!(clk.dual_clock_detected, "{label} must detect dual clock");

            let max_allowed = host_s + BMC_CLOCK_SKEW_TOLERANCE_S;
            let aligned: Vec<i64> = evs
                .iter()
                .map(|e| {
                    let ts = e.aligned_ts_s.expect("aligned ts");
                    assert!(ts <= max_allowed, "{label}: future ts on {}", e.event_id);
                    ts
                })
                .collect();

            for idx in [0usize, 1, 2, 5, 6] {
                assert_eq!(
                    evs[idx].details["clock_alignment_mode"], "raw_utc_fallback",
                    "{label} idx={idx}"
                );
                assert_eq!(evs[idx].details["clock_delta_applied"], false);
                assert_eq!(evs[idx].clock_delta_s, Some(0));
            }
            for idx in [3usize, 4] {
                assert_eq!(
                    evs[idx].details["clock_alignment_mode"], "delta_aligned",
                    "{label} idx={idx}"
                );
                assert_eq!(evs[idx].details["clock_delta_applied"], true);
                assert_eq!(evs[idx].clock_delta_s, Some(expected_delta));
            }

            let timeline = crate::timeline::build_timeline(&evs);
            let ordered_ids: Vec<&str> = timeline.iter().map(|t| t.event_id.as_str()).collect();
            assert_eq!(
                ordered_ids,
                vec![
                    "ipmi-sel-0001",
                    "ipmi-sel-0002",
                    "ipmi-sel-0003",
                    "ipmi-sel-0004",
                    "ipmi-sel-0005",
                    "ipmi-sel-0006",
                    "ipmi-sel-0007",
                ],
                "{label} timeline order"
            );

            if label == "+5.5h" {
                delayed_ts_5_5h = Some(aligned);
            } else if label == "+72h" {
                assert_eq!(
                    Some(aligned),
                    delayed_ts_5_5h,
                    "+5.5h and +72h delayed collections must yield identical UTC timestamps"
                );
            }
        }

        // 2. Negative delta_s = -28800 (BMC RTC in UTC+8) at +24h delay:
        //    mixed BMC-RTC (id 1, 4) and UTC (id 2, 3) records must reconstruct exact UTC order.
        let base_utc: u32 = 1_796_260_000;
        let neg_host_s: i64 = i64::from(base_utc) + 86_400;
        let neg_bmc_s: u32 = base_utc + 86_400 + 28_800; // delta_s = -28800
        let mut neg_clk = calibrate_bmc_clock(neg_host_s, neg_bmc_s);
        assert_eq!(neg_clk.delta_s, Some(-28_800));

        let neg_sel = vec![
            decode_sel_record(
                &make_std_sel16(1, base_utc + 28_800, 0x07, 1, 0x6F, [0x00, 0, 0]),
                None,
            )
            .unwrap(),
            decode_sel_record(
                &make_std_sel16(2, base_utc + 100, 0x07, 1, 0xEF, [0x00, 0, 0]),
                None,
            )
            .unwrap(),
            decode_sel_record(
                &make_std_sel16(3, base_utc + 110, 0x07, 1, 0x6F, [0x00, 0, 0]),
                None,
            )
            .unwrap(),
            decode_sel_record(
                &make_std_sel16(4, base_utc + 500 + 28_800, 0x08, 1, 0x6F, [0x01, 0, 0]),
                None,
            )
            .unwrap(),
        ];
        let neg_evs =
            ipmi_to_fault_events_with_clock_check(None, None, &neg_sel, &mut neg_clk, None);
        assert!(neg_clk.dual_clock_detected);
        assert_eq!(neg_evs[0].aligned_ts_s, Some(i64::from(base_utc)));
        assert_eq!(neg_evs[0].details["clock_alignment_mode"], "delta_aligned");
        assert_eq!(neg_evs[1].aligned_ts_s, Some(i64::from(base_utc) + 100));
        assert_eq!(
            neg_evs[1].details["clock_alignment_mode"],
            "raw_utc_fallback"
        );
        assert_eq!(neg_evs[2].aligned_ts_s, Some(i64::from(base_utc) + 110));
        assert_eq!(
            neg_evs[2].details["clock_alignment_mode"],
            "raw_utc_fallback"
        );
        assert_eq!(neg_evs[3].aligned_ts_s, Some(i64::from(base_utc) + 500));
        assert_eq!(neg_evs[3].details["clock_alignment_mode"], "delta_aligned");

        // 3. Single-clock BMC regression: monotonic BMC with large +18000s offset (or small +120s
        //    offset, or 0s offset) must keep dual_clock_detected == false and all delta_aligned.
        let mut single_clk = calibrate_bmc_clock(1_796_300_000, 1_796_282_000); // delta = +18000
        let single_sel = vec![
            decode_sel_record(
                &make_std_sel16(1, 1_796_240_000, 0x07, 1, 0x6F, [0x00, 0, 0]),
                None,
            )
            .unwrap(),
            decode_sel_record(
                &make_std_sel16(2, 1_796_240_060, 0x07, 1, 0x6F, [0x01, 0, 0]),
                None,
            )
            .unwrap(),
            decode_sel_record(
                &make_std_sel16(3, 1_796_241_000, 0x08, 1, 0x6F, [0x01, 0, 0]),
                None,
            )
            .unwrap(),
        ];
        let single_evs =
            ipmi_to_fault_events_with_clock_check(None, None, &single_sel, &mut single_clk, None);
        assert!(
            !single_clk.dual_clock_detected,
            "monotonic single-clock BMC must never trigger dual_clock_detected"
        );
        for ev in &single_evs {
            assert_eq!(ev.details["clock_alignment_mode"], "delta_aligned");
            assert_eq!(ev.details["clock_delta_applied"], true);
            assert_eq!(ev.clock_delta_s, Some(18_000));
        }

        // Zero-delta BMC (|delta| < 1800) with historical backward jump stays single-clock.
        let mut zero_delta_clk = calibrate_bmc_clock(1_796_290_000, 1_796_290_000);
        let jump_sel = vec![
            decode_sel_record(
                &make_std_sel16(1, 1_796_260_000, 0x07, 1, 0x6F, [0x00, 0, 0]),
                None,
            )
            .unwrap(),
            decode_sel_record(
                &make_std_sel16(2, 1_796_255_000, 0x07, 1, 0x6F, [0x00, 0, 0]),
                None,
            )
            .unwrap(),
        ];
        let zero_evs =
            ipmi_to_fault_events_with_clock_check(None, None, &jump_sel, &mut zero_delta_clk, None);
        assert!(!zero_delta_clk.dual_clock_detected);
        assert!(zero_evs
            .iter()
            .all(|e| e.details["clock_alignment_mode"] == "delta_aligned"));
    }
}

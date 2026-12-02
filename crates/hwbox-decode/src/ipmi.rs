//! IPMI 2.0 response, 16-byte SEL, and Host-BMC clock calibration decoders (Agent A).

use std::collections::HashSet;

use hwbox_proto::fault::{FaultEvent, Severity, Subsystem};
use hwbox_proto::report::BmcClockInfo;
use serde::{Deserialize, Serialize};

use crate::cursor::{encode_hex, ByteCursor, DecodeError};

/// Minimum BMC Unix timestamp considered valid (~1987-01-05; rejects uninitialized 1970 epoch clocks).
pub const BMC_CLOCK_VALID_MIN_UNIX_S: u32 = 0x2000_0000;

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

            let (code, summary, severity) = decode_standard_sel_meaning(
                sensor_type,
                sensor_num,
                is_deassert,
                reading_type,
                offset,
            );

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
            let effective_mfg = iana_mfg_id.or((rec_mfg != 0).then_some(rec_mfg));
            let _oem_head = cur.read_array::<3>("ipmi.sel_record")?;
            let event_data = cur.read_array::<3>("ipmi.sel_record")?;

            let mfg_label = effective_mfg
                .map(|m| format!("0x{m:06x}"))
                .unwrap_or_else(|| "unknown".to_string());

            Ok(SelRecord {
                record_id,
                record_type,
                timestamp: Some(timestamp),
                sensor_type: 0,
                sensor_num: 0,
                is_deassert: false,
                reading_type: 0,
                event_data,
                iana_mfg_id: effective_mfg,
                code: "IPMI_SEL_OEM_TS".to_string(),
                summary: format!(
                    "OEM timestamped SEL record (type=0x{record_type:02x}, iana={mfg_label})"
                ),
                severity: Severity::Info,
                raw_hex,
            })
        }
        0xE0..=0xFF => {
            let _oem_head = cur.read_array::<10>("ipmi.sel_record")?;
            let event_data = cur.read_array::<3>("ipmi.sel_record")?;
            let mfg_label = iana_mfg_id
                .map(|m| format!("0x{m:06x}"))
                .unwrap_or_else(|| "unknown".to_string());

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
                code: "IPMI_SEL_OEM".to_string(),
                summary: format!(
                    "OEM non-timestamped SEL record (type=0x{record_type:02x}, iana={mfg_label})"
                ),
                severity: Severity::Info,
                raw_hex,
            })
        }
        _ => {
            let _rest = cur.read_array::<10>("ipmi.sel_record")?;
            let event_data = cur.read_array::<3>("ipmi.sel_record")?;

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
        }
    } else {
        BmcClockInfo {
            bmc_present: true,
            bmc_clock_valid: true,
            delta_s: Some(host_now_s.saturating_sub(i64::from(bmc_now_s))),
            host_sample_s: Some(host_now_s),
            bmc_sample_s: Some(i64::from(bmc_now_s)),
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
            ev.timestamp_ns = i64::from(ts).checked_mul(1_000_000_000);
            if clock.bmc_clock_valid && ts >= BMC_CLOCK_VALID_MIN_UNIX_S {
                if let Some(delta) = clock.delta_s {
                    ev.aligned_ts_s = Some(i64::from(ts).saturating_add(delta));
                    ev.clock_delta_s = Some(delta);
                }
            }
        }

        ev.details = serde_json::json!({
            "record_id": rec.record_id,
            "record_type": rec.record_type,
            "sensor_type": rec.sensor_type,
            "sensor_num": rec.sensor_num,
            "is_deassert": rec.is_deassert,
            "reading_type": rec.reading_type,
            "event_data": rec.event_data,
            "iana_mfg_id": rec.iana_mfg_id,
            "raw_timestamp_s": rec.timestamp,
        });
        events.push(ev);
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

        // OEM timestamped (0xC0) & non-timestamped (0xE0)
        let mut oem_ts = [0u8; 16];
        oem_ts[0..2].copy_from_slice(&15u16.to_le_bytes());
        oem_ts[2] = 0xC1;
        oem_ts[3..7].copy_from_slice(&ts.to_le_bytes());
        oem_ts[7..10].copy_from_slice(&[0x34, 0x12, 0x00]);
        let r_oem_ts = decode_sel_record(&oem_ts, Some(0x002A7C)).unwrap();
        assert_eq!(r_oem_ts.timestamp, Some(ts));
        assert_eq!(r_oem_ts.iana_mfg_id, Some(0x002A7C));
        assert_eq!(r_oem_ts.raw_hex.len(), 32);

        let mut oem_nots = [0u8; 16];
        oem_nots[0..2].copy_from_slice(&16u16.to_le_bytes());
        oem_nots[2] = 0xE2;
        let r_oem_nots = decode_sel_record(&oem_nots, Some(0x002A7C)).unwrap();
        assert_eq!(r_oem_nots.timestamp, None);
        assert_eq!(r_oem_nots.iana_mfg_id, Some(0x002A7C));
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
    }
}

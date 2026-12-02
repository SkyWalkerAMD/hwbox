//! ACPI BERT and UEFI CPER section decoders (Agent A).

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};

use crate::cursor::{encode_hex_capped, ByteCursor, DecodeError};
use crate::smbios::SmbiosDimm;

/// Maximum number of Generic Error Data Entries accepted in a single CPER status block.
pub const MAX_CPER_ENTRIES: usize = 64;

/// Maximum section payload bytes retained as `raw_hex` per CPER section.
const MAX_SECTION_RAW_HEX_BYTES: usize = 512;

/// UEFI CPER Section Type GUIDs (uppercase hyphenated mixed-endian format).
pub const GUID_IA32_X64_PROC: &str = "DC3EA0B0-A144-4797-B95B-53FA242B6E1D";
pub const GUID_PLATFORM_MEMORY: &str = "A5BC1114-6F64-4EDE-B863-3E83ED7C83B1";
pub const GUID_PLATFORM_MEMORY2: &str = "61EC04FC-48E6-D813-25C9-8DAA44750B12";
pub const GUID_PCIE_ERROR: &str = "D995E954-BBC1-430F-AD91-B44DCB3C6F35";
pub const GUID_PROCESSOR_GENERIC: &str = "9876CCAD-47B4-4BDB-B65E-16F193C4F3DB";
pub const GUID_FIRMWARE_ERROR: &str = "81212A96-09ED-4996-9471-8D729C8E69ED";

/// Format a 16-byte mixed-endian UEFI GUID (`d1` u32 LE, `d2` u16 LE, `d3` u16 LE, `d4` BE).
pub fn format_uefi_guid(raw: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BertTableHeader {
    pub length: u32,
    pub boot_error_region_length: u32,
    pub boot_error_region_addr: u64,
}

/// Parse an ACPI BERT table header (minimum 48 bytes, `"BERT"` magic, full-table checksum == 0).
pub fn parse_bert_table_header(bytes: &[u8]) -> Result<BertTableHeader, DecodeError> {
    if bytes.len() < 48 {
        return Err(DecodeError::Truncated {
            context: "acpi.bert",
            offset: 0,
            needed: 48,
            remaining: bytes.len(),
        });
    }

    let mut cur = ByteCursor::new(bytes);
    let magic = cur.read_array::<4>("acpi.bert")?;
    if &magic != b"BERT" {
        return Err(DecodeError::InvalidMagic {
            context: "acpi.bert",
            expected: "BERT".to_string(),
            actual: sanitize_control_chars(&String::from_utf8_lossy(&magic)),
        });
    }

    let length = cur.read_u32_le("acpi.bert")?;
    let length_usize = usize::try_from(length).map_err(|_| DecodeError::OutOfBounds {
        context: "acpi.bert",
        offset: 4,
        len: bytes.len(),
    })?;
    if length_usize < 48 {
        return Err(DecodeError::InvalidFormat {
            context: "acpi.bert",
            detail: format!("BERT table length {length} < 48"),
        });
    }
    if length_usize > bytes.len() {
        return Err(DecodeError::Truncated {
            context: "acpi.bert",
            offset: 0,
            needed: length_usize,
            remaining: bytes.len(),
        });
    }

    let checksum = bytes[..length_usize]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    if checksum != 0 {
        return Err(DecodeError::InvalidChecksum {
            context: "acpi.bert",
        });
    }

    cur.seek(36, "acpi.bert")?;
    let boot_error_region_length = cur.read_u32_le("acpi.bert")?;
    let boot_error_region_addr = cur.read_u64_le("acpi.bert")?;

    Ok(BertTableHeader {
        length,
        boot_error_region_length,
        boot_error_region_addr,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ia32X64ErrInfo {
    pub err_struct_type: String,
    pub validation_bits: u64,
    pub check_info: u64,
    pub pcc: bool,
    pub uc: bool,
    pub target_id: Option<u64>,
    pub requestor_id: Option<u64>,
    pub responder_id: Option<u64>,
    pub instruction_ip: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CperSectionDetail {
    Ia32X64Proc {
        validation_bits: u64,
        lapic_id: Option<u64>,
        err_infos: Vec<Ia32X64ErrInfo>,
    },
    PlatformMemory {
        validation_bits: u64,
        error_status: Option<u64>,
        phys_addr: Option<u64>,
        phys_addr_mask: Option<u64>,
        node: Option<u16>,
        card: Option<u16>,
        module: Option<u16>,
        bank: Option<u16>,
        device: Option<u16>,
        row: Option<u16>,
        col: Option<u16>,
        error_type: Option<u8>,
        card_handle: Option<u16>,
        module_handle: Option<u16>,
    },
    PlatformMemory2 {
        validation_bits: u64,
        error_status: Option<u64>,
        phys_addr: Option<u64>,
        phys_addr_mask: Option<u64>,
        node: Option<u16>,
        card: Option<u16>,
        module: Option<u16>,
        error_type: Option<u8>,
        card_handle: Option<u32>,
        module_handle: Option<u32>,
    },
    PcieError {
        validation_bits: u64,
        port_type: Option<u32>,
        vendor_id: Option<u16>,
        device_id: Option<u16>,
        bdf: Option<String>,
        aer_uncor: Option<u32>,
        aer_cor: Option<u32>,
    },
    ProcessorGeneric {
        validation_bits: u64,
        proc_type: Option<u8>,
        proc_isa: Option<u8>,
        error_type: Option<u8>,
        operation: Option<u8>,
        flags: Option<u8>,
        level: Option<u8>,
        cpu_version: Option<u64>,
        proc_id: Option<u64>,
        target_addr: Option<u64>,
        ip: Option<u64>,
    },
    FirmwareError {
        record_type: u8,
        revision: u8,
        record_id: u64,
        record_id_guid: Option<String>,
    },
    Unknown {
        guid: String,
        len: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CperSection {
    pub section_type: String,
    pub error_severity: u32,
    pub revision: u16,
    pub validation_bits: u8,
    pub flags: u8,
    pub error_data_length: u32,
    pub fru_id: Option<String>,
    pub fru_text: String,
    pub timestamp_bcd: Option<[u8; 8]>,
    pub detail: CperSectionDetail,
    pub raw_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CperBlock {
    pub block_status: u32,
    pub ue_valid: bool,
    pub ce_valid: bool,
    pub multi_ue: bool,
    pub multi_ce: bool,
    pub entry_count: u16,
    pub raw_data_offset: u32,
    pub raw_data_length: u32,
    pub data_length: u32,
    pub error_severity: u32,
    pub sections: Vec<CperSection>,
}

fn read_u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let s = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let s = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let s = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn decode_ia32_x64_proc(payload: &[u8]) -> Result<CperSectionDetail, DecodeError> {
    if payload.len() < 64 {
        return Err(DecodeError::Truncated {
            context: "cper.ia32_x64",
            offset: 0,
            needed: 64,
            remaining: payload.len(),
        });
    }

    let mut cur = ByteCursor::new(payload);
    let validation_bits = cur.read_u64_le("cper.ia32_x64")?;
    let raw_lapic = cur.read_u64_le("cper.ia32_x64")?;
    let lapic_id = ((validation_bits & 1) != 0).then_some(raw_lapic);

    let err_info_count = ((validation_bits >> 2) & 0x3F) as usize;
    cur.seek(64, "cper.ia32_x64")?;

    let needed_infos = err_info_count
        .checked_mul(64)
        .and_then(|n| 64usize.checked_add(n))
        .ok_or(DecodeError::OutOfBounds {
            context: "cper.ia32_x64",
            offset: 64,
            len: payload.len(),
        })?;
    if needed_infos > payload.len() {
        return Err(DecodeError::Truncated {
            context: "cper.ia32_x64",
            offset: 64,
            needed: err_info_count * 64,
            remaining: payload.len().saturating_sub(64),
        });
    }

    let mut err_infos = Vec::with_capacity(err_info_count);
    for _ in 0..err_info_count {
        let type_raw = cur.read_array::<16>("cper.ia32_x64.err_info")?;
        let info_val = cur.read_u64_le("cper.ia32_x64.err_info")?;
        let check_info = cur.read_u64_le("cper.ia32_x64.err_info")?;
        let raw_target = cur.read_u64_le("cper.ia32_x64.err_info")?;
        let raw_req = cur.read_u64_le("cper.ia32_x64.err_info")?;
        let raw_resp = cur.read_u64_le("cper.ia32_x64.err_info")?;
        let raw_ip = cur.read_u64_le("cper.ia32_x64.err_info")?;

        let check_valid = (info_val & 0x01) != 0;
        let pcc = check_valid && (((check_info >> 25) & 1) != 0);
        let uc = check_valid && (((check_info >> 24) & 1) != 0);

        err_infos.push(Ia32X64ErrInfo {
            err_struct_type: format_uefi_guid(&type_raw),
            validation_bits: info_val,
            check_info,
            pcc,
            uc,
            target_id: ((info_val & (1 << 1)) != 0).then_some(raw_target),
            requestor_id: ((info_val & (1 << 2)) != 0).then_some(raw_req),
            responder_id: ((info_val & (1 << 3)) != 0).then_some(raw_resp),
            instruction_ip: ((info_val & (1 << 4)) != 0).then_some(raw_ip),
        });
    }

    Ok(CperSectionDetail::Ia32X64Proc {
        validation_bits,
        lapic_id,
        err_infos,
    })
}

fn decode_platform_memory(payload: &[u8]) -> Result<CperSectionDetail, DecodeError> {
    if payload.len() < 73 {
        return Err(DecodeError::Truncated {
            context: "cper.platform_memory",
            offset: 0,
            needed: 73,
            remaining: payload.len(),
        });
    }

    let val = read_u64_at(payload, 0).unwrap_or(0);
    let bit = |b: u32| (val & (1u64 << b)) != 0;

    // UEFI 2.10 Table N.30 / Linux `struct cper_sec_mem_err` (80B):
    // card_handle (u16 LE) @ 76..78 (bit 16), module_handle (u16 LE) @ 78..80 (bit 17).
    let card_handle = if bit(16) && payload.len() >= 78 {
        read_u16_at(payload, 76)
    } else {
        None
    };
    let module_handle = if bit(17) && payload.len() >= 80 {
        read_u16_at(payload, 78)
    } else {
        None
    };

    Ok(CperSectionDetail::PlatformMemory {
        validation_bits: val,
        error_status: bit(0).then(|| read_u64_at(payload, 8)).flatten(),
        phys_addr: bit(1).then(|| read_u64_at(payload, 16)).flatten(),
        phys_addr_mask: bit(2).then(|| read_u64_at(payload, 24)).flatten(),
        node: bit(3).then(|| read_u16_at(payload, 32)).flatten(),
        card: bit(4).then(|| read_u16_at(payload, 34)).flatten(),
        module: bit(5).then(|| read_u16_at(payload, 36)).flatten(),
        bank: bit(6).then(|| read_u16_at(payload, 38)).flatten(),
        device: bit(7).then(|| read_u16_at(payload, 40)).flatten(),
        row: bit(8).then(|| read_u16_at(payload, 42)).flatten(),
        col: bit(9).then(|| read_u16_at(payload, 44)).flatten(),
        error_type: bit(14).then(|| payload.get(72).copied()).flatten(),
        card_handle,
        module_handle,
    })
}

fn decode_platform_memory2(payload: &[u8]) -> Result<CperSectionDetail, DecodeError> {
    if payload.len() < 62 {
        return Err(DecodeError::Truncated {
            context: "cper.platform_memory2",
            offset: 0,
            needed: 62,
            remaining: payload.len(),
        });
    }

    let val = read_u64_at(payload, 0).unwrap_or(0);
    let bit = |b: u32| (val & (1u64 << b)) != 0;

    // UEFI 2.10 Table N.31 / Linux `struct cper_sec_mem_err_2` (96B):
    // requestor/responder/target @ 64..88, card_handle (u32 LE) @ 88..92 (bit 18),
    // module_handle (u32 LE) @ 92..96 (bit 19).
    let card_handle = if bit(18) && payload.len() >= 92 {
        read_u32_at(payload, 88)
    } else {
        None
    };
    let module_handle = if bit(19) && payload.len() >= 96 {
        read_u32_at(payload, 92)
    } else {
        None
    };

    Ok(CperSectionDetail::PlatformMemory2 {
        validation_bits: val,
        error_status: bit(0).then(|| read_u64_at(payload, 8)).flatten(),
        phys_addr: bit(1).then(|| read_u64_at(payload, 16)).flatten(),
        phys_addr_mask: bit(2).then(|| read_u64_at(payload, 24)).flatten(),
        node: bit(3).then(|| read_u16_at(payload, 32)).flatten(),
        card: bit(4).then(|| read_u16_at(payload, 34)).flatten(),
        module: bit(5).then(|| read_u16_at(payload, 36)).flatten(),
        error_type: bit(13).then(|| payload.get(61).copied()).flatten(),
        card_handle,
        module_handle,
    })
}

fn decode_pcie_error(payload: &[u8]) -> Result<CperSectionDetail, DecodeError> {
    if payload.len() < 40 {
        return Err(DecodeError::Truncated {
            context: "cper.pcie",
            offset: 0,
            needed: 40,
            remaining: payload.len(),
        });
    }

    let val = read_u64_at(payload, 0).unwrap_or(0);
    let bit = |b: u32| (val & (1u64 << b)) != 0;

    let port_type = bit(0).then(|| read_u32_at(payload, 8)).flatten();

    let (vendor_id, device_id, bdf) = if bit(3) {
        let vendor = read_u16_at(payload, 24);
        let device = read_u16_at(payload, 26);
        let func = payload.get(31).copied();
        let dev = payload.get(32).copied();
        // UEFI 2.10 Table N.34 / Linux `struct cper_sec_pcie` packed Device ID (24..40):
        // vendor@24..26, device@26..28, class@28..31, func@31, dev@32,
        // segment (u16 LE) @ 33..35, bus @ 35, secondary_bus @ 36.
        let seg = read_u16_at(payload, 33);
        let bus = payload.get(35).copied();
        let bdf = match (seg, bus, dev, func) {
            (Some(s), Some(b), Some(d), Some(f)) => Some(format!("{s:04x}:{b:02x}:{d:02x}.{f:x}")),
            _ => None,
        };
        (vendor, device, bdf)
    } else {
        (None, None, None)
    };

    // UEFI 2.10 Table N.34 / Linux `cper_sec_pcie`: aer_info (96B) starts at 112:
    // aer_uncor_status (u32 LE) @ 116..120, aer_cor_status (u32 LE) @ 128..132.
    let (aer_uncor, aer_cor) = if payload.len() >= 208 && bit(7) {
        (read_u32_at(payload, 116), read_u32_at(payload, 128))
    } else {
        (None, None)
    };

    Ok(CperSectionDetail::PcieError {
        validation_bits: val,
        port_type,
        vendor_id,
        device_id,
        bdf,
        aer_uncor,
        aer_cor,
    })
}

fn decode_processor_generic(payload: &[u8]) -> Result<CperSectionDetail, DecodeError> {
    if payload.len() < 16 {
        return Err(DecodeError::Truncated {
            context: "cper.proc_generic",
            offset: 0,
            needed: 16,
            remaining: payload.len(),
        });
    }

    let val = read_u64_at(payload, 0).unwrap_or(0);
    let bit = |b: u32| (val & (1u64 << b)) != 0;

    Ok(CperSectionDetail::ProcessorGeneric {
        validation_bits: val,
        proc_type: bit(0).then(|| payload.get(8).copied()).flatten(),
        proc_isa: bit(1).then(|| payload.get(9).copied()).flatten(),
        error_type: bit(2).then(|| payload.get(10).copied()).flatten(),
        operation: bit(3).then(|| payload.get(11).copied()).flatten(),
        flags: bit(4).then(|| payload.get(12).copied()).flatten(),
        level: bit(5).then(|| payload.get(13).copied()).flatten(),
        cpu_version: bit(6).then(|| read_u64_at(payload, 16)).flatten(),
        proc_id: bit(8).then(|| read_u64_at(payload, 152)).flatten(),
        target_addr: bit(9).then(|| read_u64_at(payload, 160)).flatten(),
        ip: bit(12).then(|| read_u64_at(payload, 184)).flatten(),
    })
}

fn decode_firmware_error(payload: &[u8]) -> Result<CperSectionDetail, DecodeError> {
    if payload.len() < 16 {
        return Err(DecodeError::Truncated {
            context: "cper.firmware",
            offset: 0,
            needed: 16,
            remaining: payload.len(),
        });
    }

    let record_type = payload[0];
    let revision = payload[1];
    let record_id = read_u64_at(payload, 8).unwrap_or(0);
    let record_id_guid = if revision >= 2 && payload.len() >= 32 {
        let mut guid_raw = [0u8; 16];
        guid_raw.copy_from_slice(&payload[16..32]);
        Some(format_uefi_guid(&guid_raw))
    } else {
        None
    };

    Ok(CperSectionDetail::FirmwareError {
        record_type,
        revision,
        record_id,
        record_id_guid,
    })
}

/// Parse an ACPI Generic Error Status Block (20B header + Generic Error Data Entries).
pub fn parse_cper_status_block(bytes: &[u8]) -> Result<CperBlock, DecodeError> {
    if bytes.len() < 20 {
        return Err(DecodeError::Truncated {
            context: "cper.block",
            offset: 0,
            needed: 20,
            remaining: bytes.len(),
        });
    }

    let mut hdr = ByteCursor::new(bytes);
    let block_status = hdr.read_u32_le("cper.block")?;
    let raw_data_offset = hdr.read_u32_le("cper.block")?;
    let raw_data_length = hdr.read_u32_le("cper.block")?;
    let data_length = hdr.read_u32_le("cper.block")?;
    let error_severity = hdr.read_u32_le("cper.block")?;

    let ue_valid = (block_status & 0x01) != 0;
    let ce_valid = (block_status & 0x02) != 0;
    let multi_ue = (block_status & 0x04) != 0;
    let multi_ce = (block_status & 0x08) != 0;
    let entry_count = ((block_status >> 4) & 0x3FF) as usize;

    if entry_count > MAX_CPER_ENTRIES {
        return Err(DecodeError::LimitExceeded {
            context: "cper.block",
            limit: MAX_CPER_ENTRIES,
        });
    }

    let data_len_usize = usize::try_from(data_length).map_err(|_| DecodeError::OutOfBounds {
        context: "cper.block",
        offset: 20,
        len: bytes.len(),
    })?;
    let data_end = 20usize
        .checked_add(data_len_usize)
        .ok_or(DecodeError::OutOfBounds {
            context: "cper.block",
            offset: 20,
            len: bytes.len(),
        })?;
    if data_end > bytes.len() {
        return Err(DecodeError::Truncated {
            context: "cper.block",
            offset: 20,
            needed: data_len_usize,
            remaining: bytes.len().saturating_sub(20),
        });
    }

    let mut cur = ByteCursor::new(&bytes[20..data_end]);
    let mut sections = Vec::with_capacity(entry_count);

    for _ in 0..entry_count {
        let sec_type_raw = cur.read_array::<16>("cper.entry")?;
        let section_type = format_uefi_guid(&sec_type_raw);
        let sec_severity = cur.read_u32_le("cper.entry")?;
        let revision = cur.read_u16_le("cper.entry")?;
        let validation_bits = cur.read_u8("cper.entry")?;
        let flags = cur.read_u8("cper.entry")?;
        let error_data_length = cur.read_u32_le("cper.entry")?;
        let fru_id_raw = cur.read_array::<16>("cper.entry")?;
        let fru_text_raw = cur.read_array::<20>("cper.entry")?;

        let fru_id = ((validation_bits & 0x01) != 0).then(|| format_uefi_guid(&fru_id_raw));
        let fru_text_slice = match fru_text_raw.iter().position(|&b| b == 0) {
            Some(pos) => &fru_text_raw[..pos],
            None => &fru_text_raw[..],
        };
        let fru_text = sanitize_control_chars(&String::from_utf8_lossy(fru_text_slice))
            .trim_matches(' ')
            .to_string();

        let timestamp_bcd = if revision >= 0x0300 {
            Some(cur.read_array::<8>("cper.entry.v3_ts")?)
        } else {
            None
        };

        let payload_len =
            usize::try_from(error_data_length).map_err(|_| DecodeError::OutOfBounds {
                context: "cper.entry_data",
                offset: cur.pos(),
                len: cur.len(),
            })?;
        let payload = cur.read_bytes(payload_len, "cper.entry_data")?;
        let raw_hex = encode_hex_capped(payload, MAX_SECTION_RAW_HEX_BYTES);

        let detail = match section_type.as_str() {
            GUID_IA32_X64_PROC => decode_ia32_x64_proc(payload)?,
            GUID_PLATFORM_MEMORY => decode_platform_memory(payload)?,
            GUID_PLATFORM_MEMORY2 => decode_platform_memory2(payload)?,
            GUID_PCIE_ERROR => decode_pcie_error(payload)?,
            GUID_PROCESSOR_GENERIC => decode_processor_generic(payload)?,
            GUID_FIRMWARE_ERROR => decode_firmware_error(payload)?,
            _ => CperSectionDetail::Unknown {
                guid: section_type.clone(),
                len: payload.len(),
            },
        };

        sections.push(CperSection {
            section_type,
            error_severity: sec_severity,
            revision,
            validation_bits,
            flags,
            error_data_length,
            fru_id,
            fru_text,
            timestamp_bcd,
            detail,
            raw_hex,
        });
    }

    Ok(CperBlock {
        block_status,
        ue_valid,
        ce_valid,
        multi_ue,
        multi_ce,
        entry_count: entry_count as u16,
        raw_data_offset,
        raw_data_length,
        data_length,
        error_severity,
        sections,
    })
}

fn cper_severity_to_proto(sev: u32) -> Severity {
    match sev {
        0 => Severity::Error,   // Recoverable
        1 => Severity::Fatal,   // Fatal
        2 => Severity::Warning, // Corrected
        3 => Severity::Info,    // None / Informational
        _ => Severity::Error,
    }
}

fn sanitize_source_id(source: &str) -> String {
    let mut out = String::with_capacity(source.len().min(32));
    for ch in source.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "cper".to_string()
    } else {
        out
    }
}

fn is_uncorrectable_mem_error(sec_severity: u32, error_type: Option<u8>) -> bool {
    if sec_severity == 1 {
        return true;
    }
    if matches!(error_type, Some(3 | 5 | 8 | 14)) {
        return true;
    }
    sec_severity == 0 && !matches!(error_type, Some(2 | 4 | 13))
}

fn attach_dimm_correlation(
    module_handle: Option<u16>,
    dimms: &[SmbiosDimm],
    keys: &mut Vec<CorrelationKey>,
) -> Option<SmbiosDimm> {
    let handle = module_handle?;
    keys.push(CorrelationKey::SmbiosHandle(handle));
    let matched = dimms.iter().find(|d| d.handle == handle).cloned();
    if let Some(ref dimm) = matched {
        if !dimm.device_locator.is_empty() {
            keys.push(CorrelationKey::DimmLocator(dimm.device_locator.clone()));
        }
    }
    matched
}

pub fn cper_block_to_fault_events(
    block: &CperBlock,
    source: &str,
    dimms: &[SmbiosDimm],
) -> Vec<FaultEvent> {
    let src_id = sanitize_source_id(source);
    let src_clean = sanitize_control_chars(source);
    let mut events = Vec::with_capacity(block.sections.len());

    for (idx, sec) in block.sections.iter().enumerate() {
        let base_sev = cper_severity_to_proto(sec.error_severity);
        let event_id = format!("cper-{src_id}-{idx}");
        let mut keys: Vec<CorrelationKey> = Vec::new();

        let (code, sev, summary, detail_json) = match &sec.detail {
            CperSectionDetail::Ia32X64Proc {
                lapic_id,
                err_infos,
                ..
            } => {
                let any_fatal = sec.error_severity == 1 || err_infos.iter().any(|e| e.pcc || e.uc);
                let code = if any_fatal {
                    "CPER_IA32_MCA_FATAL"
                } else {
                    "CPER_IA32_MCA_ERR"
                };
                let sev = if any_fatal { Severity::Fatal } else { base_sev };
                let lapic_desc = lapic_id
                    .map(|id| format!("lapic=0x{id:x}"))
                    .unwrap_or_else(|| "lapic=unknown".to_string());
                let summary = format!(
                    "CPER IA32/X64 processor error ({src_clean}, {lapic_desc}, checks={})",
                    err_infos.len()
                );
                (
                    code,
                    sev,
                    summary,
                    serde_json::json!({
                        "source": src_clean,
                        "section_type": sec.section_type,
                        "fru_text": sec.fru_text,
                        "lapic_id": lapic_id,
                        "err_infos": err_infos,
                    }),
                )
            }
            CperSectionDetail::PlatformMemory {
                phys_addr,
                node,
                card,
                module,
                bank,
                device,
                row,
                col,
                error_type,
                card_handle,
                module_handle,
                ..
            } => {
                let is_ue = is_uncorrectable_mem_error(sec.error_severity, *error_type);
                let code = if is_ue { "CPER_MEM_UE" } else { "CPER_MEM_CE" };
                let sev = if is_ue {
                    Severity::Fatal
                } else {
                    Severity::Warning
                };
                let matched_dimm = attach_dimm_correlation(*module_handle, dimms, &mut keys);
                let loc = matched_dimm
                    .as_ref()
                    .map(|d| d.device_locator.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| (!sec.fru_text.is_empty()).then_some(sec.fru_text.as_str()))
                    .unwrap_or("unknown");
                let summary = format!(
                    "CPER platform memory {} ({src_clean}, dimm={loc}, addr={})",
                    if is_ue { "UE" } else { "CE" },
                    phys_addr
                        .map(|a| format!("0x{a:x}"))
                        .unwrap_or_else(|| "n/a".to_string())
                );
                (
                    code,
                    sev,
                    summary,
                    serde_json::json!({
                        "source": src_clean,
                        "section_type": sec.section_type,
                        "fru_text": sec.fru_text,
                        "phys_addr": phys_addr,
                        "node": node,
                        "card": card,
                        "module": module,
                        "bank": bank,
                        "device": device,
                        "row": row,
                        "col": col,
                        "error_type": error_type,
                        "card_handle": card_handle,
                        "module_handle": module_handle,
                        "smbios_dimm": matched_dimm,
                    }),
                )
            }
            CperSectionDetail::PlatformMemory2 {
                phys_addr,
                node,
                card,
                module,
                error_type,
                card_handle,
                module_handle,
                ..
            } => {
                let is_ue = is_uncorrectable_mem_error(sec.error_severity, *error_type);
                let code = if is_ue { "CPER_MEM_UE" } else { "CPER_MEM_CE" };
                let sev = if is_ue {
                    Severity::Fatal
                } else {
                    Severity::Warning
                };
                let smbios_handle_u16 = module_handle.and_then(|h| u16::try_from(h).ok());
                let matched_dimm = attach_dimm_correlation(smbios_handle_u16, dimms, &mut keys);
                let loc = matched_dimm
                    .as_ref()
                    .map(|d| d.device_locator.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| (!sec.fru_text.is_empty()).then_some(sec.fru_text.as_str()))
                    .unwrap_or("unknown");
                let summary = format!(
                    "CPER platform memory2 {} ({src_clean}, dimm={loc}, addr={})",
                    if is_ue { "UE" } else { "CE" },
                    phys_addr
                        .map(|a| format!("0x{a:x}"))
                        .unwrap_or_else(|| "n/a".to_string())
                );
                (
                    code,
                    sev,
                    summary,
                    serde_json::json!({
                        "source": src_clean,
                        "section_type": sec.section_type,
                        "fru_text": sec.fru_text,
                        "phys_addr": phys_addr,
                        "node": node,
                        "card": card,
                        "module": module,
                        "error_type": error_type,
                        "card_handle": card_handle,
                        "module_handle": module_handle,
                        "smbios_dimm": matched_dimm,
                    }),
                )
            }
            CperSectionDetail::PcieError {
                port_type,
                vendor_id,
                device_id,
                bdf,
                aer_uncor,
                aer_cor,
                ..
            } => {
                if let Some(ref bdf_str) = bdf {
                    keys.push(CorrelationKey::PcieBdf(bdf_str.clone()));
                }
                let is_fatal = sec.error_severity == 1;
                let code = if is_fatal {
                    "CPER_PCIE_FATAL"
                } else {
                    "CPER_PCIE_ERR"
                };
                let sev = if is_fatal {
                    Severity::Fatal
                } else if aer_uncor.unwrap_or(0) != 0 && base_sev < Severity::Error {
                    Severity::Error
                } else {
                    base_sev
                };
                let bdf_desc = bdf.as_deref().unwrap_or("unknown-bdf");
                let summary = format!("CPER PCIe error ({src_clean}, bdf={bdf_desc})");
                (
                    code,
                    sev,
                    summary,
                    serde_json::json!({
                        "source": src_clean,
                        "section_type": sec.section_type,
                        "fru_text": sec.fru_text,
                        "port_type": port_type,
                        "vendor_id": vendor_id,
                        "device_id": device_id,
                        "bdf": bdf,
                        "aer_uncor": aer_uncor,
                        "aer_cor": aer_cor,
                    }),
                )
            }
            CperSectionDetail::ProcessorGeneric {
                proc_type,
                error_type,
                proc_id,
                ..
            } => {
                let summary = format!("CPER generic processor error ({src_clean})");
                (
                    "CPER_PROC_GENERIC",
                    base_sev,
                    summary,
                    serde_json::json!({
                        "source": src_clean,
                        "section_type": sec.section_type,
                        "fru_text": sec.fru_text,
                        "proc_type": proc_type,
                        "error_type": error_type,
                        "proc_id": proc_id,
                    }),
                )
            }
            CperSectionDetail::FirmwareError {
                record_type,
                revision,
                record_id,
                record_id_guid,
            } => {
                let summary = format!(
                    "CPER firmware error record ({src_clean}, type={record_type}, rev={revision})"
                );
                (
                    "CPER_FIRMWARE_ERR",
                    base_sev,
                    summary,
                    serde_json::json!({
                        "source": src_clean,
                        "section_type": sec.section_type,
                        "fru_text": sec.fru_text,
                        "record_type": record_type,
                        "revision": revision,
                        "record_id": record_id,
                        "record_id_guid": record_id_guid,
                    }),
                )
            }
            CperSectionDetail::Unknown { guid, len } => {
                let summary = format!("CPER unknown section ({src_clean}, guid={guid})");
                (
                    "CPER_UNKNOWN",
                    base_sev,
                    summary,
                    serde_json::json!({
                        "source": src_clean,
                        "section_type": guid,
                        "fru_text": sec.fru_text,
                        "payload_len": len,
                    }),
                )
            }
        };

        let mut ev = FaultEvent::new(event_id, Subsystem::AcpiCper, sev, code, summary);
        ev.correlation_keys = keys;
        ev.details = detail_json;
        ev.raw_hex = Some(sec.raw_hex.clone());
        events.push(ev);
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guid_bytes_from_str(guid: &str) -> [u8; 16] {
        let parts: Vec<&str> = guid.split('-').collect();
        assert_eq!(parts.len(), 5);
        let d1 = u32::from_str_radix(parts[0], 16).unwrap();
        let d2 = u16::from_str_radix(parts[1], 16).unwrap();
        let d3 = u16::from_str_radix(parts[2], 16).unwrap();
        let d4_hi = u16::from_str_radix(parts[3], 16).unwrap();
        let d4_lo = u64::from_str_radix(parts[4], 16).unwrap();

        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&d1.to_le_bytes());
        out[4..6].copy_from_slice(&d2.to_le_bytes());
        out[6..8].copy_from_slice(&d3.to_le_bytes());
        out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
        let lo_be = d4_lo.to_be_bytes();
        out[10..16].copy_from_slice(&lo_be[2..8]);
        out
    }

    fn build_gede(
        guid: &str,
        severity: u32,
        revision: u16,
        fru_text: &str,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&guid_bytes_from_str(guid));
        out.extend_from_slice(&severity.to_le_bytes());
        out.extend_from_slice(&revision.to_le_bytes());
        out.push(0x02); // FRU text valid
        out.push(0x01); // primary flag
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&[0u8; 16]); // fru_id
        let mut fru = [0u8; 20];
        let fb = fru_text.as_bytes();
        fru[..fb.len().min(20)].copy_from_slice(&fb[..fb.len().min(20)]);
        out.extend_from_slice(&fru);
        if revision >= 0x0300 {
            out.extend_from_slice(&[0x10, 0x30, 0x16, 0x01, 0x02, 0x12, 0x26, 0x20]);
        }
        out.extend_from_slice(payload);
        out
    }

    fn wrap_status_block(block_status: u32, block_sev: u32, entries_data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + entries_data.len());
        out.extend_from_slice(&block_status.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // raw_data_offset
        out.extend_from_slice(&0u32.to_le_bytes()); // raw_data_length
        out.extend_from_slice(&(entries_data.len() as u32).to_le_bytes());
        out.extend_from_slice(&block_sev.to_le_bytes());
        out.extend_from_slice(entries_data);
        out
    }

    #[test]
    fn uefi_guid_mixed_endian_formatting_all_six() {
        for g in [
            GUID_IA32_X64_PROC,
            GUID_PLATFORM_MEMORY,
            GUID_PLATFORM_MEMORY2,
            GUID_PCIE_ERROR,
            GUID_PROCESSOR_GENERIC,
            GUID_FIRMWARE_ERROR,
        ] {
            let raw = guid_bytes_from_str(g);
            assert_eq!(format_uefi_guid(&raw), g);
        }
    }

    #[test]
    fn parse_bert_table_header_valid_and_invalid() {
        let mut bert = vec![0u8; 48];
        bert[0..4].copy_from_slice(b"BERT");
        bert[4..8].copy_from_slice(&48u32.to_le_bytes());
        bert[36..40].copy_from_slice(&4096u32.to_le_bytes());
        bert[40..48].copy_from_slice(&0x0000_0000_7FED_0000u64.to_le_bytes());
        let sum = bert.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        bert[9] = 0u8.wrapping_sub(sum);

        let hdr = parse_bert_table_header(&bert).unwrap();
        assert_eq!(hdr.length, 48);
        assert_eq!(hdr.boot_error_region_length, 4096);
        assert_eq!(hdr.boot_error_region_addr, 0x7FED_0000);

        // Corrupt checksum
        let mut bad_csum = bert.clone();
        bad_csum[9] = bad_csum[9].wrapping_add(1);
        assert_eq!(
            parse_bert_table_header(&bad_csum),
            Err(DecodeError::InvalidChecksum {
                context: "acpi.bert"
            })
        );

        // Bad magic
        let mut bad_magic = bert.clone();
        bad_magic[0..4].copy_from_slice(b"HEST");
        assert!(matches!(
            parse_bert_table_header(&bad_magic),
            Err(DecodeError::InvalidMagic { .. })
        ));

        // Truncated
        assert!(matches!(
            parse_bert_table_header(&bert[..20]),
            Err(DecodeError::Truncated { .. })
        ));
    }

    #[test]
    fn parse_all_six_cper_sections_and_correlate_events() {
        // 1. IA32/X64 Processor with 1 error info entry (pcc=1, uc=1)
        let mut ia32 = vec![0u8; 128];
        let ia32_val = 0x01u64 | (1u64 << 2); // lapic valid + 1 err_info
        ia32[0..8].copy_from_slice(&ia32_val.to_le_bytes());
        ia32[8..16].copy_from_slice(&0x24u64.to_le_bytes());
        let cache_check_guid = guid_bytes_from_str("A55701F5-E3EF-43DE-AC72-249B573FAD2C");
        ia32[64..80].copy_from_slice(&cache_check_guid);
        ia32[80..88].copy_from_slice(&0x01u64.to_le_bytes()); // check_info valid
        let check_info = (1u64 << 25) | (1u64 << 24);
        ia32[88..96].copy_from_slice(&check_info.to_le_bytes());

        // 2. Platform Memory (UEFI 2.10 Table N.30: 80 bytes, card_handle@76..78 bit 16,
        //    module_handle@78..80 bit 17)
        let mut mem1 = vec![0u8; 80];
        let mem1_val = (1u64 << 1) | (1u64 << 3) | (1u64 << 14) | (1u64 << 16) | (1u64 << 17);
        mem1[0..8].copy_from_slice(&mem1_val.to_le_bytes());
        mem1[16..24].copy_from_slice(&0x0000_0008_1234_5000u64.to_le_bytes());
        mem1[32..34].copy_from_slice(&1u16.to_le_bytes()); // node 1
        mem1[72] = 3; // Multi-bit ECC (UE)
        mem1[76..78].copy_from_slice(&0x0010u16.to_le_bytes()); // SMBIOS Type 16 card_handle
        mem1[78..80].copy_from_slice(&0x001Au16.to_le_bytes()); // SMBIOS Type 17 module_handle

        // 3. Platform Memory 2 (UEFI 2.10 Table N.31: 96 bytes, card_handle@88..92 bit 18,
        //    module_handle@92..96 u32 bit 19; decoy bytes at 66..68 must be ignored)
        let mut mem2 = vec![0u8; 96];
        let mem2_val = (1u64 << 1) | (1u64 << 13) | (1u64 << 18) | (1u64 << 19);
        mem2[0..8].copy_from_slice(&mem2_val.to_le_bytes());
        mem2[16..24].copy_from_slice(&0x0000_0004_0000_1000u64.to_le_bytes());
        mem2[61] = 2; // Single-bit ECC (CE)
        mem2[66..68].copy_from_slice(&0xBEEFu16.to_le_bytes()); // decoy (responder_id region)
        mem2[88..92].copy_from_slice(&0x0000_0020u32.to_le_bytes()); // card_handle
        mem2[92..96].copy_from_slice(&0x0000_001Au32.to_le_bytes()); // module_handle

        // 4. PCIe Error (UEFI 2.10 Table N.34 packed Device ID: 208 bytes,
        //    seg@33..35 = 0x0000, bus@35 = 0x3B, secondary_bus@36 = 0xFF decoy,
        //    aer_uncor_status@116..120, aer_cor_status@128..132)
        let mut pcie = vec![0u8; 208];
        let pcie_val = (1u64 << 0) | (1u64 << 3) | (1u64 << 7);
        pcie[0..8].copy_from_slice(&pcie_val.to_le_bytes());
        pcie[8..12].copy_from_slice(&4u32.to_le_bytes()); // Root Port
        pcie[24..26].copy_from_slice(&0x8086u16.to_le_bytes());
        pcie[26..28].copy_from_slice(&0x0B00u16.to_le_bytes());
        pcie[31] = 1; // fn
        pcie[32] = 0; // dev
        pcie[33..35].copy_from_slice(&0x0000u16.to_le_bytes()); // seg (packed)
        pcie[35] = 0x3B; // bus (packed)
        pcie[36] = 0xFF; // secondary_bus decoy (must NOT be used as bus)
        pcie[116..120].copy_from_slice(&0x0000_4000u32.to_le_bytes()); // aer_uncor_status
        pcie[128..132].copy_from_slice(&0x0000_0040u32.to_le_bytes()); // aer_cor_status

        // 5. Processor Generic (192 bytes)
        let mut proc_gen = vec![0u8; 192];
        proc_gen[0..8].copy_from_slice(&(0x05u64 | (1u64 << 8)).to_le_bytes());
        proc_gen[8] = 0; // IA32/X64
        proc_gen[10] = 1; // Cache error
        proc_gen[152..160].copy_from_slice(&0x04u64.to_le_bytes());

        // 6. Firmware Error Record (32 bytes, rev 2)
        let mut fw = vec![0u8; 32];
        fw[0] = 2; // Type 2
        fw[1] = 2; // rev 2
        fw[8..16].copy_from_slice(&0xCAFE_BABEu64.to_le_bytes());
        fw[16..32].copy_from_slice(&guid_bytes_from_str(GUID_FIRMWARE_ERROR));

        let mut entries = Vec::new();
        entries.extend_from_slice(&build_gede(
            GUID_IA32_X64_PROC,
            1,
            0x0300,
            "CPU0\x07",
            &ia32,
        ));
        entries.extend_from_slice(&build_gede(
            GUID_PLATFORM_MEMORY,
            1,
            0x0200,
            "DIMM_A1",
            &mem1,
        ));
        entries.extend_from_slice(&build_gede(
            GUID_PLATFORM_MEMORY2,
            2,
            0x0300,
            "DIMM_A1",
            &mem2,
        ));
        entries.extend_from_slice(&build_gede(GUID_PCIE_ERROR, 1, 0x0300, "SLOT1", &pcie));
        entries.extend_from_slice(&build_gede(
            GUID_PROCESSOR_GENERIC,
            0,
            0x0200,
            "CPU0",
            &proc_gen,
        ));
        entries.extend_from_slice(&build_gede(GUID_FIRMWARE_ERROR, 0, 0x0300, "BIOS", &fw));

        let block_status = 0x01u32 | 0x02u32 | (6u32 << 4);
        let raw_block = wrap_status_block(block_status, 1, &entries);

        let block = parse_cper_status_block(&raw_block).unwrap();
        assert!(block.ue_valid);
        assert!(block.ce_valid);
        assert_eq!(block.entry_count, 6);
        assert_eq!(block.sections.len(), 6);
        assert_eq!(block.sections[0].fru_text, "CPU0\u{FFFD}");
        assert!(block.sections[0].timestamp_bcd.is_some());
        assert!(block.sections[1].timestamp_bcd.is_none());

        let dimms = vec![SmbiosDimm {
            handle: 0x001A,
            size_mb: 65536,
            device_locator: "DIMM_A1".to_string(),
            bank_locator: "NODE 0".to_string(),
            speed_mts: Some(4800),
            configured_speed_mts: Some(4800),
            manufacturer: "SimVendor".to_string(),
            serial: "SN-SIM-0001".to_string(),
            part_number: "PN-SIM-64G".to_string(),
        }];

        let evs = cper_block_to_fault_events(&block, "bert", &dimms);
        assert_eq!(evs.len(), 6);
        assert_eq!(evs[0].code, "CPER_IA32_MCA_FATAL");
        assert_eq!(evs[0].severity, Severity::Fatal);

        assert_eq!(evs[1].code, "CPER_MEM_UE");
        assert_eq!(evs[1].severity, Severity::Fatal);
        assert_eq!(evs[1].details["card_handle"], 0x0010);
        assert_eq!(evs[1].details["module_handle"], 0x001A);
        assert!(evs[1]
            .correlation_keys
            .contains(&CorrelationKey::SmbiosHandle(0x001A)));
        assert!(evs[1]
            .correlation_keys
            .contains(&CorrelationKey::DimmLocator("DIMM_A1".to_string())));

        assert_eq!(evs[2].code, "CPER_MEM_CE");
        assert_eq!(evs[2].severity, Severity::Warning);
        assert_eq!(evs[2].details["card_handle"], 0x0020);
        assert_eq!(evs[2].details["module_handle"], 0x001A);
        assert!(evs[2]
            .correlation_keys
            .contains(&CorrelationKey::SmbiosHandle(0x001A)));

        assert_eq!(evs[3].code, "CPER_PCIE_FATAL");
        assert_eq!(evs[3].severity, Severity::Fatal);
        assert_eq!(evs[3].details["aer_uncor"], 0x0000_4000);
        assert_eq!(evs[3].details["aer_cor"], 0x0000_0040);
        assert!(evs[3]
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:3b:00.1".to_string())));

        assert_eq!(evs[4].code, "CPER_PROC_GENERIC");
        assert_eq!(evs[5].code, "CPER_FIRMWARE_ERR");

        // Boundary check: 78-byte Platform Memory yields card_handle but NOT module_handle (needs >= 80)
        let mem1_78 = &mem1[..78];
        let b78 = wrap_status_block(
            1u32 << 4,
            1,
            &build_gede(GUID_PLATFORM_MEMORY, 1, 0x0200, "DIMM_A1", mem1_78),
        );
        let p78 = parse_cper_status_block(&b78).unwrap();
        assert!(matches!(
            p78.sections[0].detail,
            CperSectionDetail::PlatformMemory {
                card_handle: Some(0x0010),
                module_handle: None,
                ..
            }
        ));

        // Boundary check: 92-byte Platform Memory 2 yields card_handle but NOT module_handle (needs >= 96)
        let mem2_92 = &mem2[..92];
        let b92 = wrap_status_block(
            1u32 << 4,
            2,
            &build_gede(GUID_PLATFORM_MEMORY2, 2, 0x0300, "DIMM_A1", mem2_92),
        );
        let p92 = parse_cper_status_block(&b92).unwrap();
        assert!(matches!(
            p92.sections[0].detail,
            CperSectionDetail::PlatformMemory2 {
                card_handle: Some(0x0020),
                module_handle: None,
                ..
            }
        ));
    }

    #[test]
    fn rejects_excessive_entry_count_and_out_of_bounds_data_length() {
        // 65 entries exceeds MAX_CPER_ENTRIES (64)
        let too_many = wrap_status_block(65u32 << 4, 1, &[]);
        assert_eq!(
            parse_cper_status_block(&too_many),
            Err(DecodeError::LimitExceeded {
                context: "cper.block",
                limit: MAX_CPER_ENTRIES,
            })
        );

        // data_length exceeds buffer length (checked_add / bounds check)
        let mut oob = vec![0u8; 20];
        oob[0..4].copy_from_slice(&(1u32 << 4).to_le_bytes());
        oob[12..16].copy_from_slice(&1024u32.to_le_bytes());
        assert_eq!(
            parse_cper_status_block(&oob),
            Err(DecodeError::Truncated {
                context: "cper.block",
                offset: 20,
                needed: 1024,
                remaining: 0,
            })
        );

        // entry_count = 0 with data_length exceeding buffer length must still fail at cper.block
        // (prevents silent clamping of data_end).
        let mut oob_zero_entries = vec![0u8; 20];
        oob_zero_entries[0..4].copy_from_slice(&0u32.to_le_bytes());
        oob_zero_entries[12..16].copy_from_slice(&1024u32.to_le_bytes());
        assert_eq!(
            parse_cper_status_block(&oob_zero_entries),
            Err(DecodeError::Truncated {
                context: "cper.block",
                offset: 20,
                needed: 1024,
                remaining: 0,
            })
        );

        // u32::MAX data_length must not overflow on 32-bit or panic on 64-bit
        let mut max_len = vec![0u8; 20];
        max_len[0..4].copy_from_slice(&(1u32 << 4).to_le_bytes());
        max_len[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            parse_cper_status_block(&max_len),
            Err(DecodeError::Truncated {
                context: "cper.block",
                ..
            } | DecodeError::OutOfBounds {
                context: "cper.block",
                ..
            })
        ));
    }

    #[test]
    fn unknown_guid_nonfatal_pcie_and_truncated_section_payloads() {
        let unknown_guid = "11223344-5566-7788-99AA-BBCCDDEEFF00";
        let mut pcie = vec![0u8; 208];
        pcie[0..8].copy_from_slice(&((1u64 << 3) | (1u64 << 7)).to_le_bytes());
        pcie[31] = 0;
        pcie[32] = 2;
        pcie[33..35].copy_from_slice(&0x0001u16.to_le_bytes()); // seg (packed)
        pcie[35] = 0x80; // bus (packed)
        pcie[36] = 0xEE; // secondary_bus decoy
        pcie[116..120].copy_from_slice(&0x0000_0010u32.to_le_bytes()); // aer_uncor_status

        let mut entries = Vec::new();
        entries.extend_from_slice(&build_gede(unknown_guid, 3, 0x0200, "OEM", &[0xDE, 0xAD]));
        entries.extend_from_slice(&build_gede(GUID_PCIE_ERROR, 2, 0x0200, "SLOT2", &pcie));
        let raw = wrap_status_block(2u32 << 4, 2, &entries);

        let block = parse_cper_status_block(&raw).unwrap();
        assert_eq!(block.sections.len(), 2);
        assert_eq!(block.sections[0].raw_hex, "dead");
        assert!(matches!(
            block.sections[0].detail,
            CperSectionDetail::Unknown { len: 2, .. }
        ));

        let evs = cper_block_to_fault_events(&block, "ghes", &[]);
        assert_eq!(evs[0].code, "CPER_UNKNOWN");
        assert_eq!(evs[0].severity, Severity::Info);
        assert_eq!(evs[1].code, "CPER_PCIE_ERR");
        assert_eq!(evs[1].severity, Severity::Error);
        assert!(evs[1]
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0001:80:02.0".to_string())));

        // Truncated IA32/X64 section with err_info_count=2 but only 64 bytes
        let mut bad_ia32 = vec![0u8; 64];
        bad_ia32[0..8].copy_from_slice(&(2u64 << 2).to_le_bytes());
        let bad_entry = build_gede(GUID_IA32_X64_PROC, 1, 0x0200, "CPU0", &bad_ia32);
        let bad_block = wrap_status_block(1u32 << 4, 1, &bad_entry);
        assert!(matches!(
            parse_cper_status_block(&bad_block),
            Err(DecodeError::Truncated { .. })
        ));

        // Truncated Memory / Memory2 / PCIe / ProcGeneric / Firmware sections
        for guid in [
            GUID_PLATFORM_MEMORY,
            GUID_PLATFORM_MEMORY2,
            GUID_PCIE_ERROR,
            GUID_PROCESSOR_GENERIC,
            GUID_FIRMWARE_ERROR,
        ] {
            let e = build_gede(guid, 1, 0x0200, "SHORT", &[0u8; 8]);
            let b = wrap_status_block(1u32 << 4, 1, &e);
            assert!(matches!(
                parse_cper_status_block(&b),
                Err(DecodeError::Truncated { .. })
            ));
        }
    }
}

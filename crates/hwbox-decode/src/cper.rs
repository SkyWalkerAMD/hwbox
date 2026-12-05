//! ACPI BERT and UEFI 2.10 CPER section decoders (Agent A).

use hwbox_proto::api::sanitize_control_chars;
use hwbox_proto::fault::{CorrelationKey, FaultEvent, Severity, Subsystem};
use serde::{Deserialize, Serialize};

use crate::cursor::{encode_hex_capped, ByteCursor, DecodeError};
use crate::smbios::SmbiosDimm;

/// Maximum number of Generic Error Data Entries accepted in a single CPER status block.
pub const MAX_CPER_ENTRIES: usize = 64;

/// Maximum number of IA32/X64 Processor Error Information structures (6-bit count).
pub const MAX_IA32_X64_ERR_INFO: usize = 63;

/// Maximum number of IA32/X64 Processor Context Information structures (6-bit count).
pub const MAX_IA32_X64_CTX_INFO: usize = 63;

/// Maximum section payload bytes retained as `raw_hex` per CPER section.
const MAX_SECTION_RAW_HEX_BYTES: usize = 512;

/// UEFI 2.10 CPER Section Type GUIDs (uppercase hyphenated mixed-endian format).
pub const GUID_IA32_X64_PROC: &str = "DC3EA0B0-A144-4797-B95B-53FA242B6E1D";
pub const GUID_PLATFORM_MEMORY: &str = "A5BC1114-6F64-4EDE-B863-3E83ED7C83B1";
pub const GUID_PLATFORM_MEMORY2: &str = "61EC04FC-48E6-D813-25C9-8DAA44750B12";
pub const GUID_PLATFORM_MEMORY2_ALT: &str = "61EC04FC-48E6-4D13-8924-93DFD1C42075";
pub const GUID_PCIE_ERROR: &str = "D995E954-BBC1-430F-AD91-B44DCB3C6F35";
pub const GUID_PROCESSOR_GENERIC: &str = "9876CCAD-47B4-4BDB-B65E-16F193C4F3DB";
pub const GUID_FIRMWARE_ERROR: &str = "81212A96-09ED-4996-9471-8D729C8E69ED";

/// UEFI 2.10 IA32/X64 Processor Error Structure Type GUIDs.
pub const GUID_IA32_X64_CACHE_CHECK: &str = "A55701F5-E3EF-43DE-AC72-249B573FAD2C";
pub const GUID_IA32_X64_TLB_CHECK: &str = "FC06B535-5E1F-4562-9F25-0A3B9ADB63C3";
pub const GUID_IA32_X64_BUS_CHECK: &str = "1CF3F8B3-C5B1-49A2-AA59-5EEF92FFA63C";
pub const GUID_IA32_X64_MS_CHECK: &str = "48AB7F57-DC34-4F6C-A7D3-B0B5B0A74314";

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
    let table_slice = bytes.get(..length_usize).ok_or(DecodeError::Truncated {
        context: "acpi.bert",
        offset: 0,
        needed: length_usize,
        remaining: bytes.len(),
    })?;

    let checksum = table_slice.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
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

/// Decoded x86 CPUID.01H EAX processor signature (extended family/model aware).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuSignatureInfo {
    pub raw_eax: u32,
    pub family: u16,
    pub model: u16,
    pub stepping: u8,
}

/// Decode an x86 CPUID.01H EAX signature into `(family, model, stepping)`.
pub fn decode_cpu_signature(raw_eax: u32) -> CpuSignatureInfo {
    let stepping = (raw_eax & 0x0F) as u8;
    let base_model = ((raw_eax >> 4) & 0x0F) as u16;
    let base_family = ((raw_eax >> 8) & 0x0F) as u16;
    let ext_model = ((raw_eax >> 16) & 0x0F) as u16;
    let ext_family = ((raw_eax >> 20) & 0xFF) as u16;

    let family = if base_family == 0x0F {
        base_family.saturating_add(ext_family)
    } else {
        base_family
    };
    let model = if base_family == 0x06 || base_family == 0x0F {
        (ext_model << 4) | base_model
    } else {
        base_model
    };

    CpuSignatureInfo {
        raw_eax,
        family,
        model,
        stepping,
    }
}

/// Classification of an IA32/X64 Processor Error Information structure GUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ia32X64CheckType {
    Cache,
    Tlb,
    Bus,
    Ms,
    Unknown,
}

impl Ia32X64CheckType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cache => "Cache",
            Self::Tlb => "TLB",
            Self::Bus => "Bus",
            Self::Ms => "MS",
            Self::Unknown => "Unknown",
        }
    }
}

/// Decoded 64-byte UEFI 2.10 IA32/X64 Processor Error Information entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ia32X64ErrInfo {
    pub err_struct_type: String,
    pub check_type: Ia32X64CheckType,
    pub validation_bits: u64,
    pub check_info: u64,
    pub transaction_type: Option<String>,
    pub operation: Option<String>,
    pub cache_level: Option<u8>,
    pub ms_error_type: Option<String>,
    pub participation_type: Option<String>,
    pub address_space: Option<String>,
    pub pcc: bool,
    pub uc: bool,
    pub precise_ip: bool,
    pub restartable_ip: bool,
    pub overflow: bool,
    pub timeout: bool,
    pub target_id: Option<u64>,
    pub requestor_id: Option<u64>,
    pub responder_id: Option<u64>,
    pub instruction_ip: Option<u64>,
}

/// Decoded UEFI 2.10 IA32/X64 Processor Context Information structure header + bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ia32X64CtxInfo {
    pub register_context_type: u16,
    pub context_type_name: String,
    pub register_array_size: u16,
    pub msr_address: u32,
    pub mm_register_address: u64,
    pub register_entry_count: usize,
}

/// Map UEFI 2.10 IA32/X64 Processor Context `register_context_type` to a canonical name.
pub fn decode_ia32_x64_context_type(raw: u16) -> &'static str {
    match raw {
        0x0000 => "Unclassified",
        0x0001 => "MsrRegisters",
        0x0002 => "Ia32ExecutionContext",
        0x0003 => "X64ExecutionContext",
        0x0004 => "FxSaveContext",
        0x0005 => "Ia32DebugRegisters",
        0x0006 => "X64DebugRegisters",
        0x0007 => "MemoryMappedRegisters",
        _ => "Unknown",
    }
}

/// Decode all 16 UEFI 2.10 Memory Error Type values (`0..=15`).
pub fn decode_memory_error_type(raw: u8) -> &'static str {
    match raw {
        0 => "Unknown",
        1 => "NoError",
        2 => "SingleBitEcc",
        3 => "MultiBitEcc",
        4 => "SingleSymbolChipKill",
        5 => "MultiSymbolChipKill",
        6 => "MasterAbort",
        7 => "TargetAbort",
        8 => "ParityError",
        9 => "WatchdogTimeout",
        10 => "InvalidAddress",
        11 => "MirrorBroken",
        12 => "MemorySparing",
        13 => "ScrubCorrected",
        14 => "ScrubUncorrected",
        15 => "PhysicalMemoryMapOut",
        _ => "Unknown",
    }
}

/// Cross-correlate a CPER `module_handle` (SMBIOS Type 17 handle) against parsed SMBIOS DIMMs.
pub fn correlate_cper_dimm(module_handle: Option<u16>, dimms: &[SmbiosDimm]) -> Option<SmbiosDimm> {
    let handle = module_handle?;
    dimms.iter().find(|d| d.handle == handle).cloned()
}

/// Decode UEFI 2.10 PCIe Error Section `port_type` (`u32`) to a canonical name.
pub fn decode_pcie_port_type(raw: u32) -> &'static str {
    match raw {
        0 => "Endpoint",
        1 => "LegacyEndpoint",
        4 => "RootPort",
        5 => "UpstreamSwitch",
        6 => "DownstreamSwitch",
        7 => "PCIeToPCI",
        8 => "PCIToPCIe",
        9 => "RCiEP",
        10 => "RCEC",
        _ => "Unknown",
    }
}

/// Decode standard PCIe AER Uncorrectable Error Status bitmask (`+0x04`) into flag names.
pub fn decode_aer_uncor_flags(mask: u32) -> Vec<&'static str> {
    const BITS: &[(u32, &str)] = &[
        (4, "DataLinkProtocolError"),
        (5, "SurpriseDown"),
        (12, "PoisonedTLP"),
        (13, "FlowControlProtocolError"),
        (14, "CompletionTimeout"),
        (15, "CompleterAbort"),
        (16, "UnexpectedCompletion"),
        (17, "ReceiverOverflow"),
        (18, "MalformedTLP"),
        (19, "ECRCError"),
        (20, "UnsupportedRequest"),
        (21, "ACSViolation"),
        (22, "UncorrectableInternalError"),
        (23, "MCBlockedTLP"),
        (24, "AtomicOpEgressBlocked"),
        (25, "TLPPrefixBlocked"),
        (26, "PoisonedTLPEgressBlocked"),
    ];
    let mut out = Vec::new();
    for &(bit, name) in BITS {
        if (mask & (1u32 << bit)) != 0 {
            out.push(name);
        }
    }
    out
}

/// Decode standard PCIe AER Correctable Error Status bitmask (`+0x10`) into flag names.
pub fn decode_aer_cor_flags(mask: u32) -> Vec<&'static str> {
    const BITS: &[(u32, &str)] = &[
        (0, "ReceiverError"),
        (6, "BadTLP"),
        (7, "BadDLLP"),
        (8, "ReplayNumRollover"),
        (12, "ReplayTimerTimeout"),
        (13, "AdvisoryNonFatal"),
        (14, "CorrectedInternalError"),
        (15, "HeaderLogOverflow"),
    ];
    let mut out = Vec::new();
    for &(bit, name) in BITS {
        if (mask & (1u32 << bit)) != 0 {
            out.push(name);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CperSectionDetail {
    Ia32X64Proc {
        validation_bits: u64,
        lapic_id: Option<u64>,
        cpu_signature: Option<CpuSignatureInfo>,
        err_infos: Vec<Ia32X64ErrInfo>,
        ctx_infos: Vec<Ia32X64CtxInfo>,
        truncated: bool,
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
        row_extended: Option<u32>,
        col: Option<u16>,
        bit_position: Option<u16>,
        rank_number: Option<u16>,
        error_type: Option<u8>,
        card_handle: Option<u16>,
        module_handle: Option<u16>,
        truncated: bool,
    },
    PlatformMemory2 {
        validation_bits: u64,
        error_status: Option<u64>,
        phys_addr: Option<u64>,
        phys_addr_mask: Option<u64>,
        node: Option<u16>,
        card: Option<u16>,
        module: Option<u16>,
        bank: Option<u16>,
        device: Option<u32>,
        row: Option<u32>,
        col: Option<u32>,
        rank_number: Option<u32>,
        bit_position: Option<u32>,
        chip_id: Option<u8>,
        error_type: Option<u8>,
        status: Option<u8>,
        card_handle: Option<u32>,
        module_handle: Option<u32>,
        truncated: bool,
    },
    PcieError {
        validation_bits: u64,
        port_type: Option<u32>,
        version_major: Option<u8>,
        version_minor: Option<u8>,
        command: Option<u16>,
        status: Option<u16>,
        vendor_id: Option<u16>,
        device_id: Option<u16>,
        class_code: Option<[u8; 3]>,
        secondary_bus: Option<u8>,
        slot: Option<u16>,
        bdf: Option<String>,
        device_serial_number: Option<u64>,
        bridge_secondary_status: Option<u16>,
        bridge_control: Option<u16>,
        aer_uncor: Option<u32>,
        aer_uncor_mask: Option<u32>,
        aer_uncor_severity: Option<u32>,
        aer_cor: Option<u32>,
        aer_cor_mask: Option<u32>,
        aer_cap_and_control: Option<u32>,
        header_log: Option<[u32; 4]>,
        root_error_status: Option<u32>,
        truncated: bool,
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
    let end = offset.checked_add(2)?;
    let s = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let s = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let s = bytes.get(offset..end)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn decode_x86_transaction_type(bits: u64) -> &'static str {
    match bits & 0x03 {
        0 => "Instruction",
        1 => "Data",
        2 => "Generic",
        _ => "Reserved",
    }
}

fn decode_x86_operation(bits: u64) -> &'static str {
    match bits & 0x0F {
        0 => "Generic",
        1 => "GenericRead",
        2 => "GenericWrite",
        3 => "DataRead",
        4 => "DataWrite",
        5 => "InstructionFetch",
        6 => "Prefetch",
        7 => "Eviction",
        8 => "Snoop",
        _ => "Reserved",
    }
}

fn decode_x86_participation(bits: u64) -> &'static str {
    match bits & 0x03 {
        0 => "LocalOriginated",
        1 => "LocalResponded",
        2 => "LocalObserved",
        3 => "Generic",
        _ => "Unknown",
    }
}

fn decode_x86_address_space(bits: u64) -> &'static str {
    match bits & 0x03 {
        0 => "Memory",
        1 => "Reserved",
        2 => "IO",
        3 => "Other",
        _ => "Unknown",
    }
}

fn decode_x86_ms_error_type(bits: u64) -> &'static str {
    match bits & 0x07 {
        0 => "NoError",
        1 => "Unclassified",
        2 => "MicrocodeRomParity",
        3 => "ExternalError",
        4 => "FrcError",
        5 => "InternalUnclassified",
        _ => "Reserved",
    }
}

fn classify_ia32_x64_check_type(guid: &str) -> Ia32X64CheckType {
    match guid {
        GUID_IA32_X64_CACHE_CHECK => Ia32X64CheckType::Cache,
        GUID_IA32_X64_TLB_CHECK => Ia32X64CheckType::Tlb,
        GUID_IA32_X64_BUS_CHECK => Ia32X64CheckType::Bus,
        GUID_IA32_X64_MS_CHECK => Ia32X64CheckType::Ms,
        _ => Ia32X64CheckType::Unknown,
    }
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
    let lapic_id = ((validation_bits & 0x01) != 0).then_some(raw_lapic);
    let cpu_signature = if (validation_bits & (1u64 << 1)) != 0 {
        read_u32_at(payload, 16).map(decode_cpu_signature)
    } else {
        None
    };

    let err_info_count = (((validation_bits >> 2) & 0x3F) as usize).min(MAX_IA32_X64_ERR_INFO);
    let ctx_info_count = (((validation_bits >> 8) & 0x3F) as usize).min(MAX_IA32_X64_CTX_INFO);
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

        let err_struct_type = format_uefi_guid(&type_raw);
        let check_type = classify_ia32_x64_check_type(&err_struct_type);
        let check_valid = (info_val & 0x01) != 0;
        let low_val_present = (check_info & 0xFFFF) != 0;
        let vbit_ok = |b: u32| !low_val_present || ((check_info & (1u64 << b)) != 0);

        let mut transaction_type = None;
        let mut operation = None;
        let mut cache_level = None;
        let mut ms_error_type = None;
        let mut participation_type = None;
        let mut address_space = None;
        let mut pcc = false;
        let mut uc = false;
        let mut precise_ip = false;
        let mut restartable_ip = false;
        let mut overflow = false;
        let mut timeout = false;

        if check_valid {
            match check_type {
                // UEFI 2.10 Tables N.5 (Cache), N.6 (TLB), N.7 (Bus), and Unknown fallback:
                // bits 17:16 TransType (val bit 0), 21:18 Op (val bit 1), 24:22 Level (val bit 2),
                // bit 25 PCC (val bit 3), bit 26 UC (val bit 4), bit 27 PreciseIP (val bit 5),
                // bit 28 RestartableIP (val bit 6), bit 29 Overflow (val bit 7).
                Ia32X64CheckType::Cache
                | Ia32X64CheckType::Tlb
                | Ia32X64CheckType::Bus
                | Ia32X64CheckType::Unknown => {
                    if vbit_ok(0) {
                        transaction_type =
                            Some(decode_x86_transaction_type(check_info >> 16).to_string());
                    }
                    if vbit_ok(1) {
                        operation = Some(decode_x86_operation(check_info >> 18).to_string());
                    }
                    if vbit_ok(2) {
                        cache_level = Some(((check_info >> 22) & 0x07) as u8);
                    }
                    pcc = vbit_ok(3) && (((check_info >> 25) & 1) != 0);
                    uc = vbit_ok(4) && (((check_info >> 26) & 1) != 0);
                    precise_ip = vbit_ok(5) && (((check_info >> 27) & 1) != 0);
                    restartable_ip = vbit_ok(6) && (((check_info >> 28) & 1) != 0);
                    overflow = vbit_ok(7) && (((check_info >> 29) & 1) != 0);

                    if check_type == Ia32X64CheckType::Bus {
                        if vbit_ok(8) {
                            participation_type =
                                Some(decode_x86_participation(check_info >> 30).to_string());
                        }
                        timeout = vbit_ok(9) && (((check_info >> 32) & 1) != 0);
                        if vbit_ok(10) {
                            address_space =
                                Some(decode_x86_address_space(check_info >> 33).to_string());
                        }
                    }
                }
                // UEFI 2.10 Table N.8 (MS Check):
                // bits 18:16 ErrorType (val bit 0), bit 19 PCC (val bit 1), bit 20 UC (val bit 2),
                // bit 21 PreciseIP (val bit 3), bit 22 RestartableIP (val bit 4),
                // bit 23 Overflow (val bit 5).
                Ia32X64CheckType::Ms => {
                    if vbit_ok(0) {
                        ms_error_type =
                            Some(decode_x86_ms_error_type(check_info >> 16).to_string());
                    }
                    pcc = vbit_ok(1) && (((check_info >> 19) & 1) != 0);
                    uc = vbit_ok(2) && (((check_info >> 20) & 1) != 0);
                    precise_ip = vbit_ok(3) && (((check_info >> 21) & 1) != 0);
                    restartable_ip = vbit_ok(4) && (((check_info >> 22) & 1) != 0);
                    overflow = vbit_ok(5) && (((check_info >> 23) & 1) != 0);
                }
            }
        }

        err_infos.push(Ia32X64ErrInfo {
            err_struct_type,
            check_type,
            validation_bits: info_val,
            check_info,
            transaction_type,
            operation,
            cache_level,
            ms_error_type,
            participation_type,
            address_space,
            pcc,
            uc,
            precise_ip,
            restartable_ip,
            overflow,
            timeout,
            target_id: ((info_val & (1 << 1)) != 0).then_some(raw_target),
            requestor_id: ((info_val & (1 << 2)) != 0).then_some(raw_req),
            responder_id: ((info_val & (1 << 3)) != 0).then_some(raw_resp),
            instruction_ip: ((info_val & (1 << 4)) != 0).then_some(raw_ip),
        });
    }

    // Parse variable-length Processor Context Information entries with strict bounds & alignment
    // guards (`array_size % 8 == 0`, checked_add <= payload.len(), max 63 entries).
    let mut ctx_infos = Vec::with_capacity(ctx_info_count);
    let mut ctx_offset = needed_infos;
    let mut truncated = false;

    for _ in 0..ctx_info_count {
        let Some(hdr_end) = ctx_offset.checked_add(16) else {
            truncated = true;
            break;
        };
        let Some(hdr) = payload.get(ctx_offset..hdr_end) else {
            truncated = true;
            break;
        };

        let register_context_type = read_u16_at(hdr, 0).unwrap_or(0);
        let register_array_size = read_u16_at(hdr, 2).unwrap_or(0);
        let msr_address = read_u32_at(hdr, 4).unwrap_or(0);
        let mm_register_address = read_u64_at(hdr, 8).unwrap_or(0);

        let array_size = usize::from(register_array_size);
        if (array_size % 8) != 0 {
            truncated = true;
            break;
        }
        let Some(next_offset) = hdr_end.checked_add(array_size) else {
            truncated = true;
            break;
        };
        if next_offset > payload.len() {
            truncated = true;
            break;
        }

        ctx_infos.push(Ia32X64CtxInfo {
            register_context_type,
            context_type_name: decode_ia32_x64_context_type(register_context_type).to_string(),
            register_array_size,
            msr_address,
            mm_register_address,
            register_entry_count: array_size / 8,
        });
        ctx_offset = next_offset;
    }

    Ok(CperSectionDetail::Ia32X64Proc {
        validation_bits,
        lapic_id,
        cpu_signature,
        err_infos,
        ctx_infos,
        truncated,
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
    let mut truncated = false;

    let row = bit(8).then(|| read_u16_at(payload, 42)).flatten();

    // UEFI 2.10 Table N.30 / Linux `struct cper_sec_mem_err` (80B):
    // extended (u8) @ 73 (bit 18: bits [1:0] are row bits [17:16]),
    // rank_number (u16 LE) @ 74..76 (bit 15),
    // card_handle (u16 LE) @ 76..78 (bit 16),
    // module_handle (u16 LE) @ 78..80 (bit 17).
    let row_extended = if bit(18) {
        if let Some(&ext_byte) = payload.get(73) {
            let hi = u32::from(ext_byte & 0x03) << 16;
            Some(hi | u32::from(row.unwrap_or(0)))
        } else {
            truncated = true;
            None
        }
    } else {
        None
    };

    let rank_number = if bit(15) {
        match read_u16_at(payload, 74) {
            Some(v) => Some(v),
            None => {
                truncated = true;
                None
            }
        }
    } else {
        None
    };

    let card_handle = if bit(16) {
        match read_u16_at(payload, 76) {
            Some(v) => Some(v),
            None => {
                truncated = true;
                None
            }
        }
    } else {
        None
    };

    let module_handle = if bit(17) {
        match read_u16_at(payload, 78) {
            Some(v) => Some(v),
            None => {
                truncated = true;
                None
            }
        }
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
        row,
        row_extended,
        col: bit(9).then(|| read_u16_at(payload, 44)).flatten(),
        bit_position: bit(10).then(|| read_u16_at(payload, 46)).flatten(),
        rank_number,
        error_type: bit(14).then(|| payload.get(72).copied()).flatten(),
        card_handle,
        module_handle,
        truncated,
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
    let mut truncated = false;

    // UEFI 2.10 Table N.31 / Linux `struct cper_sec_mem_err_2` (96B):
    // bank (u16 LE) @ 38..40 (bit 6), device (u32 LE) @ 40..44 (bit 7),
    // row (u32 LE) @ 44..48 (bit 8), col (u32 LE) @ 48..52 (bit 9),
    // rank_number (u32 LE) @ 52..56 (bit 10), bit_position (u32 LE) @ 56..60 (bit 11),
    // chip_id (u8) @ 60 (bit 12), error_type (u8) @ 61 (bit 13), status (u8) @ 62 (bit 14),
    // requestor/responder/target @ 64..88 (bits 15..17),
    // card_handle (u32 LE) @ 88..92 (bit 18), module_handle (u32 LE) @ 92..96 (bit 19).
    let status = if bit(14) {
        match payload.get(62).copied() {
            Some(v) => Some(v),
            None => {
                truncated = true;
                None
            }
        }
    } else {
        None
    };

    if (bit(15) && payload.len() < 72)
        || (bit(16) && payload.len() < 80)
        || (bit(17) && payload.len() < 88)
    {
        truncated = true;
    }

    let card_handle = if bit(18) {
        match read_u32_at(payload, 88) {
            Some(v) => Some(v),
            None => {
                truncated = true;
                None
            }
        }
    } else {
        None
    };

    let module_handle = if bit(19) {
        match read_u32_at(payload, 92) {
            Some(v) => Some(v),
            None => {
                truncated = true;
                None
            }
        }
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
        bank: bit(6).then(|| read_u16_at(payload, 38)).flatten(),
        device: bit(7).then(|| read_u32_at(payload, 40)).flatten(),
        row: bit(8).then(|| read_u32_at(payload, 44)).flatten(),
        col: bit(9).then(|| read_u32_at(payload, 48)).flatten(),
        rank_number: bit(10).then(|| read_u32_at(payload, 52)).flatten(),
        bit_position: bit(11).then(|| read_u32_at(payload, 56)).flatten(),
        chip_id: bit(12).then(|| payload.get(60).copied()).flatten(),
        error_type: bit(13).then(|| payload.get(61).copied()).flatten(),
        status,
        card_handle,
        module_handle,
        truncated,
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
    let mut truncated = false;

    let port_type = bit(0).then(|| read_u32_at(payload, 8)).flatten();

    // UEFI 2.10 Table N.34 / Linux `cper_sec_pcie` version @ 12..16: minor @ 12, major @ 13.
    let (version_minor, version_major) = if bit(1) {
        (payload.get(12).copied(), payload.get(13).copied())
    } else {
        (None, None)
    };

    // Command @ 16..18, Status @ 18..20 (bit 2).
    let (command, status) = if bit(2) {
        (read_u16_at(payload, 16), read_u16_at(payload, 18))
    } else {
        (None, None)
    };

    // UEFI 2.10 Table N.34 / Linux `struct cper_sec_pcie` packed Device ID (24..40):
    // vendor@24..26, device@26..28, class@28..31, func@31, dev@32,
    // segment (u16 LE) @ 33..35, primary_bus @ 35, secondary_bus @ 36, slot (u16 LE) @ 37..39.
    let (vendor_id, device_id, class_code, secondary_bus, slot, bdf) = if bit(3) {
        let vendor = read_u16_at(payload, 24);
        let device = read_u16_at(payload, 26);
        let class_code = payload.get(28..31).map(|s| [s[0], s[1], s[2]]);
        let func = payload.get(31).copied();
        let dev = payload.get(32).copied();
        let seg = read_u16_at(payload, 33);
        let bus = payload.get(35).copied();
        let sec_bus = payload.get(36).copied();
        let slot = read_u16_at(payload, 37);
        let bdf = match (seg, bus, dev, func) {
            (Some(s), Some(b), Some(d), Some(f)) => Some(format!("{s:04x}:{b:02x}:{d:02x}.{f:x}")),
            _ => None,
        };
        (vendor, device, class_code, sec_bus, slot, bdf)
    } else {
        (None, None, None, None, None, None)
    };

    // Device Serial Number @ 40..48 (bit 4).
    let device_serial_number = if bit(4) {
        match read_u64_at(payload, 40) {
            Some(v) => Some(v),
            None => {
                truncated = true;
                None
            }
        }
    } else {
        None
    };

    // Bridge Control Status @ 48..52 (bit 5): secondary_status @ 48..50, control @ 50..52.
    let (bridge_secondary_status, bridge_control) = if bit(5) {
        if payload.len() >= 52 {
            (read_u16_at(payload, 48), read_u16_at(payload, 50))
        } else {
            truncated = true;
            (None, None)
        }
    } else {
        (None, None)
    };

    if bit(6) && payload.len() < 112 {
        truncated = true;
    }

    // UEFI 2.10 Table N.34 / Linux `cper_sec_pcie`: full 96B aer_info @ 112..208 (bit 7):
    // +0x04 (116): uncorrectable_status, +0x08 (120): uncorrectable_mask,
    // +0x0C (124): uncorrectable_severity, +0x10 (128): correctable_status,
    // +0x14 (132): correctable_mask, +0x18 (136): cap_and_control,
    // +0x1C..+0x2C (140..156): header_log[4], +0x30 (160): root_error_status.
    let (
        aer_uncor,
        aer_uncor_mask,
        aer_uncor_severity,
        aer_cor,
        aer_cor_mask,
        aer_cap_and_control,
        header_log,
        root_error_status,
    ) = if bit(7) {
        if payload.len() >= 208 {
            let hdr = match (
                read_u32_at(payload, 140),
                read_u32_at(payload, 144),
                read_u32_at(payload, 148),
                read_u32_at(payload, 152),
            ) {
                (Some(h0), Some(h1), Some(h2), Some(h3)) => Some([h0, h1, h2, h3]),
                _ => None,
            };
            (
                read_u32_at(payload, 116),
                read_u32_at(payload, 120),
                read_u32_at(payload, 124),
                read_u32_at(payload, 128),
                read_u32_at(payload, 132),
                read_u32_at(payload, 136),
                hdr,
                read_u32_at(payload, 160),
            )
        } else {
            truncated = true;
            (None, None, None, None, None, None, None, None)
        }
    } else {
        (None, None, None, None, None, None, None, None)
    };

    Ok(CperSectionDetail::PcieError {
        validation_bits: val,
        port_type,
        version_major,
        version_minor,
        command,
        status,
        vendor_id,
        device_id,
        class_code,
        secondary_bus,
        slot,
        bdf,
        device_serial_number,
        bridge_secondary_status,
        bridge_control,
        aer_uncor,
        aer_uncor_mask,
        aer_uncor_severity,
        aer_cor,
        aer_cor_mask,
        aer_cap_and_control,
        header_log,
        root_error_status,
        truncated,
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

    let record_type = payload.first().copied().unwrap_or(0);
    let revision = payload.get(1).copied().unwrap_or(0);
    let record_id = read_u64_at(payload, 8).unwrap_or(0);
    let record_id_guid = if revision >= 2 {
        payload.get(16..32).map(|slice| {
            let mut guid_raw = [0u8; 16];
            guid_raw.copy_from_slice(slice);
            format_uefi_guid(&guid_raw)
        })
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
    let data_slice = bytes.get(20..data_end).ok_or(DecodeError::Truncated {
        context: "cper.block",
        offset: 20,
        needed: data_len_usize,
        remaining: bytes.len().saturating_sub(20),
    })?;

    let mut cur = ByteCursor::new(data_slice);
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
            Some(pos) => fru_text_raw.get(..pos).unwrap_or(&[]),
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
            GUID_PLATFORM_MEMORY2 | GUID_PLATFORM_MEMORY2_ALT => decode_platform_memory2(payload)?,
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
    if matches!(error_type, Some(3 | 5 | 6 | 7 | 8 | 14)) {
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
    let matched = correlate_cper_dimm(Some(handle), dimms);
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
                cpu_signature,
                err_infos,
                ctx_infos,
                truncated,
                ..
            } => {
                let any_pcc_or_uc = err_infos.iter().any(|e| e.pcc || e.uc);
                let (code, sev) =
                    if any_pcc_or_uc || sec.error_severity == 1 || sec.error_severity == 0 {
                        let sev = if any_pcc_or_uc || sec.error_severity == 1 {
                            Severity::Fatal
                        } else {
                            Severity::Error
                        };
                        ("CPER_IA32_MCA_FATAL", sev)
                    } else {
                        ("CPER_IA32_X64_CORRECTED", Severity::Warning)
                    };
                let lapic_desc = lapic_id
                    .map(|id| format!("lapic=0x{id:x}"))
                    .unwrap_or_else(|| "lapic=unknown".to_string());
                let mut check_names: Vec<&'static str> = Vec::new();
                for info in err_infos {
                    let name = info.check_type.as_str();
                    if !check_names.contains(&name) {
                        check_names.push(name);
                    }
                }
                let check_desc = if check_names.is_empty() {
                    format!("checks={}", err_infos.len())
                } else {
                    format!(
                        "check=[{}], checks={}",
                        check_names.join(","),
                        err_infos.len()
                    )
                };
                let summary = format!(
                    "CPER IA32/X64 processor error ({src_clean}, {lapic_desc}, {check_desc})"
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
                        "cpu_signature": cpu_signature,
                        "err_infos": err_infos,
                        "ctx_infos": ctx_infos,
                        "truncated": truncated,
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
                row_extended,
                col,
                bit_position,
                rank_number,
                error_type,
                card_handle,
                module_handle,
                truncated,
                ..
            } => {
                let is_ue = is_uncorrectable_mem_error(sec.error_severity, *error_type);
                let code = if is_ue { "CPER_MEM_UE" } else { "CPER_MEM_CE" };
                let sev = if is_ue {
                    Severity::Fatal
                } else {
                    Severity::Warning
                };
                let error_type_name = error_type.map(decode_memory_error_type);
                let matched_dimm = attach_dimm_correlation(*module_handle, dimms, &mut keys);
                let loc = matched_dimm
                    .as_ref()
                    .map(|d| d.device_locator.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| (!sec.fru_text.is_empty()).then_some(sec.fru_text.as_str()))
                    .unwrap_or("unknown");
                let sn_suffix = matched_dimm
                    .as_ref()
                    .map(|d| d.serial.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|sn| format!(", sn={sn}"))
                    .unwrap_or_default();
                let summary = format!(
                    "CPER platform memory {} ({src_clean}, dimm={loc}{sn_suffix}, addr={})",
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
                        "row_extended": row_extended,
                        "col": col,
                        "bit_position": bit_position,
                        "rank_number": rank_number,
                        "error_type": error_type,
                        "error_type_name": error_type_name,
                        "card_handle": card_handle,
                        "module_handle": module_handle,
                        "dimm_locator": matched_dimm.as_ref().map(|d| d.device_locator.as_str()),
                        "bank_locator": matched_dimm.as_ref().map(|d| d.bank_locator.as_str()),
                        "manufacturer": matched_dimm.as_ref().map(|d| d.manufacturer.as_str()),
                        "serial_number": matched_dimm.as_ref().map(|d| d.serial.as_str()),
                        "smbios_dimm": matched_dimm,
                        "truncated": truncated,
                    }),
                )
            }
            CperSectionDetail::PlatformMemory2 {
                phys_addr,
                node,
                card,
                module,
                bank,
                device,
                row,
                col,
                rank_number,
                bit_position,
                chip_id,
                error_type,
                status,
                card_handle,
                module_handle,
                truncated,
                ..
            } => {
                let is_ue = is_uncorrectable_mem_error(sec.error_severity, *error_type);
                let code = if is_ue { "CPER_MEM_UE" } else { "CPER_MEM_CE" };
                let sev = if is_ue {
                    Severity::Fatal
                } else {
                    Severity::Warning
                };
                let error_type_name = error_type.map(decode_memory_error_type);
                let smbios_handle_u16 = module_handle.and_then(|h| u16::try_from(h).ok());
                let matched_dimm = attach_dimm_correlation(smbios_handle_u16, dimms, &mut keys);
                let loc = matched_dimm
                    .as_ref()
                    .map(|d| d.device_locator.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| (!sec.fru_text.is_empty()).then_some(sec.fru_text.as_str()))
                    .unwrap_or("unknown");
                let sn_suffix = matched_dimm
                    .as_ref()
                    .map(|d| d.serial.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|sn| format!(", sn={sn}"))
                    .unwrap_or_default();
                let summary = format!(
                    "CPER platform memory2 {} ({src_clean}, dimm={loc}{sn_suffix}, addr={})",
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
                        "rank_number": rank_number,
                        "bit_position": bit_position,
                        "chip_id": chip_id,
                        "error_type": error_type,
                        "error_type_name": error_type_name,
                        "status": status,
                        "card_handle": card_handle,
                        "module_handle": module_handle,
                        "dimm_locator": matched_dimm.as_ref().map(|d| d.device_locator.as_str()),
                        "bank_locator": matched_dimm.as_ref().map(|d| d.bank_locator.as_str()),
                        "manufacturer": matched_dimm.as_ref().map(|d| d.manufacturer.as_str()),
                        "serial_number": matched_dimm.as_ref().map(|d| d.serial.as_str()),
                        "smbios_dimm": matched_dimm,
                        "truncated": truncated,
                    }),
                )
            }
            CperSectionDetail::PcieError {
                port_type,
                version_major,
                version_minor,
                command,
                status,
                vendor_id,
                device_id,
                class_code,
                secondary_bus,
                slot,
                bdf,
                device_serial_number,
                bridge_secondary_status,
                bridge_control,
                aer_uncor,
                aer_uncor_mask,
                aer_uncor_severity,
                aer_cor,
                aer_cor_mask,
                aer_cap_and_control,
                header_log,
                root_error_status,
                truncated,
                ..
            } => {
                if let Some(ref bdf_str) = bdf {
                    keys.push(CorrelationKey::PcieBdf(bdf_str.clone()));
                }
                let uncor = aer_uncor.unwrap_or(0);
                let uncor_sev = aer_uncor_severity.unwrap_or(0);
                let cor = aer_cor.unwrap_or(0);
                let aer_uncor_flags = decode_aer_uncor_flags(uncor);
                let aer_cor_flags = decode_aer_cor_flags(cor);
                let port_type_name = port_type.map(decode_pcie_port_type);

                let (code, sev) = if (uncor & uncor_sev) != 0 || sec.error_severity == 1 {
                    ("CPER_PCIE_FATAL", Severity::Fatal)
                } else if uncor != 0 || sec.error_severity == 0 {
                    ("CPER_PCIE_NONFATAL", Severity::Error)
                } else if cor != 0 || sec.error_severity == 2 {
                    ("CPER_PCIE_CORRECTED", Severity::Warning)
                } else {
                    ("CPER_PCIE_CORRECTED", base_sev)
                };

                let bdf_desc = bdf.as_deref().unwrap_or("unknown-bdf");
                let mut aer_parts: Vec<String> = Vec::new();
                if !aer_uncor_flags.is_empty() {
                    aer_parts.push(format!("uncor=[{}]", aer_uncor_flags.join(",")));
                }
                if !aer_cor_flags.is_empty() {
                    aer_parts.push(format!("cor=[{}]", aer_cor_flags.join(",")));
                }
                let aer_suffix = if aer_parts.is_empty() {
                    String::new()
                } else {
                    format!(", {}", aer_parts.join(", "))
                };
                let summary = format!("CPER PCIe error ({src_clean}, bdf={bdf_desc}{aer_suffix})");
                (
                    code,
                    sev,
                    summary,
                    serde_json::json!({
                        "source": src_clean,
                        "section_type": sec.section_type,
                        "fru_text": sec.fru_text,
                        "port_type": port_type,
                        "port_type_name": port_type_name,
                        "version_major": version_major,
                        "version_minor": version_minor,
                        "command": command,
                        "status": status,
                        "vendor_id": vendor_id,
                        "device_id": device_id,
                        "class_code": class_code,
                        "secondary_bus": secondary_bus,
                        "slot": slot,
                        "bdf": bdf,
                        "device_serial_number": device_serial_number,
                        "bridge_secondary_status": bridge_secondary_status,
                        "bridge_control": bridge_control,
                        "aer_uncor": aer_uncor,
                        "aer_uncor_mask": aer_uncor_mask,
                        "aer_uncor_severity": aer_uncor_severity,
                        "aer_uncor_flags": aer_uncor_flags,
                        "aer_cor": aer_cor,
                        "aer_cor_mask": aer_cor_mask,
                        "aer_cor_flags": aer_cor_flags,
                        "aer_cap_and_control": aer_cap_and_control,
                        "header_log": header_log,
                        "root_error_status": root_error_status,
                        "truncated": truncated,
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

    fn sample_smbios_dimm(handle: u16) -> SmbiosDimm {
        SmbiosDimm {
            handle,
            size_mb: 65536,
            device_locator: "DIMM_A1".to_string(),
            bank_locator: "NODE 0".to_string(),
            speed_mts: Some(4800),
            configured_speed_mts: Some(4800),
            extended_speed_mts: None,
            extended_configured_speed_mts: None,
            manufacturer: "SimVendor".to_string(),
            serial: "SN-SIM-0001".to_string(),
            part_number: "PN-SIM-64G".to_string(),
        }
    }

    #[test]
    fn uefi_guid_mixed_endian_formatting_all_exported() {
        for g in [
            GUID_IA32_X64_PROC,
            GUID_PLATFORM_MEMORY,
            GUID_PLATFORM_MEMORY2,
            GUID_PLATFORM_MEMORY2_ALT,
            GUID_PCIE_ERROR,
            GUID_PROCESSOR_GENERIC,
            GUID_FIRMWARE_ERROR,
            GUID_IA32_X64_CACHE_CHECK,
            GUID_IA32_X64_TLB_CHECK,
            GUID_IA32_X64_BUS_CHECK,
            GUID_IA32_X64_MS_CHECK,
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

        let mut bad_csum = bert.clone();
        bad_csum[9] = bad_csum[9].wrapping_add(1);
        assert_eq!(
            parse_bert_table_header(&bad_csum),
            Err(DecodeError::InvalidChecksum {
                context: "acpi.bert"
            })
        );

        let mut bad_magic = bert.clone();
        bad_magic[0..4].copy_from_slice(b"HEST");
        assert!(matches!(
            parse_bert_table_header(&bad_magic),
            Err(DecodeError::InvalidMagic { .. })
        ));

        assert!(matches!(
            parse_bert_table_header(&bert[..20]),
            Err(DecodeError::Truncated { .. })
        ));
    }

    #[test]
    fn parse_all_six_cper_sections_and_correlate_events() {
        // 1. IA32/X64 Processor with 1 Cache Check error info entry (UEFI 2.10 Table N.5: PCC=bit25, UC=bit26)
        let mut ia32 = vec![0u8; 128];
        let ia32_val = 0x01u64 | (1u64 << 2); // lapic valid + 1 err_info
        ia32[0..8].copy_from_slice(&ia32_val.to_le_bytes());
        ia32[8..16].copy_from_slice(&0x24u64.to_le_bytes());
        let cache_check_guid = guid_bytes_from_str(GUID_IA32_X64_CACHE_CHECK);
        ia32[64..80].copy_from_slice(&cache_check_guid);
        ia32[80..88].copy_from_slice(&0x01u64.to_le_bytes()); // check_info valid
        let check_info = (1u64 << 3) | (1u64 << 4) | (1u64 << 25) | (1u64 << 26);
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
        mem2[66..68].copy_from_slice(&0xBEEFu16.to_le_bytes()); // decoy (requestor_id region)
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

        let dimms = vec![sample_smbios_dimm(0x001A)];
        let evs = cper_block_to_fault_events(&block, "bert", &dimms);
        assert_eq!(evs.len(), 6);
        assert_eq!(evs[0].code, "CPER_IA32_MCA_FATAL");
        assert_eq!(evs[0].severity, Severity::Fatal);

        assert_eq!(evs[1].code, "CPER_MEM_UE");
        assert_eq!(evs[1].severity, Severity::Fatal);
        assert_eq!(evs[1].details["card_handle"], 0x0010);
        assert_eq!(evs[1].details["module_handle"], 0x001A);
        assert_eq!(evs[1].details["dimm_locator"], "DIMM_A1");
        assert_eq!(evs[1].details["serial_number"], "SN-SIM-0001");
        assert_eq!(evs[1].details["error_type_name"], "MultiBitEcc");
        assert!(evs[1].summary.contains("dimm=DIMM_A1"));
        assert!(evs[1].summary.contains("sn=SN-SIM-0001"));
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
        assert_eq!(evs[2].details["error_type_name"], "SingleBitEcc");
        assert!(evs[2]
            .correlation_keys
            .contains(&CorrelationKey::SmbiosHandle(0x001A)));

        assert_eq!(evs[3].code, "CPER_PCIE_FATAL");
        assert_eq!(evs[3].severity, Severity::Fatal);
        assert_eq!(evs[3].details["aer_uncor"], 0x0000_4000);
        assert_eq!(evs[3].details["aer_cor"], 0x0000_0040);
        assert_eq!(evs[3].details["port_type_name"], "RootPort");
        assert!(evs[3].summary.contains("CompletionTimeout"));
        assert!(evs[3].summary.contains("BadTLP"));
        assert!(evs[3]
            .correlation_keys
            .contains(&CorrelationKey::PcieBdf("0000:3b:00.1".to_string())));

        assert_eq!(evs[4].code, "CPER_PROC_GENERIC");
        assert_eq!(evs[5].code, "CPER_FIRMWARE_ERR");

        // Boundary check: 78-byte Platform Memory yields card_handle, module_handle=None, truncated=true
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
                truncated: true,
                ..
            }
        ));

        // Boundary check: 92-byte Platform Memory 2 yields card_handle, module_handle=None, truncated=true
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
                truncated: true,
                ..
            }
        ));
    }

    #[test]
    fn ia32_x64_deep_check_types_cpuid_and_context_info_guards() {
        // Test x86 CPUID.01H signature decoding (Intel Family 6 ExtModel + AMD Family 0x19 + Family 5)
        let intel = decode_cpu_signature(0x0008_06F8);
        assert_eq!(intel.family, 6);
        assert_eq!(intel.model, 0x8F);
        assert_eq!(intel.stepping, 8);

        let amd = decode_cpu_signature(0x00A1_0F11);
        assert_eq!(amd.family, 0x19);
        assert_eq!(amd.model, 0x11);
        assert_eq!(amd.stepping, 1);

        let legacy = decode_cpu_signature(0x0000_0543);
        assert_eq!(legacy.family, 5);
        assert_eq!(legacy.model, 4);
        assert_eq!(legacy.stepping, 3);

        // Build IA32/X64 section with 4 error infos (Cache, TLB, Bus, MS) + 2 valid Context Infos.
        let mut payload = vec![0u8; 64 + 4 * 64];
        let val_bits = (1u64 << 0) | (1u64 << 1) | (4u64 << 2) | (2u64 << 8);
        payload[0..8].copy_from_slice(&val_bits.to_le_bytes());
        payload[8..16].copy_from_slice(&0x10u64.to_le_bytes()); // lapic_id
        payload[16..20].copy_from_slice(&0x00A1_0F11u32.to_le_bytes()); // CPUID EAX

        // Entry 0: Cache Check (Data, DataRead, L2, PCC=1, UC=1, PreciseIP=1, Overflow=1)
        let e0 = 64;
        payload[e0..e0 + 16].copy_from_slice(&guid_bytes_from_str(GUID_IA32_X64_CACHE_CHECK));
        payload[e0 + 16..e0 + 24].copy_from_slice(&0x1Fu64.to_le_bytes()); // check+target+req+resp+ip
        let cache_ci = 0x00FFu64
            | (1u64 << 16) // Data
            | (3u64 << 18) // DataRead
            | (2u64 << 22) // Level 2
            | (1u64 << 25) // PCC
            | (1u64 << 26) // UC
            | (1u64 << 27) // PreciseIP
            | (1u64 << 29); // Overflow
        payload[e0 + 24..e0 + 32].copy_from_slice(&cache_ci.to_le_bytes());
        payload[e0 + 32..e0 + 40].copy_from_slice(&0x1000_0000u64.to_le_bytes()); // target_id
        payload[e0 + 56..e0 + 64].copy_from_slice(&0xFFFF_8000_0000_1234u64.to_le_bytes()); // ip

        // Entry 1: TLB Check (Instruction=0, InstructionFetch=5, L1, corrected)
        let e1 = 64 + 64;
        payload[e1..e1 + 16].copy_from_slice(&guid_bytes_from_str(GUID_IA32_X64_TLB_CHECK));
        payload[e1 + 16..e1 + 24].copy_from_slice(&0x01u64.to_le_bytes());
        let tlb_ci = 0x001Fu64 | (5u64 << 18) | (1u64 << 22);
        payload[e1 + 24..e1 + 32].copy_from_slice(&tlb_ci.to_le_bytes());

        // Entry 2: Bus Check (Generic=2, GenericRead=1, L3, LocalOriginated=0, Timeout=1, Memory=0)
        let e2 = 64 + 128;
        payload[e2..e2 + 16].copy_from_slice(&guid_bytes_from_str(GUID_IA32_X64_BUS_CHECK));
        payload[e2 + 16..e2 + 24].copy_from_slice(&0x01u64.to_le_bytes());
        let bus_ci = 0x07FFu64
            | (2u64 << 16) // Generic
            | (1u64 << 18) // GenericRead
            | (3u64 << 22) // Level 3
            | (1u64 << 32); // Timeout (LocalOriginated=0, Memory=0)
        payload[e2 + 24..e2 + 32].copy_from_slice(&bus_ci.to_le_bytes());

        // Entry 3: MS Check (MicrocodeRomParity=2, PCC=bit19, UC=bit20, RestartableIP=bit22)
        let e3 = 64 + 192;
        payload[e3..e3 + 16].copy_from_slice(&guid_bytes_from_str(GUID_IA32_X64_MS_CHECK));
        payload[e3 + 16..e3 + 24].copy_from_slice(&0x01u64.to_le_bytes());
        let ms_ci = 0x003Fu64
            | (2u64 << 16) // MicrocodeRomParity
            | (1u64 << 19) // PCC
            | (1u64 << 20) // UC
            | (1u64 << 22); // RestartableIP
        payload[e3 + 24..e3 + 32].copy_from_slice(&ms_ci.to_le_bytes());

        // Context 0: MSR Registers (type=1, array_size=16 -> 2 entries, msr=0x400)
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&16u16.to_le_bytes());
        payload.extend_from_slice(&0x0000_0400u32.to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&[0u8; 16]);

        // Context 1: X64 Execution Context (type=3, array_size=24 -> 3 entries)
        payload.extend_from_slice(&3u16.to_le_bytes());
        payload.extend_from_slice(&24u16.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0xFED0_0000u64.to_le_bytes());
        payload.extend_from_slice(&[0u8; 24]);

        let blk_raw = wrap_status_block(
            0x01 | (1u32 << 4),
            1,
            &build_gede(GUID_IA32_X64_PROC, 1, 0x0300, "CPU0", &payload),
        );
        let blk = parse_cper_status_block(&blk_raw).unwrap();
        let CperSectionDetail::Ia32X64Proc {
            lapic_id,
            cpu_signature,
            err_infos,
            ctx_infos,
            truncated,
            ..
        } = &blk.sections[0].detail
        else {
            panic!("expected Ia32X64Proc");
        };

        assert_eq!(*lapic_id, Some(0x10));
        assert_eq!(*cpu_signature, Some(amd));
        assert!(!*truncated);
        assert_eq!(err_infos.len(), 4);
        assert_eq!(ctx_infos.len(), 2);

        assert_eq!(err_infos[0].check_type, Ia32X64CheckType::Cache);
        assert_eq!(err_infos[0].transaction_type.as_deref(), Some("Data"));
        assert_eq!(err_infos[0].operation.as_deref(), Some("DataRead"));
        assert_eq!(err_infos[0].cache_level, Some(2));
        assert!(
            err_infos[0].pcc && err_infos[0].uc && err_infos[0].precise_ip && err_infos[0].overflow
        );
        assert_eq!(err_infos[0].target_id, Some(0x1000_0000));
        assert_eq!(err_infos[0].instruction_ip, Some(0xFFFF_8000_0000_1234));

        assert_eq!(err_infos[1].check_type, Ia32X64CheckType::Tlb);
        assert_eq!(
            err_infos[1].transaction_type.as_deref(),
            Some("Instruction")
        );
        assert_eq!(err_infos[1].operation.as_deref(), Some("InstructionFetch"));
        assert_eq!(err_infos[1].cache_level, Some(1));
        assert!(!err_infos[1].pcc && !err_infos[1].uc);

        assert_eq!(err_infos[2].check_type, Ia32X64CheckType::Bus);
        assert_eq!(
            err_infos[2].participation_type.as_deref(),
            Some("LocalOriginated")
        );
        assert_eq!(err_infos[2].address_space.as_deref(), Some("Memory"));
        assert!(err_infos[2].timeout);

        assert_eq!(err_infos[3].check_type, Ia32X64CheckType::Ms);
        assert_eq!(
            err_infos[3].ms_error_type.as_deref(),
            Some("MicrocodeRomParity")
        );
        assert!(err_infos[3].pcc && err_infos[3].uc && err_infos[3].restartable_ip);

        assert_eq!(ctx_infos[0].context_type_name, "MsrRegisters");
        assert_eq!(ctx_infos[0].register_entry_count, 2);
        assert_eq!(ctx_infos[0].msr_address, 0x0400);
        assert_eq!(ctx_infos[1].context_type_name, "X64ExecutionContext");
        assert_eq!(ctx_infos[1].register_entry_count, 3);

        // Guard M2: Misaligned context array_size (not multiple of 8) sets truncated=true cleanly
        let mut misaligned = vec![0u8; 64 + 64];
        misaligned[0..8].copy_from_slice(&((1u64 << 2) | (1u64 << 8)).to_le_bytes());
        misaligned[64..80].copy_from_slice(&guid_bytes_from_str(GUID_IA32_X64_CACHE_CHECK));
        misaligned.extend_from_slice(&1u16.to_le_bytes());
        misaligned.extend_from_slice(&12u16.to_le_bytes()); // NOT multiple of 8!
        misaligned.extend_from_slice(&[0u8; 24]);
        let blk_mis = parse_cper_status_block(&wrap_status_block(
            1u32 << 4,
            2,
            &build_gede(GUID_IA32_X64_PROC, 2, 0x0300, "CPU0", &misaligned),
        ))
        .unwrap();
        assert!(matches!(
            &blk_mis.sections[0].detail,
            CperSectionDetail::Ia32X64Proc {
                err_infos,
                ctx_infos,
                truncated: true,
                ..
            } if err_infos.len() == 1 && ctx_infos.is_empty()
        ));

        // Guard M2: Truncated context array (array_size > remaining) sets truncated=true cleanly
        let mut trunc_ctx = vec![0u8; 64 + 64];
        trunc_ctx[0..8].copy_from_slice(&((1u64 << 2) | (1u64 << 8)).to_le_bytes());
        trunc_ctx[64..80].copy_from_slice(&guid_bytes_from_str(GUID_IA32_X64_TLB_CHECK));
        trunc_ctx.extend_from_slice(&3u16.to_le_bytes());
        trunc_ctx.extend_from_slice(&64u16.to_le_bytes()); // claims 64B, only 8B present
        trunc_ctx.extend_from_slice(&[0u8; 12 + 8]);
        let blk_tr = parse_cper_status_block(&wrap_status_block(
            1u32 << 4,
            2,
            &build_gede(GUID_IA32_X64_PROC, 2, 0x0300, "CPU0", &trunc_ctx),
        ))
        .unwrap();
        assert!(matches!(
            &blk_tr.sections[0].detail,
            CperSectionDetail::Ia32X64Proc {
                err_infos,
                ctx_infos,
                truncated: true,
                ..
            } if err_infos.len() == 1 && ctx_infos.is_empty()
        ));
        // Corrected IA32/X64 section with no PCC/UC emits CPER_IA32_X64_CORRECTED Warning
        let evs_cor = cper_block_to_fault_events(&blk_tr, "ghes", &[]);
        assert_eq!(evs_cor[0].code, "CPER_IA32_X64_CORRECTED");
        assert_eq!(evs_cor[0].severity, Severity::Warning);
        assert_eq!(evs_cor[0].details["truncated"], true);

        // Legacy fallback: check_info low-16 validation bits == 0 still decodes upper PCC/UC bits
        let mut legacy_ci = vec![0u8; 64 + 64];
        legacy_ci[0..8].copy_from_slice(&(1u64 << 2).to_le_bytes());
        legacy_ci[64..80].copy_from_slice(&guid_bytes_from_str(GUID_IA32_X64_MS_CHECK));
        legacy_ci[80..88].copy_from_slice(&0x01u64.to_le_bytes());
        legacy_ci[88..96].copy_from_slice(&((1u64 << 19) | (1u64 << 20)).to_le_bytes());
        let blk_leg = parse_cper_status_block(&wrap_status_block(
            1u32 << 4,
            0,
            &build_gede(GUID_IA32_X64_PROC, 0, 0x0200, "CPU1", &legacy_ci),
        ))
        .unwrap();
        assert!(matches!(
            &blk_leg.sections[0].detail,
            CperSectionDetail::Ia32X64Proc { err_infos, .. }
                if err_infos.len() == 1 && err_infos[0].pcc && err_infos[0].uc
        ));
        let evs_leg = cper_block_to_fault_events(&blk_leg, "bert", &[]);
        assert_eq!(evs_leg[0].code, "CPER_IA32_MCA_FATAL");
        assert_eq!(evs_leg[0].severity, Severity::Fatal);
    }

    #[test]
    fn memory_error_types_extended_row_alt_mem2_guid_and_smbios_correlation() {
        let expected_names = [
            "Unknown",
            "NoError",
            "SingleBitEcc",
            "MultiBitEcc",
            "SingleSymbolChipKill",
            "MultiSymbolChipKill",
            "MasterAbort",
            "TargetAbort",
            "ParityError",
            "WatchdogTimeout",
            "InvalidAddress",
            "MirrorBroken",
            "MemorySparing",
            "ScrubCorrected",
            "ScrubUncorrected",
            "PhysicalMemoryMapOut",
        ];
        for (raw, &name) in expected_names.iter().enumerate() {
            assert_eq!(decode_memory_error_type(raw as u8), name);
        }
        assert_eq!(decode_memory_error_type(255), "Unknown");

        // Platform Memory 1 with extended row (bit 18), bit_position (bit 10), rank_number (bit 15),
        // ScrubUncorrected (14) -> CPER_MEM_UE Fatal
        let mut mem1 = vec![0u8; 80];
        let m1_val = (1u64 << 1)
            | (1u64 << 8)
            | (1u64 << 9)
            | (1u64 << 10)
            | (1u64 << 14)
            | (1u64 << 15)
            | (1u64 << 16)
            | (1u64 << 17)
            | (1u64 << 18);
        mem1[0..8].copy_from_slice(&m1_val.to_le_bytes());
        mem1[16..24].copy_from_slice(&0x0000_0010_2000_4000u64.to_le_bytes());
        mem1[42..44].copy_from_slice(&0xABCDu16.to_le_bytes()); // row
        mem1[44..46].copy_from_slice(&0x0123u16.to_le_bytes()); // col
        mem1[46..48].copy_from_slice(&17u16.to_le_bytes()); // bit_position
        mem1[72] = 14; // ScrubUncorrected
        mem1[73] = 0x02; // extended row bits [17:16] = 2 -> 0x2ABCD
        mem1[74..76].copy_from_slice(&1u16.to_le_bytes()); // rank_number
        mem1[76..78].copy_from_slice(&0x0010u16.to_le_bytes()); // card_handle
        mem1[78..80].copy_from_slice(&0x001Au16.to_le_bytes()); // module_handle

        // Platform Memory 2 using GUID_PLATFORM_MEMORY2_ALT with UEFI 2.10 Table N.31 offsets
        let mut mem2 = vec![0u8; 96];
        let m2_val = (1u64 << 1)
            | (1u64 << 6)
            | (1u64 << 7)
            | (1u64 << 8)
            | (1u64 << 9)
            | (1u64 << 10)
            | (1u64 << 11)
            | (1u64 << 12)
            | (1u64 << 13)
            | (1u64 << 14)
            | (1u64 << 18)
            | (1u64 << 19);
        mem2[0..8].copy_from_slice(&m2_val.to_le_bytes());
        mem2[16..24].copy_from_slice(&0x0000_0020_3000_0000u64.to_le_bytes());
        mem2[38..40].copy_from_slice(&3u16.to_le_bytes()); // bank
        mem2[40..44].copy_from_slice(&7u32.to_le_bytes()); // device
        mem2[44..48].copy_from_slice(&0x0001_0002u32.to_le_bytes()); // row
        mem2[48..52].copy_from_slice(&0x0000_0400u32.to_le_bytes()); // col
        mem2[52..56].copy_from_slice(&2u32.to_le_bytes()); // rank_number (Table N.31 @ 52..56)
        mem2[56..60].copy_from_slice(&42u32.to_le_bytes()); // bit_position (Table N.31 @ 56..60)
        mem2[60] = 5; // chip_id
        mem2[61] = 8; // ParityError (UE)
        mem2[62] = 1; // status
        mem2[88..92].copy_from_slice(&0x0000_0010u32.to_le_bytes()); // card_handle
        mem2[92..96].copy_from_slice(&0x0000_001Au32.to_le_bytes()); // module_handle

        let mut entries = Vec::new();
        entries.extend_from_slice(&build_gede(GUID_PLATFORM_MEMORY, 2, 0x0300, "", &mem1));
        entries.extend_from_slice(&build_gede(GUID_PLATFORM_MEMORY2_ALT, 2, 0x0300, "", &mem2));
        let blk = parse_cper_status_block(&wrap_status_block(2u32 << 4, 1, &entries)).unwrap();

        assert!(matches!(
            blk.sections[0].detail,
            CperSectionDetail::PlatformMemory {
                row: Some(0xABCD),
                row_extended: Some(0x0002_ABCD),
                bit_position: Some(17),
                rank_number: Some(1),
                truncated: false,
                ..
            }
        ));
        assert!(matches!(
            blk.sections[1].detail,
            CperSectionDetail::PlatformMemory2 {
                bank: Some(3),
                device: Some(7),
                row: Some(0x0001_0002),
                col: Some(0x0000_0400),
                rank_number: Some(2),
                bit_position: Some(42),
                chip_id: Some(5),
                error_type: Some(8),
                status: Some(1),
                card_handle: Some(0x0010),
                module_handle: Some(0x001A),
                truncated: false,
                ..
            }
        ));

        let dimms = vec![sample_smbios_dimm(0x001A)];
        assert_eq!(
            correlate_cper_dimm(Some(0x001A), &dimms),
            Some(dimms[0].clone())
        );
        assert_eq!(correlate_cper_dimm(Some(0x9999), &dimms), None);

        let evs = cper_block_to_fault_events(&blk, "bert", &dimms);
        assert_eq!(evs[0].code, "CPER_MEM_UE");
        assert_eq!(evs[0].severity, Severity::Fatal);
        assert_eq!(evs[0].details["row_extended"], 0x0002_ABCD);
        assert_eq!(evs[0].details["bit_position"], 17);
        assert_eq!(evs[0].details["rank_number"], 1);
        assert_eq!(evs[0].details["error_type_name"], "ScrubUncorrected");
        assert_eq!(evs[0].details["bank_locator"], "NODE 0");
        assert_eq!(evs[0].details["manufacturer"], "SimVendor");

        assert_eq!(evs[1].code, "CPER_MEM_UE");
        assert_eq!(evs[1].severity, Severity::Fatal);
        assert_eq!(evs[1].details["error_type_name"], "ParityError");
        assert_eq!(evs[1].details["rank_number"], 2);
        assert_eq!(evs[1].details["bit_position"], 42);
        assert_eq!(evs[1].details["dimm_locator"], "DIMM_A1");
        assert_eq!(evs[1].details["serial_number"], "SN-SIM-0001");
    }

    #[test]
    fn pcie_port_types_full_96b_aer_severities_and_partial_truncation() {
        assert_eq!(decode_pcie_port_type(0), "Endpoint");
        assert_eq!(decode_pcie_port_type(1), "LegacyEndpoint");
        assert_eq!(decode_pcie_port_type(4), "RootPort");
        assert_eq!(decode_pcie_port_type(5), "UpstreamSwitch");
        assert_eq!(decode_pcie_port_type(6), "DownstreamSwitch");
        assert_eq!(decode_pcie_port_type(7), "PCIeToPCI");
        assert_eq!(decode_pcie_port_type(8), "PCIToPCIe");
        assert_eq!(decode_pcie_port_type(9), "RCiEP");
        assert_eq!(decode_pcie_port_type(10), "RCEC");
        assert_eq!(decode_pcie_port_type(99), "Unknown");

        let uncor_flags = decode_aer_uncor_flags((1 << 4) | (1 << 5) | (1 << 14) | (1 << 20));
        assert_eq!(
            uncor_flags,
            vec![
                "DataLinkProtocolError",
                "SurpriseDown",
                "CompletionTimeout",
                "UnsupportedRequest"
            ]
        );
        let cor_flags = decode_aer_cor_flags((1 << 0) | (1 << 6) | (1 << 7) | (1 << 13));
        assert_eq!(
            cor_flags,
            vec!["ReceiverError", "BadTLP", "BadDLLP", "AdvisoryNonFatal"]
        );

        let build_pcie = |aer_uncor: u32, aer_sev: u32, aer_cor: u32| -> Vec<u8> {
            let mut p = vec![0u8; 208];
            let val = 0xFFu64; // bits 0..=7 all valid
            p[0..8].copy_from_slice(&val.to_le_bytes());
            p[8..12].copy_from_slice(&4u32.to_le_bytes()); // RootPort
            p[12] = 0x00; // minor 0
            p[13] = 0x05; // major 5 (PCIe 5.0)
            p[16..18].copy_from_slice(&0x0047u16.to_le_bytes()); // command
            p[18..20].copy_from_slice(&0x0010u16.to_le_bytes()); // status
            p[24..26].copy_from_slice(&0x10DEu16.to_le_bytes());
            p[26..28].copy_from_slice(&0x2684u16.to_le_bytes());
            p[28..31].copy_from_slice(&[0x00, 0x00, 0x03]);
            p[31] = 2; // fn
            p[32] = 0x10; // dev
            p[33..35].copy_from_slice(&0x0002u16.to_le_bytes()); // seg
            p[35] = 0x4A; // primary bus
            p[36] = 0x4B; // secondary bus
            p[37..39].copy_from_slice(&0x0018u16.to_le_bytes()); // slot
            p[40..48].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes()); // dsn
            p[48..50].copy_from_slice(&0x0200u16.to_le_bytes()); // bridge sec status
            p[50..52].copy_from_slice(&0x0003u16.to_le_bytes()); // bridge ctrl
            p[116..120].copy_from_slice(&aer_uncor.to_le_bytes());
            p[120..124].copy_from_slice(&0x0000_0000u32.to_le_bytes());
            p[124..128].copy_from_slice(&aer_sev.to_le_bytes());
            p[128..132].copy_from_slice(&aer_cor.to_le_bytes());
            p[132..136].copy_from_slice(&0x0000_0000u32.to_le_bytes());
            p[136..140].copy_from_slice(&0x0000_00A5u32.to_le_bytes()); // cap & ctrl
            p[140..144].copy_from_slice(&0x1111_1111u32.to_le_bytes());
            p[144..148].copy_from_slice(&0x2222_2222u32.to_le_bytes());
            p[148..152].copy_from_slice(&0x3333_3333u32.to_le_bytes());
            p[152..156].copy_from_slice(&0x4444_4444u32.to_le_bytes());
            p[160..164].copy_from_slice(&0x0000_0055u32.to_le_bytes()); // root_error_status
            p
        };

        // 1. Fatal via (aer_uncor & aer_uncor_sev) != 0 even when GEDE severity=0 (Recoverable)
        let p_fatal = build_pcie(1 << 5, 1 << 5, 0);
        // 2. Non-Fatal Uncorrectable (aer_uncor != 0, severity bit = 0)
        let p_nonfatal = build_pcie(1 << 14, 0, 0);
        // 3. Corrected (aer_uncor == 0, aer_cor != 0)
        let p_cor = build_pcie(0, 0, (1 << 0) | (1 << 6));
        // 4. Partial 60B payload with bit 7 (AER) set -> truncated=true, BDF still decoded!
        let p_partial = p_fatal[..60].to_vec();

        let mut entries = Vec::new();
        entries.extend_from_slice(&build_gede(GUID_PCIE_ERROR, 0, 0x0300, "P0", &p_fatal));
        entries.extend_from_slice(&build_gede(GUID_PCIE_ERROR, 2, 0x0300, "P1", &p_nonfatal));
        entries.extend_from_slice(&build_gede(GUID_PCIE_ERROR, 2, 0x0300, "P2", &p_cor));
        entries.extend_from_slice(&build_gede(GUID_PCIE_ERROR, 0, 0x0300, "P3", &p_partial));

        let blk = parse_cper_status_block(&wrap_status_block(4u32 << 4, 1, &entries)).unwrap();
        let evs = cper_block_to_fault_events(&blk, "ghes", &[]);

        assert_eq!(evs[0].code, "CPER_PCIE_FATAL");
        assert_eq!(evs[0].severity, Severity::Fatal);
        assert_eq!(evs[0].details["bdf"], "0002:4a:10.2");
        assert_eq!(evs[0].details["version_major"], 5);
        assert_eq!(evs[0].details["version_minor"], 0);
        assert_eq!(evs[0].details["root_error_status"], 0x55);
        assert_eq!(
            evs[0].details["header_log"],
            serde_json::json!([
                0x1111_1111u32,
                0x2222_2222u32,
                0x3333_3333u32,
                0x4444_4444u32
            ])
        );
        assert!(evs[0].summary.contains("SurpriseDown"));
        assert_eq!(evs[0].details["truncated"], false);

        assert_eq!(evs[1].code, "CPER_PCIE_NONFATAL");
        assert_eq!(evs[1].severity, Severity::Error);
        assert!(evs[1].summary.contains("CompletionTimeout"));

        assert_eq!(evs[2].code, "CPER_PCIE_CORRECTED");
        assert_eq!(evs[2].severity, Severity::Warning);
        assert!(evs[2].summary.contains("ReceiverError"));
        assert!(evs[2].summary.contains("BadTLP"));

        assert_eq!(evs[3].code, "CPER_PCIE_NONFATAL");
        assert_eq!(evs[3].details["bdf"], "0002:4a:10.2");
        assert_eq!(evs[3].details["truncated"], true);
        assert!(evs[3].details["aer_uncor"].is_null());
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
        assert_eq!(evs[1].code, "CPER_PCIE_NONFATAL");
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
            GUID_PLATFORM_MEMORY2_ALT,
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

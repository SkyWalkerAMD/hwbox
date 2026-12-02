//! 256-byte fixed-size little-endian wire & blackbox frame (`hwbox-ingest-v1`).

use std::fmt;

use crate::api::sanitize_control_chars;
pub use crate::hash::{boot_id_hash, fnv1a_64};

pub const FRAME_SIZE: usize = 256;
pub const FRAME_MAGIC: [u8; 4] = *b"HWBX";
pub const FRAME_VERSION: u16 = 1;

pub const FRAME_TYPE_TELEMETRY: u16 = 1;
pub const FRAME_TYPE_MARKER: u16 = 2;
pub const FRAME_TYPE_FAULT_PULSE: u16 = 3;

pub const PROVIDER_UNKNOWN: u8 = 0;
pub const PROVIDER_INGEST: u8 = 1;
pub const PROVIDER_EXEC_JSON: u8 = 2;
pub const PROVIDER_TURBOSTAT: u8 = 3;
pub const PROVIDER_SENSORS: u8 = 4;
pub const PROVIDER_NATIVE: u8 = 5;

pub const PROVIDER_STATE_OK: u8 = 0;
pub const PROVIDER_STATE_DEGRADED: u8 = 1;
pub const PROVIDER_STATE_FALLBACK: u8 = 2;

/// Canonical lowercase string name for a frame `provider_kind` code.
pub fn provider_kind_name(kind: u8) -> &'static str {
    match kind {
        PROVIDER_INGEST => "ingest",
        PROVIDER_EXEC_JSON => "exec_json",
        PROVIDER_TURBOSTAT => "turbostat",
        PROVIDER_SENSORS => "sensors",
        PROVIDER_NATIVE => "native",
        _ => "unknown",
    }
}

/// Canonical lowercase string name for a frame `provider_state` code.
pub fn provider_state_name(state: u8) -> &'static str {
    match state {
        PROVIDER_STATE_OK => "ok",
        PROVIDER_STATE_DEGRADED => "degraded",
        PROVIDER_STATE_FALLBACK => "fallback",
        _ => "degraded",
    }
}

pub const PRESENCE_PKG_POWER: u64 = 1 << 0;
pub const PRESENCE_DRAM_POWER: u64 = 1 << 1;
pub const PRESENCE_PSU_INPUT: u64 = 1 << 2;
pub const PRESENCE_CPU_TEMP: u64 = 1 << 3;
pub const PRESENCE_TJMAX: u64 = 1 << 4;
pub const PRESENCE_DIMM_TEMP: u64 = 1 << 5;
pub const PRESENCE_VRM_TEMP: u64 = 1 << 6;
pub const PRESENCE_CORE_MHZ_AVG: u64 = 1 << 7;
pub const PRESENCE_CORE_MHZ_MAX: u64 = 1 << 8;
pub const PRESENCE_VCORE: u64 = 1 << 9;
pub const PRESENCE_UNCORE_MHZ: u64 = 1 << 10;
pub const PRESENCE_MEM_MTS: u64 = 1 << 11;
pub const PRESENCE_CPU_BUSY: u64 = 1 << 12;
pub const PRESENCE_MEM_USED: u64 = 1 << 13;
pub const PRESENCE_THROTTLE: u64 = 1 << 14;
pub const PRESENCE_EDAC_CE: u64 = 1 << 15;
pub const PRESENCE_EDAC_UE: u64 = 1 << 16;
pub const PRESENCE_PCIE_AER: u64 = 1 << 17;
pub const PRESENCE_IRQ: u64 = 1 << 18;
pub const PRESENCE_PPT_LIMIT: u64 = 1 << 19;

pub const THROTTLE_PROCHOT: u32 = 1 << 0;
pub const THROTTLE_THERMAL: u32 = 1 << 1;
pub const THROTTLE_POWER_LIMIT: u32 = 1 << 2;
pub const THROTTLE_PSU_REDUNDANCY_LOST: u32 = 1 << 3;
pub const THROTTLE_VRM_ALERT: u32 = 1 << 4;
pub const THROTTLE_FAN_FAULT: u32 = 1 << 5;

pub const MARKER_NONE: u16 = 0;
pub const MARKER_WATCH_START: u16 = 1;
pub const MARKER_SHUTDOWN_SIGNAL: u16 = 2;
pub const MARKER_PREPARE_FOR_SHUTDOWN: u16 = 3;
pub const MARKER_RUNTIME_FAULT: u16 = 4;
pub const MARKER_PROVIDER_SWITCH: u16 = 5;
pub const MARKER_CUSTOM: u16 = 6;
pub const MARKER_SERVICE_STOP: u16 = 7;

/// Typed wire marker codes carried in `IngestFrameV1.marker_code` (`offset 148..150`).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkerCode {
    None = MARKER_NONE,
    WatchStart = MARKER_WATCH_START,
    ShutdownSignal = MARKER_SHUTDOWN_SIGNAL,
    PrepareForShutdown = MARKER_PREPARE_FOR_SHUTDOWN,
    RuntimeFault = MARKER_RUNTIME_FAULT,
    ProviderSwitch = MARKER_PROVIDER_SWITCH,
    Custom = MARKER_CUSTOM,
    ServiceStop = MARKER_SERVICE_STOP,
}

impl MarkerCode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            MARKER_NONE => Some(Self::None),
            MARKER_WATCH_START => Some(Self::WatchStart),
            MARKER_SHUTDOWN_SIGNAL => Some(Self::ShutdownSignal),
            MARKER_PREPARE_FOR_SHUTDOWN => Some(Self::PrepareForShutdown),
            MARKER_RUNTIME_FAULT => Some(Self::RuntimeFault),
            MARKER_PROVIDER_SWITCH => Some(Self::ProviderSwitch),
            MARKER_CUSTOM => Some(Self::Custom),
            MARKER_SERVICE_STOP => Some(Self::ServiceStop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    InvalidLength { expected: usize, actual: usize },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u16),
    InvalidFrameType(u16),
    CrcMismatch { expected: u32, actual: u32 },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::InvalidLength { expected, actual } => {
                write!(f, "invalid frame length: expected {expected}, got {actual}")
            }
            FrameError::InvalidMagic(m) => write!(f, "invalid frame magic: {m:02x?}"),
            FrameError::UnsupportedVersion(v) => write!(f, "unsupported frame version: {v}"),
            FrameError::InvalidFrameType(t) => write!(f, "invalid frame type: {t}"),
            FrameError::CrcMismatch { expected, actual } => {
                write!(
                    f,
                    "frame CRC32 mismatch: expected 0x{expected:08x}, got 0x{actual:08x}"
                )
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// Canonical 256-byte `hwbox-ingest-v1` telemetry/marker/fault-pulse frame.
///
/// Missing metrics MUST keep their corresponding `presence_mask` bit at 0 rather
/// than fabricating a zero reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestFrameV1 {
    pub magic: [u8; 4],
    pub version: u16,
    pub frame_type: u16,
    pub flags: u32,
    pub provider_kind: u8,
    pub provider_state: u8,
    pub reserved0: [u8; 2],
    pub seq: u64,
    pub boot_id_hash: u64,
    pub mono_ns: u64,
    pub wall_ns: i64,
    pub presence_mask: u64,
    pub pkg_power_mw: u32,
    pub dram_power_mw: u32,
    pub psu_input_mw: u32,
    pub cpu_temp_max_mc: i32,
    pub tjmax_mc: i32,
    pub dimm_temp_max_mc: i32,
    pub vrm_temp_max_mc: i32,
    pub core_mhz_avg: u32,
    pub core_mhz_max: u32,
    pub vcore_mv: u32,
    pub uncore_mhz: u32,
    pub mem_mts: u32,
    pub cpu_busy_bp: u16,
    pub mem_used_bp: u16,
    pub throttle_flags: u32,
    pub edac_ce_total: u64,
    pub edac_ue_total: u64,
    pub pcie_aer_total: u64,
    pub irq_per_sec: u64,
    pub ppt_limit_mw: u32,
    pub marker_code: u16,
    pub reserved1: [u8; 2],
    pub marker_detail: [u8; 32],
    pub reserved2: [u8; 68],
    pub crc32: u32,
}

impl Default for IngestFrameV1 {
    fn default() -> Self {
        Self {
            magic: FRAME_MAGIC,
            version: FRAME_VERSION,
            frame_type: FRAME_TYPE_TELEMETRY,
            flags: 0,
            provider_kind: PROVIDER_UNKNOWN,
            provider_state: PROVIDER_STATE_OK,
            reserved0: [0; 2],
            seq: 0,
            boot_id_hash: 0,
            mono_ns: 0,
            wall_ns: 0,
            presence_mask: 0,
            pkg_power_mw: 0,
            dram_power_mw: 0,
            psu_input_mw: 0,
            cpu_temp_max_mc: 0,
            tjmax_mc: 0,
            dimm_temp_max_mc: 0,
            vrm_temp_max_mc: 0,
            core_mhz_avg: 0,
            core_mhz_max: 0,
            vcore_mv: 0,
            uncore_mhz: 0,
            mem_mts: 0,
            cpu_busy_bp: 0,
            mem_used_bp: 0,
            throttle_flags: 0,
            edac_ce_total: 0,
            edac_ue_total: 0,
            pcie_aer_total: 0,
            irq_per_sec: 0,
            ppt_limit_mw: 0,
            marker_code: MARKER_NONE,
            reserved1: [0; 2],
            marker_detail: [0; 32],
            reserved2: [0; 68],
            crc32: 0,
        }
    }
}

impl IngestFrameV1 {
    pub fn new_telemetry(seq: u64, boot_id: &str, mono_ns: u64, wall_ns: i64) -> Self {
        Self {
            frame_type: FRAME_TYPE_TELEMETRY,
            seq,
            boot_id_hash: boot_id_hash(boot_id),
            mono_ns,
            wall_ns,
            ..Self::default()
        }
    }

    pub fn new_marker(
        seq: u64,
        boot_id: &str,
        mono_ns: u64,
        wall_ns: i64,
        marker_code: u16,
        detail: &str,
    ) -> Self {
        let mut frame = Self {
            frame_type: FRAME_TYPE_MARKER,
            seq,
            boot_id_hash: boot_id_hash(boot_id),
            mono_ns,
            wall_ns,
            marker_code,
            ..Self::default()
        };
        frame.set_marker_detail(detail);
        frame
    }

    pub fn set_marker_detail(&mut self, detail: &str) {
        let clean = sanitize_control_chars(detail);
        self.marker_detail = [0u8; 32];
        let bytes = clean.as_bytes();
        let mut limit = bytes.len().min(32);
        while limit > 0 && !clean.is_char_boundary(limit) {
            limit -= 1;
        }
        self.marker_detail[..limit].copy_from_slice(&bytes[..limit]);
    }

    pub fn marker_detail_str(&self) -> String {
        let end = self
            .marker_detail
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.marker_detail.len());
        sanitize_control_chars(&String::from_utf8_lossy(&self.marker_detail[..end]))
    }

    pub fn has_presence(&self, bit: u64) -> bool {
        (self.presence_mask & bit) != 0
    }

    pub fn set_pkg_power_mw(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.pkg_power_mw = val;
                self.presence_mask |= PRESENCE_PKG_POWER;
            }
            None => {
                self.pkg_power_mw = 0;
                self.presence_mask &= !PRESENCE_PKG_POWER;
            }
        }
    }
    pub fn pkg_power_mw_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_PKG_POWER)
            .then_some(self.pkg_power_mw)
    }

    pub fn set_dram_power_mw(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.dram_power_mw = val;
                self.presence_mask |= PRESENCE_DRAM_POWER;
            }
            None => {
                self.dram_power_mw = 0;
                self.presence_mask &= !PRESENCE_DRAM_POWER;
            }
        }
    }
    pub fn dram_power_mw_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_DRAM_POWER)
            .then_some(self.dram_power_mw)
    }

    pub fn set_psu_input_mw(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.psu_input_mw = val;
                self.presence_mask |= PRESENCE_PSU_INPUT;
            }
            None => {
                self.psu_input_mw = 0;
                self.presence_mask &= !PRESENCE_PSU_INPUT;
            }
        }
    }
    pub fn psu_input_mw_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_PSU_INPUT)
            .then_some(self.psu_input_mw)
    }

    pub fn set_cpu_temp_max_mc(&mut self, v: Option<i32>) {
        match v {
            Some(val) => {
                self.cpu_temp_max_mc = val;
                self.presence_mask |= PRESENCE_CPU_TEMP;
            }
            None => {
                self.cpu_temp_max_mc = 0;
                self.presence_mask &= !PRESENCE_CPU_TEMP;
            }
        }
    }
    pub fn cpu_temp_max_mc_opt(&self) -> Option<i32> {
        self.has_presence(PRESENCE_CPU_TEMP)
            .then_some(self.cpu_temp_max_mc)
    }

    pub fn set_tjmax_mc(&mut self, v: Option<i32>) {
        match v {
            Some(val) => {
                self.tjmax_mc = val;
                self.presence_mask |= PRESENCE_TJMAX;
            }
            None => {
                self.tjmax_mc = 0;
                self.presence_mask &= !PRESENCE_TJMAX;
            }
        }
    }
    pub fn tjmax_mc_opt(&self) -> Option<i32> {
        self.has_presence(PRESENCE_TJMAX).then_some(self.tjmax_mc)
    }

    pub fn set_dimm_temp_max_mc(&mut self, v: Option<i32>) {
        match v {
            Some(val) => {
                self.dimm_temp_max_mc = val;
                self.presence_mask |= PRESENCE_DIMM_TEMP;
            }
            None => {
                self.dimm_temp_max_mc = 0;
                self.presence_mask &= !PRESENCE_DIMM_TEMP;
            }
        }
    }
    pub fn dimm_temp_max_mc_opt(&self) -> Option<i32> {
        self.has_presence(PRESENCE_DIMM_TEMP)
            .then_some(self.dimm_temp_max_mc)
    }

    pub fn set_vrm_temp_max_mc(&mut self, v: Option<i32>) {
        match v {
            Some(val) => {
                self.vrm_temp_max_mc = val;
                self.presence_mask |= PRESENCE_VRM_TEMP;
            }
            None => {
                self.vrm_temp_max_mc = 0;
                self.presence_mask &= !PRESENCE_VRM_TEMP;
            }
        }
    }
    pub fn vrm_temp_max_mc_opt(&self) -> Option<i32> {
        self.has_presence(PRESENCE_VRM_TEMP)
            .then_some(self.vrm_temp_max_mc)
    }

    pub fn set_core_mhz_avg(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.core_mhz_avg = val;
                self.presence_mask |= PRESENCE_CORE_MHZ_AVG;
            }
            None => {
                self.core_mhz_avg = 0;
                self.presence_mask &= !PRESENCE_CORE_MHZ_AVG;
            }
        }
    }
    pub fn core_mhz_avg_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_CORE_MHZ_AVG)
            .then_some(self.core_mhz_avg)
    }

    pub fn set_core_mhz_max(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.core_mhz_max = val;
                self.presence_mask |= PRESENCE_CORE_MHZ_MAX;
            }
            None => {
                self.core_mhz_max = 0;
                self.presence_mask &= !PRESENCE_CORE_MHZ_MAX;
            }
        }
    }
    pub fn core_mhz_max_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_CORE_MHZ_MAX)
            .then_some(self.core_mhz_max)
    }

    pub fn set_vcore_mv(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.vcore_mv = val;
                self.presence_mask |= PRESENCE_VCORE;
            }
            None => {
                self.vcore_mv = 0;
                self.presence_mask &= !PRESENCE_VCORE;
            }
        }
    }
    pub fn vcore_mv_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_VCORE).then_some(self.vcore_mv)
    }

    pub fn set_uncore_mhz(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.uncore_mhz = val;
                self.presence_mask |= PRESENCE_UNCORE_MHZ;
            }
            None => {
                self.uncore_mhz = 0;
                self.presence_mask &= !PRESENCE_UNCORE_MHZ;
            }
        }
    }
    pub fn uncore_mhz_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_UNCORE_MHZ)
            .then_some(self.uncore_mhz)
    }

    pub fn set_mem_mts(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.mem_mts = val;
                self.presence_mask |= PRESENCE_MEM_MTS;
            }
            None => {
                self.mem_mts = 0;
                self.presence_mask &= !PRESENCE_MEM_MTS;
            }
        }
    }
    pub fn mem_mts_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_MEM_MTS).then_some(self.mem_mts)
    }

    pub fn set_cpu_busy_bp(&mut self, v: Option<u16>) {
        match v {
            Some(val) => {
                self.cpu_busy_bp = val.min(10_000);
                self.presence_mask |= PRESENCE_CPU_BUSY;
            }
            None => {
                self.cpu_busy_bp = 0;
                self.presence_mask &= !PRESENCE_CPU_BUSY;
            }
        }
    }
    pub fn cpu_busy_bp_opt(&self) -> Option<u16> {
        self.has_presence(PRESENCE_CPU_BUSY)
            .then_some(self.cpu_busy_bp)
    }

    pub fn set_mem_used_bp(&mut self, v: Option<u16>) {
        match v {
            Some(val) => {
                self.mem_used_bp = val.min(10_000);
                self.presence_mask |= PRESENCE_MEM_USED;
            }
            None => {
                self.mem_used_bp = 0;
                self.presence_mask &= !PRESENCE_MEM_USED;
            }
        }
    }
    pub fn mem_used_bp_opt(&self) -> Option<u16> {
        self.has_presence(PRESENCE_MEM_USED)
            .then_some(self.mem_used_bp)
    }

    pub fn set_throttle_flags(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.throttle_flags = val;
                self.presence_mask |= PRESENCE_THROTTLE;
            }
            None => {
                self.throttle_flags = 0;
                self.presence_mask &= !PRESENCE_THROTTLE;
            }
        }
    }
    pub fn throttle_flags_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_THROTTLE)
            .then_some(self.throttle_flags)
    }

    pub fn set_edac_ce_total(&mut self, v: Option<u64>) {
        match v {
            Some(val) => {
                self.edac_ce_total = val;
                self.presence_mask |= PRESENCE_EDAC_CE;
            }
            None => {
                self.edac_ce_total = 0;
                self.presence_mask &= !PRESENCE_EDAC_CE;
            }
        }
    }
    pub fn edac_ce_total_opt(&self) -> Option<u64> {
        self.has_presence(PRESENCE_EDAC_CE)
            .then_some(self.edac_ce_total)
    }

    pub fn set_edac_ue_total(&mut self, v: Option<u64>) {
        match v {
            Some(val) => {
                self.edac_ue_total = val;
                self.presence_mask |= PRESENCE_EDAC_UE;
            }
            None => {
                self.edac_ue_total = 0;
                self.presence_mask &= !PRESENCE_EDAC_UE;
            }
        }
    }
    pub fn edac_ue_total_opt(&self) -> Option<u64> {
        self.has_presence(PRESENCE_EDAC_UE)
            .then_some(self.edac_ue_total)
    }

    pub fn set_pcie_aer_total(&mut self, v: Option<u64>) {
        match v {
            Some(val) => {
                self.pcie_aer_total = val;
                self.presence_mask |= PRESENCE_PCIE_AER;
            }
            None => {
                self.pcie_aer_total = 0;
                self.presence_mask &= !PRESENCE_PCIE_AER;
            }
        }
    }
    pub fn pcie_aer_total_opt(&self) -> Option<u64> {
        self.has_presence(PRESENCE_PCIE_AER)
            .then_some(self.pcie_aer_total)
    }

    pub fn set_irq_per_sec(&mut self, v: Option<u64>) {
        match v {
            Some(val) => {
                self.irq_per_sec = val;
                self.presence_mask |= PRESENCE_IRQ;
            }
            None => {
                self.irq_per_sec = 0;
                self.presence_mask &= !PRESENCE_IRQ;
            }
        }
    }
    pub fn irq_per_sec_opt(&self) -> Option<u64> {
        self.has_presence(PRESENCE_IRQ).then_some(self.irq_per_sec)
    }

    pub fn set_ppt_limit_mw(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.ppt_limit_mw = val;
                self.presence_mask |= PRESENCE_PPT_LIMIT;
            }
            None => {
                self.ppt_limit_mw = 0;
                self.presence_mask &= !PRESENCE_PPT_LIMIT;
            }
        }
    }
    pub fn ppt_limit_mw_opt(&self) -> Option<u32> {
        self.has_presence(PRESENCE_PPT_LIMIT)
            .then_some(self.ppt_limit_mw)
    }

    /// Encode this frame into its exact 256-byte little-endian wire representation
    /// with computed IEEE CRC32 in bytes `252..256`.
    pub fn encode(&self) -> [u8; FRAME_SIZE] {
        let mut buf = [0u8; FRAME_SIZE];
        buf[0..4].copy_from_slice(&FRAME_MAGIC);
        buf[4..6].copy_from_slice(&FRAME_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&self.frame_type.to_le_bytes());
        buf[8..12].copy_from_slice(&self.flags.to_le_bytes());
        buf[12] = self.provider_kind;
        buf[13] = self.provider_state;
        buf[14..16].copy_from_slice(&[0u8; 2]);
        buf[16..24].copy_from_slice(&self.seq.to_le_bytes());
        buf[24..32].copy_from_slice(&self.boot_id_hash.to_le_bytes());
        buf[32..40].copy_from_slice(&self.mono_ns.to_le_bytes());
        buf[40..48].copy_from_slice(&self.wall_ns.to_le_bytes());
        buf[48..56].copy_from_slice(&self.presence_mask.to_le_bytes());
        buf[56..60].copy_from_slice(&self.pkg_power_mw.to_le_bytes());
        buf[60..64].copy_from_slice(&self.dram_power_mw.to_le_bytes());
        buf[64..68].copy_from_slice(&self.psu_input_mw.to_le_bytes());
        buf[68..72].copy_from_slice(&self.cpu_temp_max_mc.to_le_bytes());
        buf[72..76].copy_from_slice(&self.tjmax_mc.to_le_bytes());
        buf[76..80].copy_from_slice(&self.dimm_temp_max_mc.to_le_bytes());
        buf[80..84].copy_from_slice(&self.vrm_temp_max_mc.to_le_bytes());
        buf[84..88].copy_from_slice(&self.core_mhz_avg.to_le_bytes());
        buf[88..92].copy_from_slice(&self.core_mhz_max.to_le_bytes());
        buf[92..96].copy_from_slice(&self.vcore_mv.to_le_bytes());
        buf[96..100].copy_from_slice(&self.uncore_mhz.to_le_bytes());
        buf[100..104].copy_from_slice(&self.mem_mts.to_le_bytes());
        buf[104..106].copy_from_slice(&self.cpu_busy_bp.to_le_bytes());
        buf[106..108].copy_from_slice(&self.mem_used_bp.to_le_bytes());
        buf[108..112].copy_from_slice(&self.throttle_flags.to_le_bytes());
        buf[112..120].copy_from_slice(&self.edac_ce_total.to_le_bytes());
        buf[120..128].copy_from_slice(&self.edac_ue_total.to_le_bytes());
        buf[128..136].copy_from_slice(&self.pcie_aer_total.to_le_bytes());
        buf[136..144].copy_from_slice(&self.irq_per_sec.to_le_bytes());
        buf[144..148].copy_from_slice(&self.ppt_limit_mw.to_le_bytes());
        buf[148..150].copy_from_slice(&self.marker_code.to_le_bytes());
        buf[150..152].copy_from_slice(&[0u8; 2]);
        buf[152..184].copy_from_slice(&self.marker_detail);
        buf[184..252].copy_from_slice(&[0u8; 68]);
        let crc = crc32fast::hash(&buf[0..252]);
        buf[252..256].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    /// Decode and verify a 256-byte wire frame using bounds-checked LE reads only.
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() != FRAME_SIZE {
            return Err(FrameError::InvalidLength {
                expected: FRAME_SIZE,
                actual: buf.len(),
            });
        }
        let magic = [buf[0], buf[1], buf[2], buf[3]];
        if magic != FRAME_MAGIC {
            return Err(FrameError::InvalidMagic(magic));
        }
        let version = read_u16_le(buf, 4);
        if version != FRAME_VERSION {
            return Err(FrameError::UnsupportedVersion(version));
        }
        let stored_crc = read_u32_le(buf, 252);
        let computed_crc = crc32fast::hash(&buf[0..252]);
        if stored_crc != computed_crc {
            return Err(FrameError::CrcMismatch {
                expected: computed_crc,
                actual: stored_crc,
            });
        }
        let frame_type = read_u16_le(buf, 6);
        if !matches!(
            frame_type,
            FRAME_TYPE_TELEMETRY | FRAME_TYPE_MARKER | FRAME_TYPE_FAULT_PULSE
        ) {
            return Err(FrameError::InvalidFrameType(frame_type));
        }
        let mut marker_detail = [0u8; 32];
        marker_detail.copy_from_slice(&buf[152..184]);
        let mut reserved2 = [0u8; 68];
        reserved2.copy_from_slice(&buf[184..252]);

        Ok(Self {
            magic,
            version,
            frame_type,
            flags: read_u32_le(buf, 8),
            provider_kind: buf[12],
            provider_state: buf[13],
            reserved0: [buf[14], buf[15]],
            seq: read_u64_le(buf, 16),
            boot_id_hash: read_u64_le(buf, 24),
            mono_ns: read_u64_le(buf, 32),
            wall_ns: read_i64_le(buf, 40),
            presence_mask: read_u64_le(buf, 48),
            pkg_power_mw: read_u32_le(buf, 56),
            dram_power_mw: read_u32_le(buf, 60),
            psu_input_mw: read_u32_le(buf, 64),
            cpu_temp_max_mc: read_i32_le(buf, 68),
            tjmax_mc: read_i32_le(buf, 72),
            dimm_temp_max_mc: read_i32_le(buf, 76),
            vrm_temp_max_mc: read_i32_le(buf, 80),
            core_mhz_avg: read_u32_le(buf, 84),
            core_mhz_max: read_u32_le(buf, 88),
            vcore_mv: read_u32_le(buf, 92),
            uncore_mhz: read_u32_le(buf, 96),
            mem_mts: read_u32_le(buf, 100),
            cpu_busy_bp: read_u16_le(buf, 104),
            mem_used_bp: read_u16_le(buf, 106),
            throttle_flags: read_u32_le(buf, 108),
            edac_ce_total: read_u64_le(buf, 112),
            edac_ue_total: read_u64_le(buf, 120),
            pcie_aer_total: read_u64_le(buf, 128),
            irq_per_sec: read_u64_le(buf, 136),
            ppt_limit_mw: read_u32_le(buf, 144),
            marker_code: read_u16_le(buf, 148),
            reserved1: [buf[150], buf[151]],
            marker_detail,
            reserved2,
            crc32: stored_crc,
        })
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn read_i64_le(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_crc_verification() {
        let mut f = IngestFrameV1::new_telemetry(
            42,
            "11111111-2222-3333-4444-555555555555",
            1_000_000_000,
            1_700_000_000_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(285_500));
        f.set_cpu_temp_max_mc(Some(84_250));
        f.set_tjmax_mc(Some(100_000));
        f.set_vcore_mv(Some(1_180));
        f.set_dram_power_mw(None);
        f.set_marker_detail("hello\x00world\n");

        let raw = f.encode();
        assert_eq!(raw.len(), 256);
        let decoded = IngestFrameV1::decode(&raw).expect("valid frame");
        assert_eq!(decoded.seq, 42);
        assert_eq!(decoded.pkg_power_mw_opt(), Some(285_500));
        assert_eq!(decoded.dram_power_mw_opt(), None);
        assert_eq!(decoded.cpu_temp_max_mc_opt(), Some(84_250));
        assert_eq!(decoded.tjmax_mc_opt(), Some(100_000));
        assert_eq!(decoded.vcore_mv_opt(), Some(1_180));
        assert_eq!(decoded.marker_detail_str(), "hello\u{FFFD}world\u{FFFD}");

        // Flip 1 bit -> CRC mismatch
        let mut corrupted = raw;
        corrupted[60] ^= 0x01;
        assert!(matches!(
            IngestFrameV1::decode(&corrupted),
            Err(FrameError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn provider_kind_and_state_name_mappings() {
        assert_eq!(provider_kind_name(PROVIDER_UNKNOWN), "unknown");
        assert_eq!(provider_kind_name(PROVIDER_INGEST), "ingest");
        assert_eq!(provider_kind_name(PROVIDER_EXEC_JSON), "exec_json");
        assert_eq!(provider_kind_name(PROVIDER_TURBOSTAT), "turbostat");
        assert_eq!(provider_kind_name(PROVIDER_SENSORS), "sensors");
        assert_eq!(provider_kind_name(PROVIDER_NATIVE), "native");
        assert_eq!(provider_kind_name(99), "unknown");

        assert_eq!(provider_state_name(PROVIDER_STATE_OK), "ok");
        assert_eq!(provider_state_name(PROVIDER_STATE_DEGRADED), "degraded");
        assert_eq!(provider_state_name(PROVIDER_STATE_FALLBACK), "fallback");
        assert_eq!(provider_state_name(99), "degraded");
    }

    #[test]
    fn canonical_c_header_vector_and_offset_parity() {
        let mut f = IngestFrameV1::new_telemetry(
            42,
            "11111111-2222-3333-4444-555555555555",
            1_000_000_000,
            1_700_000_000_000_000_000,
        );
        f.provider_kind = PROVIDER_NATIVE;
        f.provider_state = PROVIDER_STATE_OK;
        f.set_pkg_power_mw(Some(285_500));
        f.set_cpu_temp_max_mc(Some(84_250));
        f.set_tjmax_mc(Some(100_000));
        f.set_vcore_mv(Some(1_180));

        let raw = f.encode();
        let decoded = IngestFrameV1::decode(&raw).expect("canonical vector must decode");
        assert_eq!(decoded.boot_id_hash, 0x5ff5_6bf0_5c1d_58f9);
        assert_eq!(decoded.presence_mask, 0x0000_0000_0000_0219);
        assert_eq!(decoded.crc32, 0x1446_ed07);

        // Verify C header `schemas/ingest-v1.h` declares exact matching size and all 37 field offsets.
        let header = include_str!("../../../schemas/ingest-v1.h");
        assert!(
            header.contains("_Static_assert(sizeof(hwbox_ingest_frame_v1_t) == 256,"),
            "ingest-v1.h missing 256-byte size static assertion"
        );
        let expected_fields: &[(&str, usize, usize)] = &[
            ("magic", 0, 4),
            ("version", 4, 2),
            ("frame_type", 6, 2),
            ("flags", 8, 4),
            ("provider_kind", 12, 1),
            ("provider_state", 13, 1),
            ("reserved0", 14, 2),
            ("seq", 16, 8),
            ("boot_id_hash", 24, 8),
            ("mono_ns", 32, 8),
            ("wall_ns", 40, 8),
            ("presence_mask", 48, 8),
            ("pkg_power_mw", 56, 4),
            ("dram_power_mw", 60, 4),
            ("psu_input_mw", 64, 4),
            ("cpu_temp_max_mc", 68, 4),
            ("tjmax_mc", 72, 4),
            ("dimm_temp_max_mc", 76, 4),
            ("vrm_temp_max_mc", 80, 4),
            ("core_mhz_avg", 84, 4),
            ("core_mhz_max", 88, 4),
            ("vcore_mv", 92, 4),
            ("uncore_mhz", 96, 4),
            ("mem_mts", 100, 4),
            ("cpu_busy_bp", 104, 2),
            ("mem_used_bp", 106, 2),
            ("throttle_flags", 108, 4),
            ("edac_ce_total", 112, 8),
            ("edac_ue_total", 120, 8),
            ("pcie_aer_total", 128, 8),
            ("irq_per_sec", 136, 8),
            ("ppt_limit_mw", 144, 4),
            ("marker_code", 148, 2),
            ("reserved1", 150, 2),
            ("marker_detail", 152, 32),
            ("reserved2", 184, 68),
            ("crc32", 252, 4),
        ];

        // Parse C struct body to ensure declared field order and sizes sum to 256 with natural alignment.
        let body_start = header
            .find("typedef struct hwbox_ingest_frame_v1 {")
            .expect("struct start");
        let body_end = header[body_start..]
            .find("} hwbox_ingest_frame_v1_t;")
            .expect("struct end")
            + body_start;
        let struct_body = &header[body_start..body_end];
        let mut computed_offset = 0usize;
        let mut parsed_fields: Vec<(String, usize)> = Vec::new();
        for line in struct_body.lines().skip(1) {
            let trimmed = line.split("/*").next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let stmt = trimmed.trim_end_matches(';').trim();
            let mut parts = stmt.split_whitespace();
            let ty = parts.next().expect("field type");
            let name_spec = parts.next().expect("field name");
            let (elem_size, align) = match ty {
                "uint8_t" => (1, 1),
                "uint16_t" => (2, 2),
                "uint32_t" | "int32_t" => (4, 4),
                "uint64_t" | "int64_t" => (8, 8),
                other => panic!("unexpected C type in ingest-v1.h: {other}"),
            };
            let (fname, count) = if let Some(idx) = name_spec.find('[') {
                let n = &name_spec[..idx];
                let cnt: usize = name_spec[idx + 1..name_spec.len() - 1]
                    .parse()
                    .expect("array len");
                (n.to_string(), cnt)
            } else {
                (name_spec.to_string(), 1)
            };
            assert_eq!(
                computed_offset % align,
                0,
                "implicit padding before C field {fname} at offset {computed_offset}"
            );
            parsed_fields.push((fname, computed_offset));
            computed_offset += elem_size * count;
        }
        assert_eq!(
            computed_offset, FRAME_SIZE,
            "C struct total size must be 256"
        );
        assert_eq!(parsed_fields.len(), expected_fields.len());

        for ((parsed_name, parsed_off), &(exp_name, exp_off, _exp_sz)) in
            parsed_fields.iter().zip(expected_fields.iter())
        {
            assert_eq!(parsed_name, exp_name, "field order mismatch in ingest-v1.h");
            assert_eq!(
                *parsed_off, exp_off,
                "computed offset mismatch for {exp_name} in ingest-v1.h"
            );
            let needle = format!(
                "_Static_assert(offsetof(hwbox_ingest_frame_v1_t, {exp_name}) == {exp_off},"
            );
            assert!(
                header.contains(&needle),
                "ingest-v1.h missing static offset assertion: {needle}"
            );
        }

        // Verify marker code enum & C header parity (0..=7, including MARKER_SERVICE_STOP = 7).
        assert_eq!(MarkerCode::ServiceStop.as_u16(), 7);
        assert_eq!(MARKER_SERVICE_STOP, 7);
        assert_eq!(MarkerCode::from_u16(7), Some(MarkerCode::ServiceStop));
        assert_eq!(MarkerCode::from_u16(8), None);
        let expected_markers: &[(&str, u16, MarkerCode)] = &[
            ("HWBOX_MARKER_NONE", MARKER_NONE, MarkerCode::None),
            (
                "HWBOX_MARKER_WATCH_START",
                MARKER_WATCH_START,
                MarkerCode::WatchStart,
            ),
            (
                "HWBOX_MARKER_SHUTDOWN_SIGNAL",
                MARKER_SHUTDOWN_SIGNAL,
                MarkerCode::ShutdownSignal,
            ),
            (
                "HWBOX_MARKER_PREPARE_FOR_SHUTDOWN",
                MARKER_PREPARE_FOR_SHUTDOWN,
                MarkerCode::PrepareForShutdown,
            ),
            (
                "HWBOX_MARKER_RUNTIME_FAULT",
                MARKER_RUNTIME_FAULT,
                MarkerCode::RuntimeFault,
            ),
            (
                "HWBOX_MARKER_PROVIDER_SWITCH",
                MARKER_PROVIDER_SWITCH,
                MarkerCode::ProviderSwitch,
            ),
            ("HWBOX_MARKER_CUSTOM", MARKER_CUSTOM, MarkerCode::Custom),
            (
                "HWBOX_MARKER_SERVICE_STOP",
                MARKER_SERVICE_STOP,
                MarkerCode::ServiceStop,
            ),
        ];
        for &(macro_name, val, variant) in expected_markers {
            assert_eq!(variant.as_u16(), val);
            assert_eq!(MarkerCode::from_u16(val), Some(variant));
            let found = header.lines().any(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                parts.len() >= 3
                    && parts[0] == "#define"
                    && parts[1] == macro_name
                    && parts[2] == format!("{val}u")
            });
            assert!(
                found,
                "ingest-v1.h missing or mismatched #define {macro_name} {val}u"
            );
        }
    }
}

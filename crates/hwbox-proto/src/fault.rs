//! Unified hardware fault event schema (`event-v1`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const EVENT_SCHEMA_VERSION: u32 = 1;

/// Canonical fault event codes introduced for v0.4.0 software/kernel fault classification.
pub const CODE_KERNEL_SOFTWARE_FAULT: &str = "KERNEL_SOFTWARE_FAULT";
pub const CODE_OS_SYSRQ_RESET: &str = "OS_SYSRQ_RESET";
pub const CODE_OS_OOM_KILLER: &str = "OS_OOM_KILLER";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Subsystem {
    CpuMca,
    MemoryEdac,
    PcieAer,
    StorageNvme,
    StorageBlock,
    BmcIpmi,
    AcpiCper,
    KernelCrash,
    Watchdog,
    ChipsetReset,
    ThermalPower,
    OsShutdown,
}

impl Subsystem {
    pub fn as_str(&self) -> &'static str {
        match self {
            Subsystem::CpuMca => "cpu_mca",
            Subsystem::MemoryEdac => "memory_edac",
            Subsystem::PcieAer => "pcie_aer",
            Subsystem::StorageNvme => "storage_nvme",
            Subsystem::StorageBlock => "storage_block",
            Subsystem::BmcIpmi => "bmc_ipmi",
            Subsystem::AcpiCper => "acpi_cper",
            Subsystem::KernelCrash => "kernel_crash",
            Subsystem::Watchdog => "watchdog",
            Subsystem::ChipsetReset => "chipset_reset",
            Subsystem::ThermalPower => "thermal_power",
            Subsystem::OsShutdown => "os_shutdown",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "cpu_mca" => Some(Self::CpuMca),
            "memory_edac" => Some(Self::MemoryEdac),
            "pcie_aer" => Some(Self::PcieAer),
            "storage_nvme" => Some(Self::StorageNvme),
            "storage_block" => Some(Self::StorageBlock),
            "bmc_ipmi" => Some(Self::BmcIpmi),
            "acpi_cper" => Some(Self::AcpiCper),
            "kernel_crash" => Some(Self::KernelCrash),
            "watchdog" => Some(Self::Watchdog),
            "chipset_reset" => Some(Self::ChipsetReset),
            "thermal_power" => Some(Self::ThermalPower),
            "os_shutdown" => Some(Self::OsShutdown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Fatal,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
            Severity::Fatal => "fatal",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "fatal" => Some(Self::Fatal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum CorrelationKey {
    PcieBdf(String),
    SmbiosHandle(u16),
    DimmLocator(String),
    CpuSocket(u32),
    BootId(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FaultEvent {
    pub schema_version: u32,
    pub event_id: String,
    pub timestamp_ns: Option<i64>,
    pub aligned_ts_s: Option<i64>,
    pub clock_delta_s: Option<i64>,
    pub subsystem: Subsystem,
    pub severity: Severity,
    pub code: String,
    pub summary: String,
    pub correlation_keys: Vec<CorrelationKey>,
    pub details: Value,
    pub raw_hex: Option<String>,
}

impl FaultEvent {
    pub fn new(
        event_id: impl Into<String>,
        subsystem: Subsystem,
        severity: Severity,
        code: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: EVENT_SCHEMA_VERSION,
            event_id: event_id.into(),
            timestamp_ns: None,
            aligned_ts_s: None,
            clock_delta_s: None,
            subsystem,
            severity,
            code: code.into(),
            summary: summary.into(),
            correlation_keys: Vec::new(),
            details: serde_json::json!({}),
            raw_hex: None,
        }
    }
}

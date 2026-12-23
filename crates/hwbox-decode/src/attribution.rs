//! Deterministic 4-way fault attribution engine (`software_kernel`, `hardware_oc_suspected`,
//! `hardware_stock_defect`, `external_ops`, or `indeterminate`).
//!
//! Uses a transparent integer scoring matrix with auditable signed evidence entries.

use hwbox_proto::fault::{
    FaultEvent, Severity, Subsystem, CODE_KERNEL_SOFTWARE_FAULT, CODE_OS_OOM_KILLER,
    CODE_OS_SYSRQ_RESET,
};
use hwbox_proto::report::{
    AttributionAssessment, AttributionClass, AttributionEvidence, AttributionScores,
    BlackboxTailSummary, Confidence, HardwareHealthSummary, HealthState, HistoryPattern,
    LoadWaveform, McaDomain, McaFaultRecord, OcPosture, OcPostureStatus, RebootCategory,
    SoftwareFaultKind, SoftwareFaultRecord, UserspaceCrashSummary, Verdict, VerdictPriority,
};

use crate::classifier::is_out_of_boot_window_bmc_sel;

/// All diagnostic artifacts consumed by [`assess_attribution`].
#[derive(Debug, Clone)]
pub struct AttributionInput<'a> {
    pub verdict: &'a Verdict,
    pub events: &'a [FaultEvent],
    pub software_faults: &'a [SoftwareFaultRecord],
    pub mca_faults: &'a [McaFaultRecord],
    pub oc_posture: Option<&'a OcPosture>,
    pub hardware_health: Option<&'a HardwareHealthSummary>,
    pub blackbox_tail: Option<&'a BlackboxTailSummary>,
    pub history_pattern: Option<&'a HistoryPattern>,
    pub userspace_crashes: Option<&'a UserspaceCrashSummary>,
}

fn is_deasserted(ev: &FaultEvent) -> bool {
    ev.details
        .get("is_deassert")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn is_static_baseline_info(ev: &FaultEvent) -> bool {
    if ev.severity != Severity::Info {
        return false;
    }
    ev.code == "PCIE_LINK_WIDTH_STATIC_MISMATCH"
        || ev.details.get("static_zero_aer").and_then(|v| v.as_bool()) == Some(true)
        || ev.details.get("mode").and_then(|v| v.as_str()) == Some("static_baseline")
        || ev.code == "BLOCK_IOERR_CNT"
        || ev.code == "EDAC_COUNTER_RESET"
        || ev.code == "PCIE_AER_COUNTER_RESET"
        || ev.code == "BLOCK_IOERR_COUNTER_RESET"
}

fn is_edac_ue_event(ev: &FaultEvent, upper: &str) -> bool {
    if is_deasserted(ev) || is_static_baseline_info(ev) {
        return false;
    }
    matches!(
        upper,
        "EDAC_MEM_UE"
            | "EDAC_UE_EXISTING"
            | "CPER_MEM_UE"
            | "CPER_MEMORY_UNCORRECTED"
            | "IPMI_SEL_OEM_MEM_UE"
            | "KMSG_EDAC_UE"
            | "KMSG_HWPOISON"
            | "IPMI_SEL_MEM_PARITY"
    ) || upper.contains("MEM_UE")
        || upper.contains("MEMORY_UE")
        || upper.contains("ECC_UE")
}

fn is_pcie_fatal_event(ev: &FaultEvent, upper: &str) -> bool {
    if is_deasserted(ev) || is_static_baseline_info(ev) {
        return false;
    }
    matches!(
        upper,
        "PCIE_AER_FATAL"
            | "CPER_PCIE_FATAL"
            | "CPER_PCIE_NONFATAL"
            | "IPMI_SEL_OEM_PCIE_FATAL"
            | "KMSG_PCIE_AER_FATAL"
            | "KMSG_PCIE_DPC"
            | "IPMI_SEL_PCI_SERR"
    ) || (ev.subsystem == Subsystem::PcieAer && ev.severity == Severity::Fatal)
}

fn is_nvme_error_event(ev: &FaultEvent, upper: &str) -> bool {
    if is_deasserted(ev) || is_static_baseline_info(ev) {
        return false;
    }
    (ev.subsystem == Subsystem::StorageNvme && ev.severity >= Severity::Error)
        || matches!(
            upper,
            "NVME_MEDIA_ERRORS" | "NVME_SMART_CRITICAL_WARNING" | "KMSG_NVME_ERROR"
        )
        || (ev.subsystem == Subsystem::StorageBlock && ev.severity >= Severity::Fatal)
}

fn is_psu_fault_event(ev: &FaultEvent, upper: &str) -> bool {
    if is_deasserted(ev) || is_static_baseline_info(ev) {
        return false;
    }
    upper == "IPMI_SEL_OEM_PSU_FAIL"
        || upper.contains("POWER_OVERLOAD")
        || upper.contains("POWER_FAULT")
        || upper.contains("PSU_FAILURE")
        || upper.contains("PSU_FAULT")
        || upper.contains("PSU_REDUNDANCY_LOST")
        || upper.contains("POWER_SUPPLY_FAIL")
}

fn is_thermtrip_event(ev: &FaultEvent, upper: &str) -> bool {
    if is_deasserted(ev) || is_static_baseline_info(ev) {
        return false;
    }
    upper == "WATCHDOG_OVERHEAT"
        || upper == "CHIPSET_THERMAL_TRIP"
        || upper == "IPMI_SEL_OEM_THERMAL_TRIP"
        || upper.contains("THERMTRIP")
        || upper.contains("THERMAL_TRIP")
        || upper == "IPMI_SEL_TEMP_UNR"
        || upper == "IPMI_SEL_MEM_OVERTEMP"
        || (ev.subsystem == Subsystem::ThermalPower && ev.severity == Severity::Fatal)
}

fn is_vrm_fault_event(ev: &FaultEvent, upper: &str) -> bool {
    if is_deasserted(ev) || is_static_baseline_info(ev) {
        return false;
    }
    upper == "IPMI_SEL_OEM_VRM_FAULT"
        || upper.contains("VRM_FAULT")
        || upper.contains("VRM_ALERT")
        || upper.contains("VRM_PROTECTION")
        || upper.contains("VRM_OCP")
        || upper.contains("VRM_OVERTEMP")
        || upper.contains("VR_FAULT")
        || (ev.severity == Severity::Fatal
            && matches!(
                upper,
                "IPMI_SEL_VOLT_LNR" | "IPMI_SEL_VOLT_UNR" | "IPMI_SEL_CURR_UNR"
            ))
}

fn is_core_caterr_or_sync_event(ev: &FaultEvent, upper: &str) -> bool {
    if is_deasserted(ev) || is_static_baseline_info(ev) {
        return false;
    }
    upper == "CHIPSET_AMD_SYNC_FLOOD"
        || upper.contains("SYNC_FLOOD")
        || upper.contains("SYNCFLOOD")
        || upper == "CHIPSET_AMD_TRIPLE_FAULT"
        || upper == "IPMI_SEL_OEM_CPU_IERR"
        || upper.contains("CATERR")
        || upper.contains("IERR")
}

fn is_p2_hw_fatal_event(ev: &FaultEvent, upper: &str) -> bool {
    if is_deasserted(ev) || is_static_baseline_info(ev) {
        return false;
    }
    is_edac_ue_event(ev, upper)
        || is_pcie_fatal_event(ev, upper)
        || is_core_caterr_or_sync_event(ev, upper)
        || matches!(
            upper,
            "CPER_IA32_MCA_FATAL"
                | "CPER_IA32_X64_UNCORRECTED"
                | "KMSG_MCE_FATAL"
                | "IPMI_SEL_PROC_MCE"
                | "IPMI_SEL_BUS_FATAL_ERR"
                | "IPMI_SEL_BUS_UNCORR_ERR"
                | "IPMI_SEL_BUS_TIMEOUT"
        )
        || upper.contains("MCERR")
        || (ev.subsystem == Subsystem::AcpiCper
            && ev.severity == Severity::Fatal
            && !upper.contains("CORRECTED")
            && !upper.ends_with("_CE"))
        || (ev.subsystem == Subsystem::CpuMca && ev.severity == Severity::Fatal)
}

fn push_evidence(
    evidence: &mut Vec<AttributionEvidence>,
    score: &mut i32,
    target: &str,
    delta: i32,
    code: &str,
    reason: impl Into<String>,
) {
    *score += delta;
    evidence.push(AttributionEvidence {
        target: target.to_string(),
        delta,
        code: code.to_string(),
        reason: reason.into(),
    });
}

/// Evaluate deterministic 4-way fault attribution (`software_kernel`, `hardware_oc_suspected`,
/// `hardware_stock_defect`, `external_ops`, or `indeterminate`).
pub fn assess_attribution(input: &AttributionInput<'_>) -> AttributionAssessment {
    let mut evidence: Vec<AttributionEvidence> = Vec::new();
    let mut sw_score: i32 = 0;
    let mut oc_score: i32 = 0;
    let mut stock_score: i32 = 0;
    let mut ops_score: i32 = 0;

    let mut any_edac_ue = false;
    let mut any_pcie_fatal = false;
    let mut any_nvme_err = false;
    let mut any_psu_fault = false;
    let mut any_thermtrip = false;
    let mut any_vrm_fault = false;
    let mut any_p2_hw_fatal = false;
    let mut any_core_caterr_sync = false;
    let mut any_sw_fatal_event = false;
    let mut any_oom_event = false;
    let mut any_sysrq_event = false;

    for ev in input.events {
        if is_out_of_boot_window_bmc_sel(ev, None, None) {
            continue;
        }
        let upper = ev.code.to_ascii_uppercase();
        if is_edac_ue_event(ev, &upper) {
            any_edac_ue = true;
        }
        if is_pcie_fatal_event(ev, &upper) {
            any_pcie_fatal = true;
        }
        if is_nvme_error_event(ev, &upper) {
            any_nvme_err = true;
        }
        if is_psu_fault_event(ev, &upper) {
            any_psu_fault = true;
        }
        if is_thermtrip_event(ev, &upper) {
            any_thermtrip = true;
        }
        if is_vrm_fault_event(ev, &upper) {
            any_vrm_fault = true;
        }
        if is_p2_hw_fatal_event(ev, &upper) {
            any_p2_hw_fatal = true;
        }
        if is_core_caterr_or_sync_event(ev, &upper) {
            any_core_caterr_sync = true;
        }
        if matches!(
            upper.as_str(),
            CODE_KERNEL_SOFTWARE_FAULT
                | "KERNEL_PANIC"
                | "KERNEL_OOPS"
                | "KMSG_HARD_LOCKUP"
                | "KMSG_SOFT_LOCKUP"
                | "KMSG_RCU_STALL"
                | "KMSG_HUNG_TASK"
        ) {
            any_sw_fatal_event = true;
        }
        if upper == CODE_OS_OOM_KILLER || upper == "KMSG_OOM_KILLER" {
            any_oom_event = true;
        }
        if upper == CODE_OS_SYSRQ_RESET {
            any_sysrq_event = true;
        }
    }

    let has_uncorrected_mca = input.mca_faults.iter().any(|m| m.uncorrected);
    let has_core_mca = input
        .mca_faults
        .iter()
        .any(|m| m.domain == McaDomain::CoreCacheInterconnect);
    let has_peripheral_mca = input.mca_faults.iter().any(|m| {
        matches!(
            m.domain,
            McaDomain::MemoryChannel | McaDomain::PcieIoPeripheral | McaDomain::PowerThermal
        )
    });

    let waveform = input.blackbox_tail.and_then(|t| t.load_waveform);
    let oc_status = input
        .oc_posture
        .map(|p| p.status)
        .unwrap_or(OcPostureStatus::Unknown);
    let is_partial_stock = oc_status == OcPostureStatus::Stock
        && input.oc_posture.and_then(|p| p.power_baseline_observed) == Some(false);
    let is_oc_posture_active = matches!(
        oc_status,
        OcPostureStatus::Overclocked
            | OcPostureStatus::UndervoltedOrCo
            | OcPostureStatus::PowerUnlocked
    );
    let has_oc_load_waveform = matches!(
        waveform,
        Some(LoadWaveform::SteadyHighLoad | LoadWaveform::TransientLoadDrop)
    );

    let has_fatal_hw_fault = any_p2_hw_fatal
        || any_thermtrip
        || any_vrm_fault
        || any_psu_fault
        || has_uncorrected_mca
        || matches!(
            input.verdict.category,
            RebootCategory::ThermalTrip
                | RebootCategory::VrmProtection
                | RebootCategory::PsuFailure
                | RebootCategory::HwMceFatal
                | RebootCategory::MemoryEccUe
                | RebootCategory::PcieFatal
                | RebootCategory::SyncFlood
        );

    let fatal_sw_records: Vec<&SoftwareFaultRecord> = input
        .software_faults
        .iter()
        .filter(|r| r.kind.is_fatal_software_fault())
        .collect();
    let all_fatal_sw_are_sdc =
        !fatal_sw_records.is_empty() && fatal_sw_records.iter().all(|r| r.suspected_hw_corruption);

    let has_fatal_sw_fault = !fatal_sw_records.is_empty()
        || any_sw_fatal_event
        || matches!(
            input.verdict.category,
            RebootCategory::KernelPanic | RebootCategory::KernelSoftwareFault
        );

    let has_oom_killer = input
        .software_faults
        .iter()
        .any(|r| r.kind == SoftwareFaultKind::OomKiller)
        || any_oom_event;

    let has_sysrq_reset = input
        .software_faults
        .iter()
        .any(|r| r.kind == SoftwareFaultKind::SysrqReset)
        || any_sysrq_event;

    let has_psu_degraded = any_psu_fault
        || input.verdict.category == RebootCategory::PsuFailure
        || input
            .hardware_health
            .is_some_and(|h| h.psu == HealthState::Degraded);

    let has_nvme_defect = any_nvme_err
        || input
            .hardware_health
            .is_some_and(|h| h.nvme == HealthState::Errors);

    let has_thermal_defect = input.verdict.category == RebootCategory::ThermalTrip
        || waveform == Some(LoadWaveform::ThermalSaturation);

    let has_peripheral_or_thermal_defect = has_peripheral_mca
        || any_edac_ue
        || any_pcie_fatal
        || has_nvme_defect
        || has_psu_degraded
        || any_vrm_fault
        || has_thermal_defect
        || matches!(
            input.verdict.category,
            RebootCategory::MemoryEccUe
                | RebootCategory::PcieFatal
                | RebootCategory::VrmProtection
                | RebootCategory::PsuFailure
        );

    let is_silent_hard_reset = input.verdict.priority == VerdictPriority::P4
        && input.verdict.category == RebootCategory::SilentHardReset;

    let has_core_domain_signature = has_core_mca
        || any_core_caterr_sync
        || input.verdict.category == RebootCategory::SyncFlood
        || (input.verdict.category == RebootCategory::HwMceFatal && !has_peripheral_mca)
        || (is_silent_hard_reset && !any_thermtrip);

    let has_hw_anomaly_or_silent_reset = has_fatal_hw_fault
        || has_core_domain_signature
        || is_silent_hard_reset
        || all_fatal_sw_are_sdc
        || input.verdict.category == RebootCategory::RuntimeHardwareFault
        || !input.mca_faults.is_empty();

    let peripherals_clean = input.hardware_health.is_some_and(|h| {
        let no_defect = h.ecc != HealthState::Errors
            && h.nvme != HealthState::Errors
            && h.pcie_aer != HealthState::Errors
            && h.psu != HealthState::Degraded;
        let has_observed_clean = h.ecc == HealthState::Clean
            || h.nvme == HealthState::Clean
            || matches!(h.pcie_aer, HealthState::Clean | HealthState::FirmwareFirst)
            || h.psu == HealthState::Redundant;
        no_defect && has_observed_clean
    }) && waveform != Some(LoadWaveform::ThermalSaturation)
        && !has_peripheral_or_thermal_defect;

    let has_oc_history = input
        .history_pattern
        .is_some_and(|h| h.random_core_or_mixed_oc_pattern || h.high_load_crash_count >= 2);
    let has_explicit_core_fault = has_core_mca
        || any_core_caterr_sync
        || input.verdict.category == RebootCategory::SyncFlood
        || (input.verdict.category == RebootCategory::HwMceFatal && !has_peripheral_mca);
    let has_oc_corroboration =
        is_oc_posture_active || has_oc_load_waveform || has_explicit_core_fault || has_oc_history;
    let has_userspace_crash_storm = input
        .userspace_crashes
        .is_some_and(|u| u.suspected_hw_storm);

    // -------------------------------------------------------------------------
    // 1. software_kernel
    // -------------------------------------------------------------------------
    if has_fatal_sw_fault && !has_fatal_hw_fault {
        if all_fatal_sw_are_sdc {
            push_evidence(
                &mut evidence,
                &mut sw_score,
                "software_kernel",
                25,
                "sw_oops_with_suspected_sdc",
                "Core-kernel Oops exhibits suspected hardware pointer corruption (SDC); downgrading pure-software weight",
            );
        } else {
            push_evidence(
                &mut evidence,
                &mut sw_score,
                "software_kernel",
                70,
                "sw_fatal_without_hw",
                "Fatal kernel/driver software fault observed with no P1/P2 hardware fault",
            );
        }
    }
    if has_oom_killer && !has_fatal_hw_fault {
        push_evidence(
            &mut evidence,
            &mut sw_score,
            "software_kernel",
            20,
            "sw_oom_killer",
            "Kernel OOM killer activity observed with no P1/P2 hardware fault",
        );
    }
    if let Some(module) = input
        .history_pattern
        .and_then(|h| h.recurring_software_module.as_deref())
        .filter(|s| !s.trim().is_empty())
    {
        push_evidence(
            &mut evidence,
            &mut sw_score,
            "software_kernel",
            20,
            "sw_recurring_module",
            format!("Recurring kernel software culprit module across boots: {module}"),
        );
    }
    if has_fatal_hw_fault {
        push_evidence(
            &mut evidence,
            &mut sw_score,
            "software_kernel",
            -50,
            "sw_superseded_by_hw_fatal",
            "P1/P2 fatal hardware fault supersedes kernel software fault hypothesis",
        );
    }

    // -------------------------------------------------------------------------
    // 2. hardware_oc_suspected
    // -------------------------------------------------------------------------
    if has_fatal_sw_fault && !has_fatal_hw_fault && all_fatal_sw_are_sdc {
        push_evidence(
            &mut evidence,
            &mut oc_score,
            "hardware_oc_suspected",
            25,
            "oc_suspected_sdc_pointer_corruption",
            "Core-kernel Oops pointer corruption (SDC) is consistent with CPU/memory Vmin or OC instability",
        );
    }
    if has_userspace_crash_storm && !has_peripheral_or_thermal_defect {
        let storm_tag = input
            .userspace_crashes
            .and_then(|u| u.storm_reason.as_deref())
            .unwrap_or("userspace_crash_storm");
        push_evidence(
            &mut evidence,
            &mut oc_score,
            "hardware_oc_suspected",
            20,
            "oc_userspace_crash_storm",
            format!(
                "Userspace crash storm ({storm_tag}) with no peripheral/thermal defect is consistent with CPU/memory Vmin or OC instability"
            ),
        );
    }
    if is_oc_posture_active {
        push_evidence(
            &mut evidence,
            &mut oc_score,
            "hardware_oc_suspected",
            35,
            "oc_posture_active",
            format!(
                "Non-stock OC/UV/power posture detected ({})",
                oc_status.as_str()
            ),
        );
    }
    if has_hw_anomaly_or_silent_reset && has_oc_load_waveform {
        let wf_str = waveform
            .as_ref()
            .map(LoadWaveform::as_str)
            .unwrap_or("unknown");
        push_evidence(
            &mut evidence,
            &mut oc_score,
            "hardware_oc_suspected",
            25,
            "oc_load_waveform",
            format!("Pre-crash blackbox telemetry matched OC stress waveform ({wf_str})"),
        );
    }
    if has_core_domain_signature {
        push_evidence(
            &mut evidence,
            &mut oc_score,
            "hardware_oc_suspected",
            25,
            "oc_domain_signature",
            "Fault signature targets CPU core/cache/interconnect or silent hard reset without THERMTRIP",
        );
    }
    if has_hw_anomaly_or_silent_reset && peripherals_clean && has_oc_corroboration {
        push_evidence(
            &mut evidence,
            &mut oc_score,
            "hardware_oc_suspected",
            15,
            "oc_clean_peripherals",
            "Peripheral exclusion checks (ECC, NVMe, PCIe, PSU, thermal) show no physical defect",
        );
    }
    if has_hw_anomaly_or_silent_reset && has_oc_history {
        push_evidence(
            &mut evidence,
            &mut oc_score,
            "hardware_oc_suspected",
            20,
            "oc_history_pattern",
            "Cross-boot history exhibits random-core or recurring high-load crash pattern",
        );
    }
    if has_peripheral_or_thermal_defect {
        push_evidence(
            &mut evidence,
            &mut oc_score,
            "hardware_oc_suspected",
            -45,
            "oc_contradicted_by_peripheral",
            "Physical peripheral, memory channel, PSU, or thermal defect contradicts pure OC hypothesis",
        );
    }
    if oc_status == OcPostureStatus::Stock {
        if is_partial_stock {
            push_evidence(
                &mut evidence,
                &mut oc_score,
                "hardware_oc_suspected",
                -10,
                "oc_contradicted_by_partial_stock_posture",
                "Partial stock posture (no power/RAPL telemetry baseline) mildly reduces OC hypothesis",
            );
        } else {
            push_evidence(
                &mut evidence,
                &mut oc_score,
                "hardware_oc_suspected",
                -30,
                "oc_contradicted_by_stock_posture",
                "Verified stock power/memory posture contradicts overclocking instability hypothesis",
            );
        }
    }

    // -------------------------------------------------------------------------
    // 3. hardware_stock_defect
    // -------------------------------------------------------------------------
    if has_fatal_sw_fault && !has_fatal_hw_fault && all_fatal_sw_are_sdc {
        push_evidence(
            &mut evidence,
            &mut stock_score,
            "hardware_stock_defect",
            20,
            "stock_suspected_sdc_pointer_corruption",
            "Core-kernel Oops pointer corruption (SDC) may indicate CPU/memory silicon defect",
        );
    }
    if has_userspace_crash_storm && !has_peripheral_or_thermal_defect {
        let storm_tag = input
            .userspace_crashes
            .and_then(|u| u.storm_reason.as_deref())
            .unwrap_or("userspace_crash_storm");
        push_evidence(
            &mut evidence,
            &mut stock_score,
            "hardware_stock_defect",
            15,
            "stock_userspace_crash_storm",
            format!(
                "Userspace crash storm ({storm_tag}) with no peripheral/thermal defect may indicate CPU/memory silicon defect"
            ),
        );
    }
    if has_peripheral_or_thermal_defect {
        push_evidence(
            &mut evidence,
            &mut stock_score,
            "hardware_stock_defect",
            55,
            "stock_peripheral_or_thermal_defect",
            "Physical peripheral, memory channel, PSU/VRM, or thermal hardware defect detected",
        );
    }
    if has_hw_anomaly_or_silent_reset && oc_status == OcPostureStatus::Stock {
        if is_partial_stock {
            push_evidence(
                &mut evidence,
                &mut stock_score,
                "hardware_stock_defect",
                10,
                "stock_hw_fault_at_partial_stock",
                "Hardware fault or silent reset occurred under partial stock posture (no power telemetry)",
            );
        } else {
            push_evidence(
                &mut evidence,
                &mut stock_score,
                "hardware_stock_defect",
                25,
                "stock_hw_fault_at_stock",
                "Hardware fault or silent reset occurred under stock operating posture",
            );
        }
    }
    if let Some(target) = input
        .history_pattern
        .and_then(|h| h.pinned_hardware_target.as_deref())
        .filter(|s| !s.trim().is_empty())
    {
        push_evidence(
            &mut evidence,
            &mut stock_score,
            "hardware_stock_defect",
            25,
            "stock_pinned_target",
            format!("Cross-boot history pins recurring faults to hardware target: {target}"),
        );
    }
    if has_hw_anomaly_or_silent_reset && waveform == Some(LoadWaveform::LowLoad) {
        push_evidence(
            &mut evidence,
            &mut stock_score,
            "hardware_stock_defect",
            20,
            "stock_low_load_hw_fault",
            "Hardware fault or silent reset occurred during low-load operation",
        );
    }
    if peripherals_clean
        && is_oc_posture_active
        && has_core_domain_signature
        && !has_peripheral_or_thermal_defect
        && has_oc_load_waveform
    {
        push_evidence(
            &mut evidence,
            &mut stock_score,
            "hardware_stock_defect",
            -25,
            "stock_contradicted_by_oc_core",
            "Clean peripherals with active OC/UV posture and core/silent high-load or transient-drop crash favors OC instability",
        );
    }

    // -------------------------------------------------------------------------
    // 4. external_ops
    // -------------------------------------------------------------------------
    let is_clean_p0 = input.verdict.priority == VerdictPriority::P0
        && matches!(
            input.verdict.category,
            RebootCategory::GracefulShutdown | RebootCategory::RemoteBmcReset
        )
        && input.verdict.recovered_via.is_none()
        && !has_fatal_hw_fault
        && !has_fatal_sw_fault;

    if is_clean_p0 || (has_sysrq_reset && !has_fatal_hw_fault && !has_fatal_sw_fault) {
        push_evidence(
            &mut evidence,
            &mut ops_score,
            "external_ops",
            75,
            "ops_clean_restart_or_sysrq",
            "Clean OS shutdown, SysRq reset, or standalone BMC restart with no underlying fault",
        );
    }
    if input.verdict.priority == VerdictPriority::P1
        && input.verdict.category == RebootCategory::PowerLoss
        && !has_fatal_hw_fault
        && !has_fatal_sw_fault
    {
        push_evidence(
            &mut evidence,
            &mut ops_score,
            "external_ops",
            65,
            "ops_pure_power_loss",
            "Pure AC/power loss event with no concurrent hardware MCA or software lockup",
        );
    }
    if has_fatal_hw_fault || has_fatal_sw_fault {
        push_evidence(
            &mut evidence,
            &mut ops_score,
            "external_ops",
            -60,
            "ops_contradicted_by_fault",
            "Fatal hardware fault or kernel software lockup/panic contradicts pure external/operator restart",
        );
    }

    // Clamp final scores to >= 0.
    let scores = AttributionScores {
        software_kernel: sw_score.max(0),
        hardware_oc_suspected: oc_score.max(0),
        hardware_stock_defect: stock_score.max(0),
        external_ops: ops_score.max(0),
    };

    let mut ranked = [
        (AttributionClass::SoftwareKernel, scores.software_kernel),
        (
            AttributionClass::HardwareOcSuspected,
            scores.hardware_oc_suspected,
        ),
        (
            AttributionClass::HardwareStockDefect,
            scores.hardware_stock_defect,
        ),
        (AttributionClass::ExternalOps, scores.external_ops),
    ];
    ranked.sort_by_key(|a| std::cmp::Reverse(a.1));

    let (top_class, top_score) = ranked[0];
    let second_score = ranked[1].1;
    let margin = top_score - second_score;

    let primary = if top_score >= 40 && margin >= 15 {
        top_class
    } else {
        AttributionClass::Indeterminate
    };

    let confidence = if primary == AttributionClass::Indeterminate {
        Confidence::Low
    } else if top_score >= 70 && margin >= 30 {
        Confidence::High
    } else if top_score >= 50 && margin >= 20 {
        Confidence::Medium
    } else {
        Confidence::Low
    };

    evidence.sort_by(|a, b| {
        b.delta
            .abs()
            .cmp(&a.delta.abs())
            .then_with(|| a.code.cmp(&b.code))
    });

    let summary = build_summary(
        primary,
        confidence,
        top_class,
        top_score,
        second_score,
        margin,
        &evidence,
    );

    AttributionAssessment {
        primary,
        confidence,
        scores,
        evidence,
        summary,
    }
}

fn build_summary(
    primary: AttributionClass,
    confidence: Confidence,
    top_class: AttributionClass,
    top_score: i32,
    second_score: i32,
    margin: i32,
    evidence: &[AttributionEvidence],
) -> String {
    if primary == AttributionClass::Indeterminate {
        if top_score == 0 {
            return "Attribution indeterminate: insufficient differentiating hardware, OC, software, or operational evidence".to_string();
        }
        return format!(
            "Attribution indeterminate: top candidate {} scored {top_score} (runner-up={second_score}, margin={margin} below threshold)",
            top_class.as_str()
        );
    }

    let primary_target = primary.as_str();
    let drivers: Vec<&str> = evidence
        .iter()
        .filter(|e| e.target == primary_target && e.delta > 0)
        .take(3)
        .map(|e| e.code.as_str())
        .collect();

    if drivers.is_empty() {
        format!(
            "Attributed to {} (confidence={}, score={top_score}, runner-up={second_score})",
            primary.as_str(),
            confidence.as_str(),
        )
    } else {
        format!(
            "Attributed to {} (confidence={}, score={top_score}, runner-up={second_score}; drivers: {})",
            primary.as_str(),
            confidence.as_str(),
            drivers.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_verdict(priority: VerdictPriority, category: RebootCategory) -> Verdict {
        Verdict {
            priority,
            category,
            confidence: Confidence::High,
            summary: format!("{} {}", priority.as_str(), category.as_str()),
            primary_evidence_ids: Vec::new(),
            secondary_evidence_ids: Vec::new(),
            conflicts: Vec::new(),
            recovered_via: None,
        }
    }

    fn clean_health() -> HardwareHealthSummary {
        HardwareHealthSummary {
            ecc: HealthState::Clean,
            nvme: HealthState::Clean,
            pcie_aer: HealthState::Clean,
            psu: HealthState::Redundant,
            thermal_margin_c: Some(22.0),
            summary_line:
                "ECC=clean | NVMe=clean | PCIe=clean | PSU=redundant | ThermalMargin=+22.0C"
                    .to_string(),
        }
    }

    fn oc_posture(status: OcPostureStatus) -> OcPosture {
        OcPosture {
            status,
            signals: Vec::new(),
            spec_tdp_w: Some(350.0),
            pl1_w: None,
            pl2_w: None,
            peak_observed_pkg_w: None,
            mem_rated_mts: None,
            mem_configured_mts: None,
            base_freq_mhz: None,
            peak_observed_freq_mhz: None,
            provider_meta: None,
            power_baseline_observed: None,
        }
    }

    #[test]
    fn attributes_software_kernel_lockup_recovered_via_bmc_reset_high_confidence() {
        let mut verdict = make_verdict(VerdictPriority::P3, RebootCategory::KernelSoftwareFault);
        verdict.recovered_via = Some("remote_bmc_reset".to_string());

        let sw = vec![SoftwareFaultRecord {
            kind: SoftwareFaultKind::HardLockup,
            culprit_module: Some("net_drv".to_string()),
            rip_symbol: Some("net_drv_poll+0x10/0x40".to_string()),
            cpu_id: Some(4),
            task_comm: Some("kworker/4:1".to_string()),
            source: "journal_prev".to_string(),
            raw_excerpt: "Watchdog detected hard LOCKUP on cpu 4".to_string(),
            suspected_hw_corruption: false,
            hw_corruption_reason: None,
            cr2_hex: None,
            rsp_hex: None,
        }];

        let attr = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &sw,
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Stock)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });

        assert_eq!(attr.primary, AttributionClass::SoftwareKernel);
        assert_eq!(attr.confidence, Confidence::High);
        assert_eq!(attr.scores.software_kernel, 70);
        assert_eq!(attr.scores.external_ops, 0);
        assert!(attr
            .evidence
            .iter()
            .any(|e| e.code == "ops_contradicted_by_fault" && e.delta == -60));
    }

    #[test]
    fn attributes_oc_instability_on_transient_load_drop_undervolt_core_mca() {
        let verdict = make_verdict(VerdictPriority::P2, RebootCategory::HwMceFatal);
        let mca = vec![McaFaultRecord {
            vendor: "amd".to_string(),
            bank: Some(0),
            status_hex: Some("0xbe00000000800400".to_string()),
            mcacod: Some(0x0400),
            mscod: Some(0x0080),
            uncorrected: true,
            cpu_id: Some(7),
            socket_id: Some(0),
            apic_id: Some(14),
            dimm_slot: None,
            pcie_bdf: None,
            domain: McaDomain::CoreCacheInterconnect,
            source: "journal_prev".to_string(),
            raw_excerpt: "Bank 0: be00000000800400".to_string(),
        }];
        let tail = BlackboxTailSummary {
            load_waveform: Some(LoadWaveform::TransientLoadDrop),
            ..BlackboxTailSummary::default()
        };
        let hist = HistoryPattern {
            examined_incidents: 4,
            high_load_crash_count: 2,
            random_core_or_mixed_oc_pattern: true,
            ..HistoryPattern::default()
        };

        let attr = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &[],
            mca_faults: &mca,
            oc_posture: Some(&oc_posture(OcPostureStatus::UndervoltedOrCo)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: Some(&tail),
            history_pattern: Some(&hist),
            userspace_crashes: None,
        });

        assert_eq!(attr.primary, AttributionClass::HardwareOcSuspected);
        assert_eq!(attr.confidence, Confidence::High);
        assert_eq!(attr.scores.hardware_oc_suspected, 120);
        assert_eq!(attr.scores.hardware_stock_defect, 0);
        assert_eq!(attr.scores.software_kernel, 0);
    }

    #[test]
    fn attributes_stock_defect_even_when_overclocked_if_pinned_dimm_ecc_ue() {
        let verdict = make_verdict(VerdictPriority::P2, RebootCategory::MemoryEccUe);
        let mca = vec![McaFaultRecord {
            vendor: "intel".to_string(),
            bank: Some(13),
            status_hex: Some("0xb200000000010090".to_string()),
            mcacod: Some(0x0090),
            mscod: Some(0x0001),
            uncorrected: true,
            cpu_id: Some(2),
            socket_id: Some(0),
            apic_id: Some(4),
            dimm_slot: Some("DIMM_A1".to_string()),
            pcie_bdf: None,
            domain: McaDomain::MemoryChannel,
            source: "mcelog".to_string(),
            raw_excerpt: "DIMM_A1 UE".to_string(),
        }];
        let mut health = clean_health();
        health.ecc = HealthState::Errors;
        let hist = HistoryPattern {
            examined_incidents: 3,
            pinned_hardware_target: Some("dimm:DIMM_A1".to_string()),
            ..HistoryPattern::default()
        };

        let attr = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &[],
            mca_faults: &mca,
            oc_posture: Some(&oc_posture(OcPostureStatus::Overclocked)),
            hardware_health: Some(&health),
            blackbox_tail: None,
            history_pattern: Some(&hist),
            userspace_crashes: None,
        });

        assert_eq!(attr.primary, AttributionClass::HardwareStockDefect);
        assert_eq!(attr.confidence, Confidence::High);
        assert_eq!(attr.scores.hardware_stock_defect, 80);
        assert_eq!(attr.scores.hardware_oc_suspected, 0);
    }

    #[test]
    fn attributes_external_ops_for_clean_shutdown_and_pure_power_loss() {
        let clean = make_verdict(VerdictPriority::P0, RebootCategory::GracefulShutdown);
        let tail = BlackboxTailSummary {
            load_waveform: Some(LoadWaveform::SteadyHighLoad),
            ..BlackboxTailSummary::default()
        };
        let attr_clean = assess_attribution(&AttributionInput {
            verdict: &clean,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Overclocked)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: Some(&tail),
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_clean.primary, AttributionClass::ExternalOps);
        assert_eq!(attr_clean.confidence, Confidence::High);
        assert_eq!(attr_clean.scores.external_ops, 75);

        let pwr = make_verdict(VerdictPriority::P1, RebootCategory::PowerLoss);
        let attr_pwr = assess_attribution(&AttributionInput {
            verdict: &pwr,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Stock)),
            hardware_health: None,
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_pwr.primary, AttributionClass::ExternalOps);
        assert_eq!(attr_pwr.confidence, Confidence::Medium);
        assert_eq!(attr_pwr.scores.external_ops, 65);
    }

    #[test]
    fn single_unknown_silent_reset_without_posture_is_indeterminate() {
        let verdict = make_verdict(VerdictPriority::P4, RebootCategory::SilentHardReset);
        let attr = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Unknown)),
            hardware_health: None,
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr.primary, AttributionClass::Indeterminate);
        assert_eq!(attr.confidence, Confidence::Low);
        assert_eq!(attr.scores.hardware_oc_suspected, 25);

        // Even when collect builds an all-Unavailable/Unknown HardwareHealthSummary,
        // peripherals_clean must NOT falsely trigger +15 and push score to 40.
        let unavail_health = HardwareHealthSummary {
            ecc: HealthState::Unavailable,
            nvme: HealthState::Unavailable,
            pcie_aer: HealthState::Unavailable,
            psu: HealthState::Unknown,
            thermal_margin_c: None,
            summary_line: "ECC=unavailable | NVMe=unavailable | PCIe=unavailable | PSU=unknown"
                .to_string(),
        };
        let attr_unavail = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Unknown)),
            hardware_health: Some(&unavail_health),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_unavail.primary, AttributionClass::Indeterminate);
        assert_eq!(attr_unavail.scores.hardware_oc_suspected, 25);

        // Even with clean peripherals, an isolated silent reset with Unknown OC posture
        // and zero waveform/core-MCE/history corroboration stays Indeterminate.
        let attr_clean_only = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Unknown)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_clean_only.primary, AttributionClass::Indeterminate);
        assert_eq!(attr_clean_only.scores.hardware_oc_suspected, 25);
    }

    #[test]
    fn evidence_is_sorted_by_abs_delta_desc_then_code_asc() {
        let verdict = make_verdict(VerdictPriority::P2, RebootCategory::HwMceFatal);
        let attr = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Overclocked)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });
        for pair in attr.evidence.windows(2) {
            assert!(
                pair[0].delta.abs() > pair[1].delta.abs()
                    || (pair[0].delta.abs() == pair[1].delta.abs() && pair[0].code <= pair[1].code),
                "evidence not sorted: {:?} before {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn hw_fatal_supersedes_software_fault_and_stock_low_load_yields_stock_defect() {
        // 1. P2 CATERR alongside software fault -> sw_superseded_by_hw_fatal (-50) suppresses software_kernel
        let verdict_p2 = make_verdict(VerdictPriority::P2, RebootCategory::HwMceFatal);
        let sw = vec![SoftwareFaultRecord {
            kind: SoftwareFaultKind::SoftLockup,
            culprit_module: Some("net_drv".to_string()),
            rip_symbol: None,
            cpu_id: Some(1),
            task_comm: None,
            source: "journal".to_string(),
            raw_excerpt: "BUG: soft lockup".to_string(),
            suspected_hw_corruption: false,
            hw_corruption_reason: None,
            cr2_hex: None,
            rsp_hex: None,
        }];
        let attr_sup = assess_attribution(&AttributionInput {
            verdict: &verdict_p2,
            events: &[],
            software_faults: &sw,
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Stock)),
            hardware_health: None,
            blackbox_tail: Some(&BlackboxTailSummary {
                load_waveform: Some(LoadWaveform::LowLoad),
                ..BlackboxTailSummary::default()
            }),
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_sup.primary, AttributionClass::HardwareStockDefect);
        assert_eq!(attr_sup.confidence, Confidence::Low); // score=45 (25 stock + 20 low_load), runner-up=0
        assert_eq!(attr_sup.scores.software_kernel, 0);
        assert_eq!(attr_sup.scores.hardware_stock_defect, 45);
        assert!(attr_sup
            .evidence
            .iter()
            .any(|e| e.code == "sw_superseded_by_hw_fatal" && e.delta == -50));

        // 2. ThermalTrip + ThermalSaturation on OC system still attributes HardwareStockDefect
        let verdict_th = make_verdict(VerdictPriority::P1, RebootCategory::ThermalTrip);
        let attr_th = assess_attribution(&AttributionInput {
            verdict: &verdict_th,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Overclocked)),
            hardware_health: None,
            blackbox_tail: Some(&BlackboxTailSummary {
                load_waveform: Some(LoadWaveform::ThermalSaturation),
                ..BlackboxTailSummary::default()
            }),
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_th.primary, AttributionClass::HardwareStockDefect);
        assert_eq!(attr_th.confidence, Confidence::Medium);
        assert_eq!(attr_th.scores.hardware_stock_defect, 55);
        assert_eq!(attr_th.scores.hardware_oc_suspected, 0);
    }

    #[test]
    fn recurring_software_module_and_oom_boost_software_kernel_score() {
        let verdict = make_verdict(VerdictPriority::P3, RebootCategory::KernelSoftwareFault);
        let sw = vec![
            SoftwareFaultRecord {
                kind: SoftwareFaultKind::SoftLockup,
                culprit_module: Some("net_drv".to_string()),
                rip_symbol: None,
                cpu_id: Some(2),
                task_comm: None,
                source: "journal".to_string(),
                raw_excerpt: "BUG: soft lockup".to_string(),
                suspected_hw_corruption: false,
                hw_corruption_reason: None,
                cr2_hex: None,
                rsp_hex: None,
            },
            SoftwareFaultRecord {
                kind: SoftwareFaultKind::OomKiller,
                culprit_module: None,
                rip_symbol: None,
                cpu_id: None,
                task_comm: Some("worker".to_string()),
                source: "journal".to_string(),
                raw_excerpt: "Out of memory: Killed process".to_string(),
                suspected_hw_corruption: false,
                hw_corruption_reason: None,
                cr2_hex: None,
                rsp_hex: None,
            },
        ];
        let hist = HistoryPattern {
            examined_incidents: 3,
            recurring_software_module: Some("net_drv".to_string()),
            ..HistoryPattern::default()
        };
        let attr = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &sw,
            mca_faults: &[],
            oc_posture: None,
            hardware_health: None,
            blackbox_tail: None,
            history_pattern: Some(&hist),
            userspace_crashes: None,
        });
        assert_eq!(attr.primary, AttributionClass::SoftwareKernel);
        assert_eq!(attr.confidence, Confidence::High);
        assert_eq!(attr.scores.software_kernel, 110); // 70 + 20 + 20
    }

    #[test]
    fn v041_sdc_oops_on_partial_stock_is_indeterminate_instead_of_high_software_kernel() {
        let verdict = make_verdict(VerdictPriority::P3, RebootCategory::KernelPanic);
        let sw = vec![SoftwareFaultRecord {
            kind: SoftwareFaultKind::KernelOopsBug,
            culprit_module: None,
            rip_symbol: Some("__tlb_remove_page+0xa/0xa0".to_string()),
            cpu_id: Some(12),
            task_comm: Some("worker_sim".to_string()),
            source: "kdump_vmcore".to_string(),
            raw_excerpt: "BUG: unable to handle kernel paging request at 00000000731b7e60"
                .to_string(),
            suspected_hw_corruption: true,
            hw_corruption_reason: Some("upper_32bit_zeroed_stack_ptr".to_string()),
            cr2_hex: Some("0x00000000731b7e60".to_string()),
            rsp_hex: Some("0xffff8810731b7e60".to_string()),
        }];
        let mut partial_stock = oc_posture(OcPostureStatus::Stock);
        partial_stock.spec_tdp_w = None;
        partial_stock.power_baseline_observed = Some(false);
        partial_stock
            .signals
            .push("partial_baseline_no_power_telemetry".to_string());

        let tail = BlackboxTailSummary {
            load_waveform: Some(LoadWaveform::Normal),
            ..BlackboxTailSummary::default()
        };

        let attr = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &sw,
            mca_faults: &[],
            oc_posture: Some(&partial_stock),
            hardware_health: Some(&clean_health()),
            blackbox_tail: Some(&tail),
            history_pattern: None,
            userspace_crashes: None,
        });

        assert_eq!(attr.primary, AttributionClass::Indeterminate);
        assert_eq!(attr.confidence, Confidence::Low);
        assert_eq!(attr.scores.software_kernel, 25);
        assert_eq!(attr.scores.hardware_oc_suspected, 15); // +25 sdc - 10 partial stock
        assert_eq!(attr.scores.hardware_stock_defect, 30); // +20 sdc + 10 partial stock
        assert_eq!(attr.scores.external_ops, 0); // -60 clamped to 0
        assert!(attr
            .evidence
            .iter()
            .any(|e| e.code == "sw_oops_with_suspected_sdc" && e.delta == 25));
        assert!(attr
            .evidence
            .iter()
            .any(|e| e.code == "oc_suspected_sdc_pointer_corruption" && e.delta == 25));
        assert!(attr
            .evidence
            .iter()
            .any(|e| e.code == "stock_suspected_sdc_pointer_corruption" && e.delta == 20));
        assert!(attr
            .evidence
            .iter()
            .any(|e| e.code == "oc_contradicted_by_partial_stock_posture" && e.delta == -10));
        assert!(attr
            .evidence
            .iter()
            .any(|e| e.code == "stock_hw_fault_at_partial_stock" && e.delta == 10));
        assert!(attr
            .evidence
            .iter()
            .any(|e| e.code == "ops_contradicted_by_fault" && e.delta == -60));
        assert!(!attr
            .evidence
            .iter()
            .any(|e| e.code == "sw_fatal_without_hw"));
    }

    #[test]
    fn v041_sdc_oops_combines_with_oc_posture_and_full_stock_and_rejects_mixed_non_sdc() {
        let verdict = make_verdict(VerdictPriority::P3, RebootCategory::KernelPanic);
        let sdc_oops = SoftwareFaultRecord {
            kind: SoftwareFaultKind::KernelOopsBug,
            culprit_module: None,
            rip_symbol: Some("__tlb_remove_page+0xa/0xa0".to_string()),
            cpu_id: Some(12),
            task_comm: Some("worker_sim".to_string()),
            source: "kdump_vmcore".to_string(),
            raw_excerpt: "BUG: unable to handle kernel paging request at ffef8810731b7e60"
                .to_string(),
            suspected_hw_corruption: true,
            hw_corruption_reason: Some("single_bit_flip_kernel_ptr".to_string()),
            cr2_hex: Some("0xffef8810731b7e60".to_string()),
            rsp_hex: Some("0xffff8810731b7e60".to_string()),
        };

        // 1. SDC Oops + active UndervoltedOrCo + TransientLoadDrop + clean peripherals -> HardwareOcSuspected (High)
        let tail_drop = BlackboxTailSummary {
            load_waveform: Some(LoadWaveform::TransientLoadDrop),
            ..BlackboxTailSummary::default()
        };
        let attr_oc = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: std::slice::from_ref(&sdc_oops),
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::UndervoltedOrCo)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: Some(&tail_drop),
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_oc.primary, AttributionClass::HardwareOcSuspected);
        assert_eq!(attr_oc.confidence, Confidence::High);
        assert_eq!(attr_oc.scores.hardware_oc_suspected, 100); // 25 sdc + 35 posture + 25 wave + 15 clean
        assert_eq!(attr_oc.scores.software_kernel, 25);
        assert_eq!(attr_oc.scores.hardware_stock_defect, 20);

        // 2. SDC Oops + Full Stock (power_baseline_observed == Some(true)) + LowLoad -> HardwareStockDefect (Medium)
        let mut full_stock = oc_posture(OcPostureStatus::Stock);
        full_stock.power_baseline_observed = Some(true);
        let tail_low = BlackboxTailSummary {
            load_waveform: Some(LoadWaveform::LowLoad),
            ..BlackboxTailSummary::default()
        };
        let attr_stock = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: std::slice::from_ref(&sdc_oops),
            mca_faults: &[],
            oc_posture: Some(&full_stock),
            hardware_health: Some(&clean_health()),
            blackbox_tail: Some(&tail_low),
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_stock.primary, AttributionClass::HardwareStockDefect);
        assert_eq!(attr_stock.confidence, Confidence::Medium);
        assert_eq!(attr_stock.scores.hardware_stock_defect, 65); // 20 sdc + 25 full stock + 20 low load
        assert_eq!(attr_stock.scores.hardware_oc_suspected, 0); // 25 - 30 clamped to 0
        assert!(attr_stock
            .evidence
            .iter()
            .any(|e| e.code == "oc_contradicted_by_stock_posture" && e.delta == -30));
        assert!(attr_stock
            .evidence
            .iter()
            .any(|e| e.code == "stock_hw_fault_at_stock" && e.delta == 25));

        // 3. Mixed fatal software faults (1 SDC + 1 non-SDC fatal driver lockup) -> keeps +70 SoftwareKernel!
        let driver_lockup = SoftwareFaultRecord {
            kind: SoftwareFaultKind::HardLockup,
            culprit_module: Some("net_accel_drv".to_string()),
            rip_symbol: Some("net_accel_poll+0x10/0x40".to_string()),
            cpu_id: Some(3),
            task_comm: Some("kworker/3:0".to_string()),
            source: "journal".to_string(),
            raw_excerpt: "Watchdog detected hard LOCKUP on cpu 3".to_string(),
            suspected_hw_corruption: false,
            hw_corruption_reason: None,
            cr2_hex: None,
            rsp_hex: None,
        };
        let attr_mixed = assess_attribution(&AttributionInput {
            verdict: &verdict,
            events: &[],
            software_faults: &[sdc_oops, driver_lockup],
            mca_faults: &[],
            oc_posture: Some(&full_stock),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_mixed.primary, AttributionClass::SoftwareKernel);
        assert_eq!(attr_mixed.confidence, Confidence::High);
        assert_eq!(attr_mixed.scores.software_kernel, 70);
        assert!(attr_mixed
            .evidence
            .iter()
            .any(|e| e.code == "sw_fatal_without_hw" && e.delta == 70));
    }

    #[test]
    fn v050_userspace_crash_storm_scores_oc_and_stock_and_respects_anti_fp_and_peripheral_guards() {
        let storm = UserspaceCrashSummary {
            total_crashes: 3,
            sigsegv_count: 2,
            sigill_count: 1,
            sigbus_count: 0,
            pointer_anomaly_count: 1,
            distinct_binaries: vec!["worker_bin_a".to_string(), "worker_bin_b".to_string()],
            suspected_hw_storm: true,
            storm_reason: Some("multi_binary_crash_storm".to_string()),
            samples: vec!["worker_bin_a[10]: segfault ...".to_string()],
        };
        let non_storm = UserspaceCrashSummary {
            total_crashes: 5,
            sigsegv_count: 5,
            sigill_count: 0,
            sigbus_count: 0,
            pointer_anomaly_count: 0,
            distinct_binaries: vec!["worker_bin_a".to_string()],
            suspected_hw_storm: false,
            storm_reason: None,
            samples: vec!["worker_bin_a[10]: segfault at 0000000000000010 ...".to_string()],
        };

        // 1. P4 SilentHardReset + Unknown OC posture + suspected crash storm -> +20 OC, +15 stock.
        let silent = make_verdict(VerdictPriority::P4, RebootCategory::SilentHardReset);
        let attr_storm = assess_attribution(&AttributionInput {
            verdict: &silent,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Unknown)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: Some(&storm),
        });
        assert_eq!(attr_storm.primary, AttributionClass::HardwareOcSuspected);
        assert_eq!(attr_storm.scores.hardware_oc_suspected, 45); // 25 core_domain + 20 storm
        assert_eq!(attr_storm.scores.hardware_stock_defect, 15); // 15 storm
        assert!(attr_storm
            .evidence
            .iter()
            .any(|e| e.code == "oc_userspace_crash_storm" && e.delta == 20));
        assert!(attr_storm
            .evidence
            .iter()
            .any(|e| e.code == "stock_userspace_crash_storm" && e.delta == 15));

        // 2. Single-binary non-storm MUST NOT add either weight.
        let attr_non_storm = assess_attribution(&AttributionInput {
            verdict: &silent,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Unknown)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: Some(&non_storm),
        });
        assert_eq!(attr_non_storm.primary, AttributionClass::Indeterminate);
        assert_eq!(attr_non_storm.scores.hardware_oc_suspected, 25);
        assert_eq!(attr_non_storm.scores.hardware_stock_defect, 0);
        assert!(!attr_non_storm.evidence.iter().any(
            |e| e.code == "oc_userspace_crash_storm" || e.code == "stock_userspace_crash_storm"
        ));

        // 3. Peripheral/thermal defect suppresses userspace crash storm bonuses.
        let ecc_ue = make_verdict(VerdictPriority::P2, RebootCategory::MemoryEccUe);
        let mut bad_health = clean_health();
        bad_health.ecc = HealthState::Errors;
        let attr_ecc = assess_attribution(&AttributionInput {
            verdict: &ecc_ue,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Overclocked)),
            hardware_health: Some(&bad_health),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: Some(&storm),
        });
        assert_eq!(attr_ecc.primary, AttributionClass::HardwareStockDefect);
        assert_eq!(attr_ecc.scores.hardware_stock_defect, 55);
        assert_eq!(attr_ecc.scores.hardware_oc_suspected, 0);
        assert!(!attr_ecc.evidence.iter().any(
            |e| e.code == "oc_userspace_crash_storm" || e.code == "stock_userspace_crash_storm"
        ));

        // 4. Full stock + SilentHardReset + storm -> HardwareStockDefect (40 vs 15).
        let mut full_stock = oc_posture(OcPostureStatus::Stock);
        full_stock.power_baseline_observed = Some(true);
        let attr_stock_storm = assess_attribution(&AttributionInput {
            verdict: &silent,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&full_stock),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: Some(&storm),
        });
        assert_eq!(
            attr_stock_storm.primary,
            AttributionClass::HardwareStockDefect
        );
        assert_eq!(attr_stock_storm.scores.hardware_stock_defect, 40); // 25 stock + 15 storm
        assert_eq!(attr_stock_storm.scores.hardware_oc_suspected, 15); // 25 + 20 - 30

        // 5. Does not override P3 non-SDC kernel software fault or P0 graceful shutdown.
        let sw_verdict = make_verdict(VerdictPriority::P3, RebootCategory::KernelSoftwareFault);
        let attr_sw = assess_attribution(&AttributionInput {
            verdict: &sw_verdict,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: None,
            hardware_health: None,
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: Some(&storm),
        });
        assert_eq!(attr_sw.primary, AttributionClass::SoftwareKernel);
        assert_eq!(attr_sw.scores.software_kernel, 70);
        assert_eq!(attr_sw.scores.hardware_oc_suspected, 20);
        assert_eq!(attr_sw.scores.hardware_stock_defect, 15);

        let clean_verdict = make_verdict(VerdictPriority::P0, RebootCategory::GracefulShutdown);
        let attr_p0 = assess_attribution(&AttributionInput {
            verdict: &clean_verdict,
            events: &[],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: None,
            hardware_health: None,
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: Some(&storm),
        });
        assert_eq!(attr_p0.primary, AttributionClass::ExternalOps);
        assert_eq!(attr_p0.scores.external_ops, 75);
    }

    #[test]
    fn out_of_boot_window_bmc_sel_does_not_hijack_p0_attribution() {
        let mut stale_events: Vec<FaultEvent> = Vec::with_capacity(30);
        for i in 0..4u16 {
            let mut ev = FaultEvent::new(
                format!("ipmi-sel-{:04x}", i + 1),
                Subsystem::BmcIpmi,
                Severity::Fatal,
                "IPMI_SEL_PSU_FAILURE",
                "Power Supply Failure detected",
            );
            ev.details = serde_json::json!({"out_of_boot_window": true});
            stale_events.push(ev);
        }
        for (id, code) in [
            ("ipmi-sel-0005", "IPMI_SEL_OEM_MEM_UE"),
            ("ipmi-sel-0006", "IPMI_SEL_OEM_PCIE_FATAL"),
            ("ipmi-sel-0007", "IPMI_SEL_THERMTRIP"),
            ("ipmi-sel-0008", "IPMI_SEL_OEM_VRM_FAULT"),
        ] {
            let mut ev = FaultEvent::new(id, Subsystem::BmcIpmi, Severity::Fatal, code, code);
            ev.details = serde_json::json!({"out_of_boot_window": true});
            stale_events.push(ev);
        }
        let mut deassert_ev = FaultEvent::new(
            "ipmi-sel-0009",
            Subsystem::BmcIpmi,
            Severity::Info,
            "IPMI_SEL_TEMP_UC",
            "Temperature sensor 0x05 Upper Critical going high (deasserted)",
        );
        deassert_ev.details = serde_json::json!({"is_deassert": true, "out_of_boot_window": true});
        stale_events.push(deassert_ev);
        for i in 9..30u16 {
            let mut ev = FaultEvent::new(
                format!("ipmi-sel-{:04x}", i + 1),
                Subsystem::BmcIpmi,
                Severity::Warning,
                "IPMI_SEL_SENSOR",
                "Stale sensor record",
            );
            ev.details = serde_json::json!({"out_of_boot_window": true});
            stale_events.push(ev);
        }

        let clean_verdict = make_verdict(VerdictPriority::P0, RebootCategory::GracefulShutdown);
        let attr_stale = assess_attribution(&AttributionInput {
            verdict: &clean_verdict,
            events: &stale_events,
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Overclocked)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(attr_stale.primary, AttributionClass::ExternalOps);
        assert_eq!(attr_stale.scores.external_ops, 75);
        assert_eq!(attr_stale.scores.hardware_stock_defect, 0);
        assert!(!attr_stale.evidence.iter().any(|e| matches!(
            e.code.as_str(),
            "ops_contradicted_by_fault"
                | "stock_peripheral_or_thermal_defect"
                | "oc_contradicted_by_peripheral"
        )));

        // In-window asserted PSU failure (NOT tagged out_of_boot_window) still triggers all 3 penalties/bonuses.
        let in_window_psu = FaultEvent::new(
            "ipmi-sel-00ff",
            Subsystem::BmcIpmi,
            Severity::Fatal,
            "IPMI_SEL_PSU_FAILURE",
            "Power Supply Failure detected",
        );
        let attr_in_window = assess_attribution(&AttributionInput {
            verdict: &clean_verdict,
            events: &[in_window_psu],
            software_faults: &[],
            mca_faults: &[],
            oc_posture: Some(&oc_posture(OcPostureStatus::Overclocked)),
            hardware_health: Some(&clean_health()),
            blackbox_tail: None,
            history_pattern: None,
            userspace_crashes: None,
        });
        assert_eq!(
            attr_in_window.primary,
            AttributionClass::HardwareStockDefect
        );
        assert!(attr_in_window
            .evidence
            .iter()
            .any(|e| e.code == "ops_contradicted_by_fault" && e.delta == -60));
        assert!(attr_in_window
            .evidence
            .iter()
            .any(|e| e.code == "stock_peripheral_or_thermal_defect" && e.delta == 55));
        assert!(attr_in_window
            .evidence
            .iter()
            .any(|e| e.code == "oc_contradicted_by_peripheral" && e.delta == -45));
    }
}

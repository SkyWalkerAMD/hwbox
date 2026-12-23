#!/usr/bin/env python3
"""Strict JSON Schema Draft-07 validator for hwbox schemas and JSON outputs.

Usage:
  python3 tests/validate_schemas.py
  python3 tests/validate_schemas.py --check-schemas
  python3 tests/validate_schemas.py --schema schemas/hwbox-api-v1.schema.json response.json
  hwbox api version --api 1 | python3 tests/validate_schemas.py --schema schemas/hwbox-api-v1.schema.json -
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft7Validator
    from jsonschema.exceptions import SchemaError
except ImportError:
    sys.stderr.write(
        "error: Python package 'jsonschema' is required.\n"
        "Install with: python3 -m pip install jsonschema\n"
        "Or run with: uv run --with jsonschema python tests/validate_schemas.py\n"
    )
    sys.exit(2)


REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_validator(schema_path: Path) -> Draft7Validator:
    schema = load_json(schema_path)
    Draft7Validator.check_schema(schema)
    return Draft7Validator(schema)


def format_errors(validator: Draft7Validator, instance: Any) -> list[str]:
    errs = sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
    out: list[str] = []
    for err in errs:
        loc = "/".join(str(p) for p in err.path) or "<root>"
        out.append(f"{loc}: {err.message}")
    return out


def make_valid_event() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "event_id": "evt-0001",
        "timestamp_ns": 1700000000123456789,
        "aligned_ts_s": 1700000000,
        "clock_delta_s": -2,
        "subsystem": "memory_edac",
        "severity": "fatal",
        "code": "EDAC_MEM_UE",
        "summary": "Uncorrectable ECC error on DIMM_A1",
        "correlation_keys": [
            {"kind": "dimm_locator", "value": "DIMM_A1"},
            {"kind": "smbios_handle", "value": 44},
            {"kind": "cpu_socket", "value": 0},
            {"kind": "pcie_bdf", "value": "0000:3b:00.0"},
            {"kind": "boot_id", "value": "11111111-2222-3333-4444-555555555555"},
        ],
        "details": {
            "mc": "mc0",
            "dimm_id": "dimm0",
            "serial": "SN-SIM-0001",
        },
        "raw_hex": "deadbeef0102",
    }


def make_valid_report() -> dict[str, Any]:
    event = make_valid_event()
    return {
        "schema_version": 1,
        "incident_id": "20261202T073000Z-11111111",
        "kind": "boot_collect",
        "created_at_s": 1796196600,
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "prev_boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "host": {
            "hostname": "node-sim-01",
            "kernel": "6.8.0-generic",
            "arch": "x86_64",
            "lockdown": "integrity",
            "secure_boot": True,
        },
        "verdict": {
            "priority": "P2",
            "category": "memory_ecc_ue",
            "confidence": "high",
            "summary": "Uncorrectable ECC memory fault corroborated across CPER and EDAC.",
            "primary_evidence_ids": ["evt-0001"],
            "secondary_evidence_ids": [],
            "conflicts": [],
        },
        "bmc_clock": {
            "bmc_present": True,
            "bmc_clock_valid": True,
            "delta_s": -2,
            "host_sample_s": 1796196600,
            "bmc_sample_s": 1796196602,
        },
        "silent_reset_summary": {
            "window_frames_10s": 10,
            "peak_pkg_power_w": 285.5,
            "peak_psu_input_w": 540.0,
            "peak_cpu_temp_c": 84.25,
            "peak_dimm_temp_c": 52.0,
            "peak_vrm_temp_c": 71.5,
            "peak_core_mhz": 4800,
            "min_vcore_mv": 1150,
            "throttle_flags_seen": 1,
            "delta_pkg_power_w": 42.5,
            "delta_cpu_busy_pct": 18.2,
            "precursor_soft_errors_5m": ["EDAC_CE_STORM:mc0/dimm0"],
        },
        "baseline_snapshot": {
            "provider": "custom-json-monitor",
            "hostname": "node-sim-01",
        },
        "correlations": [
            {
                "key": {"kind": "dimm_locator", "value": "DIMM_A1"},
                "subsystems": ["acpi_cper", "memory_edac"],
                "event_ids": ["evt-0001"],
                "summary": "Correlated DIMM_A1 fault",
            }
        ],
        "timeline": [
            {
                "aligned_ts_s": 1700000000,
                "source": "edac",
                "subsystem": "memory_edac",
                "severity": "fatal",
                "event_id": "evt-0001",
                "summary": "Uncorrectable ECC error on DIMM_A1",
            }
        ],
        "events": [event],
        "collectors_status": [
            {
                "name": "ipmi",
                "status": "ok",
                "detail": None,
            },
            {
                "name": "chipset_reset",
                "status": "skipped",
                "detail": "lockdown=integrity",
            },
        ],
    }


def make_valid_v032_report() -> dict[str, Any]:
    report = make_valid_report()
    report["incident_id"] = "20261203T080000Z-11111111"
    report["created_at_s"] = 1796284800
    report["verdict"]["recovered_via"] = "remote_bmc_reset"
    report["verdict"]["conflicts"] = ["bmc_sel_dual_clock_detected"]
    report["bmc_clock"]["dual_clock_detected"] = True
    report["blackbox_tail_summary"] = {
        "boot_id_hash": 6914551598431754489,
        "matched_frames": 240,
        "window_sec": 10,
        "window_frames": 10,
        "tail_wall_utc": "2026-12-03T07:58:10Z",
        "tail_mono_ns": 3600000000000,
        "provider_kind": "exec_json",
        "provider_state": "ok",
        "pkg_power_w": 285.5,
        "psu_input_w": 540.0,
        "cpu_temp_c": 84.25,
        "dimm_temp_c": None,
        "vrm_temp_c": 71.5,
        "core_freq_mhz": 4800,
        "min_vcore_mv": 1150,
        "delta_pkg_power_w": 42.5,
        "delta_cpu_busy_pct": 18.2,
        "throttle_flags": 0,
        "throttle_reported": True,
        "missing_metrics": ["dimm_temp_c"],
        "precursor_soft_errors_5m": [],
    }
    report["same_boot_force"] = True
    report["boot_continuity"] = {
        "prev_boot_start_s": 1796250000,
        "prev_boot_start_utc": "2026-12-02T22:20:00Z",
        "prev_boot_end_s": 1796284690,
        "prev_boot_end_utc": "2026-12-03T07:58:10Z",
        "prev_boot_end_source": "blackbox_tail",
        "prev_boot_uptime_s": 34690,
        "curr_boot_start_s": 1796284750,
        "curr_boot_start_utc": "2026-12-03T07:59:10Z",
        "downtime_s": 60,
        "consecutive_unclean_boots": 2,
        "recent_boots_examined": 5,
    }
    report["raw_snapshots"] = [
        {
            "filename": "blackbox_prev_tail.ring",
            "status": "ok",
            "bytes": 2560,
        },
        {
            "filename": "prev_boot_journal_tail.log",
            "status": "ok",
            "bytes": 4096,
            "detail": "120 lines captured",
        },
        {
            "filename": "prev_boot_kernel_err.log",
            "status": "unavailable",
            "bytes": 0,
            "detail": "journalctl returned no entries",
        },
    ]
    return report


def make_valid_v040_report() -> dict[str, Any]:
    report = make_valid_v032_report()
    report["incident_id"] = "20261205T120000Z-11111111"
    report["created_at_s"] = 1796472000
    report["blackbox_tail_summary"]["slope_window_s"] = 4
    report["blackbox_tail_summary"]["load_waveform"] = "transient_load_drop"
    report["software_faults"] = [
        {
            "kind": "soft_lockup",
            "culprit_module": "net_drv",
            "rip_symbol": "net_drv_poll+0x24/0x80",
            "cpu_id": 12,
            "task_comm": "ksoftirqd/12",
            "source": "prev_boot_kernel_err.log",
            "raw_excerpt": "watchdog: BUG: soft lockup - CPU#12 stuck for 23s! [ksoftirqd/12:89]",
        },
        {
            "kind": "oom_killer",
            "source": "prev_boot_journal_tail.log",
            "raw_excerpt": "Out of memory: Killed process 4242 (worker-sim)",
        },
    ]
    report["mca_faults"] = [
        {
            "vendor": "amd",
            "bank": 5,
            "status_hex": "0xbaa0000000000150",
            "mcacod": 336,
            "mscod": 0,
            "uncorrected": True,
            "cpu_id": 12,
            "socket_id": 0,
            "apic_id": 24,
            "dimm_slot": None,
            "pcie_bdf": None,
            "domain": "core_cache_interconnect",
            "source": "mcelog",
            "raw_excerpt": "mce: [Hardware Error]: CPU 12: Machine Check Exception: 5 Bank 5: baa0000000000150",
        }
    ]
    report["oc_posture"] = {
        "status": "undervolted_or_co",
        "signals": ["provider_undervolt", "pl1_unlocked"],
        "spec_tdp_w": 350.0,
        "pl1_w": 450.0,
        "pl2_w": 500.0,
        "peak_observed_pkg_w": 438.5,
        "mem_rated_mts": 4800,
        "mem_configured_mts": 4800,
        "base_freq_mhz": 3700,
        "peak_observed_freq_mhz": 5100,
        "provider_meta": {
            "oc_active": False,
            "vcore_offset_mv": -30,
            "co_profile": "all_core_-20",
            "bclk_mhz": 100.0,
            "fclk_mhz": 2000,
            "ppt_limit_w": 450.0,
            "provider_name": "custom-json-monitor",
            "observed_wall_s": 1796471980,
        },
    }
    report["hardware_health"] = {
        "ecc": "clean",
        "nvme": "clean",
        "pcie_aer": "firmware_first",
        "psu": "redundant",
        "thermal_margin_c": 26.0,
        "summary_line": "ECC=clean | NVMe=clean | PCIe=firmware_first | PSU=redundant | ThermalMargin=+26.0C",
    }
    report["history_pattern"] = {
        "examined_incidents": 3,
        "same_category_count": 2,
        "high_load_crash_count": 2,
        "low_load_crash_count": 0,
        "pinned_hardware_target": None,
        "random_core_or_mixed_oc_pattern": True,
        "recurring_software_module": None,
        "summary": "3 historical boots examined; 2 high-load crashes across distinct cores",
    }
    report["attribution"] = {
        "primary": "hardware_oc_suspected",
        "confidence": "high",
        "scores": {
            "software_kernel": 0,
            "hardware_oc_suspected": 120,
            "hardware_stock_defect": 0,
            "external_ops": 0,
        },
        "evidence": [
            {
                "target": "hardware_oc_suspected",
                "delta": 35,
                "code": "oc_posture_active",
                "reason": "OC/undervolt posture active (undervolted_or_co)",
            },
            {
                "target": "hardware_oc_suspected",
                "delta": 25,
                "code": "oc_load_waveform",
                "reason": "Transient load drop waveform detected before reset",
            },
        ],
        "summary": "Likely overclock/undervolt instability (high confidence).",
    }
    return report


def make_valid_v041_report() -> dict[str, Any]:
    report = make_valid_v040_report()
    report["incident_id"] = "20261206T080000Z-11111111"
    report["created_at_s"] = 1796544000
    report["host"]["hostname"] = "node-sim-el7"
    report["host"]["kernel"] = "3.10.0-1160.el7.x86_64"
    report["software_faults"] = [
        {
            "kind": "kernel_oops_bug",
            "culprit_module": None,
            "rip_symbol": "__tlb_remove_page+0xa/0xa0",
            "cpu_id": 4,
            "task_comm": "worker-sim",
            "source": "kdump_vmcore_dmesg",
            "raw_excerpt": "BUG: unable to handle kernel paging request at 0000000037c53eb0",
            "suspected_hw_corruption": True,
            "hw_corruption_reason": "upper_32bit_zeroed_stack_ptr",
            "cr2_hex": "0x0000000037c53eb0",
            "rsp_hex": "0xffff952c37c53eb8",
        }
    ]
    report["oc_posture"] = {
        "status": "stock",
        "signals": ["partial_baseline_no_power_telemetry"],
        "spec_tdp_w": None,
        "pl1_w": None,
        "pl2_w": None,
        "peak_observed_pkg_w": None,
        "mem_rated_mts": 2933,
        "mem_configured_mts": 2933,
        "base_freq_mhz": 3000,
        "peak_observed_freq_mhz": 3600,
        "provider_meta": None,
        "power_baseline_observed": False,
    }
    report["kernel_cmdline_flags"] = {
        "idle_poll": True,
        "mce_ignore_ce": True,
        "nmi_watchdog_disabled": True,
        "nosoftlockup": False,
        "noht": True,
        "flags": ["idle=poll", "mce=ignore_ce", "nmi_watchdog=0", "noht"],
    }
    report["stale_kdump_ignored"] = ["192.0.2.10-2026-11-28-03:12:00"]
    return report


def make_valid_v050_report() -> dict[str, Any]:
    report = make_valid_v041_report()
    report["incident_id"] = "20261206T090000Z-11111111"
    report["created_at_s"] = 1796547600
    report["userspace_crashes"] = {
        "total_crashes": 4,
        "sigsegv_count": 2,
        "sigill_count": 1,
        "sigbus_count": 1,
        "pointer_anomaly_count": 1,
        "distinct_binaries": ["worker_bin_a", "worker_bin_b"],
        "suspected_hw_storm": True,
        "storm_reason": "multi_binary_crash_storm",
        "samples": [
            "worker_bin_a[101]: segfault at 00007fff12345678 ip 000055aa11223344 sp 00007fff12345600 error 4 in worker_bin_a",
            "traps: worker_bin_b[202] trap invalid opcode ip:55bb22334455 sp:7ffe11223344 error:0 in worker_bin_b",
        ],
    }
    return report


def make_valid_api_ok() -> dict[str, Any]:
    return {
        "api": 1,
        "action": "version",
        "ok": True,
        "product": "hwbox",
        "product_version": "0.6.0",
        "request_id": "req-01.abc_XYZ",
        "mode": "ro",
        "data": {
            "api_versions": [1],
        },
    }


def make_valid_api_status_no_ring() -> dict[str, Any]:
    return {
        "api": 1,
        "action": "status",
        "ok": True,
        "product": "hwbox",
        "product_version": "0.6.0",
        "request_id": "status-no-ring",
        "mode": "ro",
        "data": {
            "state_dir": "/var/lib/hwbox",
            "incident_count": 0,
            "latest_incident_id": None,
            "ring_exists": False,
            "ring_valid_frames": 0,
            "last_seq": None,
            "last_frame_age_s": None,
            "active_provider_kind": None,
            "provider_state": None,
        },
    }


def make_valid_api_status_active_turbostat() -> dict[str, Any]:
    return {
        "api": 1,
        "action": "status",
        "ok": True,
        "product": "hwbox",
        "product_version": "0.6.0",
        "request_id": "status-active-1",
        "mode": "ro",
        "data": {
            "state_dir": "/var/lib/hwbox",
            "incident_count": 3,
            "latest_incident_id": "20261202T073000Z-11111111",
            "ring_exists": True,
            "ring_valid_frames": 128,
            "last_seq": 128,
            "last_frame_age_s": 1,
            "active_provider_kind": "turbostat",
            "provider_state": "ok",
        },
    }


def make_valid_api_status_degraded_native() -> dict[str, Any]:
    return {
        "api": 1,
        "action": "status",
        "ok": True,
        "product": "hwbox",
        "product_version": "0.6.0",
        "request_id": None,
        "mode": "ro",
        "data": {
            "state_dir": "/var/lib/hwbox",
            "incident_count": 1,
            "latest_incident_id": "20261202T073000Z-11111111",
            "ring_exists": True,
            "ring_valid_frames": 42,
            "last_seq": 42,
            "last_frame_age_s": 3,
            "active_provider_kind": "native",
            "provider_state": "fallback",
        },
    }


def make_valid_api_err() -> dict[str, Any]:
    return {
        "api": 1,
        "action": "report",
        "ok": False,
        "product": "hwbox",
        "product_version": "0.6.0",
        "request_id": None,
        "mode": "ro",
        "error": {
            "code": "not_found",
            "reason": "incident_not_found",
            "changed": "no",
            "product_exit": None,
            "message": "incident does not exist",
            "details": {
                "incident_id": "missing-id",
            },
        },
    }


def make_valid_grab_manifest_empty() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "hwbox_version": "0.6.0",
        "captured_at_utc": "2026-12-06T12:00:00Z",
        "mode": "unified_grab",
        "host_hostname": "REDACTED-HOST",
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "redacted": True,
        "no_collect": True,
        "full_ring_included": False,
        "live_included": True,
        "boot_history_included": False,
        "requested_last": 3,
        "incident_count": 0,
        "incidents": [],
        "warnings": [
            "no_historical_incidents",
            "blackbox_ring_absent",
            "boot_history_unavailable",
        ],
    }


def make_valid_grab_manifest_multi() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "hwbox_version": "0.6.0",
        "captured_at_utc": "2026-12-06T12:05:00Z",
        "mode": "unified_grab",
        "host_hostname": "node-sim-amd",
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "redacted": False,
        "no_collect": False,
        "full_ring_included": True,
        "live_included": True,
        "boot_history_included": True,
        "requested_last": 3,
        "incident_count": 2,
        "incidents": [
            {
                "incident_id": "20261206T090000Z-11111111",
                "boot_id": "11111111-2222-3333-4444-555555555555",
                "generated_at_utc": "2026-12-06T09:00:00Z",
                "priority": "P4",
                "category": "silent_hard_reset",
                "attribution": "hardware_oc_suspected",
                "oc_posture": "undervolted_or_co",
                "summary": "P4 silent_hard_reset",
                "relative_dir": "incidents/20261206T090000Z-11111111",
            },
            {
                "incident_id": "20261205T201500Z-aaaaaaaa",
                "boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "generated_at_utc": "2026-12-05T20:15:00Z",
                "priority": "P2",
                "category": "hw_mce_fatal",
                "summary": "P2 hw_mce_fatal",
                "relative_dir": "incidents/20261205T201500Z-aaaaaaaa",
            },
        ],
        "warnings": [],
    }


def make_valid_check_report_active() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "hwbox_version": "0.6.0",
        "checked_at_utc": "2026-12-06T12:10:00Z",
        "host": {
            "hostname": "node-sim-amd",
            "kernel": "6.8.0-generic",
            "arch": "x86_64",
            "lockdown": "none",
            "secure_boot": False,
        },
        "uptime_s": 7200,
        "strict_ok": True,
        "strict_reasons": [],
        "ring_exists": True,
        "ring_valid_frames": 240,
        "last_frame_age_s": 1,
        "active_provider": "exec_json",
        "provider_state": "ok",
        "blackbox_tail": {
            "boot_id_hash": 6914551598431754489,
            "matched_frames": 240,
            "window_sec": 10,
            "window_frames": 10,
            "tail_wall_utc": "2026-12-06T12:09:59Z",
            "tail_mono_ns": 7200000000000,
            "provider_kind": "exec_json",
            "provider_state": "ok",
            "pkg_power_w": 245.5,
            "psu_input_w": 480.0,
            "cpu_temp_c": 72.5,
            "dimm_temp_c": None,
            "vrm_temp_c": 61.0,
            "core_freq_mhz": 4650,
            "min_vcore_mv": 1120,
            "delta_pkg_power_w": 5.0,
            "delta_cpu_busy_pct": 2.5,
            "throttle_flags": 0,
            "throttle_reported": True,
            "missing_metrics": ["dimm_temp_c"],
            "precursor_soft_errors_5m": [],
            "slope_window_s": 3,
            "load_waveform": "normal",
        },
        "idle_poll_applied": True,
        "latest_incident": {
            "incident_id": "20261206T090000Z-11111111",
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "generated_at_utc": "2026-12-06T09:00:00Z",
            "priority": "P4",
            "category": "silent_hard_reset",
            "attribution": "hardware_oc_suspected",
            "oc_posture": "overclocked",
            "summary": "P4 silent_hard_reset",
            "relative_dir": "incidents/20261206T090000Z-11111111",
        },
        "doctor_ok_count": 9,
        "doctor_info_count": 3,
        "doctor_warn_count": 1,
        "doctor_fail_count": 0,
        "doctor_checks": [
            {
                "name": "systemd_units",
                "status": "ok",
                "detail": "hwbox-watch.service and hwbox-collect.service enabled",
            },
            {
                "name": "ipmi",
                "status": "warn",
                "detail": "/dev/ipmi0 not found",
                "hint": "Load ipmi_si and ipmi_devintf if a BMC is present",
            },
        ],
    }


def make_valid_check_report_minimal_fresh() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "hwbox_version": "0.6.0",
        "checked_at_utc": "2026-12-06T12:12:00Z",
        "host": {
            "hostname": "node-sim-el7",
            "kernel": "3.10.0-1160.el7.x86_64",
            "arch": "x86_64",
            "lockdown": "unknown",
            "secure_boot": None,
        },
        "strict_ok": False,
        "strict_reasons": [
            "systemd_units_not_enabled",
            "blackbox_ring_missing",
        ],
        "ring_exists": False,
        "ring_valid_frames": 0,
        "idle_poll_applied": False,
        "doctor_ok_count": 5,
        "doctor_info_count": 4,
        "doctor_warn_count": 2,
        "doctor_fail_count": 0,
        "doctor_checks": [
            {
                "name": "blackbox_ring",
                "status": "warn",
                "detail": "ring file not found",
                "hint": "Start hwbox-watch.service",
            },
        ],
    }


def make_valid_host_resources_v1() -> dict[str, Any]:
    return {
        "total_mem_mib": 131072,
        "avail_mem_mib": 118400,
        "mem_source": "proc_meminfo_mem_available",
        "disk_path": "/",
        "total_disk_mib": 512000,
        "avail_disk_mib": 310200,
        "state_disk_path": "/var/lib/hwbox",
        "state_avail_disk_mib": 310200,
        "uptime_s": 7200,
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "kernel_tainted": 16,
        "kernel_taint_flags": ["M:machine_check"],
    }


def make_valid_collectors_map_v1() -> dict[str, Any]:
    return {
        "acpi_bert": {
            "status": "not_supported",
            "detail": "/sys/firmware/acpi/tables/BERT not present",
            "duration_ms": 1,
            "records_found": 0,
        },
        "bmc_sel": {
            "status": "ok",
            "detail": "ipmitool sel elist parsed 2 fault record(s)",
            "duration_ms": 180,
            "records_found": 2,
        },
        "boot_history": {
            "status": "ok",
            "detail": "merged 2 boot record(s)",
            "duration_ms": 22,
            "records_found": 2,
        },
        "edac_sysfs": {
            "status": "disabled",
            "detail": "ACPI HEST firmware-first active; no EDAC mc* sysfs nodes",
            "duration_ms": 1,
            "records_found": 0,
        },
        "host_disk": {
            "status": "ok",
            "detail": "statvfs / avail=310200 MiB total=512000 MiB",
            "duration_ms": 1,
            "records_found": 2,
        },
        "host_memory": {
            "status": "ok",
            "detail": "proc_meminfo_mem_available avail=118400 MiB",
            "duration_ms": 1,
            "records_found": 1,
        },
        "journald_history": {
            "status": "ok",
            "detail": "scanned 2 persistent boot(s)",
            "duration_ms": 95,
            "records_found": 2,
        },
        "kdump": {
            "status": "ok",
            "detail": "no crash dumps found",
            "duration_ms": 2,
            "records_found": 0,
        },
        "kernel_taint": {
            "status": "ok",
            "detail": "kernel tainted mask=16 (M:machine_check)",
            "duration_ms": 1,
            "records_found": 1,
        },
        "mcelog": {
            "status": "not_supported",
            "detail": "/var/log/mcelog not present",
            "duration_ms": 1,
            "records_found": 0,
        },
        "nvidia_gpu": {
            "status": "not_supported",
            "detail": "no NVIDIA GPU detected",
            "duration_ms": 1,
            "records_found": 0,
        },
        "pcie_aer_sysfs": {
            "status": "disabled",
            "detail": "ACPI HEST firmware-first active",
            "duration_ms": 1,
            "records_found": 0,
        },
        "pstore": {
            "status": "ok",
            "detail": "no pstore crash files present",
            "duration_ms": 1,
            "records_found": 0,
        },
        "rasdaemon_db": {
            "status": "ok",
            "detail": "read-only SQLite3+WAL scan across 7 table(s)",
            "duration_ms": 14,
            "records_found": 1,
        },
        "storage_smart": {
            "status": "permission_denied",
            "detail": "EACCES opening /dev/nvme0",
            "duration_ms": 3,
            "records_found": 0,
        },
        "syslog_rotated": {
            "status": "ok",
            "detail": "scanned 3 rotated log file(s) including .gz",
            "duration_ms": 12,
            "records_found": 1,
        },
        "thermal_sysfs": {
            "status": "ok",
            "detail": "scanned 64 CPU thermal_throttle directories",
            "duration_ms": 1,
            "records_found": 1,
        },
    }


def make_valid_boot_history_v1() -> list[dict[str, Any]]:
    return [
        {
            "boot_offset": 0,
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "start_utc": "2026-12-15T02:30:00Z",
            "end_utc": None,
            "clean_shutdown": None,
            "source": "journald",
        },
        {
            "boot_offset": -1,
            "boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "start_utc": "2026-12-14T10:00:00Z",
            "end_utc": "2026-12-15T02:28:11Z",
            "clean_shutdown": False,
            "source": "journald",
        },
    ]


def make_valid_fault_timeline_v1() -> list[dict[str, Any]]:
    return [
        {
            "id": "flt_1a2b3c4d5e6f7081",
            "category": "hardware_error",
            "severity": "critical",
            "scope": "firmware_persistent",
            "boot_id": None,
            "boot_offset": None,
            "source": "bmc_sel",
            "corroborating_sources": ["rasdaemon_db", "syslog_rotated"],
            "first_seen_at": "2026-12-14T22:11:00Z",
            "last_seen_at": "2026-12-14T22:11:00Z",
            "count": 2,
            "summary": "Uncorrectable ECC memory error on DIMM_A1",
            "raw_excerpt": "SEL #0012 Memory Uncorrectable ECC DIMM_A1",
            "probable_cause": "Faulty DIMM or unstable memory timing/voltage",
            "suggested_action": "Reseat or replace DIMM_A1 and run memory stress verification",
        },
        {
            "id": "flt_2b3c4d5e6f708192",
            "category": "thermal_throttle",
            "severity": "warning",
            "scope": "current_boot",
            "boot_id": "11111111-2222-3333-4444-555555555555",
            "boot_offset": 0,
            "source": "thermal_sysfs",
            "first_seen_at": "2026-12-15T04:10:00Z",
            "last_seen_at": "2026-12-15T04:29:00Z",
            "count": 3,
            "summary": "CPU package thermal throttle count incremented",
            "raw_excerpt": "cpu0/thermal_throttle/package_throttle_count=3",
            "probable_cause": "Cooling headroom saturated under sustained load",
            "suggested_action": "Inspect heatsink mounting, fan curve, and chassis airflow",
        },
    ]


def make_valid_diagnostics_v1() -> dict[str, Any]:
    return {
        "schema_version": "diagnostics-v1",
        "hwbox_version": "0.7.0",
        "generated_at": "2026-12-15T04:30:00Z",
        "history_included": True,
        "since_boots": 5,
        "since_days": 30,
        "collector_timeout_ms": 5000,
        "total_timeout_ms": 20000,
        "total_duration_ms": 339,
        "partial_degraded": True,
        "host_resources": make_valid_host_resources_v1(),
        "collectors": make_valid_collectors_map_v1(),
        "boot_history": make_valid_boot_history_v1(),
        "fault_timeline": make_valid_fault_timeline_v1(),
    }


def make_valid_v070_report() -> dict[str, Any]:
    report = make_valid_v050_report()
    report["incident_id"] = "20261215T043000Z-11111111"
    report["created_at_s"] = 1797309000
    report["host_resources"] = make_valid_host_resources_v1()
    report["collectors"] = make_valid_collectors_map_v1()
    report["boot_history"] = make_valid_boot_history_v1()
    report["fault_timeline"] = make_valid_fault_timeline_v1()
    return report


def make_valid_check_report_v070() -> dict[str, Any]:
    report = make_valid_check_report_active()
    report["hwbox_version"] = "0.7.0"
    report["checked_at_utc"] = "2026-12-15T04:30:00Z"
    report["host_resources"] = make_valid_host_resources_v1()
    report["collectors"] = make_valid_collectors_map_v1()
    report["boot_history"] = make_valid_boot_history_v1()
    report["fault_timeline"] = make_valid_fault_timeline_v1()
    return report


def make_valid_api_diagnostics() -> dict[str, Any]:
    return {
        "api": 1,
        "action": "diagnostics",
        "ok": True,
        "product": "hwbox",
        "product_version": "0.7.0",
        "request_id": "diag-req-01",
        "mode": "ro",
        "data": make_valid_diagnostics_v1(),
    }


def make_valid_live_report_minimal() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "hwbox_version": "0.9.1",
        "captured_at_utc": "2026-12-23T02:52:34Z",
        "host": {
            "hostname": "REDACTED-HOST",
            "kernel": "4.18.0-553.el8_10.x86_64",
            "arch": "x86_64",
            "lockdown": "none",
            "secure_boot": False,
        },
        "boot_id": "11111111-2222-3333-4444-555555555555",
    }


def make_valid_live_report_full() -> dict[str, Any]:
    doc = make_valid_live_report_minimal()
    doc["uptime_s"] = 86400
    doc["kernel_cmdline_flags"] = {
        "idle_poll": False,
        "mce_ignore_ce": False,
        "nmi_watchdog_disabled": False,
        "nosoftlockup": False,
        "noht": False,
        "flags": [],
    }
    doc["oc_posture"] = {
        "status": "stock",
        "signals": ["power_within_spec"],
        "spec_tdp_w": 350.0,
        "pl1_w": 350.0,
        "pl2_w": 420.0,
        "peak_observed_pkg_w": 310.5,
        "mem_rated_mts": 4800,
        "mem_configured_mts": 4800,
        "base_freq_mhz": 3700,
        "peak_observed_freq_mhz": 4800,
        "provider_meta": None,
        "power_baseline_observed": True,
    }
    doc["hardware_health"] = {
        "ecc": "clean",
        "nvme": "clean",
        "pcie_aer": "firmware_first",
        "psu": "redundant",
        "thermal_margin_c": 24.5,
        "summary_line": "ECC=clean | NVMe=clean | PCIe=firmware_first | PSU=redundant | ThermalMargin=+24.5C",
    }
    doc["blackbox_tail"] = {
        "boot_id_hash": 6914551598431754489,
        "matched_frames": 120,
        "window_sec": 10,
        "window_frames": 10,
        "tail_wall_utc": "2026-12-23T02:52:33Z",
        "tail_mono_ns": 86400000000000,
        "provider_kind": "turbostat",
        "provider_state": "ok",
        "pkg_power_w": 210.0,
        "psu_input_w": 380.0,
        "cpu_temp_c": 65.5,
        "dimm_temp_c": 41.0,
        "vrm_temp_c": 52.0,
        "core_freq_mhz": 4500,
        "min_vcore_mv": 1090,
        "delta_pkg_power_w": 4.2,
        "delta_cpu_busy_pct": 1.5,
        "throttle_flags": 0,
        "throttle_reported": True,
        "missing_metrics": [],
        "precursor_soft_errors_5m": [],
        "slope_window_s": 4,
        "load_waveform": "normal",
    }
    doc["warnings"] = []
    doc["summary_lines"] = [
        "host=REDACTED-HOST kernel=4.18.0-553.el8_10.x86_64 uptime_s=86400",
        "oc_posture=stock",
    ]
    doc["host_resources"] = make_valid_host_resources_v1()
    doc["collectors"] = make_valid_collectors_map_v1()
    doc["boot_history"] = make_valid_boot_history_v1()
    doc["fault_timeline"] = make_valid_fault_timeline_v1()
    return doc


def run_self_tests() -> int:
    failures: list[str] = []

    event_validator = load_validator(SCHEMAS_DIR / "event-v1.schema.json")
    report_validator = load_validator(SCHEMAS_DIR / "report-v1.schema.json")
    api_validator = load_validator(SCHEMAS_DIR / "hwbox-api-v1.schema.json")
    grab_manifest_validator = load_validator(SCHEMAS_DIR / "grab-manifest-v1.schema.json")
    check_report_validator = load_validator(SCHEMAS_DIR / "check-report-v1.schema.json")
    diagnostics_validator = load_validator(SCHEMAS_DIR / "diagnostics-v1.schema.json")
    live_report_validator = load_validator(SCHEMAS_DIR / "live-report-v1.schema.json")

    def expect_valid(name: str, validator: Draft7Validator, doc: Any) -> None:
        errs = format_errors(validator, doc)
        if errs:
            failures.append(f"[expected VALID] {name} failed: {'; '.join(errs)}")

    def expect_invalid(name: str, validator: Draft7Validator, doc: Any) -> None:
        errs = format_errors(validator, doc)
        if not errs:
            failures.append(f"[expected INVALID] {name} unexpectedly passed validation")

    # --- event-v1 positive & negative fixtures ---
    valid_evt = make_valid_event()
    expect_valid("event-v1 canonical", event_validator, valid_evt)

    minimal_evt = copy.deepcopy(valid_evt)
    minimal_evt["timestamp_ns"] = None
    minimal_evt["aligned_ts_s"] = None
    minimal_evt["clock_delta_s"] = None
    minimal_evt["correlation_keys"] = []
    minimal_evt["raw_hex"] = None
    expect_valid("event-v1 nullable fields", event_validator, minimal_evt)

    bad_evt_ver = copy.deepcopy(valid_evt)
    bad_evt_ver["schema_version"] = 2
    expect_invalid("event-v1 wrong schema_version", event_validator, bad_evt_ver)

    bad_evt_sub = copy.deepcopy(valid_evt)
    bad_evt_sub["subsystem"] = "unknown_bus"
    expect_invalid("event-v1 invalid subsystem", event_validator, bad_evt_sub)

    bad_evt_sev = copy.deepcopy(valid_evt)
    bad_evt_sev["severity"] = "critical"
    expect_invalid("event-v1 invalid severity", event_validator, bad_evt_sev)

    bad_evt_key = copy.deepcopy(valid_evt)
    bad_evt_key["correlation_keys"] = [{"kind": "smbios_handle", "value": "not-an-int"}]
    expect_invalid("event-v1 invalid CorrelationKey value type", event_validator, bad_evt_key)

    bad_evt_extra = copy.deepcopy(valid_evt)
    bad_evt_extra["unexpected_field"] = True
    expect_invalid("event-v1 extra property rejected", event_validator, bad_evt_extra)

    bad_evt_hex = copy.deepcopy(valid_evt)
    bad_evt_hex["raw_hex"] = "zzzz"
    expect_invalid("event-v1 invalid raw_hex", event_validator, bad_evt_hex)

    # --- report-v1 positive & negative fixtures ---
    valid_rep = make_valid_report()
    expect_valid("report-v1 legacy v0.3.1 without v0.3.2 optionals", report_validator, valid_rep)

    v032_rep = make_valid_v032_report()
    expect_valid("report-v1 legacy v0.3.2/v0.3.3 backward-compat without v0.4.x optionals", report_validator, v032_rep)

    v040_rep = make_valid_v040_report()
    expect_valid("report-v1 legacy v0.4.0 backward-compat without v0.4.1 optionals", report_validator, v040_rep)

    v041_rep = make_valid_v041_report()
    expect_valid("report-v1 v0.4.1 with all 7 field-hardening optionals populated", report_validator, v041_rep)

    v050_rep = make_valid_v050_report()
    expect_valid("report-v1 v0.5.0 with userspace_crashes storm populated", report_validator, v050_rep)

    v050_null_uc = copy.deepcopy(v050_rep)
    v050_null_uc["userspace_crashes"] = None
    expect_valid("report-v1 v0.5.0 with userspace_crashes null", report_validator, v050_null_uc)

    v050_single_app = copy.deepcopy(v050_rep)
    v050_single_app["userspace_crashes"] = {
        "total_crashes": 5,
        "sigsegv_count": 5,
        "sigill_count": 0,
        "sigbus_count": 0,
        "pointer_anomaly_count": 0,
        "distinct_binaries": ["app_sim"],
        "suspected_hw_storm": False,
        "samples": ["app_sim[42]: segfault at 0000000000000010 ip 000055aa00001234 sp 00007ffe00001000 error 4 in app_sim"],
    }
    expect_valid(
        "report-v1 v0.5.0 single-app non-storm without storm_reason",
        report_validator,
        v050_single_app,
    )

    v050_single_app_null_reason = copy.deepcopy(v050_single_app)
    v050_single_app_null_reason["userspace_crashes"]["storm_reason"] = None
    expect_valid(
        "report-v1 v0.5.0 single-app non-storm with storm_reason null",
        report_validator,
        v050_single_app_null_reason,
    )

    v050_gpf_sdc = copy.deepcopy(v050_rep)
    v050_gpf_sdc["software_faults"][0]["hw_corruption_reason"] = "non_canonical_gpf_core_kernel"
    expect_valid("report-v1 v0.5.0 non_canonical_gpf_core_kernel SDC reason", report_validator, v050_gpf_sdc)

    v050_ud_sdc = copy.deepcopy(v050_rep)
    v050_ud_sdc["software_faults"][0]["hw_corruption_reason"] = "invalid_opcode_core_kernel"
    expect_valid("report-v1 v0.5.0 invalid_opcode_core_kernel SDC reason", report_validator, v050_ud_sdc)

    v041_single_bit_rep = copy.deepcopy(v041_rep)
    v041_single_bit_rep["software_faults"][0]["hw_corruption_reason"] = "single_bit_flip_kernel_ptr"
    v041_single_bit_rep["software_faults"][0]["cr2_hex"] = "0xffef952c37c53eb8"
    v041_single_bit_rep["oc_posture"]["power_baseline_observed"] = True
    expect_valid("report-v1 v0.4.1 single_bit_flip_kernel_ptr + power_baseline_observed=true", report_validator, v041_single_bit_rep)

    v041_nullable_rep = copy.deepcopy(v041_rep)
    v041_nullable_rep["software_faults"][0]["suspected_hw_corruption"] = False
    v041_nullable_rep["software_faults"][0]["hw_corruption_reason"] = None
    v041_nullable_rep["software_faults"][0]["cr2_hex"] = None
    v041_nullable_rep["software_faults"][0]["rsp_hex"] = None
    v041_nullable_rep["oc_posture"]["power_baseline_observed"] = None
    v041_nullable_rep["kernel_cmdline_flags"] = None
    v041_nullable_rep["stale_kdump_ignored"] = []
    expect_valid("report-v1 v0.4.1 optionals null/empty/false", report_validator, v041_nullable_rep)

    v040_nullable_rep = copy.deepcopy(v032_rep)
    v040_nullable_rep["blackbox_tail_summary"]["slope_window_s"] = None
    v040_nullable_rep["blackbox_tail_summary"]["load_waveform"] = None
    v040_nullable_rep["attribution"] = None
    v040_nullable_rep["software_faults"] = []
    v040_nullable_rep["mca_faults"] = []
    v040_nullable_rep["oc_posture"] = None
    v040_nullable_rep["hardware_health"] = None
    v040_nullable_rep["history_pattern"] = None
    expect_valid("report-v1 v0.4.0 optionals null/empty", report_validator, v040_nullable_rep)

    v032_nullable_rep = copy.deepcopy(valid_rep)
    v032_nullable_rep["verdict"]["recovered_via"] = None
    v032_nullable_rep["bmc_clock"]["dual_clock_detected"] = False
    v032_nullable_rep["blackbox_tail_summary"] = None
    v032_nullable_rep["same_boot_force"] = False
    v032_nullable_rep["boot_continuity"] = None
    v032_nullable_rep["raw_snapshots"] = []
    expect_valid("report-v1 v0.3.2 optionals null/empty/false", report_validator, v032_nullable_rep)

    runtime_rep = copy.deepcopy(valid_rep)
    runtime_rep["kind"] = "runtime_fault"
    runtime_rep["prev_boot_id"] = None
    runtime_rep["silent_reset_summary"] = None
    runtime_rep["baseline_snapshot"] = None
    runtime_rep["verdict"]["priority"] = "P2"
    runtime_rep["verdict"]["category"] = "runtime_hardware_fault"
    runtime_rep["verdict"]["confidence"] = "medium"
    expect_valid("report-v1 runtime_fault with null optionals", report_validator, runtime_rep)

    # Verify all 16 RebootCategory enum values are accepted.
    all_categories = [
        "graceful_shutdown",
        "remote_bmc_reset",
        "power_loss",
        "psu_failure",
        "thermal_trip",
        "vrm_protection",
        "hw_mce_fatal",
        "memory_ecc_ue",
        "pcie_fatal",
        "sync_flood",
        "kernel_panic",
        "kernel_software_fault",
        "watchdog_timeout",
        "silent_hard_reset",
        "runtime_hardware_fault",
        "unknown",
    ]
    for cat in all_categories:
        doc = copy.deepcopy(valid_rep)
        doc["verdict"]["category"] = cat
        expect_valid(f"report-v1 category={cat}", report_validator, doc)

    # Verify v0.4.0 enum enumerations are accepted.
    for wf in ["steady_high_load", "transient_load_drop", "thermal_saturation", "low_load", "normal", None]:
        doc = copy.deepcopy(v040_rep)
        doc["blackbox_tail_summary"]["load_waveform"] = wf
        expect_valid(f"report-v1 load_waveform={wf}", report_validator, doc)

    for attr_cls in [
        "software_kernel",
        "hardware_oc_suspected",
        "hardware_stock_defect",
        "external_ops",
        "indeterminate",
    ]:
        doc = copy.deepcopy(v040_rep)
        doc["attribution"]["primary"] = attr_cls
        expect_valid(f"report-v1 attribution.primary={attr_cls}", report_validator, doc)

    for sw_kind in [
        "soft_lockup",
        "hard_lockup",
        "rcu_stall",
        "hung_task",
        "kernel_oops_bug",
        "oom_killer",
        "sysrq_reset",
    ]:
        doc = copy.deepcopy(v040_rep)
        doc["software_faults"][0]["kind"] = sw_kind
        expect_valid(f"report-v1 software_faults.kind={sw_kind}", report_validator, doc)

    for mca_dom in [
        "core_cache_interconnect",
        "memory_channel",
        "pcie_io_peripheral",
        "power_thermal",
        "unknown",
    ]:
        doc = copy.deepcopy(v040_rep)
        doc["mca_faults"][0]["domain"] = mca_dom
        expect_valid(f"report-v1 mca_faults.domain={mca_dom}", report_validator, doc)

    for oc_st in ["overclocked", "undervolted_or_co", "power_unlocked", "stock", "unknown"]:
        doc = copy.deepcopy(v040_rep)
        doc["oc_posture"]["status"] = oc_st
        expect_valid(f"report-v1 oc_posture.status={oc_st}", report_validator, doc)

    for h_st in ["clean", "errors", "firmware_first", "redundant", "degraded", "unavailable", "unknown"]:
        doc = copy.deepcopy(v040_rep)
        doc["hardware_health"]["ecc"] = h_st
        expect_valid(f"report-v1 hardware_health.ecc={h_st}", report_validator, doc)

    bad_rep_prio = copy.deepcopy(valid_rep)
    bad_rep_prio["verdict"]["priority"] = "p0"
    expect_invalid("report-v1 lowercase priority rejected", report_validator, bad_rep_prio)

    bad_rep_cat = copy.deepcopy(valid_rep)
    bad_rep_cat["verdict"]["category"] = "mystery_reboot"
    expect_invalid("report-v1 unknown RebootCategory rejected", report_validator, bad_rep_cat)

    bad_rep_collector = copy.deepcopy(valid_rep)
    bad_rep_collector["collectors_status"] = [{"name": "ipmi", "status": "failed", "detail": None}]
    expect_invalid("report-v1 invalid collector status rejected", report_validator, bad_rep_collector)

    bad_rep_missing = copy.deepcopy(valid_rep)
    del bad_rep_missing["bmc_clock"]
    expect_invalid("report-v1 missing required bmc_clock rejected", report_validator, bad_rep_missing)

    bad_rep_recovered_via = copy.deepcopy(v032_rep)
    bad_rep_recovered_via["verdict"]["recovered_via"] = 123
    expect_invalid("report-v1 invalid verdict.recovered_via type rejected", report_validator, bad_rep_recovered_via)

    bad_rep_dual_clock = copy.deepcopy(v032_rep)
    bad_rep_dual_clock["bmc_clock"]["dual_clock_detected"] = "yes"
    expect_invalid("report-v1 invalid bmc_clock.dual_clock_detected type rejected", report_validator, bad_rep_dual_clock)

    bad_rep_tail_missing = copy.deepcopy(v032_rep)
    del bad_rep_tail_missing["blackbox_tail_summary"]["throttle_reported"]
    expect_invalid(
        "report-v1 blackbox_tail_summary missing throttle_reported rejected",
        report_validator,
        bad_rep_tail_missing,
    )

    bad_rep_tail_extra = copy.deepcopy(v032_rep)
    bad_rep_tail_extra["blackbox_tail_summary"]["unexpected"] = True
    expect_invalid(
        "report-v1 blackbox_tail_summary extra property rejected",
        report_validator,
        bad_rep_tail_extra,
    )

    bad_rep_same_boot_force = copy.deepcopy(v032_rep)
    bad_rep_same_boot_force["same_boot_force"] = "true"
    expect_invalid("report-v1 invalid same_boot_force type rejected", report_validator, bad_rep_same_boot_force)

    bad_rep_continuity_missing = copy.deepcopy(v032_rep)
    del bad_rep_continuity_missing["boot_continuity"]["downtime_s"]
    expect_invalid(
        "report-v1 boot_continuity missing required downtime_s rejected",
        report_validator,
        bad_rep_continuity_missing,
    )

    bad_rep_continuity_neg = copy.deepcopy(v032_rep)
    bad_rep_continuity_neg["boot_continuity"]["consecutive_unclean_boots"] = -1
    expect_invalid(
        "report-v1 boot_continuity negative consecutive_unclean_boots rejected",
        report_validator,
        bad_rep_continuity_neg,
    )

    bad_rep_raw_status = copy.deepcopy(v032_rep)
    bad_rep_raw_status["raw_snapshots"][0]["status"] = "failed"
    expect_invalid("report-v1 raw_snapshots invalid status rejected", report_validator, bad_rep_raw_status)

    bad_rep_raw_bytes = copy.deepcopy(v032_rep)
    bad_rep_raw_bytes["raw_snapshots"][0]["bytes"] = -5
    expect_invalid("report-v1 raw_snapshots negative bytes rejected", report_validator, bad_rep_raw_bytes)

    bad_rep_attr_cls = copy.deepcopy(v040_rep)
    bad_rep_attr_cls["attribution"]["primary"] = "cosmic_ray"
    expect_invalid("report-v1 invalid AttributionClass rejected", report_validator, bad_rep_attr_cls)

    bad_rep_waveform = copy.deepcopy(v040_rep)
    bad_rep_waveform["blackbox_tail_summary"]["load_waveform"] = "turbo_spike"
    expect_invalid("report-v1 invalid LoadWaveform rejected", report_validator, bad_rep_waveform)

    bad_rep_slope_zero = copy.deepcopy(v040_rep)
    bad_rep_slope_zero["blackbox_tail_summary"]["slope_window_s"] = 0
    expect_invalid("report-v1 slope_window_s=0 rejected", report_validator, bad_rep_slope_zero)

    bad_rep_slope_high = copy.deepcopy(v040_rep)
    bad_rep_slope_high["blackbox_tail_summary"]["slope_window_s"] = 61
    expect_invalid("report-v1 slope_window_s=61 rejected", report_validator, bad_rep_slope_high)

    bad_rep_sw_kind = copy.deepcopy(v040_rep)
    bad_rep_sw_kind["software_faults"][0]["kind"] = "segfault"
    expect_invalid("report-v1 invalid SoftwareFaultKind rejected", report_validator, bad_rep_sw_kind)

    bad_rep_mca_dom = copy.deepcopy(v040_rep)
    bad_rep_mca_dom["mca_faults"][0]["domain"] = "gpu_shader"
    expect_invalid("report-v1 invalid McaDomain rejected", report_validator, bad_rep_mca_dom)

    bad_rep_oc_status = copy.deepcopy(v040_rep)
    bad_rep_oc_status["oc_posture"]["status"] = "ln2_extreme"
    expect_invalid("report-v1 invalid OcPostureStatus rejected", report_validator, bad_rep_oc_status)

    bad_rep_health_state = copy.deepcopy(v040_rep)
    bad_rep_health_state["hardware_health"]["psu"] = "melted"
    expect_invalid("report-v1 invalid HealthState rejected", report_validator, bad_rep_health_state)

    bad_rep_provider_meta_extra = copy.deepcopy(v040_rep)
    bad_rep_provider_meta_extra["oc_posture"]["provider_meta"]["secret_key"] = "nope"
    expect_invalid("report-v1 ProviderOcMetadata extra property rejected", report_validator, bad_rep_provider_meta_extra)

    # v0.4.1 negative fixtures
    bad_rep_sdc_bool = copy.deepcopy(v041_rep)
    bad_rep_sdc_bool["software_faults"][0]["suspected_hw_corruption"] = "yes"
    expect_invalid("report-v1 invalid suspected_hw_corruption type rejected", report_validator, bad_rep_sdc_bool)

    bad_rep_sdc_reason = copy.deepcopy(v041_rep)
    bad_rep_sdc_reason["software_faults"][0]["hw_corruption_reason"] = 42
    expect_invalid("report-v1 invalid hw_corruption_reason type rejected", report_validator, bad_rep_sdc_reason)

    bad_rep_cr2_type = copy.deepcopy(v041_rep)
    bad_rep_cr2_type["software_faults"][0]["cr2_hex"] = 935673520
    expect_invalid("report-v1 invalid cr2_hex type rejected", report_validator, bad_rep_cr2_type)

    bad_rep_rsp_type = copy.deepcopy(v041_rep)
    bad_rep_rsp_type["software_faults"][0]["rsp_hex"] = 935673528
    expect_invalid("report-v1 invalid rsp_hex type rejected", report_validator, bad_rep_rsp_type)

    bad_rep_power_baseline = copy.deepcopy(v041_rep)
    bad_rep_power_baseline["oc_posture"]["power_baseline_observed"] = "false"
    expect_invalid("report-v1 invalid power_baseline_observed type rejected", report_validator, bad_rep_power_baseline)

    bad_rep_cmdline_extra = copy.deepcopy(v041_rep)
    bad_rep_cmdline_extra["kernel_cmdline_flags"]["unknown_param"] = True
    expect_invalid("report-v1 KernelCmdlineFlags extra property rejected", report_validator, bad_rep_cmdline_extra)

    bad_rep_cmdline_bool = copy.deepcopy(v041_rep)
    bad_rep_cmdline_bool["kernel_cmdline_flags"]["idle_poll"] = "true"
    expect_invalid("report-v1 invalid kernel_cmdline_flags.idle_poll type rejected", report_validator, bad_rep_cmdline_bool)

    bad_rep_cmdline_flags_item = copy.deepcopy(v041_rep)
    bad_rep_cmdline_flags_item["kernel_cmdline_flags"]["flags"] = [123]
    expect_invalid("report-v1 invalid kernel_cmdline_flags.flags item type rejected", report_validator, bad_rep_cmdline_flags_item)

    bad_rep_stale_kdump = copy.deepcopy(v041_rep)
    bad_rep_stale_kdump["stale_kdump_ignored"] = [123]
    expect_invalid("report-v1 invalid stale_kdump_ignored item type rejected", report_validator, bad_rep_stale_kdump)

    bad_rep_mca_sdc_leak = copy.deepcopy(v041_rep)
    bad_rep_mca_sdc_leak["mca_faults"][0]["suspected_hw_corruption"] = True
    expect_invalid("report-v1 McaFaultRecord rejects SoftwareFaultRecord SDC field", report_validator, bad_rep_mca_sdc_leak)

    # v0.5.0 negative fixtures (userspace_crashes)
    bad_uc_neg = copy.deepcopy(v050_rep)
    bad_uc_neg["userspace_crashes"]["total_crashes"] = -1
    expect_invalid("report-v1 userspace_crashes negative total_crashes rejected", report_validator, bad_uc_neg)

    bad_uc_sigsegv_type = copy.deepcopy(v050_rep)
    bad_uc_sigsegv_type["userspace_crashes"]["sigsegv_count"] = "2"
    expect_invalid("report-v1 userspace_crashes string sigsegv_count rejected", report_validator, bad_uc_sigsegv_type)

    bad_uc_storm_type = copy.deepcopy(v050_rep)
    bad_uc_storm_type["userspace_crashes"]["suspected_hw_storm"] = "true"
    expect_invalid("report-v1 userspace_crashes string suspected_hw_storm rejected", report_validator, bad_uc_storm_type)

    bad_uc_reason_type = copy.deepcopy(v050_rep)
    bad_uc_reason_type["userspace_crashes"]["storm_reason"] = 99
    expect_invalid("report-v1 userspace_crashes integer storm_reason rejected", report_validator, bad_uc_reason_type)

    bad_uc_bins_item = copy.deepcopy(v050_rep)
    bad_uc_bins_item["userspace_crashes"]["distinct_binaries"] = [123]
    expect_invalid("report-v1 userspace_crashes non-string distinct_binaries item rejected", report_validator, bad_uc_bins_item)

    bad_uc_samples_item = copy.deepcopy(v050_rep)
    bad_uc_samples_item["userspace_crashes"]["samples"] = [True]
    expect_invalid("report-v1 userspace_crashes non-string samples item rejected", report_validator, bad_uc_samples_item)

    bad_uc_missing_req = copy.deepcopy(v050_rep)
    del bad_uc_missing_req["userspace_crashes"]["samples"]
    expect_invalid("report-v1 userspace_crashes missing required samples rejected", report_validator, bad_uc_missing_req)

    bad_uc_extra = copy.deepcopy(v050_rep)
    bad_uc_extra["userspace_crashes"]["extra_field"] = "forbidden"
    expect_invalid("report-v1 userspace_crashes extra property rejected", report_validator, bad_uc_extra)

    # --- hwbox-api-v1 positive & negative fixtures ---
    valid_ok = make_valid_api_ok()
    expect_valid("hwbox-api-v1 ok=true canonical", api_validator, valid_ok)

    valid_status_no_ring = make_valid_api_status_no_ring()
    expect_valid("hwbox-api-v1 status no-ring all-nulls", api_validator, valid_status_no_ring)

    valid_status_turbostat = make_valid_api_status_active_turbostat()
    expect_valid("hwbox-api-v1 status active turbostat/ok", api_validator, valid_status_turbostat)

    for attr_val in [
        "software_kernel",
        "hardware_oc_suspected",
        "hardware_stock_defect",
        "external_ops",
        "indeterminate",
        None,
    ]:
        valid_status_attr = copy.deepcopy(valid_status_turbostat)
        valid_status_attr["data"]["latest_attribution"] = attr_val
        expect_valid(
            f"hwbox-api-v1 status with latest_attribution={attr_val}",
            api_validator,
            valid_status_attr,
        )

    valid_status_native = make_valid_api_status_degraded_native()
    expect_valid("hwbox-api-v1 status degraded native/fallback", api_validator, valid_status_native)

    valid_err = make_valid_api_err()
    expect_valid("hwbox-api-v1 ok=false canonical", api_validator, valid_err)

    valid_status_err = copy.deepcopy(valid_err)
    valid_status_err["action"] = "status"
    valid_status_err["error"]["code"] = "permission_denied"
    expect_valid("hwbox-api-v1 status error envelope unaffected by ApiStatusData", api_validator, valid_status_err)

    bad_status_attr = copy.deepcopy(valid_status_turbostat)
    bad_status_attr["data"]["latest_attribution"] = "unknown_blame"
    expect_invalid("hwbox-api-v1 status invalid latest_attribution rejected", api_validator, bad_status_attr)

    bad_status_missing = copy.deepcopy(valid_status_turbostat)
    del bad_status_missing["data"]["ring_valid_frames"]
    expect_invalid("hwbox-api-v1 status missing ring_valid_frames rejected", api_validator, bad_status_missing)

    bad_status_provider = copy.deepcopy(valid_status_turbostat)
    bad_status_provider["data"]["active_provider_kind"] = "bogus"
    expect_invalid("hwbox-api-v1 status invalid active_provider_kind rejected", api_validator, bad_status_provider)

    bad_status_state = copy.deepcopy(valid_status_turbostat)
    bad_status_state["data"]["provider_state"] = "broken"
    expect_invalid("hwbox-api-v1 status invalid provider_state rejected", api_validator, bad_status_state)

    bad_status_age = copy.deepcopy(valid_status_turbostat)
    bad_status_age["data"]["last_frame_age_s"] = -1
    expect_invalid("hwbox-api-v1 status negative last_frame_age_s rejected", api_validator, bad_status_age)

    bad_status_seq = copy.deepcopy(valid_status_turbostat)
    bad_status_seq["data"]["last_seq"] = 0
    expect_invalid("hwbox-api-v1 status zero last_seq rejected", api_validator, bad_status_seq)

    bad_status_extra = copy.deepcopy(valid_status_turbostat)
    bad_status_extra["data"]["unexpected"] = 123
    expect_invalid("hwbox-api-v1 status extra field rejected", api_validator, bad_status_extra)

    bad_api_both = copy.deepcopy(valid_ok)
    bad_api_both["error"] = valid_err["error"]
    expect_invalid("hwbox-api-v1 ok=true with both data and error rejected", api_validator, bad_api_both)

    bad_api_no_data = copy.deepcopy(valid_ok)
    del bad_api_no_data["data"]
    expect_invalid("hwbox-api-v1 ok=true missing data rejected", api_validator, bad_api_no_data)

    bad_api_err_with_data = copy.deepcopy(valid_err)
    bad_api_err_with_data["data"] = {}
    expect_invalid("hwbox-api-v1 ok=false with data rejected", api_validator, bad_api_err_with_data)

    bad_api_no_err = copy.deepcopy(valid_err)
    del bad_api_no_err["error"]
    expect_invalid("hwbox-api-v1 ok=false missing error rejected", api_validator, bad_api_no_err)

    bad_api_reqid_space = copy.deepcopy(valid_ok)
    bad_api_reqid_space["request_id"] = "bad request id"
    expect_invalid("hwbox-api-v1 invalid request_id whitespace rejected", api_validator, bad_api_reqid_space)

    bad_api_reqid_len = copy.deepcopy(valid_ok)
    bad_api_reqid_len["request_id"] = "a" * 65
    expect_invalid("hwbox-api-v1 request_id > 64 chars rejected", api_validator, bad_api_reqid_len)

    bad_api_changed = copy.deepcopy(valid_err)
    bad_api_changed["error"]["changed"] = "yes"
    expect_invalid("hwbox-api-v1 error.changed != no rejected", api_validator, bad_api_changed)

    bad_api_exit = copy.deepcopy(valid_err)
    bad_api_exit["error"]["product_exit"] = 1
    expect_invalid("hwbox-api-v1 error.product_exit != null rejected", api_validator, bad_api_exit)

    bad_api_code = copy.deepcopy(valid_err)
    bad_api_code["error"]["code"] = "unauthorized"
    expect_invalid("hwbox-api-v1 unknown error.code rejected", api_validator, bad_api_code)

    bad_api_mode = copy.deepcopy(valid_ok)
    bad_api_mode["mode"] = "admin"
    expect_invalid("hwbox-api-v1 invalid mode rejected", api_validator, bad_api_mode)

    # --- grab-manifest-v1 positive & negative fixtures ---
    valid_grab_empty = make_valid_grab_manifest_empty()
    expect_valid("grab-manifest-v1 fresh 0-incident grab", grab_manifest_validator, valid_grab_empty)

    valid_grab_multi = make_valid_grab_manifest_multi()
    expect_valid("grab-manifest-v1 multi-incident grab", grab_manifest_validator, valid_grab_multi)

    valid_grab_null_opts = copy.deepcopy(valid_grab_multi)
    valid_grab_null_opts["incidents"][0]["attribution"] = None
    valid_grab_null_opts["incidents"][0]["oc_posture"] = None
    valid_grab_null_opts["requested_last"] = 0
    expect_valid(
        "grab-manifest-v1 nullable entry fields + requested_last=0",
        grab_manifest_validator,
        valid_grab_null_opts,
    )

    valid_grab_max_last = copy.deepcopy(valid_grab_multi)
    valid_grab_max_last["requested_last"] = 10
    expect_valid("grab-manifest-v1 requested_last=10 boundary", grab_manifest_validator, valid_grab_max_last)

    for prio in ["P0", "P1", "P2", "P3", "P4"]:
        doc = copy.deepcopy(valid_grab_multi)
        doc["incidents"][0]["priority"] = prio
        expect_valid(f"grab-manifest-v1 incident priority={prio}", grab_manifest_validator, doc)

    bad_grab_ver = copy.deepcopy(valid_grab_empty)
    bad_grab_ver["schema_version"] = 2
    expect_invalid("grab-manifest-v1 wrong schema_version rejected", grab_manifest_validator, bad_grab_ver)

    bad_grab_mode = copy.deepcopy(valid_grab_empty)
    bad_grab_mode["mode"] = "multi_incident"
    expect_invalid("grab-manifest-v1 invalid mode rejected", grab_manifest_validator, bad_grab_mode)

    bad_grab_neg_count = copy.deepcopy(valid_grab_empty)
    bad_grab_neg_count["incident_count"] = -1
    expect_invalid("grab-manifest-v1 negative incident_count rejected", grab_manifest_validator, bad_grab_neg_count)

    bad_grab_last_high = copy.deepcopy(valid_grab_empty)
    bad_grab_last_high["requested_last"] = 11
    expect_invalid("grab-manifest-v1 requested_last > 10 rejected", grab_manifest_validator, bad_grab_last_high)

    bad_grab_last_neg = copy.deepcopy(valid_grab_empty)
    bad_grab_last_neg["requested_last"] = -1
    expect_invalid("grab-manifest-v1 negative requested_last rejected", grab_manifest_validator, bad_grab_last_neg)

    bad_grab_missing = copy.deepcopy(valid_grab_empty)
    del bad_grab_missing["boot_history_included"]
    expect_invalid("grab-manifest-v1 missing required boot_history_included rejected", grab_manifest_validator, bad_grab_missing)

    bad_grab_extra = copy.deepcopy(valid_grab_empty)
    bad_grab_extra["unexpected_field"] = True
    expect_invalid("grab-manifest-v1 extra root property rejected", grab_manifest_validator, bad_grab_extra)

    bad_grab_entry_prio = copy.deepcopy(valid_grab_multi)
    bad_grab_entry_prio["incidents"][0]["priority"] = "P5"
    expect_invalid("grab-manifest-v1 invalid incident priority rejected", grab_manifest_validator, bad_grab_entry_prio)

    bad_grab_entry_extra = copy.deepcopy(valid_grab_multi)
    bad_grab_entry_extra["incidents"][0]["extra_key"] = "nope"
    expect_invalid("grab-manifest-v1 BundleIndexEntry extra property rejected", grab_manifest_validator, bad_grab_entry_extra)

    bad_grab_warnings_item = copy.deepcopy(valid_grab_empty)
    bad_grab_warnings_item["warnings"] = [123]
    expect_invalid("grab-manifest-v1 non-string warning item rejected", grab_manifest_validator, bad_grab_warnings_item)

    # --- check-report-v1 positive & negative fixtures ---
    valid_check_active = make_valid_check_report_active()
    expect_valid("check-report-v1 healthy active node with tail + incident", check_report_validator, valid_check_active)

    valid_check_minimal = make_valid_check_report_minimal_fresh()
    expect_valid("check-report-v1 minimal fresh node with omitted optionals + strict failure", check_report_validator, valid_check_minimal)

    valid_check_nulls = copy.deepcopy(valid_check_minimal)
    valid_check_nulls["uptime_s"] = None
    valid_check_nulls["last_frame_age_s"] = None
    valid_check_nulls["active_provider"] = None
    valid_check_nulls["provider_state"] = None
    valid_check_nulls["blackbox_tail"] = None
    valid_check_nulls["latest_incident"] = None
    valid_check_nulls["doctor_checks"][0]["hint"] = None
    expect_valid("check-report-v1 explicit null optionals", check_report_validator, valid_check_nulls)

    bad_check_ver = copy.deepcopy(valid_check_active)
    bad_check_ver["schema_version"] = 2
    expect_invalid("check-report-v1 wrong schema_version rejected", check_report_validator, bad_check_ver)

    bad_check_missing_strict = copy.deepcopy(valid_check_active)
    del bad_check_missing_strict["strict_ok"]
    expect_invalid("check-report-v1 missing required strict_ok rejected", check_report_validator, bad_check_missing_strict)

    bad_check_neg_fail = copy.deepcopy(valid_check_active)
    bad_check_neg_fail["doctor_fail_count"] = -1
    expect_invalid("check-report-v1 negative doctor_fail_count rejected", check_report_validator, bad_check_neg_fail)

    bad_check_neg_frames = copy.deepcopy(valid_check_active)
    bad_check_neg_frames["ring_valid_frames"] = -1
    expect_invalid("check-report-v1 negative ring_valid_frames rejected", check_report_validator, bad_check_neg_frames)

    bad_check_neg_uptime = copy.deepcopy(valid_check_active)
    bad_check_neg_uptime["uptime_s"] = -5
    expect_invalid("check-report-v1 negative uptime_s rejected", check_report_validator, bad_check_neg_uptime)

    bad_check_neg_age = copy.deepcopy(valid_check_active)
    bad_check_neg_age["last_frame_age_s"] = -1
    expect_invalid("check-report-v1 negative last_frame_age_s rejected", check_report_validator, bad_check_neg_age)

    bad_check_waveform = copy.deepcopy(valid_check_active)
    bad_check_waveform["blackbox_tail"]["load_waveform"] = "turbo_spike"
    expect_invalid("check-report-v1 invalid blackbox_tail.load_waveform rejected", check_report_validator, bad_check_waveform)

    bad_check_incident_prio = copy.deepcopy(valid_check_active)
    bad_check_incident_prio["latest_incident"]["priority"] = "p4"
    expect_invalid("check-report-v1 invalid latest_incident.priority rejected", check_report_validator, bad_check_incident_prio)

    bad_check_extra = copy.deepcopy(valid_check_active)
    bad_check_extra["unexpected_root_field"] = 42
    expect_invalid("check-report-v1 extra root property rejected", check_report_validator, bad_check_extra)

    bad_check_doctor_extra = copy.deepcopy(valid_check_active)
    bad_check_doctor_extra["doctor_checks"][0]["extra"] = True
    expect_invalid("check-report-v1 DoctorCheckSummary extra property rejected", check_report_validator, bad_check_doctor_extra)

    bad_check_host_extra = copy.deepcopy(valid_check_active)
    bad_check_host_extra["host"]["extra"] = "nope"
    expect_invalid("check-report-v1 HostSummary extra property rejected", check_report_validator, bad_check_host_extra)

    # --- v0.7.0 check-report-v1 positive & negative fixtures ---
    valid_check_v070 = make_valid_check_report_v070()
    expect_valid("check-report-v1 v0.7.0 with host_resources/collectors/boot_history/fault_timeline", check_report_validator, valid_check_v070)

    valid_check_v070_null = copy.deepcopy(valid_check_v070)
    valid_check_v070_null["host_resources"] = None
    valid_check_v070_null["collectors"] = {}
    valid_check_v070_null["boot_history"] = []
    valid_check_v070_null["fault_timeline"] = []
    expect_valid("check-report-v1 v0.7.0 null/empty optionals", check_report_validator, valid_check_v070_null)

    bad_check_v070_col = copy.deepcopy(valid_check_v070)
    bad_check_v070_col["collectors"]["bmc_sel"]["status"] = "failed"
    expect_invalid("check-report-v1 v0.7.0 invalid collector status rejected", check_report_validator, bad_check_v070_col)

    bad_check_v070_cat = copy.deepcopy(valid_check_v070)
    bad_check_v070_cat["fault_timeline"][0]["category"] = "cosmic_fault"
    expect_invalid("check-report-v1 v0.7.0 invalid fault_timeline category rejected", check_report_validator, bad_check_v070_cat)

    bad_check_v070_res_extra = copy.deepcopy(valid_check_v070)
    bad_check_v070_res_extra["host_resources"]["swap_mib"] = 0
    expect_invalid("check-report-v1 v0.7.0 HostResourcesV1 extra property rejected", check_report_validator, bad_check_v070_res_extra)

    # --- v0.7.0 report-v1 positive & negative fixtures ---
    v070_rep = make_valid_v070_report()
    expect_valid("report-v1 v0.7.0 with host_resources/collectors/boot_history/fault_timeline", report_validator, v070_rep)

    v070_rep_null = copy.deepcopy(v070_rep)
    v070_rep_null["host_resources"] = None
    v070_rep_null["collectors"] = {}
    v070_rep_null["boot_history"] = []
    v070_rep_null["fault_timeline"] = []
    expect_valid("report-v1 v0.7.0 null/empty optionals", report_validator, v070_rep_null)

    bad_v070_rep_col = copy.deepcopy(v070_rep)
    bad_v070_rep_col["collectors"]["rasdaemon_db"]["status"] = "crashed"
    expect_invalid("report-v1 v0.7.0 invalid collector status rejected", report_validator, bad_v070_rep_col)

    bad_v070_rep_scope = copy.deepcopy(v070_rep)
    bad_v070_rep_scope["fault_timeline"][0]["scope"] = "next_boot"
    expect_invalid("report-v1 v0.7.0 invalid fault_timeline scope rejected", report_validator, bad_v070_rep_scope)

    bad_v070_rep_fault_extra = copy.deepcopy(v070_rep)
    bad_v070_rep_fault_extra["fault_timeline"][0]["extra_key"] = True
    expect_invalid("report-v1 v0.7.0 DiagnosticFault extra property rejected", report_validator, bad_v070_rep_fault_extra)

    # --- diagnostics-v1 positive & negative fixtures ---
    valid_diag = make_valid_diagnostics_v1()
    expect_valid("diagnostics-v1 full payload with firmware_persistent null boot fields", diagnostics_validator, valid_diag)

    minimal_diag = {
        "schema_version": "diagnostics-v1",
        "hwbox_version": "0.7.0",
        "generated_at": "2026-12-15T04:31:00Z",
        "history_included": False,
        "since_boots": 5,
        "since_days": 30,
        "collector_timeout_ms": 5000,
        "total_timeout_ms": 15000,
        "total_duration_ms": 4,
        "partial_degraded": False,
        "host_resources": {
            "total_mem_mib": 65536,
            "avail_mem_mib": 60000,
            "mem_source": "proc_meminfo_fallback",
            "disk_path": "/",
            "total_disk_mib": 256000,
            "avail_disk_mib": 200000,
        },
        "collectors": {},
        "boot_history": [],
        "fault_timeline": [],
    }
    expect_valid("diagnostics-v1 minimal payload", diagnostics_validator, minimal_diag)

    for col_status in ["ok", "disabled", "not_supported", "permission_denied", "timeout", "error"]:
        doc = copy.deepcopy(valid_diag)
        doc["collectors"]["bmc_sel"]["status"] = col_status
        expect_valid(f"diagnostics-v1 collector status={col_status}", diagnostics_validator, doc)

    for diag_cat in [
        "hardware_error",
        "thermal_throttle",
        "power_limit",
        "resource_exhaustion",
        "stability_fault",
        "timeout_or_comm",
    ]:
        doc = copy.deepcopy(valid_diag)
        doc["fault_timeline"][0]["category"] = diag_cat
        expect_valid(f"diagnostics-v1 fault category={diag_cat}", diagnostics_validator, doc)

    for diag_sev in ["info", "warning", "critical"]:
        doc = copy.deepcopy(valid_diag)
        doc["fault_timeline"][0]["severity"] = diag_sev
        expect_valid(f"diagnostics-v1 fault severity={diag_sev}", diagnostics_validator, doc)

    for diag_scope in ["current_boot", "previous_boot", "pre_install_history", "firmware_persistent"]:
        doc = copy.deepcopy(valid_diag)
        doc["fault_timeline"][0]["scope"] = diag_scope
        expect_valid(f"diagnostics-v1 fault scope={diag_scope}", diagnostics_validator, doc)

    bad_diag_ver = copy.deepcopy(valid_diag)
    bad_diag_ver["schema_version"] = "diagnostics-v2"
    expect_invalid("diagnostics-v1 wrong schema_version rejected", diagnostics_validator, bad_diag_ver)

    bad_diag_missing_res = copy.deepcopy(valid_diag)
    del bad_diag_missing_res["host_resources"]
    expect_invalid("diagnostics-v1 missing required host_resources rejected", diagnostics_validator, bad_diag_missing_res)

    bad_diag_extra = copy.deepcopy(valid_diag)
    bad_diag_extra["unexpected_field"] = True
    expect_invalid("diagnostics-v1 extra root property rejected", diagnostics_validator, bad_diag_extra)

    bad_diag_cat = copy.deepcopy(valid_diag)
    bad_diag_cat["fault_timeline"][0]["category"] = "unknown_category"
    expect_invalid("diagnostics-v1 invalid category rejected", diagnostics_validator, bad_diag_cat)

    bad_diag_sev = copy.deepcopy(valid_diag)
    bad_diag_sev["fault_timeline"][0]["severity"] = "fatal"
    expect_invalid("diagnostics-v1 invalid severity rejected", diagnostics_validator, bad_diag_sev)

    bad_diag_scope = copy.deepcopy(valid_diag)
    bad_diag_scope["fault_timeline"][0]["scope"] = "future_boot"
    expect_invalid("diagnostics-v1 invalid scope rejected", diagnostics_validator, bad_diag_scope)

    bad_diag_col_status = copy.deepcopy(valid_diag)
    bad_diag_col_status["collectors"]["host_memory"]["status"] = "degraded"
    expect_invalid("diagnostics-v1 invalid collector status rejected", diagnostics_validator, bad_diag_col_status)

    bad_diag_col_extra = copy.deepcopy(valid_diag)
    bad_diag_col_extra["collectors"]["host_memory"]["extra"] = 1
    expect_invalid("diagnostics-v1 CollectorHealth extra property rejected", diagnostics_validator, bad_diag_col_extra)

    bad_diag_count = copy.deepcopy(valid_diag)
    bad_diag_count["fault_timeline"][0]["count"] = 0
    expect_invalid("diagnostics-v1 fault count=0 rejected", diagnostics_validator, bad_diag_count)

    bad_diag_neg_mem = copy.deepcopy(valid_diag)
    bad_diag_neg_mem["host_resources"]["avail_mem_mib"] = -1
    expect_invalid("diagnostics-v1 negative avail_mem_mib rejected", diagnostics_validator, bad_diag_neg_mem)

    bad_diag_boot_extra = copy.deepcopy(valid_diag)
    bad_diag_boot_extra["boot_history"][0]["extra"] = "nope"
    expect_invalid("diagnostics-v1 BootHistoryEntry extra property rejected", diagnostics_validator, bad_diag_boot_extra)

    bad_diag_fault_extra = copy.deepcopy(valid_diag)
    bad_diag_fault_extra["fault_timeline"][0]["extra"] = "nope"
    expect_invalid("diagnostics-v1 DiagnosticFault extra property rejected", diagnostics_validator, bad_diag_fault_extra)

    # --- hwbox-api-v1 action="diagnostics" positive & negative fixtures ---
    valid_api_diag = make_valid_api_diagnostics()
    expect_valid("hwbox-api-v1 action=diagnostics valid envelope", api_validator, valid_api_diag)

    valid_api_diag_err = copy.deepcopy(valid_err)
    valid_api_diag_err["action"] = "diagnostics"
    valid_api_diag_err["error"]["code"] = "usage"
    expect_valid("hwbox-api-v1 action=diagnostics error envelope unaffected by DiagnosticsSummaryV1", api_validator, valid_api_diag_err)

    bad_api_diag_ver = copy.deepcopy(valid_api_diag)
    bad_api_diag_ver["data"]["schema_version"] = "diagnostics-v9"
    expect_invalid("hwbox-api-v1 action=diagnostics invalid data.schema_version rejected", api_validator, bad_api_diag_ver)

    bad_api_diag_col = copy.deepcopy(valid_api_diag)
    bad_api_diag_col["data"]["collectors"]["kdump"]["status"] = "skipped"
    expect_invalid("hwbox-api-v1 action=diagnostics invalid collector status rejected", api_validator, bad_api_diag_col)

    bad_api_diag_cat = copy.deepcopy(valid_api_diag)
    bad_api_diag_cat["data"]["fault_timeline"][0]["category"] = "invalid_cat"
    expect_invalid("hwbox-api-v1 action=diagnostics invalid fault category rejected", api_validator, bad_api_diag_cat)

    bad_api_diag_missing = copy.deepcopy(valid_api_diag)
    del bad_api_diag_missing["data"]["host_resources"]
    expect_invalid("hwbox-api-v1 action=diagnostics missing host_resources rejected", api_validator, bad_api_diag_missing)

    bad_api_diag_extra = copy.deepcopy(valid_api_diag)
    bad_api_diag_extra["data"]["unexpected_field"] = 123
    expect_invalid("hwbox-api-v1 action=diagnostics extra data property rejected", api_validator, bad_api_diag_extra)

    # --- v0.8.0 additive diagnostics-v1, grab-manifest-v1, and hwbox-api-v1 action="grab" fixtures ---
    valid_diag_v080 = copy.deepcopy(valid_diag)
    valid_diag_v080["hwbox_version"] = "0.8.0"
    valid_diag_v080["since_utc"] = "2026-12-21T01:00:00Z"
    valid_diag_v080["until_utc"] = "2026-12-21T02:00:00Z"
    valid_diag_v080["requested_collectors"] = ["amd_gpu", "edac_sysfs", "nvidia_gpu"]
    valid_diag_v080["skipped_collectors"] = ["storage_smart"]
    valid_diag_v080["correlation_id"] = "batch-20261221-step-03"
    valid_diag_v080["context"] = {
        "correlation_id": "batch-20261221-step-03",
        "fields": {"batch_id": "b-101", "step_id": "stress-gpu", "workload": "gemm"},
        "redacted_keys": ["fields.api_key"],
    }
    valid_diag_v080["collectors"]["nvidia_gpu"] = {
        "status": "timeout",
        "detail": "collector_status=timeout_isolated; op=nvidia-smi; pgid=4321; sigterm=true; sigkill=true; reaped=false; elapsed_ms=5450",
        "duration_ms": 5450,
        "records_found": 0,
        "collector_status": "timeout_isolated",
    }
    valid_diag_v080["baseline_delta"] = {
        "baseline_generated_at": "2026-12-21T01:00:00Z",
        "baseline_boot_id": "11111111-2222-3333-4444-555555555555",
        "current_boot_id": "11111111-2222-3333-4444-555555555555",
        "reboot_detected": False,
        "has_new_anomalies": True,
        "new_critical_count": 1,
        "new_warning_count": 0,
        "new_info_count": 0,
        "preexisting_fault_count": 1,
        "counter_deltas": [
            {
                "metric": "edac_ue",
                "baseline": 0,
                "current": 2,
                "delta": 2,
                "status": "increased",
            }
        ],
        "new_faults": [
            {
                "id": "flt_new_edac_ue_001",
                "category": "hardware_error",
                "severity": "critical",
                "scope": "current_boot",
                "source": "edac_sysfs",
                "kind": "new_fault",
                "baseline_count": 0,
                "current_count": 2,
                "delta_count": 2,
                "summary": "EDAC uncorrectable memory errors increased",
            }
        ],
        "preexisting_faults": [],
        "resolved_fault_ids": [],
        "collector_regressions": [
            {
                "collector": "nvidia_gpu",
                "baseline_status": "ok",
                "current_status": "timeout",
                "detail": "collector_status=timeout_isolated",
            }
        ],
    }
    expect_valid("diagnostics-v1 v0.8.0 additive fields valid", diagnostics_validator, valid_diag_v080)

    bad_diag_col_sub = copy.deepcopy(valid_diag_v080)
    bad_diag_col_sub["collectors"]["nvidia_gpu"]["collector_status"] = "bogus"
    expect_invalid("diagnostics-v1 invalid collector_status rejected", diagnostics_validator, bad_diag_col_sub)

    valid_api_grab = {
        "api": 1,
        "action": "grab",
        "ok": True,
        "product": "hwbox",
        "product_version": "0.8.0",
        "request_id": "grab-req-01",
        "mode": "rw",
        "data": {
            "ok": True,
            "hwbox_version": "0.8.0",
            "output_path": "/tmp/diag-bundle.tar.gz",
            "archive_root": "diag-bundle",
            "neutral_root": "diag-bundle",
            "size_bytes": 12288,
            "sha256": "a" * 64,
            "redacted": True,
            "incident_count": 0,
            "full_ring_included": False,
            "live_included": True,
            "duration_ms": 88,
            "doctor_warn_count": 0,
            "doctor_fail_count": 0,
            "warnings": [],
            "degraded_collectors": [
                {
                    "collector": "nvidia_gpu",
                    "status": "timeout",
                    "detail": "collector_status=timeout_isolated",
                    "collector_status": "timeout_isolated",
                }
            ],
            "missing_collectors": [
                {
                    "collector": "amd_gpu",
                    "status": "not_supported",
                    "detail": "no discrete AMD GPU detected",
                }
            ],
            "requested_collectors": ["amd_gpu", "nvidia_gpu"],
            "skipped_collectors": ["storage_smart"],
            "truncation_report": {
                "budget_bytes": 16384,
                "estimated_uncompressed_before_bytes": 65536,
                "final_archive_bytes": 12288,
                "truncated": True,
                "dropped_count": 1,
                "truncated_count": 1,
                "entries": [
                    {
                        "path": "live/raw/live_kernel_tail.log",
                        "action": "head_tail_truncated",
                        "tier": 2,
                        "original_bytes": 32768,
                        "retained_bytes": 4096,
                        "reason": "trimmed to fit max_archive_bytes",
                    }
                ],
            },
            "correlation_id": "batch-20261221-step-03",
            "context_included": True,
        },
    }
    expect_valid("hwbox-api-v1 action=grab valid envelope", api_validator, valid_api_grab)

    bad_api_grab_root = copy.deepcopy(valid_api_grab)
    bad_api_grab_root["data"]["neutral_root"] = "../escape"
    expect_invalid("hwbox-api-v1 action=grab invalid neutral_root rejected", api_validator, bad_api_grab_root)

    valid_manifest_v080 = copy.deepcopy(valid_grab_multi)
    valid_manifest_v080["hwbox_version"] = "0.8.0"
    valid_manifest_v080["neutral_root"] = "diag-bundle"
    valid_manifest_v080["requested_collectors"] = ["amd_gpu", "edac_sysfs"]
    valid_manifest_v080["skipped_collectors"] = ["storage_smart"]
    valid_manifest_v080["correlation_id"] = "batch-20261221-step-03"
    valid_manifest_v080["context"] = valid_diag_v080["context"]
    valid_manifest_v080["truncation_report"] = valid_api_grab["data"]["truncation_report"]
    expect_valid("grab-manifest-v1 v0.8.0 additive fields valid", grab_manifest_validator, valid_manifest_v080)

    # --- v0.9.0 optional archive_format fixtures (grab-manifest-v1 & hwbox-api-v1 action="grab") ---
    valid_manifest_v090_zip = copy.deepcopy(valid_manifest_v080)
    valid_manifest_v090_zip["hwbox_version"] = "0.9.0"
    valid_manifest_v090_zip["archive_format"] = "zip"
    expect_valid("grab-manifest-v1 v0.9.0 archive_format=zip valid", grab_manifest_validator, valid_manifest_v090_zip)

    valid_manifest_v090_tgz = copy.deepcopy(valid_manifest_v080)
    valid_manifest_v090_tgz["hwbox_version"] = "0.9.0"
    valid_manifest_v090_tgz["archive_format"] = "tar.gz"
    expect_valid("grab-manifest-v1 v0.9.0 archive_format=tar.gz valid", grab_manifest_validator, valid_manifest_v090_tgz)

    valid_manifest_v090_omit = copy.deepcopy(valid_manifest_v080)
    valid_manifest_v090_omit["hwbox_version"] = "0.9.0"
    valid_manifest_v090_omit.pop("archive_format", None)
    expect_valid("grab-manifest-v1 v0.9.0 omitting archive_format valid", grab_manifest_validator, valid_manifest_v090_omit)

    bad_manifest_v090_fmt = copy.deepcopy(valid_manifest_v090_zip)
    bad_manifest_v090_fmt["archive_format"] = "rar"
    expect_invalid("grab-manifest-v1 v0.9.0 archive_format=rar rejected", grab_manifest_validator, bad_manifest_v090_fmt)

    valid_api_grab_v090_zip = copy.deepcopy(valid_api_grab)
    valid_api_grab_v090_zip["product_version"] = "0.9.0"
    valid_api_grab_v090_zip["data"]["hwbox_version"] = "0.9.0"
    valid_api_grab_v090_zip["data"]["output_path"] = "/tmp/diag-bundle.zip"
    valid_api_grab_v090_zip["data"]["archive_format"] = "zip"
    expect_valid("hwbox-api-v1 action=grab v0.9.0 archive_format=zip valid", api_validator, valid_api_grab_v090_zip)

    valid_api_grab_v090_tgz = copy.deepcopy(valid_api_grab)
    valid_api_grab_v090_tgz["product_version"] = "0.9.0"
    valid_api_grab_v090_tgz["data"]["hwbox_version"] = "0.9.0"
    valid_api_grab_v090_tgz["data"]["archive_format"] = "tar.gz"
    expect_valid("hwbox-api-v1 action=grab v0.9.0 archive_format=tar.gz valid", api_validator, valid_api_grab_v090_tgz)

    bad_api_grab_v090_fmt = copy.deepcopy(valid_api_grab_v090_zip)
    bad_api_grab_v090_fmt["data"]["archive_format"] = "7z"
    expect_invalid("hwbox-api-v1 action=grab v0.9.0 archive_format=7z rejected", api_validator, bad_api_grab_v090_fmt)

    # --- live-report-v1 positive & negative fixtures ---
    valid_live_min = make_valid_live_report_minimal()
    expect_valid("live-report-v1 minimal required fields", live_report_validator, valid_live_min)

    valid_live_full = make_valid_live_report_full()
    expect_valid(
        "live-report-v1 full realistic shape with fault_timeline nullable boot fields",
        live_report_validator,
        valid_live_full,
    )

    valid_live_all_19 = copy.deepcopy(valid_live_full)
    valid_live_all_19["software_faults"] = [
        {
            "kind": "oom_killer",
            "source": "live_kmsg",
            "raw_excerpt": "Out of memory: Killed process 1234 (worker-sim)",
        }
    ]
    valid_live_all_19["mca_faults"] = [
        {
            "vendor": "intel",
            "uncorrected": False,
            "domain": "memory_channel",
            "source": "mcelog",
            "raw_excerpt": "mce: corrected memory error",
            "pcie_bdf": None,
        }
    ]
    valid_live_all_19["userspace_crashes"] = {
        "total_crashes": 0,
        "sigsegv_count": 0,
        "sigill_count": 0,
        "sigbus_count": 0,
        "pointer_anomaly_count": 0,
        "distinct_binaries": [],
        "suspected_hw_storm": False,
        "samples": [],
    }
    expect_valid("live-report-v1 all 19 fields populated", live_report_validator, valid_live_all_19)

    bad_live_ver_str = copy.deepcopy(valid_live_min)
    bad_live_ver_str["schema_version"] = "1"
    expect_invalid("live-report-v1 string schema_version rejected", live_report_validator, bad_live_ver_str)

    bad_live_extra = copy.deepcopy(valid_live_full)
    bad_live_extra["unexpected_field"] = True
    expect_invalid("live-report-v1 extra root property rejected", live_report_validator, bad_live_extra)

    bad_live_col_status = copy.deepcopy(valid_live_full)
    bad_live_col_status["collectors"]["bmc_sel"]["status"] = "failed"
    expect_invalid("live-report-v1 invalid collector.status rejected", live_report_validator, bad_live_col_status)

    bad_live_missing_boot = copy.deepcopy(valid_live_min)
    del bad_live_missing_boot["boot_id"]
    expect_invalid("live-report-v1 missing required boot_id rejected", live_report_validator, bad_live_missing_boot)

    if failures:
        for item in failures:
            sys.stderr.write(f"FAIL: {item}\n")
        return 1

    print("validate_schemas: OK (7 Draft-07 schemas verified + all positive/negative fixtures passed)")
    return 0


def validate_single(schema_path: Path, json_target: str) -> int:
    try:
        validator = load_validator(schema_path)
    except (OSError, json.JSONDecodeError, SchemaError) as exc:
        sys.stderr.write(f"FAIL: failed to load schema {schema_path}: {exc}\n")
        return 1

    try:
        if json_target == "-":
            raw = sys.stdin.read()
            instance = json.loads(raw)
        else:
            instance = load_json(Path(json_target))
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"FAIL: failed to parse JSON input ({json_target}): {exc}\n")
        return 1

    errs = format_errors(validator, instance)
    if errs:
        sys.stderr.write(f"FAIL: {json_target} failed validation against {schema_path}:\n")
        for err in errs:
            sys.stderr.write(f"  - {err}\n")
        return 1

    print(f"validate_schemas: OK ({json_target} conforms to {schema_path.name})")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Validate hwbox Draft-07 JSON Schemas and JSON payloads."
    )
    parser.add_argument(
        "--check-schemas",
        action="store_true",
        help="Validate all schemas in schemas/ and run built-in positive/negative fixtures (default).",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help="Path to a specific JSON Schema file to validate against.",
    )
    parser.add_argument(
        "json_input",
        nargs="?",
        default=None,
        help="Path to JSON file to validate, or '-' to read JSON from stdin.",
    )

    args = parser.parse_args(argv)

    if args.schema is not None:
        if not args.json_input:
            parser.error("--schema requires a JSON file path or '-' for stdin")
        return validate_single(args.schema, args.json_input)

    if args.json_input is not None:
        parser.error("positional json_input requires --schema <path>")

    return run_self_tests()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

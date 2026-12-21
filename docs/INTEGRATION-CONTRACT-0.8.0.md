# hwbox v0.8.0 Downstream Integration Contract

**Version**: `0.8.0` | **Effective Date**: `2026-12-21` | **Schemas**: [`schemas/hwbox-api-v1.schema.json`](../schemas/hwbox-api-v1.schema.json), [`schemas/diagnostics-v1.schema.json`](../schemas/diagnostics-v1.schema.json), [`schemas/grab-manifest-v1.schema.json`](../schemas/grab-manifest-v1.schema.json), [`schemas/check-report-v1.schema.json`](../schemas/check-report-v1.schema.json), [`schemas/report-v1.schema.json`](../schemas/report-v1.schema.json)

This document defines the additive v0.8.0 stress-testing forensics contract between `hwbox v0.8.0` and downstream orchestration engines, node health agents, and fleet diagnostics consumers. All v0.7.0 invocations documented in [`docs/INTEGRATION-CONTRACT-0.7.0.md`](INTEGRATION-CONTRACT-0.7.0.md) remain **100% backward-compatible**.

---

## 1. Backward Compatibility Guarantees (`0.7.0 -> 0.8.0`)

1. **Zero breaking changes**: Existing `hwbox api diagnostics --api 1 --history`, `hwbox check --history --json`, and `hwbox grab --no-collect --history --redact --json` invocations emit identical required fields, types, exit codes (`0` stderr on `api`, exit `0` even when `partial_degraded == true`).
2. **Strictly additive optional fields**: All v0.8.0 JSON fields (`since_utc`, `until_utc`, `requested_collectors`, `skipped_collectors`, `correlation_id`, `context`, `baseline_delta`, `collector_status`, `neutral_root`, `truncation_report`, `duration_ms`, `context_included`) are omitted when unset/unused.
3. **Preserved 6-state `status` enum**: `collectors.<name>.status` stays strictly within `ok | disabled | not_supported | permission_denied | timeout | error`. Process-group timeout isolation sets `status = "timeout"` and attaches additive `collector_status = "timeout_isolated"` (plus `collector_status=timeout_isolated` in `detail`).
4. **18 canonical collectors**: Retains all 17 v0.7.0 collector keys and adds `amd_gpu` (pure read-only sysfs/RAS, returning `not_supported` with zero errors on hosts without discrete AMD GPUs).
5. **Zero new external crates & EL7 compatibility**: `Cargo.lock` stays at 40 minimal packages; static `x86_64-unknown-linux-musl` binary remains drop-in compatible from CentOS 7.9 (glibc 2.17 / Kernel 3.10 / systemd 219) through Rocky Linux 10 and Ubuntu 24.04/26.04.

---

## 2. Stress-Testing Forensics CLI & API Patterns

### 2.1 Pre-Stress Baseline Capture & Post-Stress Delta Evaluation (`--since-baseline`)

Capture a pre-stress baseline snapshot before starting a workload batch:

```bash
hwbox api diagnostics --api 1 --history \
  --collectors stress_fast \
  --correlation-id batch-20261221-01 \
  --context-json '{"batch_id":"b-01","step_id":"precheck","workload":"idle"}' \
  > /tmp/pre_stress_baseline.json
```

After the stress window ends (or stops on fault), evaluate exact window anomalies and counter deltas:

```bash
hwbox api diagnostics --api 1 --history \
  --since-utc 2026-12-21T01:00:00Z \
  --until-utc 2026-12-21T01:15:00Z \
  --collectors gpu,pcie,edac,sel,thermal \
  --since-baseline /tmp/pre_stress_baseline.json \
  --correlation-id batch-20261221-01 \
  --context-json '{"batch_id":"b-01","step_id":"gemm-step-2","workload":"gpu-burn","stop_reason":"edac_ue"}'
```

- **Time-window precedence**: `--since-utc` / `--until-utc` require strict RFC3339 timestamps with explicit timezone (`Z` or `±HH:MM`) and validate `since <= until`. When set, they filter incoming raw signals *before* 1-minute bucket deduplication and override `--since-days` for time-series log/event sources (`journald`, rotated syslog, `rasdaemon_db`, `mcelog` including `TIME <epoch>` blocks, `bmc_sel`, GPU Xid, `boot_history`, and `fault_timeline`), while retaining untimed live `current_boot` point-in-time counters (`edac_sysfs`, `pcie_aer_sysfs`, `thermal_sysfs`, `amd_gpu`, `kernel_taint`) and untimed `firmware_persistent` static counters so `--since-utc`/`--until-utc` composes cleanly with `--since-baseline`.
- **Delta semantics (`data.baseline_delta`)**:
  - Accepts both full `hwbox-api-v1` envelope JSON (`ok == true`, `action == "diagnostics"`) and standalone `DiagnosticsSummaryV1` JSON (tolerant of missing optional fields).
  - Tracks 21 counter domains (`mce`, `edac_ce`, `edac_ue`, `pcie_aer_*`, `pcie_link_down`, `nvidia_*`, `amd_gpu_ras_ce`, `amd_gpu_ras_ue`, `amd_gpu_reset`, `amd_gpu_vram_bad_pages`, `disk_*`, `thermal_throttle`, `power_limit_throttle`, `stability_faults`, `oom_kills`).
  - Detects host reboots (`boot_id` change or `uptime_s` decrease) and counter reset/wraparound (`current < baseline`) without integer underflow (`status = "reset_or_wrapped"`), and always treats post-reboot recurring `current_boot` hardware faults/counters (including `amd_gpu_ras_*` and `amd_gpu_reset`) as fresh post-reboot anomalies rather than preexisting history.
  - Explicitly separates `new_faults` (new, count-increased, severity-escalated, or post-reset faults) from `preexisting_faults` (historical carry-overs), `resolved_fault_ids`, and `collector_regressions`.

### 2.2 Machine-Readable Bounded Neutral Bundle Capture (`api grab --api 1`)

```bash
hwbox api grab --api 1 \
  --no-collect --history --redact \
  --since-utc 2026-12-21T01:00:00Z \
  --until-utc 2026-12-21T01:15:00Z \
  --collectors fast,gpu,sel \
  --max-archive-bytes 8M \
  --neutral-root diag-bundle-01 \
  --correlation-id batch-20261221-01 \
  --context-json /tmp/batch_context.json \
  -o /tmp/diag-bundle-01.tar.gz
```

- **Envelope invariants**: `action = "grab"`, `mode = "rw"`, 0 bytes stderr on all paths, single-line C0-sanitized JSON on stdout, exit `0` on `ok == true` and `1` on `ok == false`.
- **Response `data` fields**: `output_path`, `archive_root`, `neutral_root`, `size_bytes`, `sha256`, `duration_ms`, `truncation_report`, `degraded_collectors`, `missing_collectors`, `requested_collectors`, `skipped_collectors`, `correlation_id`, `context_included`, plus all `GrabResultV1` fields.
- **`--neutral-root <name>`**: Strict safe single-segment identifier (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; rejects `/`, `\`, `..`, leading `.`/`-`, control chars, Windows reserved device names). Produces `<name>/...` directly inside the `.tar.gz` with brand-neutral notices, summaries, config headers, manifests, and scrubbed incident text/pstore (including `.z`/`.enc.z`) payloads — eliminating downstream unpack/repack overhead. *(Schema compatibility exception: the structural JSON field key `"hwbox_version": "0.8.0"` is preserved in `manifest.json` and `live/live_report.json` because Draft-07 `schemas/grab-manifest-v1.schema.json` requires that key with `additionalProperties: false`; all generated values, notices, paths, and text files remain brand-neutral.)*
- **`--max-archive-bytes <SIZE>`**: Deterministic priority-tiered retention (Tier 0 protected `manifest.json` / `context.json` / `live/live_report.json` / `GRAB_SUMMARY.txt` -> Tier 1 structured summaries -> Tier 2 UTF-8-safe head+tail text truncation -> Tier 3 binary rings dropped first). Hard guarantee: written archive is always `<= max_archive_bytes`; if even minimal Tier 0 exceeds the budget, fails cleanly with `archive_budget_too_small` (`error.code = "usage"`).

### 2.3 Built-In `--collectors` Groups

| Group / Token | Expanded Canonical Collectors |
| :--- | :--- |
| `all` | All 18 canonical collectors |
| `fast` | `acpi_bert`, `amd_gpu`, `boot_history`, `edac_sysfs`, `host_disk`, `host_memory`, `kdump`, `kernel_taint`, `mcelog`, `pcie_aer_sysfs`, `pstore`, `thermal_sysfs` (skips slow disk SMART / BMC / journald / nvidia-smi) |
| `stress_fast` / `quick` | `amd_gpu`, `bmc_sel`, `edac_sysfs`, `host_disk`, `host_memory`, `kernel_taint`, `nvidia_gpu`, `pcie_aer_sysfs`, `thermal_sysfs` |
| `gpu` | `amd_gpu`, `nvidia_gpu` |
| `pcie` | `pcie_aer_sysfs` |
| `edac` | `edac_sysfs`, `mcelog`, `rasdaemon_db` |
| `sel` / `bmc` | `bmc_sel` |
| `thermal` | `thermal_sysfs` |
| `storage` | `host_disk`, `storage_smart` |
| `host` | `host_disk`, `host_memory`, `kernel_taint` |
| `logs` | `boot_history`, `journald_history`, `kdump`, `pstore`, `syslog_rotated` |
| `hardware` | `acpi_bert`, `amd_gpu`, `bmc_sel`, `edac_sysfs`, `mcelog`, `nvidia_gpu`, `pcie_aer_sysfs`, `rasdaemon_db`, `thermal_sysfs` |

Unknown collector/group names return exit `1` (`ApiErrorCode::Usage` in `api` mode). Unselected collectors perform zero I/O and zero subprocesses and are recorded as `status = "disabled"` (non-degraded) alongside `requested_collectors` and `skipped_collectors`.

---

## 3. Process-Group Hang Isolation & AMD `amdgpu` RAS

- **Subprocess D-state hang isolation**: Every external probe (`nvidia-smi`, `ipmitool`, `smartctl`, `nvme`, `journalctl`, `last`) runs inside a dedicated Unix process group (`CommandExt::process_group(0)` / `setpgid(0, 0)`). On timeout, `hwbox` sends `SIGTERM` to `-pgid`, waits a bounded grace period (`200 ms`), escalates to `SIGKILL` on `-pgid`, polls `try_wait()` for a bounded reap window (`250 ms`), and detaches immediately without blocking on `wait()` or pipe-reader threads if a kernel driver remains stuck in `TASK_UNINTERRUPTIBLE` (D-state). The collector is reported with `status = "timeout"`, `collector_status = "timeout_isolated"`, and diagnostic isolation metadata in `detail`.
- **AMD `amdgpu` read-only RAS & BMC display filtering**: The 18th collector `amd_gpu` scans PCI/DRM sysfs read-only (`ras/*_err_count` including `umc_err_count`, `gpu_vram_bad_pages`, `gpu_reset_count`, `hwmon` temp/power/cap, throttle status, and PCIe current vs max link speed/width), strictly excluding server BMC integrated VGA adapters (ASPEED `0x1a03`, Matrox `0x102b`, Silicon Motion `0x126f`, HiSilicon `0x19e5:0x1710/0x1711`, ATI ES1000/Rage XL `0x1002:0x515e/0x4752`, Cirrus, QEMU/Bochs). Nodes without discrete AMD GPUs report `status = "not_supported"` with zero errors.

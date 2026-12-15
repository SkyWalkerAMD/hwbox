# hwbox v0.7.0 Downstream Integration Contract

**Version**: `0.7.0` | **Effective Date**: `2026-12-15` | **Schemas**: [`schemas/hwbox-api-v1.schema.json`](../schemas/hwbox-api-v1.schema.json), [`schemas/diagnostics-v1.schema.json`](../schemas/diagnostics-v1.schema.json), [`schemas/check-report-v1.schema.json`](../schemas/check-report-v1.schema.json), [`schemas/report-v1.schema.json`](../schemas/report-v1.schema.json)

This document defines the authoritative machine-readable integration contract between `hwbox v0.7.0` and downstream orchestration engines, node health agents, and fleet diagnostics consumers.

---

## 1. Recommended CLI Commands

### 1.1 Fast Baseline Probe (Live Host Health + Resources + Capability Map)

Use this command for frequent health checks, pre-flight readiness sweeps, or low-latency node polling. It spawns **zero subprocesses**, performs **zero writes**, reports accurate memory/disk resources, and maps collector availability across all 17 canonical collectors:

```bash
hwbox api diagnostics --api 1 --collector-timeout 5 --total-timeout 15
```

- **Equivalent direct check payload (`CheckReportV1`)**:
  ```bash
  hwbox check --json
  ```
- **Recommended caller process timeout**: `20 s` (`--total-timeout + 5 s`).

### 1.2 Full Pre-Install Historical Fault Forensics

Use this command during node onboarding, pre-install qualification, post-incident fleet triage, or deep health audits. It adds cross-boot `journald`, rotated `.gz`/plain `/var/log/*`, read-only `rasdaemon` SQLite DB + WAL, `/var/log/mcelog`, `/sys/fs/pstore` & `/var/lib/systemd/pstore`, bounded `/var/crash/*/vmcore-dmesg.txt` head+tail, ACPI BERT, BMC SEL (ioctl + `ipmitool` read-only fallback), NVMe/SATA/SAS SMART, NVIDIA GPU persistent health + Xid correlation, and multi-boot history (`journald` + `wtmp` + `last -x -F`):

```bash
hwbox api diagnostics --api 1 --history --since-boots 5 --since-days 30 --collector-timeout 5 --total-timeout 20
```

- **Equivalent direct check payload (`CheckReportV1` with populated `boot_history` and `fault_timeline`)**:
  ```bash
  hwbox check --history --since-boots 5 --since-days 30 --collector-timeout 5 --total-timeout 20 --json
  ```
- **Alias & Other Commands**: `--include-pre-install` is an exact alias for `--history`. All five options (`--history` / `--include-pre-install`, `--since-boots`, `--since-days`, `--collector-timeout`, `--total-timeout`) are also accepted by `hwbox collect`, `hwbox triage`, and `hwbox grab`.
- **Recommended caller process timeout**: `25 s` (`--total-timeout + 5 s`).

### 1.3 Shared CLI Flag Bounds & Parsing

| Flag | Default | Allowed Range | Format Notes |
| :--- | :--- | :--- | :--- |
| `--history` (`--include-pre-install`) | `false` | boolean flag | Enables multi-boot & external-tool historical forensic collectors. |
| `--since-boots <N>` | `5` | `1..=50` | Maximum historical boot count scanned in `journald` / boot history. |
| `--since-days <N>` | `30` | `1..=365` | Lookback window in days for historical logs and database records. |
| `--collector-timeout <DUR>` | `5` (`5000 ms`) | `500 ms`..=`60 s` | Bare integer parses as **seconds** (e.g. `5` -> `5000 ms`); explicit suffixes `Ns` and `Nms` are also accepted. |
| `--total-timeout <DUR>` | `20` (`20000 ms`) | `1 s`..=`300 s` | Bare integer parses as **seconds** (e.g. `20` -> `20000 ms`); explicit suffixes `Ns` and `Nms` are also accepted. |
| `--request-id <ID>` | `null` | `^[A-Za-z0-9._-]{1,64}$` | Optional correlation token echoed verbatim in `hwbox-api-v1`. |
| `--state-dir <DIR>` | `/var/lib/hwbox` | valid directory path | Also probed for optional `state_avail_disk_mib` when present. |

---

## 2. Timeout, Exit-Code & Graceful Degradation Contract

### 2.1 Zero-Fallback Non-Failing Exit Contract

Downstream node health agents must never fall back to reduced kernel-native parsing simply because one optional hardware interface or helper utility is slow, restricted, or absent.

- **`hwbox api diagnostics --api 1 [...]`** emits a single-line JSON `hwbox-api-v1` envelope to `stdout`, writes **0 bytes to `stderr`** on every code path, and returns **exit code `0`** (`ok: true`) even when one or more collectors report `timeout`, `permission_denied`, `error`, `disabled`, or `not_supported`.
- **`hwbox check [--history] --json`** (without `--strict`) similarly returns **exit code `0`** with single-line `CheckReportV1` JSON and **0 bytes to `stderr`** regardless of individual collector degradation.
- Exit code `1` occurs **only** on invalid CLI usage (bad flag, out-of-range timeout/window, unsupported `--api` version) or an unrecoverable top-level serialization failure.
- **Per-collector & total deadline governance**: Every subprocess-backed collector runs under `min(remaining_total_budget, collector_timeout)`. On timeout, the child process is killed and reaped immediately, `collectors.<name>.status` is set to `"timeout"`, and execution continues to subsequent collectors until the total budget expires. Once `--total-timeout` is exhausted, remaining unexecuted collectors are recorded with `status: "timeout"` and `detail: "skipped: total timeout budget exhausted"`.
- **Caller timeout margin**: Downstream callers MUST configure their external process timeout to at least **`--total-timeout + 5s`** so `hwbox` always has headroom to reap any timed-out child and flush valid JSON.

### 2.2 Six-State Collector Status Semantics (`collectors.<name>.status`)

Each entry in `collectors` carries `{ "status", "detail", "duration_ms", "records_found" }`. Consumers should interpret the 6 states as follows:

| `status` | Sets `partial_degraded`? | Operational Meaning & Recommended Consumer Handling |
| :--- | :---: | :--- |
| `ok` | `false` | Collector completed normally (`records_found: 0` means clean / no faults observed). |
| `disabled` | `false` | Expected policy or mode state: e.g., ACPI HEST Firmware-First owns EDAC/PCIe AER (OS sysfs counters are intentionally empty), volatile `journald` (`/var/log/journal` absent), or `--history` was not requested for historical collectors. **Do not treat as an agent error.** |
| `not_supported` | `false` | Hardware, firmware table, device node, or optional CLI tool is absent on this host (e.g., no NVIDIA GPU, no `/dev/ipmi0` and no `ipmitool`, no `/sys/firmware/acpi/tables/BERT`, no `rasdaemon` DB, no `smartctl`/`nvme`). **Do not treat as an agent error.** |
| `permission_denied` | `true` | Target file, device, or tool exists but returned `EACCES`/`EPERM` under the invoking UID. Surface a privilege advisory without discarding the rest of the payload. |
| `timeout` | `true` | Collector exceeded `--collector-timeout` or was skipped after `--total-timeout` exhaustion. Retry later or widen timeouts if persistent; retain all other collector results. |
| `error` | `true` | Unexpected I/O failure, corrupt artifact (e.g. truncated SQLite/gzip file), or non-recoverable helper exit code. Log `detail` for triage while consuming valid results from all remaining collectors. |

> **Summary rule**: `partial_degraded` is `true` if and only if at least one collector has status `permission_denied`, `timeout`, or `error`. `disabled` and `not_supported` never mark a healthy host as degraded.

### 2.3 Commands NOT Recommended as Primary Live Health Probes

| Command | Why NOT to Use as Primary Live Health Probe | What to Use Instead |
| :--- | :--- | :--- |
| `hwbox check --strict` | Designed as an Ansible/CI service-readiness gate. Returns **exit code `2`** on fresh hosts where `hwbox-watch.service` is not yet enabled or `blackbox.ring` is missing/empty/stale (`> 30 s`), even if the server hardware is 100% healthy. | `hwbox api diagnostics --api 1` or `hwbox check [--history] --json` |
| `hwbox api latest --api 1` | Queries the stored incident store (`/var/lib/hwbox/incidents/`). Returns **exit code `1`** (`error.code = "not_found"`) on any host before its first `hwbox collect` incident is written. | `hwbox api diagnostics --api 1 [--history]` (and query `api status` / `api latest` only for post-reboot stored incidents) |

---

## 3. Canonical Collector Keys, Categories & Scopes

### 3.1 The 17 Canonical `collectors` Keys

`collectors` is a lexicographically sorted map keyed by these 17 stable identifiers:

1. `acpi_bert` — `/sys/firmware/acpi/tables/BERT` & `data/BERT` UEFI 2.10 CPER boot error records
2. `bmc_sel` — `/dev/ipmi0` read-only ioctl with read-only `ipmitool sel elist` fallback
3. `boot_history` — Current `/proc/sys/kernel/random/boot_id` + `--history` merge of `journalctl --list-boots`, `/var/log/wtmp`, and `last -x -F`
4. `edac_sysfs` — `/sys/devices/system/edac/mc/*` CE/UE counters (HEST Firmware-First aware)
5. `host_disk` — `libc::statvfs` on `/` and optional `--state-dir`
6. `host_memory` — `/proc/meminfo` (`MemAvailable`, fallback `MemFree + Buffers + Cached` on pre-3.14 kernels)
7. `journald_history` — Persistent `/var/log/journal` check + `--history` cross-boot `journalctl -b <offset>`
8. `kdump` — Bounded head+tail reader on `/var/crash/*/vmcore-dmesg.txt` & `dmesg.txt` (never reads `vmcore`)
9. `kernel_taint` — `/proc/sys/kernel/tainted` bitmask decoder (bits `0..=18`, hardware/crash flags `M`/`B`/`D`/`L`)
10. `mcelog` — Bounded `<= 64 KiB` non-symlink tail of `/var/log/mcelog`
11. `nvidia_gpu` — Zero-subprocess GPU presence check + `--history` read-only `nvidia-smi` ECC/retired/remapped health & `NVRM: Xid` BDF correlation
12. `pcie_aer_sysfs` — `/sys/bus/pci/devices/*/aer_dev_*` counters (HEST Firmware-First aware)
13. `pstore` — `/sys/fs/pstore` and recursive `/var/lib/systemd/pstore` salvage (read-only)
14. `rasdaemon_db` — Pure-Rust read-only SQLite 3 + WAL reader over `/var/lib/rasdaemon/ras-mc_event.db` (7 tables)
15. `storage_smart` — NVMe `/dev/nvme*` ioctl (`RAE=1`) + `--history` read-only `nvme smart-log` and `smartctl` (EL7 text + optional JSON)
16. `syslog_rotated` — Symlink-safe bounded scanner over `/var/log/{messages,syslog,kern.log,dmesg}*` (plain + `.gz` streaming)
17. `thermal_sysfs` — `/sys/devices/system/cpu/cpu*/thermal_throttle/*` thermal and power-limit throttle counters

### 3.2 Unified Fault Timeline Taxonomy (`fault_timeline[]`)

Every entry in `fault_timeline` carries a deterministic SHA-256 fingerprint ID (`flt_<16hex>`) computed across `(category, normalized_dedup_domain, boot_id|boot_offset, utc_minute_bucket)` — deliberately excluding `source` so duplicate records of the same fault across `journald`, rotated `syslog`, and `rasdaemon_db` collapse into a single `DiagnosticFault` with `corroborating_sources` populated instead of inflating counts.

- **6 `category` enum values**:
  - `hardware_error` — CPU MCA/MCE, memory ECC CE/UE, PCIe AER/link down, NVMe/SATA/SAS media/SMART faults, NVIDIA GPU ECC/Xid/fallen-off-bus, ACPI BERT CPER, BMC SEL hardware faults.
  - `thermal_throttle` — CPU package/core thermal throttling, NVMe/GPU over-temperature warnings or thermal trips.
  - `power_limit` — CPU package/core power-limit throttling, PSU redundancy loss or power-rail faults.
  - `resource_exhaustion` — OOM killer invocations, low memory/disk pressure events.
  - `stability_fault` — Kernel panics/Oops/BUGs, soft/hard lockups, RCU stalls, hung tasks, watchdog resets, unclean reboots (`wtmp`/`last`), hardware/crash kernel taint (`M`/`B`/`D`/`L`).
  - `timeout_or_comm` — Storage/PCIe/BMC/GPU command timeouts, link/bus communication resets, driver reset loops.
- **3 `severity` enum values**: `info`, `warning`, `critical`.
- **4 `scope` enum values**:
  - `current_boot` — Observed in the active boot (`boot_offset: 0`).
  - `previous_boot` — Observed in the immediately preceding boot (`boot_offset: -1`).
  - `pre_install_history` — Observed in older boots (`boot_offset <= -2`) or rotated historical OS logs/databases predating `hwbox` installation.
  - `firmware_persistent` — Hardware/firmware non-volatile counters or out-of-band logs that persist across OS reinstalls (BMC SEL, ACPI BERT, NVMe/SATA/SAS SMART, NVIDIA GPU aggregate ECC/remapped rows). **`boot_id` and `boot_offset` are always serialized as explicit JSON `null`** for `firmware_persistent` entries so downstream parsers can read both keys unconditionally.

---

## 4. Schema-Verified JSON Response Example

The following complete example conforms strictly to both [`schemas/hwbox-api-v1.schema.json`](../schemas/hwbox-api-v1.schema.json) and [`schemas/diagnostics-v1.schema.json`](../schemas/diagnostics-v1.schema.json) (pretty-printed here for readability; `hwbox api diagnostics` emits it as a single compact line terminated by `\n` with 0 stderr):

```json
{
  "api": 1,
  "action": "diagnostics",
  "ok": true,
  "product": "hwbox",
  "product_version": "0.7.0",
  "request_id": "node-health-01",
  "mode": "ro",
  "data": {
    "schema_version": "diagnostics-v1",
    "hwbox_version": "0.7.0",
    "generated_at": "2026-12-15T04:30:00Z",
    "history_included": true,
    "since_boots": 5,
    "since_days": 30,
    "collector_timeout_ms": 5000,
    "total_timeout_ms": 20000,
    "total_duration_ms": 842,
    "partial_degraded": true,
    "host_resources": {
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
      "kernel_taint_flags": [
        "M:machine_check"
      ]
    },
    "collectors": {
      "acpi_bert": {
        "status": "not_supported",
        "detail": "/sys/firmware/acpi/tables/BERT not present",
        "duration_ms": 1,
        "records_found": 0
      },
      "bmc_sel": {
        "status": "ok",
        "detail": "ipmitool sel elist parsed 2 fault record(s)",
        "duration_ms": 215,
        "records_found": 2
      },
      "boot_history": {
        "status": "ok",
        "detail": "merged 3 boot record(s) from journald and wtmp",
        "duration_ms": 48,
        "records_found": 3
      },
      "edac_sysfs": {
        "status": "disabled",
        "detail": "ACPI HEST firmware-first active; no EDAC mc* sysfs nodes exposed",
        "duration_ms": 1,
        "records_found": 0
      },
      "host_disk": {
        "status": "ok",
        "detail": "statvfs / avail=310200 MiB total=512000 MiB",
        "duration_ms": 1,
        "records_found": 2
      },
      "host_memory": {
        "status": "ok",
        "detail": "proc_meminfo_mem_available avail=118400 MiB total=131072 MiB",
        "duration_ms": 1,
        "records_found": 1
      },
      "journald_history": {
        "status": "ok",
        "detail": "scanned 3 persistent boot(s)",
        "duration_ms": 182,
        "records_found": 3
      },
      "kdump": {
        "status": "ok",
        "detail": "scanned 1 crash directory head+tail",
        "duration_ms": 9,
        "records_found": 1
      },
      "kernel_taint": {
        "status": "ok",
        "detail": "kernel tainted mask=16 (M:machine_check)",
        "duration_ms": 1,
        "records_found": 1
      },
      "mcelog": {
        "status": "not_supported",
        "detail": "/var/log/mcelog not present",
        "duration_ms": 1,
        "records_found": 0
      },
      "nvidia_gpu": {
        "status": "not_supported",
        "detail": "no NVIDIA GPU detected",
        "duration_ms": 1,
        "records_found": 0
      },
      "pcie_aer_sysfs": {
        "status": "disabled",
        "detail": "ACPI HEST firmware-first active; zero PCIe AER sysfs devices",
        "duration_ms": 1,
        "records_found": 0
      },
      "pstore": {
        "status": "ok",
        "detail": "no pstore crash files present",
        "duration_ms": 2,
        "records_found": 0
      },
      "rasdaemon_db": {
        "status": "ok",
        "detail": "read-only SQLite3+WAL scan across 7 table(s)",
        "duration_ms": 19,
        "records_found": 2
      },
      "storage_smart": {
        "status": "timeout",
        "detail": "smartctl /dev/sda exceeded 5000ms collector timeout",
        "duration_ms": 340,
        "records_found": 1
      },
      "syslog_rotated": {
        "status": "ok",
        "detail": "scanned 4 rotated log file(s) including .gz",
        "duration_ms": 18,
        "records_found": 2
      },
      "thermal_sysfs": {
        "status": "ok",
        "detail": "scanned 64 CPU thermal_throttle directories",
        "duration_ms": 1,
        "records_found": 2
      }
    },
    "boot_history": [
      {
        "boot_offset": 0,
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "start_utc": "2026-12-15T02:30:00Z",
        "end_utc": null,
        "clean_shutdown": null,
        "source": "journald"
      },
      {
        "boot_offset": -1,
        "boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "start_utc": "2026-12-14T10:00:00Z",
        "end_utc": "2026-12-15T02:28:11Z",
        "clean_shutdown": false,
        "source": "journald"
      },
      {
        "boot_offset": -2,
        "boot_id": "22222222-3333-4444-5555-666666666666",
        "start_utc": "2026-12-10T01:00:00Z",
        "end_utc": "2026-12-14T09:58:00Z",
        "clean_shutdown": true,
        "source": "wtmp"
      }
    ],
    "fault_timeline": [
      {
        "id": "flt_1a2b3c4d5e6f7081",
        "category": "hardware_error",
        "severity": "critical",
        "scope": "firmware_persistent",
        "boot_id": null,
        "boot_offset": null,
        "source": "bmc_sel",
        "corroborating_sources": [
          "rasdaemon_db",
          "syslog_rotated"
        ],
        "first_seen_at": "2026-12-14T22:11:00Z",
        "last_seen_at": "2026-12-14T22:11:00Z",
        "count": 2,
        "summary": "Uncorrectable ECC memory error on DIMM_A1",
        "raw_excerpt": "SEL #0012 | 12/14/2026 | 22:11:00 | Memory #0x0c | Uncorrectable ECC DIMM_A1 | Asserted",
        "probable_cause": "Faulty memory module, contact seating defect, or unstable memory voltage/timing",
        "suggested_action": "Reseat or replace DIMM_A1 and validate under memory stress before returning node to service"
      },
      {
        "id": "flt_2b3c4d5e6f708192",
        "category": "stability_fault",
        "severity": "critical",
        "scope": "previous_boot",
        "boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "boot_offset": -1,
        "source": "kdump",
        "corroborating_sources": [
          "journald_prev_boot"
        ],
        "first_seen_at": "2026-12-15T02:28:11Z",
        "last_seen_at": "2026-12-15T02:28:11Z",
        "count": 1,
        "summary": "Kernel panic captured in kdump vmcore-dmesg.txt",
        "raw_excerpt": "Kernel panic - not syncing: Fatal machine check on CPU 4",
        "probable_cause": "Uncorrectable hardware exception or fatal kernel fault during previous boot",
        "suggested_action": "Correlate panic trace with MCA/SEL hardware records and inspect kdump vmcore-dmesg.txt"
      },
      {
        "id": "flt_3c4d5e6f708192a3",
        "category": "thermal_throttle",
        "severity": "warning",
        "scope": "current_boot",
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "boot_offset": 0,
        "source": "thermal_sysfs",
        "first_seen_at": "2026-12-15T04:10:00Z",
        "last_seen_at": "2026-12-15T04:29:00Z",
        "count": 4,
        "summary": "CPU package thermal throttle count incremented (4 events)",
        "raw_excerpt": "cpu0/thermal_throttle/package_throttle_count=4",
        "probable_cause": "Insufficient thermal headroom or fan/heatsink cooling degradation under load",
        "suggested_action": "Inspect heatsink mounting, thermal interface, chassis airflow, and fan curves"
      },
      {
        "id": "flt_4d5e6f708192a3b4",
        "category": "power_limit",
        "severity": "info",
        "scope": "current_boot",
        "boot_id": "11111111-2222-3333-4444-555555555555",
        "boot_offset": 0,
        "source": "thermal_sysfs",
        "first_seen_at": "2026-12-15T04:15:00Z",
        "last_seen_at": "2026-12-15T04:25:00Z",
        "count": 2,
        "summary": "CPU package power limit throttle count incremented (2 events)",
        "raw_excerpt": "cpu0/thermal_throttle/package_power_limit_count=2",
        "probable_cause": "Sustained workload reached platform TDP/PPT or VRM current limit",
        "suggested_action": "Verify BIOS power limits and PSU/VRM headroom if sustained full-turbo clocks are required"
      },
      {
        "id": "flt_5e6f708192a3b4c5",
        "category": "resource_exhaustion",
        "severity": "warning",
        "scope": "pre_install_history",
        "boot_id": "22222222-3333-4444-5555-666666666666",
        "boot_offset": -2,
        "source": "syslog_rotated",
        "first_seen_at": "2026-12-12T18:40:12Z",
        "last_seen_at": "2026-12-12T18:40:12Z",
        "count": 1,
        "summary": "Kernel OOM killer terminated process worker-sim",
        "raw_excerpt": "Out of memory: Killed process 4242 (worker-sim) total-vm:65536000kB",
        "probable_cause": "Host physical memory exhausted by workload allocation spike",
        "suggested_action": "Review workload memory limits, cgroup quotas, and available host RAM"
      },
      {
        "id": "flt_6f708192a3b4c5d6",
        "category": "timeout_or_comm",
        "severity": "warning",
        "scope": "firmware_persistent",
        "boot_id": null,
        "boot_offset": null,
        "source": "nvme_smart",
        "first_seen_at": "2026-12-15T04:30:00Z",
        "last_seen_at": "2026-12-15T04:30:00Z",
        "count": 3,
        "summary": "NVMe /dev/nvme0n1 reported 3 unsafe shutdowns and error log entries",
        "raw_excerpt": "nvme0n1: unsafe_shutdowns=3 num_err_log_entries=3 media_errors=0",
        "probable_cause": "Abrupt power cuts, PCIe link resets, or storage controller command timeouts",
        "suggested_action": "Verify NVMe firmware revision, PCIe link stability, and power-loss protection"
      }
    ]
  }
}
```

---

## 5. Strictly Read-Only Security & Safety Guarantees

`hwbox v0.7.0` upholds a zero-mutation security posture across every diagnostic collector:

- **Zero BMC SEL clearing**: Never invokes `ipmitool sel clear` or any write NetFn/Cmd. Direct `/dev/ipmi0` access disables event queuing (`IPMICTL_SET_GETS_EVENTS_CMD(0)`) and permits strictly 6 read-only IPMI commands; CLI fallback executes strictly `ipmitool sel elist`.
- **Zero `pstore` deletion**: Reads `/sys/fs/pstore` and `/var/lib/systemd/pstore` (bounded depth `<= 3`, `<= 64` files, `<= 1 MiB`/file, `<= 8 MiB` total) without unlinking or truncating any entries.
- **Zero SQLite mutation or `-wal`/`-shm` sidecar creation**: Reads `/var/lib/rasdaemon/ras-mc_event.db` (and an optional existing `<= 32 MiB` `-wal` file) via a pure Safe Rust (`#![forbid(unsafe_code)]`) read-only SQLite 3 B-tree + WAL reader opened strictly with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`. Never opens the database read-write and never creates `-wal` or `-shm` files on disk.
- **Zero giant `vmcore` binary reads**: Under `/var/crash/*`, `hwbox` reads strictly bounded head and tail slices of text `vmcore-dmesg.txt` / `dmesg.txt` using `Seek` and **never** opens or reads multi-gigabyte `vmcore` crash dumps.
- **Gzip-bomb & memory exhaustion defense**: Rotated `.gz` log scanning streams through `flate2::read::MultiGzDecoder` with `.take(16 MiB + 1)` decompression caps, `200,000`-line caps, and `500`-match caps per file.
- **Symlink & raw-hardware boundary**: Uses `O_NOFOLLOW` / `symlink_metadata().file_type().is_file()` across rotated logs, `rasdaemon` DB/WAL, `pstore`, `kdump`, and configs; zero `/dev/mem` and zero `/dev/port` access; zero reads on `remote_udp.psk_file`.

---

## 6. CentOS 7.9 / EL7 Compatibility Notes

`hwbox v0.7.0` is built and smoke-tested for full drop-in execution from **CentOS 7.9 (glibc 2.17 / Kernel 3.10 / systemd 219)** through **Rocky Linux 10**, **Debian 12**, and **Ubuntu 26.04**:

- **Static musl ELF64 binary**: Zero runtime dependency on `glibc 2.17` or `libsqlite3.so`; RPM ships with `w2.xzdio` payload and `AutoReqProv: no`.
- **Kernel 3.10 safe syscalls & `/proc/meminfo` fallback**: Disk free space uses POSIX `libc::statvfs` (never Linux 4.11+ `statx`); memory probing reads `MemAvailable` and automatically falls back to `MemFree + Buffers + Cached` (`mem_source: "proc_meminfo_fallback"`) on pre-3.14 kernels.
- **`systemd 219` `journalctl` compatibility**: Historical journal queries use `-b <offset> --no-pager -o short-unix -p 0..4 -n <N>` and filter lines in pure Rust — never passing `--grep` (added in `systemd 237`).
- **EL7 `last` & `smartctl` compatibility**: Boot history fallback invokes `last -x -F` (never newer `util-linux` `--time-format iso`); SMART parsing handles classic EL7 `smartctl -a` text output natively without requiring `smartctl -j`.
- **EL7 `rasdaemon` schema resilience**: The pure-Rust SQLite 3 + WAL reader resolves columns dynamically by name from `sqlite_master` DDL so older EL7 `rasdaemon` table subsets decode cleanly without errors.

---

## 7. Backward Compatibility & `0.6.0 -> 0.7.0` Change Summary

- **100% Backward-Compatible Schemas**: Existing `v0.3.1`–`v0.6.0` `IncidentReport`, `CheckReportV1`, `LiveSnapshotV1`, `GrabManifestV1`, and `hwbox-api-v1` payloads remain valid unchanged. The four new optional fields (`host_resources`, `collectors`, `boot_history`, `fault_timeline`) are strictly additive and omitted when empty/unset.
- **Frozen Binary Wire ABIs**: `schemas/ingest-v1.h` (`256 B` `IngestFrameV1`) and `schemas/udp-v1.h` (`364 B` `HwboxUdpPacketV1`) are untouched.
- **Zero New External Dependencies**: `Cargo.lock` remains at 40 minimal packages (zero `rusqlite`, `libsqlite3-sys`, `tokio`, or `async-std`).

### Summary of `0.6.0 -> 0.7.0` Additions
1. **New `hwbox api diagnostics --api 1`** action and **`schemas/diagnostics-v1.schema.json`** (`DiagnosticsSummaryV1`) with non-failing degraded exit `0` contract.
2. **Pre-install historical forensics (`--history` / `--include-pre-install`)** covering multi-boot `journald`, rotated `.gz`/plain `/var/log/*`, pure-Rust read-only `rasdaemon` SQLite 3 + WAL, `mcelog`, `/var/lib/systemd/pstore`, `kdump` head+tail, ACPI BERT, BMC SEL (`ipmitool` fallback), NVMe/SATA/SAS SMART, NVIDIA GPU health + Xid correlation, and multi-boot history.
3. **Accurate `host_resources`** (`/proc/meminfo` + `libc::statvfs` + `/proc/sys/kernel/tainted`) and **17-key 6-state `collectors` health map** (`ok|disabled|not_supported|permission_denied|timeout|error`).
4. **Unified `fault_timeline` deduplication & attribution engine** (6 categories, 4 scopes, deterministic `flt_<16hex>` SHA-256 fingerprints, cross-source `corroborating_sources`, explicit `null` boot fields for `firmware_persistent`, UTF-8-safe excerpts, `probable_cause`, and `suggested_action`).
5. **APEI/HEST Firmware-First EDAC alignment**: `HardwareHealthSummary.ecc` and `collectors.edac_sysfs` accurately report `firmware_first` / `disabled` when `/sys/firmware/acpi/tables/HEST` is active and OS EDAC sysfs nodes are absent.

# Telemetry Provider & `hwbox-ingest-v1` Wire Protocol

`hwbox` decouples hardware telemetry acquisition from blackbox recording and fault classification through a 5-level priority cascade and a canonical 256-byte binary frame format (`hwbox-ingest-v1`).

---

## 1. 5-Level Telemetry Priority Cascade

On every `hwbox watch` sampling tick, `TelemetryManager` selects the highest-priority healthy provider and records `provider_kind` and `provider_state` (`0 = OK`, `1 = DEGRADED`, `2 = FALLBACK`) directly in each 256-byte frame:

| Priority | `provider_kind` | Name | Description |
| --- | --- | --- | --- |
| **1** | `1` (`INGEST`) | Unix Datagram Ingest | Receives 256-byte `hwbox-ingest-v1` frames pushed to `<run_dir>/ingest.sock` (default `/run/hwbox/ingest.sock`). If no valid frame arrives within `ingest_stale_timeout_ms` (default `3000 ms`), marks ingest stale and falls back to Priority 2+. |
| **2** | `2` (`EXEC_JSON`) | Drop-in `exec-json` | Executes enabled providers configured under `providers_dirs` (`*.toml`), sorted by `(priority, filename)`. Maps JSON stdout via RFC 6901 JSON Pointers. |
| **3** | `3` (`TURBOSTAT`) | Resident `turbostat` | Reads streaming summaries from `turbostat --Summary --quiet` when `enable_turbostat = true` and `turbostat` is installed. |
| **4** | `4` (`SENSORS`) | Supplemental `sensors -j` | Runs when `enable_sensors = true`; fills only missing VRM/DIMM/board temperature channels and NEVER overwrites higher-priority readings. |
| **5** | `5` (`NATIVE`) | Native Linux sysfs/procfs | Pure-Rust reader for `hwmon` (`k10temp`/`coretemp`) + `thermal_zone*` CPU fallback, `intel-rapl` (with `max_energy_range_uj` wraparound handling), `cpufreq`, `/proc/stat`, and `/proc/meminfo`. Also powers field-level non-overwriting backfill (`v0.5.0+`). |

### Field-Level Native Linux Backfill (`[telemetry] backfill_from_native_linux = true`, `v0.5.0+`)

Higher-priority telemetry providers frequently report a rich subset of platform sensors (for example, `turbostat` provides accurate `core_mhz_avg` / `pkg_power_w` / `cpu_busy_pct` but may omit `mem_used_pct` or CPU temperatures on certain platforms, or an `exec-json` drop-in may report PSU/VRM sensors without `/proc/stat` busy utilization).

In `v0.5.0+`, `TelemetryManager` supports **non-overwriting field-level backfill** controlled by `[telemetry]` in `/etc/hwbox/hwbox.toml` (default `backfill_from_native_linux = true` for full backward compatibility):

1. **Trigger**: Whenever a primary provider (`PROVIDER_INGEST` Level 1, `PROVIDER_EXEC_JSON` Level 2, or `PROVIDER_TURBOSTAT` Level 3) succeeds and `needs_native_backfill(frame)` observes any unset `presence_mask` bit among `CPU_TEMP`, `TJMAX`, `DIMM_TEMP`, `VRM_TEMP`, `PKG_POWER`, `DRAM_POWER`, `PPT_LIMIT`, `CPU_BUSY`, `MEM_USED`, or both `CORE_MHZ_AVG` and `CORE_MHZ_MAX` unset.
2. **Zero-Overwrite Guarantee**: `NativeLinuxProvider::backfill_missing_fields` writes ONLY fields whose `presence_mask` bit is `0`. In `sample_cpufreq`, if EITHER `PRESENCE_CORE_MHZ_AVG` or `PRESENCE_CORE_MHZ_MAX` is already set by the primary provider, neither frequency field is touched (preventing `native-linux` from shadowing primary `core_mhz_avg` via `core_mhz_max`).
3. **Thermal Zone Fallback**: When `hwmon` (`k10temp`/`coretemp`) does not supply a CPU temperature, `native_linux` safely checks `sys/class/thermal/thermal_zone*` (matching CPU/package/SoC zone types within `-50..=200 °C`).
4. **Identity & Signal Preservation**: `frame.provider_kind` and `frame.provider_state` ALWAYS remain the primary provider's values (never fabricated as `PROVIDER_STATE_FALLBACK`), and backfill checks `stop_flag` first so `SIGTERM`/`SIGINT` shutdown remains cleanly interruptible.
5. **Opt-Out & Visibility**: Set `[telemetry]\nbackfill_from_native_linux = false` to disable native backfill completely after Level 1–3 succeeds. Zero-subprocess `hwbox doctor` prints the live sensor inventory (`probe_sysfs_sensor_summary`) and backfill mode in the `native-linux` provider detail line.

### Strict `presence_mask` Non-Fabrication Rule

**Missing or unavailable metrics MUST leave their corresponding bit in `presence_mask` cleared (`0`) and their numeric field at `0`.** Providers MUST NEVER fabricate a `0` sensor reading with the presence bit set when a channel is absent, unreadable, or `null` in JSON.

---

## 2. Drop-in `exec-json` Provider Specification (`providers.d/*.toml`)

`hwbox` scans all `*.toml` files across `providers_dirs` (default `["/etc/hwbox/providers.d", "/usr/lib/hwbox/providers.d"]`) in lexicographic filename order, keeps entries with `enabled = true`, and orders active providers by `(priority, filename)` ascending (lower `priority` integer = higher precedence).

### TOML Schema (v0.4.0+)

Every `[map]` key accepts `StringOrList` — either a single expression string or an ordered array of fallback expressions evaluated left-to-right (stopping at the first expression that yields a non-`null` value):

```toml
name = "custom-json-monitor"
priority = 10
enabled = false
command = ["/usr/local/bin/example-monitor", "--json"]
baseline_command = ["/usr/local/bin/example-monitor", "--info-json"]
timeout_ms = 4000
require_root_owned = true
ok_pointer = "/ok"

[map]
pkg_power_w = ["sum:/data/sockets/*/pkg_power_w", "/metrics/cpu/package_power_w"]
dram_power_w = ["sum:/data/sockets/*/dram_power_w", "/metrics/memory/dram_power_w"]
psu_input_w = ["sum:/data/psus/*/input_power_w", "/metrics/psu/input_power_w"]
ppt_limit_w = ["sum:/data/sockets/*/ppt_limit_w", "/metrics/cpu/ppt_limit_w"]
cpu_temp_max_c = ["max:/data/sockets/*/temp_c", "/metrics/cpu/max_temp_c"]
tjmax_c = ["min:/data/sockets/*/tjmax_c", "/metrics/cpu/tjmax_c"]
dimm_temp_max_c = ["max:/data/dimms/*/temp_c", "/metrics/memory/max_temp_c"]
vrm_temp_max_c = ["max:/data/vrms/*/temp_c", "/metrics/vrm/max_temp_c"]
core_mhz_avg = ["avg:/data/sockets/*/core_mhz_avg", "/metrics/cpu/core_mhz_avg"]
core_mhz_max = ["max:/data/sockets/*/core_mhz_max", "/metrics/cpu/core_mhz_max"]
uncore_mhz = ["max:/data/sockets/*/uncore_mhz", "/metrics/cpu/uncore_mhz"]
mem_mts = ["max:/data/memory/speed_mts", "/metrics/memory/speed_mts"]
vcore_v = [
    "max:/data/sockets/*/vcore/*/v",
    "max:/data/sockets/*/vid_v",
    "max:/data/sockets/*/vid_nominal_v",
]
# Optional direct millivolt fallback when `vcore_v` yields None:
# vcore_mv = ["max:/data/sockets/*/vcore_mv", "/metrics/cpu/vcore_mv"]
cpu_busy_pct = ["avg:/data/sockets/*/busy_pct", "/metrics/cpu/busy_pct"]
mem_used_pct = "/metrics/memory/used_pct"
prochot_bool = ["any_true:/data/sockets/*/prochot", "/metrics/cpu/prochot_active"]
throttle_text = "/metrics/cpu/throttle_status"
throttle_bool = ["any_eq:throttling:/data/sockets/*/thermal_state", "any_true:/data/sockets/*/throttling"]
power_limit_bool = ["any_true:/data/sockets/*/power_limited", "/metrics/cpu/power_limit_active"]
psu_arrangement_kind = ["/data/psu/arrangement_kind", "/metrics/psu/redundancy_state"]
vrm_alert_bool = ["any_true:/data/vrms/*/alert", "/metrics/vrm/alert_active"]
fan_fault_bool = ["any_true:/data/fans/*/fault", "/metrics/fans/fault_active"]

# Optional v0.4.0+ OC/undervolt posture metadata (persisted in provider_oc_baseline.json;
# never alters the frozen 256-byte IngestFrameV1 wire layout):
# oc_active = ["/metrics/oc/active", "/data/oc/active"]
# vcore_offset_mv = ["/metrics/oc/vcore_offset_mv", "/data/oc/vcore_offset_mv"]
# co_profile = ["/metrics/oc/co_profile", "/data/oc/co_profile"]
# bclk_mhz = ["/metrics/oc/bclk_mhz", "/data/oc/bclk_mhz"]
# fclk_mhz = ["/metrics/oc/fclk_mhz", "/data/oc/fclk_mhz"]
```

### Configuration Fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | `""` | Human-readable provider identifier. |
| `priority` | i32 | `50` | Priority rank among drop-in providers (smaller runs first). |
| `enabled` | bool | `false` | Must be `true` to activate. |
| `command` | array of string | `[]` | Executable path (`command[0]`) and arguments for periodic telemetry polling. |
| `baseline_command` | optional array of string | `null` | Optional one-shot command run during `hwbox collect`; parsed JSON stdout is stored in `IncidentReport.baseline_snapshot`. Also honors `ok_pointer`: if `ok_pointer` evaluates to `false`, `baseline_snapshot` is NOT populated and `collectors_status` records `dropin_baseline` as `degraded`. |
| `timeout_ms` | u64 | `4000` | Monotonic execution timeout in milliseconds (`v0.3.2+` default raised from `1500` to `4000`; `0` also resolves to `4000`, while `baseline_command` applies a `5000 ms` floor). Timed-out processes are killed and reaped (zero zombies). |
| `require_root_owned` | bool | `true` | Enforces strict root ownership and non-writable permission checks on `command[0]` / `baseline_command[0]`. |
| `ok_pointer` | optional string | `null` | RFC 6901 JSON Pointer to a boolean health flag in stdout JSON. When present and evaluating to `false`, `execute_dropin` treats the sample as a degraded fallback (`DropinExecError::NotOk`) and `run_baseline_command_checked` rejects error envelopes from entering `baseline_snapshot`. |
| `[map]` | table | `{}` | Mapping from `hwbox` metric keys to `StringOrList` JSON Pointer / wildcard aggregation expressions. |

### Wildcard `*` Aggregation Prefixes, Nested Wildcards & 4096-Node Cap

In addition to plain RFC 6901 JSON Pointers (`/a/b/c`, supporting `~1` -> `/` and `~0` -> `~` unescaping), `v0.1.2+` supports wildcard `*` segments (expanding every element of a JSON array in index order or every value of a JSON object in key order), including arbitrary **nested wildcards** such as `max:/data/sockets/*/vcore/*/v`:

| Prefix | Evaluates | Return Semantics |
| --- | --- | --- |
| *(none)* `/path/to/key` | Direct RFC 6901 lookup | Value if present and non-`null`; otherwise `None`. |
| `sum:/path/*/field` | Matched finite numeric values | Arithmetic sum; `None` if zero finite numbers matched. |
| `max:/path/*/field` | Matched finite numeric values | Maximum value; `None` if zero finite numbers matched. |
| `min:/path/*/field` | Matched finite numeric values | Minimum value; `None` if zero finite numbers matched. |
| `avg:/path/*/field` | Matched finite numeric values | Arithmetic mean (`sum / count`); `None` if zero finite numbers matched. |
| `any_true:/path/*/flag` | Matched booleans | `Some(true)` if any matched boolean is `true`; `Some(false)` if >=1 boolean matched and all are `false`; `None` if zero booleans matched. |
| `any_eq:<literal>:/path/*/s` | Matched strings (case-insensitive) | `Some(true)` if any matched string equals `<literal>` case-insensitively; `Some(false)` if >=1 string matched and none equal `<literal>`; `None` if zero strings matched. |

- **4096-Node Expansion Cap (`MAX_WILDCARD_NODES = 4096`)**: To protect against pathological or hostile deeply nested / oversized JSON arrays, wildcard traversal counts total visited nodes per expression. If visiting a wildcard branch would exceed `4096` nodes, evaluation aborts safely and returns `None` without panicking or excessive memory allocation.
- **Ordered Fallback Lists (`StringOrList`)**: When a `[map]` key is configured as a list of expressions, expressions are evaluated left-to-right until the first one resolves to `Some(...)`. If all candidates return `None`, the field is skipped and its `presence_mask` bit remains `0`.

### Security & Execution Sandboxing

Before spawning `command[0]` or `baseline_command[0]`, `hwbox` calls `verify_trusted_executable` using `lstat` (`symlink_metadata`):

1. Path MUST be absolute.
2. Target MUST NOT be a symbolic link.
3. Target MUST be a regular file.
4. When `require_root_owned = true` (default):
   - File owner UID MUST be `0` (`root`).
   - File mode MUST NOT have group-write or world-write bits set (`(mode & 0o022) == 0`).
5. Child processes are spawned with a cleared environment (`env_clear()`), setting only minimal `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`.

### `[map]` Conversions (All 18 Physical Quantities / 23 Mapping Keys)

| `[map]` Key | Input JSON Type & Unit | Target `IngestFrameV1` Field | `presence_mask` Bit |
| --- | --- | --- | --- |
| `pkg_power_w` | number (Watts) | `pkg_power_mw` (`* 1000`) | `bit 0` (`PRESENCE_PKG_POWER`) |
| `dram_power_w` | number (Watts) | `dram_power_mw` (`* 1000`) | `bit 1` (`PRESENCE_DRAM_POWER`) |
| `psu_input_w` | number (Watts) | `psu_input_mw` (`* 1000`) | `bit 2` (`PRESENCE_PSU_INPUT`) |
| `cpu_temp_max_c` | number (deg C) | `cpu_temp_max_mc` (`* 1000`) | `bit 3` (`PRESENCE_CPU_TEMP`) |
| `tjmax_c` | number (deg C) | `tjmax_mc` (`* 1000`) | `bit 4` (`PRESENCE_TJMAX`) |
| `dimm_temp_max_c` | number (deg C) | `dimm_temp_max_mc` (`* 1000`) | `bit 5` (`PRESENCE_DIMM_TEMP`) |
| `vrm_temp_max_c` | number (deg C) | `vrm_temp_max_mc` (`* 1000`) | `bit 6` (`PRESENCE_VRM_TEMP`) |
| `core_mhz_avg` | number (MHz) | `core_mhz_avg` | `bit 7` (`PRESENCE_CORE_MHZ_AVG`) |
| `core_mhz_max` | number (MHz) | `core_mhz_max` | `bit 8` (`PRESENCE_CORE_MHZ_MAX`) |
| `vcore_v` / `vcore_mv` | Volts (`* 1000`) or direct mV (`* 1`, used when `vcore_v` yields `None`) | `vcore_mv` | `bit 9` (`PRESENCE_VCORE`) |
| `uncore_mhz` | number (MHz) | `uncore_mhz` | `bit 10` (`PRESENCE_UNCORE_MHZ`) |
| `mem_mts` | number (MT/s) | `mem_mts` | `bit 11` (`PRESENCE_MEM_MTS`) |
| `cpu_busy_pct` | number (0..100%) | `cpu_busy_bp` (`* 100`, clamped `<= 10000`) | `bit 12` (`PRESENCE_CPU_BUSY`) |
| `mem_used_pct` | number (0..100%) | `mem_used_bp` (`* 100`, clamped `<= 10000`) | `bit 13` (`PRESENCE_MEM_USED`) |
| `prochot_bool` | bool / `any_true:` / `any_eq:` | sets `THROTTLE_PROCHOT` (`bit 0`) | `bit 14` (`PRESENCE_THROTTLE`) |
| `throttle_bool` | bool / `any_true:` / `any_eq:` | sets `THROTTLE_THERMAL` (`bit 1`) | `bit 14` (`PRESENCE_THROTTLE`) |
| `throttle_text` | string (case-insensitive substring match: `"throttling"`, `"thermal"`, `"prochot"`, `"power"`, `"vrm"`, `"fan"`) or `any_eq:` | ORs matching `THROTTLE_*` bits | `bit 14` (`PRESENCE_THROTTLE`) |
| `power_limit_bool` | bool / `any_true:` / `any_eq:` | sets `THROTTLE_POWER_LIMIT` (`bit 2`) | `bit 14` (`PRESENCE_THROTTLE`) |
| `psu_arrangement_kind` | string / `any_eq:` (case-insensitive match: `"supplies_down"`, `"redundancy_lost"`, `"fault"`, `"lost"`, `"degraded"`, `"single_fault"`) | sets `THROTTLE_PSU_REDUNDANCY_LOST` (`bit 3`) | `bit 14` (`PRESENCE_THROTTLE`) |
| `vrm_alert_bool` | bool / `any_true:` / `any_eq:` | sets `THROTTLE_VRM_ALERT` (`bit 4`) | `bit 14` (`PRESENCE_THROTTLE`) |
| `fan_fault_bool` | bool / `any_true:` / `any_eq:` | sets `THROTTLE_FAN_FAULT` (`bit 5`) | `bit 14` (`PRESENCE_THROTTLE`) |
| `ppt_limit_w` | number (Watts) | `ppt_limit_mw` (`* 1000`) | `bit 19` (`PRESENCE_PPT_LIMIT`) |

Any pointer resolving to a missing path or JSON `null` leaves the corresponding `presence_mask` bit untouched (`0`).

### Optional OC / Undervolt Metadata `[map]` Keys & Cross-Boot Sidecar (`v0.4.0+`)

**ABI Guarantee**: The 256-byte `IngestFrameV1` wire layout (`hwbox-ingest-v1`) and 364-byte `HwboxUdpPacketV1` packet (`hwbox-udp-v1`) are **100% FROZEN**. Cross-boot overclocking/undervolting posture metadata NEVER modifies the 256-byte frame format; instead, `hwbox` persists optional drop-in OC metadata in a lightweight sidecar file (`<state_dir>/provider_oc_baseline.json`).

In `v0.4.0+`, `[map]` accepts **6 optional OC metadata keys** (including existing `ppt_limit_w`, which populates both `IngestFrameV1.ppt_limit_mw` bit 19 and the OC metadata sidecar):

| `[map]` Key | Input JSON Type | Unit & Semantics | Valid Bounds (Out-of-Range -> Ignored) |
| :--- | :--- | :--- | :--- |
| `oc_active` | boolean (`bool` / `any_true:` / `any_eq:`) | Explicit overclock active flag | `true` / `false` |
| `vcore_offset_mv` | finite number (rounded to `i32`) | Millivolts (`mV`); negative = undervolt | `-1000..=1000` mV |
| `co_profile` | string | Curve Optimizer / per-core profile label | Control-char sanitized, trimmed, UTF-8 char-boundary truncated `<= 64` B |
| `bclk_mhz` | finite number (`f32`) | Base clock frequency (`MHz`) | `80.0..=150.0` MHz |
| `fclk_mhz` | finite number (rounded to `u32`) | Fabric / Infinity Fabric clock (`MHz`) | `400..=4000` MHz |
| `ppt_limit_w` | finite number (`f32`) | Package Power Tracking / power limit (`W`) | `10.0..=3000.0` W |

- **Non-Intrusive Parsing**: Missing, non-matching, or out-of-range OC metadata fields cleanly resolve to `None` and NEVER disrupt or invalidate regular telemetry frame ingestion.
- **Cross-Boot Sidecar (`<state_dir>/provider_oc_baseline.json`) & `power_baseline_observed` (`v0.4.1+`)**:
  - Keyed by 16-character lowercase hex `boot_id_hash` (`format!("{boot_id_hash:016x}")`), retaining at most **4 boots** (evicting oldest entries by `observed_wall_s` / LRU) within a strict **`<= 16 KiB`** file cap.
  - Written atomically (`write_file_atomic_mode`, mode `0644` on Unix, rejecting symlinks on both read and write) whenever `hwbox watch` observes OC metadata from `baseline_command` on startup or from live `exec-json` telemetry ticks.
  - On the next boot, `hwbox collect` looks up the previous boot's `boot_id_hash` in `provider_oc_baseline.json` and feeds `ProviderOcMetadata` into `evaluate_oc_posture` alongside SMBIOS, RAPL, and blackbox peak telemetry. Reporting `pkg_power_w` or OC metadata sets `OcPosture.power_baseline_observed = Some(true)` (avoiding `partial_baseline_no_power_telemetry` weight reduction on older kernels without RAPL) and also unlocks accurate `steady_high_load` waveform detection on `idle=poll` hosts.

### Live Verification Workflow (`hwbox doctor --test-providers`)

Ordinary `hwbox doctor` is strictly read-only and **never spawns external provider commands**. To validate drop-in `providers.d/*.toml` files interactively after installation or edits, pass `--test-providers`:

```bash
sudo hwbox doctor --test-providers
sudo hwbox doctor --test-providers --json
```

`--test-providers` discovers every `*.toml` across `providers_dirs` (including disabled and malformed files), verifies `verify_trusted_executable` rules, runs each enabled trusted provider once under its configured `timeout_ms`, reports elapsed milliseconds, remaining timeout headroom (`headroom_ms`), populated `presence_mask` field count, a compact summary of extracted physical values, optional extracted OC metadata (`oc_meta`, from telemetry stdout or `baseline_command` fallback in `v0.4.0+`), and `baseline_command` health (`ok` or `degraded: <reason>`, without dumping full baseline payloads).

In `v0.3.2+`, `--test-providers` also emits proactive latency diagnostics (both in human output and as optional JSON fields on each `ProviderTestResult`):

- **Tight Timeout Headroom Warning (`latency_warning` & `recommended_timeout_ms`)**: Triggered whenever `elapsed_ms >= 55%` of `timeout_ms` OR `timeout_ms - elapsed_ms < 1500 ms`. Recommends rounding `2.5 * elapsed_ms` up to the next `500 ms` boundary (floor `4000 ms`).
- **Low Sampling Cadence Note (`cadence_note`)**: Triggered whenever `elapsed_ms >= 1400 ms`, noting estimated sampling density (`frames/10s`); `v0.4.0+` automatically adapts the slope window (`3..=10 s`) to the observed median sampling interval.

---

## 3. Canonical 256-Byte Binary Wire Protocol (`hwbox-ingest-v1`)

External high-frequency daemons can push frames directly to `/run/hwbox/ingest.sock` (`SOCK_DGRAM`, 256 bytes per datagram). The identical 256-byte wire format is used for local `blackbox.ring` slots and off-box UDP mirroring.

The authoritative C11 header is [`schemas/ingest-v1.h`](../schemas/ingest-v1.h). All multi-byte integers are **little-endian**, naturally aligned with **zero implicit padding**.

### Exact Byte Layout (`sizeof == 256`)

| Offset | Size | Type | Field | Description |
| --- | --- | --- | --- | --- |
| `0` | `4` | `uint8_t[4]` | `magic` | ASCII `"HWBX"` (`0x48, 0x57, 0x42, 0x58`) |
| `4` | `2` | `uint16_t` | `version` | Protocol version (`1`) |
| `6` | `2` | `uint16_t` | `frame_type` | `1=TELEMETRY`, `2=MARKER`, `3=FAULT_PULSE` |
| `8` | `4` | `uint32_t` | `flags` | Reserved frame flags (`0`) |
| `12` | `1` | `uint8_t` | `provider_kind` | `0=UNKNOWN`, `1=INGEST`, `2=EXEC_JSON`, `3=TURBOSTAT`, `4=SENSORS`, `5=NATIVE` |
| `13` | `1` | `uint8_t` | `provider_state` | `0=OK`, `1=DEGRADED`, `2=FALLBACK` |
| `14` | `2` | `uint8_t[2]` | `reserved0` | Must be `0` |
| `16` | `8` | `uint64_t` | `seq` | Strictly monotonic sequence number (`>= 1` in ring) |
| `24` | `8` | `uint64_t` | `boot_id_hash` | 64-bit FNV-1a hash of trimmed `/proc/sys/kernel/random/boot_id` |
| `32` | `8` | `uint64_t` | `mono_ns` | Monotonic timestamp (`CLOCK_MONOTONIC`, ns) |
| `40` | `8` | `int64_t` | `wall_ns` | Wall-clock UTC epoch (`CLOCK_REALTIME`, ns) |
| `48` | `8` | `uint64_t` | `presence_mask` | Bitmask of valid metric fields (bits `0..19`) |
| `56` | `4` | `uint32_t` | `pkg_power_mw` | CPU package power (milliwatts), bit `0` |
| `60` | `4` | `uint32_t` | `dram_power_mw` | DRAM domain power (milliwatts), bit `1` |
| `64` | `4` | `uint32_t` | `psu_input_mw` | PSU input power (milliwatts), bit `2` |
| `68` | `4` | `int32_t` | `cpu_temp_max_mc` | Peak CPU temperature (millidegrees C), bit `3` |
| `72` | `4` | `int32_t` | `tjmax_mc` | CPU TjMax threshold (millidegrees C), bit `4` |
| `76` | `4` | `int32_t` | `dimm_temp_max_mc` | Peak DIMM temperature (millidegrees C), bit `5` |
| `80` | `4` | `int32_t` | `vrm_temp_max_mc` | Peak VRM temperature (millidegrees C), bit `6` |
| `84` | `4` | `uint32_t` | `core_mhz_avg` | Average active core frequency (MHz), bit `7` |
| `88` | `4` | `uint32_t` | `core_mhz_max` | Peak active core frequency (MHz), bit `8` |
| `92` | `4` | `uint32_t` | `vcore_mv` | Core voltage Vcore (millivolts), bit `9` |
| `96` | `4` | `uint32_t` | `uncore_mhz` | Uncore / fabric frequency (MHz), bit `10` |
| `100` | `4` | `uint32_t` | `mem_mts` | Memory data rate (MT/s), bit `11` |
| `104` | `2` | `uint16_t` | `cpu_busy_bp` | CPU busy utilization (basis points, `0..10000`), bit `12` |
| `106` | `2` | `uint16_t` | `mem_used_bp` | Memory used ratio (basis points, `0..10000`), bit `13` |
| `108` | `4` | `uint32_t` | `throttle_flags` | Throttle/fault bitmask (bits `0..5`), bit `14` |
| `112` | `8` | `uint64_t` | `edac_ce_total` | Cumulative EDAC correctable error count, bit `15` |
| `120` | `8` | `uint64_t` | `edac_ue_total` | Cumulative EDAC uncorrectable error count, bit `16` |
| `128` | `8` | `uint64_t` | `pcie_aer_total` | Cumulative PCIe AER error count, bit `17` |
| `136` | `8` | `uint64_t` | `irq_per_sec` | Interrupt rate (IRQs/sec), bit `18` |
| `144` | `4` | `uint32_t` | `ppt_limit_mw` | Package Power Tracking / TDP limit (milliwatts), bit `19` |
| `148` | `2` | `uint16_t` | `marker_code` | Lifecycle/fault marker code (`0..7`) |
| `150` | `2` | `uint8_t[2]` | `reserved1` | Must be `0` |
| `152` | `32` | `uint8_t[32]` | `marker_detail` | Zero-padded UTF-8 marker text (C0/DEL sanitized on read/write) |
| `184` | `68` | `uint8_t[68]` | `reserved2` | Must be `0` |
| `252` | `4` | `uint32_t` | `crc32` | IEEE 802.3 CRC-32 (`0xEDB88320`) over bytes `0..252` |

### `throttle_flags` Bitmask (`uint32_t`)

| Bit | Mask | Constant |
| --- | --- | --- |
| `0` | `0x0000_0001` | `HWBOX_THROTTLE_PROCHOT` |
| `1` | `0x0000_0002` | `HWBOX_THROTTLE_THERMAL` |
| `2` | `0x0000_0004` | `HWBOX_THROTTLE_POWER_LIMIT` |
| `3` | `0x0000_0008` | `HWBOX_THROTTLE_PSU_REDUNDANCY_LOST` |
| `4` | `0x0000_0010` | `HWBOX_THROTTLE_VRM_ALERT` |
| `5` | `0x0000_0020` | `HWBOX_THROTTLE_FAN_FAULT` |

### `marker_code` Enumeration (`uint16_t`)

*(The 256-byte wire frame layout is unchanged in v0.1.2; `HWBOX_MARKER_SERVICE_STOP = 7` / `MarkerCode::ServiceStop` extends `marker_code` backward-compatibly.)*

| Value | Constant | Meaning |
| --- | --- | --- |
| `0` | `HWBOX_MARKER_NONE` | Regular telemetry frame |
| `1` | `HWBOX_MARKER_WATCH_START` | `hwbox watch` started |
| `2` | `HWBOX_MARKER_SHUTDOWN_SIGNAL` | `SIGINT` / `SIGTERM` received during confirmed host shutdown (`is_host_shutting_down() == true`) |
| `3` | `HWBOX_MARKER_PREPARE_FOR_SHUTDOWN` | Graceful OS shutdown preparation notification |
| `4` | `HWBOX_MARKER_RUNTIME_FAULT` | Severe runtime hardware fault pulse (`FRAME_TYPE_FAULT_PULSE`) |
| `5` | `HWBOX_MARKER_PROVIDER_SWITCH` | Active telemetry provider changed |
| `6` | `HWBOX_MARKER_CUSTOM` | User/external marker |
| `7` | `HWBOX_MARKER_SERVICE_STOP` | Routine watcher stop/restart (`systemctl restart`/`stop`, manual `Ctrl+C`) when host is NOT shutting down; never triggers P0 `graceful_shutdown` |

### `boot_id_hash` (FNV-1a 64-bit) & IEEE CRC-32

- **`boot_id_hash`**: Trim surrounding ASCII whitespace from `/proc/sys/kernel/random/boot_id`, then compute 64-bit FNV-1a:
  - Offset basis: `0xcbf29ce484222325`
  - Prime: `0x00000100000001b3`
  - For each byte `b`: `hash = (hash ^ b) * prime (mod 2^64)`
- **`crc32`**: Standard IEEE 802.3 CRC-32 (reflected polynomial `0xEDB88320`, initial `0xFFFFFFFF`, final XOR `0xFFFFFFFF`) computed over the first `252` wire bytes (`buf[0..252]`) and stored little-endian in `buf[252..256]`.

### Canonical Cross-Language Test Vector

Both Rust (`crates/hwbox-proto/src/ingest.rs`) and C11 (`tests/c_layout_check.c`) verify the exact same canonical telemetry frame:

- `seq = 42`
- `boot_id = "11111111-2222-3333-4444-555555555555"` -> `boot_id_hash = 0x5ff56bf05c1d58f9`
- `mono_ns = 1_000_000_000`, `wall_ns = 1_700_000_000_000_000_000`
- `provider_kind = 5` (`NATIVE`), `provider_state = 0` (`OK`)
- `pkg_power_mw = 285_500`, `cpu_temp_max_mc = 84_250`, `tjmax_mc = 100_000`, `vcore_mv = 1_180`
- `presence_mask = 0x0000000000000219`
- Expected IEEE CRC-32: `0x1446ed07`

### Channel B Reference Clients (`examples/`)

Zero-dependency Channel B clients demonstrating non-blocking 256-byte Unix Datagram ingestion to `/run/hwbox/ingest.sock` are provided in both Rust and C11:

- **Rust (`examples/ingest_client_rust.rs`)**: `#![forbid(unsafe_code)]`, uses only `std` + `hwbox_proto::ingest`:
  ```bash
  cargo run --example ingest_client_rust -- --dry-run
  cargo run --example ingest_client_rust -- --socket /run/hwbox/ingest.sock
  ```
- **C11 POSIX (`examples/ingest_client_c.c`)**: Includes [`schemas/ingest-v1.h`](../schemas/ingest-v1.h), compiles cleanly with `-std=c11 -Wall -Wextra -Werror`:
  ```bash
  cc -std=c11 -Wall -Wextra -Werror examples/ingest_client_c.c -o /tmp/ingest_client_c
  /tmp/ingest_client_c --dry-run
  /tmp/ingest_client_c --socket /run/hwbox/ingest.sock
  ```

---

## 4. Authenticated 364-Byte Remote UDP Mirror Protocol (`hwbox-udp-v1`, v0.2.0+)

For surviving instant PSU/VRM power loss before local disks flush, `hwbox watch` can forward frames to up to 4 remote collectors (`[remote_udp]` in `/etc/hwbox/hwbox.toml`) using the fixed **364-byte** little-endian `HwboxUdpPacketV1` datagram defined in [`schemas/udp-v1.h`](../schemas/udp-v1.h) and `crates/hwbox-proto/src/udp.rs`.

### Exact Byte Layout (`sizeof == 364`)

| Offset | Size | Type | Field | Description |
| --- | --- | --- | --- | --- |
| `0` | `4` | `uint8_t[4]` | `magic` | ASCII `"HWBU"` (`0x48, 0x57, 0x42, 0x55`) |
| `4` | `2` | `uint16_t` | `version` | Protocol version (`1`, little-endian) |
| `6` | `2` | `uint16_t` | `flags` | Bit `0`: `HWBOX_UDP_FLAG_HMAC_SHA256` (`0x0001`); all other bits must be `0` |
| `8` | `2` | `uint16_t` | `hostname_len` | Validated ASCII hostname length (`1..=64`) |
| `10` | `2` | `uint16_t` | `reserved` | Must be `0` |
| `12` | `64` | `uint8_t[64]` | `hostname` | Zero-padded ASCII `[A-Za-z0-9._-]` (no leading `.`, no `..`, no `/` or `\`) |
| `76` | `32` | `uint8_t[32]` | `hmac_sha256` | Pure-Rust HMAC-SHA256 over `packet[0..76] \|\| packet[108..364]` when `flags & 0x0001 != 0`; all zeros when unsigned |
| `108` | `256` | `uint8_t[256]` | `frame` | Full 256-byte `hwbox-ingest-v1` frame (`HWBX` magic + IEEE CRC32) |

### Authentication, PSK & Receiver Security Rules

1. **Constant-Time Verification**: `HwboxUdpPacketV1::decode` verifies `hmac_sha256` using constant-time XOR-fold comparison (`constant_time_eq`) over `packet[0..76] || packet[108..364]` whenever a PSK is configured or `--require-auth` is enabled, AND strictly validates the inner 256-byte `IngestFrameV1` CRC32.
2. **PSK File Hygiene (`load_psk_file`) & Absolute Zero-PSK Bundle Guarantee**:
   - Pre-shared key files MUST be regular non-symlink files of `16..=4096` bytes (after trimming leading/trailing `\r`/`\n`) and on Unix MUST have zero group/other permission bits (`chmod 600`, `(mode & 0o077) == 0`).
   - **Zero-PSK Export Rule (`v0.3.2+`)**: `hwbox bundle` **NEVER** opens, reads, or embeds the contents of `remote_udp.psk_file` under **ANY** flag (including `--raw-id` and non-redacted runs). The exported `config_redacted.toml` records strictly the configured path plus non-secret existence/permission metadata.
3. **Strict Receiver Guards (`hwbox receiver`)**:
   - `--require-auth` refuses startup unless a valid `--psk-file` is loaded, and rejects both unsigned 364B packets and legacy 256B `HWBX` packets.
   - `--max-hosts <N>` (default `256`) rejects unknown hostnames before creating directories on disk.
   - `--rate-limit-pps <N>` (default `20`) enforces a per-host monotonic token bucket.
   - `--ring-size-mib <N>` (default `4`, valid range `1..=64`) caps per-host ring allocation size.
4. **Offline Inspection (`v0.3.2`–`v0.5.0` Multi-Boot, Marker-Skipping & `--idle-poll`)**: Mirrored per-host ring files at `<data-dir>/<hostname>/blackbox.ring` can be inspected strictly read-only via `hwbox analyze --ring <data-dir>/<hostname>/blackbox.ring [--list-boots | --prev-boot | --boot-hash <HEX>] [--tail-sec <N>] [--dump-frames [N]] [--idle-poll | --no-host-cmdline] [--json]` or `hwbox api status --api 1 --state-dir <data-dir>/<hostname>`. In `v0.4.1+`, both commands skip trailing `FRAME_TYPE_MARKER` frames (`provider_kind == 0`) when resolving `active_provider_kind`/`tail_provider_kind` and `provider_state`/`tail_provider_state` (scanning backward for the newest `FRAME_TYPE_TELEMETRY` frame with `provider_kind != 0`, falling back to the tail frame only when zero telemetry frames exist) while keeping `last_seq`/`tail_seq` and timestamps anchored to the newest valid frame. In `v0.5.0+`, host `/proc/cmdline` `idle=poll` auto-detection applies strictly when inspecting the local host's default `<state_dir>/blackbox.ring` without `--no-host-cmdline` and never contaminates remote/mirrored rings unless `--idle-poll` is passed explicitly.

*(Protocol wire layouts `hwbox-ingest-v1` [256B] and `hwbox-udp-v1` [364B] remain 100% frozen and backward-compatible in `v0.5.0`; out-of-band cross-boot sidecars live under `<state_dir>/`: `provider_oc_baseline.json` [`<= 16 KiB`, 4 boots, `0644`] and `kdump_ownership.json` [`<= 16 KiB`, 32 entries LRU, `0644`].)*

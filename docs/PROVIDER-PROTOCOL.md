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
| **5** | `5` (`NATIVE`) | Native Linux sysfs/procfs | Pure-Rust reader for `hwmon`, `intel-rapl` (with `max_energy_range_uj` wraparound handling), `cpufreq`, `/proc/stat`, and `/proc/meminfo`. |

### Strict `presence_mask` Non-Fabrication Rule

**Missing or unavailable metrics MUST leave their corresponding bit in `presence_mask` cleared (`0`) and their numeric field at `0`.** Providers MUST NEVER fabricate a `0` sensor reading with the presence bit set when a channel is absent, unreadable, or `null` in JSON.

---

## 2. Drop-in `exec-json` Provider Specification (`providers.d/*.toml`)

`hwbox` scans all `*.toml` files across `providers_dirs` (default `["/etc/hwbox/providers.d", "/usr/lib/hwbox/providers.d"]`) in lexicographic filename order, keeps entries with `enabled = true`, and orders active providers by `(priority, filename)` ascending (lower `priority` integer = higher precedence).

### TOML Schema

```toml
name = "custom-json-monitor"
priority = 10
enabled = false
command = ["/usr/local/bin/example-monitor", "--json"]
baseline_command = ["/usr/local/bin/example-monitor", "--info-json"]
timeout_ms = 1500
require_root_owned = true
ok_pointer = "/ok"

[map]
pkg_power_w = "/metrics/cpu/package_power_w"
dram_power_w = "/metrics/memory/dram_power_w"
psu_input_w = "/metrics/psu/input_power_w"
cpu_temp_max_c = "/metrics/cpu/max_temp_c"
tjmax_c = "/metrics/cpu/tjmax_c"
dimm_temp_max_c = "/metrics/memory/max_temp_c"
vrm_temp_max_c = "/metrics/vrm/max_temp_c"
core_mhz_avg = "/metrics/cpu/core_mhz_avg"
core_mhz_max = "/metrics/cpu/core_mhz_max"
vcore_v = "/metrics/cpu/vcore_v"
uncore_mhz = "/metrics/cpu/uncore_mhz"
mem_mts = "/metrics/memory/speed_mts"
cpu_busy_pct = "/metrics/cpu/busy_pct"
mem_used_pct = "/metrics/memory/used_pct"
throttle_text = "/metrics/cpu/throttle_status"
prochot_bool = "/metrics/cpu/prochot_active"
psu_arrangement_kind = "/metrics/psu/redundancy_state"
ppt_limit_w = "/metrics/cpu/ppt_limit_w"
```

### Configuration Fields

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | `""` | Human-readable provider identifier. |
| `priority` | i32 | `50` | Priority rank among drop-in providers (smaller runs first). |
| `enabled` | bool | `false` | Must be `true` to activate. |
| `command` | array of string | `[]` | Executable path (`command[0]`) and arguments for periodic telemetry polling. |
| `baseline_command` | optional array of string | `null` | Optional one-shot command run during `hwbox collect`; parsed JSON stdout is stored in `IncidentReport.baseline_snapshot`. |
| `timeout_ms` | u64 | `1500` | Monotonic execution timeout in milliseconds. Timed-out processes are killed and reaped (zero zombies). |
| `require_root_owned` | bool | `true` | Enforces strict root ownership and non-writable permission checks on `command[0]` / `baseline_command[0]`. |
| `ok_pointer` | optional string | `null` | RFC 6901 JSON Pointer to a boolean health flag in stdout JSON. When present and evaluating to `false`, the sample is treated as a degraded fallback (not a fatal error) and lower-priority providers take over. |
| `[map]` | table | `{}` | Mapping from `hwbox` metric keys to RFC 6901 JSON Pointers. |

### Security & Execution Sandboxing

Before spawning `command[0]` or `baseline_command[0]`, `hwbox` calls `verify_trusted_executable` using `lstat` (`symlink_metadata`):

1. Path MUST be absolute.
2. Target MUST NOT be a symbolic link.
3. Target MUST be a regular file.
4. When `require_root_owned = true` (default):
   - File owner UID MUST be `0` (`root`).
   - File mode MUST NOT have group-write or world-write bits set (`(mode & 0o022) == 0`).
5. Child processes are spawned with a cleared environment (`env_clear()`), setting only minimal `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`.

### `[map]` RFC 6901 JSON Pointer Conversions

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
| `vcore_v` | number (Volts) | `vcore_mv` (`* 1000`) | `bit 9` (`PRESENCE_VCORE`) |
| `uncore_mhz` | number (MHz) | `uncore_mhz` | `bit 10` (`PRESENCE_UNCORE_MHZ`) |
| `mem_mts` | number (MT/s) | `mem_mts` | `bit 11` (`PRESENCE_MEM_MTS`) |
| `cpu_busy_pct` | number (0..100%) | `cpu_busy_bp` (`* 100`, clamped `<= 10000`) | `bit 12` (`PRESENCE_CPU_BUSY`) |
| `mem_used_pct` | number (0..100%) | `mem_used_bp` (`* 100`, clamped `<= 10000`) | `bit 13` (`PRESENCE_MEM_USED`) |
| `prochot_bool` | boolean | sets `THROTTLE_PROCHOT` in `throttle_flags` | `bit 14` (`PRESENCE_THROTTLE`) |
| `throttle_text` | string (case-insensitive substring match: `"prochot"`, `"thermal"`, `"power"`, `"vrm"`, `"fan"`) | ORs matching `THROTTLE_*` bits | `bit 14` (`PRESENCE_THROTTLE`) |
| `psu_arrangement_kind` | string (substring match: `"lost"`, `"degraded"`, `"single_fault"`) | sets `THROTTLE_PSU_REDUNDANCY_LOST` | `bit 14` (`PRESENCE_THROTTLE`) |
| `ppt_limit_w` | number (Watts) | `ppt_limit_mw` (`* 1000`) | `bit 19` (`PRESENCE_PPT_LIMIT`) |

Any pointer resolving to a missing path or JSON `null` leaves the corresponding `presence_mask` bit untouched (`0`).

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
| `148` | `2` | `uint16_t` | `marker_code` | Lifecycle/fault marker code (`0..6`) |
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

| Value | Constant | Meaning |
| --- | --- | --- |
| `0` | `HWBOX_MARKER_NONE` | Regular telemetry frame |
| `1` | `HWBOX_MARKER_WATCH_START` | `hwbox watch` started |
| `2` | `HWBOX_MARKER_SHUTDOWN_SIGNAL` | `SIGINT` / `SIGTERM` received by watcher |
| `3` | `HWBOX_MARKER_PREPARE_FOR_SHUTDOWN` | Graceful OS shutdown preparation notification |
| `4` | `HWBOX_MARKER_RUNTIME_FAULT` | Severe runtime hardware fault pulse (`FRAME_TYPE_FAULT_PULSE`) |
| `5` | `HWBOX_MARKER_PROVIDER_SWITCH` | Active telemetry provider changed |
| `6` | `HWBOX_MARKER_CUSTOM` | User/external marker |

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

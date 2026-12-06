# Machine-Readable API Specification (`hwbox-api-v1`)

`hwbox api` provides a deterministic, automation-safe JSON interface over stdout for orchestration tools, monitoring agents, and fleet collectors.

The authoritative Draft-07 JSON Schema is [`schemas/hwbox-api-v1.schema.json`](../schemas/hwbox-api-v1.schema.json).

---

## 1. Invocation Syntax

```text
hwbox api <action> --api <V> [--request-id <ID>] [--incident <ID>] [--limit <N>] [--state-dir <DIR>]
```

Supported actions:
- `version`
- `status`
- `latest`
- `list`
- `report`

---

## 2. Hard Transport & Framing Invariants

1. **Zero stderr on EVERY code path**: Whether an invocation succeeds, receives unknown flags, passes a malformed `--api` or `--request-id`, specifies bogus flags before `api` (e.g. `hwbox --bogus api status --api 1`), queries a missing incident, or encounters an internal error, `hwbox api` writes **0 bytes to stderr**.
2. **Single-line JSON on stdout**: Every response is emitted as a single compact JSON object terminated by one `\n`, with zero embedded raw newline bytes.
3. **Control-character sanitization**: Every ASCII C0 control character (`0x00..=0x1F`) and DEL (`0x7F`) inside any response string value or object key is replaced with Unicode Replacement Character `U+FFFD` (`\u{FFFD}`) before serialization.
4. **Exit codes**:
   - `0` when `ok` is `true`.
   - `1` when `ok` is `false`.
5. **Pre-routing rule for `api`**: If any CLI argument in `argv[1..]` equals `"api"`, `hwbox` routes directly into the `api` handler so even malformed leading options produce a schema-valid `usage` JSON envelope with 0 stderr instead of human-readable CLI help text.

---

## 3. Parameter Validation Rules

### `--api <V>`
- Required on all `hwbox api` invocations.
- Must be a positive base-10 integer with **no leading zeros** (`1`, `2`, `10` are syntactically valid; `0`, `01`, `-1`, `""`, `1a` fail with `error.code = "usage"`).
- **`version` action**: Accepts any syntactically valid positive integer `V` and always returns `ok: true` with `data: {"api_versions": [1]}` so callers can negotiate versions without failing.
- **All other actions (`status`, `latest`, `list`, `report`)**: Require `V == 1`; any other valid positive integer returns `ok: false` with `error.code = "unsupported_api_version"`.

### `--request-id <ID>`
- Optional caller-supplied correlation token.
- Must match `^[A-Za-z0-9._-]{1,64}$`.
- When valid, `request_id` is echoed verbatim in the envelope (including on error responses such as `usage` or `not_found`).
- When invalid (empty, contains whitespace/symbols, or exceeds 64 characters), the call fails with `error.code = "usage"` and sets `"request_id": null` in the response envelope.

---

## 4. Envelope Structure

Every response is a JSON object with the following fields:

| Field | Type | Constraints |
| --- | --- | --- |
| `api` | integer | Always `1` |
| `action` | string | Requested action (or `"usage"` / `"internal"` if unresolved) |
| `ok` | boolean | `true` on success, `false` on error |
| `product` | string | Always `"hwbox"` |
| `product_version` | string | Package SemVer string (e.g. `"0.6.0"`) |
| `request_id` | string \| null | Validated `--request-id` or `null` |
| `mode` | string | `"ro"` (schema also reserves `"rw"` for future mutating endpoints) |
| `data` | any JSON value | **Required** when `ok == true`; **omitted (forbidden)** when `ok == false` |
| `error` | `ApiError` object | **Required** when `ok == false`; **omitted (forbidden)** when `ok == true` |

### `ApiError` Object

| Field | Type | Constraints |
| --- | --- | --- |
| `code` | string | One of: `usage`, `unsupported_api_version`, `not_found`, `not_ready`, `permission_denied`, `internal` |
| `reason` | string \| null | Stable machine-readable sub-reason (e.g. `"incident_not_found"`) |
| `changed` | string | Always `"no"` for read-only error responses |
| `product_exit` | null | Always `null` |
| `message` | string | Sanitized human-readable explanation |
| `details` | object | Structured JSON object (`{}` if no extra fields) |

---

## 5. Actions & Examples

### `version`

```bash
hwbox api version --api 1 --request-id probe-01
```

```json
{"api":1,"action":"version","ok":true,"product":"hwbox","product_version":"0.6.0","request_id":"probe-01","mode":"ro","data":{"api_versions":[1]}}
```

### `status`

Returns state directory metadata, stored incident count, latest incident ID (if any), and read-only blackbox ring tail-frame observability.

**Strict Read-Only Guarantee**: `hwbox api status` NEVER creates, modifies, or unlinks `blackbox.ring` or `ingest.sock`. When `blackbox.ring` does not exist or contains no valid frames, `ring_valid_frames` is `0` and the four tail-frame fields (`last_seq`, `last_frame_age_s`, `active_provider_kind`, `provider_state`) are `null`.

**Marker-Frame Skipping (`v0.4.1+`)**: `last_seq` and `last_frame_age_s` always reflect the newest valid frame in the ring (`frames.last()`, including lifecycle markers such as `MARKER_WATCH_START`, `MARKER_SERVICE_STOP`, or `MARKER_SHUTDOWN_SIGNAL`). For `active_provider_kind` and `provider_state`, `hwbox` scans backward for the newest `FRAME_TYPE_TELEMETRY` frame with `provider_kind != 0` so trailing lifecycle marker frames do not report `"unknown"` as the active provider; it falls back to the tail frame only when the ring contains zero telemetry frames.

| `data` Field | Type | Description |
| --- | --- | --- |
| `state_dir` | string | Active state directory path (e.g. `/var/lib/hwbox`). |
| `incident_count` | integer (`>= 0`) | Total stored incident directories. |
| `latest_incident_id` | string \| null | Newest stored incident ID, or `null` when none exist. |
| `ring_exists` | boolean | `true` if `<state_dir>/blackbox.ring` exists as a regular file. |
| `ring_valid_frames` | integer (`>= 0`) | Count of CRC32-valid frames (`seq >= 1`) currently in `blackbox.ring` (`0` when absent/empty). |
| `last_seq` | integer (`>= 1`) \| null | Monotonic `seq` of the newest valid tail frame (`frames.last()`), or `null`. |
| `last_frame_age_s` | integer (`>= 0`) \| null | Non-negative wall-clock age in seconds of the newest valid tail frame relative to current host time (`null` when no valid frames exist or `wall_ns <= 0`). |
| `active_provider_kind` | string \| null | Active telemetry provider name resolved from the newest `FRAME_TYPE_TELEMETRY` frame (`provider_kind != 0`), falling back to the tail frame when only markers exist: `"ingest"`, `"exec_json"`, `"turbostat"`, `"sensors"`, `"native"`, `"unknown"`, or `null`. |
| `provider_state` | string \| null | Provider health state resolved from the same telemetry frame (or tail fallback): `"ok"`, `"degraded"`, `"fallback"`, or `null`. |
| `latest_attribution` *(optional, v0.4.0+)* | string \| null | Primary fault attribution class of `latest_incident_id` (`"software_kernel"`, `"hardware_oc_suspected"`, `"hardware_stock_defect"`, `"external_ops"`, or `"indeterminate"`). Omitted when no incidents exist or the latest incident predates `v0.4.0` (100% backward-compatible with `v0.3.x` consumers). |

```bash
hwbox api status --api 1 --state-dir /var/lib/hwbox
```

Active ring example (with `v0.4.0+` `latest_attribution` present):

```json
{"api":1,"action":"status","ok":true,"product":"hwbox","product_version":"0.6.0","request_id":null,"mode":"ro","data":{"state_dir":"/var/lib/hwbox","incident_count":3,"latest_incident_id":"20261206T090000Z-11111111","ring_exists":true,"ring_valid_frames":128,"last_seq":128,"last_frame_age_s":1,"active_provider_kind":"turbostat","provider_state":"ok","latest_attribution":"hardware_oc_suspected"}}
```

Absent ring example:

```json
{"api":1,"action":"status","ok":true,"product":"hwbox","product_version":"0.6.0","request_id":"status-check","mode":"ro","data":{"state_dir":"/var/lib/hwbox","incident_count":0,"latest_incident_id":null,"ring_exists":false,"ring_valid_frames":0,"last_seq":null,"last_frame_age_s":null,"active_provider_kind":null,"provider_state":null}}
```

### `latest`

Returns the most recent `IncidentReport` (`report-v1`) in `data`, or `not_found` if no incidents have been stored yet. `report-v1` preserves strict backward compatibility across versions: `v0.3.2+` added 6 optional fields (`verdict.recovered_via`, `bmc_clock.dual_clock_detected`, `blackbox_tail_summary`, `same_boot_force`, `boot_continuity`, `raw_snapshots`); `v0.4.0+` added `attribution`, `software_faults`, `mca_faults`, `oc_posture`, `hardware_health`, `history_pattern`, `blackbox_tail_summary.slope_window_s`, and `blackbox_tail_summary.load_waveform`; `v0.4.1+` added optional `kernel_cmdline_flags`, `stale_kdump_ignored`, `oc_posture.power_baseline_observed`, and `software_faults[].{suspected_hw_corruption, hw_corruption_reason, cr2_hex, rsp_hex}`; and `v0.5.0+` adds optional `userspace_crashes` (`UserspaceCrashSummary`) — all omitted when unset/false/empty so `v0.3.x` and `v0.4.x` consumers continue parsing unchanged.

```bash
hwbox api latest --api 1 --request-id fetch-latest
```

### `list`

Lists stored incident IDs newest-first, optionally capped by `--limit N`.

```bash
hwbox api list --api 1 --limit 10
```

```json
{"api":1,"action":"list","ok":true,"product":"hwbox","product_version":"0.6.0","request_id":null,"mode":"ro","data":{"incidents":["20261206T090000Z-11111111","20261202T073000Z-aaaaaaaa"]}}
```

### `report`

Returns the full `IncidentReport` (`report-v1`) for the specified `--incident <ID>` (including optional `v0.3.2+`, `v0.4.0+`, `v0.4.1+`, and `v0.5.0+` fields when populated).

```bash
hwbox api report --api 1 --incident 20261206T090000Z-11111111
```

Missing `--incident` returns `usage`; an unknown ID returns `not_found`:

```json
{"api":1,"action":"report","ok":false,"product":"hwbox","product_version":"0.6.0","request_id":null,"mode":"ro","error":{"code":"not_found","reason":"incident_not_found","changed":"no","product_exit":null,"message":"incident not found: missing-id","details":{"incident_id":"missing-id"}}}
```

---

## 6. Error Code Reference

| `error.code` | Typical Cause |
| --- | --- |
| `usage` | Missing/invalid `--api`, invalid `--request-id`, unknown action, missing `--incident`, invalid `--limit`, or bogus leading flags before `api`. |
| `unsupported_api_version` | Valid positive `--api <V>` with `V != 1` on any action other than `version`. |
| `not_found` | `latest` invoked with empty incident store, or `report --incident <ID>` not found. |
| `not_ready` | Required state directory or runtime resource not initialized. |
| `permission_denied` | Insufficient filesystem permissions reading state directory or report file. |
| `internal` | Unexpected I/O, corrupt JSON on disk, or serialization error. |

---

## 7. Quick-Command Machine-Readable Schemas (`v0.6.0+`)

In addition to `hwbox api`, `v0.6.0` introduces two automation-friendly single-line JSON interfaces with strict Draft-07 JSON Schemas:

### 7.1 `hwbox check --json` (`CheckReportV1`)

- **Schema**: [`schemas/check-report-v1.schema.json`](../schemas/check-report-v1.schema.json) (`schema_version: 1`)
- **Transport**: Emits a single-line compact `CheckReportV1` JSON object to `stdout` with **0 bytes to `stderr`** on completion.
- **Safety Guarantees**: Strictly read-only (zero writes to `state_dir`), **0 subprocesses** unless `--test-providers` is passed, and **0 `open()`/`read()` syscalls on `remote_udp.psk_file`**.
- **Exit Codes**:
  - `0` — Normal completion (or `--strict` passed with `strict_ok == true`).
  - `2` — `--strict` was passed and `strict_ok == false` (`strict_reasons` lists every failing gate: `doctor_fail_present`, `systemd_units_not_enabled`, `blackbox_ring_missing`, `blackbox_ring_empty`, `blackbox_ring_no_wall_timestamp`, or `blackbox_ring_stale` when `last_frame_age_s > 30`). The full `CheckReportV1` JSON is still emitted to `stdout` so CI/monitoring pipelines can inspect `strict_reasons` directly.
  - `1` — Invalid CLI flags or unrecoverable I/O error.

```bash
hwbox check --strict --json --state-dir /var/lib/hwbox
```

### 7.2 `hwbox grab --json` (`GrabResultV1`) & Archive `manifest.json` (`GrabManifestV1`)

- **Manifest Schema**: [`schemas/grab-manifest-v1.schema.json`](../schemas/grab-manifest-v1.schema.json) (`schema_version: 1`, `mode: "unified_grab"`), embedded as `<archive_root>/manifest.json` inside every flat single-layer `.tar.gz` archive created by `hwbox grab`.
  - Records capture provenance (`hwbox_version`, `captured_at_utc`, `host_hostname`, `boot_id`), flags (`redacted`, `no_collect`, `full_ring_included`, `live_included`, `boot_history_included`, `requested_last` in `0..=10`), embedded incident inventory (`incident_count`, `incidents[]` as `BundleIndexEntry`), and non-fatal `warnings[]` (e.g., `"no_historical_incidents"`, `"blackbox_ring_absent"`, `"boot_history_unavailable"`).
- **CLI Result Output (`hwbox grab --json`)**: Emits a single-line compact `GrabResultV1` JSON object to `stdout` (with 0-byte `stderr` on success) reporting `ok`, `hwbox_version`, `output_path`, `archive_root`, `size_bytes`, `sha256`, `redacted`, `incident_count`, `full_ring_included`, `live_included`, optional `latest_verdict` / `latest_attribution` / `active_provider`, `doctor_warn_count`, `doctor_fail_count`, and `warnings`.

```bash
hwbox grab --no-collect --json --state-dir /var/lib/hwbox -o /tmp/node-grab.tar.gz
```

---

## 8. Validating Responses Against Draft-07 Schemas

```bash
# Validate all 5 built-in Draft-07 schemas and self-test fixtures
python3 tests/validate_schemas.py

# Validate live command outputs directly via stdin
hwbox api status --api 1 | python3 tests/validate_schemas.py --schema schemas/hwbox-api-v1.schema.json -
hwbox check --json | python3 tests/validate_schemas.py --schema schemas/check-report-v1.schema.json -
tar -xOzf /tmp/node-grab.tar.gz --wildcards '*/manifest.json' | python3 tests/validate_schemas.py --schema schemas/grab-manifest-v1.schema.json -
```

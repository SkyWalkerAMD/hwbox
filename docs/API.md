# Machine-Readable API Specification (`hwbox-api-v1`)

`hwbox api` provides a deterministic, automation-safe JSON interface over stdout for orchestration tools, monitoring agents, and fleet collectors.

The authoritative Draft-07 JSON Schemas are [`schemas/hwbox-api-v1.schema.json`](../schemas/hwbox-api-v1.schema.json), [`schemas/diagnostics-v1.schema.json`](../schemas/diagnostics-v1.schema.json), [`schemas/live-report-v1.schema.json`](../schemas/live-report-v1.schema.json), and [`schemas/grab-manifest-v1.schema.json`](../schemas/grab-manifest-v1.schema.json). For downstream node agent integration guidance, see [`docs/INTEGRATION-CONTRACT-0.8.0.md`](INTEGRATION-CONTRACT-0.8.0.md) (superseding [`docs/INTEGRATION-CONTRACT-0.7.0.md`](INTEGRATION-CONTRACT-0.7.0.md) while maintaining 100% v0.7.0 backward compatibility).

---

## 1. Invocation Syntax

```text
hwbox api <action> --api <V> [--request-id <ID>] [--incident <ID>] [--limit <N>] [--state-dir <DIR>]
          [--history|--include-pre-install] [--since-boots <1..50>] [--since-days <1..365>]
          [--since-utc <RFC3339>] [--until-utc <RFC3339>] [--collectors <LIST>]
          [--since-baseline <FILE>] [--context-json <PATH|JSON>] [--correlation-id <ID>]
          [--max-archive-bytes <SIZE>] [--neutral-root <NAME>] [--format <tar.gz|tgz|zip>]
          [--lang <zh|en>] [--redact-net]
          [-o <PATH>] [--last <0..10>] [--no-full-ring] [--no-collect] [--redact|--raw-id]
          [--collector-timeout <sec|Ns|Nms>] [--total-timeout <sec|Ns|Nms>]
```

Supported actions:
- `version`
- `status`
- `diagnostics` *(v0.7.0+; extended in v0.8.0 with `--since-utc`, `--until-utc`, `--collectors`, `--since-baseline`, `--context-json`, `--correlation-id`)*
- `grab` *(v0.8.0+, extended in v0.9.0 with `--format tar.gz|tgz|zip` and optional `archive_format`, and in v0.9.1 with `--lang zh|en` and `--redact-net`; `mode = "rw"`, 0 stderr; supports `--max-archive-bytes`, `--neutral-root`, `--collectors`, `--context-json`, `--correlation-id`)*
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
- **All other actions (`status`, `diagnostics`, `grab`, `latest`, `list`, `report`)**: Require `V == 1`; any other valid positive integer returns `ok: false` with `error.code = "unsupported_api_version"`.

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
| `product_version` | string | Package SemVer string (e.g. `"0.9.1"`) |
| `request_id` | string \| null | Validated `--request-id` or `null` |
| `mode` | string | `"ro"` for read-only actions (`version`, `status`, `diagnostics`, `latest`, `list`, `report`); `"rw"` for `grab` (`v0.8.0+`) |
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
{"api":1,"action":"version","ok":true,"product":"hwbox","product_version":"0.9.1","request_id":"probe-01","mode":"ro","data":{"api_versions":[1]}}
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
{"api":1,"action":"status","ok":true,"product":"hwbox","product_version":"0.9.1","request_id":null,"mode":"ro","data":{"state_dir":"/var/lib/hwbox","incident_count":3,"latest_incident_id":"20261206T090000Z-11111111","ring_exists":true,"ring_valid_frames":128,"last_seq":128,"last_frame_age_s":1,"active_provider_kind":"turbostat","provider_state":"ok","latest_attribution":"hardware_oc_suspected"}}
```

Absent ring example:

```json
{"api":1,"action":"status","ok":true,"product":"hwbox","product_version":"0.9.1","request_id":"status-check","mode":"ro","data":{"state_dir":"/var/lib/hwbox","incident_count":0,"latest_incident_id":null,"ring_exists":false,"ring_valid_frames":0,"last_seq":null,"last_frame_age_s":null,"active_provider_kind":null,"provider_state":null}}
```

### `diagnostics` *(v0.7.0+; extended in v0.8.0)*

Runs the unified read-only host resource probe, 18-collector capability/health scan (`17` v0.7.0 collectors plus `amd_gpu` in v0.8.0), and (when `--history` / `--include-pre-install` is passed) bounded pre-install historical fault forensics, returning a `DiagnosticsSummaryV1` payload (`schema_version: "diagnostics-v1"`, schema [`schemas/diagnostics-v1.schema.json`](../schemas/diagnostics-v1.schema.json)).

- **Recommended primary live health probe**: Unlike `api latest` (which exits `1` before any stored incident exists) or `check --strict` (which exits `2` on fresh hosts without a running ring), `hwbox api diagnostics --api 1` always succeeds with **exit code `0`** (`ok: true`, 0 stderr) on valid flags — even when one or more collectors encounter `permission_denied`, `timeout`, or `error` (`partial_degraded: true`).
- **Fast baseline (0 subprocesses)** vs **full pre-install history (`--history` / `--include-pre-install`)**:
  - Defaults: `--since-boots 5` (`1..=50`), `--since-days 30` (`1..=365`), `--collector-timeout 5` (`500 ms`..=`60 s`), `--total-timeout 20` (`1 s`..=`300 s`). Bare integers parse as **seconds**; `Ns` and `Nms` suffixes are also accepted.
  - See [`docs/INTEGRATION-CONTRACT-0.8.0.md`](INTEGRATION-CONTRACT-0.8.0.md) (and [`docs/INTEGRATION-CONTRACT-0.7.0.md`](INTEGRATION-CONTRACT-0.7.0.md) for the v0.7.0 baseline) for the full 18-collector key list, 6-state degradation table, v0.8.0 stress-forensics flags, read-only security guarantees, and EL7 notes.

```bash
# Fast baseline probe (zero subprocesses)
hwbox api diagnostics --api 1 --collector-timeout 5 --total-timeout 15 --request-id diag-fast

# Full pre-install historical forensics
hwbox api diagnostics --api 1 --history --since-boots 5 --since-days 30 --collector-timeout 5 --total-timeout 20
```

```json
{"api":1,"action":"diagnostics","ok":true,"product":"hwbox","product_version":"0.9.1","request_id":"diag-fast","mode":"ro","data":{"schema_version":"diagnostics-v1","hwbox_version":"0.9.1","generated_at":"2026-12-23T03:00:00Z","history_included":false,"since_boots":5,"since_days":30,"collector_timeout_ms":5000,"total_timeout_ms":15000,"total_duration_ms":6,"partial_degraded":false,"host_resources":{"total_mem_mib":131072,"avail_mem_mib":118400,"mem_source":"proc_meminfo_mem_available","disk_path":"/","total_disk_mib":512000,"avail_disk_mib":310200,"uptime_s":7200,"boot_id":"11111111-2222-3333-4444-555555555555","kernel_tainted":0},"collectors":{"host_disk":{"status":"ok","detail":"statvfs / avail=310200 MiB total=512000 MiB","duration_ms":1,"records_found":1},"host_memory":{"status":"ok","detail":"proc_meminfo_mem_available avail=118400 MiB total=131072 MiB","duration_ms":1,"records_found":1}},"boot_history":[{"boot_offset":0,"boot_id":"11111111-2222-3333-4444-555555555555","source":"proc_boot_id"}],"fault_timeline":[]}}
```

### `grab` *(v0.8.0+; extended in v0.9.0 / v0.9.1)*

Builds a single-layer deterministic `.tar.gz` or `.zip` support archive (`mode = "rw"`, 0 stderr, single-line `hwbox-api-v1` envelope) containing top-level `DIAGNOSIS.md`, `telemetry_tail.csv`, offline `REPORT.html`, `live/live_report.json` (validated by [`schemas/live-report-v1.schema.json`](../schemas/live-report-v1.schema.json)), and `manifest.json`, and returns `ApiGrabSummaryData` (`schemas/hwbox-api-v1.schema.json`). Never prompts on stdin.

- **`--format <tar.gz|tgz|zip>` *(v0.9.0+)***: Selects output archive format (`tgz` normalizes to `tar.gz`). When omitted, infers format from `-o` extension (`.zip` vs `.tar.gz`/`.tgz`) or falls back to `[bundle].default_format` (`"tar.gz"`). Explicit `--format` takes precedence. Invalid values return `ok: false` with `error.code = "usage"`.
- **`--lang <zh|en>` *(v0.9.1+)***: Selects localization for `DIAGNOSIS.md` and `REPORT.html` (defaults to `[bundle].default_lang = "zh"`; `zh-cn`/`en-us` accepted). Invalid values return `ok: false` with `error.code = "usage"`.
- **`--redact-net` *(v0.9.1+)***: Scrubs MAC, IPv4, and IPv6 addresses across text, JSON, `.md`, `.csv`, `.html`, `.toml`, and raw logs while preserving protected keys (`sha256`, `pcie_bdf`, `boot_id`, timestamps, kernel versions). Defaults to `[bundle].default_redact_net = false`.
- **Optional `archive_format` field *(v0.9.0+)***: Added as a strictly optional field (`"tar.gz"` or `"zip"`) on both `ApiGrabSummaryData` and `grab-manifest-v1` (`manifest.json`). Existing `v0.8.0` payloads omitting `archive_format` remain schema-valid.
- **Budget size accuracy note**: When `--max-archive-bytes` triggers truncation, the embedded `manifest.json` copy of `truncation_report.final_archive_bytes` is a bounded fixed-point estimate (±few bytes on DEFLATE/Huffman 2-cycles); the outer envelope `size_bytes` / `truncation_report.final_archive_bytes` and actual file size are always authoritative.

```bash
hwbox api grab --api 1 --format zip --lang en --redact-net --no-collect --state-dir /var/lib/hwbox -o /tmp/diag-bundle.zip
```

```json
{"api":1,"action":"grab","ok":true,"product":"hwbox","product_version":"0.9.1","request_id":null,"mode":"rw","data":{"ok":true,"hwbox_version":"0.9.1","output_path":"/tmp/diag-bundle.zip","archive_root":"hwbox-grab-20261223T030000Z","archive_format":"zip","size_bytes":12288,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","redacted":true,"incident_count":0,"full_ring_included":false,"live_included":true,"duration_ms":42,"doctor_warn_count":0,"doctor_fail_count":0,"warnings":[],"degraded_collectors":[],"missing_collectors":[],"context_included":false}}
```

### `latest`

Returns the most recent `IncidentReport` (`report-v1`) in `data`, or `not_found` if no incidents have been stored yet. `report-v1` preserves strict backward compatibility across versions: `v0.3.2+` added 6 optional fields (`verdict.recovered_via`, `bmc_clock.dual_clock_detected`, `blackbox_tail_summary`, `same_boot_force`, `boot_continuity`, `raw_snapshots`); `v0.4.0+` added `attribution`, `software_faults`, `mca_faults`, `oc_posture`, `hardware_health`, `history_pattern`, `blackbox_tail_summary.slope_window_s`, and `blackbox_tail_summary.load_waveform`; `v0.4.1+` added optional `kernel_cmdline_flags`, `stale_kdump_ignored`, `oc_posture.power_baseline_observed`, and `software_faults[].{suspected_hw_corruption, hw_corruption_reason, cr2_hex, rsp_hex}`; `v0.5.0+` added optional `userspace_crashes` (`UserspaceCrashSummary`); and `v0.7.0+` adds optional `host_resources`, `collectors`, `boot_history`, and `fault_timeline` — all omitted when unset/false/empty so `v0.3.x`–`v0.6.x` consumers continue parsing unchanged.

```bash
hwbox api latest --api 1 --request-id fetch-latest
```

### `list`

Lists stored incident IDs newest-first, optionally capped by `--limit N`.

```bash
hwbox api list --api 1 --limit 10
```

```json
{"api":1,"action":"list","ok":true,"product":"hwbox","product_version":"0.9.1","request_id":null,"mode":"ro","data":{"incidents":["20261206T090000Z-11111111","20261202T073000Z-aaaaaaaa"]}}
```

### `report`

Returns the full `IncidentReport` (`report-v1`) for the specified `--incident <ID>` (including optional `v0.3.2+`, `v0.4.0+`, `v0.4.1+`, `v0.5.0+`, and `v0.7.0+` fields when populated).

```bash
hwbox api report --api 1 --incident 20261206T090000Z-11111111
```

Missing `--incident` returns `usage`; an unknown ID returns `not_found`:

```json
{"api":1,"action":"report","ok":false,"product":"hwbox","product_version":"0.9.1","request_id":null,"mode":"ro","error":{"code":"not_found","reason":"incident_not_found","changed":"no","product_exit":null,"message":"incident not found: missing-id","details":{"incident_id":"missing-id"}}}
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
- **v0.7.0+ / v0.8.0 Extensions**: Always attaches accurate `host_resources` and the canonical 18-key `collectors` map (17 v0.7.0 keys + `amd_gpu` in v0.8.0; preserving **0 subprocesses** when neither `--history` nor `--test-providers` is passed). Passing `--history` (`--include-pre-install`) along with optional `--since-boots`, `--since-days`, `--since-utc`, `--until-utc`, `--collectors`, `--collector-timeout`, and `--total-timeout` additionally populates `boot_history` and the deduplicated `fault_timeline` (all additive for `v0.6.0`/`v0.7.0` compatibility).
- **Safety Guarantees**: Strictly read-only (zero writes to `state_dir`), **0 subprocesses** unless `--history` or `--test-providers` is passed, and **0 `open()`/`read()` syscalls on `remote_udp.psk_file`**.
- **Exit Codes**:
  - `0` — Normal completion (even if individual forensic collectors degrade), or `--strict` passed with `strict_ok == true`.
  - `2` — `--strict` was passed and `strict_ok == false` (`strict_reasons` lists every failing gate: `doctor_fail_present`, `systemd_units_not_enabled`, `blackbox_ring_missing`, `blackbox_ring_empty`, `blackbox_ring_no_wall_timestamp`, or `blackbox_ring_stale` when `last_frame_age_s > 30`). The full `CheckReportV1` JSON is still emitted to `stdout` so CI/monitoring pipelines can inspect `strict_reasons` directly. *(Do not use `--strict` as a primary live hardware health probe on freshly provisioned hosts; omit `--strict` or call `hwbox api diagnostics --api 1` instead.)*
  - `1` — Invalid CLI flags or unrecoverable I/O error.

```bash
# Fast zero-subprocess check with host_resources + collectors
hwbox check --json --state-dir /var/lib/hwbox

# Full pre-install historical forensics via check --json
hwbox check --history --since-boots 5 --since-days 30 --collector-timeout 5 --total-timeout 20 --json

# Service-readiness gate (exit 0 or 2)
hwbox check --strict --json --state-dir /var/lib/hwbox
```

### 7.2 `hwbox grab --json` (`GrabResultV1`) & Archive `manifest.json` (`GrabManifestV1`)

- **Manifest Schema**: [`schemas/grab-manifest-v1.schema.json`](../schemas/grab-manifest-v1.schema.json) (`schema_version: 1`, `mode: "unified_grab"`), embedded as `<archive_root>/manifest.json` inside every flat single-layer `.tar.gz` or `.zip` archive created by `hwbox grab` (aliases: `pack`, `log`).
  - Records capture provenance (`hwbox_version`, `captured_at_utc`, `host_hostname`, `boot_id`), flags (`redacted`, `no_collect`, `full_ring_included`, `live_included`, `boot_history_included`, `requested_last` in `0..=10`), optional `archive_format` (`"tar.gz"` or `"zip"`, added in `v0.9.0`), embedded incident inventory (`incident_count`, `incidents[]` as `BundleIndexEntry`), and non-fatal `warnings[]` (e.g., `"no_historical_incidents"`, `"blackbox_ring_absent"`, `"boot_history_unavailable"`).
- **CLI Result Output (`hwbox grab --json`)**: Emits a single-line compact `GrabResultV1` JSON object to `stdout` (with 0-byte `stderr` on success) reporting `ok`, `hwbox_version`, `output_path`, `archive_root`, optional `archive_format`, `size_bytes`, `sha256`, `redacted`, `incident_count`, `full_ring_included`, `live_included`, optional `latest_verdict` / `latest_attribution` / `active_provider`, `doctor_warn_count`, `doctor_fail_count`, and `warnings`.

```bash
hwbox grab --no-collect --json --state-dir /var/lib/hwbox -o /tmp/node-grab.tar.gz
```

---

## 8. Validating Responses Against Draft-07 Schemas

```bash
# Validate all 7 built-in Draft-07 schemas and self-test fixtures
python3 tests/validate_schemas.py

# Validate live command outputs directly via stdin
hwbox api status --api 1 | python3 tests/validate_schemas.py --schema schemas/hwbox-api-v1.schema.json -
hwbox api diagnostics --api 1 | python3 tests/validate_schemas.py --schema schemas/hwbox-api-v1.schema.json -
hwbox check --json | python3 tests/validate_schemas.py --schema schemas/check-report-v1.schema.json -
tar -xOzf /tmp/node-grab.tar.gz --wildcards '*/manifest.json' | python3 tests/validate_schemas.py --schema schemas/grab-manifest-v1.schema.json -
tar -xOzf /tmp/node-grab.tar.gz --wildcards '*/live/live_report.json' | python3 tests/validate_schemas.py --schema schemas/live-report-v1.schema.json -
```

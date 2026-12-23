//! Configuration loader for `/etc/hwbox/hwbox.toml` and `providers.d/*.toml`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use hwbox_proto::truncation::{
    parse_max_archive_bytes, MAX_ARCHIVE_BUDGET_BYTES, MIN_ARCHIVE_BUDGET_BYTES,
};
use hwbox_proto::udp::UDP_MIN_PSK_LEN;
use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/hwbox/hwbox.toml";
/// Default timeout (ms) for drop-in `exec-json` telemetry commands (gives headroom for
/// multi-socket / IPMI / BMC probes without premature timeouts).
pub const DEFAULT_DROPIN_TIMEOUT_MS: u64 = 4000;
/// Minimum default timeout (ms) for drop-in `baseline_command` invocations.
pub const DEFAULT_DROPIN_BASELINE_MIN_TIMEOUT_MS: u64 = 5000;
/// Hard cap on `[remote_udp]` fan-out targets to prevent unbounded per-tick sends.
pub const MAX_REMOTE_UDP_TARGETS: usize = 4;
/// Upper bound on PSK file payload length (bytes after trimming trailing CR/LF).
pub const MAX_PSK_FILE_BYTES: usize = 4096;
/// Upper bound (64 KiB) for any single `providers.d/*.toml` drop-in file.
pub const MAX_DROPIN_TOML_BYTES: usize = 65_536;
/// Maximum allowed value for `[bundle] default_last`.
pub const MAX_BUNDLE_DEFAULT_LAST: usize = 10;
/// Default archive format for `[bundle] default_format`.
pub const DEFAULT_BUNDLE_FORMAT: &str = "tar.gz";
/// Default compressed archive byte budget for `[bundle] default_max_archive_bytes` (16 MiB).
pub const DEFAULT_BUNDLE_MAX_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024;
/// Default diagnostic export language for `[bundle] default_lang`.
pub const DEFAULT_BUNDLE_LANG: &str = "zh";

/// Validate and normalize `[bundle] default_format` case-insensitively.
pub(crate) fn normalize_bundle_format(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tar.gz" | "tgz" => Ok("tar.gz"),
        "zip" => Ok("zip"),
        _ => Err(format!(
            "[bundle] default_format must be \"tar.gz\", \"tgz\", or \"zip\" (got '{raw}')"
        )),
    }
}

/// Validate and normalize `[bundle] default_lang` case-insensitively (matching `ReportLang::parse`).
pub(crate) fn normalize_bundle_lang(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "zh" | "zh-cn" => Ok("zh"),
        "en" | "en-us" => Ok("en"),
        _ => Err(format!(
            "[bundle] default_lang must be \"zh\" or \"en\" (got '{raw}')"
        )),
    }
}

fn validate_bundle_max_archive_bytes(bytes: u64) -> Result<u64, String> {
    if bytes == 0 {
        return Err("[bundle] default_max_archive_bytes must be greater than 0".to_string());
    }
    if bytes < MIN_ARCHIVE_BUDGET_BYTES {
        return Err(format!(
            "[bundle] default_max_archive_bytes must be at least {MIN_ARCHIVE_BUDGET_BYTES} bytes (4 KiB), got {bytes}"
        ));
    }
    if bytes > MAX_ARCHIVE_BUDGET_BYTES {
        return Err(format!(
            "[bundle] default_max_archive_bytes must not exceed {MAX_ARCHIVE_BUDGET_BYTES} bytes (16 GiB), got {bytes}"
        ));
    }
    Ok(bytes)
}

fn deserialize_max_archive_bytes<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct MaxArchiveBytesVisitor;

    impl Visitor<'_> for MaxArchiveBytesVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(
                "a positive integer byte count or size string such as \"16M\", \"512K\", or \"1G\"",
            )
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            validate_bundle_max_archive_bytes(value).map_err(E::custom)
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            if value <= 0 {
                return Err(E::custom(format!(
                    "[bundle] default_max_archive_bytes must be greater than 0 (got {value})"
                )));
            }
            validate_bundle_max_archive_bytes(value as u64).map_err(E::custom)
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            parse_max_archive_bytes(value)
                .map_err(|msg| E::custom(format!("[bundle] default_max_archive_bytes: {msg}")))
        }
    }

    deserializer.deserialize_any(MaxArchiveBytesVisitor)
}

/// Optional authenticated remote UDP blackbox mirroring configuration (`[remote_udp]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteUdpConfig {
    pub enabled: bool,
    pub targets: Vec<String>,
    pub psk_file: Option<PathBuf>,
    pub hostname_override: Option<String>,
    pub send_every_n_frames: u32,
}

impl Default for RemoteUdpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            targets: Vec::new(),
            psk_file: None,
            hostname_override: None,
            send_every_n_frames: 1,
        }
    }
}

/// Optional telemetry pipeline configuration (`[telemetry]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    pub backfill_from_native_linux: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            backfill_from_native_linux: true,
        }
    }
}

/// Optional support-bundle / `hwbox grab` defaults (`[bundle]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BundleConfig {
    pub default_last: usize,
    pub default_full_ring: bool,
    pub default_redact: bool,
    pub default_redact_net: bool,
    pub default_output_dir: String,
    pub default_format: String,
    pub default_lang: String,
    #[serde(deserialize_with = "deserialize_max_archive_bytes")]
    pub default_max_archive_bytes: u64,
}

impl Default for BundleConfig {
    fn default() -> Self {
        Self {
            default_last: 3,
            default_full_ring: true,
            default_redact: true,
            default_redact_net: false,
            default_output_dir: "/tmp".to_string(),
            default_format: DEFAULT_BUNDLE_FORMAT.to_string(),
            default_lang: DEFAULT_BUNDLE_LANG.to_string(),
            default_max_archive_bytes: DEFAULT_BUNDLE_MAX_ARCHIVE_BYTES,
        }
    }
}

impl BundleConfig {
    /// Validate `[bundle]` bounds, format, archive byte cap, and output directory safety invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.default_last > MAX_BUNDLE_DEFAULT_LAST {
            return Err(format!(
                "[bundle] default_last must be between 0 and {MAX_BUNDLE_DEFAULT_LAST} (got {})",
                self.default_last
            ));
        }
        if self.default_output_dir.contains('\0') {
            return Err("[bundle] default_output_dir must not contain NUL bytes".to_string());
        }
        let trimmed = self.default_output_dir.trim();
        if trimmed.is_empty() {
            return Err("[bundle] default_output_dir must not be empty".to_string());
        }
        if Path::new(trimmed)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
            || trimmed.split(['/', '\\']).any(|seg| seg == "..")
        {
            return Err(format!(
                "[bundle] default_output_dir must not contain parent directory traversal ('..'): {trimmed}"
            ));
        }
        let _ = normalize_bundle_format(&self.default_format)?;
        let _ = normalize_bundle_lang(&self.default_lang)?;
        let _ = validate_bundle_max_archive_bytes(self.default_max_archive_bytes)?;
        Ok(())
    }
}

/// Main `hwbox` runtime and storage configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HwboxConfig {
    pub state_dir: PathBuf,
    pub run_dir: PathBuf,
    pub providers_dirs: Vec<PathBuf>,
    pub retention_max_incidents: usize,
    pub ring_size_bytes: usize,
    pub watch_interval_ms: u64,
    pub ingest_stale_timeout_ms: u64,
    pub udp_mirror: Option<String>,
    pub remote_udp: RemoteUdpConfig,
    pub telemetry: TelemetryConfig,
    pub bundle: BundleConfig,
    pub enable_turbostat: bool,
    pub enable_sensors: bool,
}

impl Default for HwboxConfig {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from("/var/lib/hwbox"),
            run_dir: PathBuf::from("/run/hwbox"),
            providers_dirs: vec![
                PathBuf::from("/etc/hwbox/providers.d"),
                PathBuf::from("/usr/lib/hwbox/providers.d"),
            ],
            retention_max_incidents: 50,
            ring_size_bytes: 8 * 1024 * 1024,
            watch_interval_ms: 1000,
            ingest_stale_timeout_ms: 3000,
            udp_mirror: None,
            remote_udp: RemoteUdpConfig::default(),
            telemetry: TelemetryConfig::default(),
            bundle: BundleConfig::default(),
            enable_turbostat: true,
            enable_sensors: true,
        }
    }
}

/// Verify that Unix permission bits forbid any group/other access (`mode & 0o077 == 0`).
#[cfg(any(unix, test))]
pub(crate) fn check_psk_unix_mode(mode: u32, path: &Path) -> Result<(), String> {
    if (mode & 0o077) != 0 {
        return Err(format!(
            "PSK file {} has insecure permissions {:04o} (group/other accessible); run `chmod 600 {}`",
            path.display(),
            mode & 0o7777,
            path.display()
        ));
    }
    Ok(())
}

/// Securely load a pre-shared key file for remote UDP HMAC-SHA256 authentication.
///
/// Rejects symlinks, non-regular files, insecure Unix permissions (`mode & 0o077 != 0`),
/// and trimmed key lengths outside `UDP_MIN_PSK_LEN..=MAX_PSK_FILE_BYTES`.
pub fn load_psk_file(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to stat PSK file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("PSK file {} must not be a symlink", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "PSK file {} must be a regular file",
            path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        check_psk_unix_mode(meta.permissions().mode(), path)?;
    }

    let max_raw = (MAX_PSK_FILE_BYTES as u64).saturating_add(64);
    if meta.len() > max_raw {
        return Err(format!(
            "PSK file {} is too large ({} bytes; maximum is {} bytes)",
            path.display(),
            meta.len(),
            MAX_PSK_FILE_BYTES
        ));
    }

    let raw =
        fs::read(path).map_err(|e| format!("failed to read PSK file {}: {e}", path.display()))?;
    let mut slice = raw.as_slice();
    while let Some(&b) = slice.first() {
        if b == b'\r' || b == b'\n' {
            slice = &slice[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = slice.last() {
        if b == b'\r' || b == b'\n' {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }

    if slice.len() < UDP_MIN_PSK_LEN {
        return Err(format!(
            "PSK file {} is too short ({} bytes after trimming newlines; minimum is {} bytes)",
            path.display(),
            slice.len(),
            UDP_MIN_PSK_LEN
        ));
    }
    if slice.len() > MAX_PSK_FILE_BYTES {
        return Err(format!(
            "PSK file {} is too large ({} bytes; maximum is {} bytes)",
            path.display(),
            slice.len(),
            MAX_PSK_FILE_BYTES
        ));
    }

    Ok(slice.to_vec())
}

impl HwboxConfig {
    /// Load configuration from an explicit path or the default `/etc/hwbox/hwbox.toml`.
    ///
    /// When `path` is `None`, returns `Self::default()` if the default config file
    /// does not exist. When `path` is `Some`, the file must exist and parse cleanly.
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        match path {
            Some(p) => Self::load_from_file(p),
            None => {
                let default_path = Path::new(DEFAULT_CONFIG_PATH);
                if default_path.exists() {
                    Self::load_from_file(default_path)
                } else {
                    Ok(Self::default())
                }
            }
        }
    }

    fn load_from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        let mut cfg = toml::from_str::<Self>(&raw)
            .map_err(|e| format!("failed to parse config {}: {e}", path.display()))?;
        cfg.bundle
            .validate()
            .map_err(|e| format!("invalid config {}: {e}", path.display()))?;
        cfg.bundle.default_format = normalize_bundle_format(&cfg.bundle.default_format)
            .map_err(|e| format!("invalid config {}: {e}", path.display()))?
            .to_string();
        cfg.bundle.default_lang = normalize_bundle_lang(&cfg.bundle.default_lang)
            .map_err(|e| format!("invalid config {}: {e}", path.display()))?
            .to_string();
        Ok(cfg)
    }
}

/// Either a single JSON Pointer expression or an ordered fallback list of expressions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrList {
    Single(String),
    List(Vec<String>),
}

impl StringOrList {
    /// Iterate over non-empty expressions in configured fallback priority order.
    pub fn iter_non_empty(&self) -> Vec<&str> {
        match self {
            Self::Single(s) => {
                if s.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![s.as_str()]
                }
            }
            Self::List(items) => items
                .iter()
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .collect(),
        }
    }
}

impl From<&str> for StringOrList {
    fn from(s: &str) -> Self {
        Self::Single(s.to_string())
    }
}

impl From<String> for StringOrList {
    fn from(s: String) -> Self {
        Self::Single(s)
    }
}

impl From<Vec<String>> for StringOrList {
    fn from(v: Vec<String>) -> Self {
        Self::List(v)
    }
}

/// JSON Pointer / wildcard aggregation mapping for `exec-json` drop-in providers.
///
/// Covers all 18 physical quantities in `IngestFrameV1` (power, thermal, clocks,
/// voltage, utilization, and all 6 throttle/fault flag bits) plus 6 optional OC
/// metadata keys (`ppt_limit_w`, `oc_active`, `vcore_offset_mv`, `co_profile`,
/// `bclk_mhz`, `fclk_mhz`). Each key accepts either a single expression or a
/// fallback list evaluated left-to-right.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DropinFieldMap {
    pub pkg_power_w: Option<StringOrList>,
    pub dram_power_w: Option<StringOrList>,
    pub psu_input_w: Option<StringOrList>,
    pub ppt_limit_w: Option<StringOrList>,
    pub cpu_temp_max_c: Option<StringOrList>,
    pub tjmax_c: Option<StringOrList>,
    pub dimm_temp_max_c: Option<StringOrList>,
    pub vrm_temp_max_c: Option<StringOrList>,
    pub core_mhz_avg: Option<StringOrList>,
    pub core_mhz_max: Option<StringOrList>,
    pub uncore_mhz: Option<StringOrList>,
    pub mem_mts: Option<StringOrList>,
    pub vcore_v: Option<StringOrList>,
    pub vcore_mv: Option<StringOrList>,
    pub cpu_busy_pct: Option<StringOrList>,
    pub mem_used_pct: Option<StringOrList>,
    pub prochot_bool: Option<StringOrList>,
    pub throttle_text: Option<StringOrList>,
    pub throttle_bool: Option<StringOrList>,
    pub power_limit_bool: Option<StringOrList>,
    pub psu_arrangement_kind: Option<StringOrList>,
    pub vrm_alert_bool: Option<StringOrList>,
    pub fan_fault_bool: Option<StringOrList>,
    pub oc_active: Option<StringOrList>,
    pub vcore_offset_mv: Option<StringOrList>,
    pub co_profile: Option<StringOrList>,
    pub bclk_mhz: Option<StringOrList>,
    pub fclk_mhz: Option<StringOrList>,
}

/// Metadata for a discovered `providers.d/*.toml` file (including disabled or parse-error files).
#[derive(Debug, Clone)]
pub struct DiscoveredDropin {
    pub filename: String,
    pub path: PathBuf,
    pub config: Option<DropinProviderConfig>,
    pub parse_error: Option<String>,
}

/// Configuration for a single drop-in `exec-json` telemetry provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DropinProviderConfig {
    pub name: String,
    pub priority: i32,
    pub enabled: bool,
    pub command: Vec<String>,
    pub baseline_command: Option<Vec<String>>,
    pub timeout_ms: u64,
    pub require_root_owned: bool,
    pub ok_pointer: Option<String>,
    pub map: DropinFieldMap,
}

impl Default for DropinProviderConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            priority: 50,
            enabled: false,
            command: Vec::new(),
            baseline_command: None,
            timeout_ms: DEFAULT_DROPIN_TIMEOUT_MS,
            require_root_owned: true,
            ok_pointer: None,
            map: DropinFieldMap::default(),
        }
    }
}

/// Discover all `*.toml` drop-in files across `dirs` in lexicographic filename order,
/// letting earlier directories override identical filenames in later directories.
/// Retains disabled files, security rejections, and TOML parse errors for
/// `hwbox doctor --test-providers` while strictly refusing symlinks, non-regular files,
/// and files larger than `MAX_DROPIN_TOML_BYTES` without ever opening symlink targets.
pub fn discover_all_dropin_providers(dirs: &[PathBuf]) -> Vec<DiscoveredDropin> {
    let mut by_filename: BTreeMap<String, PathBuf> = BTreeMap::new();

    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut dir_files: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !file_name.ends_with(".toml") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() {
                continue;
            }
            dir_files.push((file_name.to_string(), path));
        }
        dir_files.sort_by(|a, b| a.0.cmp(&b.0));
        for (fname, path) in dir_files {
            by_filename.entry(fname).or_insert(path);
        }
    }

    let mut discovered = Vec::with_capacity(by_filename.len());
    for (filename, path) in by_filename {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                discovered.push(DiscoveredDropin {
                    filename,
                    path,
                    config: None,
                    parse_error: Some(format!("read error: {e}")),
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            discovered.push(DiscoveredDropin {
                filename,
                path,
                config: None,
                parse_error: Some("security error: drop-in file must not be a symlink".to_string()),
            });
            continue;
        }
        if !meta.file_type().is_file() {
            discovered.push(DiscoveredDropin {
                filename,
                path,
                config: None,
                parse_error: Some(
                    "security error: drop-in file must be a regular file".to_string(),
                ),
            });
            continue;
        }
        if meta.len() > MAX_DROPIN_TOML_BYTES as u64 {
            discovered.push(DiscoveredDropin {
                filename,
                path,
                config: None,
                parse_error: Some(format!(
                    "read error: drop-in file exceeds {MAX_DROPIN_TOML_BYTES} byte limit"
                )),
            });
            continue;
        }
        let Some(bytes) = hwbox_os::read_regular_file_bounded(&path, MAX_DROPIN_TOML_BYTES) else {
            discovered.push(DiscoveredDropin {
                filename,
                path,
                config: None,
                parse_error: Some(
                    "read error: failed bounded regular-file read (symlink, non-regular, unreadable, or oversized)"
                        .to_string(),
                ),
            });
            continue;
        };
        let raw = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => {
                discovered.push(DiscoveredDropin {
                    filename,
                    path,
                    config: None,
                    parse_error: Some(format!("read error: invalid UTF-8: {e}")),
                });
                continue;
            }
        };

        match toml::from_str::<DropinProviderConfig>(&raw) {
            Ok(mut cfg) => {
                if cfg.name.trim().is_empty() {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        cfg.name = stem.to_string();
                    }
                }
                discovered.push(DiscoveredDropin {
                    filename,
                    path,
                    config: Some(cfg),
                    parse_error: None,
                });
            }
            Err(e) => discovered.push(DiscoveredDropin {
                filename,
                path,
                config: None,
                parse_error: Some(format!("TOML parse error: {e}")),
            }),
        }
    }

    discovered.sort_by(|a, b| {
        let pa = a.config.as_ref().map(|c| c.priority).unwrap_or(i32::MAX);
        let pb = b.config.as_ref().map(|c| c.priority).unwrap_or(i32::MAX);
        pa.cmp(&pb).then_with(|| a.filename.cmp(&b.filename))
    });
    discovered
}

/// Scan `*.toml` drop-in files across `dirs` in lexicographic filename order,
/// letting earlier directories override identical filenames in later directories,
/// filtering to `enabled == true`, and sorting by `(priority, filename)`.
pub fn load_dropin_providers(dirs: &[PathBuf]) -> Vec<DropinProviderConfig> {
    discover_all_dropin_providers(dirs)
        .into_iter()
        .filter_map(|d| d.config)
        .filter(|cfg| cfg.enabled)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-config-test-{}-{}-{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn default_config_values_match_contract() {
        let cfg = HwboxConfig::default();
        assert_eq!(cfg.state_dir, PathBuf::from("/var/lib/hwbox"));
        assert_eq!(cfg.run_dir, PathBuf::from("/run/hwbox"));
        assert_eq!(
            cfg.providers_dirs,
            vec![
                PathBuf::from("/etc/hwbox/providers.d"),
                PathBuf::from("/usr/lib/hwbox/providers.d"),
            ]
        );
        assert_eq!(cfg.retention_max_incidents, 50);
        assert_eq!(cfg.ring_size_bytes, 8 * 1024 * 1024);
        assert_eq!(cfg.watch_interval_ms, 1000);
        assert_eq!(cfg.ingest_stale_timeout_ms, 3000);
        assert_eq!(cfg.udp_mirror, None);
        assert!(cfg.telemetry.backfill_from_native_linux);
        assert_eq!(cfg.bundle, BundleConfig::default());
        assert_eq!(cfg.bundle.default_last, 3);
        assert!(cfg.bundle.default_full_ring);
        assert!(cfg.bundle.default_redact);
        assert!(!cfg.bundle.default_redact_net);
        assert_eq!(cfg.bundle.default_output_dir, "/tmp");
        assert_eq!(cfg.bundle.default_format, "tar.gz");
        assert_eq!(cfg.bundle.default_lang, "zh");
        assert_eq!(cfg.bundle.default_max_archive_bytes, 16 * 1024 * 1024);
        assert!(cfg.enable_turbostat);
        assert!(cfg.enable_sensors);
    }

    #[test]
    fn load_explicit_config_strictly() {
        let dir = temp_test_dir("load");
        let cfg_path = dir.join("hwbox.toml");
        fs::write(
            &cfg_path,
            r#"
state_dir = "/tmp/hwbox-state"
retention_max_incidents = 25
ring_size_bytes = 65536
watch_interval_ms = 500
ingest_stale_timeout_ms = 4500
udp_mirror = "192.0.2.10:9876"
enable_turbostat = false
"#,
        )
        .unwrap();

        let cfg = HwboxConfig::load(Some(&cfg_path)).expect("valid toml");
        assert_eq!(cfg.state_dir, PathBuf::from("/tmp/hwbox-state"));
        assert_eq!(cfg.run_dir, PathBuf::from("/run/hwbox"));
        assert_eq!(cfg.retention_max_incidents, 25);
        assert_eq!(cfg.ring_size_bytes, 65536);
        assert_eq!(cfg.watch_interval_ms, 500);
        assert_eq!(cfg.ingest_stale_timeout_ms, 4500);
        assert_eq!(cfg.udp_mirror.as_deref(), Some("192.0.2.10:9876"));
        assert!(!cfg.enable_turbostat);
        assert!(cfg.enable_sensors);

        let missing = dir.join("nonexistent.toml");
        assert!(HwboxConfig::load(Some(&missing)).is_err());

        let bad = dir.join("bad.toml");
        fs::write(&bad, "not = [valid").unwrap();
        assert!(HwboxConfig::load(Some(&bad)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dropin_providers_sorted_filtered_and_overridden() {
        let dir = temp_test_dir("dropins");
        let etc_dir = dir.join("etc");
        let usr_dir = dir.join("usr");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::create_dir_all(&usr_dir).unwrap();

        // /usr has 10-masked.toml (enabled) which /etc overrides with enabled=false
        fs::write(
            usr_dir.join("10-masked.toml"),
            r#"
name = "masked"
priority = 10
enabled = true
command = ["/usr/bin/probe-a"]
"#,
        )
        .unwrap();
        fs::write(
            etc_dir.join("10-masked.toml"),
            r#"
name = "masked"
priority = 10
enabled = false
command = ["/usr/bin/probe-a"]
"#,
        )
        .unwrap();

        // Priority sorting + lexicographic filename tie-break
        fs::write(
            usr_dir.join("30-beta.toml"),
            r#"
name = "beta"
priority = 20
enabled = true
command = ["/usr/bin/beta"]
"#,
        )
        .unwrap();
        fs::write(
            etc_dir.join("20-alpha.toml"),
            r#"
name = "alpha"
priority = 20
enabled = true
command = ["/usr/bin/alpha"]
"#,
        )
        .unwrap();
        fs::write(
            usr_dir.join("99-first.toml"),
            r#"
name = "first"
priority = 5
enabled = true
command = ["/usr/bin/first"]
"#,
        )
        .unwrap();
        // Invalid TOML and non-.toml ignored cleanly
        fs::write(etc_dir.join("50-broken.toml"), "broken = {{").unwrap();
        fs::write(etc_dir.join("README.txt"), "ignored").unwrap();

        let providers = load_dropin_providers(&[etc_dir, usr_dir]);
        let names: Vec<&str> = providers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["first", "alpha", "beta"]);
        assert_eq!(providers[0].timeout_ms, 4000);
        assert_eq!(DropinProviderConfig::default().timeout_ms, 4000);
        assert!(providers[0].require_root_owned);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn string_or_list_and_all_23_dropin_field_map_keys_parse_from_toml() {
        let raw = r#"
name = "example-monitor"
priority = 10
enabled = true
command = ["/usr/local/bin/example-monitor", "--json"]
baseline_command = ["/usr/local/bin/example-monitor", "--baseline-json"]
timeout_ms = 2000
require_root_owned = true
ok_pointer = "/ok"

[map]
pkg_power_w = "sum:/data/sockets/*/pkg_power_w"
dram_power_w = ["sum:/data/sockets/*/dram_power_w", "/data/dram_w"]
psu_input_w = "sum:/data/psus/*/input_w"
ppt_limit_w = "sum:/data/sockets/*/ppt_limit_w"
cpu_temp_max_c = "max:/data/sockets/*/temp_c"
tjmax_c = "min:/data/sockets/*/tjmax_c"
dimm_temp_max_c = "max:/data/dimms/*/temp_c"
vrm_temp_max_c = "max:/data/vrm/*/temp_c"
core_mhz_avg = "avg:/data/sockets/*/core_mhz_avg"
core_mhz_max = "max:/data/sockets/*/core_mhz_max"
uncore_mhz = "avg:/data/sockets/*/uncore_mhz"
mem_mts = "max:/data/dimms/*/speed_mts"
vcore_v = ["max:/data/sockets/*/vcore/*/v", "max:/data/sockets/*/vid_v", "max:/data/sockets/*/vid_nominal_v"]
vcore_mv = ["max:/data/sockets/*/vcore_mv", "  ", ""]
cpu_busy_pct = "avg:/data/sockets/*/busy_pct"
mem_used_pct = "/data/mem/used_pct"
prochot_bool = "any_true:/data/sockets/*/prochot"
throttle_text = "/data/thermal/throttle_text"
throttle_bool = "any_eq:throttling:/data/sockets/*/thermal_state"
power_limit_bool = "any_true:/data/sockets/*/power_limited"
psu_arrangement_kind = "/data/psu/arrangement"
vrm_alert_bool = "any_true:/data/vrm/*/alert"
fan_fault_bool = "any_true:/data/fans/*/fault"
"#;

        let cfg: DropinProviderConfig = toml::from_str(raw).expect("parse full 23-key dropin");
        assert_eq!(cfg.name, "example-monitor");
        assert_eq!(cfg.priority, 10);
        assert!(cfg.enabled);
        assert_eq!(cfg.ok_pointer.as_deref(), Some("/ok"));

        assert_eq!(
            cfg.map.pkg_power_w.as_ref().unwrap().iter_non_empty(),
            vec!["sum:/data/sockets/*/pkg_power_w"]
        );
        assert_eq!(
            cfg.map.vcore_v.as_ref().unwrap().iter_non_empty(),
            vec![
                "max:/data/sockets/*/vcore/*/v",
                "max:/data/sockets/*/vid_v",
                "max:/data/sockets/*/vid_nominal_v",
            ]
        );
        // Blank/whitespace entries are filtered out cleanly
        assert_eq!(
            cfg.map.vcore_mv.as_ref().unwrap().iter_non_empty(),
            vec!["max:/data/sockets/*/vcore_mv"]
        );
        assert_eq!(
            cfg.map.throttle_bool.as_ref().unwrap().iter_non_empty(),
            vec!["any_eq:throttling:/data/sockets/*/thermal_state"]
        );
        assert!(cfg.map.dram_power_w.is_some());
        assert!(cfg.map.psu_input_w.is_some());
        assert!(cfg.map.ppt_limit_w.is_some());
        assert!(cfg.map.cpu_temp_max_c.is_some());
        assert!(cfg.map.tjmax_c.is_some());
        assert!(cfg.map.dimm_temp_max_c.is_some());
        assert!(cfg.map.vrm_temp_max_c.is_some());
        assert!(cfg.map.core_mhz_avg.is_some());
        assert!(cfg.map.core_mhz_max.is_some());
        assert!(cfg.map.uncore_mhz.is_some());
        assert!(cfg.map.mem_mts.is_some());
        assert!(cfg.map.cpu_busy_pct.is_some());
        assert!(cfg.map.mem_used_pct.is_some());
        assert!(cfg.map.prochot_bool.is_some());
        assert!(cfg.map.throttle_text.is_some());
        assert!(cfg.map.power_limit_bool.is_some());
        assert!(cfg.map.psu_arrangement_kind.is_some());
        assert!(cfg.map.vrm_alert_bool.is_some());
        assert!(cfg.map.fan_fault_bool.is_some());
    }

    #[test]
    fn discover_all_dropin_providers_retains_disabled_broken_and_overrides() {
        let dir = temp_test_dir("discover-all");
        let etc_dir = dir.join("etc");
        let usr_dir = dir.join("usr");
        fs::create_dir_all(&etc_dir).unwrap();
        fs::create_dir_all(&usr_dir).unwrap();

        fs::write(
            usr_dir.join("10-override.toml"),
            "name = \"usr-ver\"\npriority = 10\nenabled = true\ncommand = [\"/usr/local/bin/example-monitor\"]\n",
        )
        .unwrap();
        fs::write(
            etc_dir.join("10-override.toml"),
            "name = \"etc-disabled\"\npriority = 10\nenabled = false\ncommand = [\"/usr/local/bin/example-monitor\"]\n",
        )
        .unwrap();
        fs::write(
            usr_dir.join("20-enabled.toml"),
            "priority = 5\nenabled = true\ncommand = [\"/usr/local/bin/example-monitor\"]\n",
        )
        .unwrap();
        fs::write(etc_dir.join("30-broken.toml"), "enabled = [invalid").unwrap();

        let all = discover_all_dropin_providers(&[etc_dir.clone(), usr_dir.clone()]);
        assert_eq!(all.len(), 3);

        // Priority 5 comes first; empty name falls back to file stem
        assert_eq!(all[0].filename, "20-enabled.toml");
        assert!(all[0].parse_error.is_none());
        let c0 = all[0].config.as_ref().expect("parsed enabled");
        assert_eq!(c0.name, "20-enabled");
        assert!(c0.enabled);

        // Priority 10: /etc disabled override wins over /usr enabled
        assert_eq!(all[1].filename, "10-override.toml");
        assert_eq!(all[1].path, etc_dir.join("10-override.toml"));
        let c1 = all[1].config.as_ref().expect("parsed disabled");
        assert_eq!(c1.name, "etc-disabled");
        assert!(!c1.enabled);

        // Broken TOML retained at end with parse_error
        assert_eq!(all[2].filename, "30-broken.toml");
        assert!(all[2].config.is_none());
        assert!(all[2]
            .parse_error
            .as_deref()
            .unwrap_or("")
            .contains("TOML parse error"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_udp_config_defaults_and_toml_parsing() {
        let default_cfg: HwboxConfig = toml::from_str("").expect("parse empty config");
        assert!(!default_cfg.remote_udp.enabled);
        assert!(default_cfg.remote_udp.targets.is_empty());
        assert!(default_cfg.remote_udp.psk_file.is_none());
        assert!(default_cfg.remote_udp.hostname_override.is_none());
        assert_eq!(default_cfg.remote_udp.send_every_n_frames, 1);

        let raw = r#"
[remote_udp]
enabled = true
targets = ["192.0.2.10:51400", "198.51.100.20:51400"]
psk_file = "/etc/hwbox/remote-udp.psk"
hostname_override = "node-sim-01"
send_every_n_frames = 3
"#;
        let parsed: HwboxConfig = toml::from_str(raw).expect("parse [remote_udp]");
        assert!(parsed.remote_udp.enabled);
        assert_eq!(
            parsed.remote_udp.targets,
            vec!["192.0.2.10:51400", "198.51.100.20:51400"]
        );
        assert_eq!(
            parsed.remote_udp.psk_file,
            Some(PathBuf::from("/etc/hwbox/remote-udp.psk"))
        );
        assert_eq!(
            parsed.remote_udp.hostname_override.as_deref(),
            Some("node-sim-01")
        );
        assert_eq!(parsed.remote_udp.send_every_n_frames, 3);
    }

    #[test]
    fn load_psk_file_trims_newlines_and_enforces_length_bounds() {
        let dir = temp_test_dir("psk-file");

        // Helper to set 0600 on Unix so tests exercise length/trimming independently
        let write_secure = |name: &str, bytes: &[u8]| -> PathBuf {
            let p = dir.join(name);
            fs::write(&p, bytes).expect("write psk");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod 600");
            }
            p
        };

        // 15 bytes -> rejected (< 16)
        let short_path = write_secure("short.psk", b"0123456789abcde\n");
        let short_err = load_psk_file(&short_path).expect_err("15-byte PSK must fail");
        assert!(
            short_err.contains("too short"),
            "unexpected err: {short_err}"
        );

        // Exact 16 bytes wrapped in CR/LF -> accepted and trimmed
        let valid_path = write_secure("valid.psk", b"\r\n0123456789abcdef\r\n");
        let loaded = load_psk_file(&valid_path).expect("16-byte PSK should load");
        assert_eq!(loaded, b"0123456789abcdef");

        // > 4096 bytes -> rejected
        let huge_path = write_secure("huge.psk", &vec![b'A'; MAX_PSK_FILE_BYTES + 1]);
        let huge_err = load_psk_file(&huge_path).expect_err("oversized PSK must fail");
        assert!(huge_err.contains("too large"), "unexpected err: {huge_err}");

        // Directory (non-regular file) -> rejected
        let dir_err = load_psk_file(&dir).expect_err("directory must be rejected");
        assert!(
            dir_err.contains("regular file"),
            "unexpected err: {dir_err}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let loose = dir.join("loose.psk");
            fs::write(&loose, b"0123456789abcdef0123456789abcdef\n").expect("write loose");
            fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).expect("chmod 644");
            let perm_err = load_psk_file(&loose).expect_err("0644 PSK must fail on Unix");
            assert!(perm_err.contains("chmod 600"), "unexpected err: {perm_err}");

            let link = dir.join("link.psk");
            std::os::unix::fs::symlink(&valid_path, &link).expect("create symlink");
            let sym_err = load_psk_file(&link).expect_err("symlink PSK must fail");
            assert!(sym_err.contains("symlink"), "unexpected err: {sym_err}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_psk_unix_mode_enforces_owner_only_access() {
        let p = Path::new("/etc/hwbox/remote-udp.psk");
        assert!(check_psk_unix_mode(0o100600, p).is_ok());
        assert!(check_psk_unix_mode(0o100400, p).is_ok());
        assert!(check_psk_unix_mode(0o0600, p).is_ok());

        for bad in [0o100640, 0o100644, 0o100604, 0o100660, 0o100777] {
            let err = check_psk_unix_mode(bad, p).expect_err("group/other bits must fail");
            assert!(
                err.contains("chmod 600"),
                "mode {bad:o} error missing chmod 600 hint: {err}"
            );
        }
    }

    #[test]
    fn dropin_field_map_parses_all_6_oc_metadata_keys_and_defaults_to_none() {
        let minimal: DropinProviderConfig =
            toml::from_str("name = \"minimal\"\nenabled = true\n").expect("parse minimal");
        assert!(minimal.map.ppt_limit_w.is_none());
        assert!(minimal.map.oc_active.is_none());
        assert!(minimal.map.vcore_offset_mv.is_none());
        assert!(minimal.map.co_profile.is_none());
        assert!(minimal.map.bclk_mhz.is_none());
        assert!(minimal.map.fclk_mhz.is_none());

        let raw = r#"
name = "oc-probe"
priority = 15
enabled = true
command = ["/usr/local/bin/hw-probe", "--json"]

[map]
ppt_limit_w = ["sum:/data/sockets/*/ppt_limit_w", "/data/oc/ppt_limit_w"]
oc_active = ["any_true:/data/sockets/*/oc_active", "/data/oc/active"]
vcore_offset_mv = ["/data/oc/vcore_offset_mv", "min:/data/sockets/*/vcore_offset_mv"]
co_profile = ["/data/oc/co_profile", "/data/oc/curve_optimizer"]
bclk_mhz = "/data/oc/bclk_mhz"
fclk_mhz = ["max:/data/sockets/*/fclk_mhz", "/data/oc/fclk_mhz"]
"#;
        let cfg: DropinProviderConfig = toml::from_str(raw).expect("parse 6 OC metadata keys");
        assert_eq!(
            cfg.map.ppt_limit_w.as_ref().unwrap().iter_non_empty(),
            vec!["sum:/data/sockets/*/ppt_limit_w", "/data/oc/ppt_limit_w"]
        );
        assert_eq!(
            cfg.map.oc_active.as_ref().unwrap().iter_non_empty(),
            vec!["any_true:/data/sockets/*/oc_active", "/data/oc/active"]
        );
        assert_eq!(
            cfg.map.vcore_offset_mv.as_ref().unwrap().iter_non_empty(),
            vec![
                "/data/oc/vcore_offset_mv",
                "min:/data/sockets/*/vcore_offset_mv",
            ]
        );
        assert_eq!(
            cfg.map.co_profile.as_ref().unwrap().iter_non_empty(),
            vec!["/data/oc/co_profile", "/data/oc/curve_optimizer"]
        );
        assert_eq!(
            cfg.map.bclk_mhz.as_ref().unwrap().iter_non_empty(),
            vec!["/data/oc/bclk_mhz"]
        );
        assert_eq!(
            cfg.map.fclk_mhz.as_ref().unwrap().iter_non_empty(),
            vec!["max:/data/sockets/*/fclk_mhz", "/data/oc/fclk_mhz"]
        );
    }

    #[test]
    fn telemetry_config_defaults_true_and_parses_explicit_false() {
        let empty: HwboxConfig = toml::from_str("").expect("parse empty config");
        assert!(empty.telemetry.backfill_from_native_linux);
        assert_eq!(empty.telemetry, TelemetryConfig::default());

        let legacy: HwboxConfig =
            toml::from_str("watch_interval_ms = 500\nenable_turbostat = false\n")
                .expect("parse legacy config without [telemetry]");
        assert!(legacy.telemetry.backfill_from_native_linux);

        let empty_section: HwboxConfig =
            toml::from_str("[telemetry]\n").expect("parse empty [telemetry] section");
        assert!(empty_section.telemetry.backfill_from_native_linux);

        let disabled: HwboxConfig =
            toml::from_str("[telemetry]\nbackfill_from_native_linux = false\n")
                .expect("parse disabled backfill");
        assert!(!disabled.telemetry.backfill_from_native_linux);

        let enabled: HwboxConfig =
            toml::from_str("[telemetry]\nbackfill_from_native_linux = true\n")
                .expect("parse explicit true backfill");
        assert!(enabled.telemetry.backfill_from_native_linux);
    }

    #[test]
    fn discover_all_dropin_providers_rejects_symlinks_non_regular_and_oversized_files() {
        let dir = temp_test_dir("dropin-sec");
        let prov_dir = dir.join("providers.d");
        fs::create_dir_all(&prov_dir).expect("mkdir providers.d");

        // Subdirectory ending with .toml must be ignored cleanly
        fs::create_dir_all(prov_dir.join("05-dir.toml")).expect("mkdir dir.toml");

        // Oversized (> 64 KiB) regular file must be rejected without parsing
        let mut oversized = String::from("name = \"huge\"\nenabled = true\n# ");
        oversized.push_str(&"A".repeat(MAX_DROPIN_TOML_BYTES + 128));
        fs::write(prov_dir.join("10-huge.toml"), oversized).expect("write oversized");

        // Symlinked providers.d/*.toml pointing to a valid TOML target (or secret PSK)
        // MUST be rejected via symlink_metadata without opening or reading its target!
        let target_secret = dir.join("secret-target.toml");
        fs::write(
            &target_secret,
            "name = \"secret-target\"\npriority = 1\nenabled = true\ncommand = [\"/usr/bin/true\"]\n",
        )
        .expect("write target");

        let link_path = prov_dir.join("20-symlink.toml");
        #[cfg(unix)]
        let symlink_created = {
            std::os::unix::fs::symlink(&target_secret, &link_path).expect("create unix symlink");
            true
        };
        #[cfg(windows)]
        let symlink_created =
            std::os::windows::fs::symlink_file(&target_secret, &link_path).is_ok();

        let all = discover_all_dropin_providers(std::slice::from_ref(&prov_dir));
        let loaded = load_dropin_providers(std::slice::from_ref(&prov_dir));
        assert!(
            loaded.is_empty(),
            "oversized and symlinked drop-ins must never be loaded"
        );

        let huge = all
            .iter()
            .find(|d| d.filename == "10-huge.toml")
            .expect("oversized entry recorded");
        assert!(huge.config.is_none());
        assert!(huge.parse_error.as_deref().unwrap_or("").contains("65536"));

        assert!(
            all.iter().all(|d| d.filename != "05-dir.toml"),
            "directory named *.toml must be skipped"
        );

        if symlink_created {
            let link_entry = all
                .iter()
                .find(|d| d.filename == "20-symlink.toml")
                .expect("symlink entry recorded as rejected");
            assert!(link_entry.config.is_none());
            let err = link_entry.parse_error.as_deref().unwrap_or("");
            assert!(
                err.contains("symlink"),
                "expected symlink rejection without reading target, got: {err}"
            );
            assert!(
                !err.contains("TOML"),
                "symlink target must never be opened or parsed: {err}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_config_defaults_parsing_backward_compat_and_validation() {
        let dir = temp_test_dir("bundle-cfg");

        // 1. Backward compat: legacy TOML without [bundle] inherits all built-in defaults
        let legacy_path = dir.join("legacy.toml");
        fs::write(
            &legacy_path,
            "state_dir = \"/tmp/hwbox-legacy\"\nwatch_interval_ms = 500\n",
        )
        .unwrap();
        let legacy = HwboxConfig::load(Some(&legacy_path)).expect("legacy config valid");
        assert_eq!(legacy.bundle, BundleConfig::default());
        assert_eq!(legacy.bundle.default_last, 3);
        assert!(legacy.bundle.default_full_ring);
        assert!(legacy.bundle.default_redact);
        assert_eq!(legacy.bundle.default_output_dir, "/tmp");
        assert_eq!(legacy.bundle.default_format, "tar.gz");
        assert_eq!(legacy.bundle.default_max_archive_bytes, 16 * 1024 * 1024);

        // 2. Valid explicit [bundle] section
        let valid_path = dir.join("valid-bundle.toml");
        fs::write(
            &valid_path,
            r#"
[bundle]
default_last = 5
default_full_ring = false
default_redact = false
default_output_dir = "/var/tmp/hwbox-out"
default_format = "zip"
default_max_archive_bytes = "512K"
"#,
        )
        .unwrap();
        let valid = HwboxConfig::load(Some(&valid_path)).expect("valid [bundle]");
        assert_eq!(valid.bundle.default_last, 5);
        assert!(!valid.bundle.default_full_ring);
        assert!(!valid.bundle.default_redact);
        assert_eq!(valid.bundle.default_output_dir, "/var/tmp/hwbox-out");
        assert_eq!(valid.bundle.default_format, "zip");
        assert_eq!(valid.bundle.default_max_archive_bytes, 512 * 1024);

        // 3. Boundary values: default_last = 0 and 10 are valid; 11 is rejected
        let zero_path = dir.join("zero-last.toml");
        fs::write(&zero_path, "[bundle]\ndefault_last = 0\n").unwrap();
        let zero_cfg = HwboxConfig::load(Some(&zero_path)).expect("default_last = 0 valid");
        assert_eq!(zero_cfg.bundle.default_last, 0);
        assert!(zero_cfg.bundle.default_full_ring);
        assert!(zero_cfg.bundle.default_redact);

        let ten_path = dir.join("ten-last.toml");
        fs::write(&ten_path, "[bundle]\ndefault_last = 10\n").unwrap();
        let ten_cfg = HwboxConfig::load(Some(&ten_path)).expect("default_last = 10 valid");
        assert_eq!(ten_cfg.bundle.default_last, 10);

        let eleven_path = dir.join("eleven-last.toml");
        fs::write(&eleven_path, "[bundle]\ndefault_last = 11\n").unwrap();
        let eleven_err = HwboxConfig::load(Some(&eleven_path)).expect_err("default_last = 11 fail");
        assert!(
            eleven_err.contains("default_last"),
            "unexpected error for default_last=11: {eleven_err}"
        );

        // 4. Empty / whitespace / NUL / parent-dir ('..') default_output_dir rejected
        for (tag, raw_dir, expected_substr) in [
            ("empty", "", "must not be empty"),
            ("spaces", "   \t  ", "must not be empty"),
            ("dotdot-only", "..", "parent directory traversal"),
            ("dotdot-prefix", "../tmp", "parent directory traversal"),
            ("dotdot-mid", "/tmp/../etc", "parent directory traversal"),
            ("dotdot-win", "sub\\..\\out", "parent directory traversal"),
        ] {
            let bad_path = dir.join(format!("bad-{tag}.toml"));
            let escaped = raw_dir.replace('\\', "\\\\");
            fs::write(
                &bad_path,
                format!("[bundle]\ndefault_output_dir = \"{escaped}\"\n"),
            )
            .unwrap();
            let err = HwboxConfig::load(Some(&bad_path))
                .expect_err(&format!("expected rejection for {tag}"));
            assert!(
                err.contains(expected_substr),
                "unexpected error for {tag}: {err}"
            );
        }

        let nul_cfg = BundleConfig {
            default_output_dir: "/tmp/bad\0dir".to_string(),
            ..BundleConfig::default()
        };
        let nul_err = nul_cfg.validate().expect_err("NUL byte must be rejected");
        assert!(nul_err.contains("NUL"), "unexpected NUL error: {nul_err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_config_v090_format_and_max_archive_bytes_parsing_and_rejections() {
        let dir = temp_test_dir("bundle-v090");

        // 1. Old [bundle] section missing both v0.9.0 fields stays backward compatible
        let old_bundle_path = dir.join("old-bundle.toml");
        fs::write(
            &old_bundle_path,
            "[bundle]\ndefault_last = 2\ndefault_full_ring = true\ndefault_redact = true\ndefault_output_dir = \"/tmp\"\n",
        )
        .unwrap();
        let old_bundle = HwboxConfig::load(Some(&old_bundle_path)).expect("old [bundle] valid");
        assert_eq!(old_bundle.bundle.default_last, 2);
        assert_eq!(old_bundle.bundle.default_format, "tar.gz");
        assert_eq!(
            old_bundle.bundle.default_max_archive_bytes,
            16 * 1024 * 1024
        );

        // Partial [bundle] missing only one new field
        let only_fmt_path = dir.join("only-fmt.toml");
        fs::write(&only_fmt_path, "[bundle]\ndefault_format = \"TGZ\"\n").unwrap();
        let only_fmt = HwboxConfig::load(Some(&only_fmt_path)).expect("only default_format valid");
        assert_eq!(only_fmt.bundle.default_format, "tar.gz");
        assert_eq!(only_fmt.bundle.default_max_archive_bytes, 16 * 1024 * 1024);

        let only_cap_path = dir.join("only-cap.toml");
        fs::write(
            &only_cap_path,
            "[bundle]\ndefault_max_archive_bytes = 1048576\n",
        )
        .unwrap();
        let only_cap =
            HwboxConfig::load(Some(&only_cap_path)).expect("only max_archive_bytes valid");
        assert_eq!(only_cap.bundle.default_format, "tar.gz");
        assert_eq!(only_cap.bundle.default_max_archive_bytes, 1_048_576);

        // 2. Case-insensitive format normalization via load()
        for (raw, expected) in [
            ("tar.gz", "tar.gz"),
            ("TAR.GZ", "tar.gz"),
            ("tgz", "tar.gz"),
            (" TGZ ", "tar.gz"),
            ("zip", "zip"),
            ("ZIP", "zip"),
            (" Zip ", "zip"),
        ] {
            let p = dir.join(format!("fmt-{}.toml", raw.trim().replace('.', "_")));
            fs::write(&p, format!("[bundle]\ndefault_format = \"{raw}\"\n")).unwrap();
            let cfg = HwboxConfig::load(Some(&p)).expect("valid default_format");
            assert_eq!(cfg.bundle.default_format, expected, "raw={raw:?}");
        }

        // 3. Valid integer bytes and size strings
        for (tag, toml_val, expected) in [
            ("int-min", "4096", 4_096u64),
            ("int-1m", "1048576", 1_048_576u64),
            ("int-16m", "16777216", 16 * 1024 * 1024u64),
            ("str-plain", "\"1048576\"", 1_048_576u64),
            ("str-b", "\"4096B\"", 4_096u64),
            ("str-512k", "\"512K\"", 512 * 1024u64),
            ("str-16m", "\"16M\"", 16 * 1024 * 1024u64),
            ("str-16mib", "\"16MiB\"", 16 * 1024 * 1024u64),
            ("str-1g", "\"1G\"", 1024 * 1024 * 1024u64),
            ("str-16gib", "\"16GiB\"", MAX_ARCHIVE_BUDGET_BYTES),
        ] {
            let p = dir.join(format!("size-{tag}.toml"));
            fs::write(
                &p,
                format!("[bundle]\ndefault_max_archive_bytes = {toml_val}\n"),
            )
            .unwrap();
            let cfg = HwboxConfig::load(Some(&p)).expect("valid default_max_archive_bytes");
            assert_eq!(cfg.bundle.default_max_archive_bytes, expected, "tag={tag}");
        }

        // 4. Reject invalid formats
        for (tag, raw) in [
            ("empty", ""),
            ("spaces", "   "),
            ("tar", "tar"),
            ("rar", "rar"),
            ("7z", "7z"),
        ] {
            let p = dir.join(format!("bad-fmt-{tag}.toml"));
            fs::write(&p, format!("[bundle]\ndefault_format = \"{raw}\"\n")).unwrap();
            let err = HwboxConfig::load(Some(&p)).expect_err("invalid format must fail");
            assert!(
                err.contains("default_format"),
                "unexpected error for format {raw:?}: {err}"
            );
        }

        // 5. Reject zero, empty, negative, invalid suffixes, under-floor, over-ceiling, overflow, wrong types
        for (tag, toml_val) in [
            ("int-zero", "0"),
            ("int-neg", "-1"),
            ("int-neg-16m", "-16777216"),
            ("int-under-floor", "4095"),
            ("int-over-ceil", "17179869185"),
            ("str-empty", "\"\""),
            ("str-spaces", "\"   \""),
            ("str-zero", "\"0\""),
            ("str-zero-m", "\"0M\""),
            ("str-neg", "\"-16M\""),
            ("str-bad-suffix", "\"16T\""),
            ("str-garbage", "\"16MBx\""),
            ("str-float", "\"1.5M\""),
            ("str-under-floor", "\"3K\""),
            ("str-over-ceil", "\"17GiB\""),
            ("str-overflow-digits", "\"999999999999999999999999999\""),
            ("str-overflow-mul", "\"17179869184G\""),
            ("float", "16.5"),
            ("bool", "true"),
        ] {
            let p = dir.join(format!("bad-size-{tag}.toml"));
            fs::write(
                &p,
                format!("[bundle]\ndefault_max_archive_bytes = {toml_val}\n"),
            )
            .unwrap();
            assert!(
                HwboxConfig::load(Some(&p)).is_err(),
                "expected rejection for default_max_archive_bytes = {toml_val} ({tag})"
            );
        }

        // Direct validate() also rejects invalid programmatic BundleConfig
        let bad_prog_fmt = BundleConfig {
            default_format: "rar".to_string(),
            ..BundleConfig::default()
        };
        assert!(bad_prog_fmt.validate().is_err());

        let bad_prog_zero = BundleConfig {
            default_max_archive_bytes: 0,
            ..BundleConfig::default()
        };
        assert!(bad_prog_zero.validate().is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_config_v091_default_redact_net_and_default_lang_compat_and_validation() {
        let dir = temp_test_dir("bundle-v091");

        // Old [bundle] missing both v0.9.1 fields keeps defaults (false / "zh").
        let legacy_path = dir.join("legacy-090.toml");
        fs::write(
            &legacy_path,
            "[bundle]\ndefault_last = 3\ndefault_format = \"zip\"\ndefault_max_archive_bytes = \"8M\"\n",
        )
        .unwrap();
        let legacy = HwboxConfig::load(Some(&legacy_path)).expect("old config stays valid");
        assert!(!legacy.bundle.default_redact_net);
        assert_eq!(legacy.bundle.default_lang, "zh");
        assert_eq!(legacy.bundle.default_format, "zip");
        assert_eq!(legacy.bundle.default_max_archive_bytes, 8 * 1024 * 1024);

        // Explicit default_redact_net = true and normalized default_lang values.
        for (raw, expected) in [
            ("zh", "zh"),
            ("ZH", "zh"),
            (" zh-cn ", "zh"),
            ("en", "en"),
            ("EN", "en"),
            (" en-US ", "en"),
        ] {
            let p = dir.join(format!("lang-{}.toml", raw.trim().replace(' ', "_")));
            fs::write(
                &p,
                format!("[bundle]\ndefault_redact_net = true\ndefault_lang = \"{raw}\"\n"),
            )
            .unwrap();
            let cfg = HwboxConfig::load(Some(&p)).expect("valid v0.9.1 [bundle]");
            assert!(cfg.bundle.default_redact_net);
            assert_eq!(cfg.bundle.default_lang, expected, "raw={raw:?}");
        }

        // Invalid default_lang values rejected cleanly.
        for (tag, raw) in [("empty", ""), ("spaces", "   "), ("fr", "fr"), ("ja", "ja")] {
            let p = dir.join(format!("bad-lang-{tag}.toml"));
            fs::write(&p, format!("[bundle]\ndefault_lang = \"{raw}\"\n")).unwrap();
            let err = HwboxConfig::load(Some(&p)).expect_err("invalid default_lang must fail");
            assert!(
                err.contains("default_lang"),
                "unexpected error for {raw:?}: {err}"
            );
        }

        let bad_prog_lang = BundleConfig {
            default_lang: "de".to_string(),
            ..BundleConfig::default()
        };
        assert!(bad_prog_lang.validate().is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

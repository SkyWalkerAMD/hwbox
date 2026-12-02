//! Configuration loader for `/etc/hwbox/hwbox.toml` and `providers.d/*.toml`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/hwbox/hwbox.toml";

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
            enable_turbostat: true,
            enable_sensors: true,
        }
    }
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
        toml::from_str::<Self>(&raw)
            .map_err(|e| format!("failed to parse config {}: {e}", path.display()))
    }
}

/// RFC 6901 JSON Pointer mapping for `exec-json` drop-in providers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DropinFieldMap {
    pub pkg_power_w: Option<String>,
    pub dram_power_w: Option<String>,
    pub psu_input_w: Option<String>,
    pub cpu_temp_max_c: Option<String>,
    pub tjmax_c: Option<String>,
    pub dimm_temp_max_c: Option<String>,
    pub vrm_temp_max_c: Option<String>,
    pub core_mhz_avg: Option<String>,
    pub core_mhz_max: Option<String>,
    pub vcore_v: Option<String>,
    pub uncore_mhz: Option<String>,
    pub mem_mts: Option<String>,
    pub cpu_busy_pct: Option<String>,
    pub mem_used_pct: Option<String>,
    pub throttle_text: Option<String>,
    pub prochot_bool: Option<String>,
    pub psu_arrangement_kind: Option<String>,
    pub ppt_limit_w: Option<String>,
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
            timeout_ms: 1500,
            require_root_owned: true,
            ok_pointer: None,
            map: DropinFieldMap::default(),
        }
    }
}

/// Scan `*.toml` drop-in files across `dirs` in lexicographic filename order,
/// letting earlier directories override identical filenames in later directories,
/// filtering to `enabled == true`, and sorting by `(priority, filename)`.
pub fn load_dropin_providers(dirs: &[PathBuf]) -> Vec<DropinProviderConfig> {
    let mut by_filename: BTreeMap<String, PathBuf> = BTreeMap::new();

    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut dir_files: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !file_name.ends_with(".toml") {
                continue;
            }
            dir_files.push((file_name.to_string(), path));
        }
        dir_files.sort_by(|a, b| a.0.cmp(&b.0));
        for (fname, path) in dir_files {
            by_filename.entry(fname).or_insert(path);
        }
    }

    let mut loaded: Vec<(i32, String, DropinProviderConfig)> = Vec::new();
    for (fname, path) in by_filename {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(mut cfg) = toml::from_str::<DropinProviderConfig>(&raw) else {
            continue;
        };
        if cfg.name.trim().is_empty() {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                cfg.name = stem.to_string();
            }
        }
        if cfg.enabled {
            loaded.push((cfg.priority, fname, cfg));
        }
    }

    loaded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    loaded.into_iter().map(|(_, _, cfg)| cfg).collect()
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
        assert_eq!(providers[0].timeout_ms, 1500);
        assert!(providers[0].require_root_owned);

        let _ = fs::remove_dir_all(&dir);
    }
}

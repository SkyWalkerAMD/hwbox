//! Targeted collector allowlist filtering and built-in fast groups (`--collectors`).
//!
//! Provides a strictly validated, deterministic allowlist representation for the 18 canonical
//! v0.8.0 read-only diagnostic collectors so callers can run rapid stress-test triage without
//! incurring slow full-disk SMART polling or heavy rotated log scans.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::api::sanitize_control_chars;
use crate::diagnostics::{CollectorHealth, CollectorHealthStatus};

/// Hard upper bound on the byte length of a raw `--collectors` specification string.
pub const MAX_COLLECTOR_SPEC_BYTES: usize = 1_024;

/// Canonical sorted list of all 18 v0.8.0 read-only diagnostic collectors.
pub const CANONICAL_COLLECTORS: &[&str] = &[
    "acpi_bert",
    "amd_gpu",
    "bmc_sel",
    "boot_history",
    "edac_sysfs",
    "host_disk",
    "host_memory",
    "journald_history",
    "kdump",
    "kernel_taint",
    "mcelog",
    "nvidia_gpu",
    "pcie_aer_sysfs",
    "pstore",
    "rasdaemon_db",
    "storage_smart",
    "syslog_rotated",
    "thermal_sysfs",
];

/// Legacy sorted list of the 17 v0.7.0 diagnostic collectors (excluding `amd_gpu`).
pub const LEGACY_V070_COLLECTORS: &[&str] = &[
    "acpi_bert",
    "bmc_sel",
    "boot_history",
    "edac_sysfs",
    "host_disk",
    "host_memory",
    "journald_history",
    "kdump",
    "kernel_taint",
    "mcelog",
    "nvidia_gpu",
    "pcie_aer_sysfs",
    "pstore",
    "rasdaemon_db",
    "storage_smart",
    "syslog_rotated",
    "thermal_sysfs",
];

const FAST_GROUP_COLLECTORS: &[&str] = &[
    "acpi_bert",
    "amd_gpu",
    "boot_history",
    "edac_sysfs",
    "host_disk",
    "host_memory",
    "kdump",
    "kernel_taint",
    "mcelog",
    "pcie_aer_sysfs",
    "pstore",
    "thermal_sysfs",
];

const STRESS_FAST_GROUP_COLLECTORS: &[&str] = &[
    "amd_gpu",
    "bmc_sel",
    "edac_sysfs",
    "host_disk",
    "host_memory",
    "kernel_taint",
    "nvidia_gpu",
    "pcie_aer_sysfs",
    "thermal_sysfs",
];

const GPU_GROUP_COLLECTORS: &[&str] = &["amd_gpu", "nvidia_gpu"];
const PCIE_GROUP_COLLECTORS: &[&str] = &["pcie_aer_sysfs"];
const EDAC_GROUP_COLLECTORS: &[&str] = &["edac_sysfs", "mcelog", "rasdaemon_db"];
const BMC_SEL_GROUP_COLLECTORS: &[&str] = &["bmc_sel"];
const THERMAL_GROUP_COLLECTORS: &[&str] = &["thermal_sysfs"];
const STORAGE_GROUP_COLLECTORS: &[&str] = &["host_disk", "storage_smart"];
const HOST_GROUP_COLLECTORS: &[&str] = &["host_disk", "host_memory", "kernel_taint"];
const LOGS_GROUP_COLLECTORS: &[&str] = &[
    "boot_history",
    "journald_history",
    "kdump",
    "pstore",
    "syslog_rotated",
];
const HARDWARE_GROUP_COLLECTORS: &[&str] = &[
    "acpi_bert",
    "amd_gpu",
    "bmc_sel",
    "edac_sysfs",
    "mcelog",
    "nvidia_gpu",
    "pcie_aer_sysfs",
    "rasdaemon_db",
    "thermal_sysfs",
];

/// Built-in named collector groups accepted alongside individual canonical collector names
/// in comma-separated `--collectors` specifications.
pub const BUILTIN_COLLECTOR_GROUPS: &[(&str, &[&str])] = &[
    ("all", CANONICAL_COLLECTORS),
    ("fast", FAST_GROUP_COLLECTORS),
    ("stress_fast", STRESS_FAST_GROUP_COLLECTORS),
    ("quick", STRESS_FAST_GROUP_COLLECTORS),
    ("gpu", GPU_GROUP_COLLECTORS),
    ("pcie", PCIE_GROUP_COLLECTORS),
    ("edac", EDAC_GROUP_COLLECTORS),
    ("sel", BMC_SEL_GROUP_COLLECTORS),
    ("bmc", BMC_SEL_GROUP_COLLECTORS),
    ("thermal", THERMAL_GROUP_COLLECTORS),
    ("storage", STORAGE_GROUP_COLLECTORS),
    ("host", HOST_GROUP_COLLECTORS),
    ("logs", LOGS_GROUP_COLLECTORS),
    ("hardware", HARDWARE_GROUP_COLLECTORS),
];

/// Returns `true` if `name` is one of the 18 canonical v0.8.0 collector names.
pub fn is_canonical_collector(name: &str) -> bool {
    CANONICAL_COLLECTORS.binary_search(&name).is_ok()
}

/// Look up a built-in collector group by alias name and return its sorted canonical members.
pub fn lookup_collector_group(name: &str) -> Option<&'static [&'static str]> {
    BUILTIN_COLLECTOR_GROUPS
        .iter()
        .find(|&&(group, _)| group == name)
        .map(|&(_, members)| members)
}

/// Format a concise, actionable hint listing all valid built-in groups and canonical collectors.
pub fn format_valid_collectors_hint() -> String {
    let groups = BUILTIN_COLLECTOR_GROUPS
        .iter()
        .map(|&(name, _)| name)
        .collect::<Vec<_>>()
        .join(", ");
    let collectors = CANONICAL_COLLECTORS.join(", ");
    format!("valid groups: [{groups}]; valid collectors: [{collectors}]")
}

/// Construct the non-degraded [`CollectorHealth`] record emitted for a collector skipped
/// by an active `--collectors` allowlist.
pub fn skipped_collector_health(collector: &str) -> CollectorHealth {
    let clean = sanitize_control_chars(collector);
    CollectorHealth::new(
        CollectorHealthStatus::Disabled,
        format!("skipped: {clean} not in --collectors filter"),
    )
}

/// Targeted collector allowlist parsed from `--collectors`.
///
/// Default / unfiltered mode (`selected == None`) runs all collectors and keeps
/// `requested_collectors()` and `skipped_collectors()` empty so v0.7.0-compatible JSON
/// responses omit filter metadata when no `--collectors` flag was specified.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selected: Option<BTreeSet<String>>,
}

impl CollectorFilter {
    /// Construct an unfiltered `CollectorFilter` allowing all collectors (default mode).
    pub fn unfiltered() -> Self {
        Self { selected: None }
    }

    /// Parse a comma-separated `--collectors` specification containing canonical collector
    /// names and/or built-in group aliases.
    pub fn parse(spec: &str) -> Result<Self, String> {
        if spec.len() > MAX_COLLECTOR_SPEC_BYTES {
            return Err(format!(
                "--collectors specification exceeds maximum length of {MAX_COLLECTOR_SPEC_BYTES} bytes (got {} bytes)",
                spec.len()
            ));
        }

        if spec.chars().any(char::is_control) {
            return Err(
                "--collectors specification contains disallowed control characters".to_string(),
            );
        }

        if spec.trim_ascii().is_empty() {
            return Err(format!(
                "--collectors specification must not be empty; {}",
                format_valid_collectors_hint()
            ));
        }

        let mut selected = BTreeSet::new();
        for segment in spec.split(',') {
            let token = segment.trim_ascii();
            if token.is_empty() {
                return Err(format!(
                    "--collectors contains an empty entry in '{spec}'; {}",
                    format_valid_collectors_hint()
                ));
            }

            if let Some(members) = lookup_collector_group(token) {
                for &member in members {
                    selected.insert(member.to_string());
                }
            } else if is_canonical_collector(token) {
                selected.insert(token.to_string());
            } else {
                return Err(format!(
                    "unknown collector or group '{token}' in --collectors; {}",
                    format_valid_collectors_hint()
                ));
            }
        }

        Ok(Self {
            selected: Some(selected),
        })
    }

    /// Returns `true` when an explicit `--collectors` filter is active.
    pub fn is_filtered(&self) -> bool {
        self.selected.is_some()
    }

    /// Returns `true` when `collector` is permitted to execute under this filter.
    pub fn allows(&self, collector: &str) -> bool {
        match &self.selected {
            None => true,
            Some(set) => set.contains(collector),
        }
    }

    /// Returns the sorted canonical list of selected collectors.
    ///
    /// Empty when `!is_filtered()` so schema fields annotated with
    /// `#[serde(skip_serializing_if = "Vec::is_empty")]` stay omitted in default mode.
    pub fn requested_collectors(&self) -> Vec<String> {
        match &self.selected {
            None => Vec::new(),
            Some(set) => set.iter().cloned().collect(),
        }
    }

    /// Returns the sorted canonical list of collectors excluded by this filter.
    ///
    /// Empty when `!is_filtered()` or when all 18 canonical collectors are selected.
    pub fn skipped_collectors(&self) -> Vec<String> {
        match &self.selected {
            None => Vec::new(),
            Some(set) => CANONICAL_COLLECTORS
                .iter()
                .filter(|&&name| !set.contains(name))
                .map(|&name| name.to_string())
                .collect(),
        }
    }

    /// Convenience alias for [`skipped_collector_health`].
    pub fn skipped_collector_health(collector: &str) -> CollectorHealth {
        skipped_collector_health(collector)
    }
}

impl FromStr for CollectorFilter {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for CollectorFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.selected {
            None => f.write_str("all"),
            Some(set) => {
                for (idx, name) in set.iter().enumerate() {
                    if idx > 0 {
                        f.write_str(",")?;
                    }
                    f.write_str(name)?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn canonical_and_legacy_collector_lists_are_strictly_sorted_and_consistent() {
        assert_eq!(CANONICAL_COLLECTORS.len(), 18);
        assert_eq!(LEGACY_V070_COLLECTORS.len(), 17);

        for pair in CANONICAL_COLLECTORS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "CANONICAL_COLLECTORS must be strictly sorted and unique: '{}' vs '{}'",
                pair[0],
                pair[1]
            );
        }
        for pair in LEGACY_V070_COLLECTORS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "LEGACY_V070_COLLECTORS must be strictly sorted and unique: '{}' vs '{}'",
                pair[0],
                pair[1]
            );
        }

        for &name in CANONICAL_COLLECTORS {
            assert!(is_canonical_collector(name));
            assert!(!name.is_empty());
            assert!(name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
        }

        let canonical_set: HashSet<&str> = CANONICAL_COLLECTORS.iter().copied().collect();
        let legacy_set: HashSet<&str> = LEGACY_V070_COLLECTORS.iter().copied().collect();
        assert_eq!(canonical_set.len(), 18);
        assert_eq!(legacy_set.len(), 17);
        assert!(!legacy_set.contains("amd_gpu"));
        let diff: Vec<&str> = canonical_set.difference(&legacy_set).copied().collect();
        assert_eq!(diff, vec!["amd_gpu"]);
    }

    #[test]
    fn builtin_groups_are_unique_disjoint_and_expand_only_to_canonical_collectors() {
        let mut seen_groups = HashSet::new();
        for &(group, members) in BUILTIN_COLLECTOR_GROUPS {
            assert!(
                seen_groups.insert(group),
                "duplicate built-in group '{group}'"
            );
            assert!(
                !is_canonical_collector(group),
                "group name '{group}' must not collide with a canonical collector"
            );
            assert!(
                !members.is_empty(),
                "group '{group}' must contain at least one collector"
            );
            for pair in members.windows(2) {
                assert!(
                    pair[0] < pair[1],
                    "group '{group}' members must be strictly sorted and unique: '{}' vs '{}'",
                    pair[0],
                    pair[1]
                );
            }
            for &member in members {
                assert!(
                    is_canonical_collector(member),
                    "group '{group}' references non-canonical collector '{member}'"
                );
            }

            let parsed = CollectorFilter::parse(group)
                .unwrap_or_else(|e| panic!("group '{group}' failed to parse: {e}"));
            let expected: Vec<String> = members.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(parsed.requested_collectors(), expected);
            assert_eq!(
                parsed.requested_collectors().len() + parsed.skipped_collectors().len(),
                CANONICAL_COLLECTORS.len()
            );
        }

        assert_eq!(BUILTIN_COLLECTOR_GROUPS.len(), 14);

        // Verify `fast` skips slow collectors explicitly.
        let fast = CollectorFilter::parse("fast").expect("parse fast");
        assert_eq!(
            fast.requested_collectors(),
            vec![
                "acpi_bert",
                "amd_gpu",
                "boot_history",
                "edac_sysfs",
                "host_disk",
                "host_memory",
                "kdump",
                "kernel_taint",
                "mcelog",
                "pcie_aer_sysfs",
                "pstore",
                "thermal_sysfs",
            ]
        );
        assert_eq!(
            fast.skipped_collectors(),
            vec![
                "bmc_sel",
                "journald_history",
                "nvidia_gpu",
                "rasdaemon_db",
                "storage_smart",
                "syslog_rotated",
            ]
        );

        // Verify `stress_fast` and its `quick` alias match identically.
        let stress_fast = CollectorFilter::parse("stress_fast").expect("parse stress_fast");
        let quick = CollectorFilter::parse("quick").expect("parse quick");
        assert_eq!(stress_fast, quick);
        assert_eq!(
            stress_fast.requested_collectors(),
            vec![
                "amd_gpu",
                "bmc_sel",
                "edac_sysfs",
                "host_disk",
                "host_memory",
                "kernel_taint",
                "nvidia_gpu",
                "pcie_aer_sysfs",
                "thermal_sysfs",
            ]
        );
        assert!(!stress_fast.allows("storage_smart"));
        assert!(!stress_fast.allows("journald_history"));
        assert!(!stress_fast.allows("syslog_rotated"));

        // Verify `sel` and `bmc` aliases match identically.
        assert_eq!(
            CollectorFilter::parse("sel").expect("parse sel"),
            CollectorFilter::parse("bmc").expect("parse bmc")
        );

        // Verify remaining domain groups expand to their exact canonical subsets.
        assert_eq!(
            CollectorFilter::parse("gpu")
                .expect("parse gpu")
                .requested_collectors(),
            vec!["amd_gpu", "nvidia_gpu"]
        );
        assert_eq!(
            CollectorFilter::parse("pcie")
                .expect("parse pcie")
                .requested_collectors(),
            vec!["pcie_aer_sysfs"]
        );
        assert_eq!(
            CollectorFilter::parse("edac")
                .expect("parse edac")
                .requested_collectors(),
            vec!["edac_sysfs", "mcelog", "rasdaemon_db"]
        );
        assert_eq!(
            CollectorFilter::parse("sel")
                .expect("parse sel")
                .requested_collectors(),
            vec!["bmc_sel"]
        );
        assert_eq!(
            CollectorFilter::parse("thermal")
                .expect("parse thermal")
                .requested_collectors(),
            vec!["thermal_sysfs"]
        );
        assert_eq!(
            CollectorFilter::parse("storage")
                .expect("parse storage")
                .requested_collectors(),
            vec!["host_disk", "storage_smart"]
        );
        assert_eq!(
            CollectorFilter::parse("host")
                .expect("parse host")
                .requested_collectors(),
            vec!["host_disk", "host_memory", "kernel_taint"]
        );
        assert_eq!(
            CollectorFilter::parse("logs")
                .expect("parse logs")
                .requested_collectors(),
            vec![
                "boot_history",
                "journald_history",
                "kdump",
                "pstore",
                "syslog_rotated",
            ]
        );
        assert_eq!(
            CollectorFilter::parse("hardware")
                .expect("parse hardware")
                .requested_collectors(),
            vec![
                "acpi_bert",
                "amd_gpu",
                "bmc_sel",
                "edac_sysfs",
                "mcelog",
                "nvidia_gpu",
                "pcie_aer_sysfs",
                "rasdaemon_db",
                "thermal_sysfs",
            ]
        );

        // Verify `all` explicitly selects all 18 collectors and skips none.
        let all = CollectorFilter::parse("all").expect("parse all");
        assert!(all.is_filtered());
        assert_eq!(all.requested_collectors().len(), 18);
        assert!(all.skipped_collectors().is_empty());
        for &collector in CANONICAL_COLLECTORS {
            assert!(all.allows(collector));
        }
    }

    #[test]
    fn targeted_stress_triage_combo_skips_storage_smart() {
        let filter = CollectorFilter::parse("gpu,pcie,edac,sel,thermal")
            .expect("parse gpu,pcie,edac,sel,thermal");
        assert!(filter.is_filtered());

        let expected_selected = vec![
            "amd_gpu",
            "bmc_sel",
            "edac_sysfs",
            "mcelog",
            "nvidia_gpu",
            "pcie_aer_sysfs",
            "rasdaemon_db",
            "thermal_sysfs",
        ];
        assert_eq!(filter.requested_collectors(), expected_selected);

        let expected_skipped = vec![
            "acpi_bert",
            "boot_history",
            "host_disk",
            "host_memory",
            "journald_history",
            "kdump",
            "kernel_taint",
            "pstore",
            "storage_smart",
            "syslog_rotated",
        ];
        assert_eq!(filter.skipped_collectors(), expected_skipped);
        assert_eq!(expected_selected.len() + expected_skipped.len(), 18);

        for name in &expected_selected {
            assert!(filter.allows(name), "expected '{name}' to be allowed");
        }
        for name in &expected_skipped {
            assert!(!filter.allows(name), "expected '{name}' to be skipped");
        }
        assert!(!filter.allows("storage_smart"));
    }

    #[test]
    fn unfiltered_default_mode_allows_all_and_omits_filter_lists() {
        let filter = CollectorFilter::default();
        assert_eq!(filter, CollectorFilter::unfiltered());
        assert!(!filter.is_filtered());
        assert!(filter.requested_collectors().is_empty());
        assert!(filter.skipped_collectors().is_empty());
        assert_eq!(filter.to_string(), "all");

        for &collector in CANONICAL_COLLECTORS {
            assert!(filter.allows(collector));
        }
    }

    #[test]
    fn individual_collectors_whitespace_trim_and_deduplication() {
        for &collector in CANONICAL_COLLECTORS {
            let filter = CollectorFilter::parse(collector).expect("parse canonical collector");
            assert!(filter.is_filtered());
            assert_eq!(filter.requested_collectors(), vec![collector]);
            assert_eq!(filter.skipped_collectors().len(), 17);
            assert!(filter.allows(collector));
        }

        let dup = CollectorFilter::parse("gpu,nvidia_gpu,gpu").expect("parse duplicates");
        let gpu = CollectorFilter::parse("gpu").expect("parse gpu");
        assert_eq!(dup, gpu);
        assert_eq!(dup.requested_collectors(), vec!["amd_gpu", "nvidia_gpu"]);

        let spaced = CollectorFilter::parse("  gpu , pcie , thermal_sysfs  ")
            .expect("parse ASCII-padded tokens");
        assert_eq!(
            spaced.requested_collectors(),
            vec!["amd_gpu", "nvidia_gpu", "pcie_aer_sysfs", "thermal_sysfs"]
        );

        let via_from_str: CollectorFilter = "amd_gpu,pcie_aer_sysfs".parse().expect("FromStr");
        assert_eq!(via_from_str.to_string(), "amd_gpu,pcie_aer_sysfs");
        let reparsed = CollectorFilter::parse(&via_from_str.to_string()).expect("reparse Display");
        assert_eq!(reparsed, via_from_str);
    }

    #[test]
    fn parse_rejects_unknown_empty_malformed_control_and_oversized_specs() {
        // Unknown tokens must name the offending token and include valid hints.
        for (spec, bad_token) in [
            ("foo", "foo"),
            ("gpu,unknown_x", "unknown_x"),
            ("GPU", "GPU"),
            ("amd-gpu", "amd-gpu"),
            ("gpu,storage_smart_v2", "storage_smart_v2"),
        ] {
            let err = CollectorFilter::parse(spec).expect_err("expected unknown token error");
            assert!(
                err.contains(bad_token),
                "error for '{spec}' must name offending token '{bad_token}': {err}"
            );
            assert!(
                err.contains("valid groups:") && err.contains("valid collectors:"),
                "error for '{spec}' must include valid groups and collectors hint: {err}"
            );
        }

        // Empty specs and empty comma-separated entries must be rejected.
        for bad in [
            "",
            "   ",
            ",",
            ",,",
            ",gpu",
            "gpu,",
            "gpu,,edac",
            "gpu,   ,edac",
            "gpu, ",
            " ,gpu",
        ] {
            let err = CollectorFilter::parse(bad).unwrap_err();
            assert!(
                err.contains("empty")
                    && err.contains("valid groups:")
                    && err.contains("valid collectors:"),
                "error for '{bad:?}' must clearly report empty entry and valid hints: {err}"
            );
        }

        // Control characters (including CR, LF, TAB, NUL, ESC, DEL, C1) must be rejected.
        for bad in [
            "gpu\nedac",
            "gpu\redac",
            "gpu\x00",
            "gpu\x1b[31m",
            "gpu\tedac",
            "gpu\x7f",
            "gpu\u{0085}",
        ] {
            let err = CollectorFilter::parse(bad).expect_err("expected control char rejection");
            assert!(
                err.contains("control characters"),
                "error for '{bad:?}' must mention control characters: {err}"
            );
        }

        // Length cap (> 1024 bytes rejected; exact 1024-byte valid spec accepted).
        let oversized = "a".repeat(MAX_COLLECTOR_SPEC_BYTES + 1);
        let err = CollectorFilter::parse(&oversized).expect_err("expected oversized rejection");
        assert!(err.contains("1024"));

        let mut at_limit = String::from("gpu");
        while at_limit.len() + 4 <= MAX_COLLECTOR_SPEC_BYTES {
            at_limit.push_str(",gpu");
        }
        while at_limit.len() < MAX_COLLECTOR_SPEC_BYTES {
            at_limit.push(' ');
        }
        assert_eq!(at_limit.len(), MAX_COLLECTOR_SPEC_BYTES);
        let parsed_limit = CollectorFilter::parse(&at_limit).expect("1024-byte valid spec");
        assert_eq!(
            parsed_limit.requested_collectors(),
            vec!["amd_gpu", "nvidia_gpu"]
        );
    }

    #[test]
    fn skipped_collector_health_is_disabled_and_not_degraded() {
        let health = skipped_collector_health("storage_smart");
        assert_eq!(health.status, CollectorHealthStatus::Disabled);
        assert!(!health.status.is_degraded());
        assert_eq!(health.duration_ms, 0);
        assert_eq!(health.records_found, 0);
        assert_eq!(
            health.detail,
            "skipped: storage_smart not in --collectors filter"
        );
        assert_eq!(
            CollectorFilter::skipped_collector_health("storage_smart"),
            health
        );

        let sanitized = skipped_collector_health("bad\nname\x00");
        assert!(!sanitized.detail.contains('\n'));
        assert!(!sanitized.detail.contains('\0'));
    }

    #[test]
    fn format_valid_collectors_hint_contains_all_groups_and_collectors() {
        let hint = format_valid_collectors_hint();
        for &(group, _) in BUILTIN_COLLECTOR_GROUPS {
            assert!(hint.contains(group), "hint missing group '{group}'");
        }
        for &collector in CANONICAL_COLLECTORS {
            assert!(
                hint.contains(collector),
                "hint missing canonical collector '{collector}'"
            );
        }
    }

    #[test]
    fn collector_filter_serde_json_roundtrip() {
        let unfiltered = CollectorFilter::default();
        let unfiltered_json = serde_json::to_string(&unfiltered).expect("serialize unfiltered");
        assert_eq!(unfiltered_json, "{}");
        let unfiltered_back: CollectorFilter =
            serde_json::from_str(&unfiltered_json).expect("deserialize unfiltered");
        assert_eq!(unfiltered_back, unfiltered);
        assert!(!unfiltered_back.is_filtered());

        let filtered = CollectorFilter::parse("gpu,pcie").expect("parse gpu,pcie");
        let filtered_json = serde_json::to_string(&filtered).expect("serialize filtered");
        assert_eq!(
            filtered_json,
            r#"{"selected":["amd_gpu","nvidia_gpu","pcie_aer_sysfs"]}"#
        );
        let filtered_back: CollectorFilter =
            serde_json::from_str(&filtered_json).expect("deserialize filtered");
        assert_eq!(filtered_back, filtered);
        assert!(filtered_back.is_filtered());
        assert_eq!(
            filtered_back.requested_collectors(),
            vec!["amd_gpu", "nvidia_gpu", "pcie_aer_sysfs"]
        );
    }
}

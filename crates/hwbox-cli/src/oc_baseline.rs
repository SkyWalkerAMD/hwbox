//! Cross-boot `provider_oc_baseline.json` sidecar store (<= 16 KiB, max 4 boots, atomic `0644`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use hwbox_os::fs_atomic::write_file_atomic_mode;
use hwbox_os::read_regular_file_bounded;
use hwbox_proto::report::ProviderOcMetadata;
use serde::{Deserialize, Serialize};

pub const PROVIDER_OC_BASELINE_FILENAME: &str = "provider_oc_baseline.json";
pub const MAX_OC_BASELINE_BYTES: usize = 16 * 1024;
pub const MAX_OC_BASELINE_BOOTS: usize = 4;

const BASELINE_SCHEMA_VERSION: u32 = 1;

fn default_schema_version() -> u32 {
    BASELINE_SCHEMA_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProviderOcBaselineFile {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    boots: BTreeMap<String, ProviderOcMetadata>,
    #[serde(default)]
    order: Vec<String>,
}

impl Default for ProviderOcBaselineFile {
    fn default() -> Self {
        Self {
            schema_version: BASELINE_SCHEMA_VERSION,
            boots: BTreeMap::new(),
            order: Vec::new(),
        }
    }
}

fn boot_key(boot_id_hash: u64) -> String {
    format!("{boot_id_hash:016x}")
}

fn is_valid_boot_key(key: &str) -> bool {
    key.len() == 16 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

fn load_baseline_file(path: &Path) -> Option<ProviderOcBaselineFile> {
    let buf = read_regular_file_bounded(path, MAX_OC_BASELINE_BYTES)?;
    let mut parsed: ProviderOcBaselineFile = serde_json::from_slice(&buf).ok()?;
    parsed
        .boots
        .retain(|k, v| is_valid_boot_key(k) && v.has_oc_fields());
    parsed.order.retain(|k| parsed.boots.contains_key(k));
    for k in parsed.boots.keys() {
        if !parsed.order.iter().any(|existing| existing == k) {
            parsed.order.push(k.clone());
        }
    }
    parsed.schema_version = BASELINE_SCHEMA_VERSION;
    Some(parsed)
}

fn select_eviction_victim(file: &ProviderOcBaselineFile, protected_key: &str) -> Option<String> {
    file.boots
        .iter()
        .filter(|(k, _)| k.as_str() != protected_key)
        .min_by(|(ka, ma), (kb, mb)| {
            let wall_a = ma.observed_wall_s.unwrap_or(i64::MIN);
            let wall_b = mb.observed_wall_s.unwrap_or(i64::MIN);
            let rank_a = file.order.iter().position(|x| x == *ka).unwrap_or(0);
            let rank_b = file.order.iter().position(|x| x == *kb).unwrap_or(0);
            wall_a
                .cmp(&wall_b)
                .then_with(|| rank_a.cmp(&rank_b))
                .then_with(|| ka.cmp(kb))
        })
        .map(|(k, _)| k.clone())
}

fn serialize_bounded(file: &ProviderOcBaselineFile) -> Result<Vec<u8>, String> {
    let mut pretty = serde_json::to_vec_pretty(file)
        .map_err(|e| format!("failed to serialize provider_oc_baseline.json: {e}"))?;
    pretty.push(b'\n');
    if pretty.len() <= MAX_OC_BASELINE_BYTES {
        return Ok(pretty);
    }

    let mut compact = serde_json::to_vec(file)
        .map_err(|e| format!("failed to serialize compact provider_oc_baseline.json: {e}"))?;
    compact.push(b'\n');
    Ok(compact)
}

/// Record or update per-boot [`ProviderOcMetadata`] in `<state_dir>/provider_oc_baseline.json`.
///
/// Retains at most [`MAX_OC_BASELINE_BOOTS`] (4) boots and strictly enforces [`MAX_OC_BASELINE_BYTES`]
/// (16 KiB), rejecting symlink or non-regular targets and writing atomically (`0644` on Unix).
pub fn record_boot_oc_metadata(
    state_dir: &Path,
    boot_id_hash: u64,
    meta: &ProviderOcMetadata,
) -> Result<(), String> {
    if !meta.has_oc_fields() {
        return Ok(());
    }

    let path = state_dir.join(PROVIDER_OC_BASELINE_FILENAME);
    if let Ok(existing_meta) = fs::symlink_metadata(&path) {
        if existing_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write {}: target is a symlink",
                path.display()
            ));
        }
        if !existing_meta.file_type().is_file() {
            return Err(format!(
                "refusing to write {}: target is not a regular file",
                path.display()
            ));
        }
    }

    let mut file = load_baseline_file(&path).unwrap_or_default();
    let key = boot_key(boot_id_hash);
    file.boots.insert(key.clone(), meta.clone());
    file.order.retain(|existing| existing != &key);
    file.order.push(key.clone());

    while file.boots.len() > MAX_OC_BASELINE_BOOTS {
        let Some(victim) = select_eviction_victim(&file, &key) else {
            break;
        };
        file.boots.remove(&victim);
        file.order.retain(|existing| existing != &victim);
    }

    let mut bytes = serialize_bounded(&file)?;
    while bytes.len() > MAX_OC_BASELINE_BYTES && file.boots.len() > 1 {
        let Some(victim) = select_eviction_victim(&file, &key) else {
            break;
        };
        file.boots.remove(&victim);
        file.order.retain(|existing| existing != &victim);
        bytes = serialize_bounded(&file)?;
    }
    if bytes.len() > MAX_OC_BASELINE_BYTES {
        return Err(format!(
            "provider_oc_baseline.json payload ({} bytes) exceeds {} byte limit",
            bytes.len(),
            MAX_OC_BASELINE_BYTES
        ));
    }

    write_file_atomic_mode(&path, &bytes, Some(0o644))
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;

    Ok(())
}

/// Look up cached [`ProviderOcMetadata`] for `boot_id_hash` from `<state_dir>/provider_oc_baseline.json`.
///
/// Rejects symlinks, non-regular files, and files exceeding [`MAX_OC_BASELINE_BYTES`] (16 KiB).
pub fn lookup_boot_oc_metadata(state_dir: &Path, boot_id_hash: u64) -> Option<ProviderOcMetadata> {
    let path = state_dir.join(PROVIDER_OC_BASELINE_FILENAME);
    let file = load_baseline_file(&path)?;
    let key = boot_key(boot_id_hash);
    file.boots.get(&key).filter(|m| m.has_oc_fields()).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static OC_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_state_dir(tag: &str) -> PathBuf {
        let id = OC_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hwbox-oc-baseline-test-{}-{tag}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn sample_meta(co: &str, wall_s: i64) -> ProviderOcMetadata {
        ProviderOcMetadata {
            oc_active: Some(true),
            vcore_offset_mv: Some(-25),
            co_profile: Some(co.to_string()),
            bclk_mhz: Some(100.0),
            fclk_mhz: Some(2100),
            ppt_limit_w: Some(420.0),
            provider_name: Some("sim-probe".to_string()),
            observed_wall_s: Some(wall_s),
        }
    }

    #[test]
    fn roundtrip_and_noop_when_no_oc_fields() {
        let dir = temp_state_dir("roundtrip");
        let empty = ProviderOcMetadata {
            provider_name: Some("sim-probe".to_string()),
            observed_wall_s: Some(1_700_000_000),
            ..ProviderOcMetadata::default()
        };
        record_boot_oc_metadata(&dir, 0x1111_2222_3333_4444, &empty).expect("empty is noop");
        assert!(!dir.join(PROVIDER_OC_BASELINE_FILENAME).exists());
        assert_eq!(lookup_boot_oc_metadata(&dir, 0x1111_2222_3333_4444), None);

        let meta = sample_meta("all-core -25", 1_700_000_100);
        record_boot_oc_metadata(&dir, 0x1111_2222_3333_4444, &meta).expect("record");
        assert_eq!(
            lookup_boot_oc_metadata(&dir, 0x1111_2222_3333_4444).as_ref(),
            Some(&meta)
        );
        assert_eq!(lookup_boot_oc_metadata(&dir, 0x9999_9999_9999_9999), None);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(dir.join(PROVIDER_OC_BASELINE_FILENAME))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retains_at_most_four_boots_and_evicts_oldest() {
        let dir = temp_state_dir("lru-4");
        for i in 1u64..=6 {
            let meta = sample_meta(&format!("boot-{i}"), 1_700_000_000 + (i as i64) * 10);
            record_boot_oc_metadata(&dir, i, &meta).expect("record boot");
        }

        // Boots 1 and 2 evicted; boots 3..=6 retained
        assert_eq!(lookup_boot_oc_metadata(&dir, 1), None);
        assert_eq!(lookup_boot_oc_metadata(&dir, 2), None);
        for i in 3u64..=6 {
            let got = lookup_boot_oc_metadata(&dir, i).expect("retained boot");
            assert_eq!(
                got.co_profile.as_deref(),
                Some(format!("boot-{i}").as_str())
            );
        }

        // Tie-break by LRU order when observed_wall_s is equal
        let dir2 = temp_state_dir("lru-tie");
        for i in 1u64..=5 {
            let meta = sample_meta(&format!("tie-{i}"), 1_700_000_500);
            record_boot_oc_metadata(&dir2, i, &meta).expect("record tie boot");
        }
        assert_eq!(lookup_boot_oc_metadata(&dir2, 1), None);
        for i in 2u64..=5 {
            assert!(lookup_boot_oc_metadata(&dir2, i).is_some());
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn rejects_corrupt_oversized_non_regular_and_symlink_targets() {
        let dir = temp_state_dir("guard");
        let path = dir.join(PROVIDER_OC_BASELINE_FILENAME);

        // Corrupt JSON -> lookup returns None; record recovers cleanly
        fs::write(&path, b"{not valid json").expect("write corrupt");
        assert_eq!(lookup_boot_oc_metadata(&dir, 0xABCD), None);
        let meta = sample_meta("recovered", 1_700_000_200);
        record_boot_oc_metadata(&dir, 0xABCD, &meta).expect("recover from corrupt");
        assert_eq!(lookup_boot_oc_metadata(&dir, 0xABCD).as_ref(), Some(&meta));

        // Oversized (> 16 KiB) -> lookup returns None; record starts fresh and shrinks <= 16 KiB
        fs::write(&path, vec![b' '; MAX_OC_BASELINE_BYTES + 128]).expect("write oversized");
        assert_eq!(lookup_boot_oc_metadata(&dir, 0xABCD), None);
        record_boot_oc_metadata(&dir, 0xBCDE, &meta).expect("recover from oversized");
        let len = fs::metadata(&path).expect("stat").len() as usize;
        assert!(len <= MAX_OC_BASELINE_BYTES);
        assert_eq!(lookup_boot_oc_metadata(&dir, 0xBCDE).as_ref(), Some(&meta));

        // Directory at target path -> rejected on both lookup and write
        fs::remove_file(&path).expect("rm");
        fs::create_dir_all(&path).expect("mkdir target");
        assert_eq!(lookup_boot_oc_metadata(&dir, 0xBCDE), None);
        assert!(record_boot_oc_metadata(&dir, 0xBCDE, &meta).is_err());
        fs::remove_dir_all(&path).expect("rmdir target");

        #[cfg(unix)]
        {
            let outside = dir.join("outside.json");
            fs::write(&outside, b"{}").expect("write outside");
            std::os::unix::fs::symlink(&outside, &path).expect("symlink");
            assert_eq!(lookup_boot_oc_metadata(&dir, 0xBCDE), None);
            assert!(record_boot_oc_metadata(&dir, 0xBCDE, &meta).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

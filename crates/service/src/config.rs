//! Persistent configuration loader/saver for `openwincache-svc` production mode.

use anyhow::{Context, Result};
use openwincache_protocol::{EnginePolicy, SetupConfig, WorkloadProfile};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

/// Hard cap for `config.json` reads: anything larger is rejected instead of parsed.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Serializes concurrent `save_config` calls (multiple IPC worker threads) so they never
/// share or clobber a temp file.
static SAVE_LOCK: Mutex<()> = Mutex::new(());
/// Disambiguates temp file names within one process.
static TMP_COUNTER: AtomicU32 = AtomicU32::new(0);

/// Default persistent config location (`%ProgramData%\OpenWinCache\config.json`).
pub fn default_config_path() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("OpenWinCache").join("config.json")
}

/// Loads `SetupConfig` from `path`, returning `Ok(None)` if it does not exist yet.
/// Files larger than `MAX_CONFIG_BYTES` are rejected before parsing.
pub fn load_config(path: &Path) -> Result<Option<SetupConfig>> {
    let raw = match std::fs::metadata(path) {
        Ok(m) if m.len() > MAX_CONFIG_BYTES => {
            return Err(anyhow::anyhow!(
                "config {} is {} bytes, exceeding the {MAX_CONFIG_BYTES} byte limit",
                path.display(),
                m.len()
            ));
        }
        Ok(_) => {
            use std::io::Read;
            let f = std::fs::File::open(path)
                .with_context(|| format!("failed to open config {}", path.display()))?;
            let mut s = String::new();
            f.take(MAX_CONFIG_BYTES + 1)
                .read_to_string(&mut s)
                .with_context(|| format!("failed to read config {}", path.display()))?;
            if s.len() as u64 > MAX_CONFIG_BYTES {
                return Err(anyhow::anyhow!("config {} exceeds the {MAX_CONFIG_BYTES} byte limit", path.display()));
            }
            s
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("failed to read config {}", path.display()))
        }
    };
    let val: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse config {}", path.display()))?;
    let has_defer_field = val
        .get("policy")
        .and_then(|p| p.get("defer_write_secs"))
        .is_some();
    let mut cfg: SetupConfig = serde_json::from_value(val)
        .with_context(|| format!("failed to parse config {}", path.display()))?;
    // Preserve non-Custom profile identity when upgrading a pre-defer-write config.json.
    if !has_defer_field && cfg.profile != WorkloadProfile::Custom {
        cfg.policy.defer_write_secs =
            EnginePolicy::for_profile(cfg.profile).defer_write_secs;
    }
    Ok(Some(cfg))
}

/// Atomically writes `SetupConfig` to `path` via a unique sibling temp file + rename.
/// Skips disk I/O if the existing file already matches the serialized config byte-for-byte.
/// Concurrent callers are serialized by `SAVE_LOCK`; the temp name is unique (pid + counter +
/// random) and created with `create_new`, so it can never follow a planted symlink, and the
/// rename replaces the destination atomically (no remove/rename window).
pub fn save_config(path: &Path, cfg: &SetupConfig) -> Result<()> {
    let json = serde_json::to_string_pretty(cfg)?;
    if let Ok(existing) = std::fs::read_to_string(path) {
        if existing == json {
            return Ok(());
        }
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create config dir {}", parent.display()))?;
    }
    let _guard = SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "config.json".into());
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        path.with_file_name(format!("{name}.{}.{}.{:08x}.tmp", std::process::id(), n, rand::random::<u32>()))
    };
    let res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("failed to create temp config {}", tmp.display()))?;
        f.write_all(json.as_bytes())
            .with_context(|| format!("failed to write temp config {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("failed to flush temp config {}", tmp.display()))?;
        // On Windows rename replaces an existing destination atomically.
        std::fs::rename(&tmp, path)
            .with_context(|| format!("failed to commit config {}", path.display()))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Deletes the persistent config file if it exists.
pub fn delete_config(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("failed to delete config {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwincache_protocol::{CacheBackendKind, CacheMode, WorkloadProfile};

    #[test]
    fn config_save_load_delete_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("config.json");
        assert!(load_config(&path).unwrap().is_none());

        let cfg = SetupConfig {
            cache_backend: CacheBackendKind::CacheFile { path: r"E:\OpenWinCache\cache.owc".into() },
            target_hdd_disk: 2,
            target_hdd_label: "D: Games".into(),
            cache_size_gb: 32,
            cache_mode: CacheMode::WriteBack,
            profile: WorkloadProfile::GamingAndApps,
            ..Default::default()
        };
        save_config(&path, &cfg).unwrap();
        let loaded = load_config(&path).unwrap().expect("config should exist");
        assert_eq!(loaded, cfg);

        delete_config(&path).unwrap();
        assert!(load_config(&path).unwrap().is_none());
        // Deleting a second time is a no-op
        delete_config(&path).unwrap();
    }

    #[test]
    fn legacy_config_without_defer_write_inherits_profile_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");

        for (profile, expected_defer) in [
            (WorkloadProfile::Balanced, 10),
            (WorkloadProfile::GamingAndApps, 30),
            (WorkloadProfile::MediaAndVideo, 0),
        ] {
            let cfg = SetupConfig {
                profile,
                policy: EnginePolicy::for_profile(profile),
                ..Default::default()
            };
            let mut val = serde_json::to_value(&cfg).unwrap();
            val.get_mut("policy")
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("defer_write_secs");
            std::fs::write(&path, serde_json::to_string_pretty(&val).unwrap()).unwrap();

            let loaded = load_config(&path).unwrap().unwrap();
            assert_eq!(loaded.policy.defer_write_secs, expected_defer);
            assert_eq!(loaded.policy.detect_profile(), profile);
        }

        // Explicit defer_write_secs is always preserved verbatim.
        let mut custom = SetupConfig {
            profile: WorkloadProfile::Custom,
            policy: EnginePolicy { defer_write_secs: 45, ..EnginePolicy::default() },
            ..Default::default()
        };
        save_config(&path, &custom).unwrap();
        let loaded = load_config(&path).unwrap().unwrap();
        assert_eq!(loaded.policy.defer_write_secs, 45);
        assert_eq!(loaded.policy.detect_profile(), WorkloadProfile::Custom);
        custom.policy.defer_write_secs = 0;
        save_config(&path, &custom).unwrap();
        let loaded_zero = load_config(&path).unwrap().unwrap();
        assert_eq!(loaded_zero.policy.defer_write_secs, 0);
    }
}

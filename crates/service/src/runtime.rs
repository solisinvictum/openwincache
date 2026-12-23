//! Dynamic lifecycle & storage discovery runtime for `openwincache-svc`.

use crate::{config, msiscsi, recovery, scm};
use anyhow::{bail, Result};
use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::backend::windows_disk::{
    check_cache_file_free_space, flush_dismount_and_query_usn, list_disk_volume_mounts,
    list_partitions, list_physical_disks, list_volumes, match_target_hdd, physical_access_allowed,
    volume_partition_offset, CacheFileStore, DedicatedPartitionStore, PhysicalDiskBackend,
    DEFAULT_MIN_FREE_BYTES,
};
use openwincache_engine::engine::{flush_pending_writes, store_has_dirty_journal};
use openwincache_engine::iscsi::{IscsiTargetServer, DEFAULT_TARGET_IQN};
use openwincache_engine::iscsi::target::ChapConfig;
use openwincache_engine::rules::{poll_usn_journal, UsnState};
use openwincache_engine::{BlockDevice, CacheEngine, CacheStore, EngineConfig, IndexReloadReason};
use openwincache_protocol::{
    extract_drive_letter, normalize_drive_letter, CacheBackendKind, CacheMode, DiskInfo,
    PartitionInfo, ServiceMode, SetupConfig, SetupState, VolumeInfo, DEFAULT_ISCSI_PORT,
};
use parking_lot::{Condvar, Mutex, MutexGuard};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct SandboxDefaults {
    pub hdd_mb: u64,
    pub cache_mb: u64,
    pub hdd_latency_ms: u64,
    pub ssd_latency_us: u64,
    pub temp_file: bool,
    pub port: u16,
}

impl Default for SandboxDefaults {
    fn default() -> Self {
        SandboxDefaults {
            hdd_mb: 64,
            cache_mb: 16,
            hdd_latency_ms: 4,
            ssd_latency_us: 50,
            temp_file: false,
            port: DEFAULT_ISCSI_PORT,
        }
    }
}

/// Random CHAP secret for one service start: 14 printable bytes (the MS initiator requires
/// 12..16 bytes for the CHAP password).
fn chap_secret() -> Vec<u8> {
    use rand::Rng;
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..14).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())]).collect()
}

struct RunningInstance {
    engine: Arc<CacheEngine>,
    target: IscsiTargetServer,
    iscsi_addr: String,
    physical_disk: Option<u32>,
    ms_session: Option<(msiscsi::MsIscsiApi, msiscsi::IscsiUniqueSessionId)>,
    usn_stop: Option<Arc<AtomicBool>>,
    usn_wake: Option<Arc<(Mutex<()>, Condvar)>>,
    usn_thread: Option<JoinHandle<()>>,
}

struct RuntimeState {
    running: Option<RunningInstance>,
    /// The active or saved configuration. Kept even when it failed to start so the UI can show
    /// what is configured (and why it isn't running) instead of a blank first-run wizard.
    config: Option<SetupConfig>,
    last_error: Option<String>,
    /// A boot-time retry of the saved configuration is in progress.
    starting: bool,
}

/// Seconds between background re-attempts of a saved configuration that failed to start at boot
/// due to a transient readiness issue (drives/MSiSCSI still coming up). 3 quick retries (~10 s
/// total) so deterministic failures surface to the user quickly instead of spinning for minutes.
pub const BOOT_RETRY_DELAYS_SECS: [u64; 3] = [2, 3, 5];

/// Returns `false` for deterministic configuration, space, or safety errors that cannot resolve
/// themselves by retrying at boot, so `start_saved_config` fails fast and shows the error right
/// away instead of holding the UI on a "starting" spinner.
fn is_retryable_boot_error(err: &anyhow::Error) -> bool {
    if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
        if matches!(
            io_err.kind(),
            std::io::ErrorKind::StorageFull
                | std::io::ErrorKind::InvalidInput
                | std::io::ErrorKind::InvalidData
                | std::io::ErrorKind::PermissionDenied
        ) {
            return false;
        }
    }
    let lower = err.to_string().to_ascii_lowercase();
    let non_retryable = [
        "free-space guardrail",
        "cache file path cannot be empty",
        "cache size must be at least",
        "cache size too small",
        "too small for layout",
        "cannot reside on the target hdd",
        "virtual cache backend",
        "invalid cache backend",
        "system/boot",
        "pagefile",
        "refusing to open",
        "different target disk",
        "unflushed write-back data",
        "no openwincache partition found",
    ];
    !non_retryable.iter().any(|needle| lower.contains(needle))
}

/// Background worker re-attempting the saved configuration after a failed boot start.
struct BootRetry {
    cancel: Arc<(Mutex<bool>, Condvar)>,
    handle: JoinHandle<()>,
}

/// Error text used when a target HDD stays offline because the cache might still hold writes
/// that never reached it (matched by the UI to explain the situation in plain English).
const HDD_KEPT_OFFLINE: &str =
    "target disk kept offline: the cache may hold write-back data that has not reached it yet";

pub struct ServiceRuntime {
    mode: ServiceMode,
    is_scm_service: bool,
    config_path: Option<PathBuf>,
    sandbox_defaults: SandboxDefaults,
    op_lock: Mutex<()>,
    state: Mutex<RuntimeState>,
    /// Deadline until which an upcoming SCM stop keeps the physical HDD offline (set by
    /// `IpcRequest::PrepareForUpgrade` right before an in-place upgrade stops the service).
    upgrade_keep_offline_until: Mutex<Option<Instant>>,
    boot_retry: Mutex<Option<BootRetry>>,
    /// Bumped under `op_lock` by every user operation; a boot retry started before one gives up.
    user_ops: std::sync::atomic::AtomicU64,
    /// `(disk_number, external_state_token)` observed by a start attempt that took the HDD offline
    /// and then failed, leaving it offline. The next attempt must reuse this token instead of
    /// assuming the disk stayed offline since the last clean shutdown (`TOKEN_OFFLINE_REBOOT`),
    /// or it could reload a read cache that Windows invalidated while the disk was Online.
    kept_offline_token: Mutex<Option<(u32, u64)>>,
}

impl ServiceRuntime {
    pub fn new(
        mode: ServiceMode,
        is_scm_service: bool,
        config_path: Option<PathBuf>,
        sandbox_defaults: SandboxDefaults,
    ) -> Arc<Self> {
        Arc::new(ServiceRuntime {
            mode,
            is_scm_service,
            config_path,
            sandbox_defaults,
            op_lock: Mutex::new(()),
            state: Mutex::new(RuntimeState {
                running: None,
                config: None,
                last_error: None,
                starting: false,
            }),
            upgrade_keep_offline_until: Mutex::new(None),
            boot_retry: Mutex::new(None),
            user_ops: std::sync::atomic::AtomicU64::new(0),
            kept_offline_token: Mutex::new(None),
        })
    }

    /// Marks that an in-place software upgrade is about to stop and restart this service, so the
    /// physical HDD stays offline across the brief stop (preserving the warm read cache without
    /// bouncing the disk Online/Offline). Auto-expires after 10 minutes if no stop follows.
    pub fn prepare_for_upgrade(&self) {
        *self.upgrade_keep_offline_until.lock() = Some(Instant::now() + Duration::from_secs(600));
    }

    fn take_upgrade_keep_offline(&self) -> bool {
        self.upgrade_keep_offline_until
            .lock()
            .take()
            .is_some_and(|deadline| Instant::now() <= deadline)
    }

    pub fn mode(&self) -> ServiceMode {
        self.mode
    }

    pub fn engine(&self) -> Option<Arc<CacheEngine>> {
        self.state.lock().running.as_ref().map(|r| r.engine.clone())
    }

    pub fn iscsi_addr(&self) -> String {
        self.state
            .lock()
            .running
            .as_ref()
            .map_or_else(|| "not configured".into(), |r| r.iscsi_addr.clone())
    }

    pub fn setup_state(&self) -> SetupState {
        let st = self.state.lock();
        SetupState {
            configured: st.config.is_some(),
            running: st.running.is_some(),
            service_mode: self.mode,
            config: st.config.clone(),
            last_error: st.last_error.clone(),
            starting: st.starting,
        }
    }

    pub fn set_last_error(&self, err: Option<String>) {
        self.state.lock().last_error = err;
    }

    /// `flush_budget` limits how long pending write-back data is written to the HDD; the rest stays in
    /// the SSD journal for the next start. Only valid together with `keep_hdd_offline`.
    fn stop_running_locked(
        &self,
        force: bool,
        keep_hdd_offline: bool,
        flush_budget: Option<Duration>,
    ) -> Result<()> {
        debug_assert!(flush_budget.is_none() || keep_hdd_offline);
        let (taken, cached_letters) = {
            let mut st = self.state.lock();
            let letters = st
                .config
                .as_ref()
                .map(|c| c.target_drive_letters.clone())
                .unwrap_or_default();
            (st.running.take(), letters)
        };
        let Some(mut inst) = taken else {
            return Ok(());
        };
        if let Some(ref s) = inst.usn_stop {
            s.store(true, Ordering::SeqCst);
        }
        if let Some(ref w) = inst.usn_wake {
            let _g = w.0.lock();
            w.1.notify_all();
        }
        if let Some(t) = inst.usn_thread.take() {
            let _ = t.join();
        }
        if inst.ms_session.is_some() {
            // Flush and best-effort lock+dismount cached NTFS volumes BEFORE iSCSI logout so
            // Windows never drops metadata still in RAM, logout succeeds cleanly without surprise
            // removal, and (when bringing the HDD back Online) the USN token is captured atomically
            // while the volume is locked and quiescent.
            if keep_hdd_offline {
                for letter in &cached_letters {
                    if let Err(e) = flush_dismount_and_query_usn(letter, false) {
                        tracing::warn!(drive = %letter, error = %e, "volume flush before iSCSI logout failed");
                    }
                }
                inst.engine.set_external_state_token(TOKEN_OFFLINE_REBOOT);
            } else {
                let token = flush_dismount_and_compute_usn_token(&cached_letters)
                    .unwrap_or(TOKEN_UNKNOWN_ONLINE);
                inst.engine.set_external_state_token(token);
            }
        }
        let mut deferred_static_cleanup: Option<msiscsi::MsIscsiApi> = None;
        if let Some((api, sid)) = inst.ms_session.take() {
            match api.logout_and_remove(DEFAULT_TARGET_IQN, &sid, force) {
                Ok(true) => {}
                Ok(false) => {
                    // Forced teardown while session was busy: drop target socket first, then remove
                    // the static target entry without burning 3s polling beforehand.
                    deferred_static_cleanup = Some(api);
                }
                Err(e) => {
                    // Keep the session running cleanly rather than killing iSCSI underneath open files.
                    inst.ms_session = Some((api, sid));
                    let (usn_stop, usn_wake, usn_thread) =
                        spawn_usn_watcher(inst.engine.clone(), cached_letters);
                    inst.usn_stop = Some(usn_stop);
                    inst.usn_wake = Some(usn_wake);
                    inst.usn_thread = usn_thread;
                    self.state.lock().running = Some(inst);
                    return Err(e.into());
                }
            }
        }
        inst.target.shutdown();
        if let Some(api) = deferred_static_cleanup {
            api.remove_static_target(DEFAULT_TARGET_IQN);
        }
        if self.is_scm_service {
            scm::register_engine_for_power(None);
        }
        if let Err(e) = inst.engine.shutdown_within(flush_budget) {
            tracing::error!(
                error = %e,
                physical_disk = ?inst.physical_disk,
                "CacheEngine::shutdown failed; leaving physical HDD offline to protect unflushed write-back data"
            );
            bail!("failed to flush pending writes cleanly ({e}); target disk left offline for data safety");
        }
        let pending = inst.engine.telemetry().dirty_bytes;
        if pending > 0 {
            tracing::info!(
                pending_mib = pending / (1024 * 1024),
                "Windows is shutting down; remaining writes are kept in the SSD journal for the next start"
            );
        }
        if let Some(disk_num) = inst.physical_disk {
            if keep_hdd_offline {
                tracing::info!(
                    disk_num,
                    "keeping physical HDD offline across reboot/upgrade for instant persistent cache reload"
                );
            } else if let Err(e) = recovery::restore_physical_hdd(disk_num) {
                tracing::warn!(error = %e, disk_num, "failed to restore physical HDD Online");
            }
        }
        Ok(())
    }

    /// Cancels a pending boot retry (waiting for its in-flight attempt), then takes the operation
    /// lock. User-initiated operations always win over background boot retries.
    fn lock_user_op(&self) -> MutexGuard<'_, ()> {
        self.cancel_boot_retry();
        let guard = self.op_lock.lock();
        // A boot retry installed after the cancel above (start_saved_config still held op_lock)
        // sees the new generation and never touches the configuration this operation sets up.
        self.user_ops.fetch_add(1, Ordering::SeqCst);
        // Wake it now instead of after its full delay. No join here: the worker may be blocked on
        // op_lock, which we hold; it exits as soon as it gets the lock and sees the generation.
        if let Some(retry) = self.boot_retry.lock().take() {
            *retry.cancel.0.lock() = true;
            retry.cancel.1.notify_all();
            self.state.lock().starting = false;
        }
        guard
    }

    fn cancel_boot_retry(&self) {
        let Some(retry) = self.boot_retry.lock().take() else { return };
        *retry.cancel.0.lock() = true;
        retry.cancel.1.notify_all();
        // Must not hold `op_lock` here: the worker takes it for each attempt.
        let _ = retry.handle.join();
        self.state.lock().starting = false;
    }

    pub fn apply_setup(&self, cfg: SetupConfig) -> Result<String> {
        let _op = self.lock_user_op();
        self.apply_setup_locked(cfg)
    }

    /// Starts the configuration saved in `config.json` at service startup.
    ///
    /// If the first attempt fails (drives, cache volumes and the iSCSI stack are often not ready
    /// right after boot) the configuration stays loaded and is retried in the background after
    /// each of `retry_delays`. The target HDD stays offline between attempts so a cache persisted
    /// across the reboot can still reload. If every attempt fails, the HDD is brought back Online
    /// when that is safe and `last_error` explains why caching is paused.
    pub fn start_saved_config(self: &Arc<Self>, cfg: SetupConfig, retry_delays: &[Duration]) {
        // op_lock is held until the retry worker is registered, so no user operation can slip in
        // between the first attempt and the decision to give up or retry.
        let _op = self.op_lock.lock();
        let generation = self.user_ops.load(Ordering::SeqCst);
        let first_err = match self.try_start_saved_locked(cfg.clone()) {
            Ok(()) => return,
            Err(e) => e,
        };
        if retry_delays.is_empty() || !is_retryable_boot_error(&first_err) {
            self.give_up_saved_start_locked(&cfg);
            return;
        }
        tracing::warn!(
            error = %first_err,
            retries = retry_delays.len(),
            "saved config failed to start; retrying in the background"
        );
        self.state.lock().starting = true;
        let cancel = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_cancel = cancel.clone();
        let rt = self.clone();
        let delays = retry_delays.to_vec();
        let worker_cfg = cfg.clone();
        match std::thread::Builder::new()
            .name("owc-boot-retry".into())
            .spawn(move || rt.run_boot_retry(&worker_cfg, &delays, &worker_cancel, generation))
        {
            Ok(handle) => *self.boot_retry.lock() = Some(BootRetry { cancel, handle }),
            Err(e) => {
                tracing::error!(error = %e, "failed to spawn boot retry worker");
                self.give_up_saved_start_locked(&cfg);
            }
        }
    }

    fn run_boot_retry(
        &self,
        cfg: &SetupConfig,
        delays: &[Duration],
        cancel: &(Mutex<bool>, Condvar),
        generation: u64,
    ) {
        // A user operation that raced the registration of this worker owns the state now.
        // `starting` is cleared by whoever supersedes the worker, never by the worker itself.
        let superseded = || *cancel.0.lock() || self.user_ops.load(Ordering::SeqCst) != generation;
        for (attempt, delay) in delays.iter().enumerate() {
            {
                let mut c = cancel.0.lock();
                if !*c {
                    cancel.1.wait_for(&mut c, *delay);
                }
                if *c {
                    return;
                }
            }
            let _op = self.op_lock.lock();
            if superseded() {
                return;
            }
            match self.try_start_saved_locked(cfg.clone()) {
                Ok(()) => {
                    tracing::info!(attempt = attempt + 2, "saved config started after boot retry");
                    self.state.lock().starting = false;
                    return;
                }
                Err(e) => {
                    tracing::warn!(attempt = attempt + 2, error = %e, "boot retry failed");
                    if !is_retryable_boot_error(&e) {
                        self.give_up_saved_start_locked(cfg);
                        return;
                    }
                }
            }
        }
        let _op = self.op_lock.lock();
        if !superseded() {
            self.give_up_saved_start_locked(cfg);
        }
    }

    /// One start attempt of the saved configuration. Keeps the HDD offline on failure (the caller
    /// decides when to give it back) and keeps `cfg` loaded either way.
    fn try_start_saved_locked(&self, mut cfg: SetupConfig) -> Result<()> {
        let res = self
            .validate_config(&cfg)
            .and_then(|()| self.start_instance(&mut cfg, false));
        match res {
            Ok(inst) => {
                self.commit_started(inst, cfg);
                Ok(())
            }
            Err(e) => {
                let mut st = self.state.lock();
                st.config = Some(cfg);
                st.last_error = Some(e.to_string());
                Err(e)
            }
        }
    }

    fn give_up_saved_start_locked(&self, cfg: &SetupConfig) {
        let start_err = self.state.lock().last_error.clone().unwrap_or_default();
        tracing::error!(error = %start_err, "saved config could not be started; awaiting the user");
        let release_err = if self.mode == ServiceMode::Production {
            self.release_offline_target(cfg).err()
        } else {
            None
        };
        let mut st = self.state.lock();
        st.starting = false;
        st.last_error = Some(match release_err {
            Some(e) => format!("{start_err}; {e}"),
            None => start_err,
        });
    }

    fn start_instance(&self, cfg: &mut SetupConfig, restore_hdd_on_failure: bool) -> Result<RunningInstance> {
        match self.mode {
            ServiceMode::Sandbox => self.start_sandbox(cfg),
            ServiceMode::Production => self.start_production(cfg, restore_hdd_on_failure),
        }
    }

    /// Installs a freshly started instance and persists its (possibly re-resolved) config.
    fn commit_started(&self, inst: RunningInstance, cfg: SetupConfig) {
        if self.mode == ServiceMode::Production {
            if let Some(ref path) = self.config_path {
                if let Err(e) = config::save_config(path, &cfg) {
                    tracing::warn!(error = %e, "failed to persist config.json");
                }
            }
        }
        let mut st = self.state.lock();
        st.running = Some(inst);
        st.config = Some(cfg);
        st.last_error = None;
        st.starting = false;
    }

    fn apply_setup_locked(&self, mut cfg: SetupConfig) -> Result<String> {
        self.validate_config(&cfg)?;

        // Snapshot previous running config so a failed resize/reconfigure can roll back cleanly
        // instead of leaving the user without a working cache.
        let prev_cfg = {
            let st = self.state.lock();
            if st.running.is_some() { st.config.clone() } else { None }
        };

        self.stop_running_locked(false, false, None)?;

        let err = match self.start_instance(&mut cfg, true) {
            Ok(inst) => {
                let addr = inst.iscsi_addr.clone();
                self.commit_started(inst, cfg);
                return Ok(format!("OpenWinCache active on iSCSI {addr}"));
            }
            Err(e) => e,
        };
        tracing::error!(error = %err, "apply_setup failed to start cache engine");
        if let Some(mut rollback_cfg) = prev_cfg {
            tracing::warn!("attempting automatic rollback to previous working cache configuration");
            match self.start_instance(&mut rollback_cfg, true) {
                Ok(inst) => {
                    tracing::info!(
                        iscsi = %inst.iscsi_addr,
                        cache_gb = rollback_cfg.cache_size_gb,
                        "rollback to previous cache configuration succeeded"
                    );
                    self.commit_started(inst, rollback_cfg);
                    return Err(err);
                }
                Err(rb_err) => {
                    tracing::error!(error = %rb_err, "rollback to previous configuration also failed");
                }
            }
        }
        self.state.lock().last_error = Some(err.to_string());
        Err(err)
    }

    fn validate_config(&self, cfg: &SetupConfig) -> Result<()> {
        if cfg.ram_cache_mib != 0 {
            if cfg.ram_cache_mib < openwincache_protocol::MIN_RAM_CACHE_MIB {
                bail!("RAM cache must be 0 (off) or at least {} MiB", openwincache_protocol::MIN_RAM_CACHE_MIB);
            }
            let max = openwincache_engine::ram_cache::max_ram_cache_bytes();
            // The default is clamped by the engine on small machines instead of failing old configs.
            if cfg.ram_cache_mib != openwincache_protocol::DEFAULT_RAM_CACHE_MIB
                && cfg.ram_cache_mib as u64 * 1024 * 1024 > max
            {
                bail!("RAM cache may use at most half of the physical memory ({} MiB)", max / (1024 * 1024));
            }
        }
        // The ranges are checked even with deferred writes off: the values are always forwarded
        // and an environment override may switch deferred writes on.
        {
            use openwincache_protocol::{MAX_RAM_DEFER_LATENCY_SECS, MAX_RAM_WRITE_PCT, MIN_RAM_WRITE_PCT};
            if cfg.ram_defer_write && cfg.ram_cache_mib == 0 {
                bail!("deferred writes need the RAM cache (ram_cache_mib > 0)");
            }
            if !(MIN_RAM_WRITE_PCT..=MAX_RAM_WRITE_PCT).contains(&cfg.ram_write_pct) {
                bail!("RAM write share must be {MIN_RAM_WRITE_PCT}..={MAX_RAM_WRITE_PCT} %");
            }
            if !(1..=MAX_RAM_DEFER_LATENCY_SECS).contains(&cfg.ram_defer_latency_secs) {
                bail!("deferred-write latency must be 1..={MAX_RAM_DEFER_LATENCY_SECS} s");
            }
        }
        match &cfg.cache_backend {
            CacheBackendKind::CacheFile { path } => {
                if path.trim().is_empty() {
                    bail!("cache file path cannot be empty");
                }
                if self.mode == ServiceMode::Production && !is_local_absolute_drive_path(path) {
                    bail!("cache file path must be an absolute path on a local drive letter (e.g. D:\\cache.owc)");
                }
                if self.mode == ServiceMode::Production && cfg.cache_size_gb < 1 {
                    bail!("cache size must be at least 1 GB");
                }
                if let Some(cache_drive) = extract_drive_letter(path) {
                    let on_saved_target = cfg
                        .target_drive_letters
                        .iter()
                        .filter_map(|d| normalize_drive_letter(d))
                        .any(|d| d == cache_drive);
                    let on_live_target = self.mode == ServiceMode::Production
                        && physical_access_allowed()
                        && list_disk_volume_mounts(cfg.target_hdd_disk)
                            .unwrap_or_default()
                            .iter()
                            .any(|(l, _)| l.eq_ignore_ascii_case(&cache_drive));
                    if on_saved_target || on_live_target {
                        bail!("cache file cannot reside on the target HDD disk");
                    }
                }
                // Pre-flight free-space guardrail check BEFORE tearing down any running cache
                // or flushing write-back data to the HDD.
                if self.mode == ServiceMode::Production && physical_access_allowed() {
                    check_cache_file_free_space(
                        Path::new(path),
                        (cfg.cache_size_gb as u64).max(1) * GB,
                        DEFAULT_MIN_FREE_BYTES,
                    )?;
                }
            }
            CacheBackendKind::DedicatedPartition { disk_number, .. } => {
                if *disk_number == cfg.target_hdd_disk {
                    bail!("dedicated cache partition cannot reside on the target HDD disk");
                }
            }
            CacheBackendKind::VirtualMemory | CacheBackendKind::VirtualTempFile => {
                if self.mode == ServiceMode::Production {
                    bail!("virtual cache backend is not allowed in production mode");
                }
            }
        }
        Ok(())
    }

    fn start_sandbox(&self, cfg: &mut SetupConfig) -> Result<RunningInstance> {
        let backing = match cfg.cache_backend {
            CacheBackendKind::VirtualTempFile => Backing::TempFile,
            _ if self.sandbox_defaults.temp_file => Backing::TempFile,
            _ => Backing::Memory,
        };
        let hdd: Arc<dyn BlockDevice> = VirtualDisk::new_shared(VirtualDiskConfig {
            capacity_bytes: self.sandbox_defaults.hdd_mb * 1024 * 1024,
            sector_size: 512,
            backing,
            seek_latency_us: self.sandbox_defaults.hdd_latency_ms * 1000,
            bandwidth_mb_s: None,
            smr_spike_every_n_writes: 0,
            smr_spike_us: 0,
            volatile_write_cache: false,
        })?;

        // Keep sandbox memory footprint safe even when UI simulates 16..256 GB allocations.
        let virt_cache_mb = if cfg.cache_size_gb == 0 {
            self.sandbox_defaults.cache_mb
        } else {
            (cfg.cache_size_gb as u64).clamp(16, 64)
        };
        let ssd: Arc<dyn CacheStore> = VirtualCacheStore::new_shared(VirtualCacheConfig {
            capacity_bytes: virt_cache_mb * 1024 * 1024,
            backing,
            latency_us: self.sandbox_defaults.ssd_latency_us,
            volatile_write_cache: false,
        })?;

        let port = if cfg.iscsi_port != 0 { cfg.iscsi_port } else { self.sandbox_defaults.port };
        let engine = CacheEngine::new(
            hdd,
            ssd,
            EngineConfig {
                service_mode: ServiceMode::Sandbox,
                cache_mode: cfg.cache_mode,
                policy: cfg.policy.clone(),
                iscsi_endpoint: format!("127.0.0.1:{port}"),
                fg_idle_gap: Duration::from_millis(15),
                ram_cache_bytes: cfg.ram_cache_mib as u64 * 1024 * 1024,
                ram_defer_write: cfg.ram_defer_write,
                ram_write_pct: cfg.ram_write_pct,
                ram_defer_latency: Duration::from_secs(cfg.ram_defer_latency_secs as u64),
                ram_flush_mode: cfg.ram_flush_mode,
                ram_flush_ignore_idle: cfg.ram_flush_ignore_idle,
                ram_free_on_written: cfg.ram_free_on_written,
                ..Default::default()
            },
        )?;
        let sandbox_drives = sandbox_disks(Some(cfg.target_hdd_disk))
            .into_iter()
            .find(|d| d.disk_number == cfg.target_hdd_disk)
            .map(|d| d.drive_letters)
            .unwrap_or_default();
        let target_drives = if !sandbox_drives.is_empty() {
            sandbox_drives
        } else {
            cfg.target_drive_letters
                .iter()
                .filter_map(|d| normalize_drive_letter(d))
                .collect()
        };
        cfg.target_drive_letters = target_drives.clone();
        engine.rules().set_allowed_drives(target_drives);

        for rule in &cfg.rules {
            engine.add_rule(rule.clone());
        }

        let target = IscsiTargetServer::start(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            DEFAULT_TARGET_IQN,
            engine.clone(),
        )?;
        let actual_addr = target.local_addr().to_string();
        tracing::info!(
            iscsi = %actual_addr,
            hdd_mb = self.sandbox_defaults.hdd_mb,
            virt_cache_mb,
            "OpenWinCache SANDBOX engine started"
        );
        Ok(RunningInstance {
            engine,
            target,
            iscsi_addr: actual_addr,
            physical_disk: None,
            ms_session: None,
            usn_stop: None,
            usn_wake: None,
            usn_thread: None,
        })
    }

    /// Starts the production cache on the saved/selected HDD. On failure after the HDD was taken
    /// offline, it is brought back Online only when `restore_hdd_on_failure` is set and no
    /// write-back data could be stranded; otherwise it stays offline for the next attempt.
    fn start_production(&self, cfg: &mut SetupConfig, restore_hdd_on_failure: bool) -> Result<RunningInstance> {
        if self.is_scm_service {
            scm::bump_start_pending();
        }
        // Flexibly resolve the target HDD across reboots/shifted disk numbers using GUID/serial/model/size.
        let disks = list_physical_disks()?;
        let matched = match_target_hdd(&disks, cfg).map_err(|e| anyhow::anyhow!(e))?;
        let disk_num = matched.disk_number;
        if disk_num != cfg.target_hdd_disk {
            tracing::info!(
                old_disk = cfg.target_hdd_disk,
                new_disk = disk_num,
                guid = %matched.disk_guid,
                "target HDD number shifted across reboot; re-matched safely by disk identity"
            );
            cfg.target_hdd_disk = disk_num;
        }
        if !matched.disk_guid.is_empty() {
            cfg.target_hdd_guid = matched.disk_guid.clone();
        }
        if !matched.serial_number.is_empty() {
            cfg.target_hdd_serial = matched.serial_number.clone();
        }
        if !matched.model.is_empty() {
            cfg.target_hdd_model = matched.model.clone();
        }
        if matched.size_bytes > 0 {
            cfg.target_hdd_size_bytes = matched.size_bytes;
        }

        // Snapshot the HDD's mounted drive letters and partition offsets BEFORE taking it offline.
        let was_already_offline = matched.is_offline;
        let mut pre_mounts = list_disk_volume_mounts(disk_num).unwrap_or_default();
        if !was_already_offline && pre_mounts.is_empty() && !cfg.target_drive_letters.is_empty() {
            // Disk was brought Online very recently (e.g. quick Exit -> Relaunch); wait briefly
            // for Windows MountMgr to finish mounting drive letters before querying USN state.
            let deadline = Instant::now() + Duration::from_secs(3);
            while pre_mounts.is_empty() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(150));
                pre_mounts = list_disk_volume_mounts(disk_num).unwrap_or_default();
            }
        }
        let target_drives: Vec<String> = if !pre_mounts.is_empty() {
            pre_mounts.iter().map(|(l, _)| l.clone()).collect()
        } else {
            cfg.target_drive_letters
                .iter()
                .filter_map(|d| normalize_drive_letter(d))
                .collect()
        };
        cfg.target_drive_letters = target_drives.clone();

        // Compute external volume state token BEFORE taking the HDD offline:
        // - If already offline (OS reboot after PRESHUTDOWN or in-place upgrade): Windows never
        //   mounted the HDD, so TOKEN_OFFLINE_REBOOT matches the shutdown token for 100% reload.
        // - If Online (service was manually stopped via Exit): hash NTFS USN journal state across
        //   mounted volumes; if untouched, cache reloads cleanly, otherwise resets cold safely.
        // - If a previous failed attempt took it offline, reuse what that attempt observed.
        let carried_token = self
            .kept_offline_token
            .lock()
            .take()
            .filter(|&(disk, _)| disk == disk_num)
            .map(|(_, token)| token);
        let external_state_token = if was_already_offline {
            carried_token.unwrap_or(TOKEN_OFFLINE_REBOOT)
        } else {
            compute_volumes_usn_token(&target_drives).unwrap_or(TOKEN_UNVERIFIABLE_ONLINE)
        };

        // After a service crash Windows keeps the iSCSI disk mounted and holds all I/O for about a
        // minute while it tries to reconnect. If the HDD stayed offline all along, let it reconnect:
        // logging the session out instead blocks until Windows gives up and fails that I/O.
        let mut old_session = if cfg.attach_msiscsi
            && !restore_hdd_on_failure
            && was_already_offline
            && carried_token.is_none()
        {
            msiscsi::existing_session(DEFAULT_TARGET_IQN)
        } else {
            None
        };

        // Clear any orphaned MSiSCSI session/target from a previous crash or interrupted teardown
        // BEFORE taking the physical HDD offline so Windows doesn't see duplicate disk signatures.
        if cfg.attach_msiscsi && old_session.is_none() {
            msiscsi::cleanup_stale_target(DEFAULT_TARGET_IQN);
        }

        // Refuse to offline the disk that hosts the cache file itself.
        let cache_file = match &cfg.cache_backend {
            CacheBackendKind::CacheFile { path } => Some(Path::new(path)),
            _ => None,
        };
        recovery::prepare_physical_hdd(disk_num, cache_file)?;

        // Set once the engine exists so a later attach failure can shut it down cleanly (draining
        // write-back data to the HDD) instead of just dropping it.
        let mut opened_engine: Option<Arc<CacheEngine>> = None;
        let init_res = (|| -> Result<RunningInstance> {
            let hdd: Arc<dyn BlockDevice> = Arc::new(PhysicalDiskBackend::open(disk_num)?);
            self.flush_stores_being_replaced(cfg, hdd.as_ref())?;
            let ssd: Arc<dyn CacheStore> = match &cfg.cache_backend {
                CacheBackendKind::CacheFile { path } => Arc::new(CacheFileStore::open(
                    Path::new(path),
                    (cfg.cache_size_gb as u64).max(1) * 1024 * 1024 * 1024,
                    DEFAULT_MIN_FREE_BYTES,
                    false,
                )?),
                CacheBackendKind::DedicatedPartition { disk_number, partition_number } => {
                    Arc::new(DedicatedPartitionStore::open(*disk_number, Some(*partition_number))?)
                }
                _ => bail!("invalid cache backend for production mode"),
            };

            let port = if cfg.iscsi_port != 0 { cfg.iscsi_port } else { DEFAULT_ISCSI_PORT };
            let engine = CacheEngine::new(
                hdd,
                ssd,
                EngineConfig {
                    service_mode: ServiceMode::Production,
                    cache_mode: cfg.cache_mode,
                    policy: cfg.policy.clone(),
                    iscsi_endpoint: format!("127.0.0.1:{port}"),
                    fg_idle_gap: Duration::from_millis(25),
                    external_state_token,
                    // Once running, the physical HDD is offline; stamp TOKEN_OFFLINE_REBOOT into
                    // the live superblock and checkpoints so a read-only crash after a manual
                    // restart still reloads cleanly on the next boot.
                    running_state_token: Some(TOKEN_OFFLINE_REBOOT),
                    checkpoint_interval: Duration::from_secs(1800),
                    ram_cache_bytes: cfg.ram_cache_mib as u64 * 1024 * 1024,
                    ram_cache_lock: true,
                    ram_defer_write: cfg.ram_defer_write,
                    ram_write_pct: cfg.ram_write_pct,
                    ram_defer_latency: Duration::from_secs(cfg.ram_defer_latency_secs as u64),
                    ram_flush_mode: cfg.ram_flush_mode,
                    ram_flush_ignore_idle: cfg.ram_flush_ignore_idle,
                    ram_free_on_written: cfg.ram_free_on_written,
                },
            )?;
            opened_engine = Some(engine.clone());
            let tel = engine.telemetry();
            tracing::info!(
                reloaded = engine.was_index_reloaded(),
                reload_reason = ?engine.index_reload_reason(),
                crash_dropped_blocks = engine.crash_dropped_blocks(),
                clean_start = engine.was_clean_start(),
                was_already_offline,
                used_mib = tel.cache_used_bytes / (1024 * 1024),
                cap_mib = tel.cache_capacity_bytes / (1024 * 1024),
                ram_requested_mib = cfg.ram_cache_mib,
                ram_mib = tel.ram.capacity_bytes / (1024 * 1024),
                ram_locked = tel.ram.locked,
                ram_defer_write = tel.ram.defer_write,
                ram_write_space_mib = tel.ram.write_space_bytes / (1024 * 1024),
                ram_flush_mode = ?tel.ram.flush_mode,
                ram_free_on_written = tel.ram.free_on_written,
                "OpenWinCache production engine initialized"
            );
            if !pre_mounts.is_empty() {
                engine.rules().set_volumes(
                    pre_mounts
                        .iter()
                        .map(|(letter, off)| (PathBuf::from(format!("{letter}\\")), *off))
                        .collect(),
                );
            } else if !target_drives.is_empty() {
                engine.rules().set_allowed_drives(target_drives.clone());
            }
            for rule in &cfg.rules {
                engine.add_rule(rule.clone());
            }
            if self.is_scm_service {
                scm::register_engine_for_power(Some(engine.clone()));
            }

            if old_session.is_some()
                && !can_continue_session(engine.was_clean_start(), engine.index_reload_reason())
            {
                // Before the target starts, so Windows cannot reconnect in the meantime.
                old_session = None;
                msiscsi::cleanup_stale_target(DEFAULT_TARGET_IQN);
            }

            let chap = ChapConfig { username: "owc".to_string(), secret: chap_secret() };
            let chap_creds = msiscsi::ChapCreds { username: chap.username.clone(), password: chap.secret.clone() };
            let target = IscsiTargetServer::start_with_chap(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                DEFAULT_TARGET_IQN,
                engine.clone(),
                Some(chap),
            )?;
            let actual_addr = target.local_addr();

            let continued = old_session.take().filter(|(api, _)| {
                let t0 = Instant::now();
                let outcome = msiscsi::wait_for_reconnect(
                    || engine.iscsi_sessions.load(Ordering::Relaxed) > 0,
                    || !api.find_sessions_for_target(DEFAULT_TARGET_IQN).is_empty(),
                    || {
                        if self.is_scm_service {
                            scm::bump_start_pending();
                        }
                    },
                    RECONNECT_TIMEOUT,
                    Duration::from_millis(100),
                );
                tracing::info!(
                    ?outcome,
                    waited_ms = t0.elapsed().as_millis() as u64,
                    "waited for Windows to reconnect to its disk after a crash"
                );
                outcome == msiscsi::ReconnectOutcome::Connected
            });

            let ms_session = if continued.is_some() {
                continued
            } else if cfg.attach_msiscsi {
                if self.is_scm_service {
                    scm::bump_start_pending();
                }
                msiscsi::ensure_msiscsi_running()?;
                msiscsi::cleanup_stale_target(DEFAULT_TARGET_IQN);
                let api = msiscsi::MsIscsiApi::load()?;
                let sid = api.add_and_login_loopback(
                    DEFAULT_TARGET_IQN,
                    "127.0.0.1",
                    actual_addr.port(),
                    Some(&chap_creds),
                )?;
                Some((api, sid))
            } else {
                None
            };

            // Wait briefly for Windows to finish mounting drive letters on the iSCSI disk, then
            // unconditionally refresh NTFS extent rules (add_rule ran while the HDD was offline!).
            if !target_drives.is_empty() {
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    let resolved: Vec<(PathBuf, u64)> = target_drives
                        .iter()
                        .filter_map(|letter| {
                            volume_partition_offset(letter)
                                .ok()
                                .map(|off| (PathBuf::from(format!("{letter}\\")), off))
                        })
                        .collect();
                    if !resolved.is_empty() {
                        engine.rules().set_volumes(resolved);
                        engine.rules().refresh();
                        break;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }

            let (usn_stop, usn_wake, usn_thread) =
                spawn_usn_watcher(engine.clone(), target_drives.clone());

            Ok(RunningInstance {
                engine,
                target,
                iscsi_addr: actual_addr.to_string(),
                physical_disk: Some(disk_num),
                ms_session,
                usn_stop: Some(usn_stop),
                usn_wake: Some(usn_wake),
                usn_thread,
            })
        })();

        let Err(err) = init_res else { return init_res };
        if self.is_scm_service {
            scm::register_engine_for_power(None);
        }
        if cfg.attach_msiscsi {
            msiscsi::cleanup_stale_target(DEFAULT_TARGET_IQN);
        }
        let mut shutdown_failed = false;
        if let Some(engine) = opened_engine.take() {
            // Stamp the token matching where the HDD is headed: if it stays offline, what this
            // attempt observed still describes it (the next attempt carries the same token and
            // reloads warm); if it goes back Online, Windows may change it, so never trust it.
            engine.set_external_state_token(if restore_hdd_on_failure {
                TOKEN_UNKNOWN_ONLINE
            } else {
                external_state_token
            });
            if let Err(e) = engine.shutdown() {
                tracing::error!(error = %e, "failed to shut down cache engine after a failed start");
                shutdown_failed = true;
            }
        }
        if restore_hdd_on_failure && shutdown_failed {
            // Deferred or write-back data may not have reached the HDD: never hand it to Windows.
            tracing::warn!(disk_num, "cache engine shutdown failed; keeping target HDD offline");
            *self.kept_offline_token.lock() = Some((disk_num, external_state_token));
            return Err(anyhow::anyhow!("{err}; cache engine shutdown failed, target HDD left offline"));
        }
        if restore_hdd_on_failure {
            if let Err(e) = self.restore_hdd_if_safe(disk_num, cfg) {
                tracing::warn!(error = %e, disk_num, "target HDD left offline after failed start");
                *self.kept_offline_token.lock() = Some((disk_num, external_state_token));
                return Err(anyhow::anyhow!("{err}; {e}"));
            }
        } else {
            *self.kept_offline_token.lock() = Some((disk_num, external_state_token));
        }
        Err(err)
    }

    /// Writes pending write-back data to the HDD before starting with `cfg` would resize its cache file
    /// or switch away from the previously configured cache (possible after a crash, or a Windows
    /// shutdown that left data in the journal, followed by a failed start).
    fn flush_stores_being_replaced(&self, cfg: &SetupConfig, hdd: &dyn BlockDevice) -> Result<()> {
        if let CacheBackendKind::CacheFile { path } = &cfg.cache_backend {
            let wanted = (cfg.cache_size_gb as u64).max(1) * GB;
            let resized = std::fs::metadata(path).is_ok_and(|m| m.len() >= 1024 * 1024 && m.len() != wanted);
            if resized {
                if let Some(store) = open_existing_store(&cfg.cache_backend)? {
                    flush_pending_writes(store, hdd)?;
                }
            }
        }
        let previous = self.state.lock().config.as_ref().map(|c| c.cache_backend.clone());
        if let Some(previous) = previous.filter(|p| *p != cfg.cache_backend) {
            // The old cache may be gone for good, so an unreadable one must not block a new setup.
            match open_existing_store(&previous) {
                Ok(Some(store)) => match flush_pending_writes(store, hdd) {
                    // Data for another disk: it stays untouched in the old cache.
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                        tracing::warn!(error = %e, "previous cache left as is")
                    }
                    res => res?,
                },
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "previous cache could not be checked for pending writes"),
            }
        }
        Ok(())
    }

    /// Brings `disk_num` back Online unless the cache store may still hold write-back data that
    /// never reached it (letting Windows mount the stale filesystem would corrupt it on replay).
    fn restore_hdd_if_safe(&self, disk_num: u32, cfg: &SetupConfig) -> Result<()> {
        if cache_may_hold_unflushed_writes(cfg) {
            bail!("{HDD_KEPT_OFFLINE}");
        }
        *self.kept_offline_token.lock() = None;
        recovery::restore_physical_hdd(disk_num)?;
        tracing::info!(disk_num, "target HDD brought back Online");
        Ok(())
    }

    /// Gives the saved target HDD back to Windows when a start never completed and left it
    /// offline. Succeeds without doing anything when the disk is Online or can't be found.
    fn release_offline_target(&self, cfg: &SetupConfig) -> Result<()> {
        let Ok(disks) = list_physical_disks() else { return Ok(()) };
        match match_target_hdd(&disks, cfg) {
            Ok(d) if d.is_offline => self.restore_hdd_if_safe(d.disk_number, cfg),
            _ => Ok(()),
        }
    }

    /// Best-effort refresh of production NTFS volume mappings when drive letters finish mounting
    /// after iSCSI loopback login.
    pub fn ensure_production_rule_volumes(&self) {
        if self.mode != ServiceMode::Production || !physical_access_allowed() {
            return;
        }
        let (engine, drives) = {
            let st = self.state.lock();
            let Some(ref inst) = st.running else { return };
            let drives = st
                .config
                .as_ref()
                .map(|c| c.target_drive_letters.clone())
                .unwrap_or_default();
            (inst.engine.clone(), drives)
        };
        if drives.is_empty() {
            return;
        }
        let resolved: Vec<(PathBuf, u64)> = drives
            .iter()
            .filter_map(|letter| {
                volume_partition_offset(letter)
                    .ok()
                    .map(|off| (PathBuf::from(format!("{letter}\\")), off))
            })
            .collect();
        if !resolved.is_empty() {
            engine.rules().set_volumes(resolved);
        }
    }

    pub fn deactivate(&self) -> Result<()> {
        self.deactivate_with_cleanup(false)
    }

    pub fn deactivate_with_cleanup(&self, delete_cache_file: bool) -> Result<()> {
        let _op = self.lock_user_op();
        let (saved_cfg, was_running) = {
            let st = self.state.lock();
            (st.config.clone(), st.running.is_some())
        };
        let cache_file_to_delete = match (&saved_cfg, delete_cache_file, self.mode) {
            (Some(c), true, ServiceMode::Production) => match &c.cache_backend {
                CacheBackendKind::CacheFile { path } => Some(PathBuf::from(path)),
                _ => None,
            },
            _ => None,
        };

        if was_running {
            self.stop_running_locked(false, false, None)?;
        } else if let (Some(cfg), ServiceMode::Production) = (&saved_cfg, self.mode) {
            // A saved setup that never started may have left the HDD offline. Hand it back first
            // (refusing if write-back data could be stranded) so forgetting the config never
            // orphans an offline drive.
            self.release_offline_target(cfg)?;
        }

        if let Some(ref cf) = cache_file_to_delete {
            match delete_verified_cache_file(cf) {
                Ok(()) => tracing::info!(path = %cf.display(), "deleted cache file after clean flush"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(path = %cf.display(), error = %e, "could not delete cache file"),
            }
        }
        if self.mode == ServiceMode::Production {
            if let Some(ref path) = self.config_path {
                config::delete_config(path)?;
            }
        }
        let mut st = self.state.lock();
        st.config = None;
        st.last_error = None;
        Ok(())
    }

    pub fn resize_cache(&self, new_size_bytes: u64) -> Result<String> {
        let _op = self.lock_user_op();
        let (mut cfg, is_running, cur_addr) = {
            let st = self.state.lock();
            let cfg = st
                .config
                .clone()
                .ok_or_else(|| anyhow::anyhow!("OpenWinCache is not configured yet"))?;
            let addr = st.running.as_ref().map(|r| r.iscsi_addr.clone());
            (cfg, st.running.is_some(), addr)
        };
        if matches!(cfg.cache_backend, CacheBackendKind::DedicatedPartition { .. }) {
            bail!("dedicated partition cache size is fixed to the partition size");
        }
        let new_gb = (new_size_bytes / GB).clamp(1, u32::MAX as u64) as u32;
        if is_running && cfg.cache_size_gb == new_gb {
            return Ok(format!(
                "OpenWinCache active on iSCSI {}",
                cur_addr.unwrap_or_else(|| "127.0.0.1:3260".into())
            ));
        }
        cfg.cache_size_gb = new_gb;
        self.apply_setup_locked(cfg)
    }

    pub fn sync_live_config(&self) {
        let mut st = self.state.lock();
        let Some(ref inst) = st.running else {
            return;
        };
        let (profile, policy) = inst.engine.policy();
        let tel = inst.engine.telemetry();
        let rules = inst.engine.list_rules().into_iter().map(|r| r.kind).collect();
        if let Some(ref mut cfg) = st.config {
            cfg.profile = profile;
            cfg.policy = policy;
            cfg.cache_mode = tel.cache_mode;
            cfg.rules = rules;
            if self.mode == ServiceMode::Production {
                if let Some(ref path) = self.config_path {
                    let _ = config::save_config(path, cfg);
                }
            }
        }
    }

    pub fn list_disks(&self) -> Result<Vec<DiskInfo>> {
        if self.mode == ServiceMode::Sandbox || !physical_access_allowed() {
            let active_hdd = self.state.lock().config.as_ref().map(|c| c.target_hdd_disk);
            return Ok(sandbox_disks(active_hdd));
        }
        list_physical_disks().map_err(Into::into)
    }

    pub fn list_volumes(&self) -> Result<Vec<VolumeInfo>> {
        if self.mode == ServiceMode::Sandbox || !physical_access_allowed() {
            return Ok(sandbox_volumes());
        }
        list_volumes().map_err(Into::into)
    }

    pub fn list_partitions(&self) -> Result<Vec<PartitionInfo>> {
        if self.mode == ServiceMode::Sandbox || !physical_access_allowed() {
            return Ok(sandbox_partitions());
        }
        list_partitions().map_err(Into::into)
    }

    pub fn shutdown(&self) {
        self.shutdown_with_reboot_hint(false);
    }

    /// Shuts down the running cache instance cleanly. When `is_os_shutdown` is `true`
    /// (`SERVICE_CONTROL_PRESHUTDOWN` during Windows reboot/shutdown) or `prepare_for_upgrade()`
    /// was signaled for an imminent in-place update, the physical HDD is kept offline so Windows
    /// cannot modify it out-of-band and the persistent cache reloads instantly on next start.
    pub fn shutdown_with_reboot_hint(&self, is_os_shutdown: bool) {
        let _op = self.lock_user_op();
        let keep_for_upgrade = self.take_upgrade_keep_offline();
        let keep_offline = (is_os_shutdown || keep_for_upgrade) && self.mode == ServiceMode::Production;
        let (saved_cfg, was_running) = {
            let st = self.state.lock();
            (st.config.clone(), st.running.is_some())
        };
        if was_running {
            let budget = (is_os_shutdown && keep_offline).then_some(OS_SHUTDOWN_FLUSH_BUDGET);
            if let Err(e) = self.stop_running_locked(true, keep_offline, budget) {
                tracing::error!(error = %e, "cache did not stop cleanly");
            }
        } else if let (Some(cfg), false, ServiceMode::Production) = (&saved_cfg, keep_offline, self.mode) {
            // Manual stop while the saved setup never started (e.g. boot retries failed): give
            // the drive back to Windows if a failed start left it offline.
            if let Err(e) = self.release_offline_target(cfg) {
                tracing::warn!(error = %e, "target HDD left offline on service stop");
            }
        }
    }
}

/// Opens an existing production cache store at its current size. `Ok(None)` if there is none.
fn open_existing_store(backend: &CacheBackendKind) -> std::io::Result<Option<Arc<dyn CacheStore>>> {
    Ok(match backend {
        CacheBackendKind::CacheFile { path } => match std::fs::metadata(path) {
            // Open at its current size with no free-space reserve: never resizes the file.
            Ok(meta) if meta.len() >= 1024 * 1024 => {
                Some(Arc::new(CacheFileStore::open(Path::new(path), meta.len(), 0, false)?))
            }
            Ok(_) => None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        },
        CacheBackendKind::DedicatedPartition { disk_number, partition_number } => {
            Some(Arc::new(DedicatedPartitionStore::open(*disk_number, Some(*partition_number))?))
        }
        CacheBackendKind::VirtualMemory | CacheBackendKind::VirtualTempFile => None,
    })
}

/// Accepts only `X:\...` (optionally `\\?\X:\...`): no UNC share (a LocalSystem SMB connection
/// leaks the machine account's NTLM response), no drive-relative or relative path (resolved
/// against the service's working directory), no device namespace, no `..` and no alternate data
/// stream.
fn is_local_absolute_drive_path(path: &str) -> bool {
    let p = path.trim();
    let p = p.strip_prefix(r"\\?\").unwrap_or(p);
    let b = p.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !matches!(b[2], b'\\' | b'/') {
        return false;
    }
    // Every component must be an ordinary Win32 name: Win32 maps a reserved device name in ANY
    // component (D:\CON\x) to the device and silently drops trailing dots and spaces.
    p[3..].split(['\\', '/']).all(is_plain_path_component)
}

fn is_plain_path_component(c: &str) -> bool {
    if c.is_empty() || c == "." || c == ".." || c.ends_with(['.', ' ']) {
        return false;
    }
    if c.chars().any(|ch| ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*')) {
        return false;
    }
    let stem = c.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    !reserved
}

/// The service deletes only a regular file that still carries a cache header, never whatever a
/// (possibly edited) config happens to name.
/// Opens the entry itself (never a reparse target) with DELETE access, so the checks and the
/// deletion apply to the very same file object, without a path-based race in between.
fn open_cache_file_for_delete(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const DELETE: u32 = 0x0001_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    std::fs::OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn check_deletable_cache_file(file: &std::fs::File) -> std::io::Result<()> {
    use std::io::Read;
    let meta = file.metadata()?;
    let reject = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("not deleting cache file: {m}"));
    if !meta.file_type().is_file() {
        return Err(reject("not a regular file"));
    }
    // A cache file always starts with a superblock or the blank marker; an empty or short file
    // is something else (or a placeholder of someone else) and is left alone.
    let mut header = vec![0u8; 2 * openwincache_engine::superblock::SB_SIZE];
    let mut reader = file;
    reader.read_exact(&mut header).map_err(|_| reject("too small for a cache file"))?;
    if !openwincache_engine::superblock::header_is_owc_or_blank(&header) {
        return Err(reject("it is not an OpenWinCache cache file"));
    }
    Ok(())
}

/// Deletes the cache file at `path` after verifying, on the same handle, that it is one.
fn delete_verified_cache_file(path: &Path) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO};
    let file = open_cache_file_for_delete(path)?;
    check_deletable_cache_file(&file)?;
    let info = FILE_DISPOSITION_INFO { DeleteFile: true.into() };
    unsafe {
        SetFileInformationByHandle(
            windows::Win32::Foundation::HANDLE(file.as_raw_handle()),
            FileDispositionInfo,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

/// Returns `true` unless the cache store for `cfg` is known to hold no write-back data that is
/// missing from the HDD. An unreachable store counts as "may hold data" in write-back mode.
fn cache_may_hold_unflushed_writes(cfg: &SetupConfig) -> bool {
    let unknown = cfg.cache_mode == CacheMode::WriteBack;
    let store = match open_existing_store(&cfg.cache_backend) {
        Ok(Some(store)) => store,
        // Missing file on a mounted volume: there is no cache data at all. If the volume itself is
        // missing, the file may still exist once it comes back.
        Ok(None) => {
            return match &cfg.cache_backend {
                CacheBackendKind::CacheFile { path } => match std::fs::metadata(path) {
                    // An empty file never held data; a truncated one cannot be inspected.
                    Ok(meta) if meta.len() == 0 => false,
                    Ok(_) => unknown,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        unknown && !Path::new(path).ancestors().last().is_some_and(Path::exists)
                    }
                    Err(_) => unknown,
                },
                _ => false,
            }
        }
        Err(_) => return unknown,
    };
    store_has_dirty_journal(store).unwrap_or(unknown)
}

/// How long a Windows shutdown may be spent writing pending write-back data to the HDD. Must stay well
/// below `svcctl::PRESHUTDOWN_TIMEOUT` so the cache index is always saved as well.
const OS_SHUTDOWN_FLUSH_BUDGET: Duration = Duration::from_secs(8);

/// How long Windows gets to reconnect to its existing disk after a service crash. It retries every 5
/// seconds by default, and a refused attempt takes about 2 seconds.
const RECONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Whether the disk Windows still has mounted after a crash may simply continue on this engine.
///
/// Windows then keeps its file system state and relies on every write it was told is done, so this
/// needs the cache that took those writes (`FreshLayout`: its metadata was unreadable and the journal
/// is gone). After a clean stop the session is a leftover that proves nothing about the HDD since.
fn can_continue_session(was_clean_start: bool, reason: IndexReloadReason) -> bool {
    !was_clean_start && reason != IndexReloadReason::FreshLayout
}

const TOKEN_UNKNOWN_ONLINE: u64 = 0;
const TOKEN_OFFLINE_REBOOT: u64 = 1;
const TOKEN_UNVERIFIABLE_ONLINE: u64 = u64::MAX;

fn normalize_sorted_drives(drives: &[String]) -> Vec<String> {
    let mut sorted: Vec<String> = drives
        .iter()
        .filter_map(|d| normalize_drive_letter(d))
        .collect();
    sorted.sort();
    sorted.dedup();
    sorted
}

fn hash_volume_usns(entries: &[(&str, UsnState)]) -> Option<u64> {
    if entries.is_empty() {
        return None;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |hash: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *hash ^= b as u64;
            *hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    };
    for &(letter, usn) in entries {
        feed(&mut h, letter.as_bytes());
        feed(&mut h, &usn.journal_id.to_le_bytes());
        feed(&mut h, &usn.next_usn.to_le_bytes());
    }
    // Keep values >= 2 distinct from TOKEN_UNKNOWN_ONLINE (0), TOKEN_OFFLINE_REBOOT (1),
    // and TOKEN_UNVERIFIABLE_ONLINE (u64::MAX).
    Some(match h {
        0 | 1 | u64::MAX => 2,
        v => v,
    })
}

/// Flushes, best-effort locks + dismounts each volume in `drives`, and captures the deterministic
/// NTFS USN journal token *while locked* so no writes race between USN capture and iSCSI logout.
fn flush_dismount_and_compute_usn_token(drives: &[String]) -> Option<u64> {
    let sorted = normalize_sorted_drives(drives);
    if sorted.is_empty() {
        return None;
    }
    let mut entries: Vec<(&str, UsnState)> = Vec::with_capacity(sorted.len());
    let mut all_usn_ok = true;
    for letter in &sorted {
        match flush_dismount_and_query_usn(letter, true) {
            Ok((_locked, Some(Ok(usn)))) => entries.push((letter.as_str(), usn)),
            Ok((_locked, Some(Err(e)))) => {
                tracing::warn!(drive = %letter, error = %e, "USN journal unavailable on stop; next start will warm fresh");
                all_usn_ok = false;
            }
            Ok((_locked, None)) => {
                all_usn_ok = false;
            }
            Err(e) => {
                tracing::warn!(drive = %letter, error = %e, "volume flush before iSCSI logout failed");
                all_usn_ok = false;
            }
        }
    }
    if !all_usn_ok {
        return None;
    }
    hash_volume_usns(&entries)
}

/// Hashes the current NTFS USN journal state `(journal_id, next_usn)` across all mounted `drives`.
/// Returns `None` if `drives` is empty or any volume does not expose an NTFS USN journal.
fn compute_volumes_usn_token(drives: &[String]) -> Option<u64> {
    let sorted = normalize_sorted_drives(drives);
    if sorted.is_empty() {
        return None;
    }
    let mut entries: Vec<(&str, UsnState)> = Vec::with_capacity(sorted.len());
    for letter in &sorted {
        let root = format!("{letter}\\");
        match poll_usn_journal(&root) {
            Ok(usn) => entries.push((letter.as_str(), usn)),
            Err(e) => {
                tracing::warn!(drive = %letter, error = %e, "USN journal query failed on start; cache will start cold");
                return None;
            }
        }
    }
    hash_volume_usns(&entries)
}

/// Periodically checks the cached NTFS volume(s)' USN change journal and re-resolves Pin/Exclude
/// file extents when files are added, moved, or renamed.
fn spawn_usn_watcher(
    engine: Arc<CacheEngine>,
    drives: Vec<String>,
) -> (Arc<AtomicBool>, Arc<(Mutex<()>, Condvar)>, Option<JoinHandle<()>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new((Mutex::new(()), Condvar::new()));
    if drives.is_empty() {
        return (stop, wake, None);
    }
    let stop_c = stop.clone();
    let wake_c = wake.clone();
    let handle = std::thread::Builder::new()
        .name("owc-usn-watch".into())
        .spawn(move || {
            let mut last_state: HashMap<String, UsnState> = HashMap::new();
            while !stop_c.load(Ordering::SeqCst) {
                {
                    let mut g = wake_c.0.lock();
                    if !stop_c.load(Ordering::SeqCst) {
                        wake_c.1.wait_for(&mut g, Duration::from_secs(15));
                    }
                }
                if stop_c.load(Ordering::SeqCst) {
                    break;
                }
                if engine.list_rules().is_empty() {
                    continue;
                }
                let mut changed = false;
                for d in &drives {
                    if stop_c.load(Ordering::SeqCst) {
                        return;
                    }
                    let root = format!("{d}\\");
                    if let Ok(cur) = poll_usn_journal(&root) {
                        if last_state.get(d).is_some_and(|prev| prev != &cur) {
                            changed = true;
                        }
                        last_state.insert(d.clone(), cur);
                    }
                }
                if changed && !stop_c.load(Ordering::SeqCst) {
                    engine.rules().refresh_with_cancel(&stop_c);
                }
            }
        })
        .ok();
    (stop, wake, handle)
}

const GB: u64 = 1024 * 1024 * 1024;

fn sandbox_disks(active_hdd: Option<u32>) -> Vec<DiskInfo> {
    vec![
        DiskInfo {
            disk_number: 0,
            model: "Virtual NVMe System SSD".into(),
            size_bytes: 512 * GB,
            is_system_or_boot: true,
            is_offline: false,
            is_virtual: true,
            drive_letters: vec!["C:".into()],
            is_ssd: true,
            bus_type: "NVMe".into(),
            serial_number: "VIRT-NVME-0000".into(),
            disk_guid: "gpt:00000000-0000-0000-0000-000000000000".into(),
        },
        DiskInfo {
            disk_number: 1,
            model: "Virtual NVMe Scratch SSD".into(),
            size_bytes: 1000 * GB,
            is_system_or_boot: false,
            is_offline: false,
            is_virtual: true,
            drive_letters: vec!["E:".into()],
            is_ssd: true,
            bus_type: "NVMe".into(),
            serial_number: "VIRT-NVME-0001".into(),
            disk_guid: "gpt:11111111-1111-1111-1111-111111111111".into(),
        },
        DiskInfo {
            disk_number: 2,
            model: "Virtual Secondary Games HDD".into(),
            size_bytes: 2000 * GB,
            is_system_or_boot: false,
            is_offline: active_hdd == Some(2),
            is_virtual: true,
            drive_letters: vec!["D:".into()],
            is_ssd: false,
            bus_type: "SATA".into(),
            serial_number: "VIRT-HDD-0002".into(),
            disk_guid: "gpt:22222222-2222-2222-2222-222222222222".into(),
        },
        DiskInfo {
            disk_number: 3,
            model: "Virtual Archive Media HDD".into(),
            size_bytes: 4000 * GB,
            is_system_or_boot: false,
            is_offline: active_hdd == Some(3),
            is_virtual: true,
            drive_letters: vec!["F:".into()],
            is_ssd: false,
            bus_type: "SATA".into(),
            serial_number: "VIRT-HDD-0003".into(),
            disk_guid: "gpt:33333333-3333-3333-3333-333333333333".into(),
        },
    ]
}

fn sandbox_volumes() -> Vec<VolumeInfo> {
    vec![
        VolumeInfo {
            drive_letter: "C:".into(),
            label: "Windows".into(),
            filesystem: "NTFS".into(),
            total_bytes: 512 * GB,
            free_bytes: 180 * GB,
            disk_number: Some(0),
            disk_model: "Virtual NVMe System SSD".into(),
            is_ssd: true,
            is_system: true,
            is_virtual: true,
        },
        VolumeInfo {
            drive_letter: "E:".into(),
            label: "FastSSD".into(),
            filesystem: "NTFS".into(),
            total_bytes: 1000 * GB,
            free_bytes: 620 * GB,
            disk_number: Some(1),
            disk_model: "Virtual NVMe Scratch SSD".into(),
            is_ssd: true,
            is_system: false,
            is_virtual: true,
        },
        VolumeInfo {
            drive_letter: "D:".into(),
            label: "Games".into(),
            filesystem: "NTFS".into(),
            total_bytes: 2000 * GB,
            free_bytes: 850 * GB,
            disk_number: Some(2),
            disk_model: "Virtual Secondary Games HDD".into(),
            is_ssd: false,
            is_system: false,
            is_virtual: true,
        },
        VolumeInfo {
            drive_letter: "F:".into(),
            label: "Media".into(),
            filesystem: "NTFS".into(),
            total_bytes: 4000 * GB,
            free_bytes: 1900 * GB,
            disk_number: Some(3),
            disk_model: "Virtual Archive Media HDD".into(),
            is_ssd: false,
            is_system: false,
            is_virtual: true,
        },
    ]
}

fn sandbox_partitions() -> Vec<PartitionInfo> {
    vec![
        PartitionInfo {
            disk_number: 0,
            disk_model: "Virtual NVMe System SSD".into(),
            partition_number: 1,
            offset_bytes: 1024 * 1024,
            size_bytes: 511 * GB,
            is_opencache_gpt: false,
            is_system_disk: true,
            is_ssd: true,
            is_virtual: true,
            label: "Windows OS Partition (Protected)".into(),
        },
        PartitionInfo {
            disk_number: 1,
            disk_model: "Virtual NVMe Scratch SSD".into(),
            partition_number: 1,
            offset_bytes: 1024 * 1024,
            size_bytes: 128 * GB,
            is_opencache_gpt: true,
            is_system_disk: false,
            is_ssd: true,
            is_virtual: true,
            label: "OpenWinCache Dedicated Partition".into(),
        },
        PartitionInfo {
            disk_number: 1,
            disk_model: "Virtual NVMe Scratch SSD".into(),
            partition_number: 2,
            offset_bytes: 129 * GB,
            size_bytes: 870 * GB,
            is_opencache_gpt: false,
            is_system_disk: false,
            is_ssd: true,
            is_virtual: true,
            label: "FastSSD Data Partition".into(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwincache_protocol::{CacheMode, WorkloadProfile};

    #[test]
    fn delete_cache_file_only_removes_cache_files() {
        let dir = tempfile::tempdir().unwrap();
        let sb = openwincache_engine::superblock::SB_SIZE;
        let write = |name: &str, data: &[u8]| {
            let p = dir.path().join(name);
            std::fs::write(&p, data).unwrap();
            p
        };
        let blank = write("blank.owc", &openwincache_engine::superblock::blank_header());
        delete_verified_cache_file(&blank).unwrap();
        assert!(!blank.exists());
        for (name, data) in [
            ("empty.txt", Vec::new()),
            ("zeros.bin", vec![0u8; 2 * sb]),
            ("short.owc", openwincache_engine::superblock::blank_header()[..sb].to_vec()),
            ("hosts", b"127.0.0.1 localhost\r\n".repeat(1000)),
        ] {
            let p = write(name, &data);
            assert!(delete_verified_cache_file(&p).is_err(), "{name}");
            assert!(p.exists(), "{name}");
        }
        assert!(delete_verified_cache_file(dir.path()).is_err());
        assert_eq!(delete_verified_cache_file(&dir.path().join("missing")).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn sandbox_runtime_lifecycle_and_reconfigure() {
        let rt = ServiceRuntime::new(
            ServiceMode::Sandbox,
            false,
            None,
            SandboxDefaults {
                hdd_mb: 16,
                cache_mb: 8,
                hdd_latency_ms: 1,
                ssd_latency_us: 10,
                temp_file: false,
                port: 0,
            },
        );

        let st0 = rt.setup_state();
        assert!(!st0.configured);
        assert!(!st0.running);
        assert!(rt.engine().is_none());

        assert!(!rt.list_disks().unwrap().is_empty());
        assert!(!rt.list_volumes().unwrap().is_empty());
        assert!(rt.list_partitions().unwrap().iter().any(|p| p.is_opencache_gpt));

        // Configure CacheFile mode
        let cfg = SetupConfig {
            cache_backend: CacheBackendKind::CacheFile { path: r"E:\OpenWinCache\cache.owc".into() },
            target_hdd_disk: 2,
            target_hdd_label: "D: Games".into(),
            cache_size_gb: 32,
            cache_mode: CacheMode::WriteThrough,
            profile: WorkloadProfile::GamingAndApps,
            iscsi_port: 0,
            ram_cache_mib: 0,
            ..Default::default()
        };
        let msg = rt.apply_setup(cfg).unwrap();
        assert!(msg.contains("OpenWinCache active"));
        assert!(rt.setup_state().configured);
        assert!(rt.setup_state().running);
        assert!(rt.engine().is_some());

        // Resize works cleanly
        rt.resize_cache(64 * GB).unwrap();
        assert_eq!(rt.setup_state().config.unwrap().cache_size_gb, 64);

        // Reconfigure with CacheFile on the target HDD's own drive letter must be rejected!
        let bad_file = SetupConfig {
            cache_backend: CacheBackendKind::CacheFile { path: r"D:\OpenWinCache\cache.owc".into() },
            target_hdd_disk: 2,
            target_drive_letters: vec!["D:".into()],
            cache_size_gb: 16,
            iscsi_port: 0,
            ram_cache_mib: 0,
            ..Default::default()
        };
        assert!(rt.apply_setup(bad_file).is_err());

        // Reconfigure to DedicatedPartition mode (same disk as HDD should fail)
        let bad_part = SetupConfig {
            cache_backend: CacheBackendKind::DedicatedPartition { disk_number: 2, partition_number: 1 },
            target_hdd_disk: 2,
            iscsi_port: 0,
            ram_cache_mib: 0,
            ..Default::default()
        };
        assert!(rt.apply_setup(bad_part).is_err());

        let good_part = SetupConfig {
            cache_backend: CacheBackendKind::DedicatedPartition { disk_number: 1, partition_number: 1 },
            target_hdd_disk: 2,
            cache_size_gb: 128,
            iscsi_port: 0,
            ram_cache_mib: 0,
            ..Default::default()
        };
        rt.apply_setup(good_part).unwrap();
        assert!(rt.setup_state().running);

        // Deactivate clears state cleanly
        rt.deactivate().unwrap();
        assert!(!rt.setup_state().configured);
        assert!(!rt.setup_state().running);
        assert!(rt.engine().is_none());

        rt.shutdown();
    }

    #[test]
    fn failed_reconfigure_rolls_back_to_previous_running_instance() {
        // Bind a localhost port to force a deterministic startup failure on reconfigure.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = occupied.local_addr().unwrap().port();

        let rt = ServiceRuntime::new(
            ServiceMode::Sandbox,
            false,
            None,
            SandboxDefaults {
                hdd_mb: 16,
                cache_mb: 8,
                hdd_latency_ms: 1,
                ssd_latency_us: 10,
                temp_file: false,
                port: 0,
            },
        );

        let initial_cfg = SetupConfig {
            cache_backend: CacheBackendKind::CacheFile { path: r"E:\OpenWinCache\cache.owc".into() },
            target_hdd_disk: 2,
            target_hdd_label: "D: Games".into(),
            cache_size_gb: 8,
            cache_mode: CacheMode::WriteBack,
            profile: WorkloadProfile::Balanced,
            iscsi_port: 0,
            ram_cache_mib: 0,
            ..Default::default()
        };
        rt.apply_setup(initial_cfg).unwrap();
        assert!(rt.setup_state().running);
        assert_eq!(rt.setup_state().config.as_ref().unwrap().cache_size_gb, 8);

        // Attempt reconfigure onto an occupied port -> start_sandbox fails -> must auto-rollback to 8 GB!
        let failing_cfg = SetupConfig {
            cache_backend: CacheBackendKind::CacheFile { path: r"E:\OpenWinCache\cache.owc".into() },
            target_hdd_disk: 2,
            target_hdd_label: "D: Games".into(),
            cache_size_gb: 10,
            cache_mode: CacheMode::WriteBack,
            profile: WorkloadProfile::Balanced,
            iscsi_port: busy_port,
            ram_cache_mib: 0,
            ..Default::default()
        };
        assert!(rt.apply_setup(failing_cfg).is_err());

        // Previous 8 GB instance must still be running cleanly (never left bricked!).
        let st = rt.setup_state();
        assert!(st.running, "rollback must keep previous working cache running");
        assert!(st.last_error.is_none(), "healthy rolled-back instance must not leave stale wizard error");
        assert_eq!(st.config.as_ref().unwrap().cache_size_gb, 8);

        drop(occupied);
        rt.shutdown();
    }

    fn sandbox_runtime() -> Arc<ServiceRuntime> {
        ServiceRuntime::new(
            ServiceMode::Sandbox,
            false,
            None,
            SandboxDefaults {
                hdd_mb: 16,
                cache_mb: 8,
                hdd_latency_ms: 1,
                ssd_latency_us: 10,
                temp_file: false,
                port: 0,
            },
        )
    }

    fn cfg_on_port(port: u16) -> SetupConfig {
        SetupConfig {
            cache_backend: CacheBackendKind::CacheFile { path: r"E:\OpenWinCache\cache.owc".into() },
            target_hdd_disk: 2,
            cache_size_gb: 8,
            iscsi_port: port,
            ram_cache_mib: 0,
            ..Default::default()
        }
    }

    fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn saved_config_failing_at_boot_stays_configured_and_retries() {
        // The iSCSI port is busy at "boot", like a dependency that isn't ready yet.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let rt = sandbox_runtime();

        rt.start_saved_config(cfg_on_port(port), &[Duration::from_millis(50); 200]);
        let st = rt.setup_state();
        assert!(st.configured, "a saved config that failed to start must stay loaded");
        assert!(!st.running);
        assert!(st.starting, "UI must be told to wait instead of showing the wizard");
        assert!(st.last_error.is_some());

        drop(occupied); // dependency becomes ready
        assert!(wait_until(|| rt.setup_state().running), "boot retry never recovered");
        let st = rt.setup_state();
        assert!(!st.starting);
        assert!(st.last_error.is_none());
        rt.shutdown();
    }

    #[test]
    fn boot_retry_gives_up_with_config_and_error_kept() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port();
        let rt = sandbox_runtime();

        rt.start_saved_config(cfg_on_port(port), &[Duration::from_millis(10); 3]);
        assert!(wait_until(|| !rt.setup_state().starting), "boot retry never gave up");
        let st = rt.setup_state();
        assert!(st.configured && !st.running);
        assert!(st.last_error.is_some());
        assert_eq!(st.config.unwrap().iscsi_port, port);
        rt.shutdown();
    }

    #[test]
    fn user_apply_cancels_pending_boot_retry() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = occupied.local_addr().unwrap().port();
        let rt = sandbox_runtime();

        rt.start_saved_config(cfg_on_port(busy), &[Duration::from_secs(3600)]);
        assert!(rt.setup_state().starting);
        rt.apply_setup(cfg_on_port(0)).unwrap();
        let st = rt.setup_state();
        assert!(st.running && !st.starting);
        assert!(rt.boot_retry.lock().is_none());
        drop(occupied);
        rt.shutdown();
    }

    #[test]
    fn non_retryable_boot_error_fails_fast_without_waiting() {
        let rt = sandbox_runtime();
        let bad_cfg = SetupConfig {
            cache_backend: CacheBackendKind::CacheFile { path: String::new() },
            target_hdd_disk: 2,
            cache_size_gb: 8,
            ..Default::default()
        };
        // Even with huge retry delays, deterministic validation errors must fail immediately.
        rt.start_saved_config(bad_cfg, &[Duration::from_secs(3600); 3]);
        let st = rt.setup_state();
        assert!(st.configured && !st.running);
        assert!(!st.starting, "deterministic boot errors must not hold the UI on a spinner");
        assert!(st.last_error.is_some());
        assert!(rt.boot_retry.lock().is_none());
        rt.shutdown();
    }

    #[test]
    fn windows_disk_only_continues_on_the_cache_that_took_its_writes() {
        assert!(can_continue_session(false, IndexReloadReason::NoPersistedIndex));
        assert!(can_continue_session(false, IndexReloadReason::Reloaded));
        assert!(!can_continue_session(false, IndexReloadReason::FreshLayout));
        assert!(!can_continue_session(true, IndexReloadReason::Reloaded));
    }

    #[test]
    fn cache_file_paths_must_be_local_absolute() {
        for ok in [r"D:\cache.owc", r"d:/OWC/cache.owc", r"\\?\E:\x\cache.owc"] {
            assert!(is_local_absolute_drive_path(ok), "{ok}");
        }
        for bad in [
            r"\\10.0.0.1\share\cache.owc",
            r"\\?\UNC\host\share\cache.owc",
            r"\\.\PhysicalDrive0",
            r"config\SAM",
            r"C:cache.owc",
            r"D:\",
            r"D:\a\..\Windows\x.owc",
            r"D:\cache.owc:stream",
            r"D:\dir\",
            r"D:\CON\cache.owc",
            r"D:\nul.txt\cache.owc",
            r"D:\New.\cache.owc",
            r"D:\a \cache.owc",
            r"D:\a|b\cache.owc",
            r"D:\\cache.owc",
        ] {
            assert!(!is_local_absolute_drive_path(bad), "{bad}");
        }
    }

    #[test]
    fn retryable_boot_error_classifier() {
        assert!(!is_retryable_boot_error(&anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "free-space guardrail: 100 bytes free, need 200 + 300 reserved",
        ))));
        assert!(!is_retryable_boot_error(&anyhow::anyhow!(
            "cache file cannot reside on the target HDD disk"
        )));
        assert!(!is_retryable_boot_error(&anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "PhysicalDrive0 is protected (OS/boot/pagefile); refusing",
        ))));
        assert!(is_retryable_boot_error(&anyhow::anyhow!(
            "target hard drive (Disk 2, WDC) could not be found"
        )));
        assert!(is_retryable_boot_error(&anyhow::anyhow!(
            "MSiSCSI LoginIScsiTargetW failed (ISDSC_SERVICE_NOT_RUNNING)"
        )));
    }
}

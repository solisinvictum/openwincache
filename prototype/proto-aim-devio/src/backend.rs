// Disk backends behind a common trait.
//
// The DevIoDrv worker loop services client requests (READ/WRITE/UNMAP/ZERO)
// against a `DiskBackend`. Two implementations exist:
//
//   * `SparseBackend` - a sparse backing file (Phase 0/transport dummy). One
//     handle per worker, stateful file pointer, strictly sequential per worker.
//     Selected with `--dummy`.
//   * `EngineBackend` - the OpenWinCache `CacheEngine` (L1 RAM + L2 SSD cache in
//     front of an HDD block device). A single `Arc<CacheEngine>` is shared by
//     all workers (sync, thread-safe). This is the default.
//
// Geometry (capacity, sector size) for the engine path comes straight from the
// engine (`hdd_capacity()`, `sector_size()`), so the virtual disk Windows sees
// matches the HDD the engine caches.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::ptr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::rawdisk::{self, RawDiskDevice, RawSpec};

use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::backend::windows_disk::{CacheFileStore, DEFAULT_MIN_FREE_BYTES};
use openwincache_engine::{BlockDevice, CacheEngine, CacheStore, EngineConfig};
use openwincache_protocol::{CacheMode, EnginePolicy, RamFlushMode, WorkloadProfile, MAX_DEFER_WRITE_SECS};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, GetFileInformationByHandle, ReadFile, SetFilePointerEx, WriteFile,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_NORMAL,
    FILE_BEGIN, FILE_FLAG_WRITE_THROUGH, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_ALWAYS,
};
use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_ZERO_DATA};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::{last_err, logln, wide};

/// Logical disk the DevIoDrv server exposes. All offsets are absolute byte
/// offsets into the device; implementations must be correct for the worker
/// pool's usage (one backend instance per worker for `SparseBackend`, one
/// shared instance for `EngineBackend`).
pub trait DiskBackend {
    fn read(&self, offset: u64, buf: &mut [u8]) -> bool;
    fn write(&self, offset: u64, buf: &[u8]) -> bool;
    /// Discard / zero the given `(offset, len)` ranges (UNMAP/TRIM, WRITE SAME 0).
    fn unmap(&self, ranges: &[(u64, u64)]) -> bool;
    /// Make previously acknowledged writes durable (SYNCHRONIZE CACHE / flush).
    fn flush(&self);
}

// --------------------------------------------------------------- sparse file

/// Sparse-file dummy backend. One handle per worker (independent file pointer),
/// so no shared-pointer race; each worker services its requests sequentially.
pub struct SparseBackend {
    handle: HANDLE,
    size: u64,
}

// The handle is owned by exactly one worker thread for its whole lifetime.
unsafe impl Send for SparseBackend {}

impl SparseBackend {
    pub fn open(path: &str, size: u64, write_through: bool) -> SparseBackend {
        let mut flags = FILE_ATTRIBUTE_NORMAL;
        if write_through {
            flags |= FILE_FLAG_WRITE_THROUGH;
        }
        let h = unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_ALWAYS,
                flags,
                0 as HANDLE,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            eprintln!("CreateFileW('{}') failed: {}", path, last_err());
            std::process::exit(1);
        }
        SparseBackend { handle: h, size }
    }

    #[inline]
    fn in_bounds(&self, offset: u64, len: u64) -> bool {
        offset <= self.size && len <= self.size - offset
    }
    fn seek(&self, offset: u64) -> bool {
        let mut newpos: i64 = 0;
        unsafe { SetFilePointerEx(self.handle, offset as i64, &mut newpos, FILE_BEGIN) != 0 }
    }
    fn zero_one(&self, offset: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        if !self.in_bounds(offset, len) {
            return false;
        }
        let info = FILE_ZERO_DATA_INFORMATION {
            FileOffset: offset as i64,
            BeyondFinalZero: (offset + len) as i64,
        };
        let mut ret: u32 = 0;
        unsafe {
            DeviceIoControl(
                self.handle,
                FSCTL_SET_ZERO_DATA,
                &info as *const _ as *const c_void,
                std::mem::size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
                ptr::null_mut(),
                0,
                &mut ret,
                ptr::null_mut(),
            ) != 0
        }
    }
}

impl DiskBackend for SparseBackend {
    fn read(&self, offset: u64, buf: &mut [u8]) -> bool {
        let len = buf.len();
        if len as u64 > u32::MAX as u64 || !self.in_bounds(offset, len as u64) || !self.seek(offset) {
            return false;
        }
        let mut done: u32 = 0;
        let ok = unsafe {
            ReadFile(self.handle, buf.as_mut_ptr(), len as u32, &mut done, ptr::null_mut()) != 0
        };
        if !ok {
            return false;
        }
        // Sparse / short read past EOF: zero-fill the tail.
        if (done as usize) < len {
            buf[done as usize..].fill(0);
        }
        true
    }
    fn write(&self, offset: u64, buf: &[u8]) -> bool {
        let len = buf.len();
        if len as u64 > u32::MAX as u64 || !self.in_bounds(offset, len as u64) || !self.seek(offset) {
            return false;
        }
        let mut done: u32 = 0;
        unsafe {
            WriteFile(self.handle, buf.as_ptr(), len as u32, &mut done, ptr::null_mut()) != 0
                && done as usize == len
        }
    }
    fn unmap(&self, ranges: &[(u64, u64)]) -> bool {
        let mut all = true;
        for &(off, len) in ranges {
            if !self.zero_one(off, len) {
                all = false;
            }
        }
        all
    }
    fn flush(&self) {
        unsafe { FlushFileBuffers(self.handle) };
    }
}

impl Drop for SparseBackend {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.handle) };
    }
}

// ------------------------------------------------------------- OWC engine

/// The cache engine backend. A single engine is shared by all workers.
pub struct EngineBackend {
    engine: Arc<CacheEngine>,
}

impl EngineBackend {
    pub fn new(engine: Arc<CacheEngine>) -> EngineBackend {
        EngineBackend { engine }
    }
}

impl DiskBackend for EngineBackend {
    fn read(&self, offset: u64, buf: &mut [u8]) -> bool {
        match self.engine.read(offset, buf) {
            Ok(()) => true,
            Err(e) => {
                logln(&format!("engine.read(off={}, len={}) failed: {}", offset, buf.len(), e));
                false
            }
        }
    }
    fn write(&self, offset: u64, buf: &[u8]) -> bool {
        match self.engine.write(offset, buf, false) {
            Ok(()) => true,
            Err(e) => {
                logln(&format!("engine.write(off={}, len={}) failed: {}", offset, buf.len(), e));
                false
            }
        }
    }
    fn unmap(&self, ranges: &[(u64, u64)]) -> bool {
        match self.engine.unmap(ranges) {
            Ok(_) => true,
            Err(e) => {
                logln(&format!("engine.unmap({} ranges) failed: {}", ranges.len(), e));
                false
            }
        }
    }
    fn flush(&self) {
        if let Err(e) = self.engine.sync_cache() {
            logln(&format!("engine.sync_cache() failed: {}", e));
        }
    }
}

/// Persistent file-backed HDD. Unlike the temp-file `VirtualDisk` (delete-on-
/// close), this opens a real file and never truncates it, so the disk image
/// survives a stop/start and a reboot. `seek_read`/`seek_write` are positioned
/// (no shared file pointer), so a single `Arc` is safe across all workers.
pub struct PersistentHdd {
    file: File,
    capacity: u64,
    sector: u32,
    fingerprint: u64,
}

impl PersistentHdd {
    pub fn open(path: &str, capacity: u64, sector: u32) -> io::Result<PersistentHdd> {
        // share_mode(0): open the backing image exclusively so a second process
        // (e.g. another server instance pointed at the same --hdd-file) cannot
        // open it concurrently and corrupt it with interleaved writes.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .share_mode(0)
            .open(path)?;
        // Grow to capacity on first use; never shrink (keep existing user data). A
        // larger existing file is left as-is; the engine only addresses `capacity`.
        if file.metadata()?.len() < capacity {
            file.set_len(capacity)?;
        }
        let fingerprint = file_identity_fingerprint(&file, capacity)?;
        Ok(PersistentHdd { file, capacity, sector, fingerprint })
    }
    fn in_bounds(&self, offset: u64, len: usize) -> bool {
        offset.checked_add(len as u64).map_or(false, |end| end <= self.capacity)
    }
}

impl BlockDevice for PersistentHdd {
    fn capacity_bytes(&self) -> u64 {
        self.capacity
    }
    fn sector_size(&self) -> u32 {
        self.sector
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if !self.in_bounds(offset, buf.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "read beyond end of device"));
        }
        let mut done = 0;
        while done < buf.len() {
            let n = self.file.seek_read(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                buf[done..].fill(0); // sparse hole past the written tail
                break;
            }
            done += n;
        }
        Ok(())
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        if !self.in_bounds(offset, buf.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "write beyond end of device"));
        }
        let mut done = 0;
        while done < buf.len() {
            let n = self.file.seek_write(&buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short write to backing file"));
            }
            done += n;
        }
        Ok(())
    }
    fn flush(&self) -> io::Result<()> {
        self.file.sync_all()
    }
    fn is_virtual(&self) -> bool {
        true
    }
    fn disk_fingerprint(&self) -> u64 {
        self.fingerprint
    }
}

/// Identity of a backing image: volume serial + NTFS file index (+ capacity). Stable across
/// reboots, renames and drive-letter changes, but different for another image of the same
/// size, so a warm cache with dirty write-back data is never replayed onto the wrong image.
fn file_identity_fingerprint(file: &File, capacity: u64) -> io::Result<u64> {
    use std::os::windows::io::AsRawHandle;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    // FNV-1a over the identity fields; never 0 (0 means "no fingerprint" to the engine).
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in b"OWC-FILE-HDD"
        .iter()
        .copied()
        .chain(info.dwVolumeSerialNumber.to_le_bytes())
        .chain(index.to_le_bytes())
        .chain(capacity.to_le_bytes())
    {
        h = (h ^ b as u64).wrapping_mul(0x0100_0000_01b3);
    }
    Ok(h.max(1))
}

/// Persistent SSD cache store: the engine's own `CacheFileStore` (FILE_FLAG_NO_BUFFERING,
/// exclusive share=0, preallocated, free-space guardrail) wrapped with a "written since last
/// flush" flag for the flush tick.
///
/// Why NO_BUFFERING: DevIoDrv completes IRP_MJ_FLUSH_BUFFERS locally and never forwards it
/// (DEVIODRV-PROTOCOL.md section 8), so in write-back an OS flush can never reach us. With
/// unbuffered IO an acknowledged write has left the Windows cache manager before the ACK and
/// survives a bluescreen; the flush tick (`spawn_flush_tick`) then issues FlushFileBuffers
/// about once a second so the SSD's volatile write cache is bounded to ~1 s on power loss.
/// The on-disk layout (A/B superblocks, persisted index, WB journal) is unchanged versus the
/// former buffered store, so an existing warm cache.owc still reloads.
pub struct DurableCacheStore {
    inner: CacheFileStore,
    written: AtomicBool,
}

impl DurableCacheStore {
    pub fn open(path: &str, capacity: u64) -> io::Result<DurableCacheStore> {
        // Same contract as before: the file ends up exactly `capacity` (rounded down to 4 KiB)
        // long; a warm file of the right size is left untouched.
        let inner = CacheFileStore::open(Path::new(path), capacity, DEFAULT_MIN_FREE_BYTES, false)?;
        Ok(DurableCacheStore { inner, written: AtomicBool::new(false) })
    }
}

impl CacheStore for DurableCacheStore {
    fn capacity_bytes(&self) -> u64 {
        self.inner.capacity_bytes()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        let r = self.inner.write_at(offset, buf);
        // Set after the write so a tick that clears the flag concurrently cannot miss it.
        self.written.store(true, Ordering::Release);
        r
    }
    fn write_batch(&self, ops: &[(u64, &[u8])]) -> io::Result<()> {
        let r = self.inner.write_batch(ops);
        self.written.store(true, Ordering::Release);
        r
    }
    fn flush(&self) -> io::Result<()> {
        // Clear before flushing: a write that lands during FlushFileBuffers re-arms the flag
        // and is picked up by the next tick. On failure re-arm it so the next tick retries
        // instead of leaving acknowledged data in the device cache until the next write.
        self.written.store(false, Ordering::Release);
        let r = self.inner.flush();
        if r.is_err() {
            self.written.store(true, Ordering::Release);
        }
        r
    }
}

/// Flush the SSD cache file roughly every `FLUSH_TICK`, but only when something was written
/// since the last flush (idle cache = no flush traffic). Runs for the life of the process.
pub const FLUSH_TICK: Duration = Duration::from_secs(1);

pub fn spawn_flush_tick(store: Arc<DurableCacheStore>) {
    std::thread::Builder::new()
        .name("owc-flush-tick".into())
        .spawn(move || loop {
            std::thread::sleep(FLUSH_TICK);
            if store.written.load(Ordering::Acquire) {
                if let Err(e) = store.flush() {
                    logln(&format!("flush tick: cache file flush failed: {}", e));
                }
            }
        })
        .expect("spawn flush tick thread");
}

/// Stable external-state token for the persistent cache. The engine only
/// reloads a persisted index when this token matches the one stamped at the
/// last clean shutdown (`IndexReloadReason::ExternalStateMismatch` otherwise).
/// Our backing file is private to the engine - nothing changes it externally -
/// so a fixed constant correctly means "backing unchanged since last run". It
/// must never vary per launch (a timestamp/PID here would discard the cache).
///
/// Raw whole-disk backing does NOT use this constant: a physical disk can change
/// out-of-band, so its token is derived from the disk identity + on-disk marker
/// (see `rawdisk::identity_token`). This constant stays for the file-backed HDD.
const OWC_STATE_TOKEN: u64 = 0x4f57_4341_0000_0001; // 'OWCA' + 1

/// Where the cached HDD lives.
pub enum HddSource<'a> {
    /// Temp-file `VirtualDisk`, deleted on close.
    Ephemeral,
    /// Persistent image file (`--hdd-file`).
    File(&'a str),
    /// Real physical disk selected by serial + exact size (`--raw-disk-serial/-size`).
    Raw(RawSpec<'a>),
}

/// The claimed raw disk, kept so the shutdown path can stamp its marker clean after
/// the engine shut down (the engine owns its own `Arc` to the same device).
static RAW_DEV: OnceLock<Arc<RawDiskDevice>> = OnceLock::new();

/// After a successful `engine.shutdown()`: mark the raw disk's identity marker clean.
/// No-op (Ok) for non-raw backends. The error is returned so the shutdown is not
/// reported as clean when the marker could not be stamped.
pub fn raw_mark_clean() -> io::Result<()> {
    if let Some(dev) = RAW_DEV.get() {
        match dev.mark_clean() {
            Ok(()) => logln("rawdisk: marker stamped clean"),
            Err(e) => {
                logln(&format!("rawdisk: stamping marker clean failed: {}", e));
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Smallest accepted `--max-dirty` (smaller values are raised to this).
pub const MIN_MAX_DIRTY_BYTES: u64 = 16 * 1024 * 1024;

/// Cache behaviour selected on the command line (Phase 2 M2).
pub struct EngineOpts {
    pub cache_mode: CacheMode,
    pub profile: WorkloadProfile,
    /// Override of the profile's defer-write delay (clamped to `MAX_DEFER_WRITE_SECS`).
    pub defer_write_secs: Option<u32>,
    /// Override of the profile's write-back dirty limit.
    pub max_dirty_bytes: Option<u64>,
    /// Override of the drain-time limit for dirty data (seconds, `0` = off).
    pub max_dirty_drain_secs: Option<u32>,
    /// RAM deferred writes (PrimoCache-style "Deferred Write" on the L1): writes are acknowledged
    /// from RAM and flushed later. Opt-in: acknowledged data in RAM is lost on a crash or power
    /// loss, and flush requests give no durability guarantee while it is on.
    pub ram_defer_write: bool,
    /// Share of the L1 usable for deferred data, in percent (engine clamps to 5..=95).
    pub ram_write_pct: Option<u8>,
    /// Target age of deferred data before it is flushed, in seconds.
    pub ram_defer_latency_secs: Option<u32>,
    /// When deferred writes are flushed (only effective with `ram_defer_write`).
    pub ram_flush_mode: RamFlushMode,
}

impl Default for EngineOpts {
    fn default() -> Self {
        EngineOpts {
            cache_mode: CacheMode::WriteThrough,
            profile: WorkloadProfile::Balanced,
            defer_write_secs: None,
            max_dirty_bytes: None,
            max_dirty_drain_secs: None,
            ram_defer_write: false,
            ram_write_pct: None,
            ram_defer_latency_secs: None,
            ram_flush_mode: RamFlushMode::default(),
        }
    }
}

/// One-line engine telemetry for the periodic / shutdown log.
pub fn telemetry_line(engine: &CacheEngine) -> String {
    let t = engine.telemetry();
    format!(
        "telemetry: mode={:?} profile={:?} dirty={} B journal_fill={:.1}% ssd_w={} B hdd_w={} B ssd_r={} B hdd_r={} B hit={:.1}% used={} B flusher={:.1} MB/s \
         promo={} promo_drop={} seq_bypass={} evict={} \
         l1_used={} B l1_hit_b={} B l1_fills={} l1_dirty={} B l1_deferred_b={} B l1_flushed_b={} B l1_flush_err={} \
         est_drain={:.1}s dirty_runs={} drain_seek_us={} drain_seq={:.0} MB/s",
        t.cache_mode, t.profile, t.dirty_bytes, t.journal_fill_pct, t.bytes_written_to_ssd,
        t.bytes_written_to_hdd, t.bytes_read_from_ssd, t.bytes_read_from_hdd, t.hit_rate_pct,
        t.cache_used_bytes, t.flusher_rate_mb_s,
        // Appended fields: scripts parse `key=N` and match the first occurrence.
        t.promotions, t.promotions_dropped, t.sequential_bypasses, t.evictions,
        t.ram.used_bytes, t.ram.hit_bytes, t.ram.fills, t.ram.dirty_bytes, t.ram.deferred_bytes,
        t.ram.flushed_bytes, t.ram.flush_errors,
        t.est_drain_secs, t.dirty_runs, t.drain_seek_us, t.drain_seq_mb_s
    )
}

/// Set once the engine has shut down: the telemetry thread stops logging.
pub static TELEMETRY_STOP: AtomicBool = AtomicBool::new(false);

/// Log `telemetry_line` every `every` until `TELEMETRY_STOP`.
pub fn spawn_telemetry_log(engine: Arc<CacheEngine>, every: Duration) {
    std::thread::Builder::new()
        .name("owc-telemetry".into())
        .spawn(move || loop {
            std::thread::sleep(every);
            if TELEMETRY_STOP.load(Ordering::Acquire) {
                break;
            }
            logln(&telemetry_line(&engine));
        })
        .expect("spawn telemetry thread");
}

/// Build a `CacheEngine` over sandbox backends. The HDD is either a persistent
/// file (`hdd_file = Some`, survives stop/start + reboot) or an ephemeral
/// temp-file `VirtualDisk`. The SSD cache store is either persistent
/// (`cache_file = Some`, keeps the cache WARM across a restart) or an ephemeral
/// `VirtualCacheStore` (cold after restart). For a warm cache across reboots use
/// both a persistent HDD and a persistent cache file.
///
/// `size`   = logical disk capacity (= HDD capacity the engine exposes),
/// `sector` = sector size, `cache_bytes` = SSD cache capacity,
/// `ram_bytes` = L1 RAM read-cache size (0 disables it),
/// `hdd` = where the HDD lives (for `Raw`, `size`/`sector` are ignored: the
/// exposed size and logical sector come from the disk),
/// `cache_file` = persistent SSD cache path, or None for an ephemeral temp file.
pub fn build_engine(
    size: u64,
    sector: u32,
    cache_bytes: u64,
    ram_bytes: u64,
    hdd_src: HddSource,
    cache_file: Option<&str>,
    opts: &EngineOpts,
) -> Arc<CacheEngine> {
    let mut token = OWC_STATE_TOKEN;
    let hdd: Arc<dyn BlockDevice> = match hdd_src {
        HddSource::Raw(spec) => {
            let dev = rawdisk::claim(&spec).unwrap_or_else(|e| {
                eprintln!("raw disk claim failed: {}", e);
                logln(&format!("raw disk claim failed: {}", e));
                std::process::exit(1);
            });
            token = dev.token();
            let _ = RAW_DEV.set(dev.clone());
            dev
        }
        HddSource::File(path) => Arc::new(PersistentHdd::open(path, size, sector).unwrap_or_else(|e| {
            eprintln!("PersistentHdd::open('{}') failed: {}", path, e);
            std::process::exit(1);
        })),
        HddSource::Ephemeral => Arc::new(
            VirtualDisk::new(VirtualDiskConfig {
                capacity_bytes: size,
                sector_size: sector,
                backing: Backing::TempFile,
                ..Default::default()
            })
            .unwrap_or_else(|e| {
                eprintln!("VirtualDisk::new failed: {}", e);
                std::process::exit(1);
            }),
        ),
    };
    let ssd: Arc<dyn CacheStore> = match cache_file {
        Some(path) => {
            let store = Arc::new(DurableCacheStore::open(path, cache_bytes).unwrap_or_else(|e| {
                eprintln!("cache file open('{}') failed: {}", path, e);
                logln(&format!("cache file open('{}') failed: {}", path, e));
                std::process::exit(1);
            }));
            spawn_flush_tick(store.clone());
            store
        }
        None => Arc::new(
            VirtualCacheStore::new(VirtualCacheConfig {
                capacity_bytes: cache_bytes,
                backing: Backing::TempFile,
                ..Default::default()
            })
            .unwrap_or_else(|e| {
                eprintln!("VirtualCacheStore::new failed: {}", e);
                std::process::exit(1);
            }),
        ),
    };
    let mut policy = EnginePolicy::for_profile(opts.profile);
    if let Some(secs) = opts.defer_write_secs {
        policy.defer_write_secs = secs.min(MAX_DEFER_WRITE_SECS);
    }
    if let Some(max) = opts.max_dirty_bytes {
        // Lower bound: below a few MiB every write-back append turns into a synchronous
        // flush (and max/4*3 degenerates), which is never what a user wants.
        policy.max_dirty_bytes = max.max(MIN_MAX_DIRTY_BYTES);
    }
    if let Some(secs) = opts.max_dirty_drain_secs {
        policy.max_dirty_drain_secs = secs;
    }
    let defaults = EngineConfig::default();
    let cfg = EngineConfig {
        cache_mode: opts.cache_mode,
        policy,
        ram_cache_bytes: ram_bytes,
        // RAM deferred writes only on explicit request (--ram-defer-write): the engine then ACKs
        // writes that live only in RAM and loses them on a crash or power loss.
        ram_defer_write: opts.ram_defer_write && ram_bytes > 0,
        ram_write_pct: opts.ram_write_pct.unwrap_or(defaults.ram_write_pct),
        ram_defer_latency: opts
            .ram_defer_latency_secs
            .map_or(defaults.ram_defer_latency, |s| Duration::from_secs(s as u64)),
        ram_flush_mode: opts.ram_flush_mode,
        // Stable token so a persistent cache reloads warm instead of being
        // rejected as externally changed (raw disk: identity token, see rawdisk.rs).
        external_state_token: token,
        ..Default::default()
    };
    CacheEngine::new(hdd, ssd, cfg).unwrap_or_else(|e| {
        eprintln!("CacheEngine::new failed: {}", e);
        std::process::exit(1);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_store_roundtrip_flag_and_reopen() {
        let dir = std::env::temp_dir().join(format!("owc-dcs-{}", std::process::id()));
        let path = dir.join("cache.owc");
        let p = path.to_string_lossy().to_string();
        let cap = 2 * 1024 * 1024 + 123; // rounded down to 4 KiB
        {
            let s = DurableCacheStore::open(&p, cap).unwrap();
            assert_eq!(s.capacity_bytes(), 2 * 1024 * 1024);
            assert!(!s.written.load(Ordering::Acquire));
            // unaligned length/offset must work through the engine's AlignedIo bounce
            let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
            s.write_at(8192 + 100, &data).unwrap();
            assert!(s.written.load(Ordering::Acquire));
            s.flush().unwrap();
            assert!(!s.written.load(Ordering::Acquire));
            let mut back = vec![0u8; data.len()];
            s.read_at(8192 + 100, &mut back).unwrap();
            assert_eq!(back, data);
            assert!(s.write_at(2 * 1024 * 1024 - 10, &[0u8; 20]).is_err());
        }
        // reopen (warm path): same size -> content preserved
        let s = DurableCacheStore::open(&p, cap).unwrap();
        let mut back = vec![0u8; 5000];
        s.read_at(8192 + 100, &mut back).unwrap();
        assert_eq!(back[4999], (4999 % 251) as u8);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

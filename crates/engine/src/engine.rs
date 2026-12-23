//! Top-level CacheEngine coordinating read cache, write-back journal, flusher, sketch, and rules.

use crate::aligned::{with_tls_aligned_buf, AlignedBuffer, AlignedBufferPool, PooledBuffer};
use crate::eviction::{CacheHit, PrewarmEvictCursor, S3FifoCache};
use crate::flusher::{coalesce_batch, FlusherContext, TrickleFlusher};
use crate::journal::WriteBackJournal;
use crate::ram_cache::{
    max_ram_cache_bytes, FlushSnap, RamCache, WriteToken, MAX_WRITE_PCT, MIN_RAM_CACHE_BYTES, MIN_WRITE_PCT, SECTOR,
};
use crate::ram_flusher::{flush_plan, FlushInput, RamFlushMode, RamFlusher, RamFlusherCtl, Tick, IDLE_AFTER_MS};
use crate::regions::RegionTracker;
use crate::rules::{
    query_file_extents, scan_prewarm_candidates, PrewarmSource, RuleAction, RuleEngine,
};
use crate::seq_detect::{readahead_blocks, should_cache_read, SequentialDetector};
use crate::sketch::FrequencySketch;
use crate::superblock::{
    Superblock, SuperblockManager, FLAG_CLEAN_SHUTDOWN, FLAG_WRITE_BACK, IDX_FLAG_CRASH_SAFE,
    IDX_FLAG_VALID, INDEX_ENTRY_BYTES, INDEX_HEADER_BYTES, SB_VERSION,
    SB_VERSION_V1,
};
use crate::traits::{BlockDevice, CacheStore};
use openwincache_protocol::{
    CacheMode, CacheRule, CacheRuleKind, EnginePolicy, PrewarmPhase, PrewarmStatus, RamCacheStatus, ServiceMode,
    TelemetrySnapshot, WorkloadProfile,
};
use parking_lot::{Condvar, Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Longest a periodic index checkpoint is put off: when there is nothing on the SSD yet, and before
/// checking again whether an unneeded checkpoint became worthwhile.
const CHECKPOINT_RECHECK: Duration = Duration::from_secs(300);
/// How long a checkpoint waits for HDD writes that were already running when it started.
const CHECKPOINT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const VERSION_STRIPES: usize = 4096;
const PROMO_QUEUE_CAP: usize = 256;
const MAX_SKETCH_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum number of contiguous 64 KiB blocks read in a single sequential HDD batch during pre-warm (1 MiB).
const PREWARM_BATCH_BLOCKS: usize = 16;

/// Computes a stable, non-zero 64-bit fingerprint for a physical HDD.
///
/// Prefers partition-table identity (`disk_guid`: GPT GUID or MBR signature) + capacity because
/// those live on the disk itself and survive SATA/USB/controller changes. Falls back to hardware
/// serial + capacity, then model + capacity. Returns `0` only if all inputs are empty/zero.
pub fn compute_hdd_fingerprint(guid: &str, serial: &str, model: &str, size_bytes: u64) -> u64 {
    let g = guid.trim();
    let s = serial.trim();
    let m = model.trim();
    if g.is_empty() && s.is_empty() && m.is_empty() && size_bytes == 0 {
        return 0;
    }
    // FNV-1a 64-bit hash of the strongest stable identifier + exact capacity.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    };
    if !g.is_empty() {
        feed(b"guid:");
        feed(g.to_ascii_lowercase().as_bytes());
    } else if !s.is_empty() {
        feed(b"serial:");
        feed(s.to_ascii_lowercase().as_bytes());
    } else {
        feed(b"model:");
        feed(m.to_ascii_lowercase().as_bytes());
    }
    feed(b":size:");
    feed(&size_bytes.to_le_bytes());
    h.max(1)
}

/// Inspects an existing cache store to determine whether it contains uncommitted Write-Back
/// journal records that have not yet been flushed to the HDD.
pub fn store_has_dirty_journal(ssd: Arc<dyn CacheStore>) -> io::Result<bool> {
    let sb_mgr = SuperblockManager::new(ssd.clone());
    let Some(old) = sb_mgr.load()? else {
        return Ok(false);
    };
    if old.journal_size == 0 || old.block_size == 0 {
        return Ok(false);
    }
    if !journal_geometry_sane(&old, ssd.capacity_bytes()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "cache superblock has an invalid journal geometry"));
    }
    let j = WriteBackJournal::recover(
        ssd,
        old.journal_offset,
        old.journal_size,
        old.block_size as u64,
        old.journal_head,
        old.flushed_seq,
        u64::MAX,
    )?;
    Ok(j.has_dirty())
}

/// Writes any pending write-back data in `ssd` to `hdd`. Must be called before `ssd` is resized or
/// abandoned for another cache store, which would otherwise lose that data. Fails without touching the
/// HDD if the data belongs to a different disk.
pub fn flush_pending_writes(ssd: Arc<dyn CacheStore>, hdd: &dyn BlockDevice) -> io::Result<()> {
    let sb_mgr = SuperblockManager::new(ssd.clone());
    match sb_mgr.load()? {
        Some(sb) if belongs_to_other_hdd(&sb, hdd) => refuse_foreign_journal(ssd, &sb),
        Some(sb) => drain_journal(ssd, hdd, &sb_mgr, sb),
        None => Ok(()),
    }
}

fn belongs_to_other_hdd(sb: &Superblock, hdd: &dyn BlockDevice) -> bool {
    let fp = hdd.disk_fingerprint();
    // A zeroed identity field is only a wildcard in legacy v1 superblocks, which may lack it. A disk
    // that reports no fingerprint (0) is not one: its data must not be replayed onto it.
    let legacy = sb.version == SB_VERSION_V1;
    (sb.hdd_fingerprint != fp && !(legacy && sb.hdd_fingerprint == 0))
        || (sb.hdd_capacity != hdd.capacity_bytes() && !(legacy && sb.hdd_capacity == 0))
}

fn refuse_foreign_journal(ssd: Arc<dyn CacheStore>, sb: &Superblock) -> io::Result<()> {
    if sb.journal_size == 0 {
        return Ok(());
    }
    check_journal_geometry(sb, ssd.capacity_bytes())?;
    let journal = WriteBackJournal::recover(
        ssd,
        sb.journal_offset,
        sb.journal_size,
        sb.block_size.max(4096) as u64,
        sb.journal_head,
        sb.flushed_seq,
        // Records of another disk are never replayed here, only detected.
        u64::MAX,
    )?;
    if journal.has_dirty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cache store contains unflushed write-back data for a different target disk; refusing to replay onto the wrong drive",
        ));
    }
    Ok(())
}

/// Replays a dirty journal onto the HDD without a running engine.
fn drain_journal(
    ssd: Arc<dyn CacheStore>,
    hdd: &dyn BlockDevice,
    sb_mgr: &SuperblockManager,
    mut sb: Superblock,
) -> io::Result<()> {
    if sb.journal_size == 0 {
        return Ok(());
    }
    check_journal_geometry(&sb, ssd.capacity_bytes())?;
    let journal = WriteBackJournal::recover(
        ssd,
        sb.journal_offset,
        sb.journal_size,
        sb.block_size as u64,
        sb.journal_head,
        sb.flushed_seq,
        hdd.capacity_bytes(),
    )?;
    if !journal.has_dirty() {
        return Ok(());
    }
    // These writes are not tracked per region, so forget the read-cache index before the first one.
    sb.clear_index();
    sb_mgr.write(&mut sb)?;
    let cap = hdd.capacity_bytes();
    while let Some(batch) = journal.peek_batch(1024 * 1024)? {
        if batch
            .items
            .iter()
            .any(|it| it.hdd_offset.checked_add(it.data.len() as u64).map_or(true, |e| e > cap))
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "journal record beyond disk capacity"));
        }
        for (off, data) in &coalesce_batch(&batch.items) {
            hdd.write_at(*off, data)?;
        }
        hdd.flush()?;
        let comp = journal.plan_completion(&batch);
        sb.flushed_seq = comp.flushed_seq;
        sb.journal_head = comp.head_l;
        sb_mgr.write(&mut sb)?;
        journal.complete(&batch, &comp);
    }
    Ok(())
}

/// Returns the up to 4 byte offsets (each 4 KiB wide) sampled by [`compute_hdd_state_hash`].
fn hdd_state_sample_offsets(cap: u64) -> ([u64; 4], usize) {
    let mut sample_offsets = [0u64; 4];
    let mut n = 0usize;
    if cap >= 4096 {
        sample_offsets[n] = 0;
        n += 1;
    }
    if cap >= 8192 {
        sample_offsets[n] = 4096;
        n += 1;
    }
    if cap >= 2 * 1024 * 1024 {
        sample_offsets[n] = 1024 * 1024;
        n += 1;
    }
    if cap >= 16 * 1024 {
        let tail = (cap / 4096).saturating_sub(1) * 4096;
        if sample_offsets[..n].iter().all(|&o| o != tail) {
            sample_offsets[n] = tail;
            n += 1;
        }
    }
    (sample_offsets, n)
}

/// Returns `true` if the byte range `[offset, offset + len)` overlaps any 4 KiB region sampled
/// by [`compute_hdd_state_hash`]. Used to avoid unnecessary full-platter HDD seeks when writes
/// only touch normal file data far from partition/VBR/GPT headers.
pub(crate) fn overlaps_hdd_state_samples(cap: u64, offset: u64, len: u64) -> bool {
    if len == 0 {
        return false;
    }
    let end = offset.saturating_add(len);
    let (offsets, n) = hdd_state_sample_offsets(cap);
    for &s in &offsets[..n] {
        let s_end = s.saturating_add(4096);
        if offset < s_end && end > s {
            return true;
        }
    }
    false
}

/// Computes a fast, deterministic 64-bit state hash of key metadata regions on `hdd`
/// (MBR/protective MBR, GPT header, standard 1 MiB partition VBR, and backup GPT header).
///
/// Used alongside `hdd_fingerprint` and optional OS-level NTFS USN tokens to detect out-of-band
/// disk modifications across restarts in <2 ms.
pub fn compute_hdd_state_hash(hdd: &dyn BlockDevice) -> io::Result<u64> {
    let cap = hdd.capacity_bytes();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |hash: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *hash ^= b as u64;
            *hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    };
    feed(&mut h, &cap.to_le_bytes());

    let (sample_offsets, n) = hdd_state_sample_offsets(cap);
    let mut buf = AlignedBuffer::new(4096);
    for &off in &sample_offsets[..n] {
        hdd.read_at(off, &mut buf)?;
        feed(&mut h, &off.to_le_bytes());
        feed(&mut h, &buf);
    }
    Ok(h.max(1))
}

/// Diagnostic outcome explaining why startup reloaded or discarded the persisted read-cache index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexReloadReason {
    /// The persisted index was reloaded (after a crash: minus the blocks in regions written since).
    Reloaded,
    FreshLayout,
    NoPersistedIndex,
    UncleanAfterWrite,
    DirtyJournal,
    HddStateChanged,
    ExternalStateMismatch,
    CorruptOrInvalidIndex,
}

#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub service_mode: ServiceMode,
    pub cache_mode: CacheMode,
    pub policy: EnginePolicy,
    pub iscsi_endpoint: String,
    pub fg_idle_gap: Duration,
    /// Optional OS-level external volume state token (e.g. NTFS USN journal hash or offline-reboot
    /// sentinel) captured before offlining the HDD. Must match the token persisted on shutdown to
    /// reload the read-cache index.
    pub external_state_token: u64,
    /// Optional token stamped into the running superblock and periodic checkpoints once this engine
    /// holds exclusive ownership of the offline HDD (e.g. `TOKEN_OFFLINE_REBOOT`), so a read-only
    /// crash after a manual restart still reloads cleanly on the next boot. Defaults to
    /// `external_state_token` when `None`.
    pub running_state_token: Option<u64>,
    /// Interval between background read-cache index checkpoints (`Duration::ZERO` disables).
    pub checkpoint_interval: Duration,
    /// Size of the RAM level-1 cache in bytes (0 disables it). Clamped to half the physical RAM.
    pub ram_cache_bytes: u64,
    /// Lock the RAM cache into physical memory (`VirtualLock`); falls back to smaller/unlocked.
    pub ram_cache_lock: bool,
    /// Acknowledge writes from the RAM L1 and flush them later (needs `ram_cache_bytes > 0`).
    /// SYNCHRONIZE CACHE and FUA give no durability guarantee while this is on.
    pub ram_defer_write: bool,
    /// Share of the L1 usable for deferred (dirty) data, in percent (5..=95).
    pub ram_write_pct: u8,
    /// Target age of deferred data before it is flushed (1 s ..= [`MAX_RAM_DEFER_LATENCY`]).
    pub ram_defer_latency: Duration,
    /// When deferred writes are flushed.
    pub ram_flush_mode: RamFlushMode,
    /// Intelligent/Buffer: threshold flushes also while the disk is busy.
    pub ram_flush_ignore_idle: bool,
    /// Flushed blocks are reused first (free-on-written).
    pub ram_free_on_written: bool,
}

/// Default write share of the L1 for deferred writes.
pub const DEFAULT_RAM_WRITE_PCT: u8 = 25;
/// Default flush latency of deferred writes.
pub const DEFAULT_RAM_DEFER_LATENCY: Duration = Duration::from_secs(10);
/// Upper bound of the deferred-write latency.
pub const MAX_RAM_DEFER_LATENCY: Duration = Duration::from_secs(3600);
/// Deferred-write flush runs: at most this many contiguous blocks under one set of gates.
const L1_FLUSH_RUN_BLOCKS: u64 = 16;
/// Bytes written per durability barrier during a flush round.
const L1_FLUSH_BATCH_BYTES: usize = 32 * 1024 * 1024;
/// Longest time a write waits for write space before falling back to a lower-tier write.
const L1_SPACE_WAIT: Duration = Duration::from_secs(1);
/// Run length from which a sequential stream counts as a scan for L1 admission.
const L1_SCAN_MIN_RUN: u64 = 256 * 1024;
/// Largest merged-read scratch buffer kept per thread between requests.
const L1_SPAN_SCRATCH_KEEP: usize = 4 * 1024 * 1024;

thread_local! {
    /// Per-thread buffer for merged L1-miss reads (see `Engine::read_l1_miss_run`).
    static L1_SPAN_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            service_mode: ServiceMode::Sandbox,
            cache_mode: CacheMode::WriteThrough,
            policy: EnginePolicy::default(),
            iscsi_endpoint: "127.0.0.1:3260".into(),
            fg_idle_gap: Duration::from_millis(15),
            external_state_token: 0,
            running_state_token: None,
            checkpoint_interval: Duration::from_secs(1800),
            ram_cache_bytes: 0,
            ram_cache_lock: true,
            ram_defer_write: false,
            ram_write_pct: DEFAULT_RAM_WRITE_PCT,
            ram_defer_latency: DEFAULT_RAM_DEFER_LATENCY,
            ram_flush_mode: RamFlushMode::default(),
            ram_flush_ignore_idle: false,
            ram_free_on_written: false,
        }
    }
}

#[derive(Default)]
pub struct TelemetryCounters {
    pub read_hits: AtomicU64,
    pub read_misses: AtomicU64,
    pub write_hits: AtomicU64,
    pub write_misses: AtomicU64,
    pub dirty_hits: AtomicU64,
    pub sequential_bypasses: AtomicU64,
    pub promotions: AtomicU64,
    pub promotions_dropped: AtomicU64,
    pub bytes_read_from_ssd: AtomicU64,
    pub bytes_read_from_hdd: AtomicU64,
    pub bytes_written_to_ssd: AtomicU64,
    pub bytes_written_to_hdd: AtomicU64,
    pub ssd_latency_ewma_us: AtomicU64,
    pub active_iscsi_sessions: AtomicUsize,
}

impl TelemetryCounters {
    fn record_ssd_latency(&self, us: u64) {
        let prev = self.ssd_latency_ewma_us.load(Ordering::Relaxed);
        let next = if prev == 0 { us } else { (prev * 7 + us) / 8 };
        self.ssd_latency_ewma_us.store(next, Ordering::Relaxed);
    }
}

struct PromoTask {
    block: u64,
    pinned: bool,
    freq_hint: u8,
    /// Optional pre-read full block captured on a foreground miss `(ver_before, buffer)` so
    /// `owc-promoter` can write straight to SSD without reading the HDD a second time.
    prefetched: Option<(u64, PooledBuffer)>,
}

#[derive(Default)]
struct PrewarmController {
    status: RwLock<PrewarmStatus>,
    cancel: AtomicBool,
    running: AtomicBool,
    next_job_id: AtomicU64,
    worker: Mutex<Option<JoinHandle<()>>>,
}

pub struct CacheEngine {
    hdd: Arc<dyn BlockDevice>,
    ssd: Arc<dyn CacheStore>,
    service_mode: ServiceMode,
    iscsi_endpoint: String,
    cache_mode: RwLock<CacheMode>,
    block_size: u64,
    read_pool_offset: u64,
    sketch_offset: u64,
    sketch: Arc<FrequencySketch>,
    read_cache: Arc<S3FifoCache>,
    seq_detect: SequentialDetector,
    /// Stream detector of the L1 read path (scan admission), separate from the lower tiers' one.
    l1_seq: SequentialDetector,
    journal: Arc<WriteBackJournal>,
    rules: Arc<RuleEngine>,
    flusher_ctx: Arc<FlusherContext>,
    flusher: Mutex<Option<TrickleFlusher>>,
    pool: AlignedBufferPool,
    block_versions: Arc<Vec<AtomicU64>>,
    /// RAM level-1 cache (see `ram_cache.rs` for the coherence model).
    ram: Option<RamCache>,
    /// Flush latency of deferred writes (only meaningful when the L1 has deferred writes enabled).
    ram_defer_latency: Duration,
    ram_flush_mode: RamFlushMode,
    ram_flush_ignore_idle: bool,
    /// Start of the current latency interval (`RamCache::now_ms`), restarted after each
    /// interval flush.
    ram_period_start_ms: AtomicU64,
    /// Interval between two RAM flusher ticks.
    ram_tick: Duration,
    ram_flusher_ctl: Arc<RamFlusherCtl>,
    ram_flusher: Mutex<Option<RamFlusher>>,
    /// Last flush round failed (writers then skip waiting for space).
    ram_flush_failing: AtomicBool,
    #[cfg(feature = "test-hooks")]
    l1_hook: RwLock<Option<L1Hook>>,
    promo_tx: Arc<Mutex<Option<SyncSender<PromoTask>>>>,
    promo_thread: Mutex<Option<JoinHandle<()>>>,
    promo_inflight: Mutex<HashSet<u64>>,
    /// Promotion tasks queued or executing, covering both read-path and post-flush promotions.
    promo_pending: Arc<AtomicUsize>,
    prewarm: PrewarmController,
    ckpt_wake: Arc<(Mutex<bool>, Condvar)>,
    ckpt_thread: Mutex<Option<JoinHandle<()>>>,
    ckpt_lock: Mutex<()>,
    index_mutations: AtomicU64,
    /// `RegionTracker::hdd_writes` at the last checkpoint, to skip flushing an idle HDD.
    checkpointed_hdd_writes: AtomicU64,
    /// Held shared by every write/UNMAP into the lower tiers and exclusively by mode switches and
    /// cache resets, so no journal append can slip between their final drain and the switch.
    mode_lock: RwLock<()>,
    hdd_needs_flush: AtomicBool,
    cached_hdd_state: Mutex<(u64, u64)>,
    external_state_token: AtomicU64,
    /// Lock-free mirrors of frequently read policy fields so cache hits avoid `policy.read().clone()`.
    policy_decay_gb: AtomicU64,
    policy_readahead: AtomicU32,
    telemetry: TelemetryCounters,
    started_at: Instant,
    was_clean_start: bool,
    was_index_reloaded: bool,
    index_reload_reason: IndexReloadReason,
    crash_dropped_blocks: usize,
    checksum_rejects: AtomicU64,
    shut_down: AtomicBool,
    /// Outcome of the first `shutdown()` call (returned to every later caller).
    shutdown_outcome: Mutex<Option<Result<(), (io::ErrorKind, String)>>>,
    pub iscsi_sessions: AtomicUsize,
}

/// Interleaving points of the RAM L1 paths (feature `test-hooks`).
#[cfg(feature = "test-hooks")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L1HookPoint {
    /// Reader: lower-tier read done, L1 fill not yet attempted.
    AfterLowerRead,
    /// Writer: L1 updated, lower-tier write not yet started.
    BeforeLowerWrite,
    /// Writer: lower-tier write done, L1 post-step not yet run.
    AfterLowerWrite,
    /// RAM flusher: dirty sectors of a run snapshotted under its gates, lower write not started.
    FlushSnapshotTaken,
    /// RAM flusher: durability barrier done (gates released), dirty bits not yet cleared.
    FlushBeforeClean,
}
#[cfg(feature = "test-hooks")]
pub type L1Hook = Arc<dyn Fn(L1HookPoint, u64) + Send + Sync>;

/// Parses a flush mode name (case-insensitive, `Idle` accepted for `IdleFlush`).
pub fn parse_flush_mode(s: &str) -> Option<RamFlushMode> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "native" => RamFlushMode::Native,
        "intelligent" => RamFlushMode::Intelligent,
        "idle" | "idleflush" | "idle-flush" => RamFlushMode::IdleFlush,
        "buffer" => RamFlushMode::Buffer,
        "average" => RamFlushMode::Average,
        _ => return None,
    })
}

fn now_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

/// `true` if the persisted layout fields equal the layout this build computes for the store.
/// A superblock is trusted for its offsets only then (its CRC is not an authentication code).
fn geometry_matches(a: &Superblock, e: &Superblock) -> bool {
    a.block_size == e.block_size
        && a.total_read_slots == e.total_read_slots
        && a.sketch_offset == e.sketch_offset
        && a.sketch_size == e.sketch_size
        && a.index_offset == e.index_offset
        && a.index_size == e.index_size
        && a.journal_offset == e.journal_offset
        && a.journal_size == e.journal_size
        && a.read_pool_offset == e.read_pool_offset
        && a.read_pool_size == e.read_pool_size
        && a.store_capacity == e.store_capacity
}

/// Bounds check of the journal region of a loaded (possibly foreign or older) superblock before
/// its journal is recovered and replayed.
fn check_journal_geometry(sb: &Superblock, ssd_cap: u64) -> io::Result<()> {
    if journal_geometry_sane(sb, ssd_cap) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cache superblock has an invalid journal geometry; refusing to start",
        ))
    }
}

fn journal_geometry_sane(sb: &Superblock, ssd_cap: u64) -> bool {
    let bs = sb.block_size as u64;
    if sb.journal_size == 0 {
        return true;
    }
    (4096..=1024 * 1024).contains(&bs)
        && bs.is_power_of_two()
        && sb.journal_offset % 4096 == 0
        && sb.journal_size % 4096 == 0
        && sb.journal_offset >= 4096
        && sb.journal_offset.checked_add(sb.journal_size).is_some_and(|e| e <= ssd_cap)
}

impl CacheEngine {
    pub fn new(
        hdd: Arc<dyn BlockDevice>,
        ssd: Arc<dyn CacheStore>,
        cfg: EngineConfig,
    ) -> io::Result<Arc<Self>> {
        let block_size = (cfg.policy.block_size_kb as u64).clamp(16, 64) * 1024;
        let sb_mgr = Arc::new(SuperblockManager::new(ssd.clone()));
        let ssd_cap = ssd.capacity_bytes();

        // Choose a sketch width appropriate for the cache size (up to 512 KiB).
        let sketch_budget = (ssd_cap / 512).clamp(4096, 512 * 1024) as usize;
        let template_sketch = FrequencySketch::with_byte_budget(sketch_budget);
        let sketch_bytes = FrequencySketch::serialized_len(template_sketch.width()) as u64;

        let loaded = sb_mgr.load()?;
        let hdd_fp = hdd.disk_fingerprint();
        let hdd_cap = hdd.capacity_bytes();

        // The store is reformatted when it belongs to another target HDD, has a legacy v1 superblock (no
        // index region), or when the block or cache size changed. Pending write-back data is never lost:
        // it is written to its HDD first, or the start fails if that is a different disk.
        // Its offsets are trusted only if they equal the layout this build computes: the superblock CRC
        // is not an authentication code.
        let expected = Superblock::layout(ssd_cap, block_size as u32, 12, sketch_bytes);
        let loaded = match loaded {
            Some(old) if belongs_to_other_hdd(&old, hdd.as_ref()) => {
                refuse_foreign_journal(ssd.clone(), &old)?;
                None
            }
            Some(old)
                if old.version == SB_VERSION_V1
                    || old.block_size as u64 != block_size
                    || old.store_capacity != ssd_cap
                    || !expected.as_ref().is_some_and(|e| geometry_matches(&old, e)) =>
            {
                drain_journal(ssd.clone(), hdd.as_ref(), &sb_mgr, old)?;
                None
            }
            other => other,
        };

        let cur_hdd_state = compute_hdd_state_hash(hdd.as_ref())?;

        let mut crash_dropped_blocks = 0usize;
        let (mut sb, was_clean_start, journal, sketch, read_cache, was_index_reloaded, index_reload_reason) = match loaded {
            Some(old) => {
                let clean = (old.flags & FLAG_CLEAN_SHUTDOWN) != 0;
                // Also saved with every checkpoint; its own CRC rejects a copy torn by a power loss.
                let sketch = if old.sketch_size <= MAX_SKETCH_BYTES {
                    let mut raw = vec![0u8; old.sketch_size as usize];
                    ssd.read_at(old.sketch_offset, &mut raw)?;
                    FrequencySketch::from_bytes(&raw, template_sketch.width())
                        .unwrap_or_else(|| FrequencySketch::new(template_sketch.width()))
                } else {
                    FrequencySketch::new(template_sketch.width())
                };
                let journal = WriteBackJournal::recover(
                    ssd.clone(),
                    old.journal_offset,
                    old.journal_size,
                    block_size,
                    old.journal_head,
                    old.flushed_seq,
                    hdd_cap,
                )?;

                // Attempt fast persistent read-cache reload if all integrity & HDD-unchanged guards pass.
                let index_valid = (old.index_flags & IDX_FLAG_VALID) != 0;
                // After a crash the index can be trusted if we know which regions were written since.
                // Superblocks from releases without region tracking only have the all-or-nothing flag.
                let empty_map = RegionTracker::empty_map(hdd_cap, old.index_generation);
                let tracked = old.region_map.as_ref().is_some_and(|m| m.matches(&empty_map));
                let crash_or_clean_ok = match &old.region_map {
                    Some(_) => tracked,
                    None => clean || (old.index_flags & IDX_FLAG_CRASH_SAFE) != 0,
                };
                let hdd_unchanged = old.hdd_state_hash != 0 && old.hdd_state_hash == cur_hdd_state;
                let ext_token_ok = cfg.external_state_token == old.external_state_token;
                let journal_dirty = journal.has_dirty();
                let reject_reason = if !index_valid
                    || old.index_entries == 0
                    || old.index_entries > old.total_read_slots
                    || old.index_active_slot > 1
                    || old.index_size < 8192
                {
                    Some(IndexReloadReason::NoPersistedIndex)
                } else if journal_dirty && !tracked {
                    // With region tracking, pending records are simply overlays on top of cached blocks
                    // and invalidate them once flushed, exactly as they did before the crash.
                    Some(IndexReloadReason::DirtyJournal)
                } else if !crash_or_clean_ok {
                    Some(IndexReloadReason::UncleanAfterWrite)
                } else if !hdd_unchanged {
                    Some(IndexReloadReason::HddStateChanged)
                } else if !ext_token_ok {
                    Some(IndexReloadReason::ExternalStateMismatch)
                } else {
                    None
                };

                let restored = if reject_reason.is_none() {
                    let need = (INDEX_HEADER_BYTES
                        .saturating_add(old.index_entries.saturating_mul(INDEX_ENTRY_BYTES)))
                    .div_ceil(4096)
                        * 4096;
                    if need <= old.index_half_size() {
                        let mut raw = AlignedBuffer::new(need as usize);
                        let off = old.index_slot_offset(old.index_active_slot);
                        if ssd.read_at(off, &mut raw).is_ok() {
                            S3FifoCache::restore_from_index(
                                old.total_read_slots as usize,
                                cfg.policy.probation_ratio_pct,
                                &raw,
                                old.index_generation,
                                old.index_crc as u32,
                            )
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                // Drop blocks in regions written since the index was saved; the rest match the HDD.
                let restored = restored.map(|rc| {
                    let map = old.region_map.clone().unwrap_or(empty_map);
                    if !map.is_empty() {
                        crash_dropped_blocks = rc.invalidate_where(|b| map.contains(b * block_size));
                    }
                    (rc, map)
                });

                match restored {
                    Some((rc, map)) if rc.resident_blocks() > 0 => {
                        let mut sb = old;
                        if !map.is_empty() {
                            sb.clear_crash_safe_flag();
                        }
                        // The index on the SSD still lists the dropped blocks, so keep their marks.
                        sb.region_map = Some(map);
                        (sb, clean, journal, sketch, Arc::new(rc), true, IndexReloadReason::Reloaded)
                    }
                    other => {
                        let reason = match (reject_reason, other) {
                            (Some(r), _) => r,
                            (None, Some(_)) => IndexReloadReason::UncleanAfterWrite,
                            (None, None) => IndexReloadReason::CorruptOrInvalidIndex,
                        };
                        let mut sb_cold = old;
                        sb_cold.clear_index();
                        let rc = Arc::new(S3FifoCache::new(
                            sb_cold.total_read_slots as usize,
                            cfg.policy.probation_ratio_pct,
                        ));
                        (sb_cold, clean, journal, sketch, rc, false, reason)
                    }
                }
            }
            None => {
                let fresh = expected
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "cache store too small for layout")
                    })?;
                let journal = WriteBackJournal::new(
                    ssd.clone(),
                    fresh.journal_offset,
                    fresh.journal_size,
                    block_size,
                    0,
                    0,
                );
                // Never pick up the previous layout's access history after a crash.
                ssd.write_at(fresh.sketch_offset, &AlignedBuffer::new(4096))?;
                let rc = Arc::new(S3FifoCache::new(
                    fresh.total_read_slots as usize,
                    cfg.policy.probation_ratio_pct,
                ));
                (fresh, false, journal, template_sketch, rc, false, IndexReloadReason::FreshLayout)
            }
        };

        // Mark unclean while running (preserving valid crash-safe read index until the first write)
        // and stamp HDD identity + running offline token so a read-only crash after a manual restart
        // still reloads cleanly on the next boot.
        let active_token = cfg.running_state_token.unwrap_or(cfg.external_state_token);
        sb.flags = if cfg.cache_mode == CacheMode::WriteBack { FLAG_WRITE_BACK } else { 0 };
        if hdd_fp != 0 {
            sb.hdd_fingerprint = hdd_fp;
        }
        sb.hdd_capacity = hdd_cap;
        sb.external_state_token = active_token;
        if !was_index_reloaded {
            sb.hdd_state_hash = cur_hdd_state;
        }
        sb_mgr.write(&mut sb)?;
        let sb_state = Arc::new(Mutex::new(sb.clone()));
        let regions = Arc::new(RegionTracker::new(hdd_cap, sb_state.clone(), sb_mgr.clone()));
        // Same target disk (a foreign disk gets a fresh layout with zeros): reuse its calibration.
        let (legacy_seek_init, drain_seq_init) =
            crate::flusher::restore_drain_model(sb.drain_seek_us, sb.drain_seq_bps);
        let drain_gap_init = crate::flusher::restore_gap_costs(&sb.drain_gap_costs);
        // Until the first refresh sees dirty data, use the persisted effective per-run cost of
        // the last dirty set (also the only value of a superblock from before the per-class
        // model). The maximum over the learned classes would follow a rarely seen far class.
        let drain_seek_init = legacy_seek_init;
        let journal = Arc::new(journal);
        let block_versions: Arc<Vec<AtomicU64>> =
            Arc::new((0..VERSION_STRIPES).map(|_| AtomicU64::new(0)).collect());

        let (promo_tx_raw, promo_rx) = mpsc::sync_channel::<PromoTask>(PROMO_QUEUE_CAP);
        let promo_tx: Arc<Mutex<Option<SyncSender<PromoTask>>>> = Arc::new(Mutex::new(Some(promo_tx_raw)));
        let promo_tx_shared = promo_tx.clone();
        let promo_pending = Arc::new(AtomicUsize::new(0));
        let promo_pending_flush = promo_pending.clone();
        let bv_for_flush = block_versions.clone();
        let mut initial_policy = cfg.policy.clone();
        initial_policy.defer_write_secs =
            initial_policy.defer_write_secs.min(openwincache_protocol::MAX_DEFER_WRITE_SECS);
        initial_policy.max_dirty_drain_secs =
            initial_policy.max_dirty_drain_secs.min(openwincache_protocol::MAX_DIRTY_DRAIN_SECS);
        let flusher_ctx = Arc::new(FlusherContext {
            hdd: hdd.clone(),
            journal: journal.clone(),
            read_cache: read_cache.clone(),
            sb_mgr: sb_mgr.clone(),
            sb_state,
            regions,
            index_dirty: AtomicBool::new(crash_dropped_blocks > 0),
            policy: RwLock::new(initial_policy),
            block_size,
            fg_reads_in_flight: AtomicUsize::new(0),
            last_fg_read_ns: AtomicU64::new(0),
            last_write_ns: AtomicU64::new(0),
            paused: AtomicBool::new(cfg.cache_mode == CacheMode::WriteThrough),
            paused_for_fg: AtomicBool::new(false),
            urgent: AtomicBool::new(false),
            flusher_sleeping: AtomicBool::new(false),
            wake: Arc::new((Mutex::new(()), Condvar::new())),
            space_wait: (Mutex::new(()), Condvar::new()),
            bytes_flushed: AtomicU64::new(0),
            bg_batches: AtomicU64::new(0),
            bp_admitted_over_limit: AtomicU64::new(0),
            hdd_latency_ewma_us: AtomicU64::new(0),
            flusher_rate_bps: AtomicU64::new(0),
            drain_seek_us: AtomicU64::new(drain_seek_init),
            drain_seq_bps: AtomicU64::new(drain_seq_init),
            drain_gap_costs: drain_gap_init.map(AtomicU64::new),
            drain_head: AtomicU64::new(u64::MAX),
            drain_refresh_ns: AtomicU64::new(0),
            flush_lock: Mutex::new(()),
            version_bump: Box::new(move |b| {
                bv_for_flush[(b as usize) % VERSION_STRIPES].fetch_add(1, Ordering::SeqCst);
            }),
            promote_after_flush: Box::new(move |b| {
                if let Some(tx) = promo_tx_shared.lock().as_ref() {
                    // Count before sending so the promoter can never decrement first.
                    promo_pending_flush.fetch_add(1, Ordering::SeqCst);
                    if tx
                        .try_send(PromoTask { block: b, pinned: false, freq_hint: 2, prefetched: None })
                        .is_err()
                    {
                        promo_pending_flush.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            }),
        });

        // Write-through bypasses the journal, so records left by a write-back session must reach the HDD
        // before the first request or they would hide newer writes.
        if cfg.cache_mode == CacheMode::WriteThrough && flusher_ctx.journal.has_dirty() {
            flusher_ctx.flush_all()?;
        }

        let flusher = TrickleFlusher::start(flusher_ctx.clone(), cfg.fg_idle_gap)?;

        // `OWC_RAM_CACHE_MIB` overrides the configured L1 size (benchmarks, test runs with L1 on).
        let ram_cfg = std::env::var("OWC_RAM_CACHE_MIB")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map_or(cfg.ram_cache_bytes, |m| m.saturating_mul(1024 * 1024));
        let ram_bytes = ram_cfg.min(max_ram_cache_bytes());
        let ram = if ram_bytes >= MIN_RAM_CACHE_BYTES {
            RamCache::new(ram_bytes, block_size as usize, cfg.ram_cache_lock)
        } else {
            None
        };
        // `OWC_RAM_DEFER_SECS` (0 = off, N = on with latency N s) and `OWC_RAM_WRITE_PCT` override
        // the configured deferred-write settings (benchmarks, test runs).
        let env_u64 = |k: &str| std::env::var(k).ok().and_then(|v| v.trim().parse::<u64>().ok());
        let (defer, latency) = match env_u64("OWC_RAM_DEFER_SECS") {
            Some(0) => (false, cfg.ram_defer_latency),
            Some(n) => (true, Duration::from_secs(n)),
            None => (cfg.ram_defer_write, cfg.ram_defer_latency),
        };
        let latency = latency.clamp(Duration::from_secs(1), MAX_RAM_DEFER_LATENCY);
        let write_pct = env_u64("OWC_RAM_WRITE_PCT")
            .map_or(cfg.ram_write_pct, |v| v.min(100) as u8)
            .clamp(MIN_WRITE_PCT, MAX_WRITE_PCT);
        // `OWC_RAM_FLUSH_MODE` (Native/Intelligent/IdleFlush/Buffer/Average, case-insensitive),
        // `OWC_RAM_FLUSH_IGNORE_IDLE` and `OWC_RAM_FREE_ON_WRITTEN` (0/1) override the config.
        let flush_mode = std::env::var("OWC_RAM_FLUSH_MODE")
            .ok()
            .and_then(|v| parse_flush_mode(&v))
            .unwrap_or(cfg.ram_flush_mode);
        let ignore_idle = env_u64("OWC_RAM_FLUSH_IGNORE_IDLE").map_or(cfg.ram_flush_ignore_idle, |v| v != 0);
        let free_on_written = env_u64("OWC_RAM_FREE_ON_WRITTEN").map_or(cfg.ram_free_on_written, |v| v != 0);
        if defer {
            if let Some(l1) = ram.as_ref() {
                l1.enable_defer(write_pct);
                l1.set_free_on_written(free_on_written);
            }
        }
        let ram_tick = (latency / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));

        let ckpt_wake = Arc::new((Mutex::new(false), Condvar::new()));
        let engine = Arc::new(CacheEngine {
            hdd,
            ssd,
            service_mode: cfg.service_mode,
            iscsi_endpoint: cfg.iscsi_endpoint,
            cache_mode: RwLock::new(cfg.cache_mode),
            block_size,
            read_pool_offset: sb.read_pool_offset,
            sketch_offset: sb.sketch_offset,
            sketch: Arc::new(sketch),
            read_cache,
            seq_detect: SequentialDetector::new(),
            l1_seq: SequentialDetector::new(),
            journal,
            rules: {
                let re = RuleEngine::new();
                re.set_sandbox_mode(cfg.service_mode == ServiceMode::Sandbox);
                Arc::new(re)
            },
            flusher_ctx,
            flusher: Mutex::new(Some(flusher)),
            // One buffer per queued promotion: a foreground miss hands its data to the promoter
            // instead of letting the promo worker read the block from the HDD a second time.
            pool: AlignedBufferPool::new(PROMO_QUEUE_CAP, block_size as usize),
            block_versions,
            promo_tx,
            promo_thread: Mutex::new(None),
            promo_inflight: Mutex::new(HashSet::new()),
            promo_pending,
            prewarm: PrewarmController::default(),
            ckpt_wake: ckpt_wake.clone(),
            ckpt_thread: Mutex::new(None),
            ckpt_lock: Mutex::new(()),
            index_mutations: AtomicU64::new(crash_dropped_blocks as u64),
            checkpointed_hdd_writes: AtomicU64::new(0),
            mode_lock: RwLock::new(()),
            hdd_needs_flush: AtomicBool::new(false),
            cached_hdd_state: Mutex::new((0, cur_hdd_state)),
            external_state_token: AtomicU64::new(active_token),
            policy_decay_gb: AtomicU64::new(cfg.policy.decay_interval_gb),
            policy_readahead: AtomicU32::new(cfg.policy.readahead_blocks),
            telemetry: TelemetryCounters::default(),
            started_at: Instant::now(),
            was_clean_start,
            was_index_reloaded,
            index_reload_reason,
            crash_dropped_blocks,
            checksum_rejects: AtomicU64::new(0),
            shut_down: AtomicBool::new(false),
            shutdown_outcome: Mutex::new(None),
            iscsi_sessions: AtomicUsize::new(0),
            ram,
            ram_defer_latency: latency,
            ram_flush_mode: flush_mode,
            ram_flush_ignore_idle: ignore_idle,
            ram_period_start_ms: AtomicU64::new(0),
            ram_tick,
            ram_flusher_ctl: Arc::new(RamFlusherCtl::default()),
            ram_flusher: Mutex::new(None),
            ram_flush_failing: AtomicBool::new(false),
            #[cfg(feature = "test-hooks")]
            l1_hook: RwLock::new(None),
        });

        if engine.ram.as_ref().is_some_and(|l1| l1.defer_enabled()) {
            let eng_w = Arc::downgrade(&engine);
            if let Some(l1) = engine.ram.as_ref() {
                engine.ram_period_start_ms.store(l1.now_ms(), Ordering::Relaxed);
            }
            let f = RamFlusher::start(engine.ram_flusher_ctl.clone(), ram_tick, move || {
                let Some(eng) = eng_w.upgrade() else { return Tick::Exit };
                if eng.shut_down.load(Ordering::SeqCst) {
                    return Tick::Exit;
                }
                eng.l1_flush_tick()
            })?;
            *engine.ram_flusher.lock() = Some(f);
        }

        let eng_w = Arc::downgrade(&engine);
        let pt = std::thread::Builder::new().name("owc-promoter".into()).spawn(move || {
            while let Ok(task) = promo_rx.recv() {
                if let Some(eng) = eng_w.upgrade() {
                    if eng.shut_down.load(Ordering::SeqCst) {
                        break;
                    }
                    let _ = eng.promote_block(task.block, task.freq_hint, task.pinned, task.prefetched);
                    eng.promo_inflight.lock().remove(&task.block);
                    eng.promo_pending.fetch_sub(1, Ordering::SeqCst);
                } else {
                    break;
                }
            }
        })?;
        *engine.promo_thread.lock() = Some(pt);

        if !cfg.checkpoint_interval.is_zero() {
            let eng_ckpt = Arc::downgrade(&engine);
            let interval = cfg.checkpoint_interval;
            let ct = std::thread::Builder::new()
                .name("owc-ckpt".into())
                .spawn(move || Self::checkpoint_loop(eng_ckpt, ckpt_wake, interval))?;
            *engine.ckpt_thread.lock() = Some(ct);
        }

        Ok(engine)
    }

    /// Saves the read-cache index every `interval`, or sooner while the SSD holds no usable index.
    fn checkpoint_loop(engine: Weak<Self>, wake: Arc<(Mutex<bool>, Condvar)>, interval: Duration) {
        /// Checkpoints are put off this many times in favour of foreground reads.
        const MAX_BUSY_DEFERRALS: u32 = 12;
        let recheck = interval.min(CHECKPOINT_RECHECK);
        let retry = interval.min(Duration::from_secs(60));
        let mut last_saved = Instant::now();
        let mut next_check = Instant::now() + recheck;
        let mut deferrals = 0u32;
        loop {
            {
                let mut stop = wake.0.lock();
                while !*stop && Instant::now() < next_check {
                    wake.1.wait_until(&mut stop, next_check);
                }
                if *stop {
                    return;
                }
            }
            let Some(eng) = engine.upgrade() else { return };
            if eng.shut_down.load(Ordering::SeqCst) {
                return;
            }
            let now = Instant::now();
            let has_index = eng.flusher_ctx.sb_state.lock().region_map.is_some();
            next_check = now + recheck;
            if has_index && last_saved.elapsed() < interval {
                next_check = next_check.min(last_saved + interval);
                continue;
            }
            if !eng.checkpoint_worthwhile(has_index) {
                continue;
            }
            if eng.flusher_ctx.fg_reads_in_flight.load(Ordering::Relaxed) > 0 && deferrals < MAX_BUSY_DEFERRALS {
                deferrals += 1;
                next_check = now + retry.min(Duration::from_secs(5));
                continue;
            }
            deferrals = 0;
            match eng.checkpoint_read_index() {
                Ok(true) => {
                    last_saved = Instant::now();
                    next_check = last_saved + recheck;
                }
                _ => next_check = Instant::now() + retry,
            }
        }
    }

    /// Whether a power loss right now would cost enough cached data to justify rewriting the whole
    /// (multi-MB) index.
    fn checkpoint_worthwhile(&self, has_index: bool) -> bool {
        const MIN_BLOCKS: u64 = 512; // ~32 MiB of cached data at 64 KiB blocks
        let resident = self.read_cache.resident_blocks() as u64;
        if resident == 0 || !self.index_is_dirty() {
            return false;
        }
        let mutations = self.index_mutations.load(Ordering::Relaxed);
        if mutations >= MIN_BLOCKS || (!has_index && resident >= 64) {
            return true;
        }
        let Some(map) = self.flusher_ctx.sb_state.lock().region_map.clone() else { return false };
        if resident < 64 || map.is_empty() {
            return false;
        }
        let at_risk = self.read_cache.count_where(|b| map.contains(b * self.block_size)) as u64;
        at_risk >= MIN_BLOCKS.min(resident.div_ceil(8))
    }

    fn index_is_dirty(&self) -> bool {
        self.flusher_ctx.index_dirty.load(Ordering::SeqCst)
    }

    /// Records that `blocks` cached blocks were added or removed since the last checkpoint.
    /// Must be called *after* the change so a concurrent checkpoint can never miss it.
    fn note_index_change(&self, blocks: u64) {
        self.index_mutations.fetch_add(blocks, Ordering::SeqCst);
        self.flusher_ctx.index_dirty.store(true, Ordering::SeqCst);
    }

    pub fn hdd_capacity(&self) -> u64 {
        self.hdd.capacity_bytes()
    }
    pub fn sector_size(&self) -> u32 {
        self.hdd.sector_size()
    }
    pub fn block_size(&self) -> u64 {
        self.block_size
    }
    pub fn was_clean_start(&self) -> bool {
        self.was_clean_start
    }
    /// Returns `true` if the warm read-cache index was restored from the persistent `CacheStore` on startup.
    pub fn was_index_reloaded(&self) -> bool {
        self.was_index_reloaded
    }
    /// Diagnostic reason why startup reloaded or discarded the persisted read-cache index.
    pub fn index_reload_reason(&self) -> IndexReloadReason {
        self.index_reload_reason
    }
    /// Cached blocks discarded on startup because their disk region was written after the last
    /// checkpoint (only non-zero after a crash or power loss).
    pub fn crash_dropped_blocks(&self) -> usize {
        self.crash_dropped_blocks
    }
    /// Restored blocks whose slot did not match its stored checksum and were read from the HDD instead.
    pub fn checksum_rejects(&self) -> u64 {
        self.checksum_rejects.load(Ordering::Relaxed)
    }
    /// Sets the OS-level volume state token (e.g., NTFS USN journal hash) to persist on the next
    /// checkpoint or clean shutdown.
    pub fn set_external_state_token(&self, token: u64) {
        self.external_state_token.store(token, Ordering::SeqCst);
    }

    /// Returns the HDD metadata state hash, avoiding full-platter HDD seeks whenever no write or
    /// unmap touched the 4 sampled 4 KiB header/VBR/tail regions.
    fn current_hdd_state_hash(&self) -> io::Result<u64> {
        let ep = self.flusher_ctx.regions.sample_epoch();
        {
            let g = self.cached_hdd_state.lock();
            if g.0 == ep && g.1 != 0 {
                return Ok(g.1);
            }
        }
        let h = compute_hdd_state_hash(self.hdd.as_ref())?;
        let mut g = self.cached_hdd_state.lock();
        if self.flusher_ctx.regions.sample_epoch() == ep {
            *g = (ep, h);
        }
        Ok(h)
    }

    /// Persists the current `S3FifoCache` index to the inactive A/B index half and publishes it in the
    /// superblock together with a fresh region map. Runs alongside normal reads and writes. Returns
    /// `Ok(true)` if a new checkpoint was committed; otherwise the previous one stays valid.
    pub fn checkpoint_read_index(&self) -> io::Result<bool> {
        let _cg = self.ckpt_lock.lock();
        let cancelled = || self.shut_down.load(Ordering::SeqCst);
        self.persist_index_locked(cancelled).map(|saved| saved.is_some())
    }

    /// Writes the index, access-frequency sketch and region map. `ckpt_lock` must be held.
    /// Returns the number of saved entries, or `None` if there was nothing to save or no room.
    fn persist_index_locked(&self, cancelled: impl Fn() -> bool) -> io::Result<Option<usize>> {
        let regions = &self.flusher_ctx.regions;
        let (next_slot, next_gen, half_size, index_offset) = {
            let sb = self.flusher_ctx.sb_state.lock();
            if sb.version < SB_VERSION || sb.index_size < 8192 {
                return Ok(None);
            }
            let ns = if sb.index_active_slot == 0 { 1 } else { 0 };
            (ns, sb.index_generation.saturating_add(1), sb.index_half_size(), sb.index_slot_offset(ns))
        };
        if self.read_cache.resident_blocks() == 0 {
            return Ok(None);
        }

        // From here on every HDD write lands in the new region map; earlier ones have completed.
        if !regions.start_epoch(CHECKPOINT_DRAIN_TIMEOUT, cancelled) {
            return Ok(None);
        }
        // Earlier writes leave the new map, so they must not be lost from the HDD's own write cache:
        // a block cached after such a write would otherwise be newer than the disk after a power loss.
        let writes = regions.hdd_writes();
        if writes != self.checkpointed_hdd_writes.load(Ordering::SeqCst) {
            self.hdd.flush()?;
        }

        // Cleared before taking the snapshot so changes made while it is written count as new.
        let seen_mutations = self.index_mutations.load(Ordering::SeqCst);
        self.flusher_ctx.index_dirty.store(false, Ordering::SeqCst);
        let res = (|| {
            let (raw, crc, count) = self.read_cache.serialize_index_aligned(next_gen);
            if count == 0 || raw.len() as u64 > half_size {
                return Ok(None);
            }
            // Index, sketch and all cached data become durable BEFORE the superblock points at them.
            self.ssd.write_at(index_offset, &raw)?;
            self.write_sketch()?;
            self.ssd.flush()?;

            let hdd_state = self.current_hdd_state_hash()?;
            let ext_token = self.external_state_token.load(Ordering::SeqCst);
            regions.commit_index(|sb| {
                sb.index_active_slot = next_slot;
                sb.index_generation = next_gen;
                sb.index_crc = crc as u64;
                sb.index_entries = count as u64;
                sb.hdd_state_hash = hdd_state;
                sb.external_state_token = ext_token;
                sb.index_flags = IDX_FLAG_VALID | IDX_FLAG_CRASH_SAFE;
            })?;
            Ok(Some(count))
        })();
        if matches!(res, Ok(Some(_))) {
            self.index_mutations.fetch_sub(seen_mutations, Ordering::SeqCst);
            self.checkpointed_hdd_writes.store(writes, Ordering::SeqCst);
        } else {
            self.flusher_ctx.index_dirty.store(true, Ordering::SeqCst);
        }
        res
    }

    /// Writes the access-frequency sketch (without flushing). Returns `false` if it does not fit.
    fn write_sketch(&self) -> io::Result<bool> {
        let bytes = self.sketch.to_bytes();
        let aligned = bytes.len().div_ceil(4096) * 4096;
        if aligned as u64 > self.flusher_ctx.sb_state.lock().sketch_size {
            return Ok(false);
        }
        let mut padded = AlignedBuffer::new(aligned);
        padded[..bytes.len()].copy_from_slice(&bytes);
        self.ssd.write_at(self.sketch_offset, &padded)?;
        Ok(true)
    }

    /// Blocks until no asynchronous read-cache promotions are queued or in flight, or until
    /// `timeout` elapses. Returns `true` once idle. Lets tests and tooling observe a settled cache
    /// state deterministically instead of sleeping for a fixed interval.
    pub fn wait_promotions_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.promo_pending.load(Ordering::SeqCst) == 0 {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    pub fn rules(&self) -> &Arc<RuleEngine> {
        &self.rules
    }
    pub fn cache_mode(&self) -> CacheMode {
        *self.cache_mode.read()
    }
    pub fn hdd_device(&self) -> &Arc<dyn BlockDevice> {
        &self.hdd
    }
    pub fn ssd_store(&self) -> &Arc<dyn CacheStore> {
        &self.ssd
    }

    fn version_of(&self, block: u64) -> u64 {
        self.block_versions[(block as usize) % VERSION_STRIPES].load(Ordering::SeqCst)
    }

    fn bump_version(&self, block: u64) {
        self.block_versions[(block as usize) % VERSION_STRIPES].fetch_add(1, Ordering::SeqCst);
    }

    fn slot_offset(&self, slot: u32) -> u64 {
        self.read_pool_offset + slot as u64 * self.block_size
    }

    fn enqueue_promo(
        &self,
        block: u64,
        freq_hint: u8,
        pinned: bool,
        prefetched: Option<(u64, PooledBuffer)>,
    ) {
        if self.shut_down.load(Ordering::Relaxed) {
            return;
        }
        {
            let mut inf = self.promo_inflight.lock();
            if !inf.insert(block) {
                return;
            }
        }
        let tx = self.promo_tx.lock();
        if let Some(s) = tx.as_ref() {
            self.promo_pending.fetch_add(1, Ordering::SeqCst);
            if s.try_send(PromoTask { block, pinned, freq_hint, prefetched }).is_ok() {
                return;
            }
            self.promo_pending.fetch_sub(1, Ordering::SeqCst);
        }
        self.promo_inflight.lock().remove(&block);
        self.telemetry.promotions_dropped.fetch_add(1, Ordering::Relaxed);
    }

    fn promote_block(
        &self,
        block: u64,
        freq_hint: u8,
        pinned: bool,
        prefetched: Option<(u64, PooledBuffer)>,
    ) -> io::Result<()> {
        if self.read_cache.contains(block) {
            return Ok(());
        }
        // Dirty L1 data is newer than the HDD (like a journal overlay): do not promote.
        if self.ram.as_ref().is_some_and(|l1| l1.has_dirty(block)) {
            return Ok(());
        }
        let off = block * self.block_size;
        if off >= self.hdd.capacity_bytes() {
            return Ok(());
        }
        let valid_len = ((self.hdd.capacity_bytes() - off).min(self.block_size)) as usize;

        // Reuse the block already read during a foreground miss when its version is still intact,
        // eliminating redundant HDD seeks/reads on cold cache fills.
        let (ver_before, buf) = match prefetched {
            Some((vb, pbuf))
                if self.version_of(block) == vb
                    && self.journal.snapshot_overlays(off, valid_len as u64)?.is_empty() =>
            {
                (vb, pbuf)
            }
            _ => {
                let vb = self.version_of(block);
                if !self.journal.snapshot_overlays(off, valid_len as u64)?.is_empty() {
                    return Ok(());
                }
                let mut b = self.pool.acquire();
                self.hdd.read_at(off, &mut b[..valid_len])?;
                if valid_len < self.block_size as usize {
                    b[valid_len..].fill(0);
                }
                self.telemetry.bytes_read_from_hdd.fetch_add(valid_len as u64, Ordering::Relaxed);
                (vb, b)
            }
        };

        let Some(res) = self.read_cache.reserve(block, freq_hint, pinned) else {
            return Ok(());
        };
        let t0 = Instant::now();
        if let Err(e) = self.ssd.write_at(self.slot_offset(res.slot), &buf) {
            self.read_cache.release(res.slot);
            return Err(e);
        }
        self.telemetry.record_ssd_latency(t0.elapsed().as_micros() as u64);
        self.telemetry.bytes_written_to_ssd.fetch_add(self.block_size, Ordering::Relaxed);

        let crc = crate::eviction::slot_checksum(block, &buf);
        let committed = self.read_cache.commit_with_crc(block, res, pinned, crc, || {
            self.version_of(block) == ver_before
                && self.journal.snapshot_overlays(off, valid_len as u64).map_or(false, |v| v.is_empty())
        });
        if committed {
            self.note_index_change(1);
            self.telemetry.promotions.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Reads `buf.len()` bytes starting at `offset`. Blocks fully valid in the RAM L1 are served
    /// from RAM; contiguous runs of other blocks go through the strict 3-tier lookup and are then
    /// installed in the L1 (conditionally, see `ram_cache.rs`).
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let Some(l1) = self.ram.as_ref() else {
            return self.read_lower(offset, buf);
        };
        l1.note_io();
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read overflow"))?;
        if end > self.hdd.capacity_bytes() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "read beyond disk capacity"));
        }
        let bs = self.block_size;
        let first = offset / bs;
        let last = (end - 1) / bs;
        // Captured before any lower-tier read of this request: fences fills against clear/UNMAP.
        let epoch0 = l1.epoch();
        let nblk = (last - first + 1) as usize;
        let mut hit_small = [false; 512];
        let mut hit_vec;
        let hit: &mut [bool] = if nblk <= hit_small.len() {
            &mut hit_small[..nblk]
        } else {
            hit_vec = vec![false; nblk];
            &mut hit_vec
        };
        // Pass 1: serve everything the L1 holds.
        let (mut hit_blocks, mut hit_bytes) = (0u64, 0u64);
        for (i, b) in (first..=last).enumerate() {
            let s = offset.max(b * bs);
            let e = end.min((b + 1) * bs);
            let dst = &mut buf[(s - offset) as usize..(e - offset) as usize];
            if l1.try_read(b, (s - b * bs) as usize, dst) {
                hit[i] = true;
                hit_blocks += 1;
                hit_bytes += e - s;
            }
        }
        // Reads of a sequential stream fill the L1 only into free or long unused slots. Observed
        // only when something must be filled, so pure RAM hits skip the global detector mutex
        // (a stream continuing after hit-only requests restarts its run; reads >= 256 KiB count
        // as a scan on their own).
        let scan = hit_blocks < nblk as u64 && {
            let st = self.l1_seq.observe(offset, buf.len() as u64);
            st.is_sequential && st.run_bytes >= L1_SCAN_MIN_RUN
        };
        // Pass 2: read the misses from the lower tiers. Miss runs separated only by L1 hits that
        // the SSD tier also holds are merged into one lower read: a scattered L1 hit pattern (e.g.
        // a sequential pass over a hot set larger than the L1) would otherwise split one large
        // request into many small serial SSD reads, which is slower than reading it all from L2.
        let mut i = 0usize;
        while i < nblk {
            if hit[i] {
                i += 1;
                continue;
            }
            let s = i;
            let mut e = i;
            loop {
                while e + 1 < nblk && !hit[e + 1] {
                    e += 1;
                }
                let mut g = e + 1;
                while g < nblk && hit[g] && self.l1_gap_mergeable(l1, first + g as u64) {
                    g += 1;
                }
                if g < nblk && g > e + 1 && !hit[g] {
                    e = g;
                } else {
                    break;
                }
            }
            self.read_l1_miss_run(l1, epoch0, scan, offset, end, first + s as u64, first + e as u64, buf, &hit[s..=e])?;
            // Hits re-read in a merged run were already counted (sketch, read_hits) by the lower
            // read; only the RAM counters below still take them.
            for h in &mut hit[s..=e] {
                *h = false;
            }
            i = e + 1;
        }
        let mut l1_only = 0u64;
        for (i, &h) in hit.iter().enumerate() {
            if h {
                self.l2_note_l1_hit(first + i as u64);
                l1_only += 1;
            }
        }
        if hit_blocks > 0 {
            // L1 hits count as cache hits overall (hit rate), and separately in the RAM counters.
            self.telemetry.read_hits.fetch_add(l1_only, Ordering::Relaxed);
            l1.stats.hits.fetch_add(hit_blocks, Ordering::Relaxed);
            l1.stats.hit_bytes.fetch_add(hit_bytes, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Installs (or with `None` removes) the L1 interleaving hook.
    #[cfg(feature = "test-hooks")]
    pub fn set_l1_hook(&self, hook: Option<L1Hook>) {
        *self.l1_hook.write() = hook;
    }

    /// True if the L1 holds an entry for `block`.
    #[cfg(feature = "test-hooks")]
    pub fn l1_resident(&self, block: u64) -> bool {
        self.ram.as_ref().is_some_and(|l1| l1.contains(block))
    }

    /// Valid-sector mask of `block` in the RAM L1 (0 if not resident or no L1).
    pub fn l1_valid_mask(&self, block: u64) -> u16 {
        self.ram.as_ref().map_or(0, |l1| l1.valid_mask(block))
    }

    #[cfg(feature = "test-hooks")]
    fn l1_hook_call(&self, point: L1HookPoint, block: u64) {
        let h = self.l1_hook.read().clone();
        if let Some(h) = h {
            h(point, block);
        }
    }

    /// Keeps the SSD tier learning while the L1 absorbs repeat reads: counts the access in the
    /// frequency sketch and the L2 S3-FIFO, and promotes blocks that became hot but are not in the
    /// L2 (e.g. sequential reads below the promotion threshold on their first pass), so the L2 still
    /// holds the hot set after a restart.
    fn l2_note_l1_hit(&self, b: u64) {
        let freq = self.sketch.increment(b);
        if freq < 2 || self.read_cache.lookup_hit(b).is_some() {
            return;
        }
        let (threshold, bypass) = {
            let p = self.flusher_ctx.policy.read();
            (p.sequential_promotion_hits.max(2), p.sequential_bypass)
        };
        if bypass || freq < threshold {
            return;
        }
        let rule = self.rules.action_for(b * self.block_size, self.block_size);
        if rule != RuleAction::Exclude {
            self.enqueue_promo(b, freq, rule == RuleAction::Pin, None);
        }
    }

    /// True if an L1-hit block between two miss runs may be re-read from the lower tiers as part of
    /// one merged read: it must be in the SSD tier (no HDD seek) and hold no deferred sectors.
    fn l1_gap_mergeable(&self, l1: &RamCache, b: u64) -> bool {
        self.read_cache.contains(b) && !l1.has_dirty(b)
    }

    /// Reads blocks `rb0..=rb1` (clipped to the request `offset..end`) from the lower tiers into
    /// the matching part of `buf` and installs them in the L1 if no mutation raced the read.
    /// Blocks with `keep[i]` set were already served from the L1: they are read along (one merged
    /// lower read) but neither copied into `buf` nor filled.
    #[allow(clippy::too_many_arguments)]
    fn read_l1_miss_run(
        &self,
        l1: &RamCache,
        epoch0: u64,
        scan: bool,
        offset: u64,
        end: u64,
        rb0: u64,
        rb1: u64,
        buf: &mut [u8],
        keep: &[bool],
    ) -> io::Result<()> {
        debug_assert_eq!(keep.len() as u64, rb1 - rb0 + 1);
        let merged = keep.iter().any(|&k| k);
        if merged {
            l1.stats.merged_reads.fetch_add(1, Ordering::Relaxed);
            let n = (end.min((rb1 + 1) * self.block_size) - offset.max(rb0 * self.block_size)) as usize;
            // Taken out of the cell for the call (a re-entrant read on this thread gets a fresh one),
            // and not kept when large so one big request does not pin memory per worker thread.
            let mut scratch = L1_SPAN_SCRATCH.with(|cell| cell.take());
            if scratch.len() < n {
                scratch.resize(n, 0);
            }
            let res = self.read_l1_miss_region(l1, epoch0, scan, offset, end, rb0, rb1, buf, keep, &mut scratch[..n]);
            if scratch.len() <= L1_SPAN_SCRATCH_KEEP {
                L1_SPAN_SCRATCH.with(|cell| cell.replace(scratch));
            }
            return res;
        }
        self.read_l1_miss_region(l1, epoch0, scan, offset, end, rb0, rb1, buf, keep, &mut [])
    }

    /// Body of [`Self::read_l1_miss_run`]. With an empty `scratch` the lower tiers are read
    /// straight into `buf`; otherwise into `scratch` (covering the whole clipped run), and only the
    /// blocks not marked in `keep` are copied into `buf`.
    #[allow(clippy::too_many_arguments)]
    fn read_l1_miss_region(
        &self,
        l1: &RamCache,
        epoch0: u64,
        scan: bool,
        offset: u64,
        end: u64,
        rb0: u64,
        rb1: u64,
        buf: &mut [u8],
        keep: &[bool],
        scratch: &mut [u8],
    ) -> io::Result<()> {
        let bs = self.block_size;
        let s = offset.max(rb0 * bs);
        let e = end.min((rb1 + 1) * bs);
        // Kept blocks hold L1 data in `buf` that the lower read must not overwrite.
        let use_scratch = keep.iter().any(|&k| k);
        debug_assert_eq!(use_scratch, !scratch.is_empty(), "merged run needs a scratch buffer");
        if use_scratch && scratch.len() < (e - s) as usize {
            return Err(io::Error::other("merged L1 miss run without scratch buffer"));
        }
        // Versions must be sampled before the lower read starts (overlay snapshot included).
        let vers: Vec<u64> = (rb0..=rb1).map(|b| self.version_of(b)).collect();
        // Deferred (dirty) sectors are newer than the lower tiers: capture them before the lower
        // read so a flush + eviction during the read cannot hide them (invariant 8).
        let dirty: Vec<(u64, u16, Vec<u8>)> = if l1.dirty_total() > 0 {
            (rb0..=rb1)
                .zip(keep)
                .filter(|(_, &k)| !k)
                .filter_map(|(b, _)| l1.dirty_overlay(b).map(|(m, d)| (b, m, d)))
                .collect()
        } else {
            Vec::new()
        };
        // `region` covers s..e of the logical disk.
        let region: &mut [u8] = if use_scratch {
            &mut *scratch
        } else {
            &mut buf[(s - offset) as usize..(e - offset) as usize]
        };
        self.read_lower(s, region)?;
        for (b, mask, img) in &dirty {
            for i in 0..(bs as usize / SECTOR) {
                if mask & (1 << i) == 0 {
                    continue;
                }
                let ss = b * bs + (i * SECTOR) as u64;
                let cs = ss.max(s);
                let ce = (ss + SECTOR as u64).min(e);
                if cs < ce {
                    region[(cs - s) as usize..(ce - s) as usize]
                        .copy_from_slice(&img[(cs - b * bs) as usize..(ce - b * bs) as usize]);
                }
            }
        }
        #[cfg(feature = "test-hooks")]
        self.l1_hook_call(L1HookPoint::AfterLowerRead, rb0);
        for (i, b) in (rb0..=rb1).enumerate() {
            if keep[i] {
                continue;
            }
            let bs0 = s.max(b * bs);
            let be0 = e.min((b + 1) * bs);
            let dst_range = (bs0 - offset) as usize..(be0 - offset) as usize;
            let src: &[u8] = if use_scratch {
                let src = &scratch[(bs0 - s) as usize..(be0 - s) as usize];
                buf[dst_range].copy_from_slice(src);
                src
            } else {
                &buf[dst_range]
            };
            let rule = self.rules.action_for(b * bs, bs);
            if rule == RuleAction::Exclude {
                continue;
            }
            let v = vers[i];
            // Pinned blocks always get normal admission, also inside a scan.
            let scan_fill = scan && rule != RuleAction::Pin;
            l1.fill_ex(b, (bs0 - b * bs) as usize, src, epoch0, scan_fill, || self.version_of(b) == v);
        }
        Ok(())
    }

    /// Reads `buf.len()` bytes starting at `offset` using the strict 3-tier lookup:
    /// 1) Write-back journal overlays, 2) SSD read cache pool, 3) HDD.
    fn read_lower(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read overflow"))?;
        if end > self.hdd.capacity_bytes() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "read beyond disk capacity"));
        }
        struct FgGuard<'a>(&'a FlusherContext);
        impl Drop for FgGuard<'_> {
            fn drop(&mut self) {
                if self.0.journal.has_dirty() {
                    self.0.last_fg_read_ns.store(now_unix_ns(), Ordering::Relaxed);
                }
                self.0.fg_reads_in_flight.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.flusher_ctx.fg_reads_in_flight.fetch_add(1, Ordering::Relaxed);
        let _fg_guard = FgGuard(&self.flusher_ctx);

        let decay_gb = self.policy_decay_gb.load(Ordering::Relaxed);
        if decay_gb > 0 {
            let total_read = self.telemetry.bytes_read_from_ssd.load(Ordering::Relaxed)
                + self.telemetry.bytes_read_from_hdd.load(Ordering::Relaxed);
            if self.sketch.should_decay(total_read, decay_gb) {
                self.sketch.halve();
            }
        }

        // Only observe sequential detector eagerly when read-ahead is enabled; otherwise observe
        // lazily on the first cache miss so pure cache hits avoid the global detector mutex.
        let ra_enabled = self.policy_readahead.load(Ordering::Relaxed) > 0;
        let mut stream_opt = if ra_enabled {
            Some(self.seq_detect.observe(offset, buf.len() as u64))
        } else {
            None
        };
        let mut policy_opt: Option<EnginePolicy> = None;

        // 1. Snapshot journal overlays FIRST (strict 3-tier consistency; lock-free fast path when clean).
        let overlays = self.journal.snapshot_overlays(offset, buf.len() as u64)?;
        if !overlays.is_empty() {
            let mut spans: Vec<(u64, u64)> = overlays
                .iter()
                .map(|(os, od)| (*os, *os + od.len() as u64))
                .collect();
            spans.sort_unstable();
            let mut covered = offset;
            for (s, e) in spans {
                if s <= covered {
                    covered = covered.max(e);
                } else {
                    break;
                }
            }
            if covered >= end {
                self.telemetry.dirty_hits.fetch_add(1, Ordering::Relaxed);
                self.telemetry.read_hits.fetch_add(1, Ordering::Relaxed);
                self.telemetry.bytes_read_from_ssd.fetch_add(buf.len() as u64, Ordering::Relaxed);
                for (os, od) in overlays {
                    let s = (os - offset) as usize;
                    let e = (s + od.len()).min(buf.len());
                    buf[s..e].copy_from_slice(&od[..e - s]);
                }
                return Ok(());
            }
        }

        // 2 & 3. Read base blocks from SSD read cache (4 KiB sub-block slicing + contiguous
        // multi-block coalescing) or fall back to HDD on miss.
        const MAX_COALESCE_BLOCKS: usize = 16;
        let bs = self.block_size;
        let first_block = offset / bs;
        let last_block = (end - 1) / bs;

        if first_block == last_block {
            // Ultra-fast single-block path (handles all 4 KiB..64 KiB aligned reads without loop overhead).
            let b = first_block;
            let freq = self.sketch.increment(b);
            let mut hit_ok = false;
            if let Some(hit) = self.read_cache.lookup(b) {
                let CacheHit { slot, gen, unverified_crc } = hit;
                let in_block = (offset - b * bs) as usize;
                let n = buf.len();
                // A restored block is read whole the first time so its checksum can be verified.
                let (sub_start, sub_end) = if unverified_crc.is_some() {
                    (0, bs as usize)
                } else {
                    ((in_block / 4096) * 4096, (in_block + n).div_ceil(4096) * 4096)
                };
                let sub_len = sub_end - sub_start;
                let ssd_off = self.slot_offset(slot) + sub_start as u64;
                let t0 = Instant::now();
                hit_ok = with_tls_aligned_buf(sub_len, |scratch| {
                    if self.ssd.read_at(ssd_off, scratch).is_ok()
                        && self.read_cache.gen_matches(slot, gen)
                        && self.verify_restored(b, hit, scratch)
                    {
                        let so = in_block - sub_start;
                        buf.copy_from_slice(&scratch[so..so + n]);
                        true
                    } else {
                        false
                    }
                });
                if hit_ok {
                    self.telemetry.record_ssd_latency(t0.elapsed().as_micros() as u64);
                    self.telemetry.read_hits.fetch_add(1, Ordering::Relaxed);
                    self.telemetry.bytes_read_from_ssd.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
            if !hit_ok {
                let stream = *stream_opt
                    .get_or_insert_with(|| self.seq_detect.observe(offset, buf.len() as u64));
                let policy = policy_opt
                    .get_or_insert_with(|| self.flusher_ctx.policy.read().clone());
                self.read_miss_block(b, freq, offset, end, buf, stream, policy)?;
            }
        } else {
            let max_scratch = ((last_block - first_block + 1).min(MAX_COALESCE_BLOCKS as u64) * bs) as usize;
            with_tls_aligned_buf(max_scratch, |tls_buf| -> io::Result<()> {
                let mut b = first_block;
                let mut carry: Option<(u64, u8, Option<CacheHit>)> = None;

                while b <= last_block {
                    let (freq, hit_first) = match carry.take() {
                        Some((cb, cfreq, chit)) if cb == b => (cfreq, chit),
                        _ => (self.sketch.increment(b), self.read_cache.lookup(b)),
                    };

                    if let Some(first_hit) = hit_first {
                        let first_slot = first_hit.slot;
                        let mut hits = [first_hit; MAX_COALESCE_BLOCKS];
                        let mut run_len = 1usize;

                        while run_len < MAX_COALESCE_BLOCKS && b + (run_len as u64) <= last_block {
                            let nb = b + run_len as u64;
                            let nfreq = self.sketch.increment(nb);
                            let nhit = self.read_cache.lookup(nb);
                            match nhit {
                                Some(h) if h.slot == first_slot + run_len as u32 => {
                                    hits[run_len] = h;
                                    run_len += 1;
                                }
                                _ => {
                                    carry = Some((nb, nfreq, nhit));
                                    break;
                                }
                            }
                        }

                        let run_start = b * bs;
                        let copy_start = offset.max(run_start);
                        let copy_end = end.min((b + run_len as u64) * bs);
                        let dst_off = (copy_start - offset) as usize;
                        let in_run = (copy_start - run_start) as usize;
                        let n = (copy_end - copy_start) as usize;

                        let (sub_start, sub_end) = if hits[..run_len].iter().any(|h| h.unverified_crc.is_some()) {
                            (0, run_len * bs as usize)
                        } else {
                            ((in_run / 4096) * 4096, (in_run + n).div_ceil(4096) * 4096)
                        };
                        let sub_len = sub_end - sub_start;
                        let ssd_off = self.slot_offset(first_slot) + sub_start as u64;

                        let t0 = Instant::now();
                        let scratch = &mut tls_buf[..sub_len];
                        let mut batch_ok = self.ssd.read_at(ssd_off, scratch).is_ok();
                        if batch_ok {
                            for (k, &hit) in hits[..run_len].iter().enumerate() {
                                // Whole blocks were read if any of them needs verification.
                                let full_block = || &scratch[k * bs as usize..(k + 1) * bs as usize];
                                if !self.read_cache.gen_matches(hit.slot, hit.gen)
                                    || (hit.unverified_crc.is_some()
                                        && !self.verify_restored(b + k as u64, hit, full_block()))
                                {
                                    batch_ok = false;
                                    break;
                                }
                            }
                        }

                        if batch_ok {
                            let slice_off = in_run - sub_start;
                            buf[dst_off..dst_off + n]
                                .copy_from_slice(&scratch[slice_off..slice_off + n]);
                            self.telemetry.record_ssd_latency(t0.elapsed().as_micros() as u64);
                            self.telemetry.read_hits.fetch_add(run_len as u64, Ordering::Relaxed);
                            self.telemetry.bytes_read_from_ssd.fetch_add(n as u64, Ordering::Relaxed);
                            b += run_len as u64;
                            continue;
                        }

                        // Rare fallback if a slot in the batch was evicted/invalidated concurrently.
                        let stream = *stream_opt
                            .get_or_insert_with(|| self.seq_detect.observe(offset, buf.len() as u64));
                        let policy = policy_opt
                            .get_or_insert_with(|| self.flusher_ctx.policy.read().clone());
                        for k in 0..run_len {
                            let fb = b + k as u64;
                            let ffreq = if k == 0 { freq } else { self.sketch.estimate(fb) };
                            self.read_miss_block(fb, ffreq, offset, end, buf, stream, policy)?;
                        }
                        b += run_len as u64;
                        continue;
                    }

                    // Coalesce consecutive cache-miss blocks (up to MAX_COALESCE_BLOCKS = 1 MiB)
                    // into ONE sequential HDD read instead of one 64 KiB read per block!
                    let mut miss_freqs = [0u8; MAX_COALESCE_BLOCKS];
                    let mut miss_vers = [0u64; MAX_COALESCE_BLOCKS];
                    miss_freqs[0] = freq;
                    miss_vers[0] = self.version_of(b);
                    let mut miss_len = 1usize;
                    while miss_len < MAX_COALESCE_BLOCKS && b + (miss_len as u64) <= last_block {
                        let nb = b + miss_len as u64;
                        let nfreq = self.sketch.increment(nb);
                        let nhit = self.read_cache.lookup(nb);
                        match nhit {
                            None => {
                                miss_freqs[miss_len] = nfreq;
                                miss_vers[miss_len] = self.version_of(nb);
                                miss_len += 1;
                            }
                            Some(_) => {
                                carry = Some((nb, nfreq, nhit));
                                break;
                            }
                        }
                    }

                    let stream = *stream_opt
                        .get_or_insert_with(|| self.seq_detect.observe(offset, buf.len() as u64));
                    let policy = policy_opt
                        .get_or_insert_with(|| self.flusher_ctx.policy.read().clone());

                    let run_start = b * bs;
                    let copy_start = offset.max(run_start);
                    let copy_end = end.min((b + miss_len as u64) * bs);
                    let dst_off = (copy_start - offset) as usize;
                    let total_n = (copy_end - copy_start) as usize;
                    let hdd_cap = self.hdd.capacity_bytes();

                    // Decide caching before the HDD read so partially covered edge blocks of the
                    // run can be read whole (one larger sequential read) and promoted without a
                    // second seek in the promo worker. Overlay state is sampled before the read
                    // (see `read_miss_block`).
                    let mut miss_rules = [RuleAction::None; MAX_COALESCE_BLOCKS];
                    let mut miss_cache = [false; MAX_COALESCE_BLOCKS];
                    for k in 0..miss_len {
                        miss_rules[k] = self.rules.action_for((b + k as u64) * bs, bs);
                        miss_cache[k] = should_cache_read(stream, miss_freqs[k], policy, miss_rules[k]);
                    }
                    // Per-block overlay state sampled before the HDD read (one journal lock): a
                    // dirty block elsewhere in the request must not stop clean blocks from being
                    // read whole and handed to the promoter.
                    let mut miss_dirty = [false; MAX_COALESCE_BLOCKS];
                    self.journal.blocks_with_overlay(b, &mut miss_dirty[..miss_len]);
                    let last_k = miss_len - 1;
                    let run_end = ((b + miss_len as u64) * bs).min(hdd_cap);
                    let extend_head = copy_start > run_start && miss_cache[0] && !miss_dirty[0];
                    let extend_tail =
                        copy_end < run_end && miss_cache[last_k] && !miss_dirty[last_k];
                    let read_start = if extend_head { run_start } else { copy_start };
                    let read_end = if extend_tail { run_end } else { copy_end };
                    let read_n = (read_end - read_start) as usize;

                    self.telemetry.read_misses.fetch_add(miss_len as u64, Ordering::Relaxed);
                    let io_t = Instant::now();
                    let extended = read_start != copy_start || read_end != copy_end;
                    if extended {
                        // tls_buf holds up to MAX_COALESCE_BLOCKS blocks; the run never exceeds that.
                        let scratch = &mut tls_buf[..read_n];
                        self.hdd.read_at(read_start, scratch)?;
                        let so = (copy_start - read_start) as usize;
                        buf[dst_off..dst_off + total_n].copy_from_slice(&scratch[so..so + total_n]);
                    } else {
                        self.hdd.read_at(copy_start, &mut buf[dst_off..dst_off + total_n])?;
                    }
                    self.flusher_ctx.record_hdd_latency_us(io_t.elapsed().as_micros() as u64);
                    self.telemetry.bytes_read_from_hdd.fetch_add(read_n as u64, Ordering::Relaxed);

                    for k in 0..miss_len {
                        let bk = b + k as u64;
                        let block_start = bk * bs;
                        let block_rule = miss_rules[k];
                        if miss_cache[k] {
                            let valid_len = hdd_cap.saturating_sub(block_start).min(bs) as usize;
                            let pin = block_rule == RuleAction::Pin;
                            if block_start >= read_start
                                && block_start + valid_len as u64 <= read_end
                                && self.version_of(bk) == miss_vers[k]
                                && !miss_dirty[k]
                            {
                                match self.pool.try_acquire() {
                                    Some(mut pbuf) => {
                                        let src: &[u8] = if extended {
                                            let s = (block_start - read_start) as usize;
                                            &tls_buf[s..s + valid_len]
                                        } else {
                                            let s = (block_start - offset) as usize;
                                            &buf[s..s + valid_len]
                                        };
                                        pbuf[..valid_len].copy_from_slice(src);
                                        if valid_len < bs as usize {
                                            pbuf[valid_len..].fill(0);
                                        }
                                        self.enqueue_promo(bk, miss_freqs[k], pin, Some((miss_vers[k], pbuf)));
                                    }
                                    // Promoter backlogged: drop instead of re-reading the block from
                                    // the HDD (that seek would slow down the foreground stream).
                                    None if !pin => {
                                        self.telemetry.promotions_dropped.fetch_add(1, Ordering::Relaxed);
                                    }
                                    None => self.enqueue_promo(bk, miss_freqs[k], pin, None),
                                }
                            } else {
                                self.enqueue_promo(bk, miss_freqs[k], pin, None);
                            }
                        } else {
                            self.telemetry.sequential_bypasses.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    b += miss_len as u64;
                }
                Ok(())
            })?;
        }

        // Apply any partial dirty overlays on top of the base blocks.
        if !overlays.is_empty() {
            self.telemetry.dirty_hits.fetch_add(1, Ordering::Relaxed);
            for (os, od) in overlays {
                let s = (os - offset) as usize;
                let e = (s + od.len()).min(buf.len());
                buf[s..e].copy_from_slice(&od[..e - s]);
            }
        }

        // Optional sequential read-ahead (async, dropped under pressure).
        if ra_enabled {
            let stream = stream_opt.unwrap();
            let policy = policy_opt.get_or_insert_with(|| self.flusher_ctx.policy.read().clone());
            let rule = self.rules.action_for(offset, buf.len() as u64);
            let ra = readahead_blocks(stream, policy, rule);
            if ra > 0 {
                let max_block = self.hdd.capacity_bytes() / bs;
                for i in 1..=ra as u64 {
                    let nb = last_block + i;
                    if nb >= max_block {
                        break;
                    }
                    if !self.read_cache.contains(nb) {
                        let br = self.rules.action_for(nb * bs, bs);
                        if br != RuleAction::Exclude {
                            self.enqueue_promo(nb, 2, br == RuleAction::Pin, None);
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Checks a block restored from the persisted index against its stored checksum before its data is
    /// used for the first time. Returns `false` (and forgets the block) if the slot holds other data.
    fn verify_restored(&self, block: u64, hit: CacheHit, data: &[u8]) -> bool {
        let Some(expected) = hit.unverified_crc else { return true };
        if crate::eviction::slot_checksum(block, data) == expected {
            self.read_cache.mark_verified(block, hit.slot);
            return true;
        }
        self.checksum_rejects.fetch_add(1, Ordering::Relaxed);
        if self.read_cache.gen_matches(hit.slot, hit.gen) && self.read_cache.invalidate(block) {
            self.note_index_change(1);
        }
        false
    }

    fn read_miss_block(
        &self,
        b: u64,
        freq: u8,
        offset: u64,
        end: u64,
        buf: &mut [u8],
        stream: crate::seq_detect::StreamInfo,
        policy: &EnginePolicy,
    ) -> io::Result<()> {
        let bs = self.block_size;
        let block_start = b * bs;
        let copy_start = offset.max(block_start);
        let copy_end = end.min(block_start + bs);
        let dst_off = (copy_start - offset) as usize;
        let n = (copy_end - copy_start) as usize;
        let ver_before = self.version_of(b);
        let block_rule = self.rules.action_for(block_start, bs);
        let cache_it = should_cache_read(stream, freq, policy, block_rule);
        let valid_len = self.hdd.capacity_bytes().saturating_sub(block_start).min(bs) as usize;
        // Checked BEFORE the HDD read: with no overlay at this point the HDD holds the current
        // block, and any later write bumps the version (re-checked by `promote_block`). Checking
        // after the read would race with a flush that completes in between (stale HDD data).
        let clean_before = !self.journal.block_has_overlay(b);

        self.telemetry.read_misses.fetch_add(1, Ordering::Relaxed);

        // Partial-block miss that will be promoted: read the whole block once and hand it to the
        // promoter, instead of a small read now plus a second 64 KiB seek in the promo worker.
        // Skipped when the promotion could not be queued anyway (block already in flight or queue
        // full): then the larger read would be wasted.
        if cache_it
            && clean_before
            && (copy_start != block_start || n != valid_len)
            && self.promo_pending.load(Ordering::Relaxed) < PROMO_QUEUE_CAP
            && !self.promo_inflight.lock().contains(&b)
        {
            if let Some(mut pbuf) = self.pool.try_acquire() {
                let io_t = Instant::now();
                self.hdd.read_at(block_start, &mut pbuf[..valid_len])?;
                self.flusher_ctx.record_hdd_latency_us(io_t.elapsed().as_micros() as u64);
                self.telemetry.bytes_read_from_hdd.fetch_add(valid_len as u64, Ordering::Relaxed);
                if valid_len < bs as usize {
                    pbuf[valid_len..].fill(0);
                }
                let in_blk = (copy_start - block_start) as usize;
                buf[dst_off..dst_off + n].copy_from_slice(&pbuf[in_blk..in_blk + n]);
                let prefetched = (self.version_of(b) == ver_before).then_some((ver_before, pbuf));
                self.enqueue_promo(b, freq, block_rule == RuleAction::Pin, prefetched);
                return Ok(());
            }
        }
        // Pool empty = promoter backlogged: skip the promotion rather than paying a second seek.
        let drop_promo = cache_it && clean_before && block_rule != RuleAction::Pin;

        let io_t = Instant::now();
        self.hdd.read_at(copy_start, &mut buf[dst_off..dst_off + n])?;
        self.flusher_ctx.record_hdd_latency_us(io_t.elapsed().as_micros() as u64);
        self.telemetry.bytes_read_from_hdd.fetch_add(n as u64, Ordering::Relaxed);

        if cache_it {
            let mut prefetched = None;
            if copy_start == block_start
                && n == valid_len
                && self.version_of(b) == ver_before
                && clean_before
            {
                prefetched = self.pool.try_acquire().map(|mut pbuf| {
                    pbuf[..valid_len].copy_from_slice(&buf[dst_off..dst_off + valid_len]);
                    if valid_len < bs as usize {
                        pbuf[valid_len..].fill(0);
                    }
                    (ver_before, pbuf)
                });
            }
            if prefetched.is_none() && drop_promo && self.pool.available() == 0 {
                self.telemetry.promotions_dropped.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            self.enqueue_promo(b, freq, block_rule == RuleAction::Pin, prefetched);
        } else {
            self.telemetry.sequential_bypasses.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Writes `data` at `offset`. With the RAM L1 enabled the write holds the write gates of all
    /// touched blocks, updates the L1 before the lower tiers see the data, and fences racing fills
    /// afterwards (see `ram_cache.rs`). With deferred writes enabled the data is acknowledged from
    /// the L1 and flushed later by the RAM flusher; `fua` is ignored then.
    pub fn write(&self, offset: u64, data: &[u8], fua: bool) -> io::Result<()> {
        let Some(l1) = self.ram.as_ref() else {
            return self.write_lower(offset, data, fua);
        };
        l1.note_io();
        if data.is_empty() {
            return Ok(());
        }
        if offset.checked_add(data.len() as u64).map_or(true, |e| e > self.hdd.capacity_bytes()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "write beyond disk capacity"));
        }
        let bs = self.block_size;
        let end = offset + data.len() as u64;
        let first = offset / bs;
        let last = (end - 1) / bs;
        if l1.defer_enabled() {
            if let Some(r) = self.write_deferred(l1, offset, data, first, last) {
                return r;
            }
        }
        let _gates = l1.lock_gates(first, last);
        self.write_l1_sync_locked(l1, offset, data, fua)
    }

    /// Write through the L1 to the lower tiers (caller holds the write gates of all touched blocks).
    fn write_l1_sync_locked(&self, l1: &RamCache, offset: u64, data: &[u8], fua: bool) -> io::Result<()> {
        let bs = self.block_size;
        let end = offset + data.len() as u64;
        let first = offset / bs;
        let last = (end - 1) / bs;
        let clip = |b: u64| {
            let s = offset.max(b * bs);
            let e = end.min((b + 1) * bs);
            ((s - b * bs) as usize, (s - offset) as usize, (e - s) as usize)
        };
        let mut toks: Vec<(u64, Option<WriteToken>)> = Vec::with_capacity((last - first + 1) as usize);
        for b in first..=last {
            let (in_blk, at, n) = clip(b);
            // Excluded blocks are not cached, except that dirty sectors must take the new data.
            if self.rules.action_for(b * bs, bs) == RuleAction::Exclude && !l1.has_dirty(b) {
                l1.invalidate(b, in_blk, n, || self.bump_version(b));
                toks.push((b, None));
            } else {
                let t = l1.write_begin(b, in_blk, &data[at..at + n], || self.bump_version(b));
                toks.push((b, Some(t)));
            }
        }
        #[cfg(feature = "test-hooks")]
        self.l1_hook_call(L1HookPoint::BeforeLowerWrite, first);
        let r = self.write_lower(offset, data, fua);
        #[cfg(feature = "test-hooks")]
        self.l1_hook_call(L1HookPoint::AfterLowerWrite, first);
        for (b, tok) in toks {
            let (in_blk, _, n) = clip(b);
            match tok {
                Some(t) if r.is_ok() => l1.write_finish(b, in_blk, n, t, || self.bump_version(b)),
                _ => l1.invalidate(b, in_blk, n, || self.bump_version(b)),
            }
        }
        r
    }

    /// Deferred write: acknowledges `data` from the L1. Returns `None` if the request is not
    /// eligible (excluded blocks, larger than half the write space, last sector beyond the disk)
    /// and must take the write-through path.
    fn write_deferred(
        &self,
        l1: &RamCache,
        offset: u64,
        data: &[u8],
        first: u64,
        last: u64,
    ) -> Option<io::Result<()>> {
        let bs = self.block_size;
        let sec = SECTOR as u64;
        let end = offset + data.len() as u64;
        let a0 = offset / sec * sec;
        let a1 = end.div_ceil(sec) * sec;
        if a1 > self.hdd.capacity_bytes() {
            return None;
        }
        let nblocks = (last - first + 1) as usize;
        if nblocks > l1.dirty_cap_total() / 2 {
            return None;
        }
        if (first..=last).any(|b| self.rules.action_for(b * bs, bs) == RuleAction::Exclude) {
            return None;
        }
        // Deferred data ends up in the journal: hold deferred writers too while the write-back
        // dirty set is over its byte / drain-time limit (no gates held here).
        if let Err(e) = self.dirty_backpressure() {
            return Some(Err(e));
        }
        // Backpressure before taking gates: the flusher needs gates to make space.
        self.l1_wait_space(l1, nblocks);
        let _gates = l1.lock_gates(first, last);
        // A shutdown may have drained the L1 while this writer waited: nothing may be deferred
        // after the final drain, so write through under the same gates.
        if self.shut_down.load(Ordering::SeqCst) {
            return Some(self.write_l1_sync_locked(l1, offset, data, false));
        }
        Some(self.write_deferred_locked(l1, offset, data, a0, a1))
    }

    fn write_deferred_locked(&self, l1: &RamCache, offset: u64, data: &[u8], a0: u64, a1: u64) -> io::Result<()> {
        let bs = self.block_size;
        let sec = SECTOR as u64;
        let end = offset + data.len() as u64;
        // Partial sectors: read-modify-write through the coherent path before the acknowledgement.
        let owned;
        let abuf: &[u8] = if a0 == offset && a1 == end {
            data
        } else {
            let mut v = vec![0u8; (a1 - a0) as usize];
            if a0 != offset {
                self.l1_read_sector_locked(l1, a0, &mut v[..SECTOR])?;
            }
            let tail = a1 - sec;
            if a1 != end && (tail != a0 || a0 == offset) {
                let n = v.len();
                self.l1_read_sector_locked(l1, tail, &mut v[n - SECTOR..])?;
            }
            v[(offset - a0) as usize..(end - a0) as usize].copy_from_slice(data);
            owned = v;
            &owned
        };
        let mut sync_runs: Vec<(u64, u64)> = Vec::new();
        for b in a0 / bs..=(a1 - 1) / bs {
            let s = a0.max(b * bs);
            let e = a1.min((b + 1) * bs);
            let src = &abuf[(s - a0) as usize..(e - a0) as usize];
            if l1.write_deferred(b, (s - b * bs) as usize, src, || self.bump_version(b)) {
                continue;
            }
            l1.stats.sync_fallbacks.fetch_add(1, Ordering::Relaxed);
            match sync_runs.last_mut() {
                Some(r) if r.1 + 1 == b => r.1 = b,
                _ => sync_runs.push((b, b)),
            }
        }
        // Blocks whose shard has no write space left go to the lower tier right away.
        for (r0, r1) in sync_runs {
            let s = a0.max(r0 * bs);
            let e = a1.min((r1 + 1) * bs);
            self.write_l1_sync_locked(l1, s, &abuf[(s - a0) as usize..(e - a0) as usize], false)?;
        }
        if l1.dirty_total() * 4 >= l1.dirty_cap_total() * 3 {
            self.ram_flusher_ctl.kick();
        }
        Ok(())
    }

    /// Reads the 4 KiB sector at `off` coherently (caller holds the block's write gate): from the
    /// L1 if valid there, else from the lower tiers.
    fn l1_read_sector_locked(&self, l1: &RamCache, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let b = off / self.block_size;
        if l1.try_read(b, (off - b * self.block_size) as usize, buf) {
            return Ok(());
        }
        self.read_lower(off, buf)
    }

    /// Waits (bounded) until the write space can take `nblocks` more dirty blocks.
    fn l1_wait_space(&self, l1: &RamCache, nblocks: usize) {
        let cap = l1.dirty_cap_total();
        let need = |l1: &RamCache| l1.dirty_total() + nblocks;
        if need(l1) * 4 >= cap * 3 {
            self.ram_flusher_ctl.kick();
        }
        if need(l1) <= cap || self.ram_flush_failing.load(Ordering::Relaxed) {
            return;
        }
        l1.stats.backpressure_waits.fetch_add(1, Ordering::Relaxed);
        let deadline = Instant::now() + L1_SPACE_WAIT;
        while need(l1) > cap && Instant::now() < deadline && !self.shut_down.load(Ordering::Relaxed) {
            self.ram_flusher_ctl.kick();
            l1.wait_space(Duration::from_millis(20));
        }
    }

    /// One RAM flusher tick (see [`CacheEngine::l1_flush_round`]).
    fn l1_flush_tick(&self) -> Tick {
        let Some(l1) = self.ram.as_ref() else { return Tick::Exit };
        if l1.dirty_total() == 0 {
            return Tick::Idle;
        }
        let now = l1.now_ms();
        let plan = flush_plan(&FlushInput {
            mode: self.ram_flush_mode,
            dirty: l1.dirty_total(),
            cap: l1.dirty_cap_total(),
            now_ms: now,
            period_start_ms: self.ram_period_start_ms.load(Ordering::Relaxed),
            latency_ms: self.ram_defer_latency.as_millis() as u64,
            idle: l1.io_idle_ms() >= IDLE_AFTER_MS,
            ignore_idle: self.ram_flush_ignore_idle,
            tick_ms: self.ram_tick.as_millis() as u64,
        });
        if plan.count == 0 {
            return Tick::Idle;
        }
        match self.l1_flush_round(l1, Some(plan.count), false) {
            Ok(n) => {
                if plan.period_due {
                    self.ram_period_start_ms.store(now, Ordering::Relaxed);
                }
                self.ram_flush_failing.store(false, Ordering::Relaxed);
                if n == 0 {
                    Tick::Idle
                } else {
                    Tick::Progress
                }
            }
            Err(_) => {
                self.ram_flush_failing.store(true, Ordering::Relaxed);
                Tick::Failed
            }
        }
    }

    /// Flushes dirty L1 blocks to the lower tier of the current cache mode (SSD journal in
    /// write-back, HDD in write-through): all of them with `oldest == None`, otherwise the
    /// `oldest` blocks with the oldest deferred data (the count comes from [`flush_plan`]). Each run of contiguous blocks is snapshotted and written under its write gates
    /// (unless `gates_held`: the caller holds all gates); dirty bits are cleared only after the
    /// durability barrier and only if unchanged. Returns the number of blocks cleaned.
    fn l1_flush_round(&self, l1: &RamCache, oldest: Option<usize>, gates_held: bool) -> io::Result<usize> {
        let mut cands = l1.dirty_blocks();
        if let Some(k) = oldest {
            if k < cands.len() {
                cands.select_nth_unstable_by_key(k, |c| c.1);
                cands.truncate(k);
            }
        }
        if cands.is_empty() {
            return Ok(0);
        }
        let mut blocks: Vec<u64> = cands.into_iter().map(|c| c.0).collect();
        blocks.sort_unstable();
        blocks.dedup();
        let mut pending: Vec<FlushSnap> = Vec::new();
        let mut pending_bytes = 0usize;
        let mut modes = (false, false);
        let mut cleaned = 0usize;
        let mut i = 0;
        while i < blocks.len() {
            let r0 = blocks[i];
            let mut j = i + 1;
            while j < blocks.len() && blocks[j] == blocks[j - 1] + 1 && blocks[j] - r0 < L1_FLUSH_RUN_BLOCKS {
                j += 1;
            }
            let r1 = blocks[j - 1];
            i = j;
            let res = {
                // Without held gates, wait for dirty space first and write without waiting under
                // the gates; with held gates (caller's write path) wait inside as before.
                if !gates_held {
                    self.dirty_backpressure()?;
                }
                let _g = (!gates_held).then(|| l1.lock_gates(r0, r1));
                let snaps: Vec<FlushSnap> = (r0..=r1).filter_map(|b| l1.flush_snapshot(b)).collect();
                #[cfg(feature = "test-hooks")]
                self.l1_hook_call(L1HookPoint::FlushSnapshotTaken, r0);
                let m0 = self.cache_mode();
                let r = self.l1_write_snaps(&snaps, gates_held);
                for m in [m0, self.cache_mode()] {
                    match m {
                        CacheMode::WriteThrough => modes.0 = true,
                        CacheMode::WriteBack => modes.1 = true,
                    }
                }
                r.map(|n| (snaps, n))
            };
            match res {
                Ok((snaps, n)) => {
                    pending_bytes += n;
                    pending.extend(snaps);
                }
                Err(e) => {
                    l1.stats.flush_errors.fetch_add(1, Ordering::Relaxed);
                    let _ = self.l1_flush_commit(l1, &mut pending, &mut modes);
                    return Err(e);
                }
            }
            if pending_bytes >= L1_FLUSH_BATCH_BYTES {
                cleaned += self.l1_flush_commit(l1, &mut pending, &mut modes)?;
                pending_bytes = 0;
            }
        }
        cleaned += self.l1_flush_commit(l1, &mut pending, &mut modes)?;
        Ok(cleaned)
    }

    /// Writes the dirty sectors of `snaps` (ascending blocks) to the lower tier, coalescing
    /// adjacent sectors. Returns the number of bytes written.
    fn l1_write_snaps(&self, snaps: &[FlushSnap], backpressure: bool) -> io::Result<usize> {
        let bs = self.block_size;
        let mut seg: Vec<u8> = Vec::new();
        let mut seg_off = 0u64;
        let mut total = 0usize;
        for snap in snaps {
            for i in 0..(bs as usize / SECTOR) {
                if snap.mask & (1 << i) == 0 {
                    continue;
                }
                let off = snap.block * bs + (i * SECTOR) as u64;
                if !seg.is_empty() && seg_off + seg.len() as u64 != off {
                    self.write_lower_bp(seg_off, &seg, false, backpressure)?;
                    total += seg.len();
                    seg.clear();
                }
                if seg.is_empty() {
                    seg_off = off;
                }
                seg.extend_from_slice(&snap.data[i * SECTOR..(i + 1) * SECTOR]);
            }
        }
        if !seg.is_empty() {
            self.write_lower_bp(seg_off, &seg, false, backpressure)?;
            total += seg.len();
        }
        Ok(total)
    }

    /// Durability barrier for the flushed snapshots, then conditional cleaning.
    fn l1_flush_commit(
        &self,
        l1: &RamCache,
        pending: &mut Vec<FlushSnap>,
        modes: &mut (bool, bool),
    ) -> io::Result<usize> {
        if pending.is_empty() {
            return Ok(0);
        }
        let (wt, wb) = std::mem::take(modes);
        let barrier = (|| {
            if wt {
                self.hdd.flush()?;
            }
            if wb {
                let t0 = Instant::now();
                self.ssd.flush()?;
                self.telemetry.record_ssd_latency(t0.elapsed().as_micros() as u64);
            }
            Ok::<(), io::Error>(())
        })();
        if let Err(e) = barrier {
            l1.stats.flush_errors.fetch_add(1, Ordering::Relaxed);
            pending.clear();
            return Err(e);
        }
        #[cfg(feature = "test-hooks")]
        self.l1_hook_call(L1HookPoint::FlushBeforeClean, pending[0].block);
        let (mut n, mut bytes) = (0usize, 0u64);
        for snap in pending.drain(..) {
            if l1.flush_complete(&snap) {
                n += 1;
                bytes += snap.mask.count_ones() as u64 * SECTOR as u64;
            }
        }
        l1.stats.flushes.fetch_add(1, Ordering::Relaxed);
        l1.stats.flushed_bytes.fetch_add(bytes, Ordering::Relaxed);
        Ok(n)
    }

    /// Flushes every deferred write (caller holds all write gates, so none can be added).
    fn l1_drain_locked(&self) -> io::Result<()> {
        let Some(l1) = self.ram.as_ref() else { return Ok(()) };
        for _ in 0..4 {
            if l1.dirty_total() == 0 {
                return Ok(());
            }
            self.l1_flush_round(l1, None, true)?;
        }
        if l1.dirty_total() == 0 {
            Ok(())
        } else {
            Err(io::Error::other("RAM cache: deferred writes could not be flushed"))
        }
    }

    /// Stops the RAM flusher without flushing (deferred writes stay in RAM) and waits for a
    /// running flush round to finish. Lets a simulated crash (drop without `shutdown`) take effect
    /// at once: otherwise a round in progress keeps the engine alive in the background.
    pub fn stop_ram_flusher(&self) {
        if let Some(f) = self.ram_flusher.lock().take() {
            f.stop();
        }
    }

    /// Number of deferred-write bytes not yet flushed (dirty L1 blocks times block size).
    pub fn l1_dirty_bytes(&self) -> u64 {
        self.ram.as_ref().map_or(0, |l1| l1.dirty_total() as u64 * self.block_size)
    }

    fn write_lower(&self, offset: u64, data: &[u8], fua: bool) -> io::Result<()> {
        self.write_lower_bp(offset, data, fua, true)
    }

    /// Writer-side throttle for the write-back dirty limits (bytes or estimated HDD drain
    /// time). It throttles, it never stalls: a writer waits for at most one batch of progress
    /// by the background flusher ("one in, one out") and never longer than `MAX_WAIT`, then
    /// its write is admitted even if the dirty set is still over the soft limit. Blocking
    /// until the limit clears is not an option: the background flusher drains oldest-first,
    /// so after a large sequential burst followed by scattered writes the estimated drain time
    /// only falls below the limit once nearly everything is flushed, and a stall of that length
    /// trips the virtual disk driver's request timeout (Windows then drops the disk). The
    /// journal capacity stays the hard limit. Without an active background flusher the writer
    /// flushes inline, bounded by the same deadline. The policy is re-read every round.
    fn dirty_backpressure(&self) -> io::Result<()> {
        const MAX_WAIT: Duration = Duration::from_secs(1);
        let ctx = &self.flusher_ctx;
        let start = Instant::now();
        let seen = ctx.bg_batches.load(Ordering::Relaxed);
        loop {
            if self.cache_mode() != CacheMode::WriteBack {
                return Ok(());
            }
            let (max_dirty, drain_limit) = {
                let pol = ctx.policy.read();
                (pol.max_dirty_bytes, FlusherContext::drain_limit_us(&pol))
            };
            if !ctx.dirty_over_limit(max_dirty, drain_limit) {
                return Ok(());
            }
            if start.elapsed() >= MAX_WAIT || ctx.bg_batches.load(Ordering::Relaxed) != seen {
                ctx.bp_admitted_over_limit.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            let bg_active = !ctx.paused.load(Ordering::Relaxed) && !self.shut_down.load(Ordering::Relaxed);
            if bg_active {
                ctx.signal_urgent();
                ctx.wait_for_space(Duration::from_millis(25));
                continue;
            }
            if !ctx.flush_one_batch(8 * 1024 * 1024, false)? {
                return Ok(());
            }
        }
    }

    /// `write_lower` with optional dirty backpressure: the RAM flusher waits BEFORE taking the
    /// L1 write gates and then writes without waiting, so gates are never held across a drain.
    fn write_lower_bp(&self, offset: u64, data: &[u8], fua: bool, backpressure: bool) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let cap = self.hdd.capacity_bytes();
        if offset.checked_add(data.len() as u64).map_or(true, |e| e > cap) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "write beyond disk capacity"));
        }
        // Lock order: L1 gates (held by L1 callers) before `mode_lock`.
        let _mode = self.mode_lock.read();
        let b0 = offset / self.block_size;
        let b1 = (offset + data.len() as u64 - 1) / self.block_size;

        match self.cache_mode() {
            CacheMode::WriteThrough => {
                // Durably mark the touched regions first, so after a crash the persisted index never
                // serves pre-write blocks. Held until the final invalidation below.
                let _hdd_write = self.flusher_ctx.regions.begin_hdd_write(&[(offset, data.len() as u64)])?;
                // Invalidate before acknowledging; bump version first to fence concurrent promotions.
                for b in b0..=b1 {
                    self.bump_version(b);
                    if self.read_cache.invalidate(b) {
                        self.note_index_change(1);
                        self.telemetry.write_hits.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.telemetry.write_misses.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let t0 = Instant::now();
                self.hdd.write_at(offset, data)?;
                self.hdd_needs_flush.store(true, Ordering::SeqCst);
                if fua {
                    self.flush_hdd_cache()?;
                }
                self.flusher_ctx.record_hdd_latency_us(t0.elapsed().as_micros() as u64);
                self.telemetry.bytes_written_to_hdd.fetch_add(data.len() as u64, Ordering::Relaxed);
                // Re-invalidate after write in case a promotion raced past version check.
                for b in b0..=b1 {
                    self.bump_version(b);
                    if self.read_cache.invalidate(b) {
                        self.note_index_change(1);
                    }
                }
                Ok(())
            }
            CacheMode::WriteBack => {
                let (max_dirty, drain_limit) = {
                    let pol = self.flusher_ctx.policy.read();
                    (pol.max_dirty_bytes, FlusherContext::drain_limit_us(&pol))
                };
                let max_chunk = self.journal.max_data_len();
                let mut pos = 0usize;
                while pos < data.len() {
                    let take = (data.len() - pos).min(max_chunk);
                    let chunk = &data[pos..pos + take];
                    let chunk_off = offset + pos as u64;

                    // Proactively switch background flusher to full-speed sweeps BEFORE hitting
                    // the ceiling so sustained writes stream smoothly without 0 MB/s stalls.
                    let cur_dirty = self.journal.dirty_bytes();
                    if cur_dirty >= (max_dirty / 4).saturating_mul(3)
                        || self.journal.fill_pct() >= 70.0
                        || drain_limit.is_some_and(|lim| self.flusher_ctx.est_drain_us() >= lim / 4 * 3)
                    {
                        self.flusher_ctx.signal_urgent();
                    }

                    if backpressure {
                        self.dirty_backpressure()?;
                    }

                    let mut full_waits = 0u32;
                    loop {
                        match self.journal.append(chunk_off, chunk) {
                            Ok(_) => break,
                            Err(e) if WriteBackJournal::is_full_error(&e) => {
                                let bg_active = !self.flusher_ctx.paused.load(Ordering::Relaxed)
                                    && !self.shut_down.load(Ordering::Relaxed);
                                if bg_active && full_waits < 8 {
                                    self.flusher_ctx.signal_urgent();
                                    self.flusher_ctx.wait_for_space(Duration::from_millis(25));
                                    full_waits += 1;
                                    continue;
                                }
                                if !self.flusher_ctx.flush_one_batch(8 * 1024 * 1024, false)? {
                                    return Err(e);
                                }
                                full_waits = 0;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    pos += take;
                }
                self.flusher_ctx.last_write_ns.store(now_unix_ns(), Ordering::Relaxed);
                self.telemetry.bytes_written_to_ssd.fetch_add(data.len() as u64, Ordering::Relaxed);
                self.telemetry.write_hits.fetch_add(1, Ordering::Relaxed);
                for b in b0..=b1 {
                    self.bump_version(b);
                    if self.read_cache.invalidate(b) {
                        self.note_index_change(1);
                    }
                }
                if fua {
                    let t0 = Instant::now();
                    self.ssd.flush()?;
                    self.telemetry.record_ssd_latency(t0.elapsed().as_micros() as u64);
                }
                self.flusher_ctx.notify_flusher();
                Ok(())
            }
        }
    }

    /// SCSI `UNMAP` handler: discards any pending write-back journal overlays covering `ranges`
    /// (`(byte_offset, byte_len)`) so cancelled file copies and deleted files are not needlessly
    /// flushed to the HDD, and invalidates matching blocks from the SSD read cache.
    ///
    /// Returns the number of dirty write-back bytes discarded.
    pub fn unmap(&self, ranges: &[(u64, u64)]) -> io::Result<u64> {
        let cap = self.hdd.capacity_bytes();
        let mut valid: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for &(offset, len) in ranges {
            if len == 0 {
                continue;
            }
            if offset.checked_add(len).map_or(true, |e| e > cap) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "unmap beyond disk capacity"));
            }
            valid.push((offset, len));
        }
        if valid.is_empty() {
            return Ok(0);
        }
        // UNMAP never modifies the HDD, so persisted blocks stay consistent with it and need no mark.

        // UNMAP mutates the logical content: serialize with writes touching the same blocks.
        // Lock order: L1 gates, then `mode_lock`.
        let bs = self.block_size;
        let gate_ranges: Vec<(u64, u64)> =
            valid.iter().map(|&(o, l)| (o / bs, (o + l - 1) / bs)).collect();
        let _gates = self.ram.as_ref().map(|l1| l1.lock_gates_ranges(&gate_ranges));
        let _mode = self.mode_lock.read();

        // Discard pending dirty journal overlays first so the flusher skips writing freed blocks.
        let discarded = self.journal.discard_ranges(&valid);

        // Fence concurrent promotions and drop cached read blocks covering the unmapped ranges.
        let inflight_blocks: Vec<u64> = {
            let inf = self.promo_inflight.lock();
            if inf.is_empty() {
                Vec::new()
            } else {
                inf.iter().copied().collect()
            }
        };
        for &(offset, len) in &valid {
            let b0 = offset / bs;
            let b1 = (offset + len - 1) / bs;
            for &b in &inflight_blocks {
                if b >= b0 && b <= b1 {
                    self.bump_version(b);
                }
            }
            let invalidated = self.read_cache.invalidate_range(b0, b1, |b| self.bump_version(b));
            if invalidated > 0 {
                self.note_index_change(invalidated as u64);
            }
        }
        // After the journal discard: also drops fills that raced it with pre-discard overlay data.
        if let Some(l1) = self.ram.as_ref() {
            for &(offset, len) in &valid {
                l1.invalidate_bytes(offset, offset + len, |b| self.bump_version(b));
            }
        }

        // Wake the flusher if we discarded dirty overlays so it can promptly reclaim journal ring
        // space (with zero HDD writes when whole batches were discarded).
        if discarded > 0 {
            if self.journal.dirty_bytes() == 0 {
                self.flusher_ctx.wake_flusher();
            } else {
                self.flusher_ctx.notify_flusher();
            }
        }
        Ok(discarded)
    }

    /// SCSI `SYNCHRONIZE CACHE` handler: in write-through flushes HDD; in write-back flushes SSD journal.
    pub fn sync_cache(&self) -> io::Result<()> {
        match self.cache_mode() {
            CacheMode::WriteThrough => {
                self.hdd_needs_flush.store(true, Ordering::SeqCst);
                self.flush_hdd_cache()
            }
            CacheMode::WriteBack => self.ssd.flush(),
        }
    }

    /// Flushes the HDD's write cache if any write-through data may still be in it. The flag is cleared
    /// before flushing so a write that completes meanwhile is never mistaken for a flushed one.
    fn flush_hdd_cache(&self) -> io::Result<()> {
        if self.hdd_needs_flush.swap(false, Ordering::SeqCst) {
            if let Err(e) = self.hdd.flush() {
                self.hdd_needs_flush.store(true, Ordering::SeqCst);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Drains the entire write-back journal to the HDD cleanly.
    /// Skips redundant `hdd.flush()` calls when no dirty journal records or unflushed write-through
    /// writes exist.
    pub fn flush_all_dirty(&self) -> io::Result<()> {
        // Deferred writes first: block writes and UNMAPs while the L1 is drained. The gates are
        // taken before looking at the dirty count, so a writer that is between its checks and
        // marking its blocks dirty finishes first and is drained too.
        let _gates = self.ram.as_ref().filter(|l1| l1.defer_enabled()).map(|l1| l1.lock_gates(0, u64::MAX / 2));
        let drained = if _gates.is_some() { self.l1_drain_locked() } else { Ok(()) };
        // The journal is drained even if the L1 drain failed; the first error is reported.
        let journal = self.flush_journal_all();
        drained.and(journal)
    }

    /// Drains the write-back journal (and pending write-through writes) to the HDD.
    fn flush_journal_all(&self) -> io::Result<()> {
        // Every drained batch already flushed the HDD; this only covers write-through data.
        self.flusher_ctx.flush_all()?;
        self.flush_hdd_cache()
    }

    pub fn set_policy(&self, mut policy: EnginePolicy) -> WorkloadProfile {
        policy.block_size_kb = (self.block_size / 1024) as u32;
        policy.defer_write_secs =
            policy.defer_write_secs.min(openwincache_protocol::MAX_DEFER_WRITE_SECS);
        policy.max_dirty_drain_secs =
            policy.max_dirty_drain_secs.min(openwincache_protocol::MAX_DIRTY_DRAIN_SECS);
        self.read_cache.set_probation_pct(policy.probation_ratio_pct);
        self.policy_decay_gb.store(policy.decay_interval_gb, Ordering::Relaxed);
        self.policy_readahead.store(policy.readahead_blocks, Ordering::Relaxed);
        let p = policy.detect_profile();
        *self.flusher_ctx.policy.write() = policy;
        self.flusher_ctx.wake_flusher();
        p
    }

    pub fn set_profile(&self, profile: WorkloadProfile) -> EnginePolicy {
        let mut pol = EnginePolicy::for_profile(profile);
        pol.block_size_kb = (self.block_size / 1024) as u32;
        self.read_cache.set_probation_pct(pol.probation_ratio_pct);
        self.policy_decay_gb.store(pol.decay_interval_gb, Ordering::Relaxed);
        self.policy_readahead.store(pol.readahead_blocks, Ordering::Relaxed);
        *self.flusher_ctx.policy.write() = pol.clone();
        self.flusher_ctx.wake_flusher();
        pol
    }

    pub fn policy(&self) -> (WorkloadProfile, EnginePolicy) {
        let pol = self.flusher_ctx.policy.read().clone();
        (pol.detect_profile(), pol)
    }

    pub fn set_cache_mode(&self, mode: CacheMode) -> io::Result<()> {
        if mode == *self.cache_mode.read() {
            return Ok(());
        }
        // With deferred writes: block writes and UNMAPs during the switch and flush the deferred
        // data into the target of the old mode first.
        let _gates = self.ram.as_ref().filter(|l1| l1.defer_enabled()).map(|l1| l1.lock_gates(0, u64::MAX / 2));
        if mode == *self.cache_mode.read() {
            return Ok(());
        }
        if _gates.is_some() {
            self.l1_drain_locked()?;
        }
        // Exclude all writers into the lower tiers until the mode is switched: no write-back
        // append may land after the final journal drain below.
        let _mode = self.mode_lock.write();
        if mode == CacheMode::WriteThrough {
            self.flush_journal_all()?;
            self.flusher_ctx.paused.store(true, Ordering::Relaxed);
        } else {
            self.flusher_ctx.paused.store(false, Ordering::Relaxed);
            self.flusher_ctx.notify_flusher();
        }
        *self.cache_mode.write() = mode;
        let mut sb = self.flusher_ctx.sb_state.lock();
        sb.flags = (sb.flags & !FLAG_WRITE_BACK)
            | if mode == CacheMode::WriteBack { FLAG_WRITE_BACK } else { 0 };
        self.flusher_ctx.sb_mgr.write(&mut sb)
    }

    pub fn reset_cache(&self) -> io::Result<()> {
        self.prewarm.cancel.store(true, Ordering::SeqCst);
        if let Some(t) = self.prewarm.worker.lock().take() {
            let _ = t.join();
        }
        let _cg = self.ckpt_lock.lock();
        // With the L1 enabled, block writes and UNMAPs until the journal is reset so nothing can be
        // appended (and acknowledged) between the final drain and `reset_empty`.
        let _gates = self.ram.as_ref().map(|l1| l1.lock_gates(0, u64::MAX / 2));
        self.l1_drain_locked()?;
        // Also without an L1: exclude writers into the lower tiers (journal appends) until the
        // journal is reset.
        let _mode = self.mode_lock.write();
        self.flush_journal_all()?;
        self.read_cache.clear();
        if let Some(l1) = self.ram.as_ref() {
            l1.clear();
        }
        // Stream runs from before the reset must not classify the first reads after it.
        self.l1_seq.reset();
        self.journal.reset_empty();
        self.index_mutations.store(0, Ordering::SeqCst);
        self.flusher_ctx.index_dirty.store(false, Ordering::SeqCst);
        self.flusher_ctx.regions.drop_index(|sb| sb.journal_head = self.journal.head_l())
    }

    pub fn add_rule(&self, kind: CacheRuleKind) -> CacheRule {
        self.rules.add_rule(kind)
    }
    pub fn remove_rule(&self, id: u64) -> bool {
        self.rules.remove_rule(id)
    }
    pub fn list_rules(&self) -> Vec<CacheRule> {
        self.rules.list_rules()
    }

    /// Returns a snapshot of the current or most recent pre-warming job.
    pub fn prewarm_status(&self) -> PrewarmStatus {
        self.prewarm.status.read().clone()
    }

    /// Requests cancellation of an active pre-warming job. Any blocks already promoted stay cached.
    /// Returns `true` if a pre-warm job was actively running.
    pub fn cancel_prewarm(&self) -> bool {
        if self.prewarm.running.load(Ordering::SeqCst) {
            self.prewarm.cancel.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    fn is_prewarm_cancelled(&self) -> bool {
        self.prewarm.cancel.load(Ordering::Relaxed) || self.shut_down.load(Ordering::Relaxed)
    }

    /// Validates `folder` synchronously and starts an asynchronous background pre-warming job.
    ///
    /// - Uses free cache slots first, then replaces only lower-priority cached data (cold probation ->
    ///   idle main -> mildly warm main for Tier 0/1 high-priority files).
    /// - Strictly protects pinned folders (`PinFolder`), actively hot blocks (`freq >= 2`), and blocks
    ///   warmed by the current pre-warm job (never self-evicts/thrashes).
    /// - Respects `Exclude` and `Pin` rules, ranks files by HDD seek-avoidance efficiency, and reads
    ///   selected blocks in LBA-sorted 1 MiB sequential batches.
    pub fn start_prewarm(self: &Arc<Self>, folder: &str) -> io::Result<PrewarmStatus> {
        if self.shut_down.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "cache engine is shutting down"));
        }
        let trimmed = folder.trim().to_string();
        let source = self.rules.resolve_prewarm_source(&trimmed)?;

        let try_claim = || {
            self.prewarm
                .running
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        };
        let mut claimed = try_claim();
        if !claimed && !self.prewarm.status.read().phase.is_active() {
            // The previous job already published its final phase but its worker thread has
            // not cleared `running` yet: wait for that thread, then claim again.
            let prev = self.prewarm.worker.lock().take();
            if let Some(prev) = prev {
                let _ = prev.join();
            }
            claimed = try_claim();
        }
        if !claimed {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a pre-warm is already in progress",
            ));
        }

        // Reap any previous finished worker handle before launching a new one.
        if let Some(prev) = self.prewarm.worker.lock().take() {
            let _ = prev.join();
        }

        let job_id = self.prewarm.next_job_id.fetch_add(1, Ordering::SeqCst) + 1;
        let job_start_ticket = self.read_cache.current_ticket();
        if self.read_cache.prewarm_slot_budget(job_start_ticket).high_priority_total() == 0 {
            let status = PrewarmStatus {
                job_id,
                phase: PrewarmPhase::CacheFull,
                folder: trimmed,
                capped_by_capacity: true,
                ..Default::default()
            };
            *self.prewarm.status.write() = status.clone();
            self.prewarm.running.store(false, Ordering::SeqCst);
            return Ok(status);
        }

        self.prewarm.cancel.store(false, Ordering::SeqCst);
        let initial = PrewarmStatus {
            job_id,
            phase: PrewarmPhase::Scanning,
            folder: trimmed.clone(),
            ..Default::default()
        };
        *self.prewarm.status.write() = initial.clone();

        let eng = Arc::clone(self);
        match std::thread::Builder::new().name("owc-prewarm".into()).spawn(move || {
            struct RunningGuard<'a>(&'a AtomicBool);
            impl Drop for RunningGuard<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::SeqCst);
                }
            }
            let _guard = RunningGuard(&eng.prewarm.running);
            let _ = eng.execute_prewarm_job(job_id, job_start_ticket, trimmed, source);
        }) {
            Ok(handle) => {
                *self.prewarm.worker.lock() = Some(handle);
                Ok(initial)
            }
            Err(e) => {
                self.prewarm.running.store(false, Ordering::SeqCst);
                let mut st = self.prewarm.status.write();
                st.phase = PrewarmPhase::Failed;
                st.error = Some(e.to_string());
                Err(e)
            }
        }
    }

    /// Synchronous paced pre-warming of a folder (primarily used by tests and direct engine callers).
    /// Uses the same priority-aware, efficiency-ranked, LBA-sorted batch planner as [`Self::start_prewarm`].
    pub fn prewarm_folder(&self, folder: &str) -> io::Result<u64> {
        let trimmed = folder.trim().to_string();
        let source = self.rules.resolve_prewarm_source(&trimmed)?;
        if self
            .prewarm
            .running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a pre-warm is already in progress",
            ));
        }
        struct RunningGuard<'a>(&'a AtomicBool);
        impl Drop for RunningGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _guard = RunningGuard(&self.prewarm.running);
        let job_id = self.prewarm.next_job_id.fetch_add(1, Ordering::SeqCst) + 1;
        let job_start_ticket = self.read_cache.current_ticket();
        self.prewarm.cancel.store(false, Ordering::SeqCst);
        *self.prewarm.status.write() = PrewarmStatus {
            job_id,
            phase: PrewarmPhase::Scanning,
            folder: trimmed.clone(),
            ..Default::default()
        };
        Ok(self.execute_prewarm_job(job_id, job_start_ticket, trimmed, source))
    }

    fn execute_prewarm_job(
        &self,
        job_id: u64,
        job_start_ticket: u64,
        folder: String,
        source: PrewarmSource,
    ) -> u64 {
        let bs = self.block_size;
        let max_block = self.hdd.capacity_bytes().div_ceil(bs);
        let budget = self.read_cache.prewarm_slot_budget(job_start_ticket);
        let high_prio_cap = budget.high_priority_total();
        let std_cap = budget.standard_total();

        if high_prio_cap == 0 {
            *self.prewarm.status.write() = PrewarmStatus {
                job_id,
                phase: PrewarmPhase::CacheFull,
                folder,
                capped_by_capacity: true,
                ..Default::default()
            };
            return 0;
        }

        // Map: block -> (pinned, high_priority)
        let mut planned_map: HashMap<u64, (bool, bool)> = HashMap::new();
        let mut already_cached_set: HashSet<u64> = HashSet::new();
        let files_scanned;
        let mut files_selected = 0u64;
        let mut files_skipped = 0u64;
        let mut folder_candidate_bytes = 0u64;
        let mut capped_by_capacity = false;

        match source {
            PrewarmSource::Virtual { extents } => {
                // Collect unique non-excluded blocks, separating already-cached vs uncached.
                // Candidates beyond a few times the budget cannot be selected anyway; the bound
                // keeps a whole-disk extent from allocating one entry per disk block.
                let candidate_cap = high_prio_cap.max(std_cap).saturating_mul(4).max(4096);
                let mut uncached: Vec<(u64, bool, u8)> = Vec::new();
                let mut seen: HashSet<u64> = HashSet::new();
                let mut visited = 0u64;
                'extents: for (start, len) in extents {
                    if self.is_prewarm_cancelled() {
                        let mut st = self.prewarm.status.write();
                        st.phase = PrewarmPhase::Cancelled;
                        return 0;
                    }
                    if len == 0 || max_block == 0 {
                        continue;
                    }
                    let b0 = start / bs;
                    let b1 = ((start.saturating_add(len - 1)) / bs).min(max_block - 1);
                    for b in b0..=b1 {
                        visited += 1;
                        if visited % 65_536 == 0 && self.is_prewarm_cancelled() {
                            let mut st = self.prewarm.status.write();
                            st.phase = PrewarmPhase::Cancelled;
                            return 0;
                        }
                        if uncached.len() >= candidate_cap {
                            capped_by_capacity = true;
                            break 'extents;
                        }
                        if !seen.insert(b) {
                            continue;
                        }
                        let action = self.rules.action_for(b * bs, bs);
                        if action == RuleAction::Exclude {
                            continue;
                        }
                        folder_candidate_bytes = folder_candidate_bytes.saturating_add(bs);
                        if self.read_cache.contains(b) {
                            already_cached_set.insert(b);
                            continue;
                        }
                        let pinned = action == RuleAction::Pin;
                        let freq = self.sketch.estimate(b);
                        uncached.push((b, pinned, freq));
                    }
                }
                // Prioritize pinned blocks first, then historically hotter blocks from sketch.
                uncached.sort_unstable_by(|a, b| {
                    b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)).then_with(|| a.0.cmp(&b.0))
                });
                for (b, pinned, _) in uncached {
                    let cap = if pinned { high_prio_cap } else { std_cap };
                    if planned_map.len() < cap {
                        planned_map.insert(b, (pinned, pinned));
                    } else {
                        capped_by_capacity = true;
                    }
                }
                files_scanned = 1;
                files_selected = if planned_map.is_empty() && already_cached_set.is_empty() { 0 } else { 1 };
            }
            PrewarmSource::Real { path, part_offset, cluster_size } => {
                let matcher = self.rules.path_rule_matcher();
                let scan = scan_prewarm_candidates(
                    &path,
                    &matcher,
                    &self.prewarm.cancel,
                    |scanned, excluded| {
                        let mut st = self.prewarm.status.write();
                        st.files_scanned = scanned;
                        st.files_skipped = excluded;
                    },
                );
                if scan.cancelled || self.is_prewarm_cancelled() {
                    let mut st = self.prewarm.status.write();
                    st.files_scanned = scan.files_scanned;
                    st.files_skipped = scan.files_excluded;
                    st.phase = PrewarmPhase::Cancelled;
                    return 0;
                }
                files_scanned = scan.files_scanned;
                files_skipped = scan.files_excluded;
                folder_candidate_bytes = scan.total_candidate_bytes;
                {
                    let mut st = self.prewarm.status.write();
                    st.files_scanned = files_scanned;
                    st.files_skipped = files_skipped;
                    st.folder_candidate_bytes = folder_candidate_bytes;
                }

                // Pack files in efficiency order (Tier 0 Pinned -> Tier 1 small/seek-heavy ->
                // Tier 2 medium -> Tier 3 large/streaming).
                // Tier 0/1 can reclaim free + cold + mildly warm slots; Tier 2/3 only free + cold.
                for file in &scan.files {
                    if self.is_prewarm_cancelled() {
                        let mut st = self.prewarm.status.write();
                        st.files_selected = files_selected;
                        st.files_skipped = files_skipped;
                        st.phase = PrewarmPhase::Cancelled;
                        return 0;
                    }
                    let is_high_prio = file.tier <= 1;
                    let file_budget = if is_high_prio { high_prio_cap } else { std_cap };
                    let remaining = file_budget.saturating_sub(planned_map.len());
                    if remaining == 0 {
                        files_skipped += 1;
                        capped_by_capacity = true;
                        continue;
                    }
                    // Fast pre-check before querying NTFS extents: skip oversized files when we
                    // already packed higher-priority files so smaller files can still fit.
                    let est_blocks = file.size_bytes.div_ceil(bs) as usize;
                    if est_blocks > remaining && !planned_map.is_empty() {
                        files_skipped += 1;
                        capped_by_capacity = true;
                        continue;
                    }
                    let Ok(extents) = query_file_extents(&file.path, cluster_size) else {
                        files_skipped += 1;
                        continue;
                    };
                    let mut file_blocks: Vec<(u64, bool)> = Vec::new();
                    let mut file_had_cached = false;
                    let mut visited = 0u64;
                    'file: for (vol_off, len) in extents {
                        if len == 0 {
                            continue;
                        }
                        let disk_off = vol_off.saturating_add(part_offset);
                        let b0 = disk_off / bs;
                        let b1 = (disk_off.saturating_add(len - 1)) / bs;
                        for b in b0..=b1 {
                            if b >= max_block {
                                break;
                            }
                            visited += 1;
                            if visited % 65_536 == 0 && self.is_prewarm_cancelled() {
                                break 'file;
                            }
                            // One block over the budget is enough to tell an oversized file;
                            // collecting more only costs memory.
                            if file_blocks.len() > remaining {
                                break 'file;
                            }
                            let action = self.rules.action_for(b * bs, bs);
                            if action == RuleAction::Exclude {
                                continue;
                            }
                            if self.read_cache.contains(b) {
                                already_cached_set.insert(b);
                                file_had_cached = true;
                                continue;
                            }
                            let pinned = file.pinned || action == RuleAction::Pin;
                            if let Some((existing_pin, existing_hi)) = planned_map.get_mut(&b) {
                                *existing_pin |= pinned;
                                *existing_hi |= is_high_prio || pinned;
                                continue;
                            }
                            file_blocks.push((b, pinned));
                        }
                    }
                    file_blocks.sort_unstable_by_key(|&(b, _)| b);
                    file_blocks.dedup_by(|a, b| {
                        if a.0 == b.0 {
                            b.1 |= a.1;
                            true
                        } else {
                            false
                        }
                    });
                    if file_blocks.is_empty() {
                        if file_had_cached {
                            files_selected += 1;
                        }
                        continue;
                    }
                    if file_blocks.len() > remaining && !planned_map.is_empty() {
                        files_skipped += 1;
                        capped_by_capacity = true;
                        continue;
                    }
                    if file_blocks.len() > remaining {
                        // First/only candidate file is larger than available budget: warm its
                        // leading blocks up to the budget rather than warming nothing.
                        file_blocks.truncate(remaining);
                        capped_by_capacity = true;
                    }
                    for (b, pinned) in file_blocks {
                        planned_map.insert(b, (pinned, is_high_prio || pinned));
                    }
                    files_selected += 1;
                }
            }
        }

        // Sort planned blocks in ascending LBA order so HDD reads sweep monotonically (elevator order).
        let mut planned: Vec<(u64, bool, bool)> =
            planned_map.into_iter().map(|(b, (pin, hi))| (b, pin, hi)).collect();
        planned.sort_unstable_by_key(|&(b, _, _)| b);

        let total_bytes = planned.len() as u64 * bs;
        let already_cached_bytes = already_cached_set.len() as u64 * bs;
        {
            let mut st = self.prewarm.status.write();
            st.phase = PrewarmPhase::Warming;
            st.files_scanned = files_scanned;
            st.files_selected = files_selected;
            st.files_skipped = files_skipped;
            st.total_bytes = total_bytes;
            st.already_cached_bytes = already_cached_bytes;
            st.folder_candidate_bytes = folder_candidate_bytes;
            st.capped_by_capacity = capped_by_capacity;
        }

        if planned.is_empty() {
            let mut st = self.prewarm.status.write();
            st.phase = if capped_by_capacity {
                PrewarmPhase::CacheFull
            } else {
                PrewarmPhase::Completed
            };
            return 0;
        }

        let mut run_buf = AlignedBuffer::new(PREWARM_BATCH_BLOCKS * bs as usize);
        let mut ver_buf = [0u64; PREWARM_BATCH_BLOCKS];
        let mut evict_cursor = PrewarmEvictCursor::default();
        let mut blocks_warmed = 0u64;
        let mut blocks_replaced = 0u64;
        let mut idx = 0usize;
        let mut hit_capacity_limit = false;

        while idx < planned.len() {
            if self.is_prewarm_cancelled() {
                let mut st = self.prewarm.status.write();
                st.phase = PrewarmPhase::Cancelled;
                return blocks_warmed;
            }

            // Yield to active foreground reads so user I/O never stalls.
            while self.flusher_ctx.fg_reads_in_flight.load(Ordering::Relaxed) > 0 {
                if self.is_prewarm_cancelled() {
                    let mut st = self.prewarm.status.write();
                    st.phase = PrewarmPhase::Cancelled;
                    return blocks_warmed;
                }
                std::thread::sleep(Duration::from_millis(5));
            }

            // Stop BEFORE reading from HDD if no free or lower-priority reclaimable slots remain.
            if evict_cursor.all_exhausted() && self.read_cache.free_slots() == 0 {
                hit_capacity_limit = true;
                break;
            }

            let (run_start, _, first_hi) = planned[idx];
            if self.read_cache.contains(run_start) {
                idx += 1;
                continue;
            }
            if !first_hi && evict_cursor.cold_exhausted() && self.read_cache.free_slots() == 0 {
                hit_capacity_limit = true;
                idx += 1;
                continue;
            }

            // Coalesce up to PREWARM_BATCH_BLOCKS contiguous eligible blocks into one sequential HDD read.
            let mut run_len = 1usize;
            while run_len < PREWARM_BATCH_BLOCKS && idx + run_len < planned.len() {
                let (next_b, _, next_hi) = planned[idx + run_len];
                if next_b != run_start + run_len as u64 || self.read_cache.contains(next_b) {
                    break;
                }
                if !next_hi && evict_cursor.cold_exhausted() && self.read_cache.free_slots() == 0 {
                    break;
                }
                run_len += 1;
            }

            for k in 0..run_len {
                ver_buf[k] = self.version_of(run_start + k as u64);
            }

            let start_off = run_start * bs;
            let raw_len = (run_len as u64) * bs;
            let valid_len = self.hdd.capacity_bytes().saturating_sub(start_off).min(raw_len) as usize;
            if valid_len == 0 {
                idx += run_len;
                continue;
            }

            let hdd_t0 = Instant::now();
            if let Err(e) = self.hdd.read_at(start_off, &mut run_buf[..valid_len]) {
                let mut st = self.prewarm.status.write();
                st.phase = PrewarmPhase::Failed;
                st.error = Some(e.to_string());
                return blocks_warmed;
            }
            self.flusher_ctx.record_hdd_latency_us(hdd_t0.elapsed().as_micros() as u64);
            self.telemetry.bytes_read_from_hdd.fetch_add(valid_len as u64, Ordering::Relaxed);
            if valid_len < raw_len as usize {
                run_buf[valid_len..raw_len as usize].fill(0);
            }

            let mut stop_all = false;
            for k in 0..run_len {
                if self.is_prewarm_cancelled() {
                    let mut st = self.prewarm.status.write();
                    st.phase = PrewarmPhase::Cancelled;
                    return blocks_warmed;
                }
                let (b, pinned, high_priority) = planned[idx + k];
                if self.read_cache.contains(b) {
                    continue;
                }
                let off = b * bs;
                let block_valid = self.hdd.capacity_bytes().saturating_sub(off).min(bs);
                if block_valid == 0 {
                    continue;
                }
                // Never promote a block that currently has dirty overlays in the write-back journal
                // or deferred writes in the RAM L1.
                if !self.journal.snapshot_overlays(off, block_valid).map_or(true, |v| v.is_empty())
                    || self.ram.as_ref().is_some_and(|l1| l1.has_dirty(b))
                {
                    continue;
                }
                // Priority-aware reservation: uses free slots first, then cold probation/main,
                // then mildly warm (only for Tier 0/1). Never touches pinned, freq >= 2, or current job.
                let Some((res, evicted)) = self.read_cache.reserve_for_prewarm(
                    b,
                    2,
                    pinned,
                    job_start_ticket,
                    high_priority,
                    &mut evict_cursor,
                ) else {
                    hit_capacity_limit = true;
                    if high_priority || evict_cursor.all_exhausted() {
                        stop_all = true;
                        break;
                    }
                    continue;
                };
                let slice_start = k * bs as usize;
                let slice_end = slice_start + bs as usize;
                let ssd_t0 = Instant::now();
                if let Err(e) = self.ssd.write_at(self.slot_offset(res.slot), &run_buf[slice_start..slice_end]) {
                    self.read_cache.release(res.slot);
                    let mut st = self.prewarm.status.write();
                    st.phase = PrewarmPhase::Failed;
                    st.error = Some(e.to_string());
                    return blocks_warmed;
                }
                self.telemetry.record_ssd_latency(ssd_t0.elapsed().as_micros() as u64);
                self.telemetry.bytes_written_to_ssd.fetch_add(bs, Ordering::Relaxed);

                let ver_before = ver_buf[k];
                let block_crc = crate::eviction::slot_checksum(b, &run_buf[slice_start..slice_end]);
                let committed = self.read_cache.commit_with_crc(b, res, pinned, block_crc, || {
                    self.version_of(b) == ver_before
                        && self.journal.snapshot_overlays(off, block_valid).map_or(false, |v| v.is_empty())
                });
                if committed {
                    self.note_index_change(1);
                    self.telemetry.promotions.fetch_add(1, Ordering::Relaxed);
                    blocks_warmed += 1;
                    if evicted {
                        blocks_replaced += 1;
                    }
                }
            }

            {
                let mut st = self.prewarm.status.write();
                st.warmed_bytes = blocks_warmed * bs;
                st.replaced_bytes = blocks_replaced * bs;
                if hit_capacity_limit {
                    st.capped_by_capacity = true;
                }
            }

            if stop_all {
                break;
            }
            idx += run_len;
        }

        let mut st = self.prewarm.status.write();
        st.warmed_bytes = blocks_warmed * bs;
        st.replaced_bytes = blocks_replaced * bs;
        if hit_capacity_limit {
            st.capped_by_capacity = true;
        }
        st.phase = if self.is_prewarm_cancelled() {
            PrewarmPhase::Cancelled
        } else if blocks_warmed == 0 && (capped_by_capacity || hit_capacity_limit) {
            PrewarmPhase::CacheFull
        } else {
            PrewarmPhase::Completed
        };
        blocks_warmed
    }

    pub fn pause_flusher(&self, paused: bool) {
        let effective = if paused {
            true
        } else {
            *self.cache_mode.read() != CacheMode::WriteBack
        };
        self.flusher_ctx.paused.store(effective, Ordering::Relaxed);
        if !effective {
            self.flusher_ctx.notify_flusher();
        }
    }

    pub fn telemetry(&self) -> TelemetrySnapshot {
        let hits = self.telemetry.read_hits.load(Ordering::Relaxed);
        let misses = self.telemetry.read_misses.load(Ordering::Relaxed);
        let total = hits + misses;
        let hit_rate = if total == 0 { 0.0 } else { hits as f64 * 100.0 / total as f64 };
        let pol = self.flusher_ctx.policy.read();
        // Before the superblock lock: the estimate may sample the journal, and the flusher's
        // superblock write must not wait for that.
        let est_drain_secs = self.flusher_ctx.est_drain_us() as f64 / 1e6;
        let sb = self.flusher_ctx.sb_state.lock();
        TelemetrySnapshot {
            service_mode: self.service_mode,
            cache_mode: *self.cache_mode.read(),
            profile: pol.detect_profile(),
            iscsi_endpoint: self.iscsi_endpoint.clone(),
            iscsi_connected_sessions: self.iscsi_sessions.load(Ordering::Relaxed) as u32,
            cache_capacity_bytes: self.read_cache.capacity_slots() as u64 * self.block_size,
            cache_used_bytes: self.read_cache.resident_blocks() as u64 * self.block_size,
            hdd_capacity_bytes: self.hdd.capacity_bytes(),
            read_hits: hits,
            read_misses: misses,
            write_hits: self.telemetry.write_hits.load(Ordering::Relaxed),
            write_misses: self.telemetry.write_misses.load(Ordering::Relaxed),
            dirty_hits: self.telemetry.dirty_hits.load(Ordering::Relaxed),
            sequential_bypasses: self.telemetry.sequential_bypasses.load(Ordering::Relaxed),
            promotions: self.telemetry.promotions.load(Ordering::Relaxed),
            promotions_dropped: self.telemetry.promotions_dropped.load(Ordering::Relaxed),
            evictions: self.read_cache.evictions.load(Ordering::Relaxed),
            bytes_read_from_ssd: self.telemetry.bytes_read_from_ssd.load(Ordering::Relaxed),
            bytes_read_from_hdd: self.telemetry.bytes_read_from_hdd.load(Ordering::Relaxed),
            bytes_written_to_ssd: self.telemetry.bytes_written_to_ssd.load(Ordering::Relaxed),
            bytes_written_to_hdd: self.telemetry.bytes_written_to_hdd.load(Ordering::Relaxed)
                + self.flusher_ctx.bytes_flushed.load(Ordering::Relaxed),
            dirty_bytes: self.journal.dirty_bytes(),
            journal_capacity_bytes: self.journal.capacity(),
            journal_fill_pct: self.journal.fill_pct(),
            flusher_paused_for_fg: self.flusher_ctx.paused_for_fg.load(Ordering::Relaxed),
            flusher_rate_mb_s: self.flusher_ctx.flusher_rate_bps.load(Ordering::Relaxed) as f64
                / (1024.0 * 1024.0),
            hdd_latency_ewma_us: self.flusher_ctx.hdd_latency_ewma_us.load(Ordering::Relaxed),
            est_drain_secs,
            dirty_runs: self.journal.dirty_runs(),
            drain_seek_us: self.flusher_ctx.drain_seek_us.load(Ordering::Relaxed),
            drain_seq_mb_s: self.flusher_ctx.drain_seq_bps.load(Ordering::Relaxed) as f64 / (1024.0 * 1024.0),
            ssd_latency_ewma_us: self.telemetry.ssd_latency_ewma_us.load(Ordering::Relaxed),
            hit_rate_pct: hit_rate,
            uptime_secs: self.started_at.elapsed().as_secs(),
            clean_shutdown_state: (sb.flags & FLAG_CLEAN_SHUTDOWN) != 0,
            prewarm: self.prewarm_status(),
            ram: self.ram.as_ref().map_or_else(Default::default, |l1| RamCacheStatus {
                capacity_bytes: l1.capacity_bytes(),
                used_bytes: l1.used_bytes(),
                locked: l1.is_locked(),
                hits: l1.stats.hits.load(Ordering::Relaxed),
                hit_bytes: l1.stats.hit_bytes.load(Ordering::Relaxed),
                fills: l1.stats.fills.load(Ordering::Relaxed),
                evictions: l1.stats.evictions.load(Ordering::Relaxed),
                defer_write: l1.defer_enabled(),
                defer_latency_secs: if l1.defer_enabled() { self.ram_defer_latency.as_secs() } else { 0 },
                write_space_bytes: l1.dirty_cap_total() as u64 * self.block_size,
                dirty_bytes: l1.dirty_total() as u64 * self.block_size,
                deferred_writes: l1.stats.deferred_writes.load(Ordering::Relaxed),
                deferred_bytes: l1.stats.deferred_bytes.load(Ordering::Relaxed),
                flushes: l1.stats.flushes.load(Ordering::Relaxed),
                flushed_bytes: l1.stats.flushed_bytes.load(Ordering::Relaxed),
                flush_errors: l1.stats.flush_errors.load(Ordering::Relaxed),
                sync_fallbacks: l1.stats.sync_fallbacks.load(Ordering::Relaxed),
                backpressure_waits: l1.stats.backpressure_waits.load(Ordering::Relaxed),
                discarded_bytes: l1.stats.discarded_bytes.load(Ordering::Relaxed),
                flush_mode: l1.defer_enabled().then_some(self.ram_flush_mode),
                free_on_written: l1.defer_enabled() && l1.free_on_written(),
                standby_marks: l1.stats.standby_marks.load(Ordering::Relaxed),
                merged_reads: l1.stats.merged_reads.load(Ordering::Relaxed),
                scan_skips: l1.stats.scan_skips.load(Ordering::Relaxed),
            }),
        }
    }

    /// Clean shutdown: stops background threads, flushes all dirty data, persists sketch and
    /// read-cache index, and sets `FLAG_CLEAN_SHUTDOWN` in the superblock.
    pub fn shutdown(&self) -> io::Result<()> {
        self.shutdown_within(None)
    }

    /// Like [`Self::shutdown`], but writes pending write-back data to the HDD for at most
    /// `flush_budget`. The rest stays in the SSD journal and is replayed on the next start, so the HDD
    /// must stay offline until then.
    pub fn shutdown_within(&self, flush_budget: Option<Duration>) -> io::Result<()> {
        // Serializes callers: a concurrent or later caller waits for the first one and gets its
        // outcome, so a failed shutdown is never reported as success.
        let mut outcome = self.shutdown_outcome.lock();
        if let Some(r) = outcome.as_ref() {
            return r.clone().map_err(|(kind, msg)| io::Error::new(kind, msg));
        }
        let r = self.shutdown_inner(flush_budget);
        *outcome = Some(r.as_ref().map(|_| ()).map_err(|e| (e.kind(), e.to_string())));
        r
    }

    fn shutdown_inner(&self, flush_budget: Option<Duration>) -> io::Result<()> {
        self.shut_down.store(true, Ordering::SeqCst);
        {
            let mut stop = self.ckpt_wake.0.lock();
            *stop = true;
            self.ckpt_wake.1.notify_all();
        }
        if let Some(t) = self.ckpt_thread.lock().take() {
            let _ = t.join();
        }
        self.prewarm.cancel.store(true, Ordering::SeqCst);
        if let Some(t) = self.prewarm.worker.lock().take() {
            let _ = t.join();
        }
        // The RAM flusher feeds the journal in write-back mode: stop it before its consumer.
        if let Some(f) = self.ram_flusher.lock().take() {
            f.stop();
        }
        if let Some(f) = self.flusher.lock().take() {
            f.stop();
        }
        *self.promo_tx.lock() = None;
        if let Some(t) = self.promo_thread.lock().take() {
            let _ = t.join();
        }
        match flush_budget {
            Some(budget) => {
                // Deferred writes live only in RAM: they must reach the journal (or the HDD) in full.
                if let Some(l1) = self.ram.as_ref().filter(|l1| l1.defer_enabled()) {
                    let _gates = l1.lock_gates(0, u64::MAX / 2);
                    self.l1_drain_locked()?;
                }
                self.flusher_ctx.flush_within(budget)?;
                self.flush_hdd_cache()?;
            }
            None => self.flush_all_dirty()?,
        }

        // The persisted index can be kept as is if neither the cache nor the HDD changed since.
        let _cg = self.ckpt_lock.lock();
        let resident = self.read_cache.resident_blocks();
        let index_is_current = {
            let sb = self.flusher_ctx.sb_state.lock();
            !self.index_is_dirty()
                && resident > 0
                && sb.index_entries == resident as u64
                && sb.region_map.as_ref().is_some_and(|m| m.is_empty())
        };
        let mut sketch_saved = false;
        if !index_is_current {
            if resident == 0 {
                self.flusher_ctx.regions.drop_index(|_| ())?;
            } else {
                // On `None` the previous index and its region map stay valid.
                sketch_saved = self.persist_index_locked(|| false)?.is_some();
            }
        }
        // Skip the up-to-512 KiB sketch write on idle restarts when the one on the SSD is unchanged.
        let total_reads = self.telemetry.read_hits.load(Ordering::Relaxed)
            + self.telemetry.read_misses.load(Ordering::Relaxed);
        if !sketch_saved && (!self.was_clean_start || total_reads > 0) && self.write_sketch()? {
            self.ssd.flush()?;
        }

        let hdd_state = self.current_hdd_state_hash()?;
        let mut sb = self.flusher_ctx.sb_state.lock();
        sb.flags |= FLAG_CLEAN_SHUTDOWN;
        sb.hdd_state_hash = hdd_state;
        sb.external_state_token = self.external_state_token.load(Ordering::SeqCst);
        self.flusher_ctx.sb_mgr.write(&mut sb)
    }
}

impl Drop for CacheEngine {
    fn drop(&mut self) {
        // Deferred writes are not flushed here: dropping without `shutdown` is a crash.
        if let Some(f) = self.ram_flusher.lock().take() {
            f.stop();
        }
        if !self.shut_down.load(Ordering::SeqCst) {
            self.shut_down.store(true, Ordering::SeqCst);
            {
                let mut stop = self.ckpt_wake.0.lock();
                *stop = true;
                self.ckpt_wake.1.notify_all();
            }
            // A background thread may itself drop the last reference and must not join itself.
            let join = |t: JoinHandle<()>| {
                if t.thread().id() != std::thread::current().id() {
                    let _ = t.join();
                }
            };
            if let Some(t) = self.ckpt_thread.lock().take() {
                join(t);
            }
            self.prewarm.cancel.store(true, Ordering::SeqCst);
            if let Some(t) = self.prewarm.worker.lock().take() {
                join(t);
            }
            if let Some(f) = self.flusher.lock().take() {
                f.stop();
            }
            *self.promo_tx.lock() = None;
            if let Some(t) = self.promo_thread.lock().take() {
                join(t);
            }
        }
    }
}

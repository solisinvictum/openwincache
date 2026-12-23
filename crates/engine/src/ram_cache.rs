//! RAM level-1 cache in front of the SSD read cache (PrimoCache-style L1).
//!
//! # Coherence model
//!
//! The L1 holds whole cache blocks (same size as the SSD read cache) with a validity mask at
//! 4 KiB sector granularity. A valid sector is always at least as new as every copy of the same
//! sector in a lower tier (journal overlay, SSD read cache, HDD), so a read may be served from
//! the L1 without consulting the lower tiers.
//!
//! Four rules keep that invariant:
//!
//! 1. **Write gates.** Every mutation of the logical disk content (WRITE, UNMAP) holds the write
//!    gates of all touched blocks for its whole duration, including the lower-tier I/O. Gates are
//!    always taken in ascending index order. Overlapping mutations are therefore applied in one
//!    order to both the L1 and the lower tiers.
//! 2. **Update before the lower write.** A writer updates or invalidates the L1 under the shard
//!    lock ([`RamCache::write_begin`]) *before* the data becomes visible in a lower tier, and runs
//!    [`RamCache::write_finish`] afterwards. Both steps bump the caller's per-block version under
//!    the shard lock.
//! 3. **Conditional fills.** A fill from the lower tiers carries the epoch and the block version
//!    observed *before* the lower read started. It installs only if both are unchanged (checked
//!    under the shard lock) and only into sectors that are not valid yet, so it can never replace
//!    newer data.
//! 4. **Honest masks.** A sector is marked valid only when all 4096 bytes are known. Writes
//!    smaller than a sector are merged into a valid sector or leave the sector invalid.
//!
//! Slot data is only accessed while holding the owning shard's lock, so readers never observe a
//! torn sector or the contents of a reused slot.
//!
//! Replacement is S3-FIFO per shard (small FIFO, main FIFO with 2-bit frequency, ghost FIFO).
//!
//! # Deferred writes
//!
//! With a write share configured ([`RamCache::enable_defer`]) whole sectors can be acknowledged
//! from RAM ([`RamCache::write_deferred`]). Such sectors are *dirty*: valid, newer than every lower
//! copy, and the only copy of the data.
//!
//! 5. **Dirty is valid and pinned.** `dirty ⊆ valid`; dirty slots are never evicted or replaced,
//!    and every shard keeps at most `dirty_cap` dirty slots, so clean slots are always available.
//! 6. **Exact generations.** Every change of a dirty sector's content (deferred write, write-through
//!    merge, UNMAP discard) bumps the slot's `write_gen`. A flush snapshots the dirty sectors with
//!    their `write_gen` while holding the block's write gate, writes them to the lower tier under
//!    the same gate and, after the lower tier's durability barrier, clears the dirty bits only if
//!    slot and `write_gen` are unchanged ([`RamCache::flush_complete`]).
//! 7. **Only UNMAP drops dirty data,** and only for sectors it covers completely. Failed writes,
//!    exclusion rules and write-through writes merge into dirty sectors instead of invalidating them.
//! 8. **Readers patch dirty sectors.** A partial L1 miss snapshots the dirty sectors of its blocks
//!    *before* reading the lower tiers and applies them on top ([`RamCache::dirty_overlay`]).

use parking_lot::{Condvar, Mutex, MutexGuard, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Granularity of the validity and dirty masks.
pub const SECTOR: usize = 4096;
/// Number of write gates (mutation serialization stripes).
pub const GATE_COUNT: usize = 4096;
/// Smallest usable L1 size; smaller requests disable the L1.
pub const MIN_RAM_CACHE_BYTES: u64 = 64 * 1024 * 1024;
const SMALL_QUEUE_PCT: usize = 10;
const MAX_FREQ: u8 = 3;
/// A fill from a sequential stream (scan) may only evict a clean slot that was not used for at
/// least this long; otherwise the fill is skipped. A cyclic scan over a set larger than the L1
/// then keeps a stable part of the set resident instead of evicting every block just before its
/// next use, and a one-off large copy cannot flush the recently used working set.
const SCAN_EVICT_AGE_SECS: u32 = 30;
/// Queue fronts inspected per scan fill before it is skipped.
const SCAN_EVICT_PROBES: usize = 4;
const TARGET_SLOTS_PER_SHARD: usize = 512;
const MAX_SHARDS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Queue {
    Free,
    Small,
    Main,
}

struct Slot {
    block: u64,
    valid: u16,
    /// Sectors acknowledged to the initiator but not yet persisted in a lower tier (deferred
    /// writes). Never set by the read/readback paths; dirty slots are pinned.
    dirty: u16,
    /// Reuse generation, bumped whenever the slot is evicted or reassigned.
    gen: u32,
    /// Bumped on every change of dirty sector content (see invariant 6).
    write_gen: u64,
    /// When the slot became dirty (milliseconds since the cache was created).
    dirty_since: u64,
    queue: Queue,
    freq: AtomicU8,
    /// Last hit or fill (seconds since the cache was created), for scan admission.
    last_use: AtomicU32,
}

/// Backing memory of one shard.
enum Region {
    Heap(Box<[u8]>),
    #[cfg(windows)]
    Virtual { ptr: *mut u8, len: usize, locked: bool },
}

// SAFETY: the raw `Virtual` pointer is owned exclusively by the region (allocated in
// `Region::alloc`, released in `Drop`) and every access goes through `&self`/`&mut self`, which the
// containing `RwLock<Shard>` synchronizes.
unsafe impl Send for Region {}
unsafe impl Sync for Region {}

impl Region {
    fn heap(len: usize) -> Region {
        Region::Heap(vec![0u8; len].into_boxed_slice())
    }

    /// Heap allocation that returns `None` instead of aborting when memory is short.
    fn try_heap(len: usize) -> Option<Region> {
        let mut v: Vec<u8> = Vec::new();
        v.try_reserve_exact(len).ok()?;
        v.resize(len, 0);
        Some(Region::Heap(v.into_boxed_slice()))
    }

    /// Allocates `len` bytes. With `lock`, the pages are committed and locked into physical
    /// memory (`VirtualLock`); returns `None` if locking fails.
    #[cfg(windows)]
    fn alloc(len: usize, lock: bool) -> Option<Region> {
        use windows::Win32::System::Memory::{
            VirtualAlloc, VirtualFree, VirtualLock, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
        };
        if !lock {
            return Region::try_heap(len);
        }
        // SAFETY: plain allocation call; the result is checked for null before use.
        let p = unsafe { VirtualAlloc(None, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) } as *mut u8;
        if p.is_null() {
            return None;
        }
        // SAFETY: `p..p+len` was just committed by `VirtualAlloc`.
        if unsafe { VirtualLock(p as *const _, len) }.is_err() {
            // SAFETY: releasing the allocation made above.
            let _ = unsafe { VirtualFree(p as *mut _, 0, MEM_RELEASE) };
            return None;
        }
        Some(Region::Virtual { ptr: p, len, locked: true })
    }

    #[cfg(not(windows))]
    fn alloc(len: usize, _lock: bool) -> Option<Region> {
        Region::try_heap(len)
    }

    fn is_locked(&self) -> bool {
        match self {
            Region::Heap(_) => false,
            #[cfg(windows)]
            Region::Virtual { locked, .. } => *locked,
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Region::Heap(b) => b,
            // SAFETY: `ptr..ptr+len` stays committed for the lifetime of the region.
            #[cfg(windows)]
            Region::Virtual { ptr, len, .. } => unsafe { std::slice::from_raw_parts(*ptr, *len) },
        }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Region::Heap(b) => b,
            // SAFETY: as above; `&mut self` guarantees exclusive access.
            #[cfg(windows)]
            Region::Virtual { ptr, len, .. } => unsafe { std::slice::from_raw_parts_mut(*ptr, *len) },
        }
    }
}

#[cfg(windows)]
impl Drop for Region {
    fn drop(&mut self) {
        use windows::Win32::System::Memory::{VirtualFree, VirtualUnlock, MEM_RELEASE};
        if let Region::Virtual { ptr, len, locked } = *self {
            // SAFETY: releasing memory owned by this region; no references outlive `self`.
            unsafe {
                if locked {
                    let _ = VirtualUnlock(ptr as *const _, len);
                }
                let _ = VirtualFree(ptr as *mut _, 0, MEM_RELEASE);
            }
        }
    }
}

struct Shard {
    map: HashMap<u64, u32>,
    slots: Vec<Slot>,
    data: Region,
    small: VecDeque<u32>,
    main: VecDeque<u32>,
    ghost: VecDeque<u64>,
    ghost_set: HashSet<u64>,
    free: Vec<u32>,
    small_target: usize,
    ghost_cap: usize,
    block_size: usize,
    /// Slots with a non-empty dirty mask.
    dirty_slots: HashSet<u32>,
    /// Maximum number of dirty slots (0 = deferred writes disabled).
    dirty_cap: usize,
    /// Free-on-written: `(slot, gen)` of slots whose deferred data was flushed; they are reused
    /// before the S3-FIFO queues are consulted. Stale entries (generation changed, slot dirty
    /// again) are skipped.
    standby: VecDeque<(u32, u32)>,
}

impl Shard {
    fn new(nslots: usize, block_size: usize, data: Region) -> Shard {
        let slots = (0..nslots)
            .map(|_| Slot {
                block: 0,
                valid: 0,
                dirty: 0,
                gen: 0,
                write_gen: 0,
                dirty_since: 0,
                queue: Queue::Free,
                freq: AtomicU8::new(0),
                last_use: AtomicU32::new(0),
            })
            .collect();
        Shard {
            map: HashMap::with_capacity(nslots),
            slots,
            data,
            small: VecDeque::new(),
            main: VecDeque::new(),
            ghost: VecDeque::new(),
            ghost_set: HashSet::new(),
            free: (0..nslots as u32).rev().collect(),
            small_target: (nslots * SMALL_QUEUE_PCT / 100).max(1),
            ghost_cap: nslots,
            block_size,
            dirty_slots: HashSet::new(),
            dirty_cap: 0,
            standby: VecDeque::new(),
        }
    }

    /// Marks clean slot `s` as preferred for reuse (free-on-written).
    fn push_standby(&mut self, s: u32) {
        let g = self.slots[s as usize].gen;
        self.standby.push_back((s, g));
        while self.standby.len() > self.slots.len() {
            self.standby.pop_front();
        }
    }

    /// Evicts the oldest still-valid standby slot and returns it.
    fn take_standby(&mut self) -> Option<u32> {
        while let Some((s, g)) = self.standby.pop_front() {
            let sl = &self.slots[s as usize];
            if sl.gen != g || sl.dirty != 0 || sl.queue == Queue::Free {
                continue;
            }
            let q = if sl.queue == Queue::Small { &mut self.small } else { &mut self.main };
            if let Some(pos) = q.iter().position(|&x| x == s) {
                q.remove(pos);
            }
            self.evict_slot(s, false);
            return Some(s);
        }
        None
    }

    /// Marks `mask` dirty (and valid) in slot `s`; returns true if the slot was clean before.
    fn mark_dirty(&mut self, s: u32, mask: u16, now: u64) -> bool {
        let sl = &mut self.slots[s as usize];
        let was_clean = sl.dirty == 0;
        sl.valid |= mask;
        sl.dirty |= mask;
        sl.write_gen = sl.write_gen.wrapping_add(1);
        if was_clean {
            sl.dirty_since = now;
            self.dirty_slots.insert(s);
        }
        was_clean
    }

    /// Clears `mask` from the dirty bits of slot `s`; returns true if the slot became clean.
    fn clear_dirty(&mut self, s: u32, mask: u16) -> bool {
        let sl = &mut self.slots[s as usize];
        if sl.dirty == 0 {
            return false;
        }
        sl.dirty &= !mask;
        if sl.dirty == 0 {
            self.dirty_slots.remove(&s);
            return true;
        }
        false
    }

    fn slot_bytes(&self, s: u32) -> &[u8] {
        let o = s as usize * self.block_size;
        &self.data.bytes()[o..o + self.block_size]
    }

    fn slot_bytes_mut(&mut self, s: u32) -> &mut [u8] {
        let bs = self.block_size;
        let o = s as usize * bs;
        &mut self.data.bytes_mut()[o..o + bs]
    }

    fn evict_slot(&mut self, s: u32, to_ghost: bool) {
        let block = self.slots[s as usize].block;
        if self.map.get(&block) == Some(&s) {
            self.map.remove(&block);
        }
        let sl = &mut self.slots[s as usize];
        debug_assert_eq!(sl.dirty, 0, "evicting a dirty slot");
        sl.gen = sl.gen.wrapping_add(1);
        sl.valid = 0;
        sl.queue = Queue::Free;
        sl.freq.store(0, Ordering::Relaxed);
        if to_ghost && self.ghost_set.insert(block) {
            self.ghost.push_back(block);
            while self.ghost.len() > self.ghost_cap {
                if let Some(old) = self.ghost.pop_front() {
                    self.ghost_set.remove(&old);
                }
            }
        }
    }

    /// Returns a free slot, evicting a clean one if needed. `None` if every slot is dirty.
    fn alloc_slot(&mut self) -> Option<(u32, bool)> {
        if let Some(s) = self.free.pop() {
            return Some((s, false));
        }
        if let Some(s) = self.take_standby() {
            return Some((s, true));
        }
        let mut budget = self.slots.len() * 4 + 8;
        while budget > 0 {
            budget -= 1;
            let from_small = self.small.len() >= self.small_target || self.main.is_empty();
            let q = if from_small { &mut self.small } else { &mut self.main };
            let Some(s) = q.pop_front() else {
                return None;
            };
            let sl = &self.slots[s as usize];
            if sl.dirty != 0 {
                q.push_back(s);
                continue;
            }
            let f = sl.freq.load(Ordering::Relaxed);
            if from_small {
                if f > 0 {
                    sl.freq.store(0, Ordering::Relaxed);
                    self.slots[s as usize].queue = Queue::Main;
                    self.main.push_back(s);
                    continue;
                }
                self.evict_slot(s, true);
            } else {
                if f > 0 {
                    sl.freq.store(f - 1, Ordering::Relaxed);
                    q.push_back(s);
                    continue;
                }
                self.evict_slot(s, false);
            }
            return Some((s, true));
        }
        None
    }

    /// Slot for a scan fill: a free or standby slot, else a clean queue front unused for at least
    /// `SCAN_EVICT_AGE_SECS` (fronts that are too young or dirty rotate to the back). `None`
    /// skips the fill.
    fn alloc_slot_scan(&mut self, now_s: u32) -> Option<(u32, bool)> {
        if let Some(s) = self.free.pop() {
            return Some((s, false));
        }
        if let Some(s) = self.take_standby() {
            return Some((s, true));
        }
        // Probe the small queue first, then the main queue: a small queue whose fronts are all
        // dirty or too young must not hide idle clean slots in the main queue.
        for from_small in [true, false] {
            for _ in 0..SCAN_EVICT_PROBES {
                let q = if from_small { &mut self.small } else { &mut self.main };
                let Some(s) = q.pop_front() else { break };
                let sl = &self.slots[s as usize];
                let age = now_s.wrapping_sub(sl.last_use.load(Ordering::Relaxed));
                // Frequency credit keeps the S3FIFO second chance: such slots are not scan victims.
                if sl.dirty != 0 || age < SCAN_EVICT_AGE_SECS || sl.freq.load(Ordering::Relaxed) != 0 {
                    q.push_back(s);
                    continue;
                }
                // Small-queue victims go to the ghost set as in `alloc_slot`.
                self.evict_slot(s, from_small);
                return Some((s, true));
            }
        }
        None
    }

    /// Creates an (all-invalid) entry for `block`. Returns `(slot, evicted)`.
    fn insert(&mut self, block: u64) -> Option<(u32, bool)> {
        debug_assert!(!self.map.contains_key(&block));
        let alloc = self.alloc_slot()?;
        self.insert_into(block, alloc)
    }

    /// Like [`Self::insert`] for a scan fill (see [`Self::alloc_slot_scan`]).
    fn insert_scan(&mut self, block: u64, now_s: u32) -> Option<(u32, bool)> {
        debug_assert!(!self.map.contains_key(&block));
        let alloc = self.alloc_slot_scan(now_s)?;
        self.insert_into(block, alloc)
    }

    fn insert_into(&mut self, block: u64, (s, evicted): (u32, bool)) -> Option<(u32, bool)> {
        let to_main = self.ghost_set.remove(&block);
        let sl = &mut self.slots[s as usize];
        sl.block = block;
        sl.valid = 0;
        sl.dirty = 0;
        sl.freq.store(0, Ordering::Relaxed);
        sl.queue = if to_main { Queue::Main } else { Queue::Small };
        if to_main {
            self.main.push_back(s);
        } else {
            self.small.push_back(s);
        }
        self.map.insert(block, s);
        Some((s, evicted))
    }

    fn clear(&mut self) {
        let n = self.slots.len();
        let bs = self.block_size;
        let cap = self.dirty_cap;
        let data = std::mem::replace(&mut self.data, Region::heap(0));
        let gens: Vec<(u32, u64)> =
            self.slots.iter().map(|s| (s.gen.wrapping_add(1), s.write_gen.wrapping_add(1))).collect();
        *self = Shard::new(n, bs, data);
        self.dirty_cap = cap;
        for (sl, (g, wg)) in self.slots.iter_mut().zip(gens) {
            sl.gen = g;
            sl.write_gen = wg;
        }
    }

    fn resident(&self) -> usize {
        self.slots.len() - self.free.len()
    }
}

/// Opaque result of [`RamCache::write_begin`], consumed by [`RamCache::write_finish`].
#[derive(Clone, Copy, Debug)]
pub struct WriteToken {
    slot: Option<(u32, u32)>,
    epoch: u64,
    /// Sectors touched by the write that were left invalid in `write_begin` (partial sectors
    /// without a valid base). A concurrent fill could have installed pre-write data there.
    unknown: u16,
}

/// Held write gates; released on drop.
pub struct GateGuard<'a> {
    _guards: Vec<MutexGuard<'a, ()>>,
}

#[derive(Default)]
pub struct RamCacheStats {
    pub hits: AtomicU64,
    pub hit_bytes: AtomicU64,
    pub fills: AtomicU64,
    pub fill_rejects: AtomicU64,
    pub write_updates: AtomicU64,
    pub evictions: AtomicU64,
    /// Block-level writes acknowledged from RAM.
    pub deferred_writes: AtomicU64,
    pub deferred_bytes: AtomicU64,
    /// Deferred-eligible block writes that went to the lower tier because the write share was full.
    pub sync_fallbacks: AtomicU64,
    /// Writes that had to wait for the flusher to free write space.
    pub backpressure_waits: AtomicU64,
    /// Dirty sectors written to the lower tier and made durable.
    pub flushed_bytes: AtomicU64,
    /// Completed flush batches (one durability barrier each).
    pub flushes: AtomicU64,
    pub flush_errors: AtomicU64,
    /// Dirty bytes dropped by UNMAP.
    pub discarded_bytes: AtomicU64,
    /// Flushed slots marked for preferred reuse (free-on-written).
    pub standby_marks: AtomicU64,
    /// See `RamCacheStatus::merged_reads`.
    pub merged_reads: AtomicU64,
    /// Scan fills skipped because no free or old enough slot was available.
    pub scan_skips: AtomicU64,
}

/// Dirty sectors of one block captured for a flush ([`RamCache::flush_snapshot`]).
pub struct FlushSnap {
    pub block: u64,
    slot: u32,
    gen: u32,
    write_gen: u64,
    /// Dirty sectors captured in `data`.
    pub mask: u16,
    /// Whole block image; only the sectors in `mask` are meaningful.
    pub data: Vec<u8>,
}

pub struct RamCache {
    block_size: usize,
    shards: Box<[RwLock<Shard>]>,
    gates: Box<[Mutex<()>]>,
    /// Fill fence. Odd while a bulk operation (clear, large invalidation) is scanning the shards;
    /// fills captured before or during a scan are rejected.
    epoch: AtomicU64,
    /// Serializes bulk operations so the epoch parity stays meaningful.
    bulk: Mutex<()>,
    capacity_bytes: u64,
    locked: AtomicBool,
    pub stats: RamCacheStats,
    /// Dirty slots over all shards.
    dirty_total: AtomicUsize,
    /// Sum of the per-shard dirty caps (0 = deferred writes disabled).
    dirty_cap_total: AtomicUsize,
    /// Signalled whenever a dirty slot becomes clean.
    space: (Mutex<()>, Condvar),
    created: Instant,
    /// Free-on-written: flushed slots are reused first.
    free_on_written: AtomicBool,
    /// Time of the last foreground read or write (`now_ms`), for idle detection.
    last_io_ms: AtomicU64,
}

/// `(touched, full)` sector masks for the block-relative byte range `off..off+len`.
#[inline]
fn sector_masks(off: usize, len: usize) -> (u16, u16) {
    if len == 0 {
        return (0, 0);
    }
    let first = off / SECTOR;
    let last = (off + len - 1) / SECTOR;
    let mut touched = 0u16;
    let mut full = 0u16;
    for i in first..=last {
        touched |= 1 << i;
        if i * SECTOR >= off && (i + 1) * SECTOR <= off + len {
            full |= 1 << i;
        }
    }
    (touched, full)
}

impl RamCache {
    /// Creates an L1 of up to `capacity_bytes`. With `lock_memory`, memory is locked into RAM
    /// (Windows `VirtualLock`); on failure the size is halved down to [`MIN_RAM_CACHE_BYTES`], then
    /// unlocked memory is used. Returns `None` if the size is below the minimum.
    pub fn new(capacity_bytes: u64, block_size: usize, lock_memory: bool) -> Option<RamCache> {
        assert!(block_size % SECTOR == 0 && block_size / SECTOR <= 16 && block_size >= SECTOR);
        if capacity_bytes < MIN_RAM_CACHE_BYTES {
            return None;
        }
        if lock_memory {
            // Never lock memory the rest of the system needs right now.
            let mut want = match available_memory_bytes() {
                0 => capacity_bytes,
                avail => capacity_bytes.min(avail.saturating_sub(LOCK_RESERVE_BYTES)),
            };
            let base = working_set_limits();
            while want >= MIN_RAM_CACHE_BYTES {
                if base.is_some_and(|b| raise_working_set(b, want)) {
                    if let Some(rc) = Self::try_build(want, block_size, true) {
                        return Some(rc);
                    }
                }
                // Each attempt raises the limits from the original values, not cumulatively.
                if let Some(b) = base {
                    restore_working_set(b);
                }
                want /= 2;
            }
        }
        Self::try_build(capacity_bytes, block_size, false)
    }

    fn try_build(capacity_bytes: u64, block_size: usize, lock: bool) -> Option<RamCache> {
        let total_slots = usize::try_from(capacity_bytes / block_size as u64).ok()?;
        if total_slots == 0 {
            return None;
        }
        let nshards = (total_slots / TARGET_SLOTS_PER_SHARD).clamp(1, MAX_SHARDS);
        let per = total_slots / nshards;
        // Slot indices are u32.
        if per > u32::MAX as usize {
            return None;
        }
        let shard_bytes = per.checked_mul(block_size)?;
        let mut shards = Vec::with_capacity(nshards);
        for _ in 0..nshards {
            let region = Region::alloc(shard_bytes, lock)?;
            shards.push(RwLock::new(Shard::new(per, block_size, region)));
        }
        let locked = lock && shards.iter().all(|s| s.read().data.is_locked());
        Some(RamCache {
            block_size,
            shards: shards.into_boxed_slice(),
            gates: (0..GATE_COUNT).map(|_| Mutex::new(())).collect(),
            epoch: AtomicU64::new(0),
            bulk: Mutex::new(()),
            capacity_bytes: per as u64 * nshards as u64 * block_size as u64,
            locked: AtomicBool::new(locked),
            stats: RamCacheStats::default(),
            dirty_total: AtomicUsize::new(0),
            dirty_cap_total: AtomicUsize::new(0),
            space: (Mutex::new(()), Condvar::new()),
            created: Instant::now(),
            free_on_written: AtomicBool::new(false),
            last_io_ms: AtomicU64::new(0),
        })
    }

    pub fn block_size(&self) -> usize {
        self.block_size
    }
    pub fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Relaxed)
    }
    pub fn used_bytes(&self) -> u64 {
        self.shards.iter().map(|s| s.read().resident() as u64).sum::<u64>() * self.block_size as u64
    }
    /// Current fill epoch; pass it to [`RamCache::fill`].
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    #[inline]
    fn shard(&self, block: u64) -> &RwLock<Shard> {
        &self.shards[(block % self.shards.len() as u64) as usize]
    }

    /// Locks the write gates of all blocks in `b0..=b1` in ascending gate order.
    pub fn lock_gates(&self, b0: u64, b1: u64) -> GateGuard<'_> {
        self.lock_gates_ranges(&[(b0, b1)])
    }

    /// Locks the write gates of all blocks in the given inclusive block ranges.
    pub fn lock_gates_ranges(&self, ranges: &[(u64, u64)]) -> GateGuard<'_> {
        let mut all = false;
        let mut idx: Vec<usize> = Vec::new();
        for &(b0, b1) in ranges {
            if b1 < b0 {
                continue;
            }
            if b1 - b0 >= GATE_COUNT as u64 - 1 {
                all = true;
                break;
            }
            idx.extend((b0..=b1).map(|b| (b % GATE_COUNT as u64) as usize));
        }
        if all {
            idx = (0..GATE_COUNT).collect();
        } else {
            idx.sort_unstable();
            idx.dedup();
        }
        GateGuard { _guards: idx.into_iter().map(|i| self.gates[i].lock()).collect() }
    }

    /// True if `block` has an entry (valid or not).
    pub fn contains(&self, block: u64) -> bool {
        self.shard(block).read().map.contains_key(&block)
    }

    /// Valid-sector mask of `block` (0 if not resident).
    pub fn valid_mask(&self, block: u64) -> u16 {
        let sh = self.shard(block).read();
        sh.map.get(&block).map_or(0, |&s| sh.slots[s as usize].valid)
    }

    /// Copies `buf.len()` bytes at block-relative offset `off` of `block` into `buf` if every
    /// touched sector is valid. Returns whether it was a hit.
    pub fn try_read(&self, block: u64, off: usize, buf: &mut [u8]) -> bool {
        // Checked in release too: an out-of-block range is a miss, never an out-of-bounds slice.
        if buf.is_empty() || off > self.block_size || buf.len() > self.block_size - off {
            return false;
        }
        let (touched, _) = sector_masks(off, buf.len());
        let sh = self.shard(block).read();
        let Some(&s) = sh.map.get(&block) else {
            return false;
        };
        let sl = &sh.slots[s as usize];
        if sl.valid & touched != touched {
            return false;
        }
        buf.copy_from_slice(&sh.slot_bytes(s)[off..off + buf.len()]);
        let f = sl.freq.load(Ordering::Relaxed);
        if f < MAX_FREQ {
            sl.freq.store(f + 1, Ordering::Relaxed);
        }
        let now_s = self.now_secs();
        if sl.last_use.load(Ordering::Relaxed) != now_s {
            sl.last_use.store(now_s, Ordering::Relaxed);
        }
        true
    }

    /// Installs data read from the lower tiers: `data` covers block-relative `off..off+len`.
    /// Only whole sectors that are not valid yet are installed, and only if the epoch still equals
    /// `epoch0` and `still_current()` (evaluated under the shard lock) returns true.
    pub fn fill(&self, block: u64, off: usize, data: &[u8], epoch0: u64, still_current: impl FnOnce() -> bool) -> bool {
        self.fill_ex(block, off, data, epoch0, false, still_current)
    }

    /// [`Self::fill`] with scan admission. Returns "accepted" (no fence rejected it), not "sectors
    /// were copied". `still_current` runs under the shard write lock and must not call back into
    /// this cache (the lock is not reentrant); it may only check versions. With `scan` set, a block that is not resident yet only
    /// gets a slot if one is free or an old enough clean slot can be evicted (see
    /// `SCAN_EVICT_AGE_SECS`); otherwise the fill is skipped (counted in `scan_skips`).
    pub fn fill_ex(
        &self,
        block: u64,
        off: usize,
        data: &[u8],
        epoch0: u64,
        scan: bool,
        still_current: impl FnOnce() -> bool,
    ) -> bool {
        if data.is_empty() {
            return false;
        }
        if off > self.block_size || data.len() > self.block_size - off {
            return false;
        }
        let (_, full) = sector_masks(off, data.len());
        if full == 0 {
            return false;
        }
        let mut sh = self.shard(block).write();
        if epoch0 & 1 != 0 || self.epoch.load(Ordering::SeqCst) != epoch0 || !still_current() {
            self.stats.fill_rejects.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let now_s = self.now_secs();
        let s = match sh.map.get(&block) {
            Some(&s) => s,
            None => {
                let ins = if scan { sh.insert_scan(block, now_s) } else { sh.insert(block) };
                match ins {
                    Some((s, evicted)) => {
                        if evicted {
                            self.stats.evictions.fetch_add(1, Ordering::Relaxed);
                        }
                        s
                    }
                    None => {
                        if scan {
                            self.stats.scan_skips.fetch_add(1, Ordering::Relaxed);
                        }
                        return false;
                    }
                }
            }
        };
        sh.slots[s as usize].last_use.store(now_s, Ordering::Relaxed);
        let need = full & !sh.slots[s as usize].valid;
        if need != 0 {
            let dst = sh.slot_bytes_mut(s);
            for i in 0..16 {
                if need & (1 << i) != 0 {
                    let so = i * SECTOR - off;
                    dst[i * SECTOR..(i + 1) * SECTOR].copy_from_slice(&data[so..so + SECTOR]);
                }
            }
            sh.slots[s as usize].valid |= need;
            self.stats.fills.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Pre-step of a write (caller holds the block's write gate): under the shard lock calls
    /// `bump()`, then stores whole sectors of `data` (block-relative `off`), merges partial
    /// sectors into valid ones and leaves other partial sectors invalid.
    pub fn write_begin(&self, block: u64, off: usize, data: &[u8], bump: impl FnOnce()) -> WriteToken {
        // Hard check also in release (like write_deferred): a bad range is a caller bug.
        assert!(
            !data.is_empty() && off <= self.block_size && data.len() <= self.block_size - off,
            "write_begin: bad range off={off} len={}",
            data.len()
        );
        let (touched, full) = sector_masks(off, data.len());
        let mut sh = self.shard(block).write();
        bump();
        let epoch = self.epoch.load(Ordering::SeqCst);
        let s = match sh.map.get(&block) {
            Some(&s) => Some(s),
            None if full != 0 => match sh.insert(block) {
                Some((s, evicted)) => {
                    if evicted {
                        self.stats.evictions.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(s)
                }
                None => None,
            },
            None => None,
        };
        if let Some(s) = s {
            sh.slots[s as usize].last_use.store(self.now_secs(), Ordering::Relaxed);
        }
        let Some(s) = s else {
            return WriteToken { slot: None, epoch, unknown: touched };
        };
        let valid = sh.slots[s as usize].valid;
        // Whole sectors become valid; partial sectors that were valid now hold base + new bytes and
        // stay valid; partial sectors without a valid base stay invalid (their bytes are ignored).
        // Dirty sectors stay dirty: they now hold the merged newest content.
        sh.slot_bytes_mut(s)[off..off + data.len()].copy_from_slice(data);
        let sl = &mut sh.slots[s as usize];
        if sl.dirty & touched != 0 {
            sl.write_gen = sl.write_gen.wrapping_add(1);
        }
        sl.valid |= full;
        self.stats.write_updates.fetch_add(1, Ordering::Relaxed);
        WriteToken { slot: Some((s, sl.gen)), epoch, unknown: touched & !full & !valid }
    }

    /// Post-step of a successful write (caller still holds the write gate): under the shard lock
    /// calls `bump()` and invalidates sectors that may have been filled with pre-write data.
    pub fn write_finish(&self, block: u64, off: usize, len: usize, tok: WriteToken, bump: impl FnOnce()) {
        let (touched, _) = sector_masks(off, len);
        let mut sh = self.shard(block).write();
        bump();
        let epoch = self.epoch.load(Ordering::SeqCst);
        if let Some(&s) = sh.map.get(&block) {
            let gen = sh.slots[s as usize].gen;
            let same = tok.slot == Some((s, gen)) && tok.epoch == epoch;
            let inv = if same { tok.unknown } else { touched };
            // Dirty sectors were valid for the whole write, so no fill can have replaced them.
            let sl = &mut sh.slots[s as usize];
            sl.valid &= !(inv & !sl.dirty);
        }
    }

    /// Invalidates the clean sectors touched by block-relative `off..off+len` (failed or excluded
    /// writes). Dirty sectors are kept (invariant 7).
    pub fn invalidate(&self, block: u64, off: usize, len: usize, bump: impl FnOnce()) {
        let (touched, _) = sector_masks(off, len);
        let mut sh = self.shard(block).write();
        bump();
        if let Some(&s) = sh.map.get(&block) {
            let sl = &mut sh.slots[s as usize];
            sl.valid &= !(touched & !sl.dirty);
        }
    }

    /// UNMAP of block-relative `off..off+len`: invalidates touched clean sectors and drops dirty
    /// sectors that are covered completely. Partially covered dirty sectors keep their data (the
    /// unmapped bytes are indeterminate, the rest is acknowledged data).
    pub fn discard(&self, block: u64, off: usize, len: usize, bump: impl FnOnce()) {
        let (touched, full) = sector_masks(off, len);
        let mut sh = self.shard(block).write();
        bump();
        if let Some(&s) = sh.map.get(&block) {
            self.discard_locked(&mut sh, s, touched, full);
        }
    }

    fn discard_locked(&self, sh: &mut Shard, s: u32, touched: u16, full: u16) {
        let dirty = sh.slots[s as usize].dirty;
        let drop_dirty = dirty & full;
        if drop_dirty != 0 {
            sh.slots[s as usize].write_gen = sh.slots[s as usize].write_gen.wrapping_add(1);
            self.stats
                .discarded_bytes
                .fetch_add(drop_dirty.count_ones() as u64 * SECTOR as u64, Ordering::Relaxed);
            if sh.clear_dirty(s, drop_dirty) {
                self.note_clean();
            }
        }
        let sl = &mut sh.slots[s as usize];
        sl.valid &= !(touched & !sl.dirty);
    }

    /// UNMAP of the byte range `start..end` (see [`RamCache::discard`]). Large ranges bump the
    /// epoch (fencing every in-flight fill) and scan the resident entries instead of iterating
    /// all blocks. `bump(block)` is called for every block that is invalidated individually.
    pub fn invalidate_bytes(&self, start: u64, end: u64, bump: impl Fn(u64)) {
        if end <= start {
            return;
        }
        let bs = self.block_size as u64;
        let b0 = start / bs;
        let b1 = (end - 1) / bs;
        let resident = (self.capacity_bytes / bs).max(1);
        if b1 - b0 + 1 <= resident.min(65536) {
            for b in b0..=b1 {
                let s = start.max(b * bs);
                let e = end.min((b + 1) * bs);
                self.discard(b, (s - b * bs) as usize, (e - s) as usize, || bump(b));
            }
            return;
        }
        let _bulk = self.bulk.lock();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        for shard in self.shards.iter() {
            let mut sh = shard.write();
            let hits: Vec<(u64, u32)> =
                sh.map.iter().filter(|(&b, _)| b >= b0 && b <= b1).map(|(&b, &s)| (b, s)).collect();
            for (b, s) in hits {
                let s0 = start.max(b * bs);
                let e0 = end.min((b + 1) * bs);
                let (touched, full) = sector_masks((s0 - b * bs) as usize, (e0 - s0) as usize);
                bump(b);
                self.discard_locked(&mut sh, s, touched, full);
            }
        }
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    // ---- deferred writes -------------------------------------------------------------------

    /// Enables deferred writes with `write_pct` percent of every shard as write space.
    pub fn enable_defer(&self, write_pct: u8) {
        let pct = write_pct.clamp(MIN_WRITE_PCT, MAX_WRITE_PCT) as usize;
        let mut total = 0;
        for shard in self.shards.iter() {
            let mut sh = shard.write();
            sh.dirty_cap = (sh.slots.len() * pct / 100).max(1);
            total += sh.dirty_cap;
        }
        self.dirty_cap_total.store(total, Ordering::SeqCst);
    }

    /// True if deferred writes are enabled.
    pub fn defer_enabled(&self) -> bool {
        self.dirty_cap_total.load(Ordering::Relaxed) > 0
    }
    /// Number of dirty slots.
    pub fn dirty_total(&self) -> usize {
        self.dirty_total.load(Ordering::SeqCst)
    }
    /// Maximum number of dirty slots (the write space, in blocks).
    pub fn dirty_cap_total(&self) -> usize {
        self.dirty_cap_total.load(Ordering::Relaxed)
    }
    /// Milliseconds since the cache was created (the clock of `dirty_since`).
    pub fn now_ms(&self) -> u64 {
        self.created.elapsed().as_millis() as u64
    }

    fn now_secs(&self) -> u32 {
        self.created.elapsed().as_secs() as u32
    }

    /// Enables or disables free-on-written (flushed blocks are reused first).
    pub fn set_free_on_written(&self, on: bool) {
        self.free_on_written.store(on, Ordering::Relaxed);
    }
    pub fn free_on_written(&self) -> bool {
        self.free_on_written.load(Ordering::Relaxed)
    }

    /// Records foreground I/O (cheap: the shared timestamp is only written when it moved).
    #[inline]
    pub fn note_io(&self) {
        let now = self.now_ms();
        if self.last_io_ms.load(Ordering::Relaxed) != now {
            self.last_io_ms.store(now, Ordering::Relaxed);
        }
    }
    /// Milliseconds since the last foreground I/O.
    pub fn io_idle_ms(&self) -> u64 {
        self.now_ms().saturating_sub(self.last_io_ms.load(Ordering::Relaxed))
    }

    fn note_clean(&self) {
        self.dirty_total.fetch_sub(1, Ordering::SeqCst);
        let _g = self.space.0.lock();
        self.space.1.notify_all();
    }

    /// Waits up to `timeout` for a dirty slot to become clean.
    pub fn wait_space(&self, timeout: Duration) {
        let mut g = self.space.0.lock();
        self.space.1.wait_for(&mut g, timeout);
    }

    /// True if `block` has dirty sectors.
    pub fn has_dirty(&self, block: u64) -> bool {
        if self.dirty_total.load(Ordering::SeqCst) == 0 {
            return false;
        }
        let sh = self.shard(block).read();
        sh.map.get(&block).is_some_and(|&s| sh.slots[s as usize].dirty != 0)
    }

    /// Deferred write of whole sectors (caller holds the block's write gate; `off` and
    /// `data.len()` are multiples of [`SECTOR`]). The sectors become valid and dirty. Returns false
    /// without changing anything if the block would need a new dirty slot and the shard's write
    /// space is full (the caller then writes to the lower tier).
    pub fn write_deferred(&self, block: u64, off: usize, data: &[u8], bump: impl FnOnce()) -> bool {
        // Hard checks also in release: a misaligned or out-of-range deferred write would mark
        // the wrong sectors dirty.
        assert!(
            off % SECTOR == 0
                && data.len() % SECTOR == 0
                && !data.is_empty()
                && off + data.len() <= self.block_size,
            "write_deferred: bad range off={off} len={}",
            data.len()
        );
        let (_, full) = sector_masks(off, data.len());
        let mut sh = self.shard(block).write();
        let s = match sh.map.get(&block).copied() {
            Some(s) if sh.slots[s as usize].dirty != 0 => s,
            _ if sh.dirty_slots.len() >= sh.dirty_cap => return false,
            Some(s) => s,
            None => match sh.insert(block) {
                Some((s, evicted)) => {
                    if evicted {
                        self.stats.evictions.fetch_add(1, Ordering::Relaxed);
                    }
                    s
                }
                None => return false,
            },
        };
        // Publish the dirty count before the version bump: a reader that samples the new version
        // then also sees dirty_total > 0 and takes the shard lock in dirty_overlay.
        let newly_dirty = sh.slots[s as usize].dirty == 0;
        if newly_dirty {
            self.dirty_total.fetch_add(1, Ordering::SeqCst);
        }
        bump();
        sh.slots[s as usize].last_use.store(self.now_secs(), Ordering::Relaxed);
        sh.slot_bytes_mut(s)[off..off + data.len()].copy_from_slice(data);
        let added = sh.mark_dirty(s, full, self.now_ms());
        debug_assert_eq!(added, newly_dirty);
        self.stats.deferred_writes.fetch_add(1, Ordering::Relaxed);
        self.stats.deferred_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        true
    }

    /// Copy of the dirty sectors of `block` (`mask`, whole-block image) for readers that go to the
    /// lower tiers (invariant 8). Call it after sampling the block version and before the lower
    /// read: `write_deferred` raises `dirty_total` before bumping the version, so a reader that
    /// sampled the new version cannot take the `dirty_total == 0` fast path.
    pub fn dirty_overlay(&self, block: u64) -> Option<(u16, Vec<u8>)> {
        if self.dirty_total.load(Ordering::SeqCst) == 0 {
            return None;
        }
        let sh = self.shard(block).read();
        let s = *sh.map.get(&block)?;
        let mask = sh.slots[s as usize].dirty;
        if mask == 0 {
            return None;
        }
        // A read of dirty data is a use: keep the block out of scan eviction once it is clean.
        sh.slots[s as usize].last_use.store(self.now_secs(), Ordering::Relaxed);
        let mut data = vec![0u8; self.block_size];
        copy_sectors(&mut data, sh.slot_bytes(s), mask);
        Some((mask, data))
    }

    /// `(block, dirty_since)` of every dirty slot.
    pub fn dirty_blocks(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::with_capacity(self.dirty_total());
        for shard in self.shards.iter() {
            let sh = shard.read();
            for &s in &sh.dirty_slots {
                let sl = &sh.slots[s as usize];
                out.push((sl.block, sl.dirty_since));
            }
        }
        out
    }

    /// Captures the dirty sectors of `block` for a flush (caller holds the block's write gate
    /// until the captured data has been written to the lower tier).
    pub fn flush_snapshot(&self, block: u64) -> Option<FlushSnap> {
        let sh = self.shard(block).read();
        let s = *sh.map.get(&block)?;
        let sl = &sh.slots[s as usize];
        if sl.dirty == 0 {
            return None;
        }
        let mut data = vec![0u8; self.block_size];
        copy_sectors(&mut data, sh.slot_bytes(s), sl.dirty);
        Some(FlushSnap { block, slot: s, gen: sl.gen, write_gen: sl.write_gen, mask: sl.dirty, data })
    }

    /// Clears the flushed sectors after the lower tier's durability barrier succeeded, if the
    /// slot and its `write_gen` are unchanged since [`RamCache::flush_snapshot`]. Returns whether
    /// the sectors were cleaned.
    pub fn flush_complete(&self, snap: &FlushSnap) -> bool {
        let mut sh = self.shard(snap.block).write();
        if sh.map.get(&snap.block) != Some(&snap.slot) {
            return false;
        }
        let sl = &sh.slots[snap.slot as usize];
        if sl.gen != snap.gen || sl.write_gen != snap.write_gen {
            return false;
        }
        // Remaining dirty sectors keep their original age.
        if sh.clear_dirty(snap.slot, snap.mask) {
            if self.free_on_written() {
                sh.push_standby(snap.slot);
                self.stats.standby_marks.fetch_add(1, Ordering::Relaxed);
            }
            self.note_clean();
        }
        true
    }

    /// Drops every clean entry and fences in-flight fills. Dirty sectors are the only copy of
    /// acknowledged data: a shard that still holds some (callers drain first, so this is a bug
    /// path) keeps them and only loses its clean sectors.
    pub fn clear(&self) {
        let _bulk = self.bulk.lock();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        for shard in self.shards.iter() {
            let mut sh = shard.write();
            if sh.dirty_slots.is_empty() {
                sh.clear();
                continue;
            }
            eprintln!("openwincache: ram cache clear() with {} dirty blocks: keeping them", sh.dirty_slots.len());
            for sl in sh.slots.iter_mut() {
                sl.valid &= sl.dirty;
            }
        }
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }
}

/// Bounds of the write share of the L1 in percent.
pub const MIN_WRITE_PCT: u8 = 5;
pub const MAX_WRITE_PCT: u8 = 95;

/// Copies the sectors in `mask` from `src` to `dst` (both whole-block images).
fn copy_sectors(dst: &mut [u8], src: &[u8], mask: u16) {
    let mut m = mask;
    while m != 0 {
        let i = m.trailing_zeros() as usize;
        m &= m - 1;
        // Copy runs of adjacent sectors at once.
        let mut j = i + 1;
        while j < 16 && m & (1 << j) != 0 {
            m &= !(1 << j);
            j += 1;
        }
        dst[i * SECTOR..j * SECTOR].copy_from_slice(&src[i * SECTOR..j * SECTOR]);
    }
}

/// Physical memory left free when locking the L1 (the lock size is capped to
/// available memory minus this).
const LOCK_RESERVE_BYTES: u64 = 2 << 30;

/// Process working-set limits (min, max, flags) as found before raising them.
#[derive(Clone, Copy)]
struct WsLimits {
    min: usize,
    max: usize,
    flags: u32,
}

#[cfg(windows)]
fn working_set_limits() -> Option<WsLimits> {
    use windows::Win32::System::Memory::GetProcessWorkingSetSizeEx;
    use windows::Win32::System::Threading::GetCurrentProcess;
    let (mut min, mut max, mut flags) = (0usize, 0usize, 0u32);
    // SAFETY: out-pointers reference live locals; the pseudo handle needs no closing.
    let ok = unsafe { GetProcessWorkingSetSizeEx(GetCurrentProcess(), &mut min, &mut max, &mut flags) }.as_bool();
    ok.then_some(WsLimits { min, max, flags })
}

#[cfg(windows)]
fn set_working_set(min: usize, max: usize, flags: u32) -> bool {
    use windows::Win32::System::Memory::{SetProcessWorkingSetSizeEx, SETPROCESSWORKINGSETSIZEEX_FLAGS};
    use windows::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: plain call on the current-process pseudo handle.
    unsafe { SetProcessWorkingSetSizeEx(GetCurrentProcess(), min, max, SETPROCESSWORKINGSETSIZEEX_FLAGS(flags)) }.is_ok()
}

/// Raises the working-set limits from `base` so `extra` bytes can be locked.
#[cfg(windows)]
fn raise_working_set(base: WsLimits, extra: u64) -> bool {
    use windows::Win32::System::Memory::{QUOTA_LIMITS_HARDWS_MAX_DISABLE, QUOTA_LIMITS_HARDWS_MIN_DISABLE};
    let Ok(extra) = usize::try_from(extra) else {
        return false;
    };
    let headroom = 64 * 1024 * 1024usize;
    let new_min = base.min.saturating_add(extra).saturating_add(headroom);
    let new_max = base.max.max(new_min.saturating_add(headroom));
    set_working_set(new_min, new_max, (QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE).0)
}

#[cfg(windows)]
fn restore_working_set(base: WsLimits) {
    let _ = set_working_set(base.min, base.max, base.flags);
}

#[cfg(not(windows))]
fn working_set_limits() -> Option<WsLimits> {
    Some(WsLimits { min: 0, max: 0, flags: 0 })
}

#[cfg(not(windows))]
fn raise_working_set(_base: WsLimits, _extra: u64) -> bool {
    true
}

#[cfg(not(windows))]
fn restore_working_set(_base: WsLimits) {}

/// Physical memory currently available, in bytes (0 if unknown).
pub fn available_memory_bytes() -> u64 {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut st = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        // SAFETY: `st` is a properly sized MEMORYSTATUSEX with `dwLength` set.
        if unsafe { GlobalMemoryStatusEx(&mut st) }.is_ok() {
            return st.ullAvailPhys;
        }
        0
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Physical memory installed, in bytes (0 if unknown).
pub fn physical_memory_bytes() -> u64 {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut st = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        // SAFETY: `st` is a properly sized MEMORYSTATUSEX with `dwLength` set.
        if unsafe { GlobalMemoryStatusEx(&mut st) }.is_ok() {
            return st.ullTotalPhys;
        }
        0
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// L1 size limit when the physical memory cannot be determined.
pub const FALLBACK_MAX_RAM_CACHE_BYTES: u64 = 4 << 30;

/// Largest L1 size allowed for this machine: half the physical memory, or
/// [`FALLBACK_MAX_RAM_CACHE_BYTES`] if that is unknown.
pub fn max_ram_cache_bytes() -> u64 {
    match physical_memory_bytes() {
        0 => FALLBACK_MAX_RAM_CACHE_BYTES,
        p => p / 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BS: usize = 64 * 1024;

    fn small_cache(slots: usize) -> RamCache {
        RamCache::try_build((slots * BS) as u64, BS, false).unwrap()
    }

    fn pat(block: u64, gen: u8) -> Vec<u8> {
        (0..BS).map(|i| (block as u8).wrapping_mul(31) ^ (i / SECTOR) as u8 ^ gen).collect()
    }

    #[test]
    fn masks() {
        assert_eq!(sector_masks(0, 4096), (1, 1));
        assert_eq!(sector_masks(512, 512), (1, 0));
        assert_eq!(sector_masks(2048, 4096), (0b11, 0));
        assert_eq!(sector_masks(0, BS), (0xffff, 0xffff));
        assert_eq!(sector_masks(4096, 8192 + 100), (0b1110, 0b0110));
    }

    #[test]
    fn fill_then_hit_and_partial_validity() {
        let c = small_cache(4);
        let d = pat(1, 0);
        let mut buf = vec![0u8; 8192];
        assert!(!c.try_read(1, 0, &mut buf));
        // Only sectors 1..=2 are fully covered by 4096..16384+100.
        assert!(c.fill(1, 4096, &d[4096..12388], c.epoch(), || true));
        assert!(c.try_read(1, 4096, &mut buf));
        assert_eq!(&buf[..], &d[4096..12288]);
        let mut b2 = vec![0u8; 4096];
        assert!(!c.try_read(1, 12288, &mut b2), "partially covered sector must not be valid");
        assert!(!c.try_read(1, 0, &mut b2));
    }

    #[test]
    fn stale_fill_rejected_by_version_or_epoch() {
        let c = small_cache(4);
        let d = pat(2, 0);
        assert!(!c.fill(2, 0, &d, c.epoch(), || false));
        let e = c.epoch();
        c.clear();
        assert!(!c.fill(2, 0, &d, e, || true));
        let mut b = vec![0u8; 4096];
        assert!(!c.try_read(2, 0, &mut b));
    }

    #[test]
    fn fill_never_overwrites_valid_sector() {
        let c = small_cache(4);
        let new = pat(3, 9);
        let tok = c.write_begin(3, 0, &new, || {});
        c.write_finish(3, 0, BS, tok, || {});
        let old = pat(3, 0);
        assert!(c.fill(3, 0, &old, c.epoch(), || true));
        let mut b = vec![0u8; BS];
        assert!(c.try_read(3, 0, &mut b));
        assert_eq!(b, new);
    }

    #[test]
    fn partial_write_merges_into_valid_sector_only() {
        let c = small_cache(4);
        let base = pat(4, 0);
        assert!(c.fill(4, 0, &base, c.epoch(), || true));
        let tok = c.write_begin(4, 512, &[0xAA; 512], || {});
        c.write_finish(4, 512, 512, tok, || {});
        let mut b = vec![0u8; 4096];
        assert!(c.try_read(4, 0, &mut b));
        assert_eq!(&b[..512], &base[..512]);
        assert_eq!(&b[512..1024], &[0xAA; 512][..]);
        assert_eq!(&b[1024..], &base[1024..4096]);

        // Partial write into an uncached block: nothing becomes valid.
        let tok = c.write_begin(5, 512, &[0xBB; 512], || {});
        c.write_finish(5, 512, 512, tok, || {});
        assert!(!c.try_read(5, 0, &mut b));
    }

    #[test]
    fn write_finish_invalidates_sectors_filled_during_write() {
        let c = small_cache(4);
        // Partial write to an invalid sector of a cached block.
        let base = pat(6, 0);
        assert!(c.fill(6, 4096, &base[4096..], c.epoch(), || true));
        let tok = c.write_begin(6, 100, &[1u8; 200], || {});
        // A racing fill with the old sector content (version check passes in this window).
        assert!(c.fill(6, 0, &base[..4096], c.epoch(), || true));
        c.write_finish(6, 100, 200, tok, || {});
        let mut b = vec![0u8; 4096];
        assert!(!c.try_read(6, 0, &mut b), "stale fill during write must be dropped");
    }

    #[test]
    fn write_finish_after_eviction_invalidates_refill() {
        let c = small_cache(1);
        let new = pat(7, 5);
        let tok = c.write_begin(7, 0, &new, || {});
        // Evict block 7 by filling another block into the single slot, then refill 7 stale.
        assert!(c.fill(8, 0, &pat(8, 0), c.epoch(), || true));
        assert!(c.fill(7, 0, &pat(7, 0), c.epoch(), || true));
        c.write_finish(7, 0, BS, tok, || {});
        let mut b = vec![0u8; 4096];
        assert!(!c.try_read(7, 0, &mut b));
    }

    #[test]
    fn s3fifo_keeps_hot_blocks_under_scan() {
        let c = small_cache(64);
        let e = c.epoch();
        for hot in 0..8u64 {
            assert!(c.fill(hot, 0, &pat(hot, 0), e, || true));
        }
        let mut b = vec![0u8; 4096];
        for _ in 0..3 {
            for hot in 0..8u64 {
                assert!(c.try_read(hot, 0, &mut b));
            }
        }
        for scan in 1000..1400u64 {
            c.fill(scan, 0, &pat(scan, 0), e, || true);
            if scan % 16 == 0 {
                for hot in 0..8u64 {
                    c.try_read(hot, 0, &mut b);
                }
            }
        }
        let kept = (0..8u64).filter(|&h| c.try_read(h, 0, &mut b)).count();
        assert!(kept >= 6, "hot set evicted by scan: kept {kept}");
    }

    #[test]
    fn scan_alloc_uses_main_queue_when_small_queue_is_young() {
        let c = small_cache(64);
        let e = c.epoch();
        let mut b = vec![0u8; 4096];
        // Read blocks get frequency credit; later fills promote them from small to main.
        for blk in 0..64u64 {
            assert!(c.fill(blk, 0, &pat(blk, 0), e, || true));
            assert!(c.try_read(blk, 0, &mut b));
        }
        for blk in 1000..1064u64 {
            c.fill(blk, 0, &pat(blk, 0), e, || true);
        }
        let now = 1000u32;
        let mut tested = 0;
        for shard in c.shards.iter() {
            let mut sh = shard.write();
            if sh.main.is_empty() || sh.small.len() < sh.small_target || !sh.free.is_empty() {
                continue;
            }
            // Small queue: all used just now; main queue: clean, idle and without credit.
            let small: Vec<u32> = sh.small.iter().copied().collect();
            let main: Vec<u32> = sh.main.iter().copied().collect();
            for s in &small {
                sh.slots[*s as usize].last_use.store(now, Ordering::Relaxed);
            }
            for s in &main {
                sh.slots[*s as usize].last_use.store(0, Ordering::Relaxed);
                sh.slots[*s as usize].freq.store(0, Ordering::Relaxed);
            }
            let (s, evicted) = sh.alloc_slot_scan(now).expect("young small queue hid idle main-queue slots");
            assert!(evicted && main.contains(&s), "victim {s} is not an idle main-queue slot");
            tested += 1;
        }
        assert!(tested > 0, "no shard with a full small queue and a non-empty main queue");
    }

    #[test]
    fn scan_alloc_keeps_slots_with_frequency_credit() {
        let c = small_cache(64);
        let e = c.epoch();
        for blk in 0..64u64 {
            assert!(c.fill(blk, 0, &pat(blk, 0), e, || true));
        }
        for shard in c.shards.iter() {
            let mut sh = shard.write();
            if !sh.free.is_empty() {
                continue;
            }
            let all: Vec<u32> = sh.small.iter().chain(sh.main.iter()).copied().collect();
            for s in &all {
                sh.slots[*s as usize].last_use.store(0, Ordering::Relaxed);
                sh.slots[*s as usize].freq.store(1, Ordering::Relaxed);
            }
            assert!(sh.alloc_slot_scan(1000).is_none(), "scan fill evicted a slot with frequency credit");
        }
    }

    #[test]
    fn fill_captured_during_bulk_scan_is_rejected() {
        let c = small_cache(4);
        // Simulate a reader that sampled the epoch while a bulk scan was running.
        c.epoch.fetch_add(1, Ordering::SeqCst);
        let mid = c.epoch();
        assert!(!c.fill(1, 0, &pat(1, 0), mid, || true));
        c.epoch.fetch_add(1, Ordering::SeqCst);
        assert!(c.fill(1, 0, &pat(1, 0), c.epoch(), || true));
    }

    #[test]
    fn huge_capacity_fails_gracefully() {
        assert!(RamCache::try_build(1 << 62, BS, false).is_none());
    }

    #[test]
    fn invalidate_bytes_small_and_large() {
        let c = small_cache(8);
        let e = c.epoch();
        for b in 0..4u64 {
            assert!(c.fill(b, 0, &pat(b, 0), e, || true));
        }
        c.invalidate_bytes(BS as u64 + 4096, BS as u64 + 8192, |_| {});
        let mut b = vec![0u8; 4096];
        assert!(c.try_read(1, 0, &mut b));
        assert!(!c.try_read(1, 4096, &mut b));
        let e = c.epoch();
        c.invalidate_bytes(0, 1 << 40, |_| {});
        assert_ne!(c.epoch(), e);
        for blk in 0..4u64 {
            assert!(!c.try_read(blk, 0, &mut b));
        }
    }

    #[test]
    fn gates_lock_in_order_without_deadlock() {
        let c = std::sync::Arc::new(small_cache(8));
        let hs: Vec<_> = (0..8)
            .map(|t| {
                let c = c.clone();
                std::thread::spawn(move || {
                    for i in 0..2000u64 {
                        let b = (i * 7 + t) % 9000;
                        let _g = c.lock_gates(b, b + 20);
                    }
                    let _g = c.lock_gates(0, u64::MAX / 2);
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
    }

    #[test]
    fn concurrent_readers_never_see_torn_sectors() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        let c = Arc::new(small_cache(16));
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (c, stop) = (c.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut g = 0u8;
                while !stop.load(Ordering::Relaxed) {
                    g = g.wrapping_add(1);
                    for b in 0..32u64 {
                        let _gate = c.lock_gates(b, b);
                        let tok = c.write_begin(b, 0, &vec![g; BS], || {});
                        c.write_finish(b, 0, BS, tok, || {});
                    }
                }
            })
        };
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let c = c.clone();
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 3 * SECTOR];
                    for i in 0..200_000u64 {
                        let b = i % 32;
                        if c.try_read(b, SECTOR, &mut buf) {
                            for s in buf.chunks(SECTOR) {
                                assert!(s.iter().all(|&x| x == s[0]), "torn sector");
                            }
                        }
                    }
                })
            })
            .collect();
        for r in readers {
            r.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
    }

    // ---- deferred writes ----

    fn defer_cache(slots: usize, pct: u8) -> RamCache {
        let c = small_cache(slots);
        c.enable_defer(pct);
        c
    }

    #[test]
    fn deferred_write_is_readable_and_dirty() {
        let c = defer_cache(8, 50);
        assert!(c.defer_enabled());
        assert_eq!(c.dirty_cap_total(), 4);
        let d = pat(1, 3);
        assert!(c.write_deferred(1, 4096, &d[4096..12288], || {}));
        assert!(c.has_dirty(1));
        assert_eq!(c.dirty_total(), 1);
        let mut b = vec![0u8; 8192];
        assert!(c.try_read(1, 4096, &mut b));
        assert_eq!(&b[..], &d[4096..12288]);
        let (mask, img) = c.dirty_overlay(1).unwrap();
        assert_eq!(mask, 0b0110);
        assert_eq!(&img[4096..12288], &d[4096..12288]);
        assert_eq!(c.dirty_blocks().iter().map(|x| x.0).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn clear_keeps_dirty_sectors() {
        let c = defer_cache(8, 50);
        let d = pat(1, 5);
        assert!(c.write_deferred(1, 0, &d[..4096], || {}));
        assert!(c.fill(1, 4096, &d[4096..8192], c.epoch(), || true));
        assert!(c.fill(2, 0, &d[..4096], c.epoch(), || true));
        c.clear();
        assert_eq!(c.dirty_total(), 1);
        let mut b = vec![0u8; 4096];
        assert!(c.try_read(1, 0, &mut b));
        assert_eq!(&b[..], &d[..4096]);
        assert!(!c.try_read(1, 4096, &mut b), "clean sector of a dirty slot is dropped");
        assert!(c.flush_snapshot(1).is_some());
    }

    #[test]
    fn out_of_block_ranges_are_rejected() {
        let c = small_cache(4);
        let d = pat(0, 1);
        assert!(c.fill(0, 0, &d[..4096], c.epoch(), || true));
        let mut b = [0u8; 2];
        assert!(!c.try_read(0, BS - 1, &mut b));
        assert!(!c.try_read(0, BS + 1, &mut b));
        assert!(!c.fill(0, BS, &d[..4096], c.epoch(), || true));
        assert!(!c.fill(0, usize::MAX, &d[..4096], c.epoch(), || true));
    }

    #[test]
    fn write_space_cap_per_shard() {
        let c = defer_cache(8, 25); // cap 2 dirty slots
        let d = pat(0, 1);
        assert!(c.write_deferred(10, 0, &d[..4096], || {}));
        assert!(c.write_deferred(11, 0, &d[..4096], || {}));
        assert!(!c.write_deferred(12, 0, &d[..4096], || {}), "write space full");
        assert!(!c.has_dirty(12));
        // An already dirty block can always absorb more writes.
        assert!(c.write_deferred(10, 8192, &d[..4096], || {}));
        assert_eq!(c.dirty_total(), 2);
        // Flushing one frees space.
        let snap = c.flush_snapshot(11).unwrap();
        assert!(c.flush_complete(&snap));
        assert_eq!(c.dirty_total(), 1);
        assert!(c.write_deferred(12, 0, &d[..4096], || {}));
    }

    #[test]
    fn dirty_slots_are_never_evicted() {
        let c = defer_cache(4, 95); // cap 3
        let d = pat(0, 7);
        for b in 0..3u64 {
            assert!(c.write_deferred(b, 0, &d, || {}));
        }
        // Churn the remaining clean slot with fills.
        for b in 100..200u64 {
            c.fill(b, 0, &d, c.epoch(), || true);
        }
        let mut buf = vec![0u8; BS];
        for b in 0..3u64 {
            assert!(c.has_dirty(b));
            assert!(c.try_read(b, 0, &mut buf));
            assert_eq!(buf, d);
        }
        assert_eq!(c.dirty_total(), 3);
    }

    #[test]
    fn flush_complete_rejects_changed_generation() {
        let c = defer_cache(8, 50);
        let d1 = pat(2, 1);
        let d2 = pat(2, 2);
        assert!(c.write_deferred(2, 0, &d1[..8192], || {}));
        let snap = c.flush_snapshot(2).unwrap();
        assert_eq!(snap.mask, 0b11);
        assert_eq!(&snap.data[..8192], &d1[..8192]);
        // Rewrite after the snapshot: the flushed data is stale, the block must stay dirty.
        assert!(c.write_deferred(2, 0, &d2[..4096], || {}));
        assert!(!c.flush_complete(&snap));
        assert!(c.has_dirty(2));
        let snap2 = c.flush_snapshot(2).unwrap();
        assert_eq!(&snap2.data[..4096], &d2[..4096]);
        assert_eq!(&snap2.data[4096..8192], &d1[4096..8192]);
        assert!(c.flush_complete(&snap2));
        assert!(!c.has_dirty(2));
        assert_eq!(c.dirty_total(), 0);
        // Clean data stays cached.
        let mut b = vec![0u8; 4096];
        assert!(c.try_read(2, 0, &mut b));
        assert_eq!(&b[..], &d2[..4096]);
    }

    #[test]
    fn sync_write_over_dirty_bumps_write_gen() {
        let c = defer_cache(8, 50);
        let d = pat(3, 1);
        assert!(c.write_deferred(3, 0, &d[..4096], || {}));
        let snap = c.flush_snapshot(3).unwrap();
        // A write-through style update of a dirty sector after the snapshot.
        let tok = c.write_begin(3, 0, &[9u8; 512], || {});
        c.write_finish(3, 0, 512, tok, || {});
        assert!(!c.flush_complete(&snap), "stale snapshot must not clean");
        let mut b = vec![0u8; 4096];
        assert!(c.try_read(3, 0, &mut b), "dirty sector stays valid");
        assert_eq!(&b[..512], &[9u8; 512][..]);
        assert_eq!(&b[512..], &d[512..4096]);
    }

    #[test]
    fn invalidate_keeps_dirty_sectors() {
        let c = defer_cache(8, 50);
        let d = pat(4, 1);
        assert!(c.fill(4, 0, &d, c.epoch(), || true));
        assert!(c.write_deferred(4, 0, &d[..4096], || {}));
        c.invalidate(4, 0, BS, || {});
        let mut b = vec![0u8; 4096];
        assert!(c.try_read(4, 0, &mut b), "dirty sector survives invalidate");
        assert!(!c.try_read(4, 4096, &mut b), "clean sector is invalidated");
    }

    #[test]
    fn discard_drops_only_fully_covered_dirty_sectors() {
        let c = defer_cache(8, 50);
        let d = pat(5, 1);
        assert!(c.write_deferred(5, 0, &d[..12288], || {}));
        let snap = c.flush_snapshot(5).unwrap();
        // Covers sector 0 fully and sector 1 partially.
        c.discard(5, 0, 4096 + 1024, || {});
        assert_eq!(c.dirty_overlay(5).unwrap().0, 0b110);
        assert!(!c.flush_complete(&snap), "UNMAP changes write_gen");
        // Large-range UNMAP over the rest.
        c.invalidate_bytes(5 * BS as u64, 5 * BS as u64 + 12288, |_| {});
        assert!(!c.has_dirty(5));
        assert_eq!(c.dirty_total(), 0);
        assert_eq!(c.stats.discarded_bytes.load(Ordering::Relaxed), 12288);
    }

    #[test]
    fn wait_space_wakes_on_clean() {
        let c = std::sync::Arc::new(defer_cache(4, 25)); // cap 1
        let d = pat(6, 1);
        assert!(c.write_deferred(6, 0, &d[..4096], || {}));
        assert!(!c.write_deferred(7, 0, &d[..4096], || {}));
        let c2 = c.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let s = c2.flush_snapshot(6).unwrap();
            assert!(c2.flush_complete(&s));
        });
        let t0 = Instant::now();
        while c.dirty_total() > 0 {
            c.wait_space(Duration::from_secs(5));
            assert!(t0.elapsed() < Duration::from_secs(5));
        }
        t.join().unwrap();
        assert!(c.write_deferred(7, 0, &d[..4096], || {}));
    }
}

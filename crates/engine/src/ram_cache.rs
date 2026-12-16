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
//! The `dirty` mask is scaffolding for deferred writes: dirty slots are never evicted.

use parking_lot::{Mutex, MutexGuard, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

/// Granularity of the validity and dirty masks.
pub const SECTOR: usize = 4096;
/// Number of write gates (mutation serialization stripes).
pub const GATE_COUNT: usize = 4096;
/// Smallest usable L1 size; smaller requests disable the L1.
pub const MIN_RAM_CACHE_BYTES: u64 = 64 * 1024 * 1024;
const SMALL_QUEUE_PCT: usize = 10;
const MAX_FREQ: u8 = 3;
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
    queue: Queue,
    freq: AtomicU8,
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
}

impl Shard {
    fn new(nslots: usize, block_size: usize, data: Region) -> Shard {
        let slots = (0..nslots)
            .map(|_| Slot { block: 0, valid: 0, dirty: 0, gen: 0, queue: Queue::Free, freq: AtomicU8::new(0) })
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
        }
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

    /// Creates an (all-invalid) entry for `block`. Returns `(slot, evicted)`.
    fn insert(&mut self, block: u64) -> Option<(u32, bool)> {
        debug_assert!(!self.map.contains_key(&block));
        let (s, evicted) = self.alloc_slot()?;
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
        let data = std::mem::replace(&mut self.data, Region::heap(0));
        let gens: Vec<u32> = self.slots.iter().map(|s| s.gen.wrapping_add(1)).collect();
        *self = Shard::new(n, bs, data);
        for (sl, g) in self.slots.iter_mut().zip(gens) {
            sl.gen = g;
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
}

/// `(touched, full)` sector masks for the block-relative byte range `off..off+len`.
#[inline]
fn sector_masks(off: usize, len: usize) -> (u16, u16) {
    debug_assert!(len > 0);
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
            capacity_bytes: (per * nshards * block_size) as u64,
            locked: AtomicBool::new(locked),
            stats: RamCacheStats::default(),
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

    /// Copies `buf.len()` bytes at block-relative offset `off` of `block` into `buf` if every
    /// touched sector is valid. Returns whether it was a hit.
    pub fn try_read(&self, block: u64, off: usize, buf: &mut [u8]) -> bool {
        debug_assert!(off + buf.len() <= self.block_size && !buf.is_empty());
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
        true
    }

    /// Installs data read from the lower tiers: `data` covers block-relative `off..off+len`.
    /// Only whole sectors that are not valid yet are installed, and only if the epoch still equals
    /// `epoch0` and `still_current()` (evaluated under the shard lock) returns true.
    pub fn fill(&self, block: u64, off: usize, data: &[u8], epoch0: u64, still_current: impl FnOnce() -> bool) -> bool {
        if data.is_empty() {
            return false;
        }
        debug_assert!(off + data.len() <= self.block_size);
        let (_, full) = sector_masks(off, data.len());
        if full == 0 {
            return false;
        }
        let mut sh = self.shard(block).write();
        if epoch0 & 1 != 0 || self.epoch.load(Ordering::SeqCst) != epoch0 || !still_current() {
            self.stats.fill_rejects.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let s = match sh.map.get(&block) {
            Some(&s) => s,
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
        debug_assert!(off + data.len() <= self.block_size && !data.is_empty());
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
        let Some(s) = s else {
            return WriteToken { slot: None, epoch, unknown: touched };
        };
        let valid = sh.slots[s as usize].valid;
        // Whole sectors become valid; partial sectors that were valid now hold base + new bytes and
        // stay valid; partial sectors without a valid base stay invalid (their bytes are ignored).
        sh.slot_bytes_mut(s)[off..off + data.len()].copy_from_slice(data);
        let sl = &mut sh.slots[s as usize];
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
            sh.slots[s as usize].valid &= !inv;
        }
    }

    /// Invalidates every sector touched by block-relative `off..off+len` (failed writes, UNMAP).
    pub fn invalidate(&self, block: u64, off: usize, len: usize, bump: impl FnOnce()) {
        let (touched, _) = sector_masks(off, len);
        let mut sh = self.shard(block).write();
        bump();
        if let Some(&s) = sh.map.get(&block) {
            debug_assert_eq!(sh.slots[s as usize].dirty & touched, 0);
            sh.slots[s as usize].valid &= !touched;
        }
    }

    /// Invalidates every sector touched by the byte range `start..end`. Large ranges bump the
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
                self.invalidate(b, (s - b * bs) as usize, (e - s) as usize, || bump(b));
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
                let (touched, _) = sector_masks((s0 - b * bs) as usize, (e0 - s0) as usize);
                bump(b);
                sh.slots[s as usize].valid &= !touched;
            }
        }
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Drops every clean entry and fences in-flight fills.
    pub fn clear(&self) {
        let _bulk = self.bulk.lock();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        for shard in self.shards.iter() {
            let mut sh = shard.write();
            debug_assert!(sh.slots.iter().all(|s| s.dirty == 0));
            sh.clear();
        }
        self.epoch.fetch_add(1, Ordering::SeqCst);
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
}

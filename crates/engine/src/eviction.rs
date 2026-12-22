//! Sharded S3-FIFO read-cache index with probation (small) queue, main queue and ghost list.

use crate::aligned::AlignedBuffer;
use crate::superblock::{INDEX_ENTRY_BYTES, INDEX_HEADER_BYTES};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

const SHARDS: usize = 64;
const Q_SMALL: u8 = 0;
const Q_MAIN: u8 = 1;
const PIN_CREDIT: u8 = 3;
const FREQ_CAP: u8 = 3;

const INDEX_MAGIC: &[u8; 8] = b"OWCI2\0\0\0";
/// 2: `content_crc` holds [`slot_checksum`] instead of a plain CRC32C of the block.
const INDEX_FORMAT_VER: u32 = 2;

/// Checksum of a cached block as stored in the persisted index, keyed by the block number.
///
/// Not a CRC on purpose: CRCs are linear, so any data built from self-checksummed units (for
/// example sectors that end with their own little-endian CRC32C, as some on-disk formats do) yields
/// the same CRC for every block, and a reused slot holding another block would pass the check.
/// This is a 4-lane multiply/rotate hash over 64-bit words (non-linear, ~10 GB/s scalar).
pub fn slot_checksum(block: u64, data: &[u8]) -> u32 {
    const K: [u64; 4] =
        [0x9E37_79B9_7F4A_7C15, 0xC2B2_AE3D_27D4_EB4F, 0x1656_67B1_9E37_79F9, 0x85EB_CA77_C2B2_AE63];
    let seed = block.wrapping_mul(K[0]) ^ (data.len() as u64).wrapping_mul(K[1]);
    let mut h = [seed ^ K[0], seed ^ K[1], seed ^ K[2], seed ^ K[3]];
    let mut chunks = data.chunks_exact(32);
    for c in &mut chunks {
        for (l, hl) in h.iter_mut().enumerate() {
            let w = u64::from_le_bytes(c[l * 8..l * 8 + 8].try_into().unwrap());
            *hl = (*hl ^ w).wrapping_mul(K[l]).rotate_left(31);
        }
    }
    for (i, &byte) in chunks.remainder().iter().enumerate() {
        let l = i & 3;
        h[l] = (h[l] ^ byte as u64).wrapping_mul(K[l]).rotate_left(31);
    }
    let mut x = h[0] ^ h[1].rotate_left(17) ^ h[2].rotate_left(34) ^ h[3].rotate_left(51);
    // Final avalanche (splitmix64).
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    (x ^ (x >> 32)) as u32
}

/// Ultra-fast 1-instruction integer hasher for trusted `u64` block numbers (eliminates SipHash overhead).
#[derive(Default)]
struct BlockHasher(u64);

impl Hasher for BlockHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ b as u64).wrapping_mul(0x517C_C1B7_2722_0A95);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i.wrapping_mul(0x517C_C1B7_2722_0A95);
    }
}

#[derive(Clone, Copy, Default)]
struct BlockBuildHasher;

impl BuildHasher for BlockBuildHasher {
    type Hasher = BlockHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        BlockHasher(0)
    }
}

type BlockMap<V> = HashMap<u64, V, BlockBuildHasher>;
type BlockSet = HashSet<u64, BlockBuildHasher>;

struct Entry {
    slot: u32,
    content_crc: u32,
    /// `false` for blocks restored from a persisted index until their slot was checked against
    /// `content_crc`: the slot may have been reused after that index was written.
    verified: AtomicBool,
    ticket: u64,
    queue: AtomicU8,
    freq: AtomicU8,
    pinned: bool,
    pin_credit: AtomicU8,
}

struct EvictState {
    small: VecDeque<(u64, u64)>,
    main: VecDeque<(u64, u64)>,
    small_count: usize,
    main_count: usize,
    ghost: VecDeque<u64>,
    ghost_set: BlockSet,
    free: Vec<u32>,
    /// Slots handed out by `reserve*` and not yet committed or released. `clear()` must not put
    /// them back on the free list, or one slot could end up holding two blocks.
    reserved: HashSet<u32>,
    small_target: usize,
    ghost_cap: usize,
}

/// A resident block found by [`S3FifoCache::lookup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheHit {
    pub slot: u32,
    pub gen: u32,
    /// [`slot_checksum`] the full block must match before its data may be used (`None` once verified).
    pub unverified_crc: Option<u32>,
}

enum VictimOutcome {
    Evicted(u32),
    BecameProtected,
    Gone,
}

pub struct Reservation {
    pub slot: u32,
    pub to_main: bool,
}

/// Breakdown of cache slots available to a pre-warming job without touching pinned,
/// actively hot (`freq >= 2`), or current-job blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrewarmSlotBudget {
    /// Unallocated free slots (zero eviction cost).
    pub free: usize,
    /// Reclaimable cold slots: unpinned blocks with `freq == 0` and `ticket < job_start_ticket`.
    /// Usable by any pre-warm file tier (0..=3).
    pub cold: usize,
    /// Reclaimable mildly warm slots: unpinned blocks with `freq == 1` and `ticket < job_start_ticket`.
    /// Usable only by high-priority pre-warm files (Tier 0 Pinned / Tier 1 small seek-heavy files).
    pub warm: usize,
}

impl PrewarmSlotBudget {
    /// Slots usable for standard (Tier 2/3) pre-warm files: free + cold.
    pub fn standard_total(self) -> usize {
        self.free.saturating_add(self.cold)
    }
    /// Slots usable for high-priority (Tier 0/1) pre-warm files: free + cold + warm.
    pub fn high_priority_total(self) -> usize {
        self.free.saturating_add(self.cold).saturating_add(self.warm)
    }
}

/// Cursor carried across a single pre-warm job so priority-aware eviction stays amortized O(1)
/// instead of rescanning already-exhausted priority bands.
#[derive(Clone, Copy, Debug, Default)]
pub struct PrewarmEvictCursor {
    pub small_cold_exhausted: bool,
    pub main_cold_exhausted: bool,
    pub small_warm_exhausted: bool,
    pub main_warm_exhausted: bool,
}

impl PrewarmEvictCursor {
    pub fn cold_exhausted(&self) -> bool {
        self.small_cold_exhausted && self.main_cold_exhausted
    }
    pub fn all_exhausted(&self) -> bool {
        self.cold_exhausted() && self.small_warm_exhausted && self.main_warm_exhausted
    }
}

pub struct S3FifoCache {
    shards: Vec<RwLock<BlockMap<Entry>>>,
    state: Mutex<EvictState>,
    slot_gen: Vec<AtomicU32>,
    ticket: AtomicU64,
    total_slots: usize,
    resident: AtomicUsize,
    pub evictions: AtomicU64,
}

#[inline]
fn shard_of(block: u64) -> usize {
    (block.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize
}

fn small_target_for(slots: usize, pct: u8) -> usize {
    (slots * pct.clamp(1, 90) as usize / 100).max(1).min(slots.max(1))
}

impl S3FifoCache {
    pub fn new(total_slots: usize, probation_pct: u8) -> Self {
        let small_target = small_target_for(total_slots, probation_pct);
        S3FifoCache {
            shards: (0..SHARDS)
                .map(|_| RwLock::new(HashMap::with_hasher(BlockBuildHasher)))
                .collect(),
            state: Mutex::new(EvictState {
                small: VecDeque::new(),
                main: VecDeque::new(),
                small_count: 0,
                main_count: 0,
                ghost: VecDeque::new(),
                ghost_set: HashSet::with_hasher(BlockBuildHasher),
                free: (0..total_slots as u32).rev().collect(),
                reserved: HashSet::new(),
                small_target,
                ghost_cap: total_slots.saturating_sub(small_target).max(1),
            }),
            slot_gen: (0..total_slots).map(|_| AtomicU32::new(0)).collect(),
            ticket: AtomicU64::new(1),
            total_slots,
            resident: AtomicUsize::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn capacity_slots(&self) -> usize {
        self.total_slots
    }
    pub fn resident_blocks(&self) -> usize {
        self.resident.load(Ordering::Relaxed)
    }
    /// Number of currently unallocated slots available without evicting any resident block.
    pub fn free_slots(&self) -> usize {
        self.state.lock().free.len()
    }
    /// Current monotonic insertion ticket. Blocks committed after this point have `ticket >= value`,
    /// which allows a pre-warm job to guarantee it never self-evicts blocks it just warmed.
    pub fn current_ticket(&self) -> u64 {
        self.ticket.load(Ordering::SeqCst)
    }

    /// Computes how many slots are available for a pre-warm job starting at `job_start_ticket`:
    /// - `free`: unallocated slots (always used first)
    /// - `cold`: unpinned `freq == 0` blocks (`ticket < job_start_ticket`)
    /// - `warm`: unpinned `freq == 1` blocks (`ticket < job_start_ticket`, high-priority pre-warm only)
    ///
    /// Protected blocks (`pinned == true`, `freq >= 2`, or `ticket >= job_start_ticket`) are never counted.
    pub fn prewarm_slot_budget(&self, job_start_ticket: u64) -> PrewarmSlotBudget {
        let free = self.state.lock().free.len();
        let mut cold = 0usize;
        let mut warm = 0usize;
        for shard in &self.shards {
            let g = shard.read();
            for e in g.values() {
                if e.pinned || e.ticket >= job_start_ticket {
                    continue;
                }
                match e.freq.load(Ordering::Relaxed) {
                    0 => cold += 1,
                    1 => warm += 1,
                    _ => {}
                }
            }
        }
        PrewarmSlotBudget { free, cold, warm }
    }
    pub fn set_probation_pct(&self, pct: u8) {
        let mut st = self.state.lock();
        st.small_target = small_target_for(self.total_slots, pct);
        st.ghost_cap = self.total_slots.saturating_sub(st.small_target).max(1);
    }

    /// Atomic lookup that also records the hit (freq capped at 3). Returns (slot, slot generation).
    pub fn lookup_hit(&self, block: u64) -> Option<(u32, u32)> {
        self.lookup(block).map(|h| (h.slot, h.gen))
    }

    /// Like [`Self::lookup_hit`], and also reports whether the slot still has to be verified.
    pub fn lookup(&self, block: u64) -> Option<CacheHit> {
        let g = self.shards[shard_of(block)].read();
        let e = g.get(&block)?;
        let mut cur = e.freq.load(Ordering::Relaxed);
        while cur < FREQ_CAP {
            match e.freq.compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
        Some(CacheHit {
            slot: e.slot,
            gen: self.slot_gen[e.slot as usize].load(Ordering::SeqCst),
            unverified_crc: (!e.verified.load(Ordering::Relaxed)).then_some(e.content_crc),
        })
    }

    /// Records that the data in `slot` was checked against the CRC stored for `block`.
    pub fn mark_verified(&self, block: u64, slot: u32) {
        if let Some(e) = self.shards[shard_of(block)].read().get(&block) {
            if e.slot == slot {
                e.verified.store(true, Ordering::Relaxed);
            }
        }
    }

    pub fn contains(&self, block: u64) -> bool {
        self.shards[shard_of(block)].read().contains_key(&block)
    }

    pub fn is_pinned(&self, block: u64) -> bool {
        self.shards[shard_of(block)].read().get(&block).is_some_and(|e| e.pinned)
    }

    pub fn gen_matches(&self, slot: u32, gen: u32) -> bool {
        self.slot_gen[slot as usize].load(Ordering::SeqCst) == gen
    }

    /// Reserves a slot for `block` (evicting if needed). The caller writes the data to the slot and
    /// then calls `commit`, or `release` if it gives up.
    pub fn reserve(&self, block: u64, freq_hint: u8, pinned: bool) -> Option<Reservation> {
        if self.total_slots == 0 {
            return None;
        }
        let mut st = self.state.lock();
        let slot = match st.free.pop() {
            Some(s) => s,
            None => self.evict_one(&mut st)?,
        };
        let to_main = pinned || freq_hint >= 2 || st.ghost_set.remove(&block);
        st.reserved.insert(slot);
        Some(Reservation { slot, to_main })
    }

    /// Reserves a free slot for `block` **without ever evicting** any existing resident block.
    /// Returns `None` if no free slots remain.
    pub fn reserve_no_evict(&self, block: u64, freq_hint: u8, pinned: bool) -> Option<Reservation> {
        if self.total_slots == 0 {
            return None;
        }
        let mut st = self.state.lock();
        let slot = st.free.pop()?;
        let to_main = pinned || freq_hint >= 2 || st.ghost_set.remove(&block);
        st.reserved.insert(slot);
        Some(Reservation { slot, to_main })
    }

    /// Priority-aware slot reservation for pre-warming. Returns `(reservation, evicted_existing)`.
    ///
    /// Eviction order (lowest priority first):
    /// 1. Free slots (zero evictions).
    /// 2. Cold probation (`Q_SMALL`, unpinned, `freq == 0`, `ticket < job_start_ticket`).
    /// 3. Cold main (`Q_MAIN`, unpinned, `freq == 0`, `ticket < job_start_ticket`).
    /// 4. If `allow_warm_evict` (Tier 0/1 high-priority files): mildly warm (`freq <= 1`, unpinned,
    ///    `ticket < job_start_ticket`) in `Q_SMALL` then `Q_MAIN`.
    ///
    /// Strictly protected (never evicted and their `freq`/`pin_credit` are never decremented):
    /// - Pinned blocks (`PinFolder` rules)
    /// - Actively hot blocks (`freq >= 2`)
    /// - Blocks warmed by the current pre-warm job (`ticket >= job_start_ticket`)
    pub fn reserve_for_prewarm(
        &self,
        block: u64,
        freq_hint: u8,
        pinned: bool,
        job_start_ticket: u64,
        allow_warm_evict: bool,
        cursor: &mut PrewarmEvictCursor,
    ) -> Option<(Reservation, bool)> {
        if self.total_slots == 0 {
            return None;
        }
        let mut st = self.state.lock();
        if let Some(slot) = st.free.pop() {
            let to_main = pinned || freq_hint >= 2 || st.ghost_set.remove(&block);
            st.reserved.insert(slot);
            return Some((Reservation { slot, to_main }, false));
        }

        let mut victim: Option<u32> = None;

        // Pass 1: Cold probation (Q_SMALL, freq == 0)
        if !cursor.small_cold_exhausted {
            victim = self.evict_queue_for_prewarm(&mut st, true, job_start_ticket, 0);
            if victim.is_none() {
                cursor.small_cold_exhausted = true;
            }
        }
        // Pass 2: Idle main (Q_MAIN, freq == 0)
        if victim.is_none() && !cursor.main_cold_exhausted {
            victim = self.evict_queue_for_prewarm(&mut st, false, job_start_ticket, 0);
            if victim.is_none() {
                cursor.main_cold_exhausted = true;
            }
        }
        // Pass 3 & 4: Mildly warm (freq <= 1), ONLY for high-priority (Tier 0/1) pre-warm files
        if victim.is_none() && allow_warm_evict {
            if !cursor.small_warm_exhausted {
                victim = self.evict_queue_for_prewarm(&mut st, true, job_start_ticket, 1);
                if victim.is_none() {
                    cursor.small_warm_exhausted = true;
                }
            }
            if victim.is_none() && !cursor.main_warm_exhausted {
                victim = self.evict_queue_for_prewarm(&mut st, false, job_start_ticket, 1);
                if victim.is_none() {
                    cursor.main_warm_exhausted = true;
                }
            }
        }

        let slot = victim?;
        let to_main = pinned || freq_hint >= 2 || st.ghost_set.remove(&block);
        st.reserved.insert(slot);
        Some((Reservation { slot, to_main }, true))
    }

    fn evict_queue_for_prewarm(
        &self,
        st: &mut EvictState,
        from_small: bool,
        job_start_ticket: u64,
        max_freq: u8,
    ) -> Option<u32> {
        let q_id = if from_small { Q_SMALL } else { Q_MAIN };
        let mut remaining = if from_small { st.small.len() } else { st.main.len() };
        while remaining > 0 {
            remaining -= 1;
            let (b, t) = if from_small {
                st.small.pop_front()?
            } else {
                st.main.pop_front()?
            };
            enum Act {
                Discard,
                Keep,
                Evict,
            }
            let act = {
                let g = self.shards[shard_of(b)].read();
                match g.get(&b) {
                    Some(e) if e.ticket == t && e.queue.load(Ordering::Relaxed) == q_id => {
                        if !e.pinned
                            && e.ticket < job_start_ticket
                            && e.freq.load(Ordering::Relaxed) <= max_freq
                        {
                            Act::Evict
                        } else {
                            Act::Keep
                        }
                    }
                    _ => Act::Discard,
                }
            };
            match act {
                Act::Discard => continue,
                Act::Keep => {
                    if from_small {
                        st.small.push_back((b, t));
                    } else {
                        st.main.push_back((b, t));
                    }
                }
                Act::Evict => {
                    match self.remove_victim_checked(st, b, t, from_small, job_start_ticket, max_freq) {
                        VictimOutcome::Evicted(slot) => {
                            if from_small {
                                st.small_count -= 1;
                            } else {
                                st.main_count -= 1;
                            }
                            return Some(slot);
                        }
                        VictimOutcome::BecameProtected => {
                            if from_small {
                                st.small.push_back((b, t));
                            } else {
                                st.main.push_back((b, t));
                            }
                        }
                        VictimOutcome::Gone => continue,
                    }
                }
            }
        }
        None
    }

    fn remove_victim_checked(
        &self,
        st: &mut EvictState,
        block: u64,
        ticket: u64,
        to_ghost: bool,
        job_start_ticket: u64,
        max_freq: u8,
    ) -> VictimOutcome {
        let mut shard = self.shards[shard_of(block)].write();
        match shard.get(&block) {
            Some(e) if e.ticket == ticket => {
                if e.pinned
                    || e.ticket >= job_start_ticket
                    || e.freq.load(Ordering::Relaxed) > max_freq
                {
                    return VictimOutcome::BecameProtected;
                }
            }
            _ => return VictimOutcome::Gone,
        }
        let Some(e) = shard.remove(&block) else {
            return VictimOutcome::Gone;
        };
        drop(shard);
        self.slot_gen[e.slot as usize].fetch_add(1, Ordering::SeqCst);
        self.resident.fetch_sub(1, Ordering::Relaxed);
        self.evictions.fetch_add(1, Ordering::Relaxed);
        if to_ghost {
            if st.ghost_set.insert(block) {
                st.ghost.push_back(block);
            }
            while st.ghost_set.len() > st.ghost_cap {
                match st.ghost.pop_front() {
                    Some(b) => {
                        st.ghost_set.remove(&b);
                    }
                    None => break,
                }
            }
        }
        VictimOutcome::Evicted(e.slot)
    }

    pub fn release(&self, slot: u32) {
        let mut st = self.state.lock();
        // Only an outstanding reservation goes back: never push a slot onto the free list twice.
        if st.reserved.remove(&slot) {
            st.free.push(slot);
        }
    }

    /// Publishes the block with an optional payload CRC32C. `still_valid` is evaluated under the shard lock.
    pub fn commit(&self, block: u64, res: Reservation, pinned: bool, still_valid: impl FnOnce() -> bool) -> bool {
        self.commit_with_crc(block, res, pinned, 0, still_valid)
    }

    /// Publishes the block along with its [`slot_checksum`] for persistent index verification.
    pub fn commit_with_crc(
        &self,
        block: u64,
        res: Reservation,
        pinned: bool,
        content_crc: u32,
        still_valid: impl FnOnce() -> bool,
    ) -> bool {
        let mut st = self.state.lock();
        if !st.reserved.remove(&res.slot) {
            // Not an outstanding reservation of this cache: publishing it could alias a slot.
            return false;
        }
        let mut shard = self.shards[shard_of(block)].write();
        if !still_valid() || shard.contains_key(&block) {
            st.free.push(res.slot);
            return false;
        }
        let ticket = self.ticket.fetch_add(1, Ordering::Relaxed);
        let q = if res.to_main { Q_MAIN } else { Q_SMALL };
        shard.insert(
            block,
            Entry {
                slot: res.slot,
                content_crc,
                verified: AtomicBool::new(true),
                ticket,
                queue: AtomicU8::new(q),
                freq: AtomicU8::new(0),
                pinned,
                pin_credit: AtomicU8::new(if pinned { PIN_CREDIT } else { 0 }),
            },
        );
        if res.to_main {
            st.main.push_back((block, ticket));
            st.main_count += 1;
        } else {
            st.small.push_back((block, ticket));
            st.small_count += 1;
        }
        self.resident.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Serializes all resident entries in FIFO order (`small` then `main`) into a 4 KiB-aligned
    /// `AlignedBuffer` suitable for zero-copy direct unbuffered SSD persistence.
    ///
    /// Returns `(aligned_bytes, crc32c, entry_count)`.
    pub fn serialize_index_aligned(&self, generation: u64) -> (AlignedBuffer, u32, usize) {
        let st = self.state.lock();
        let max_entries = st.small_count.saturating_add(st.main_count).min(self.total_slots);
        let max_len = (INDEX_HEADER_BYTES as usize + max_entries * INDEX_ENTRY_BYTES as usize)
            .div_ceil(4096)
            * 4096;
        let mut raw = AlignedBuffer::new(max_len);

        let mut count = 0usize;
        let mut small_written = 0usize;
        let mut main_written = 0usize;
        let mut pos = INDEX_HEADER_BYTES as usize;

        let mut emit = |q: &VecDeque<(u64, u64)>, q_id: u8, counter: &mut usize| {
            for &(b, t) in q {
                if count >= max_entries {
                    break;
                }
                let g = self.shards[shard_of(b)].read();
                let Some(e) = g.get(&b) else { continue };
                if e.ticket != t || e.queue.load(Ordering::Relaxed) != q_id {
                    continue;
                }
                let freq = e.freq.load(Ordering::Relaxed).min(FREQ_CAP) as u32;
                let pin_cr = e.pin_credit.load(Ordering::Relaxed).min(PIN_CREDIT) as u32;
                let meta: u32 = (q_id as u32 & 1)
                    | ((e.pinned as u32) << 1)
                    | ((freq & 0x3) << 2)
                    | ((pin_cr & 0x3) << 4);
                raw[pos..pos + 8].copy_from_slice(&b.to_le_bytes());
                raw[pos + 8..pos + 12].copy_from_slice(&e.slot.to_le_bytes());
                raw[pos + 12..pos + 16].copy_from_slice(&e.content_crc.to_le_bytes());
                raw[pos + 16..pos + 20].copy_from_slice(&meta.to_le_bytes());
                pos += INDEX_ENTRY_BYTES as usize;
                count += 1;
                *counter += 1;
            }
        };

        emit(&st.small, Q_SMALL, &mut small_written);
        emit(&st.main, Q_MAIN, &mut main_written);
        drop(st);

        // Fill 64-byte header (CRC at bytes 60..64 covers header[0..60] + all entry payloads).
        raw[0..8].copy_from_slice(INDEX_MAGIC);
        raw[8..12].copy_from_slice(&INDEX_FORMAT_VER.to_le_bytes());
        raw[12..16].copy_from_slice(&(self.total_slots as u32).to_le_bytes());
        raw[16..24].copy_from_slice(&generation.to_le_bytes());
        raw[24..32].copy_from_slice(&(count as u64).to_le_bytes());
        raw[32..40].copy_from_slice(&(small_written as u64).to_le_bytes());
        raw[40..48].copy_from_slice(&(main_written as u64).to_le_bytes());

        let mut crc = crc32c::crc32c(&raw[0..60]);
        crc = crc32c::crc32c_append(crc, &raw[INDEX_HEADER_BYTES as usize..pos]);
        raw[60..64].copy_from_slice(&crc.to_le_bytes());

        let aligned_len = pos.div_ceil(4096) * 4096;
        if aligned_len < raw.len() {
            let mut trimmed = AlignedBuffer::new(aligned_len);
            trimmed[..pos].copy_from_slice(&raw[..pos]);
            return (trimmed, crc, count);
        }
        (raw, crc, count)
    }

    /// Serializes all resident entries in FIFO order (`small` then `main`) into a 4 KiB-aligned
    /// `Vec<u8>` buffer.
    ///
    /// Returns `(aligned_bytes, crc32c, entry_count)`.
    pub fn serialize_index(&self, generation: u64) -> (Vec<u8>, u32, usize) {
        let (buf, crc, count) = self.serialize_index_aligned(generation);
        (buf.to_vec(), crc, count)
    }

    /// Reconstructs an `S3FifoCache` from a previously serialized index buffer.
    /// Returns `None` if magic, version, generation, slot bounds, CRC32C, or uniqueness fail.
    pub fn restore_from_index(
        total_slots: usize,
        probation_pct: u8,
        raw: &[u8],
        expected_gen: u64,
        expected_crc: u32,
    ) -> Option<Self> {
        if raw.len() < INDEX_HEADER_BYTES as usize || &raw[0..8] != INDEX_MAGIC {
            return None;
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().ok()?);
        let saved_slots = u32::from_le_bytes(raw[12..16].try_into().ok()?) as usize;
        let gen = u64::from_le_bytes(raw[16..24].try_into().ok()?);
        let count = u64::from_le_bytes(raw[24..32].try_into().ok()?) as usize;
        let saved_crc = u32::from_le_bytes(raw[60..64].try_into().ok()?);

        if ver != INDEX_FORMAT_VER
            || saved_slots != total_slots
            || gen != expected_gen
            || saved_crc != expected_crc
            || count > total_slots
        {
            return None;
        }
        let payload_end = INDEX_HEADER_BYTES as usize + count.checked_mul(INDEX_ENTRY_BYTES as usize)?;
        if payload_end > raw.len() {
            return None;
        }
        let mut calc = crc32c::crc32c(&raw[0..60]);
        calc = crc32c::crc32c_append(calc, &raw[INDEX_HEADER_BYTES as usize..payload_end]);
        if calc != expected_crc {
            return None;
        }

        let small_target = small_target_for(total_slots, probation_pct);
        let per_shard_cap = (count / SHARDS).saturating_add(4);
        let mut shard_maps: Vec<BlockMap<Entry>> = (0..SHARDS)
            .map(|_| HashMap::with_capacity_and_hasher(per_shard_cap, BlockBuildHasher))
            .collect();
        let mut used_slots = vec![false; total_slots];
        let mut small = VecDeque::new();
        let mut main = VecDeque::new();
        let mut small_count = 0usize;
        let mut main_count = 0usize;
        let mut next_ticket = 1u64;

        let mut off = INDEX_HEADER_BYTES as usize;
        for _ in 0..count {
            let block = u64::from_le_bytes(raw[off..off + 8].try_into().ok()?);
            let slot = u32::from_le_bytes(raw[off + 8..off + 12].try_into().ok()?);
            let content_crc = u32::from_le_bytes(raw[off + 12..off + 16].try_into().ok()?);
            let meta = u32::from_le_bytes(raw[off + 16..off + 20].try_into().ok()?);
            off += INDEX_ENTRY_BYTES as usize;

            if (slot as usize) >= total_slots || used_slots[slot as usize] {
                return None;
            }
            used_slots[slot as usize] = true;

            let q_id = (meta & 1) as u8;
            let pinned = ((meta >> 1) & 1) != 0;
            let freq = ((meta >> 2) & 0x3) as u8;
            let pin_credit = ((meta >> 4) & 0x3) as u8;
            let ticket = next_ticket;
            next_ticket += 1;

            let shard = &mut shard_maps[shard_of(block)];
            if shard.contains_key(&block) {
                return None;
            }
            shard.insert(
                block,
                Entry {
                    slot,
                    content_crc,
                    verified: AtomicBool::new(false),
                    ticket,
                    queue: AtomicU8::new(q_id),
                    freq: AtomicU8::new(freq),
                    pinned,
                    pin_credit: AtomicU8::new(pin_credit),
                },
            );
            if q_id == Q_MAIN {
                main.push_back((block, ticket));
                main_count += 1;
            } else {
                small.push_back((block, ticket));
                small_count += 1;
            }
        }

        let mut free = Vec::with_capacity(total_slots - count);
        for slot in (0..total_slots as u32).rev() {
            if !used_slots[slot as usize] {
                free.push(slot);
            }
        }

        Some(S3FifoCache {
            shards: shard_maps.into_iter().map(RwLock::new).collect(),
            state: Mutex::new(EvictState {
                small,
                main,
                small_count,
                main_count,
                ghost: VecDeque::new(),
                ghost_set: HashSet::with_hasher(BlockBuildHasher),
                free,
                reserved: HashSet::new(),
                small_target,
                ghost_cap: total_slots.saturating_sub(small_target).max(1),
            }),
            slot_gen: (0..total_slots).map(|_| AtomicU32::new(0)).collect(),
            ticket: AtomicU64::new(next_ticket),
            total_slots,
            resident: AtomicUsize::new(count),
            evictions: AtomicU64::new(0),
        })
    }

    /// Removes a block from the index (write-through invalidation, flush, reset).
    pub fn invalidate(&self, block: u64) -> bool {
        let removed = self.shards[shard_of(block)].write().remove(&block);
        match removed {
            Some(e) => {
                self.slot_gen[e.slot as usize].fetch_add(1, Ordering::SeqCst);
                let mut st = self.state.lock();
                if e.queue.load(Ordering::Relaxed) == Q_MAIN {
                    st.main_count -= 1;
                } else {
                    st.small_count -= 1;
                }
                st.free.push(e.slot);
                self.resident.fetch_sub(1, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// Invalidates all resident blocks in `[start_block, end_block_inclusive]`, calling
    /// `on_invalidated(block)` for each removed block. Efficient even for multi-terabyte UNMAPs
    /// by scanning resident shards when the block span is larger than a direct walk.
    pub fn invalidate_range(
        &self,
        start_block: u64,
        end_block_inclusive: u64,
        mut on_invalidated: impl FnMut(u64),
    ) -> usize {
        if start_block > end_block_inclusive || self.resident.load(Ordering::Relaxed) == 0 {
            return 0;
        }
        // `end - start` cannot underflow here; `+ 1` overflows for the full range.
        let span = (end_block_inclusive - start_block).saturating_add(1);
        let mut count = 0usize;
        if span <= 4096 {
            for b in start_block..=end_block_inclusive {
                if self.invalidate(b) {
                    on_invalidated(b);
                    count += 1;
                }
            }
        } else {
            let mut to_remove = Vec::new();
            for shard in &self.shards {
                let g = shard.read();
                for &b in g.keys() {
                    if b >= start_block && b <= end_block_inclusive {
                        to_remove.push(b);
                    }
                }
            }
            for b in to_remove {
                if self.invalidate(b) {
                    on_invalidated(b);
                    count += 1;
                }
            }
        }
        count
    }

    /// Counts resident blocks matching `pred`.
    pub fn count_where(&self, pred: impl Fn(u64) -> bool) -> usize {
        self.shards.iter().map(|s| s.read().keys().filter(|&&b| pred(b)).count()).sum()
    }

    /// Invalidates every resident block matching `pred` and returns how many were dropped.
    pub fn invalidate_where(&self, pred: impl Fn(u64) -> bool) -> usize {
        let doomed: Vec<u64> = self
            .shards
            .iter()
            .flat_map(|s| s.read().keys().copied().filter(|&b| pred(b)).collect::<Vec<_>>())
            .collect();
        doomed.into_iter().filter(|&b| self.invalidate(b)).count()
    }

    /// Drops everything (cold cache).
    pub fn clear(&self) {
        let mut st = self.state.lock();
        for s in &self.shards {
            s.write().clear();
        }
        for g in &self.slot_gen {
            g.fetch_add(1, Ordering::SeqCst);
        }
        st.small.clear();
        st.main.clear();
        st.small_count = 0;
        st.main_count = 0;
        st.ghost.clear();
        st.ghost_set.clear();
        let st = &mut *st;
        st.free = (0..self.total_slots as u32).rev().filter(|s| !st.reserved.contains(s)).collect();
        self.resident.store(0, Ordering::Relaxed);
    }

    fn remove_victim(&self, st: &mut EvictState, block: u64, ticket: u64, to_ghost: bool) -> Option<u32> {
        let mut shard = self.shards[shard_of(block)].write();
        // Re-verify ticket under the write lock because a concurrent `invalidate()` (and even
        // a subsequent re-insert of the same block) could have raced after `evict_one`'s read lock.
        match shard.get(&block) {
            Some(e) if e.ticket == ticket => {}
            _ => return None,
        }
        let e = shard.remove(&block)?;
        drop(shard);
        self.slot_gen[e.slot as usize].fetch_add(1, Ordering::SeqCst);
        self.resident.fetch_sub(1, Ordering::Relaxed);
        self.evictions.fetch_add(1, Ordering::Relaxed);
        if to_ghost {
            if st.ghost_set.insert(block) {
                st.ghost.push_back(block);
            }
            while st.ghost_set.len() > st.ghost_cap {
                match st.ghost.pop_front() {
                    Some(b) => {
                        st.ghost_set.remove(&b);
                    }
                    None => break,
                }
            }
        }
        Some(e.slot)
    }

    fn evict_one(&self, st: &mut EvictState) -> Option<u32> {
        let mut guard = 0usize;
        loop {
            guard += 1;
            if guard > self.total_slots * 16 + 128 {
                return None;
            }
            let from_small = (st.small_count > st.small_target || st.main_count == 0) && !st.small.is_empty();
            if from_small {
                let (b, t) = st.small.pop_front().unwrap();
                let (valid, promote) = {
                    let g = self.shards[shard_of(b)].read();
                    match g.get(&b) {
                        Some(e) if e.ticket == t && e.queue.load(Ordering::Relaxed) == Q_SMALL => {
                            let promote = e.freq.load(Ordering::Relaxed) > 0 || e.pinned;
                            if promote {
                                e.queue.store(Q_MAIN, Ordering::Relaxed);
                                e.freq.store(0, Ordering::Relaxed);
                            }
                            (true, promote)
                        }
                        _ => (false, false),
                    }
                };
                if !valid {
                    continue;
                }
                if promote {
                    st.small_count -= 1;
                    st.main.push_back((b, t));
                    st.main_count += 1;
                    continue;
                }
                if let Some(slot) = self.remove_victim(st, b, t, true) {
                    st.small_count -= 1;
                    return Some(slot);
                }
                // Concurrent `invalidate` already removed `b` and will decrement `small_count` once it acquires `st`.
                continue;
            } else {
                let Some((b, t)) = st.main.pop_front() else { return None };
                enum Act {
                    Skip,
                    Keep,
                    Evict,
                }
                let act = {
                    let g = self.shards[shard_of(b)].read();
                    match g.get(&b) {
                        Some(e) if e.ticket == t && e.queue.load(Ordering::Relaxed) == Q_MAIN => {
                            if e.pinned && e.pin_credit.load(Ordering::Relaxed) > 0 {
                                e.pin_credit.fetch_sub(1, Ordering::Relaxed);
                                Act::Keep
                            } else if e.freq.load(Ordering::Relaxed) > 0 {
                                e.freq.fetch_sub(1, Ordering::Relaxed);
                                Act::Keep
                            } else {
                                Act::Evict
                            }
                        }
                        _ => Act::Skip,
                    }
                };
                match act {
                    Act::Skip => continue,
                    Act::Keep => st.main.push_back((b, t)),
                    Act::Evict => {
                        if let Some(slot) = self.remove_victim(st, b, t, false) {
                            st.main_count -= 1;
                            return Some(slot);
                        }
                        // Concurrent `invalidate` removed `b`; retry eviction.
                        continue;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Block of 512-byte sectors that each end with their own little-endian CRC32C.
    fn self_checksummed_block(lba0: u64, fill: u8) -> Vec<u8> {
        let mut v = Vec::with_capacity(65536);
        for i in 0..128u64 {
            let mut s = [fill ^ i as u8; 512];
            s[0..8].copy_from_slice(&(lba0 + i).to_le_bytes());
            let crc = crc32c::crc32c(&s[0..508]);
            s[508..512].copy_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&s);
        }
        v
    }

    #[test]
    fn slot_checksum_tells_self_checksummed_blocks_apart() {
        let a = self_checksummed_block(384, 0x2a);
        let b = self_checksummed_block(9472, 0xdf);
        // The linear CRC cannot: this is why the index does not store a CRC32C.
        assert_eq!(crc32c::crc32c(&a), crc32c::crc32c(&b));
        assert_ne!(slot_checksum(3, &a), slot_checksum(3, &b));
        assert_ne!(slot_checksum(3, &a), slot_checksum(74, &a));
        assert_eq!(slot_checksum(3, &a), slot_checksum(3, &a.clone()));
        // Odd lengths use the tail path.
        assert_ne!(slot_checksum(0, &a[..1000]), slot_checksum(0, &a[..1001]));
    }

    fn insert(c: &S3FifoCache, b: u64, hint: u8, pinned: bool) -> bool {
        match c.reserve(b, hint, pinned) {
            Some(r) => c.commit(b, r, pinned, || true),
            None => false,
        }
    }

    #[test]
    fn capacity_is_respected() {
        let c = S3FifoCache::new(10, 10);
        for b in 0..100 {
            assert!(insert(&c, b, 0, false));
            assert!(c.resident_blocks() <= 10);
        }
        assert_eq!(c.resident_blocks(), 10);
    }

    #[test]
    fn reserve_no_evict_stops_when_full_without_evictions() {
        let c = S3FifoCache::new(6, 20);
        assert_eq!(c.free_slots(), 6);
        for b in 0..6 {
            let r = c.reserve_no_evict(b, 2, false).expect("free slot should exist");
            assert!(c.commit(b, r, false, || true));
        }
        assert_eq!(c.free_slots(), 0);
        assert_eq!(c.resident_blocks(), 6);
        assert!(c.reserve_no_evict(99, 3, true).is_none());
        assert_eq!(c.evictions.load(Ordering::Relaxed), 0);
        for b in 0..6 {
            assert!(c.contains(b), "existing cached block {b} must not be evicted");
        }
    }

    #[test]
    fn reserve_for_prewarm_respects_priority_hierarchy_and_never_self_evicts() {
        let c = S3FifoCache::new(6, 50);
        // Fill all 6 slots with distinct priority levels:
        // 1 = pinned (protected)
        // 2 = hot main (freq == 2, protected)
        // 3 = mildly warm main (freq == 1, evictable ONLY by high-priority prewarm)
        // 4 = idle main (freq == 0, cold evictable)
        // 5 = cold probation small (freq == 0, evicted FIRST)
        // 6 = cold probation small (freq == 0, evicted SECOND)
        assert!(insert(&c, 1, 2, true));
        assert!(insert(&c, 2, 2, false));
        c.lookup_hit(2);
        c.lookup_hit(2);
        assert!(insert(&c, 3, 2, false));
        c.lookup_hit(3);
        assert!(insert(&c, 4, 2, false));
        assert!(insert(&c, 5, 0, false));
        assert!(insert(&c, 6, 0, false));

        let job_ticket = c.current_ticket();
        let budget = c.prewarm_slot_budget(job_ticket);
        assert_eq!(budget, PrewarmSlotBudget { free: 0, cold: 3, warm: 1 });

        let mut cursor = PrewarmEvictCursor::default();
        // First 2 evictions must take cold probation (5 and 6)
        let (r1, ev1) = c.reserve_for_prewarm(100, 2, false, job_ticket, false, &mut cursor).unwrap();
        assert!(ev1);
        assert!(c.commit(100, r1, false, || true));
        assert!(!c.contains(5));

        let (r2, ev2) = c.reserve_for_prewarm(101, 2, false, job_ticket, false, &mut cursor).unwrap();
        assert!(ev2);
        assert!(c.commit(101, r2, false, || true));
        assert!(!c.contains(6));

        // 3rd eviction must take idle main (4)
        let (r3, ev3) = c.reserve_for_prewarm(102, 2, false, job_ticket, false, &mut cursor).unwrap();
        assert!(ev3);
        assert!(c.commit(102, r3, false, || true));
        assert!(!c.contains(4));

        // Standard-priority pre-warm (allow_warm_evict = false) must NOT evict warm block 3, hot block 2, pinned 1, or current job (100..=102)
        assert!(c.reserve_for_prewarm(103, 2, false, job_ticket, false, &mut cursor).is_none());
        assert!(c.contains(3));

        // High-priority pre-warm (allow_warm_evict = true) CAN evict mildly warm block 3
        let (r4, ev4) = c.reserve_for_prewarm(104, 2, false, job_ticket, true, &mut cursor).unwrap();
        assert!(ev4);
        assert!(c.commit(104, r4, false, || true));
        assert!(!c.contains(3));

        // Now ONLY pinned (1), hot freq>=2 (2), and current-job blocks (100, 101, 102, 104) remain -> MUST return None!
        assert!(c.reserve_for_prewarm(105, 2, true, job_ticket, true, &mut cursor).is_none());
        for kept in [1, 2, 100, 101, 102, 104] {
            assert!(c.contains(kept), "protected/current-job block {kept} must stay resident");
        }
    }

    #[test]
    fn hot_set_survives_one_hit_scan() {
        let c = S3FifoCache::new(100, 10);
        // hot set enters main directly (freq hint >= 2) and keeps being hit
        for b in 0..50 {
            insert(&c, b, 2, false);
        }
        for _ in 0..3 {
            for b in 0..50 {
                assert!(c.lookup_hit(b).is_some());
            }
        }
        // scan of 10x cache size, each block seen once
        for b in 1000..2000 {
            insert(&c, b, 0, false);
        }
        let survivors = (0..50).filter(|b| c.contains(*b)).count();
        assert_eq!(survivors, 50, "scan must not evict the hot set");
    }

    #[test]
    fn pinned_blocks_resist_but_not_forever() {
        let c = S3FifoCache::new(20, 10);
        insert(&c, 1, 0, true);
        for b in 100..110 {
            insert(&c, b, 0, false);
        }
        assert!(c.contains(1));
        for b in 200..2000 {
            insert(&c, b, 0, false);
        }
        assert!(c.resident_blocks() <= 20);
    }

    #[test]
    fn ghost_hit_goes_to_main() {
        let c = S3FifoCache::new(10, 10);
        insert(&c, 1, 0, false); // small
        for b in 10..22 {
            insert(&c, b, 0, false); // push block 1 out of small into ghost without overflowing ghost_cap (9)
        }
        assert!(!c.contains(1));
        let r = c.reserve(1, 0, false).unwrap();
        assert!(r.to_main, "ghost hit should be admitted to main");
        c.release(r.slot);
    }

    #[test]
    fn invalidate_frees_slot_and_bumps_generation() {
        let c = S3FifoCache::new(4, 25);
        insert(&c, 5, 0, false);
        let (slot, gen) = c.lookup_hit(5).unwrap();
        assert!(c.gen_matches(slot, gen));
        assert!(c.invalidate(5));
        assert!(!c.gen_matches(slot, gen));
        assert!(!c.contains(5));
        assert!(!c.invalidate(5));
        assert_eq!(c.resident_blocks(), 0);
    }

    #[test]
    fn stale_version_commit_is_rejected() {
        let c = S3FifoCache::new(4, 25);
        let r = c.reserve(9, 0, false).unwrap();
        assert!(!c.commit(9, r, false, || false));
        assert!(!c.contains(9));
        assert_eq!(c.resident_blocks(), 0);
        // slot returned to the free list
        for b in 0..4 {
            assert!(insert(&c, b, 0, false));
        }
        assert_eq!(c.resident_blocks(), 4);
    }

    #[test]
    fn clear_resets() {
        let c = S3FifoCache::new(8, 10);
        for b in 0..8 {
            insert(&c, b, 0, false);
        }
        c.clear();
        assert_eq!(c.resident_blocks(), 0);
        for b in 0..8 {
            assert!(insert(&c, b + 100, 0, false));
        }
    }

    #[test]
    fn clear_keeps_outstanding_reservation_slots_out_of_free_list() {
        let c = S3FifoCache::new(4, 10);
        let r = c.reserve_no_evict(1, 0, false).unwrap();
        let held = r.slot;
        c.clear();
        assert!(c.commit(1, r, false, || true));
        let mut slots = vec![held];
        while let Some(r2) = c.reserve_no_evict(slots.len() as u64 + 10, 0, false) {
            assert_ne!(r2.slot, held, "slot of the outstanding reservation handed out twice");
            slots.push(r2.slot);
            c.release(r2.slot);
            break;
        }
        assert_eq!(c.free_slots(), 3);
        // A release of a slot that is not reserved must not duplicate it.
        c.release(held);
        assert_eq!(c.free_slots(), 3);
    }

    #[test]
    fn invalidate_range_full_span_does_not_wrap() {
        let c = S3FifoCache::new(8, 10);
        insert(&c, 5, 0, false);
        assert_eq!(c.invalidate_range(0, u64::MAX, |_| {}), 1);
    }

    #[test]
    fn concurrent_evict_and_invalidate_never_panics() {
        use std::sync::Arc;
        let c = Arc::new(S3FifoCache::new(32, 20));
        let mut handles = Vec::new();
        for t in 0..4u64 {
            let c2 = c.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..2000u64 {
                    let b = (t * 17 + i) % 96;
                    if i % 3 == 0 {
                        c2.invalidate(b);
                    } else if let Some(r) = c2.reserve(b, (i % 3) as u8, false) {
                        c2.commit(b, r, false, || true);
                    }
                    let _ = c2.lookup_hit(b);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(c.resident_blocks() <= 32);
    }

    #[test]
    fn index_serialize_restore_and_corruption_rejected() {
        let c = S3FifoCache::new(32, 25);
        // Populate mix of small, main, pinned, and hot entries
        for b in 0..8u64 {
            let r = c.reserve(b, 0, false).unwrap();
            assert!(c.commit_with_crc(b, r, false, (b as u32) * 17 + 1, || true));
        }
        for b in 10..20u64 {
            let pinned = b % 2 == 0;
            let r = c.reserve(b, 2, pinned).unwrap();
            assert!(c.commit_with_crc(b, r, pinned, (b as u32) * 31 + 3, || true));
            if b == 11 {
                c.lookup_hit(b);
                c.lookup_hit(b);
            }
        }
        let orig_slots: Vec<(u64, u32)> = (0..8)
            .chain(10..20)
            .map(|b| (b, c.lookup_hit(b).unwrap().0))
            .collect();

        let (mut bytes, crc, count) = c.serialize_index(7);
        assert_eq!(count, 18);
        assert_eq!(bytes.len() % 4096, 0);

        let restored = S3FifoCache::restore_from_index(32, 25, &bytes, 7, crc).expect("restore ok");
        assert_eq!(restored.resident_blocks(), 18);
        assert_eq!(restored.free_slots(), 14);
        for (b, slot) in orig_slots {
            let (rslot, _) = restored.lookup_hit(b).expect("block present after restore");
            assert_eq!(rslot, slot);
        }
        assert!(restored.is_pinned(10));
        assert!(!restored.is_pinned(11));

        // Wrong generation or wrong CRC or corrupted byte must be rejected
        assert!(S3FifoCache::restore_from_index(32, 25, &bytes, 8, crc).is_none());
        assert!(S3FifoCache::restore_from_index(32, 25, &bytes, 7, crc ^ 1).is_none());
        bytes[INDEX_HEADER_BYTES as usize + 5] ^= 0xFF;
        assert!(S3FifoCache::restore_from_index(32, 25, &bytes, 7, crc).is_none());
    }
}

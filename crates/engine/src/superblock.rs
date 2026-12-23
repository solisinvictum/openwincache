//! Alternating A/B superblocks (generation + CRC32C) and cache layout.

use crate::aligned::{with_tls_aligned_buf, AlignedBuffer};
use crate::traits::CacheStore;
use parking_lot::Mutex;
use std::io;
use std::sync::Arc;

pub const SB_SIZE: usize = 4096;
pub const SB_MAGIC: &[u8; 8] = b"OWC1SB\0\0";
/// Marks a cache file that was created (or wiped) but not yet formatted. It never decodes as a
/// superblock, so the engine formats such a file, while the open guard still recognises it as ours.
pub const SB_BLANK_MAGIC: &[u8; 8] = b"OWC1NEW\0";

/// The two superblock slots of a freshly created or wiped cache file: slot A carries the blank
/// marker, slot B is zero.
pub fn blank_header() -> AlignedBuffer {
    let mut b = AlignedBuffer::new(2 * SB_SIZE);
    b[..8].copy_from_slice(SB_BLANK_MAGIC);
    b
}
pub const SB_VERSION_V1: u32 = 1;
pub const SB_VERSION: u32 = 2;
pub const FLAG_CLEAN_SHUTDOWN: u32 = 1;
pub const FLAG_WRITE_BACK: u32 = 2;

/// Read-cache index flags stored in `Superblock::index_flags`.
pub const IDX_FLAG_VALID: u64 = 1;
/// Set when no HDD writes have occurred since the active read-cache index was persisted. Releases that
/// predate [`RegionMap`] rely on it to reload after a crash, so it is still maintained for downgrades.
pub const IDX_FLAG_CRASH_SAFE: u64 = 2;
/// Sentinel for `index_active_slot` when no persisted read-cache index is present.
pub const IDX_SLOT_NONE: u64 = u64::MAX;

/// Size in bytes of each serialized read-cache index entry (`block: u64`, `slot: u32`, `crc: u32`, `meta: u32`).
pub const INDEX_ENTRY_BYTES: u64 = 20;
/// Size in bytes of the read-cache index header.
pub const INDEX_HEADER_BYTES: u64 = 64;

// The region map lives in the otherwise unused tail of the superblock, so it needs no layout change and
// is always written atomically with the index it belongs to. Older releases ignore it and write zeroes
// there, which decodes as "no map".
const REGION_MAGIC: &[u8; 8] = b"OWCRGN1\0";
const REGION_HDR_OFF: usize = 256;
const REGION_BITS_OFF: usize = REGION_HDR_OFF + 32;
const REGION_MAX_WORDS: usize = (SB_SIZE - 4 - REGION_BITS_OFF) / 8;
/// Maximum number of HDD regions the superblock can track.
pub const REGION_MAP_MAX_BITS: u64 = REGION_MAX_WORDS as u64 * 64;

/// HDD regions modified since the active read-cache index was persisted. After a crash, cached blocks
/// inside these regions are unsafe; all others still match the HDD.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionMap {
    /// Generation of the read-cache index this map belongs to.
    pub index_generation: u64,
    pub region_bytes: u64,
    /// One bit per region, least significant bit first.
    pub bits: Vec<u64>,
}

impl RegionMap {
    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|&w| w == 0)
    }

    /// Returns `true` if the region containing byte `offset` was modified (or is not covered).
    pub fn contains(&self, offset: u64) -> bool {
        let r = offset / self.region_bytes;
        self.bits.get((r / 64) as usize).map_or(true, |w| w & (1 << (r % 64)) != 0)
    }

    /// Returns `true` if this map describes index `generation` with the same geometry as `expected`.
    pub fn matches(&self, expected: &RegionMap) -> bool {
        self.index_generation == expected.index_generation
            && self.region_bytes == expected.region_bytes
            && self.bits.len() == expected.bits.len()
    }

    fn encode_into(&self, b: &mut [u8; SB_SIZE]) {
        debug_assert!(self.bits.len() <= REGION_MAX_WORDS);
        let h = REGION_HDR_OFF;
        b[h..h + 8].copy_from_slice(REGION_MAGIC);
        b[h + 8..h + 16].copy_from_slice(&self.index_generation.to_le_bytes());
        b[h + 16..h + 24].copy_from_slice(&self.region_bytes.to_le_bytes());
        b[h + 24..h + 32].copy_from_slice(&(self.bits.len() as u64).to_le_bytes());
        for (i, w) in self.bits.iter().enumerate() {
            let o = REGION_BITS_OFF + i * 8;
            b[o..o + 8].copy_from_slice(&w.to_le_bytes());
        }
    }

    fn decode(b: &[u8]) -> Option<RegionMap> {
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let words = u64_at(REGION_HDR_OFF + 24);
        let region_bytes = u64_at(REGION_HDR_OFF + 16);
        if &b[REGION_HDR_OFF..REGION_HDR_OFF + 8] != REGION_MAGIC
            || words > REGION_MAX_WORDS as u64
            || region_bytes == 0
        {
            return None;
        }
        Some(RegionMap {
            index_generation: u64_at(REGION_HDR_OFF + 8),
            region_bytes,
            bits: (0..words as usize).map(|i| u64_at(REGION_BITS_OFF + i * 8)).collect(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub version: u32,
    pub generation: u64,
    pub block_size: u32,
    pub total_read_slots: u64,
    pub sketch_offset: u64,
    pub sketch_size: u64,
    /// Offset of the alternating A/B read-cache index region (`0` on legacy v1 superblocks).
    pub index_offset: u64,
    /// Total byte size of the A/B read-cache index region (`2 * index_half_size()`).
    pub index_size: u64,
    pub journal_offset: u64,
    pub journal_size: u64,
    pub read_pool_offset: u64,
    pub read_pool_size: u64,
    /// Highest journal sequence number known to be durably applied to the HDD.
    pub flushed_seq: u64,
    /// Logical (monotonic) journal offset of the first record with seq > flushed_seq.
    pub journal_head: u64,
    pub store_capacity: u64,
    pub flags: u32,
    /// Stable 64-bit fingerprint of the backing HDD identity (0 = legacy/unspecified).
    pub hdd_fingerprint: u64,
    /// Capacity of the backing HDD in bytes (0 = legacy/unspecified).
    pub hdd_capacity: u64,
    /// Active half of the A/B read-cache index (`0`, `1`, or `IDX_SLOT_NONE`).
    pub index_active_slot: u64,
    /// Monotonic generation of the active read-cache index (must match index header).
    pub index_generation: u64,
    /// CRC32C of the serialized active read-cache index bytes.
    pub index_crc: u64,
    /// Number of resident slot entries stored in the active read-cache index.
    pub index_entries: u64,
    /// Sampled metadata hash of the backing HDD at the time the index was persisted.
    pub hdd_state_hash: u64,
    /// Optional OS-level volume state token (e.g. NTFS USN journal hash) captured on clean stop.
    pub external_state_token: u64,
    /// Bitmask of `IDX_FLAG_*`.
    pub index_flags: u64,
    /// HDD regions modified since the active index was persisted (`None` without an index, or when the
    /// superblock was written by a release that did not track regions).
    pub region_map: Option<RegionMap>,
    /// Calibrated per-run HDD positioning cost of the drain model in µs (0 = not calibrated).
    /// Stored in previously zero padding (offset 200), so older v2 superblocks read as 0.
    pub drain_seek_us: u64,
    /// Calibrated sequential HDD write bandwidth of the drain model in B/s (0 = not calibrated).
    pub drain_seq_bps: u64,
    /// Learned per-run HDD cost per seek-distance class in µs (0 = not learned). Stored as u32 at
    /// offset 216..256, in front of the region map.
    pub drain_gap_costs: [u64; crate::flusher::DRAIN_GAP_BUCKETS],
}

/// Byte offset of `drain_gap_costs` (zero padding in superblocks written before it existed).
/// Directly behind the last scalar field (`encode` checks that the scalar fields end here).
/// The table has no own length: changing `DRAIN_GAP_BUCKETS` or the class boundaries
/// (`flusher::gap_bucket`) needs a new superblock version or a new offset.
const DRAIN_GAP_COSTS_OFFSET: usize = 216;
const _: () = assert!(DRAIN_GAP_COSTS_OFFSET + 4 * crate::flusher::DRAIN_GAP_BUCKETS <= REGION_HDR_OFF);

fn align_up(v: u64, a: u64) -> u64 {
    v.div_ceil(a) * a
}

impl Superblock {
    /// Byte size of one half (A or B) of the alternating read-cache index region.
    pub fn index_half_size(&self) -> u64 {
        self.index_size / 2
    }

    /// Byte offset in the `CacheStore` of index half `slot` (`0` or `1`).
    pub fn index_slot_offset(&self, slot: u64) -> u64 {
        self.index_offset + (slot & 1) * self.index_half_size()
    }

    /// Forgets the persisted read-cache index (the next start is cold unless a new one is written).
    pub fn clear_index(&mut self) {
        self.index_flags = 0;
        self.index_active_slot = IDX_SLOT_NONE;
        self.index_entries = 0;
        self.index_crc = 0;
        self.region_map = None;
    }

    pub fn clear_crash_safe_flag(&mut self) {
        self.index_flags &= !IDX_FLAG_CRASH_SAFE;
    }

    /// Computes a fresh v2 layout including an A/B read-cache index region.
    /// Returns `None` if the store is too small.
    pub fn layout(capacity: u64, block_size: u32, journal_pct: u8, sketch_size: u64) -> Option<Superblock> {
        let bs = block_size as u64;
        let sketch_offset = 2 * SB_SIZE as u64;
        let sketch_size = align_up(sketch_size, 4096);
        let index_offset = align_up(sketch_offset + sketch_size, 4096);
        let journal_size = (capacity * journal_pct as u64 / 100) / 4096 * 4096;

        // Upper bound on possible read slots to size each half of the A/B read-cache index.
        let approx_pool = capacity.saturating_sub(index_offset.saturating_add(journal_size));
        let est_slots = approx_pool / bs;
        let half_index = align_up(INDEX_HEADER_BYTES + est_slots * INDEX_ENTRY_BYTES, 4096);
        let index_size = half_index.checked_mul(2)?;

        let journal_offset = align_up(index_offset.checked_add(index_size)?, 4096);
        let read_pool_offset = align_up(journal_offset.checked_add(journal_size)?, 4096);
        if read_pool_offset + bs * 4 > capacity {
            return None;
        }
        let slots = (capacity - read_pool_offset) / bs;
        Some(Superblock {
            version: SB_VERSION,
            generation: 0,
            block_size,
            total_read_slots: slots,
            sketch_offset,
            sketch_size,
            index_offset,
            index_size,
            journal_offset,
            journal_size,
            read_pool_offset,
            read_pool_size: slots * bs,
            flushed_seq: 0,
            journal_head: 0,
            store_capacity: capacity,
            flags: 0,
            hdd_fingerprint: 0,
            hdd_capacity: 0,
            index_active_slot: IDX_SLOT_NONE,
            index_generation: 0,
            index_crc: 0,
            index_entries: 0,
            hdd_state_hash: 0,
            external_state_token: 0,
            index_flags: 0,
            region_map: None,
            drain_seek_us: 0,
            drain_seq_bps: 0,
            drain_gap_costs: [0; crate::flusher::DRAIN_GAP_BUCKETS],
        })
    }

    pub fn encode(&self) -> [u8; SB_SIZE] {
        let mut b = [0u8; SB_SIZE];
        b[0..8].copy_from_slice(SB_MAGIC);
        b[8..12].copy_from_slice(&self.version.to_le_bytes());
        b[12..16].copy_from_slice(&self.flags.to_le_bytes());
        b[16..24].copy_from_slice(&self.generation.to_le_bytes());
        b[24..28].copy_from_slice(&self.block_size.to_le_bytes());
        let fields = [
            self.total_read_slots,     // 32
            self.sketch_offset,        // 40
            self.sketch_size,          // 48
            self.journal_offset,       // 56
            self.journal_size,         // 64
            self.read_pool_offset,     // 72
            self.read_pool_size,       // 80
            self.flushed_seq,          // 88
            self.journal_head,         // 96
            self.store_capacity,       // 104
            self.hdd_fingerprint,      // 112
            self.hdd_capacity,         // 120
            // v2 extensions (128..200)
            self.index_offset,         // 128
            self.index_size,           // 136
            self.index_active_slot,    // 144
            self.index_generation,     // 152
            self.index_crc,            // 160
            self.index_entries,        // 168
            self.hdd_state_hash,       // 176
            self.external_state_token, // 184
            self.index_flags,          // 192
            // drain model calibration (zero in superblocks written before it existed)
            self.drain_seek_us,        // 200
            self.drain_seq_bps,        // 208
        ];
        const { assert!(32 + 23 * 8 == DRAIN_GAP_COSTS_OFFSET) };
        let _: &[u64; 23] = &fields; // a new scalar field must move DRAIN_GAP_COSTS_OFFSET
        for (i, f) in fields.iter().enumerate() {
            let o = 32 + i * 8;
            b[o..o + 8].copy_from_slice(&f.to_le_bytes());
        }
        for (i, c) in self.drain_gap_costs.iter().enumerate() {
            let o = DRAIN_GAP_COSTS_OFFSET + i * 4;
            b[o..o + 4].copy_from_slice(&(*c).min(u32::MAX as u64).to_le_bytes()[..4]);
        }
        if let Some(map) = &self.region_map {
            map.encode_into(&mut b);
        }
        let crc = crc32c::crc32c(&b[..SB_SIZE - 4]);
        b[SB_SIZE - 4..].copy_from_slice(&crc.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Superblock> {
        if b.len() < SB_SIZE || &b[0..8] != SB_MAGIC {
            return None;
        }
        let crc = u32::from_le_bytes(b[SB_SIZE - 4..SB_SIZE].try_into().ok()?);
        if crc32c::crc32c(&b[..SB_SIZE - 4]) != crc {
            return None;
        }
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let version = u32::from_le_bytes(b[8..12].try_into().unwrap());
        if version != SB_VERSION_V1 && version != SB_VERSION {
            return None;
        }
        let is_v2 = version >= SB_VERSION;
        let sb = Superblock {
            version,
            flags: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            generation: u64_at(16),
            block_size: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            total_read_slots: u64_at(32),
            sketch_offset: u64_at(40),
            sketch_size: u64_at(48),
            journal_offset: u64_at(56),
            journal_size: u64_at(64),
            read_pool_offset: u64_at(72),
            read_pool_size: u64_at(80),
            flushed_seq: u64_at(88),
            journal_head: u64_at(96),
            store_capacity: u64_at(104),
            hdd_fingerprint: u64_at(112),
            hdd_capacity: u64_at(120),
            index_offset: if is_v2 { u64_at(128) } else { 0 },
            index_size: if is_v2 { u64_at(136) } else { 0 },
            index_active_slot: if is_v2 { u64_at(144) } else { IDX_SLOT_NONE },
            index_generation: if is_v2 { u64_at(152) } else { 0 },
            index_crc: if is_v2 { u64_at(160) } else { 0 },
            index_entries: if is_v2 { u64_at(168) } else { 0 },
            hdd_state_hash: if is_v2 { u64_at(176) } else { 0 },
            external_state_token: if is_v2 { u64_at(184) } else { 0 },
            index_flags: if is_v2 { u64_at(192) } else { 0 },
            region_map: if is_v2 { RegionMap::decode(b) } else { None },
            drain_seek_us: if is_v2 { u64_at(200) } else { 0 },
            drain_seq_bps: if is_v2 { u64_at(208) } else { 0 },
            drain_gap_costs: std::array::from_fn(|i| {
                let o = DRAIN_GAP_COSTS_OFFSET + i * 4;
                if is_v2 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) as u64 } else { 0 }
            }),
        };
        // The CRC is unkeyed: reject values no writer of ours produces (the engine compares the
        // full geometry against the expected layout before trusting it).
        let bs = sb.block_size;
        if !(512..=1024 * 1024).contains(&bs)
            || !bs.is_power_of_two()
            || sb.generation > MAX_GENERATION
            || !(sb.index_active_slot <= 1 || sb.index_active_slot == IDX_SLOT_NONE)
        {
            return None;
        }
        Some(sb)
    }
}

/// Generations above this are rejected on load, so `write` can never wrap the counter
/// (2^62 writes are unreachable; a crafted u64::MAX copy would otherwise win forever).
const MAX_GENERATION: u64 = 1 << 62;

pub struct SuperblockManager {
    store: Arc<dyn CacheStore>,
    state: Mutex<(u64, u8)>, // (generation, slot of the newest valid superblock)
}

impl SuperblockManager {
    pub fn new(store: Arc<dyn CacheStore>) -> Self {
        SuperblockManager { store, state: Mutex::new((0, 1)) }
    }

    /// Reads A and B, returns the valid one with the highest generation.
    pub fn load(&self) -> io::Result<Option<Superblock>> {
        let mut best: Option<(Superblock, u8)> = None;
        for slot in 0..2u8 {
            let mut buf = vec![0u8; SB_SIZE];
            self.store.read_at(slot as u64 * SB_SIZE as u64, &mut buf)?;
            if let Some(sb) = Superblock::decode(&buf) {
                if best.as_ref().map_or(true, |(b, _)| sb.generation > b.generation) {
                    best = Some((sb, slot));
                }
            }
        }
        match best {
            Some((sb, slot)) => {
                *self.state.lock() = (sb.generation, slot);
                Ok(Some(sb))
            }
            None => Ok(None),
        }
    }

    /// Writes `sb` (generation bumped) to the slot that does NOT hold the newest valid copy, then flushes.
    pub fn write(&self, sb: &mut Superblock) -> io::Result<()> {
        let mut st = self.state.lock();
        let gen = st.0 + 1;
        if gen > MAX_GENERATION {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "superblock generation exhausted"));
        }
        let slot = if st.1 == 0 { 1 } else { 0 };
        sb.generation = gen;
        let encoded = sb.encode();
        with_tls_aligned_buf(SB_SIZE, |aligned| -> io::Result<()> {
            aligned.copy_from_slice(&encoded);
            self.store.write_at(slot as u64 * SB_SIZE as u64, aligned)
        })?;
        self.store.flush()?;
        *st = (gen, slot);
        Ok(())
    }

    /// Wipes both superblocks (used when reformatting); slot A keeps the blank marker so the
    /// file is still recognised as an OpenWinCache cache file.
    pub fn invalidate(&self) -> io::Result<()> {
        self.store.write_at(0, &blank_header())?;
        self.store.flush()?;
        *self.state.lock() = (0, 1);
        Ok(())
    }
}

/// Decides whether the first `2 * SB_SIZE` bytes of an existing file may belong to an
/// OpenWinCache cache store: either slot holds a valid (CRC-checked) superblock, or slot A carries
/// the blank marker of a cache file created but never formatted. Anything else, including a
/// zero-filled file, is a foreign file that must not be resized or overwritten as cache storage.
pub fn header_is_owc_or_blank(header: &[u8]) -> bool {
    if header.len() < 2 * SB_SIZE {
        return false;
    }
    let slot_a = &header[..SB_SIZE];
    let slot_b = &header[SB_SIZE..2 * SB_SIZE];
    &slot_a[..8] == SB_BLANK_MAGIC || Superblock::decode(slot_a).is_some() || Superblock::decode(slot_b).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::virtual_dev::{VirtualCacheConfig, VirtualCacheStore};

    #[test]
    fn header_check_accepts_owc_or_blank_only() {
        let mut h = vec![0u8; 2 * SB_SIZE];
        assert!(!header_is_owc_or_blank(&h), "zero-filled files are foreign");
        assert!(header_is_owc_or_blank(&blank_header()));
        assert!(!header_is_owc_or_blank(&blank_header()[..SB_SIZE]));
        h[SB_SIZE..SB_SIZE + 8].copy_from_slice(SB_MAGIC);
        assert!(!header_is_owc_or_blank(&h), "magic without a valid CRC is foreign");
        let sb = Superblock::layout(4 << 20, 65536, 12, 4096).unwrap();
        h[SB_SIZE..].copy_from_slice(&sb.encode());
        assert!(header_is_owc_or_blank(&h));
        assert!(Superblock::decode(&blank_header()[..SB_SIZE]).is_none());
        let mut foreign = b"127.0.0.1 localhost\r\n".to_vec();
        foreign.resize(2 * SB_SIZE, 0);
        assert!(!header_is_owc_or_blank(&foreign));
    }

    fn store() -> Arc<VirtualCacheStore> {
        VirtualCacheStore::new_shared(VirtualCacheConfig { capacity_bytes: 4 << 20, ..Default::default() }).unwrap()
    }

    #[test]
    fn layout_is_aligned_and_fits() {
        let sb = Superblock::layout(4 << 20, 65536, 12, 4096).unwrap();
        assert_eq!(sb.version, SB_VERSION);
        assert_eq!(sb.index_offset % 4096, 0);
        assert_eq!(sb.index_size % 8192, 0);
        assert!(sb.index_half_size() >= INDEX_HEADER_BYTES + sb.total_read_slots * INDEX_ENTRY_BYTES);
        assert_eq!(sb.journal_offset % 4096, 0);
        assert_eq!(sb.read_pool_offset % 4096, 0);
        assert!(sb.read_pool_offset + sb.read_pool_size <= 4 << 20);
        assert!(sb.total_read_slots > 0);
        assert!(Superblock::layout(40_000, 65536, 12, 4096).is_none());
    }

    #[test]
    fn v2_index_fields_roundtrip() {
        let mut sb = Superblock::layout(16 << 20, 65536, 12, 4096).unwrap();
        sb.index_active_slot = 1;
        sb.index_generation = 42;
        sb.index_crc = 0xDEAD_BEEF;
        sb.index_entries = 123;
        sb.hdd_state_hash = 0x1234_5678_9ABC_DEF0;
        sb.external_state_token = 0xCAFE_BABE_0000_0001;
        sb.index_flags = IDX_FLAG_VALID | IDX_FLAG_CRASH_SAFE;
        sb.drain_seek_us = 2_700;
        sb.drain_seq_bps = 200_000_000;
        sb.drain_gap_costs = [0, 0, 800, 0, 1_500, 3_400, 0, 0, 0, 12_000];
        let enc = sb.encode();
        // The per-class costs sit right after the bandwidth, inside the CRC-covered area.
        assert_eq!(u32::from_le_bytes(enc[216 + 2 * 4..216 + 3 * 4].try_into().unwrap()), 800);
        let dec = Superblock::decode(&enc).expect("v2 decode");
        assert_eq!(dec, sb);
    }

    #[test]
    fn drain_gap_costs_and_region_map_do_not_overlap() {
        let mut sb = Superblock::layout(16 << 20, 65536, 12, 4096).unwrap();
        sb.drain_gap_costs = [u64::MAX / 2; crate::flusher::DRAIN_GAP_BUCKETS];
        let mut map = crate::regions::RegionTracker::empty_map(1 << 40, 7);
        for w in map.bits.iter_mut() {
            *w = u64::MAX;
        }
        sb.region_map = Some(map.clone());
        let dec = Superblock::decode(&sb.encode()).expect("v2 decode");
        assert_eq!(dec.region_map, Some(map));
        assert_eq!(dec.drain_gap_costs, [u32::MAX as u64; crate::flusher::DRAIN_GAP_BUCKETS]);
    }

    #[test]
    fn superblock_without_drain_fields_decodes_as_uncalibrated() {
        // A v2 superblock written before the drain fields existed has zeros at 200..216.
        let mut sb = Superblock::layout(16 << 20, 65536, 12, 4096).unwrap();
        sb.drain_seek_us = 0;
        sb.drain_seq_bps = 0;
        let dec = Superblock::decode(&sb.encode()).unwrap();
        assert_eq!((dec.drain_seek_us, dec.drain_seq_bps), (0, 0));
        assert_eq!(dec.drain_gap_costs, [0; crate::flusher::DRAIN_GAP_BUCKETS]);
    }

    #[test]
    fn crafted_generation_and_block_size_are_rejected() {
        let mut sb = Superblock::layout(4 << 20, 65536, 12, 4096).unwrap();
        sb.generation = u64::MAX;
        assert!(Superblock::decode(&sb.encode()).is_none(), "a wrapping generation never wins");
        sb.generation = 1;
        sb.block_size = 0;
        assert!(Superblock::decode(&sb.encode()).is_none());
        sb.block_size = 65536;
        sb.index_active_slot = 7;
        assert!(Superblock::decode(&sb.encode()).is_none());
    }

    #[test]
    fn ab_alternation_and_highest_generation_wins() {
        let s = store();
        let m = SuperblockManager::new(s.clone());
        assert!(m.load().unwrap().is_none());
        let mut sb = Superblock::layout(4 << 20, 65536, 12, 4096).unwrap();
        m.write(&mut sb).unwrap();
        assert_eq!(sb.generation, 1);
        sb.flushed_seq = 77;
        m.write(&mut sb).unwrap();
        assert_eq!(sb.generation, 2);
        let m2 = SuperblockManager::new(s.clone());
        let l = m2.load().unwrap().unwrap();
        assert_eq!(l.generation, 2);
        assert_eq!(l.flushed_seq, 77);
        // Corrupt the newest (slot 1, since gen 1 went to slot 0 and gen 2 to slot 1): the older one takes over.
        s.write_at(SB_SIZE as u64 + 100, &[0xAB; 8]).unwrap();
        let l = SuperblockManager::new(s.clone()).load().unwrap().unwrap();
        assert_eq!(l.generation, 1);
    }
}

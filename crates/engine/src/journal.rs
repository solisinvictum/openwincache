//! Write-back journal: append-only ring on the SSD, 4 KiB-aligned records, CRC32C protected.
//!
//! Record = 64-byte header + data, padded to a multiple of 4096. Header:
//! `magic "OWCJ" | flags u32 | seq u64 | hdd_offset u64 | byte_len u32 | record_bytes u32 |
//!  data_crc u32 | header_crc u32(@36)`; the header CRC covers bytes `0..36`.
//! When a record does not fit before the end of the ring, a 4 KiB WRAP sentinel (which consumes a
//! sequence number) is written and the next record starts at ring offset 0.
//!
//! Positions (`head_l`, `tail_l`) are logical, monotonically increasing byte counts; the physical
//! ring offset is `pos % size`.
//!
//! Overlays: every journal record is an overlay `(hdd_offset, len)` applied over the base data
//! (read cache / HDD) in sequence order, so arbitrary unaligned / overlapping writes are exact.

use crate::aligned::with_tls_aligned_buf;
use crate::traits::CacheStore;
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub const REC_ALIGN: u64 = 4096;
pub const HDR_LEN: usize = 64;
const MAGIC: &[u8; 4] = b"OWCJ";
const FLAG_WRAP: u32 = 1;

fn align_rec(n: usize) -> usize {
    n.div_ceil(REC_ALIGN as usize) * REC_ALIGN as usize
}

#[derive(Clone, Copy, Debug)]
struct LiveSegment {
    hdd_offset: u64,
    len: u32,
    /// Absolute store offset of the data bytes for this segment.
    data_off: u64,
}

struct Overlay {
    /// Non-discarded sub-segments of this journal record (disjoint, ascending `hdd_offset`).
    /// Empty if the entire overlay was discarded by a subsequent SCSI `UNMAP`.
    segments: Vec<LiveSegment>,
    end_l: u64,
    read_after_write: AtomicBool,
    /// Monotonic instant when this overlay was appended (`None` for crash-recovered overlays,
    /// which are flushed immediately without waiting for `defer_write_secs`).
    written_at: Option<Instant>,
}

impl Overlay {
    fn live_bytes(&self) -> u64 {
        self.segments.iter().map(|seg| seg.len as u64).sum()
    }
}

/// Normalizes `(offset, len)` byte ranges into sorted, merged, non-empty `[start, end)` intervals.
fn merge_byte_ranges(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut ivs: Vec<(u64, u64)> = ranges
        .iter()
        .filter_map(|&(s, l)| {
            if l == 0 {
                None
            } else {
                Some((s, s.saturating_add(l)))
            }
        })
        .collect();
    if ivs.is_empty() {
        return ivs;
    }
    ivs.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ivs.len());
    for (s, e) in ivs {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

/// Subtracts sorted, disjoint half-open `cuts` from `seg`, returning the surviving sub-segments.
fn subtract_intervals(seg: LiveSegment, cuts: &[(u64, u64)]) -> Vec<LiveSegment> {
    let seg_start = seg.hdd_offset;
    let seg_end = seg_start + seg.len as u64;
    let mut out = Vec::new();
    let mut cur = seg_start;
    for &(cs, ce) in cuts {
        if ce <= cur {
            continue;
        }
        if cs >= seg_end {
            break;
        }
        if cs > cur {
            let keep_len = (cs - cur) as u32;
            out.push(LiveSegment {
                hdd_offset: cur,
                len: keep_len,
                data_off: seg.data_off + (cur - seg_start),
            });
        }
        cur = ce.min(seg_end);
        if cur >= seg_end {
            break;
        }
    }
    if cur < seg_end {
        let keep_len = (seg_end - cur) as u32;
        out.push(LiveSegment {
            hdd_offset: cur,
            len: keep_len,
            data_off: seg.data_off + (cur - seg_start),
        });
    }
    out
}

struct JState {
    head_l: u64,
    tail_l: u64,
    next_seq: u64,
    flushed_seq: u64,
    overlays: BTreeMap<u64, Overlay>,
    by_block: HashMap<u64, Vec<u64>>,
    dirty_bytes: u64,
    /// Number of maximal runs of consecutive dirty blocks (block-size granularity). Each run costs
    /// roughly one HDD seek when the journal is drained; kept exact by `block_ref`/`block_unref`.
    /// Several disjoint small writes inside one block count as one run: the flusher calibrates the
    /// per-run cost from real flushes measured with the same counting, so that extra intra-block
    /// head movement ends up in the calibrated seek time instead of the run count.
    dirty_runs: u64,
}

impl JState {
    /// Adds `seq` to the overlay list of block `b`, updating `dirty_runs` when `b` becomes dirty.
    fn block_ref(&mut self, b: u64, seq: u64) {
        let v = self.by_block.entry(b).or_default();
        let was_empty = v.is_empty();
        v.push(seq);
        if was_empty {
            let left = b > 0 && self.by_block.contains_key(&(b - 1));
            let right = self.by_block.contains_key(&(b + 1));
            // New isolated run (+1), extends one run (0) or bridges two runs into one (-1).
            debug_assert!(self.dirty_runs + 1 >= left as u64 + right as u64, "dirty_runs drift");
            self.dirty_runs = (self.dirty_runs + 1).saturating_sub(left as u64 + right as u64);
        }
    }

    /// Removes `seq` from block `b`, updating `dirty_runs` when `b` becomes clean.
    fn block_unref(&mut self, b: u64, seq: u64) {
        let Some(v) = self.by_block.get_mut(&b) else { return };
        v.retain(|&x| x != seq);
        if v.is_empty() {
            self.by_block.remove(&b);
            let left = b > 0 && self.by_block.contains_key(&(b - 1));
            let right = self.by_block.contains_key(&(b + 1));
            // Removing an isolated run (-1), shrinking a run (0) or splitting one into two (+1).
            debug_assert!(self.dirty_runs + left as u64 + right as u64 >= 1, "dirty_runs drift");
            self.dirty_runs = (self.dirty_runs + left as u64 + right as u64).saturating_sub(1);
        }
    }
}

/// A flush batch: overlays (seq order) with their data.
pub struct Batch {
    pub upto_seq: u64,
    pub end_l: u64,
    pub items: Vec<BatchItem>,
}

pub struct BatchItem {
    pub seq: u64,
    pub hdd_offset: u64,
    pub data: Vec<u8>,
    pub read_after_write: bool,
}

pub struct Completion {
    pub flushed_seq: u64,
    pub head_l: u64,
}

pub struct WriteBackJournal {
    store: Arc<dyn CacheStore>,
    base: u64,
    size: u64,
    block_size: u64,
    state: RwLock<JState>,
    append_lock: Mutex<()>,
    /// Lock-free mirror of `!state.overlays.is_empty()` for zero-overhead fast paths on reads.
    has_overlays: AtomicBool,
}

fn is_full(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::StorageFull
}

impl WriteBackJournal {
    pub fn new(store: Arc<dyn CacheStore>, base: u64, size: u64, block_size: u64, head_l: u64, flushed_seq: u64) -> Self {
        WriteBackJournal {
            store,
            base,
            size,
            block_size,
            state: RwLock::new(JState {
                head_l,
                tail_l: head_l,
                next_seq: flushed_seq + 1,
                flushed_seq,
                overlays: BTreeMap::new(),
                by_block: HashMap::new(),
                dirty_bytes: 0,
                dirty_runs: 0,
            }),
            append_lock: Mutex::new(()),
            has_overlays: AtomicBool::new(false),
        }
    }

    pub fn capacity(&self) -> u64 {
        self.size
    }

    /// Largest data payload a single record may carry (sector- and page-aligned so chunking never splits a sector).
    pub fn max_data_len(&self) -> usize {
        let quarter = (self.size / 4 / REC_ALIGN * REC_ALIGN) as usize;
        let raw = quarter.saturating_sub(HDR_LEN).min(1024 * 1024);
        (raw / 4096 * 4096).max(512)
    }

    pub fn dirty_bytes(&self) -> u64 {
        self.state.read().dirty_bytes
    }
    /// `(dirty_bytes, dirty_runs)` under one lock: the inputs of the drain-time estimate.
    pub fn dirty_extent_stats(&self) -> (u64, u64) {
        let s = self.state.read();
        (s.dirty_bytes, s.dirty_runs)
    }
    pub fn dirty_runs(&self) -> u64 {
        self.state.read().dirty_runs
    }
    pub fn dirty_records(&self) -> usize {
        self.state
            .read()
            .overlays
            .values()
            .filter(|ov| !ov.segments.is_empty())
            .count()
    }
    pub fn used_bytes(&self) -> u64 {
        let s = self.state.read();
        s.tail_l - s.head_l
    }
    pub fn fill_pct(&self) -> f64 {
        if self.size == 0 {
            return 0.0;
        }
        self.used_bytes() as f64 * 100.0 / self.size as f64
    }
    pub fn flushed_seq(&self) -> u64 {
        self.state.read().flushed_seq
    }
    pub fn head_l(&self) -> u64 {
        self.state.read().head_l
    }
    pub fn next_seq(&self) -> u64 {
        self.state.read().next_seq
    }
    pub fn has_dirty(&self) -> bool {
        self.has_overlays.load(Ordering::Acquire)
    }

    /// Returns the append timestamp of the oldest overlay that still has live (non-UNMAP'd) data.
    ///
    /// - `None`: no live dirty bytes remain (journal is empty or all overlays were UNMAP'd).
    /// - `Some(None)`: oldest live overlay was crash-recovered and should flush immediately.
    /// - `Some(Some(t))`: oldest live overlay was written at monotonic instant `t`.
    pub fn oldest_live_written_at(&self) -> Option<Option<Instant>> {
        let s = self.state.read();
        s.overlays
            .values()
            .find(|ov| !ov.segments.is_empty())
            .map(|ov| ov.written_at)
    }

    fn encode_header(flags: u32, seq: u64, hdd_offset: u64, len: u32, rec_bytes: u32, data_crc: u32) -> [u8; HDR_LEN] {
        let mut h = [0u8; HDR_LEN];
        h[0..4].copy_from_slice(MAGIC);
        h[4..8].copy_from_slice(&flags.to_le_bytes());
        h[8..16].copy_from_slice(&seq.to_le_bytes());
        h[16..24].copy_from_slice(&hdd_offset.to_le_bytes());
        h[24..28].copy_from_slice(&len.to_le_bytes());
        h[28..32].copy_from_slice(&rec_bytes.to_le_bytes());
        h[32..36].copy_from_slice(&data_crc.to_le_bytes());
        let crc = crc32c::crc32c(&h[0..36]);
        h[36..40].copy_from_slice(&crc.to_le_bytes());
        h
    }

    /// (flags, seq, hdd_offset, len, rec_bytes, data_crc) if magic + header CRC are valid.
    fn decode_header(h: &[u8]) -> Option<(u32, u64, u64, u32, u32, u32)> {
        if h.len() < HDR_LEN || &h[0..4] != MAGIC {
            return None;
        }
        let crc = u32::from_le_bytes(h[36..40].try_into().unwrap());
        if crc32c::crc32c(&h[0..36]) != crc {
            return None;
        }
        Some((
            u32::from_le_bytes(h[4..8].try_into().unwrap()),
            u64::from_le_bytes(h[8..16].try_into().unwrap()),
            u64::from_le_bytes(h[16..24].try_into().unwrap()),
            u32::from_le_bytes(h[24..28].try_into().unwrap()),
            u32::from_le_bytes(h[28..32].try_into().unwrap()),
            u32::from_le_bytes(h[32..36].try_into().unwrap()),
        ))
    }

    fn insert_overlay(
        &self,
        st: &mut JState,
        seq: u64,
        hdd_offset: u64,
        len: u32,
        data_off: u64,
        end_l: u64,
        written_at: Option<Instant>,
    ) {
        st.overlays.insert(
            seq,
            Overlay {
                segments: vec![LiveSegment { hdd_offset, len, data_off }],
                end_l,
                read_after_write: AtomicBool::new(false),
                written_at,
            },
        );
        let b0 = hdd_offset / self.block_size;
        let b1 = (hdd_offset + len as u64 - 1) / self.block_size;
        for b in b0..=b1 {
            st.block_ref(b, seq);
        }
        st.dirty_bytes += len as u64;
        self.has_overlays.store(true, Ordering::SeqCst);
    }

    /// Crash recovery: rebuilds the overlay set by scanning forward from the persisted head.
    pub fn recover(
        store: Arc<dyn CacheStore>,
        base: u64,
        size: u64,
        block_size: u64,
        head_l: u64,
        flushed_seq: u64,
        hdd_capacity: u64,
    ) -> io::Result<Self> {
        let j = Self::new(store.clone(), base, size, block_size, head_l, flushed_seq);
        let max_len = j.max_data_len() as u64;
        {
            let mut st = j.state.write();
            let mut p = head_l;
            let mut expected = flushed_seq + 1;
            let mut first = vec![0u8; REC_ALIGN as usize];
            while p - head_l < size {
                let phys = p % size;
                // A (tampered) head close to the ring end must not read past the journal.
                if phys + REC_ALIGN > size {
                    break;
                }
                store.read_at(base + phys, &mut first)?;
                let Some((flags, seq, hdd_off, len, rec_bytes, data_crc)) = Self::decode_header(&first) else { break };
                if seq != expected {
                    break;
                }
                if flags & FLAG_WRAP != 0 {
                    p += size - phys;
                    expected += 1;
                    continue;
                }
                let rb = rec_bytes as u64;
                if len == 0
                    || len as u64 > max_len
                    || rb % REC_ALIGN != 0
                    || (HDR_LEN as u64 + len as u64) > rb
                    || rb != align_rec(HDR_LEN + len as usize) as u64
                    || phys + rb > size
                    || (p - head_l) + rb > size
                {
                    break;
                }
                // A CRC-valid record outside the HDD is never written by us: the store was
                // tampered with or belongs to another disk. Fail closed instead of flushing it.
                if hdd_off.checked_add(len as u64).map_or(true, |e| e > hdd_capacity) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "journal record beyond the HDD capacity",
                    ));
                }
                let mut rec = vec![0u8; rb as usize];
                rec[..REC_ALIGN as usize].copy_from_slice(&first);
                if rb > REC_ALIGN {
                    store.read_at(base + phys + REC_ALIGN, &mut rec[REC_ALIGN as usize..])?;
                }
                if crc32c::crc32c(&rec[HDR_LEN..HDR_LEN + len as usize]) != data_crc {
                    break;
                }
                let end_l = p + rb;
                j.insert_overlay(&mut st, seq, hdd_off, len, base + phys + HDR_LEN as u64, end_l, None);
                p = end_l;
                expected += 1;
            }
            st.tail_l = p;
            st.next_seq = expected;
        }
        Ok(j)
    }

    /// Appends one record. Returns its sequence number, or `StorageFull` if the ring has no room.
    pub fn append(&self, hdd_offset: u64, data: &[u8]) -> io::Result<u64> {
        assert!(!data.is_empty() && data.len() <= self.max_data_len());
        if hdd_offset.checked_add(data.len() as u64).is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "journal record range overflows"));
        }
        let _g = self.append_lock.lock();
        let rec_bytes = align_rec(HDR_LEN + data.len()) as u64;
        let (tail_l, head_l, next_seq) = {
            let s = self.state.read();
            (s.tail_l, s.head_l, s.next_seq)
        };
        let phys = tail_l % self.size;
        let waste = if phys + rec_bytes > self.size { self.size - phys } else { 0 };
        if waste + rec_bytes > self.size - (tail_l - head_l) {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "journal full"));
        }
        let mut seq = next_seq;
        let mut tail = tail_l;
        if waste > 0 {
            let h = Self::encode_header(FLAG_WRAP, seq, 0, 0, REC_ALIGN as u32, 0);
            with_tls_aligned_buf(REC_ALIGN as usize, |wrap| -> io::Result<()> {
                wrap[..HDR_LEN].copy_from_slice(&h);
                wrap[HDR_LEN..].fill(0);
                self.store.write_at(self.base + phys, wrap)
            })?;
            {
                let mut s = self.state.write();
                s.tail_l += waste;
                s.next_seq += 1;
            }
            tail += waste;
            seq += 1;
        }
        let phys = tail % self.size;
        let h = Self::encode_header(0, seq, hdd_offset, data.len() as u32, rec_bytes as u32, crc32c::crc32c(data));
        with_tls_aligned_buf(rec_bytes as usize, |rec| -> io::Result<()> {
            rec[..HDR_LEN].copy_from_slice(&h);
            rec[HDR_LEN..HDR_LEN + data.len()].copy_from_slice(data);
            let pad_start = HDR_LEN + data.len();
            if pad_start < rec.len() {
                rec[pad_start..].fill(0);
            }
            self.store.write_at(self.base + phys, rec)
        })?;
        let mut s = self.state.write();
        let end_l = tail + rec_bytes;
        self.insert_overlay(
            &mut s,
            seq,
            hdd_offset,
            data.len() as u32,
            self.base + phys + HDR_LEN as u64,
            end_l,
            Some(Instant::now()),
        );
        s.tail_l = end_l;
        s.next_seq = seq + 1;
        Ok(seq)
    }

    pub fn is_full_error(e: &io::Error) -> bool {
        is_full(e)
    }

    /// Discards (clips/punches holes in) any currently pending dirty overlays overlapping `ranges`
    /// (`(hdd_offset, len)` byte spans), e.g. on SCSI `UNMAP` when a file transfer is cancelled or
    /// a file is deleted. Returns total dirty bytes discarded.
    ///
    /// Serializes with `append_lock` so writes appended after this call are never discarded.
    pub fn discard_ranges(&self, ranges: &[(u64, u64)]) -> u64 {
        let cuts = merge_byte_ranges(ranges);
        if cuts.is_empty() {
            return 0;
        }
        let _g = self.append_lock.lock();
        let mut s = self.state.write();
        if s.overlays.is_empty() {
            return 0;
        }

        // Choose the cheaper candidate scan: block-index lookup for normal ranges,
        // or direct overlay scan when the OS trims a huge free region (e.g. defrag).
        let bs = self.block_size;
        let mut spanned_blocks = 0u64;
        for &(cs, ce) in &cuts {
            let b0 = cs / bs;
            let b1 = (ce - 1) / bs;
            spanned_blocks = spanned_blocks.saturating_add(b1 - b0 + 1);
        }

        let candidate_seqs: Vec<u64> = if spanned_blocks <= s.overlays.len() as u64 {
            let mut seqs = Vec::new();
            for &(cs, ce) in &cuts {
                let b0 = cs / bs;
                let b1 = (ce - 1) / bs;
                for b in b0..=b1 {
                    if let Some(v) = s.by_block.get(&b) {
                        seqs.extend_from_slice(v);
                    }
                }
            }
            seqs.sort_unstable();
            seqs.dedup();
            seqs
        } else {
            s.overlays.keys().copied().collect()
        };

        let mut discarded_bytes = 0u64;
        for seq in candidate_seqs {
            let (old_bytes, new_bytes, old_blocks, new_blocks) = {
                let Some(ov) = s.overlays.get_mut(&seq) else { continue };
                if ov.segments.is_empty() {
                    continue;
                }
                let old_bytes = ov.live_bytes();
                let mut old_blocks = Vec::new();
                for seg in &ov.segments {
                    let b0 = seg.hdd_offset / bs;
                    let b1 = (seg.hdd_offset + seg.len as u64 - 1) / bs;
                    for b in b0..=b1 {
                        if !old_blocks.contains(&b) {
                            old_blocks.push(b);
                        }
                    }
                }
                let mut next_segs = Vec::with_capacity(ov.segments.len());
                for &seg in &ov.segments {
                    next_segs.extend(subtract_intervals(seg, &cuts));
                }
                let new_bytes: u64 = next_segs.iter().map(|seg| seg.len as u64).sum();
                if new_bytes == old_bytes {
                    continue;
                }
                let mut new_blocks = Vec::new();
                for seg in &next_segs {
                    let b0 = seg.hdd_offset / bs;
                    let b1 = (seg.hdd_offset + seg.len as u64 - 1) / bs;
                    for b in b0..=b1 {
                        if !new_blocks.contains(&b) {
                            new_blocks.push(b);
                        }
                    }
                }
                ov.segments = next_segs;
                (old_bytes, new_bytes, old_blocks, new_blocks)
            };

            let dropped = old_bytes - new_bytes;
            s.dirty_bytes = s.dirty_bytes.saturating_sub(dropped);
            discarded_bytes += dropped;

            for b in old_blocks {
                if !new_blocks.contains(&b) {
                    s.block_unref(b, seq);
                }
            }
        }

        discarded_bytes
    }

    /// True if any overlay (dirty, not yet flushed) still references `block`. Cheap: no SSD read,
    /// lock-free when the journal is clean. Conservative: UNMAP'd segments may still count.
    pub fn block_has_overlay(&self, block: u64) -> bool {
        if !self.has_overlays.load(Ordering::Acquire) {
            return false;
        }
        self.state.read().by_block.get(&block).is_some_and(|v| !v.is_empty())
    }

    /// Batch form of [`Self::block_has_overlay`] for the blocks `first..first + out.len()`, taken
    /// under a single lock so all entries describe the same journal state.
    pub fn blocks_with_overlay(&self, first: u64, out: &mut [bool]) {
        if !self.has_overlays.load(Ordering::Acquire) {
            out.fill(false);
            return;
        }
        let s = self.state.read();
        for (k, o) in out.iter_mut().enumerate() {
            *o = s.by_block.get(&(first + k as u64)).is_some_and(|v| !v.is_empty());
        }
    }

    /// Overlays intersecting `[start, start+len)` in sequence order, clipped, with data read from the
    /// SSD. Marks the overlays as read-after-write (promotion filter).
    pub fn snapshot_overlays(&self, start: u64, len: u64) -> io::Result<Vec<(u64, Vec<u8>)>> {
        if !self.has_overlays.load(Ordering::Acquire) {
            return Ok(Vec::new());
        }
        let s = self.state.read();
        if s.overlays.is_empty() {
            return Ok(Vec::new());
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let Some(end) = start.checked_add(len) else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "overlay range overflows"));
        };
        let b0 = start / self.block_size;
        let b1 = (end - 1) / self.block_size;
        let mut seqs: Vec<u64> = Vec::new();
        for b in b0..=b1 {
            if let Some(v) = s.by_block.get(&b) {
                seqs.extend_from_slice(v);
            }
        }
        seqs.sort_unstable();
        seqs.dedup();
        let mut out = Vec::new();
        for seq in seqs {
            let Some(ov) = s.overlays.get(&seq) else { continue };
            for seg in &ov.segments {
                let o_start = seg.hdd_offset;
                let o_end = o_start + seg.len as u64;
                let cs = o_start.max(start);
                let ce = o_end.min(end);
                if cs >= ce {
                    continue;
                }
                let mut buf = vec![0u8; (ce - cs) as usize];
                self.store.read_at(seg.data_off + (cs - o_start), &mut buf)?;
                ov.read_after_write.store(true, Ordering::Relaxed);
                out.push((cs, buf));
            }
        }
        Ok(out)
    }

    /// HDD extents (4 KiB aligned `(start, end)`, unsorted) of dirty overlays, grouped into the
    /// batches `peek_batch(max_bytes)` would form; visits at most about `max_segments` overlays
    /// plus segments in total.
    /// Metadata only, no SSD reads: input of the drain-time estimate. A large dirty set is sampled
    /// in `DRAIN_SAMPLE_WINDOWS` windows spread evenly over its sequence range (oldest first), so a
    /// regime change inside the dirty set (dense data followed by a sparse burst) is represented
    /// instead of pricing every dirty run like the oldest ones.
    pub fn sample_drain_extents(&self, max_bytes: usize, max_segments: usize) -> Vec<Vec<(u64, u64)>> {
        const DRAIN_SAMPLE_WINDOWS: u64 = 4;
        let s = self.state.read();
        let mut out: Vec<Vec<(u64, u64)>> = Vec::new();
        let (Some((&first, _)), Some((&last, _))) = (s.overlays.first_key_value(), s.overlays.last_key_value())
        else {
            return out;
        };
        let per_window = (max_segments / DRAIN_SAMPLE_WINDOWS as usize).max(1);
        let mut next_from = first;
        for w in 0..DRAIN_SAMPLE_WINDOWS {
            // A small dirty set is consumed by the first window; later windows then start past it.
            let from = (first + (last - first) / DRAIN_SAMPLE_WINDOWS * w).max(next_from);
            let mut cur: Vec<(u64, u64)> = Vec::new();
            let mut total = 0usize;
            let mut seen = 0usize;
            for (&seq, ov) in s.overlays.range(from..) {
                let ov_bytes: usize = ov.segments.iter().map(|seg| seg.len as usize).sum();
                if !cur.is_empty() && ov_bytes > 0 && total + ov_bytes > max_bytes {
                    out.push(std::mem::take(&mut cur));
                    total = 0;
                }
                next_from = seq + 1;
                // Every visited overlay costs budget, also one emptied by UNMAP: the bound limits
                // the time the read lock is held on the write path, not only the output size.
                seen += 1;
                for seg in &ov.segments {
                    if seen > per_window {
                        break;
                    }
                    let start = seg.hdd_offset / 4096 * 4096;
                    let end = (seg.hdd_offset + seg.len as u64).div_ceil(4096) * 4096;
                    cur.push((start, end));
                    total += seg.len as usize;
                    seen += 1;
                }
                if seen >= per_window {
                    break;
                }
            }
            if !cur.is_empty() {
                out.push(cur);
            }
            if next_from > last {
                break;
            }
        }
        out
    }

    /// Takes up to `max_bytes` of the oldest overlays (at least one) with their live data.
    /// Fully discarded overlays are advanced past with zero SSD reads so the flusher can
    /// reclaim their journal ring space without writing to the HDD.
    ///
    /// Releases `state` read lock BEFORE reading from the SSD so foreground `append()` calls
    /// never block behind flusher SSD I/O, and coalesces adjacent ring segments into large
    /// 4 KiB-aligned sequential SSD reads.
    pub fn peek_batch(&self, max_bytes: usize) -> io::Result<Option<Batch>> {
        struct PendingSeg {
            seq: u64,
            hdd_offset: u64,
            len: u32,
            data_off: u64,
            read_after_write: bool,
        }
        let (pending, upto, end_l, seen_any) = {
            let s = self.state.read();
            let mut pending = Vec::new();
            let mut total = 0usize;
            let mut upto = 0;
            let mut end_l = 0;
            let mut seen_any = false;
            for (&seq, ov) in s.overlays.iter() {
                let ov_bytes: usize = ov.segments.iter().map(|seg| seg.len as usize).sum();
                if !pending.is_empty() && ov_bytes > 0 && total + ov_bytes > max_bytes {
                    break;
                }
                let raw = ov.read_after_write.load(Ordering::Relaxed);
                for seg in &ov.segments {
                    total += seg.len as usize;
                    pending.push(PendingSeg {
                        seq,
                        hdd_offset: seg.hdd_offset,
                        len: seg.len,
                        data_off: seg.data_off,
                        read_after_write: raw,
                    });
                }
                upto = seq;
                end_l = ov.end_l;
                seen_any = true;
            }
            (pending, upto, end_l, seen_any)
        };
        if !seen_any {
            return Ok(None);
        }

        // Coalesce contiguous/nearby journal segments in ring order into 4 KiB-aligned SSD reads
        // (up to 4 MiB per read) so we hit the zero-copy IOCP fast path with minimal syscalls.
        const MAX_SSD_READ_CHUNK: u64 = 4 * 1024 * 1024;
        const MAX_GAP_BRIDGE: u64 = 64 * 1024;
        let ring_end = self.base + self.size;
        let mut items = Vec::with_capacity(pending.len());
        let mut idx = 0usize;
        while idx < pending.len() {
            let first = &pending[idx];
            let chunk_start = (first.data_off / REC_ALIGN * REC_ALIGN).max(self.base);
            let mut chunk_end = (first.data_off + first.len as u64)
                .div_ceil(REC_ALIGN)
                .saturating_mul(REC_ALIGN)
                .min(ring_end);
            let mut prev_end = first.data_off + first.len as u64;
            let mut j = idx + 1;
            while j < pending.len() {
                let seg = &pending[j];
                let seg_end = seg.data_off + seg.len as u64;
                // Stop if the ring wrapped (offset went backwards) or gap is too wide.
                if seg.data_off < prev_end || seg.data_off - prev_end > MAX_GAP_BRIDGE {
                    break;
                }
                let next_aligned_end = seg_end
                    .div_ceil(REC_ALIGN)
                    .saturating_mul(REC_ALIGN)
                    .min(ring_end);
                if next_aligned_end - chunk_start > MAX_SSD_READ_CHUNK {
                    break;
                }
                chunk_end = chunk_end.max(next_aligned_end);
                prev_end = seg_end;
                j += 1;
            }
            let read_len = (chunk_end - chunk_start) as usize;
            with_tls_aligned_buf(read_len, |buf| -> io::Result<()> {
                self.store.read_at(chunk_start, buf)?;
                for seg in &pending[idx..j] {
                    let rel = (seg.data_off - chunk_start) as usize;
                    let data = buf[rel..rel + seg.len as usize].to_vec();
                    items.push(BatchItem {
                        seq: seg.seq,
                        hdd_offset: seg.hdd_offset,
                        data,
                        read_after_write: seg.read_after_write,
                    });
                }
                Ok(())
            })?;
            idx = j;
        }

        Ok(Some(Batch { upto_seq: upto, end_l, items }))
    }

    /// Values to persist in the superblock once a batch is durably on the HDD.
    pub fn plan_completion(&self, batch: &Batch) -> Completion {
        Completion { flushed_seq: batch.upto_seq, head_l: batch.end_l }
    }

    /// Drops flushed overlays and reclaims ring space. Call only after the superblock was persisted.
    /// Returns the list of `read_after_write` `(hdd_offset, len)` ranges from the dropped overlays.
    pub fn complete(&self, batch: &Batch, c: &Completion) -> Vec<(u64, u32)> {
        let mut s = self.state.write();
        let gone: Vec<u64> = s.overlays.range(..=batch.upto_seq).map(|(&k, _)| k).collect();
        let mut raw_hits = Vec::new();
        for seq in gone {
            if let Some(ov) = s.overlays.remove(&seq) {
                let raw = ov.read_after_write.load(Ordering::Relaxed);
                let live = ov.live_bytes();
                for seg in &ov.segments {
                    if raw {
                        raw_hits.push((seg.hdd_offset, seg.len));
                    }
                    let b0 = seg.hdd_offset / self.block_size;
                    let b1 = (seg.hdd_offset + seg.len as u64 - 1) / self.block_size;
                    for b in b0..=b1 {
                        s.block_unref(b, seq);
                    }
                }
                s.dirty_bytes = s.dirty_bytes.saturating_sub(live);
            }
        }
        s.head_l = c.head_l;
        s.flushed_seq = c.flushed_seq;
        self.has_overlays.store(!s.overlays.is_empty(), Ordering::Release);
        raw_hits
    }

    /// Forgets all overlays and positions (cache reset after the HDD is fully flushed).
    pub fn reset_empty(&self) {
        let mut s = self.state.write();
        if !s.overlays.is_empty() {
            return; // A write arrived since the caller drained the journal; it must not be lost.
        }
        s.head_l = s.tail_l;
        self.has_overlays.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::virtual_dev::{VirtualCacheConfig, VirtualCacheStore};

    const BASE: u64 = 4096;
    const SIZE: u64 = 64 * 1024;

    fn store() -> Arc<VirtualCacheStore> {
        VirtualCacheStore::new_shared(VirtualCacheConfig { capacity_bytes: 1 << 20, ..Default::default() }).unwrap()
    }
    fn jr(s: &Arc<VirtualCacheStore>) -> WriteBackJournal {
        WriteBackJournal::new(s.clone(), BASE, SIZE, 65536, 0, 0)
    }

    #[test]
    fn append_and_overlay_clipping() {
        let s = store();
        let j = jr(&s);
        j.append(1000, &[1u8; 600]).unwrap();
        j.append(1200, &[2u8; 100]).unwrap(); // newer, overlaps the first
        let v = j.snapshot_overlays(1100, 300).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].0, 1100);
        assert_eq!(v[0].1.len(), 300);
        assert!(v[0].1.iter().all(|&b| b == 1));
        assert_eq!(v[1].0, 1200);
        assert!(v[1].1.iter().all(|&b| b == 2));
        assert!(j.snapshot_overlays(5000, 100).unwrap().is_empty());
        assert_eq!(j.dirty_bytes(), 700);
    }

    fn runs_bruteforce(j: &WriteBackJournal) -> u64 {
        let s = j.state.read();
        let mut blocks: Vec<u64> = s.by_block.iter().filter(|(_, v)| !v.is_empty()).map(|(&b, _)| b).collect();
        blocks.sort_unstable();
        let mut runs = 0;
        for (i, &b) in blocks.iter().enumerate() {
            if i == 0 || blocks[i - 1] + 1 != b {
                runs += 1;
            }
        }
        runs
    }

    #[test]
    fn dirty_runs_tracks_merges_splits_and_reclaim() {
        let s = store();
        let j = WriteBackJournal::new(s.clone(), BASE, 512 * 1024, 65536, 0, 0);
        let blk = 65536u64;
        j.append(0, &[1u8; 4096]).unwrap();
        j.append(2 * blk, &[2u8; 4096]).unwrap();
        assert_eq!(j.dirty_runs(), 2);
        j.append(blk + 512, &[3u8; 4096]).unwrap(); // bridges blocks 0 and 2
        assert_eq!(j.dirty_runs(), 1);
        j.append(blk, &[4u8; 4096]).unwrap(); // same block again
        assert_eq!(j.dirty_runs(), 1);
        j.append(10 * blk, &[5u8; 4096]).unwrap();
        assert_eq!(j.dirty_runs(), 2);
        assert_eq!(j.dirty_extent_stats(), (5 * 4096, 2));
        // UNMAP everything in block 1 splits the run again.
        j.discard_ranges(&[(blk, blk)]);
        assert_eq!(j.dirty_runs(), 3);
        assert_eq!(j.dirty_runs(), runs_bruteforce(&j));
        let b = j.peek_batch(usize::MAX).unwrap().unwrap();
        let c = j.plan_completion(&b);
        j.complete(&b, &c);
        assert_eq!(j.dirty_extent_stats(), (0, 0));
    }

    #[test]
    fn dirty_runs_matches_bruteforce_under_random_ops() {
        let s = store();
        let j = WriteBackJournal::new(s.clone(), BASE, 768 * 1024, 4096, 0, 0);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut rnd = |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        for step in 0..3000 {
            match rnd(10) {
                0..=6 => {
                    let off = rnd(64) * 4096 + rnd(4) * 512;
                    let len = (1 + rnd(3)) as usize * 4096;
                    match j.append(off, &vec![7u8; len]) {
                        Ok(_) => {}
                        Err(e) if WriteBackJournal::is_full_error(&e) => {
                            let b = j.peek_batch(64 * 1024).unwrap().unwrap();
                            let c = j.plan_completion(&b);
                            j.complete(&b, &c);
                        }
                        Err(e) => panic!("{e}"),
                    }
                }
                7 | 8 => {
                    let off = rnd(64) * 4096 + rnd(8) * 512;
                    j.discard_ranges(&[(off, (1 + rnd(16)) * 1024)]);
                }
                _ => {
                    if let Some(b) = j.peek_batch(32 * 1024).unwrap() {
                        let c = j.plan_completion(&b);
                        j.complete(&b, &c);
                    }
                }
            }
            assert_eq!(j.dirty_runs(), runs_bruteforce(&j), "step {step}");
        }
    }

    #[test]
    fn full_wrap_and_reclaim() {
        let s = store();
        let j = jr(&s);
        let data = vec![9u8; 8000]; // 12 KiB records
        let mut n = 0;
        loop {
            match j.append(n * 8192, &data) {
                Ok(_) => n += 1,
                Err(e) => {
                    assert!(WriteBackJournal::is_full_error(&e));
                    break;
                }
            }
        }
        assert!(n >= 4);
        let b = j.peek_batch(usize::MAX).unwrap().unwrap();
        assert_eq!(b.items.len() as u64, n);
        let c = j.plan_completion(&b);
        j.complete(&b, &c);
        assert_eq!(j.dirty_bytes(), 0);
        assert_eq!(j.used_bytes(), 0);
        // wrap-around after reclaim
        for i in 0..n {
            j.append(i * 8192, &data).unwrap();
        }
        assert_eq!(j.dirty_records() as u64, n);
    }

    #[test]
    fn recovery_rebuilds_overlays_across_wrap() {
        let s = store();
        let j = jr(&s);
        let data = vec![5u8; 10_000];
        for i in 0..4 {
            j.append(i * 10_000, &data).unwrap();
        }
        // flush the first two durably, keep two dirty and force a wrap
        let b = j.peek_batch(20_000).unwrap().unwrap();
        assert_eq!(b.items.len(), 2);
        let c = j.plan_completion(&b);
        j.complete(&b, &c);
        let (fs, head) = (c.flushed_seq, c.head_l);
        for i in 4..6 {
            j.append(i * 10_000, &vec![i as u8; 10_000]).unwrap();
        }
        let r = WriteBackJournal::recover(s.clone(), BASE, SIZE, 65536, head, fs, u64::MAX).unwrap();
        assert_eq!(r.dirty_records(), 4);
        assert_eq!(r.next_seq(), j.next_seq());
        let v = r.snapshot_overlays(5 * 10_000, 10_000).unwrap();
        assert!(v[0].1.iter().all(|&b| b == 5));
        // recovered journal keeps appending contiguously
        r.append(0, &[1u8; 512]).unwrap();
    }

    #[test]
    fn recovery_rejects_records_beyond_hdd_capacity_and_empty_snapshot() {
        let s = store();
        let j = jr(&s);
        j.append(1 << 20, &[7u8; 4096]).unwrap();
        // The record ends at 1 MiB + 4 KiB: a smaller HDD means a foreign/tampered store.
        let err = WriteBackJournal::recover(s.clone(), BASE, SIZE, 65536, 0, 0, 1 << 20).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let r = WriteBackJournal::recover(s.clone(), BASE, SIZE, 65536, 0, 0, (1 << 20) + 4096).unwrap();
        assert_eq!(r.dirty_records(), 1);
        // Zero-length lookups return nothing instead of wrapping the block range.
        assert!(r.snapshot_overlays(0, 0).unwrap().is_empty());
        assert!(r.snapshot_overlays(u64::MAX, 2).is_err());
    }

    #[test]
    fn recovery_stops_at_torn_record() {
        let s = store();
        let j = jr(&s);
        j.append(0, &[1u8; 4000]).unwrap();
        j.append(4096, &[2u8; 4000]).unwrap();
        j.append(8192, &[3u8; 4000]).unwrap();
        // corrupt the second record's data (record 2 starts at BASE + 4096)
        s.write_at(BASE + 4096 + 200, &[0xEE; 16]).unwrap();
        let r = WriteBackJournal::recover(s.clone(), BASE, SIZE, 65536, 0, 0, u64::MAX).unwrap();
        assert_eq!(r.dirty_records(), 1, "records after the first torn record are discarded");
        assert_eq!(r.next_seq(), 2);
    }

    #[test]
    fn stale_header_from_old_lap_is_ignored() {
        let s = store();
        let j = jr(&s);
        for i in 0..3 {
            j.append(i * 100, &[7u8; 100]).unwrap();
        }
        let b = j.peek_batch(usize::MAX).unwrap().unwrap();
        let c = j.plan_completion(&b);
        j.complete(&b, &c);
        // Recovering from the post-flush head must see nothing even though old records remain on disk.
        let r = WriteBackJournal::recover(s.clone(), BASE, SIZE, 65536, c.head_l, c.flushed_seq, u64::MAX).unwrap();
        assert_eq!(r.dirty_records(), 0);
        assert_eq!(r.next_seq(), c.flushed_seq + 1);
    }

    #[test]
    fn discard_ranges_drops_whole_and_clips_partial_overlays() {
        let s = store();
        let j = jr(&s);

        // seq 1: [0, 8192) -> will be completely discarded
        j.append(0, &[0xAAu8; 8192]).unwrap();
        // seq 2: [16384, 24576) -> middle [18432, 22528) punched out, leaving two 2 KiB tails
        let mut pat = vec![0u8; 8192];
        for (i, b) in pat.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        j.append(16384, &pat).unwrap();
        assert_eq!(j.dirty_bytes(), 16384);
        assert_eq!(j.dirty_records(), 2);

        let dropped = j.discard_ranges(&[(0, 8192), (18432, 4096)]);
        assert_eq!(dropped, 8192 + 4096);
        assert_eq!(j.dirty_bytes(), 4096);
        assert_eq!(j.dirty_records(), 1);

        // Discarded region no longer appears in overlay snapshots
        assert!(j.snapshot_overlays(0, 8192).unwrap().is_empty());
        assert!(j.snapshot_overlays(18432, 4096).unwrap().is_empty());

        // Surviving left and right segments preserve exact byte offsets & contents
        let left = j.snapshot_overlays(16384, 2048).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].0, 16384);
        assert_eq!(left[0].1, &pat[0..2048]);
        let right = j.snapshot_overlays(22528, 2048).unwrap();
        assert_eq!(right.len(), 1);
        assert_eq!(right[0].0, 22528);
        assert_eq!(right[0].1, &pat[6144..8192]);

        // Writing new data to the previously unmapped [0, 4096) after UNMAP works normally
        j.append(0, &[0x55u8; 4096]).unwrap();
        assert_eq!(j.dirty_bytes(), 8192);
        let new_ov = j.snapshot_overlays(0, 4096).unwrap();
        assert_eq!(new_ov.len(), 1);
        assert!(new_ov[0].1.iter().all(|&b| b == 0x55));

        // Batch advances past seq 1 (0 bytes) and emits only surviving segments + seq 3
        let b = j.peek_batch(usize::MAX).unwrap().unwrap();
        assert_eq!(b.upto_seq, 3);
        let total_batch_bytes: usize = b.items.iter().map(|it| it.data.len()).sum();
        assert_eq!(total_batch_bytes, 8192);
        let c = j.plan_completion(&b);
        j.complete(&b, &c);
        assert_eq!(j.dirty_bytes(), 0);
        assert_eq!(j.used_bytes(), 0);
    }

    #[test]
    fn discard_all_reclaims_ring_with_empty_batch() {
        let s = store();
        let j = jr(&s);
        j.append(0, &[0xBBu8; 8192]).unwrap();
        j.append(8192, &[0xCCu8; 8192]).unwrap();
        assert_eq!(j.discard_ranges(&[(0, 16384)]), 16384);
        assert_eq!(j.dirty_bytes(), 0);
        assert_eq!(j.dirty_records(), 0);
        assert!(j.has_dirty(), "ring still needs head_l reclaim");

        let b = j.peek_batch(usize::MAX).unwrap().unwrap();
        assert!(b.items.is_empty(), "zero data items should be emitted for fully unmapped batch");
        assert_eq!(b.upto_seq, 2);
        let c = j.plan_completion(&b);
        j.complete(&b, &c);
        assert!(!j.has_dirty());
        assert_eq!(j.used_bytes(), 0);
    }
}

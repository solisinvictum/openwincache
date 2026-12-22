//! Continuous adaptive trickle-flusher for write-back mode.
//!
//! Coalesces dirty overlays in sequence order, sorts resulting non-overlapping extents by HDD LBA
//! for sequential sweeps, paces throughput by journal fill tier + measured HDD EWMA latency (SMR
//! protection), yields immediately to foreground reads, and feeds the write-to-read promotion
//! filter.

use crate::aligned::AlignedBuffer;
use crate::eviction::S3FifoCache;
use crate::journal::{BatchItem, WriteBackJournal};
use crate::regions::RegionTracker;
use crate::superblock::{Superblock, SuperblockManager};
use crate::traits::BlockDevice;
use openwincache_protocol::EnginePolicy;
use parking_lot::{Condvar, Mutex, RwLock};
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_COALESCED_WRITE: usize = 4 * 1024 * 1024;

/// Coalesces `items` (in sequence order) into disjoint, LBA-sorted `(hdd_offset, data)` runs.
///
/// Uses in-place append and in-place overwrite fast paths to stay O(N) even across large multi-MB
/// sequential write batches.
pub fn coalesce_batch(items: &[BatchItem]) -> Vec<(u64, Vec<u8>)> {
    let mut map: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for item in items {
        if item.data.is_empty() {
            continue;
        }
        let s_new = item.hdd_offset;
        let e_new = s_new + item.data.len() as u64;

        // Fast path 1: in-place overwrite completely contained inside an existing run.
        // Fast path 2: in-place contiguous append when no right-hand neighbor overlaps/touches.
        if let Some((&ps, _)) = map.range(..=s_new).next_back() {
            let p_end = ps + map[&ps].len() as u64;
            if ps <= s_new && e_new <= p_end {
                let pv = map.get_mut(&ps).unwrap();
                let o = (s_new - ps) as usize;
                pv[o..o + item.data.len()].copy_from_slice(&item.data);
                continue;
            }
            if p_end == s_new
                && map[&ps].len() + item.data.len() <= MAX_COALESCED_WRITE
                && map.range(s_new..=e_new).next().is_none()
            {
                let pv = map.get_mut(&ps).unwrap();
                pv.extend_from_slice(&item.data);
                continue;
            }
        }

        // General path: move (not clone) all existing extents that overlap or touch [s_new, e_new].
        let mut keys_to_merge: Vec<u64> = Vec::new();
        if let Some((&ps, pv)) = map.range(..s_new).next_back() {
            if ps + pv.len() as u64 >= s_new {
                keys_to_merge.push(ps);
            }
        }
        for (&k, _) in map.range(s_new..=e_new) {
            if keys_to_merge.last() != Some(&k) {
                keys_to_merge.push(k);
            }
        }

        if keys_to_merge.is_empty() && item.data.len() <= MAX_COALESCED_WRITE {
            map.insert(s_new, item.data.clone());
            continue;
        }

        let mut to_merge: Vec<(u64, Vec<u8>)> = Vec::with_capacity(keys_to_merge.len());
        for k in keys_to_merge {
            if let Some(v) = map.remove(&k) {
                to_merge.push((k, v));
            }
        }

        let merged_start = to_merge.first().map_or(s_new, |(k, _)| (*k).min(s_new));
        let merged_end = to_merge
            .iter()
            .map(|(k, v)| *k + v.len() as u64)
            .max()
            .unwrap_or(e_new)
            .max(e_new);
        let total = (merged_end - merged_start) as usize;
        let mut buf = vec![0u8; total];
        for (k, v) in to_merge {
            let o = (k - merged_start) as usize;
            buf[o..o + v.len()].copy_from_slice(&v);
        }
        let o = (s_new - merged_start) as usize;
        buf[o..o + item.data.len()].copy_from_slice(&item.data);

        // Split into <= MAX_COALESCED_WRITE chunks.
        if buf.len() <= MAX_COALESCED_WRITE {
            map.insert(merged_start, buf);
        } else {
            let mut off = 0usize;
            while off < buf.len() {
                let take = (buf.len() - off).min(MAX_COALESCED_WRITE);
                map.insert(merged_start + off as u64, buf[off..off + take].to_vec());
                off += take;
            }
        }
    }
    map.into_iter().collect()
}

/// Coalesces `items` into LBA-sorted 4 KiB-aligned runs for zero-copy overlapped IOCP HDD writes.
pub fn coalesce_batch_aligned(items: &[BatchItem]) -> Vec<(u64, AlignedBuffer)> {
    coalesce_batch(items)
        .into_iter()
        .map(|(off, v)| {
            let mut ab = AlignedBuffer::new(v.len());
            ab.copy_from_slice(&v);
            (off, ab)
        })
        .collect()
}

/// Conservative starting point for the per-run HDD positioning cost (seek + rotation, 2.5" USB HDD).
pub const DRAIN_SEEK_US_INIT: u64 = 12_000;
/// Conservative starting point for sequential HDD write bandwidth.
pub const DRAIN_SEQ_BPS_INIT: u64 = 100_000_000;
const DRAIN_SEEK_US_RANGE: (u64, u64) = (100, 100_000);
const DRAIN_SEQ_BPS_RANGE: (u64, u64) = (5_000_000, 4_000_000_000);

/// Starting point of the drain model from a persisted calibration: each value is taken only if it
/// lies inside the range the calibration itself can produce, otherwise (0 = never calibrated,
/// corrupt or foreign value) the conservative initial value is used.
pub fn restore_drain_model(seek_us: u64, seq_bps: u64) -> (u64, u64) {
    let in_range = |v: u64, r: (u64, u64)| v >= r.0 && v <= r.1;
    let seek = if in_range(seek_us, DRAIN_SEEK_US_RANGE) { seek_us } else { DRAIN_SEEK_US_INIT };
    let bps = if in_range(seq_bps, DRAIN_SEQ_BPS_RANGE) { seq_bps } else { DRAIN_SEQ_BPS_INIT };
    (seek, bps)
}

/// Estimated microseconds to write `bytes` spread over `runs` separate extents to the HDD.
pub fn estimate_drain_us(bytes: u64, runs: u64, seek_us: u64, seq_bps: u64) -> u64 {
    let transfer_us = (bytes as u128 * 1_000_000 / seq_bps.max(DRAIN_SEQ_BPS_RANGE.0) as u128) as u64;
    runs.saturating_mul(seek_us).saturating_add(transfer_us)
}

/// Folds one measured flush (`runs` extents, `bytes`, `io_us` of HDD write + flush time) into the
/// drain cost model. Large-run batches calibrate the bandwidth, many-run batches the per-run cost;
/// mixed batches only update the term that dominates, so one equation never moves both unknowns.
pub fn calibrate_drain_model(seek_us: u64, seq_bps: u64, runs: u64, bytes: u64, io_us: u64) -> (u64, u64) {
    if runs == 0 || bytes == 0 || io_us == 0 {
        return (seek_us, seq_bps);
    }
    let ewma = |old: u64, sample: u64| (old * 3 + sample) / 4;
    let avg_run = bytes / runs;
    if avg_run >= 1024 * 1024 && bytes >= 4 * 1024 * 1024 {
        let seek_part = runs.saturating_mul(seek_us);
        // Only trust batches dominated by transfer: if the (estimated) positioning share is half
        // of the time or more, the remainder is too uncertain to measure bandwidth.
        if seek_part.saturating_mul(2) >= io_us {
            return (seek_us, seq_bps);
        }
        let xfer_us = io_us - seek_part;
        let sample = (bytes as u128 * 1_000_000 / xfer_us as u128) as u64;
        let bps = ewma(seq_bps, sample.clamp(DRAIN_SEQ_BPS_RANGE.0, DRAIN_SEQ_BPS_RANGE.1));
        return (seek_us, bps);
    }
    if runs >= 8 && avg_run <= 256 * 1024 {
        let xfer_us = (bytes as u128 * 1_000_000 / seq_bps.max(1) as u128) as u64;
        // Same for seeks: a batch that the current bandwidth estimate already explains (mostly)
        // by transfer says nothing reliable about positioning; never feed a zero sample.
        if xfer_us.saturating_mul(2) >= io_us {
            return (seek_us, seq_bps);
        }
        let sample = (io_us - xfer_us) / runs;
        let seek = ewma(seek_us, sample.clamp(DRAIN_SEEK_US_RANGE.0, DRAIN_SEEK_US_RANGE.1));
        return (seek, seq_bps);
    }
    (seek_us, seq_bps)
}

/// Number of seek-distance classes of the drain model. The positioning cost of one run depends
/// strongly on how far the head travels from the previous run: an LBA-sorted batch over a dense
/// 1 GiB region costs well under 1 ms per run, the same batch size spread over 32 GiB several ms.
/// One shared value learned on one density badly mispredicts the other.
pub const DRAIN_GAP_BUCKETS: usize = 10;
/// Batch size of the shutdown drain (`flush_all`): the drain-time estimate models exactly it.
pub const DRAIN_EST_BATCH_BYTES: usize = 32 * 1024 * 1024;
/// Upper bound of journal segments sampled per estimate refresh (bounds the journal lock time).
const DRAIN_SAMPLE_SEGMENTS: usize = 16 * 1024;
/// Minimum interval between two estimate refreshes on the write path.
const DRAIN_REFRESH_NS: u64 = 500_000_000;

pub type GapHist = [u64; DRAIN_GAP_BUCKETS];

/// Seek-distance class of a head movement of `gap` bytes: 0 below 16 KiB, then one class per
/// factor 4 (16 KiB, 64 KiB, ..., 256 MiB), the last class holds everything from 1 GiB on.
pub fn gap_bucket(gap: u64) -> usize {
    if gap < 16 * 1024 {
        return 0;
    }
    let log2 = 63 - gap.leading_zeros() as usize;
    ((log2 - 14) / 2 + 1).min(DRAIN_GAP_BUCKETS - 1)
}

/// Histogram of seek distances of one LBA-sorted batch of `(start, end)` extents (sorted by start,
/// may overlap or touch). Touching or overlapping extents form one run, every further run counts
/// its distance from the end of the previous one; the first run counts its distance from `head`
/// (the end of the previous batch), or the largest class when the head position is unknown.
/// Returns the histogram and the end of the last run (the new head position).
pub fn gap_histogram(sorted: &[(u64, u64)], head: Option<u64>) -> (GapHist, Option<u64>) {
    let mut hist = [0u64; DRAIN_GAP_BUCKETS];
    let mut prev_end: Option<u64> = None;
    for &(start, end) in sorted {
        match prev_end {
            Some(pe) if start <= pe => {
                prev_end = Some(pe.max(end));
                continue;
            }
            Some(pe) => hist[gap_bucket(start - pe)] += 1,
            None => match head {
                Some(h) => hist[gap_bucket(start.abs_diff(h))] += 1,
                None => hist[DRAIN_GAP_BUCKETS - 1] += 1,
            },
        }
        prev_end = Some(end);
    }
    (hist, prev_end.or(head))
}

/// Per-class run costs used for prediction from the learned ones (0 = not learned yet): an
/// unlearned class takes the nearest learned longer distance (or the conservative initial value),
/// and the costs never decrease with distance, so the model never assumes far seeks are cheaper.
pub fn effective_gap_costs(learned: &GapHist) -> GapHist {
    let mut eff = [DRAIN_SEEK_US_INIT; DRAIN_GAP_BUCKETS];
    let mut above = DRAIN_SEEK_US_INIT;
    for b in (0..DRAIN_GAP_BUCKETS).rev() {
        if learned[b] != 0 {
            above = learned[b];
        }
        eff[b] = if learned[b] != 0 { learned[b] } else { above };
    }
    for b in 1..DRAIN_GAP_BUCKETS {
        eff[b] = eff[b].max(eff[b - 1]);
    }
    eff
}

/// Predicted positioning time (µs) of the runs in `hist` with the per-class costs `eff`.
pub fn predicted_seek_us(hist: &GapHist, eff: &GapHist) -> u64 {
    hist.iter().zip(eff).fold(0u64, |acc, (&n, &c)| acc.saturating_add(n.saturating_mul(c)))
}

/// Restores persisted per-class costs: values outside the calibration range count as not learned.
pub fn restore_gap_costs(stored: &GapHist) -> GapHist {
    let mut out = [0u64; DRAIN_GAP_BUCKETS];
    for (o, &v) in out.iter_mut().zip(stored) {
        if v >= DRAIN_SEEK_US_RANGE.0 && v <= DRAIN_SEEK_US_RANGE.1 {
            *o = v;
        }
    }
    out
}

/// Folds one measured small-run batch (seek histogram `hist`, `bytes`, `io_us`) into the per-class
/// costs. One batch is one linear equation `sum(hist[b] * cost[b]) = positioning time` (measured
/// time minus transfer at `seq_bps`), so the costs are fitted by normalized least mean squares:
/// the prediction error is spread over the classes in proportion to their run counts. A batch the
/// costs already explain moves nothing (a mixed batch never pulls correct dense and sparse costs
/// toward its average, as one shared scaling ratio would), and batches with different mixes
/// separate the classes over time. A class becomes "learned" once it carried at least a quarter of
/// the predicted time; until then it keeps following its neighbours (`effective_gap_costs`).
/// Uses the same reliability rules as `calibrate_drain_model` (small runs, not transfer bound).
pub fn calibrate_gap_costs(learned: &mut GapHist, hist: &GapHist, seq_bps: u64, bytes: u64, io_us: u64) {
    let runs: u64 = hist.iter().sum();
    if runs < 8 || bytes == 0 || io_us == 0 || bytes / runs > 256 * 1024 {
        return;
    }
    let xfer_us = (bytes as u128 * 1_000_000 / seq_bps.max(1) as u128) as u64;
    if xfer_us.saturating_mul(2) >= io_us {
        return;
    }
    let eff = effective_gap_costs(learned);
    let predicted = predicted_seek_us(hist, &eff);
    if predicted == 0 {
        return;
    }
    let err = (io_us - xfer_us) as f64 - predicted as f64;
    let norm: f64 = hist.iter().map(|&n| n as f64 * n as f64).sum();
    for b in 0..DRAIN_GAP_BUCKETS {
        if hist[b] == 0 {
            continue;
        }
        let share = (hist[b] as f64 * eff[b] as f64) / predicted as f64;
        if learned[b] == 0 && share < 0.25 {
            continue;
        }
        // Step 1/4: a pure single-class batch moves its cost a quarter toward the measured value.
        let next = eff[b] as f64 + err * hist[b] as f64 / norm / 4.0;
        learned[b] = (next.round().max(0.0) as u64).clamp(DRAIN_SEEK_US_RANGE.0, DRAIN_SEEK_US_RANGE.1);
    }
}

/// Sorts each sampled batch by LBA and returns the summed seek histogram over all of them, with
/// the head moving on from batch to batch like in the real drain.
pub fn sampled_gap_histogram(batches: &mut [Vec<(u64, u64)>], head: Option<u64>) -> GapHist {
    let mut total = [0u64; DRAIN_GAP_BUCKETS];
    let mut head = head;
    for batch in batches.iter_mut() {
        batch.sort_unstable();
        let (h, end) = gap_histogram(batch, head);
        for (t, n) in total.iter_mut().zip(h) {
            *t += n;
        }
        head = end;
    }
    total
}

fn now_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

pub struct FlusherContext {
    pub hdd: Arc<dyn BlockDevice>,
    pub journal: Arc<WriteBackJournal>,
    pub read_cache: Arc<S3FifoCache>,
    pub sb_mgr: Arc<SuperblockManager>,
    pub sb_state: Arc<Mutex<Superblock>>,
    pub regions: Arc<RegionTracker>,
    /// Set whenever the resident set diverges from the persisted read-cache index.
    pub index_dirty: AtomicBool,
    pub policy: RwLock<EnginePolicy>,
    pub block_size: u64,
    pub fg_reads_in_flight: AtomicUsize,
    pub last_fg_read_ns: AtomicU64,
    pub last_write_ns: AtomicU64,
    pub paused: AtomicBool,
    pub paused_for_fg: AtomicBool,
    pub urgent: AtomicBool,
    pub flusher_sleeping: AtomicBool,
    pub wake: Arc<(Mutex<()>, Condvar)>,
    pub space_wait: (Mutex<()>, Condvar),
    pub bytes_flushed: AtomicU64,
    /// Batches flushed by the background flusher thread only: writer stall detection must not
    /// count other writers' inline flushes as background progress.
    pub bg_batches: AtomicU64,
    /// Writes admitted by `dirty_backpressure` while still over the soft dirty limit.
    pub bp_admitted_over_limit: AtomicU64,
    pub hdd_latency_ewma_us: AtomicU64,
    pub flusher_rate_bps: AtomicU64,
    /// Drain cost model: effective per-run positioning cost (µs) predicted for the current dirty
    /// set (refreshed from `drain_gap_costs` and a sample of the journal) and sequential bandwidth.
    pub drain_seek_us: AtomicU64,
    pub drain_seq_bps: AtomicU64,
    /// Learned per-run cost per seek-distance class (µs, 0 = not learned), see `gap_bucket`.
    pub drain_gap_costs: [AtomicU64; DRAIN_GAP_BUCKETS],
    /// HDD byte offset where the last flushed batch ended (`u64::MAX` = unknown).
    pub drain_head: AtomicU64,
    /// Time of the last estimate refresh (unix ns).
    pub drain_refresh_ns: AtomicU64,
    pub flush_lock: Mutex<()>,
    pub version_bump: Box<dyn Fn(u64) + Send + Sync>,
    pub promote_after_flush: Box<dyn Fn(u64) + Send + Sync>,
}

impl FlusherContext {
    pub fn record_hdd_latency_us(&self, us: u64) {
        let prev = self.hdd_latency_ewma_us.load(Ordering::Relaxed);
        let next = if prev == 0 { us } else { (prev * 7 + us) / 8 };
        self.hdd_latency_ewma_us.store(next, Ordering::Relaxed);
    }

    /// Snapshot of the learned per-class run costs.
    pub fn learned_gap_costs(&self) -> GapHist {
        std::array::from_fn(|b| self.drain_gap_costs[b].load(Ordering::Relaxed))
    }

    /// Re-predicts the effective per-run cost of the current dirty set: samples the oldest dirty
    /// extents in the batches the shutdown drain would form, sorts them like the flusher does and
    /// prices their seek distances with the learned per-class costs. Rate limited unless `force`.
    pub fn refresh_drain_cost(&self, force: bool) {
        let now = now_unix_ns();
        let last = self.drain_refresh_ns.load(Ordering::Relaxed);
        if !force {
            if now.saturating_sub(last) < DRAIN_REFRESH_NS {
                return;
            }
            if self
                .drain_refresh_ns
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
        } else {
            self.drain_refresh_ns.store(now, Ordering::Relaxed);
        }
        let mut batches = self.journal.sample_drain_extents(DRAIN_EST_BATCH_BYTES, DRAIN_SAMPLE_SEGMENTS);
        let head = match self.drain_head.load(Ordering::Relaxed) {
            u64::MAX => None,
            h => Some(h),
        };
        let hist = sampled_gap_histogram(&mut batches, head);
        // `dirty_runs` counts runs of whole blocks: price the sample per block run as well, so
        // several small writes inside one block are carried by the per-run cost.
        let bs = self.block_size.max(1);
        let mut block_runs = 0u64;
        for batch in &batches {
            let mut prev_last: Option<u64> = None;
            for &(start, end) in batch {
                let (first, last) = (start / bs, end.saturating_sub(1) / bs);
                if prev_last.is_none_or(|p| first > p + 1) {
                    block_runs += 1;
                }
                prev_last = Some(prev_last.map_or(last, |p| p.max(last)));
            }
        }
        if block_runs == 0 {
            // Empty sample (journal just drained): do not hold the rate-limit slot, so the first
            // write of the next burst prices it instead of reusing the previous regime's cost.
            let _ = self.drain_refresh_ns.compare_exchange(now, 0, Ordering::Relaxed, Ordering::Relaxed);
            return;
        }
        let eff = effective_gap_costs(&self.learned_gap_costs());
        let per_run = predicted_seek_us(&hist, &eff).div_ceil(block_runs);
        // Only the newest refresh publishes: a slower one sampled an older dirty set.
        if self.drain_refresh_ns.load(Ordering::Relaxed) == now {
            self.drain_seek_us.store(per_run.clamp(1, DRAIN_SEEK_US_RANGE.1), Ordering::Relaxed);
        }
    }

    /// Estimated microseconds to drain the current dirty set to the HDD.
    pub fn est_drain_us(&self) -> u64 {
        self.refresh_drain_cost(false);
        let (bytes, runs) = self.journal.dirty_extent_stats();
        self.est_drain_us_for(bytes, runs)
    }

    fn est_drain_us_for(&self, bytes: u64, runs: u64) -> u64 {
        estimate_drain_us(
            bytes,
            runs,
            self.drain_seek_us.load(Ordering::Relaxed),
            self.drain_seq_bps.load(Ordering::Relaxed),
        )
    }

    /// Drain-time limit in µs from the policy (`None` = disabled).
    pub fn drain_limit_us(pol: &EnginePolicy) -> Option<u64> {
        (pol.max_dirty_drain_secs > 0).then(|| pol.max_dirty_drain_secs as u64 * 1_000_000)
    }

    /// True if dirty data must not grow further: byte limit or estimated drain time reached.
    pub fn dirty_over_limit(&self, max_dirty_bytes: u64, drain_limit_us: Option<u64>) -> bool {
        if drain_limit_us.is_some() {
            self.refresh_drain_cost(false);
        }
        let (bytes, runs) = self.journal.dirty_extent_stats();
        bytes >= max_dirty_bytes || drain_limit_us.is_some_and(|lim| self.est_drain_us_for(bytes, runs) >= lim)
    }

    /// Lock-free fast-path wakeup for the background flusher when new writes arrive.
    pub fn notify_flusher(&self) {
        if self.flusher_sleeping.load(Ordering::SeqCst) {
            let _g = self.wake.0.lock();
            self.wake.1.notify_one();
        }
    }

    /// Unconditionally wakes the background flusher (even while holding in a defer-write window).
    pub fn wake_flusher(&self) {
        let _g = self.wake.0.lock();
        self.wake.1.notify_all();
    }

    /// Signals urgent high-pressure draining (e.g. journal >= 70% full or writer backpressure).
    pub fn signal_urgent(&self) {
        self.urgent.store(true, Ordering::SeqCst);
        let _g = self.wake.0.lock();
        self.wake.1.notify_all();
    }

    /// Waits briefly for the background flusher to complete a batch and reclaim journal space.
    pub fn wait_for_space(&self, timeout: Duration) {
        let mut g = self.space_wait.0.lock();
        self.space_wait.1.wait_for(&mut g, timeout);
    }

    /// Flushes one batch from the journal to the HDD. Returns `true` if a batch was flushed.
    pub fn flush_one_batch(&self, max_bytes: usize, yield_on_fg: bool) -> io::Result<bool> {
        let _fg = self.flush_lock.lock();
        if yield_on_fg && self.fg_reads_in_flight.load(Ordering::Relaxed) > 0 {
            self.paused_for_fg.store(true, Ordering::Relaxed);
            return Ok(false);
        }
        let Some(batch) = self.journal.peek_batch(max_bytes)? else {
            self.paused_for_fg.store(false, Ordering::Relaxed);
            self.urgent.store(false, Ordering::Relaxed);
            return Ok(false);
        };
        let runs = coalesce_batch_aligned(&batch.items);
        if !runs.is_empty() {
            // Mark every touched region durably before the HDD changes, and keep the write registered
            // until the affected cache blocks are invalidated below.
            let ranges: Vec<(u64, u64)> = runs.iter().map(|(off, buf)| (*off, buf.len() as u64)).collect();
            let _hdd_write = self.regions.begin_hdd_write(&ranges)?;
            let t0 = Instant::now();
            let mut total_bytes = 0u64;
            let mut io_us = 0u64;
            // Submit LBA-sorted aligned runs in pipelined sub-batches (up to 4 runs / ~8-16 MiB
            // per NCQ wave) so the HDD stays 100% streaming while foreground reads can still
            // interleave promptly between waves when `yield_on_fg` is enabled.
            const SUB_BATCH_RUNS: usize = 4;
            for wave in runs.chunks(SUB_BATCH_RUNS) {
                if yield_on_fg && self.fg_reads_in_flight.load(Ordering::Relaxed) > 0 {
                    self.paused_for_fg.store(true, Ordering::Relaxed);
                    // Wait briefly for in-flight foreground read to finish before next HDD wave.
                    for _ in 0..8 {
                        if self.fg_reads_in_flight.load(Ordering::Relaxed) == 0 {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    self.paused_for_fg.store(false, Ordering::Relaxed);
                }
                let ops: Vec<(u64, &[u8])> =
                    wave.iter().map(|(off, buf)| (*off, buf.as_ref())).collect();
                let wave_bytes: u64 = ops.iter().map(|(_, d)| d.len() as u64).sum();
                let io_t = Instant::now();
                self.hdd.write_batch(&ops)?;
                let per_op_us =
                    (io_t.elapsed().as_micros() as u64) / (ops.len().max(1) as u64);
                self.record_hdd_latency_us(per_op_us.max(1));
                io_us += io_t.elapsed().as_micros() as u64;
                total_bytes += wave_bytes;
            }
            let fl_t = Instant::now();
            self.hdd.flush()?;
            io_us += fl_t.elapsed().as_micros() as u64;
            // `coalesce_batch` splits long contiguous data into adjacent MAX_COALESCED_WRITE
            // chunks: `gap_histogram` merges touching extents, so only real discontinuities
            // count, each in the class of the distance the head travelled to reach it.
            let extents: Vec<(u64, u64)> =
                runs.iter().map(|(off, buf)| (*off, *off + buf.as_ref().len() as u64)).collect();
            let head = match self.drain_head.load(Ordering::Relaxed) {
                u64::MAX => None,
                h => Some(h),
            };
            let (hist, end) = gap_histogram(&extents, head);
            if let Some(e) = end {
                self.drain_head.store(e, Ordering::Relaxed);
            }
            let seek_runs: u64 = hist.iter().sum();
            let bps_now = self.drain_seq_bps.load(Ordering::Relaxed);
            let mut learned = self.learned_gap_costs();
            // Bandwidth: large-run batches, with the positioning share priced per distance class.
            let predicted = predicted_seek_us(&hist, &effective_gap_costs(&learned));
            let (_, bps) = calibrate_drain_model(
                predicted / seek_runs.max(1),
                bps_now,
                seek_runs,
                total_bytes,
                io_us,
            );
            // Positioning: small-run batches, per distance class.
            calibrate_gap_costs(&mut learned, &hist, bps_now, total_bytes, io_us);
            for (slot, v) in self.drain_gap_costs.iter().zip(learned) {
                slot.store(v, Ordering::Relaxed);
            }
            self.drain_seq_bps.store(bps, Ordering::Relaxed);
            self.bytes_flushed.fetch_add(total_bytes, Ordering::Relaxed);
            let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
            self.flusher_rate_bps.store((total_bytes as f64 / elapsed) as u64, Ordering::Relaxed);

            // Invalidate read-cache blocks covered by the flushed writes.
            for item in &batch.items {
                if item.data.is_empty() {
                    continue;
                }
                let b0 = item.hdd_offset / self.block_size;
                let b1 = (item.hdd_offset + item.data.len() as u64 - 1) / self.block_size;
                for b in b0..=b1 {
                    (self.version_bump)(b);
                    if self.read_cache.invalidate(b) {
                        self.index_dirty.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        let write_to_read = self.policy.read().write_to_read_promotion;

        // Persist flushed_seq + journal_head in the alternating superblock BEFORE reclaiming ring space.
        let comp = self.journal.plan_completion(&batch);
        {
            let mut sb = self.sb_state.lock();
            sb.flushed_seq = comp.flushed_seq;
            sb.journal_head = comp.head_l;
            // Persist the drain calibration so a restart does not fall back to the initial values.
            // `drain_seek_us` is only the legacy single-value fallback (the per-class costs are
            // the model): keep it inside the range `restore_drain_model` accepts.
            sb.drain_seek_us = self
                .drain_seek_us
                .load(Ordering::Relaxed)
                .clamp(DRAIN_SEEK_US_RANGE.0, DRAIN_SEEK_US_RANGE.1);
            sb.drain_seq_bps = self.drain_seq_bps.load(Ordering::Relaxed);
            sb.drain_gap_costs = self.learned_gap_costs();
            self.sb_mgr.write(&mut sb)?;
        }
        let raw_hits = self.journal.complete(&batch, &comp);
        // The model (and the dirty set) changed: re-predict the per-run cost right away.
        self.refresh_drain_cost(true);
        if !self.journal.has_dirty() || self.journal.fill_pct() < 50.0 {
            self.urgent.store(false, Ordering::Relaxed);
        }
        // Wake any foreground writer waiting on journal space immediately.
        {
            let _sg = self.space_wait.0.lock();
            self.space_wait.1.notify_all();
        }

        if write_to_read && !raw_hits.is_empty() {
            let mut promo_blocks: Vec<u64> = Vec::with_capacity(raw_hits.len());
            for (off, len) in raw_hits {
                if len == 0 {
                    continue;
                }
                let b0 = off / self.block_size;
                let b1 = (off + len as u64 - 1) / self.block_size;
                for b in b0..=b1 {
                    promo_blocks.push(b);
                }
            }
            promo_blocks.sort_unstable();
            promo_blocks.dedup();
            for b in promo_blocks {
                (self.promote_after_flush)(b);
            }
        }
        self.paused_for_fg.store(false, Ordering::Relaxed);
        Ok(true)
    }

    /// Drains all dirty batches from the journal to the HDD using large 32 MiB elevator-sorted
    /// sweeps. Returns `Ok(true)` if at least one batch was flushed, or `Ok(false)` if the
    /// journal was already completely clean.
    pub fn flush_all(&self) -> io::Result<bool> {
        let mut flushed_any = false;
        while self.flush_one_batch(32 * 1024 * 1024, false)? {
            flushed_any = true;
        }
        Ok(flushed_any)
    }

    /// Drains the journal like [`Self::flush_all`] but stops once `budget` has elapsed. Whatever is
    /// left stays safely in the SSD journal and is replayed on the next start.
    pub fn flush_within(&self, budget: Duration) -> io::Result<()> {
        // Small batches: a batch of scattered 4 KiB writes can take an HDD several seconds.
        const BATCH_BYTES: usize = 4 * 1024 * 1024;
        let deadline = Instant::now() + budget;
        while Instant::now() < deadline && self.flush_one_batch(BATCH_BYTES, false)? {}
        Ok(())
    }
}

pub struct TrickleFlusher {
    ctx: Arc<FlusherContext>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl TrickleFlusher {
    pub fn start(ctx: Arc<FlusherContext>, fg_idle_gap: Duration) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let c = ctx.clone();
        let st = stop.clone();
        let thread = std::thread::Builder::new()
            .name("owc-flusher".into())
            .spawn(move || Self::run(c, st, fg_idle_gap))?;
        Ok(TrickleFlusher { ctx, stop, thread: Some(thread) })
    }

    pub fn notify(&self) {
        self.ctx.notify_flusher();
    }

    pub fn context(&self) -> &Arc<FlusherContext> {
        &self.ctx
    }

    fn wait_interruptible(ctx: &FlusherContext, stop: &AtomicBool, dur: Duration) {
        if dur.is_zero() || stop.load(Ordering::SeqCst) {
            return;
        }
        let mut g = ctx.wake.0.lock();
        if stop.load(Ordering::SeqCst) {
            return;
        }
        ctx.flusher_sleeping.store(true, Ordering::SeqCst);
        ctx.wake.1.wait_for(&mut g, dur);
        ctx.flusher_sleeping.store(false, Ordering::Release);
    }

    /// Sleeps during a defer-write hold window without marking `flusher_sleeping = true`, so
    /// routine foreground writes do not churn-wake the flusher on every I/O while `signal_urgent`,
    /// `wake_flusher` (policy/profile changes, full UNMAP), and `stop` still wake it immediately.
    fn wait_defer(ctx: &FlusherContext, stop: &AtomicBool, dur: Duration) {
        if dur.is_zero() || stop.load(Ordering::SeqCst) {
            return;
        }
        let mut g = ctx.wake.0.lock();
        if stop.load(Ordering::SeqCst) {
            return;
        }
        ctx.wake.1.wait_for(&mut g, dur);
    }

    fn run(ctx: Arc<FlusherContext>, stop: Arc<AtomicBool>, fg_idle_gap: Duration) {
        const MICRO_COALESCE_NS: u64 = 4_000_000; // 4 ms micro-burst coalescing for tiny writes
        const MICRO_COALESCE_BYTES: u64 = 512 * 1024;
        const FG_RECENT_NS: u64 = 250_000_000; // 250 ms foreground-read contention window
        const DEFER_HIGH_WATER_FILL_PCT: f64 = 50.0;
        const DEFER_POLL_SLICE: Duration = Duration::from_millis(250);

        while !stop.load(Ordering::SeqCst) {
            if ctx.paused.load(Ordering::Relaxed) || !ctx.journal.has_dirty() {
                ctx.paused_for_fg.store(false, Ordering::Relaxed);
                let mut g = ctx.wake.0.lock();
                ctx.flusher_sleeping.store(true, Ordering::SeqCst);
                if !stop.load(Ordering::SeqCst)
                    && (ctx.paused.load(Ordering::Relaxed) || !ctx.journal.has_dirty())
                {
                    ctx.wake.1.wait_for(&mut g, Duration::from_millis(500));
                }
                ctx.flusher_sleeping.store(false, Ordering::Release);
                continue;
            }
            let fill = ctx.journal.fill_pct();
            let pol = ctx.policy.read().clone();
            // Treat a dirty set that already needs >= 3/4 of the drain budget as urgent, so the
            // flusher sweeps at full speed before writers hit the backpressure limit.
            if FlusherContext::drain_limit_us(&pol).is_some_and(|lim| ctx.est_drain_us() >= lim / 4 * 3) {
                ctx.urgent.store(true, Ordering::Relaxed);
            }
            let urgent = ctx.urgent.load(Ordering::Relaxed);

            // Defer-write hold window: hold dirty overlays in the crash-safe SSD journal until the
            // oldest live write reaches `defer_write_secs`, so repeated overwrites coalesce into a
            // single final HDD write and short-lived temp files drop via UNMAP before hitting HDD.
            // Bypass immediately under pressure (urgent, >=50% journal fill, >=50% max dirty or
            // >=50% of the drain-time budget),
            // when all overlays were UNMAP'd (reclaim ring with 0 HDD writes), or after recovery.
            if !urgent
                && pol.defer_write_secs > 0
                && fill < DEFER_HIGH_WATER_FILL_PCT
                && ctx.journal.dirty_bytes() < pol.max_dirty_bytes / 2
                && FlusherContext::drain_limit_us(&pol).is_none_or(|lim| ctx.est_drain_us() < lim / 2)
            {
                if let Some(Some(oldest)) = ctx.journal.oldest_live_written_at() {
                    let defer = Duration::from_secs(pol.defer_write_secs as u64);
                    let elapsed = oldest.elapsed();
                    if elapsed < defer {
                        ctx.paused_for_fg.store(false, Ordering::Relaxed);
                        Self::wait_defer(&ctx, &stop, (defer - elapsed).min(DEFER_POLL_SLICE));
                        continue;
                    }
                }
            }

            if !urgent && ctx.fg_reads_in_flight.load(Ordering::Relaxed) > 0 {
                ctx.paused_for_fg.store(true, Ordering::Relaxed);
                Self::wait_interruptible(&ctx, &stop, Duration::from_millis(2));
                continue;
            }
            let now_ns = now_unix_ns();
            let last_fg_ns = ctx.last_fg_read_ns.load(Ordering::Relaxed);
            if !urgent && last_fg_ns > 0 && !fg_idle_gap.is_zero() {
                if now_ns.saturating_sub(last_fg_ns) < fg_idle_gap.as_nanos() as u64 {
                    ctx.paused_for_fg.store(true, Ordering::Relaxed);
                    Self::wait_interruptible(&ctx, &stop, Duration::from_millis(2));
                    continue;
                }
            }

            // For tiny <512 KiB write bursts when not urgent, wait up to 4 ms so consecutive
            // small writes coalesce into one sequential HDD sweep + single flush barrier.
            if !urgent && ctx.journal.dirty_bytes() < MICRO_COALESCE_BYTES {
                let last_w = ctx.last_write_ns.load(Ordering::Relaxed);
                if last_w > 0 && now_ns.saturating_sub(last_w) < MICRO_COALESCE_NS {
                    Self::wait_interruptible(&ctx, &stop, Duration::from_millis(4));
                    continue;
                }
            }

            let smr_slow =
                ctx.hdd_latency_ewma_us.load(Ordering::Relaxed) > pol.smr_latency_threshold_us;
            let fg_recent = last_fg_ns > 0 && now_ns.saturating_sub(last_fg_ns) < FG_RECENT_NS;

            let (batch_bytes, pause_ms, pace_bw) = if smr_slow {
                // SMR garbage-collection protection: smaller sweeps + breathing room.
                let b = if urgent || fill > 80.0 {
                    2 * 1024 * 1024
                } else if fill >= 40.0 {
                    1024 * 1024
                } else {
                    512 * 1024
                };
                let p = if urgent || fill > 80.0 { 5 } else { 20 };
                (b, p, true)
            } else if fg_recent && !urgent {
                // Foreground reads active recently: keep sweeps modest so read latency stays low.
                let b = if fill > 75.0 {
                    4 * 1024 * 1024
                } else if fill >= 40.0 {
                    2 * 1024 * 1024
                } else {
                    512 * 1024
                };
                let p = if fill > 75.0 { 0 } else { 5 };
                (b, p, true)
            } else {
                // HDD is idle (or under write backpressure): stream large elevator-sorted sweeps
                // at full native HDD speed with zero artificial sleep so dirty data drains fast
                // and sustained writes never hit a 0 MB/s cliff.
                let b = if urgent || fill > 60.0 {
                    16 * 1024 * 1024
                } else if fill >= 20.0 {
                    8 * 1024 * 1024
                } else {
                    4 * 1024 * 1024
                };
                (b, 0u64, false)
            };

            // Cap background batch to at most half the journal ring so the writer can keep
            // streaming into the other half (double-buffering) instead of hitting StorageFull.
            let half_ring = (ctx.journal.capacity() / 2) as usize;
            let batch_bytes = if half_ring >= 256 * 1024 {
                batch_bytes.min(half_ring)
            } else {
                batch_bytes
            };

            let t0 = Instant::now();
            match ctx.flush_one_batch(batch_bytes, !urgent) {
                Ok(true) => {
                    ctx.bg_batches.fetch_add(1, Ordering::Relaxed);
                    if pace_bw {
                        let bw_pct = if fill > 80.0 {
                            pol.flusher_max_bw_pct
                        } else if fill >= 40.0 {
                            (pol.flusher_min_bw_pct + pol.flusher_max_bw_pct) / 2
                        } else {
                            pol.flusher_min_bw_pct
                        }
                        .clamp(10, 100);
                        let io_ms = t0.elapsed().as_millis() as u64;
                        let duty_sleep = io_ms * (100 - bw_pct as u64) / bw_pct as u64;
                        let sleep_ms = pause_ms.max(duty_sleep).min(60);
                        if sleep_ms > 0 && !stop.load(Ordering::SeqCst) && !ctx.urgent.load(Ordering::Relaxed) {
                            Self::wait_interruptible(&ctx, &stop, Duration::from_millis(sleep_ms));
                        }
                    }
                }
                Ok(false) => {
                    Self::wait_interruptible(&ctx, &stop, Duration::from_millis(5));
                }
                Err(_) => {
                    Self::wait_interruptible(&ctx, &stop, Duration::from_millis(25));
                }
            }
        }
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        {
            let _g = self.ctx.wake.0.lock();
            self.ctx.wake.1.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for TrickleFlusher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        {
            let _g = self.ctx.wake.0.lock();
            self.ctx.wake.1.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_estimate_combines_seeks_and_transfer() {
        // 1000 scattered runs at 12 ms + 4 MB at 100 MB/s = 12 s + 0.04 s
        assert_eq!(estimate_drain_us(4_000_000, 1000, 12_000, 100_000_000), 12_040_000);
        // purely sequential 9 GB at 100 MB/s = 90 s
        assert_eq!(estimate_drain_us(9_000_000_000, 1, 0, 100_000_000), 90_000_000);
        assert_eq!(estimate_drain_us(0, 0, 12_000, 100_000_000), 0);
        assert_eq!(estimate_drain_us(1, u64::MAX, u64::MAX, 0), u64::MAX);
    }

    #[test]
    fn drain_calibration_skips_unreliable_samples() {
        let (seek, bps) = (DRAIN_SEEK_US_INIT, DRAIN_SEQ_BPS_INIT);
        // Bandwidth batch whose estimated seek share is >= half the time: unchanged (the old
        // floor at io/2 inflated the sample up to 2x here).
        assert_eq!(calibrate_drain_model(seek, bps, 4, 16 << 20, 30_000), (seek, bps));
        // Seek batch fully explained by transfer at the current bandwidth: unchanged instead of
        // a zero sample that would drag the seek cost to the floor.
        assert_eq!(calibrate_drain_model(seek, 5_000_000, 8, 32 * 1024, 800), (seek, 5_000_000));
        // A transfer-dominated batch still calibrates without a floor: 16 MiB, one run, 12 ms
        // seek + ~112 ms transfer -> sample ~150 MB/s.
        let (_, b) = calibrate_drain_model(seek, bps, 1, 16 << 20, 12_000 + 111_848);
        let want = (bps * 3 + 150_000_000) / 4;
        assert!(b.abs_diff(want) < 100_000, "bps {b} want ~{want}");
    }

    #[test]
    fn restored_drain_model_rejects_implausible_values() {
        assert_eq!(restore_drain_model(0, 0), (DRAIN_SEEK_US_INIT, DRAIN_SEQ_BPS_INIT));
        assert_eq!(restore_drain_model(2_700, 200_000_000), (2_700, 200_000_000));
        assert_eq!(restore_drain_model(50, 200_000_000), (DRAIN_SEEK_US_INIT, 200_000_000));
        assert_eq!(restore_drain_model(2_700, u64::MAX), (2_700, DRAIN_SEQ_BPS_INIT));
    }

    #[test]
    fn drain_calibration_converges_and_separates_terms() {
        let (mut seek, mut bps) = (DRAIN_SEEK_US_INIT, DRAIN_SEQ_BPS_INIT);
        // Random 4 KiB batches on a disk with 5 ms per run and 150 MB/s.
        for _ in 0..40 {
            let (runs, bytes) = (2048u64, 2048 * 4096u64);
            let io = runs * 5_000 + bytes * 1_000_000 / 150_000_000;
            (seek, bps) = calibrate_drain_model(seek, bps, runs, bytes, io);
        }
        assert!((4_800..=5_300).contains(&seek), "seek {seek}");
        assert_eq!(bps, DRAIN_SEQ_BPS_INIT, "small-run batches must not move bandwidth");
        // Sequential 16 MiB batches in 4 MiB runs.
        for _ in 0..40 {
            let (runs, bytes) = (4u64, 16 * 1024 * 1024u64);
            let io = runs * 5_000 + bytes * 1_000_000 / 150_000_000;
            (seek, bps) = calibrate_drain_model(seek, bps, runs, bytes, io);
        }
        assert!((140_000_000..=160_000_000).contains(&bps), "bps {bps}");
        assert!((4_800..=5_300).contains(&seek), "large-run batches must not move seek");
        // Degenerate inputs never move the model; samples are clamped.
        assert_eq!(calibrate_drain_model(seek, bps, 0, 0, 0), (seek, bps));
        let (s2, _) = calibrate_drain_model(seek, bps, 100, 409_600, u64::MAX / 2);
        assert!(s2 <= 100_000);
    }

    #[test]
    fn gap_buckets_and_histogram() {
        assert_eq!(gap_bucket(0), 0);
        assert_eq!(gap_bucket(16 * 1024 - 1), 0);
        assert_eq!(gap_bucket(16 * 1024), 1);
        assert_eq!(gap_bucket(64 * 1024), 2);
        assert_eq!(gap_bucket(128 * 1024), 2);
        assert_eq!(gap_bucket(4 << 20), 5);
        assert_eq!(gap_bucket(1 << 30), 9);
        assert_eq!(gap_bucket(u64::MAX), 9);
        // Touching and overlapping extents are one run; head distance prices the first run.
        let ext = [(0, 4096), (4096, 8192), (6000, 9000), (1 << 20, (1 << 20) + 4096)];
        let (h, end) = gap_histogram(&ext, Some(0));
        assert_eq!(h[0], 1, "first run at the head");
        assert_eq!(h[gap_bucket((1 << 20) - 9000)], 1);
        assert_eq!(h.iter().sum::<u64>(), 2);
        assert_eq!(end, Some((1 << 20) + 4096));
        let (h, _) = gap_histogram(&ext, None);
        assert_eq!(h[DRAIN_GAP_BUCKETS - 1], 1, "unknown head = farthest class");
        assert_eq!(gap_histogram(&[], Some(7)), ([0; DRAIN_GAP_BUCKETS], Some(7)));
    }

    #[test]
    fn effective_costs_fill_upwards_and_never_decrease() {
        assert_eq!(effective_gap_costs(&[0; DRAIN_GAP_BUCKETS]), [DRAIN_SEEK_US_INIT; DRAIN_GAP_BUCKETS]);
        let mut l = [0; DRAIN_GAP_BUCKETS];
        l[2] = 800;
        l[3] = 600; // noise below a shorter class is lifted
        l[5] = 3_500;
        let e = effective_gap_costs(&l);
        assert_eq!(&e[..6], &[800, 800, 800, 800, 3_500, 3_500]);
        assert_eq!(e[9], DRAIN_SEEK_US_INIT, "unlearned far classes stay conservative");
        assert_eq!(restore_gap_costs(&[0, 50, 800, u64::MAX, 0, 0, 0, 0, 0, 0])[..4], [0, 0, 800, 0]);
    }

    /// Regression (ThinkPad 22.12.2026): a dense workload taught the single shared seek cost
    /// ~0.8 ms; a following sparse burst over 32 GiB really cost ~3.5 ms per run, so the stop took
    /// twice the estimate. Per-class costs learn both regimes and price each one correctly.
    #[test]
    fn per_class_costs_separate_dense_and_sparse_regimes() {
        let bps = 150_000_000u64;
        let batch = |gap: u64, n: u64| {
            let mut h = [0u64; DRAIN_GAP_BUCKETS];
            h[gap_bucket(gap)] = n;
            h
        };
        let mut learned = [0u64; DRAIN_GAP_BUCKETS];
        let (runs, bytes) = (8192u64, 8192 * 4096u64);
        let xfer = bytes * 1_000_000 / bps;
        // Dense: 1 GiB region, 32 MiB batches -> ~128 KiB gaps at 800 µs.
        let dense = batch(128 << 10, runs);
        for _ in 0..30 {
            calibrate_gap_costs(&mut learned, &dense, bps, bytes, runs * 800 + xfer);
        }
        let eff = effective_gap_costs(&learned);
        assert!((750..=850).contains(&eff[gap_bucket(128 << 10)]), "dense {}", eff[2]);
        // The sparse class is still unlearned: conservative, not the dense value.
        let sparse = batch(4 << 20, runs);
        assert_eq!(predicted_seek_us(&sparse, &eff) / runs, DRAIN_SEEK_US_INIT);
        for _ in 0..30 {
            calibrate_gap_costs(&mut learned, &sparse, bps, bytes, runs * 3_500 + xfer);
        }
        let eff = effective_gap_costs(&learned);
        let per_sparse = predicted_seek_us(&sparse, &eff) / runs;
        let per_dense = predicted_seek_us(&dense, &eff) / runs;
        assert!((3_300..=3_700).contains(&per_sparse), "sparse {per_sparse}");
        assert!((750..=850).contains(&per_dense), "dense must keep its own cost: {per_dense}");
        // Transfer-bound and large-run batches never move the costs.
        let before = learned;
        calibrate_gap_costs(&mut learned, &dense, bps, bytes, xfer);
        calibrate_gap_costs(&mut learned, &batch(4 << 20, 4), bps, 16 << 20, 1_000_000);
        assert_eq!(learned, before);

        // Mixed batches (review 70840904): batches the learned costs explain must not pull the
        // dense and the sparse class toward the batch average (one shared ratio did: 90/10 drove
        // dense to ~0.3 ms and sparse to ~8 ms).
        let (d, sp) = (gap_bucket(128 << 10), gap_bucket(4 << 20));
        for dense_runs in [runs / 2, runs * 9 / 10] {
            let mut mix = [0u64; DRAIN_GAP_BUCKETS];
            mix[d] = dense_runs;
            mix[sp] = runs - dense_runs;
            let io = mix[d] * 800 + mix[sp] * 3_500 + xfer;
            for _ in 0..60 {
                calibrate_gap_costs(&mut learned, &mix, bps, bytes, io);
            }
            let eff = effective_gap_costs(&learned);
            assert!((750..=850).contains(&eff[d]), "dense after mix {dense_runs}: {}", eff[d]);
            assert!((3_300..=3_700).contains(&eff[sp]), "sparse after mix {dense_runs}: {}", eff[sp]);
        }
    }

    /// Only mixed batches (random writes spread their gaps over several classes): alternating
    /// mixes still separate the classes instead of collapsing them to one average.
    #[test]
    fn mixed_batches_separate_classes() {
        let bps = 150_000_000u64;
        let (d, sp) = (gap_bucket(128 << 10), gap_bucket(4 << 20));
        let (runs, bytes) = (8192u64, 8192 * 4096u64);
        let xfer = bytes * 1_000_000 / bps;
        let mut learned = [0u64; DRAIN_GAP_BUCKETS];
        for i in 0..400 {
            let dense_runs = if i % 2 == 0 { runs * 7 / 10 } else { runs * 3 / 10 };
            let mut mix = [0u64; DRAIN_GAP_BUCKETS];
            mix[d] = dense_runs;
            mix[sp] = runs - dense_runs;
            calibrate_gap_costs(&mut learned, &mix, bps, bytes, mix[d] * 800 + mix[sp] * 3_500 + xfer);
        }
        let eff = effective_gap_costs(&learned);
        assert!((650..=950).contains(&eff[d]), "dense {}", eff[d]);
        assert!((3_200..=3_800).contains(&eff[sp]), "sparse {}", eff[sp]);
    }

    #[test]
    fn sampled_histogram_sorts_batches_and_carries_the_head() {
        let mut batches = vec![vec![(8 << 20, (8 << 20) + 4096), (0, 4096)], vec![(4096, 8192)]];
        let h = sampled_gap_histogram(&mut batches, Some(0));
        // batch 1 sorted: 0 (at head), 8 MiB (gap ~8 MiB); batch 2: back to 4 KiB (gap ~8 MiB).
        assert_eq!(h[0], 1);
        assert_eq!(h[gap_bucket(8 << 20)], 2);
        assert_eq!(batches[0][0].0, 0, "sorted in place");
    }

    #[test]
    fn coalesce_preserves_sequence_order_and_sorts_by_lba() {
        let items = vec![
            BatchItem { seq: 1, hdd_offset: 8192, data: vec![1u8; 4096], read_after_write: false },
            BatchItem { seq: 2, hdd_offset: 0, data: vec![2u8; 4096], read_after_write: false },
            // Newer write overlaps both previous regions:
            BatchItem { seq: 3, hdd_offset: 2048, data: vec![3u8; 8192], read_after_write: false },
        ];
        let runs = coalesce_batch(&items);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].0, 0);
        assert_eq!(runs[0].1.len(), 12288);
        assert!(runs[0].1[0..2048].iter().all(|&b| b == 2));
        assert!(runs[0].1[2048..10240].iter().all(|&b| b == 3));
        assert!(runs[0].1[10240..12288].iter().all(|&b| b == 1));
    }
}

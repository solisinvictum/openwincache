//! Virtual HDD / SSD used for all development and testing. Nothing here touches a real disk:
//! storage is an in-memory image or an auto-deleted `tempfile` (delete-on-close).

use crate::traits::{BlockDevice, CacheStore};
use parking_lot::{Mutex, RwLock};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::windows::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SECTOR: usize = 512;
/// Allocation unit of `Backing::Sparse`.
const SPARSE_CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backing {
    Memory,
    TempFile,
    /// In-memory image that only stores chunks that were written (unwritten ranges read as zeroes),
    /// so multi-TiB disks can be simulated. Has no volatile write cache, and full-image snapshots
    /// (`snapshot_committed`) are only usable at small capacities.
    Sparse,
}

/// Crash / fault injection shared between a device and the test harness.
pub struct FaultController {
    crashed: AtomicBool,
    fail_after: AtomicI64,
}

impl FaultController {
    pub fn new() -> Arc<Self> {
        Arc::new(FaultController { crashed: AtomicBool::new(false), fail_after: AtomicI64::new(-1) })
    }
    /// After `n` more successful writes, the next write "crashes" the device (and is lost).
    pub fn fail_after_writes(&self, n: i64) {
        self.fail_after.store(n, Ordering::SeqCst);
    }
    pub fn crash_now(&self) {
        self.crashed.store(true, Ordering::SeqCst);
    }
    pub fn is_crashed(&self) -> bool {
        self.crashed.load(Ordering::SeqCst)
    }
    pub fn revive(&self) {
        self.crashed.store(false, Ordering::SeqCst);
        self.fail_after.store(-1, Ordering::SeqCst);
    }
    fn check_alive(&self) -> io::Result<()> {
        if self.is_crashed() {
            Err(io::Error::other("virtual device crashed"))
        } else {
            Ok(())
        }
    }
    fn on_write(&self) -> io::Result<()> {
        self.check_alive()?;
        loop {
            let v = self.fail_after.load(Ordering::SeqCst);
            if v < 0 {
                return Ok(());
            }
            if v == 0 {
                self.crash_now();
                return Err(io::Error::other("virtual device crashed (fail_after_writes)"));
            }
            if self.fail_after.compare_exchange(v, v - 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return Ok(());
            }
        }
    }
}

struct VolState {
    persisted: Vec<u8>,
    pending: Vec<(u64, Vec<u8>)>,
}

/// Byte image with an optional volatile write cache (writes only become durable on `flush`).
struct Image {
    capacity: u64,
    mem: Option<RwLock<Vec<u8>>>,
    file: Option<File>,
    sparse: Option<RwLock<HashMap<u64, Box<[u8]>>>>,
    vol: Option<Mutex<VolState>>,
}

impl Image {
    fn new(capacity: u64, backing: Backing, volatile: bool) -> io::Result<Self> {
        match backing {
            Backing::Memory => Ok(Image {
                capacity,
                mem: Some(RwLock::new(vec![0u8; capacity as usize])),
                file: None,
                sparse: None,
                vol: volatile.then(|| {
                    Mutex::new(VolState { persisted: vec![0u8; capacity as usize], pending: Vec::new() })
                }),
            }),
            Backing::TempFile => {
                let f = tempfile::tempfile()?;
                f.set_len(capacity)?;
                Ok(Image { capacity, mem: None, file: Some(f), sparse: None, vol: None })
            }
            Backing::Sparse => {
                if volatile {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "volatile_write_cache requires Backing::Memory",
                    ));
                }
                Ok(Image { capacity, mem: None, file: None, sparse: Some(RwLock::new(HashMap::new())), vol: None })
            }
        }
    }

    fn check(&self, off: u64, len: usize) -> io::Result<()> {
        if off.checked_add(len as u64).map_or(true, |e| e > self.capacity) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "access beyond end of device"));
        }
        Ok(())
    }

    fn read(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.check(off, buf.len())?;
        if let Some(m) = &self.mem {
            let g = m.read();
            buf.copy_from_slice(&g[off as usize..off as usize + buf.len()]);
        } else if let Some(f) = &self.file {
            let mut done = 0;
            while done < buf.len() {
                let n = f.seek_read(&mut buf[done..], off + done as u64)?;
                if n == 0 {
                    buf[done..].fill(0);
                    break;
                }
                done += n;
            }
        } else if let Some(sp) = &self.sparse {
            let g = sp.read();
            for (chunk, at, range) in sparse_spans(off, buf.len()) {
                let out = &mut buf[range];
                match g.get(&chunk) {
                    Some(c) => out.copy_from_slice(&c[at..at + out.len()]),
                    None => out.fill(0),
                }
            }
        }
        Ok(())
    }

    fn write(&self, off: u64, data: &[u8]) -> io::Result<()> {
        self.check(off, data.len())?;
        if let Some(m) = &self.mem {
            let mut g = m.write();
            g[off as usize..off as usize + data.len()].copy_from_slice(data);
            if let Some(v) = &self.vol {
                v.lock().pending.push((off, data.to_vec()));
            }
        } else if let Some(f) = &self.file {
            let mut done = 0;
            while done < data.len() {
                done += f.seek_write(&data[done..], off + done as u64)?;
            }
        } else if let Some(sp) = &self.sparse {
            let mut g = sp.write();
            for (chunk, at, range) in sparse_spans(off, data.len()) {
                let src = &data[range];
                let c = g.entry(chunk).or_insert_with(|| vec![0u8; SPARSE_CHUNK].into_boxed_slice());
                c[at..at + src.len()].copy_from_slice(src);
            }
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        if let Some(v) = &self.vol {
            let mut v = v.lock();
            let pending = std::mem::take(&mut v.pending);
            for (off, d) in pending {
                v.persisted[off as usize..off as usize + d.len()].copy_from_slice(&d);
            }
        }
        Ok(())
    }

    /// Power-loss: a random subset of pending writes (possibly torn at sector granularity) survives.
    fn crash(&self, seed: u64) {
        let (Some(m), Some(v)) = (&self.mem, &self.vol) else { return };
        let mut rng = StdRng::seed_from_u64(seed);
        let mut live = m.write();
        let mut v = v.lock();
        let pending = std::mem::take(&mut v.pending);
        for (off, d) in pending {
            let sectors = d.len().div_ceil(SECTOR);
            let mode = rng.gen_range(0..4);
            for s in 0..sectors {
                let keep = match mode {
                    0 => false,
                    1 => true,
                    2 => rng.gen_bool(0.5),
                    _ => s < rng.gen_range(0..=sectors),
                };
                if keep {
                    let a = s * SECTOR;
                    let b = (a + SECTOR).min(d.len());
                    let o = off as usize + a;
                    v.persisted[o..o + (b - a)].copy_from_slice(&d[a..b]);
                }
            }
        }
        live.copy_from_slice(&v.persisted);
    }

    /// Snapshot of what is durable right now (volatile mode) or the live image.
    fn durable_snapshot(&self) -> Vec<u8> {
        if let Some(v) = &self.vol {
            return v.lock().persisted.clone();
        }
        let mut out = vec![0u8; self.capacity as usize];
        let _ = self.read(0, &mut out);
        out
    }
}

/// Splits `[off, off + len)` into `(chunk index, offset inside the chunk, range inside the buffer)`.
fn sparse_spans(off: u64, len: usize) -> impl Iterator<Item = (u64, usize, std::ops::Range<usize>)> {
    let mut done = 0usize;
    std::iter::from_fn(move || {
        if done >= len {
            return None;
        }
        let pos = off + done as u64;
        let at = (pos % SPARSE_CHUNK as u64) as usize;
        let n = (SPARSE_CHUNK - at).min(len - done);
        let span = (pos / SPARSE_CHUNK as u64, at, done..done + n);
        done += n;
        Some(span)
    })
}

fn simulate(us: u64) {
    if us == 0 {
        return;
    }
    if us >= 500 {
        std::thread::sleep(Duration::from_micros(us));
    } else {
        let t = Instant::now();
        while t.elapsed() < Duration::from_micros(us) {
            std::hint::spin_loop();
        }
    }
}

#[derive(Default)]
pub struct IoStats {
    pub reads: AtomicU64,
    pub writes: AtomicU64,
    pub flushes: AtomicU64,
    pub bytes_read: AtomicU64,
    pub bytes_written: AtomicU64,
    inflight_reads: AtomicU64,
    peak_inflight_reads: AtomicU64,
}

impl IoStats {
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }
    pub fn writes(&self) -> u64 {
        self.writes.load(Ordering::Relaxed)
    }
    pub fn flushes(&self) -> u64 {
        self.flushes.load(Ordering::Relaxed)
    }
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Relaxed)
    }
    /// Highest number of reads that were being serviced at the same time.
    pub fn peak_inflight_reads(&self) -> u64 {
        self.peak_inflight_reads.load(Ordering::SeqCst)
    }
    fn begin_read(&self) {
        let now = self.inflight_reads.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_inflight_reads.fetch_max(now, Ordering::SeqCst);
    }
    fn end_read(&self) {
        self.inflight_reads.fetch_sub(1, Ordering::SeqCst);
    }
}

// --------------------------------------------------------------------- virtual HDD

#[derive(Clone, Debug)]
pub struct VirtualDiskConfig {
    pub capacity_bytes: u64,
    pub sector_size: u32,
    pub backing: Backing,
    /// Simulated seek latency (applied on non-contiguous access).
    pub seek_latency_us: u64,
    /// Optional throughput throttle.
    pub bandwidth_mb_s: Option<u64>,
    /// Every N-th write stalls for `smr_spike_us` (0 disables) — simulates SMR garbage collection.
    pub smr_spike_every_n_writes: u64,
    pub smr_spike_us: u64,
    /// Writes are volatile until `flush` (only for `Backing::Memory`); enables power-loss simulation.
    pub volatile_write_cache: bool,
}

impl Default for VirtualDiskConfig {
    fn default() -> Self {
        VirtualDiskConfig {
            capacity_bytes: 64 * 1024 * 1024,
            sector_size: 512,
            backing: Backing::Memory,
            seek_latency_us: 0,
            bandwidth_mb_s: None,
            smr_spike_every_n_writes: 0,
            smr_spike_us: 0,
            volatile_write_cache: false,
        }
    }
}

struct DevState {
    last_end: u64,
    writes: u64,
}

pub struct VirtualDisk {
    cfg: VirtualDiskConfig,
    image: Image,
    faults: Arc<FaultController>,
    stats: Arc<IoStats>,
    queue: Mutex<DevState>, // an HDD serves one request at a time
    fingerprint: AtomicU64,
}

impl VirtualDisk {
    pub fn new(cfg: VirtualDiskConfig) -> io::Result<Self> {
        let image = Image::new(cfg.capacity_bytes, cfg.backing, cfg.volatile_write_cache)?;
        Ok(VirtualDisk {
            cfg,
            image,
            faults: FaultController::new(),
            stats: Arc::new(IoStats::default()),
            queue: Mutex::new(DevState { last_end: 0, writes: 0 }),
            fingerprint: AtomicU64::new(0),
        })
    }
    pub fn set_fingerprint(&self, fp: u64) {
        self.fingerprint.store(fp, Ordering::SeqCst);
    }
    pub fn new_shared(cfg: VirtualDiskConfig) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self::new(cfg)?))
    }
    pub fn clone_shared(self: &Arc<Self>) -> Arc<Self> {
        self.clone()
    }
    pub fn faults(&self) -> Arc<FaultController> {
        self.faults.clone()
    }
    pub fn stats(&self) -> Arc<IoStats> {
        self.stats.clone()
    }
    pub fn config(&self) -> &VirtualDiskConfig {
        &self.cfg
    }
    /// Durable content (what would survive a power loss right now).
    pub fn snapshot_committed(&self) -> Vec<u8> {
        self.image.durable_snapshot()
    }
    /// Simulates power loss: unflushed writes survive randomly, then the device is revived.
    pub fn drop_unflushed_and_reset(&self, seed: u64) {
        self.image.crash(seed);
        self.faults.revive();
    }
    fn service(&self, off: u64, len: usize, is_write: bool) {
        let mut st = self.queue.lock();
        let mut us = 0u64;
        if self.cfg.seek_latency_us > 0 {
            let dist = off.abs_diff(st.last_end);
            if dist > 1024 * 1024 {
                us += self.cfg.seek_latency_us;
            } else if dist > 0 {
                us += self.cfg.seek_latency_us / 8;
            }
        }
        if let Some(bw) = self.cfg.bandwidth_mb_s {
            if bw > 0 {
                us += (len as u64 * 1_000_000) / (bw * 1024 * 1024);
            }
        }
        if is_write {
            st.writes += 1;
            if self.cfg.smr_spike_every_n_writes > 0 && st.writes % self.cfg.smr_spike_every_n_writes == 0 {
                us += self.cfg.smr_spike_us;
            }
        }
        simulate(us);
        st.last_end = off.saturating_add(len as u64);
    }
}

impl BlockDevice for VirtualDisk {
    fn capacity_bytes(&self) -> u64 {
        self.cfg.capacity_bytes
    }
    fn sector_size(&self) -> u32 {
        self.cfg.sector_size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.faults.check_alive()?;
        self.service(offset, buf.len(), false);
        self.image.read(offset, buf)?;
        self.stats.reads.fetch_add(1, Ordering::Relaxed);
        self.stats.bytes_read.fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.faults.on_write()?;
        self.service(offset, buf.len(), true);
        self.faults.check_alive()?;
        self.image.write(offset, buf)?;
        self.stats.writes.fetch_add(1, Ordering::Relaxed);
        self.stats.bytes_written.fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn flush(&self) -> io::Result<()> {
        self.faults.check_alive()?;
        self.image.flush()?;
        self.stats.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn is_virtual(&self) -> bool {
        true
    }
    fn disk_fingerprint(&self) -> u64 {
        self.fingerprint.load(Ordering::Relaxed)
    }
}

// --------------------------------------------------------------------- virtual SSD

#[derive(Clone, Debug)]
pub struct VirtualCacheConfig {
    pub capacity_bytes: u64,
    pub backing: Backing,
    pub latency_us: u64,
    pub volatile_write_cache: bool,
}

impl Default for VirtualCacheConfig {
    fn default() -> Self {
        VirtualCacheConfig {
            capacity_bytes: 16 * 1024 * 1024,
            backing: Backing::Memory,
            latency_us: 0,
            volatile_write_cache: false,
        }
    }
}

pub struct VirtualCacheStore {
    cfg: VirtualCacheConfig,
    image: Image,
    faults: Arc<FaultController>,
    stats: Arc<IoStats>,
}

impl VirtualCacheStore {
    pub fn new(cfg: VirtualCacheConfig) -> io::Result<Self> {
        let image = Image::new(cfg.capacity_bytes, cfg.backing, cfg.volatile_write_cache)?;
        Ok(VirtualCacheStore { cfg, image, faults: FaultController::new(), stats: Arc::new(IoStats::default()) })
    }
    pub fn new_shared(cfg: VirtualCacheConfig) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self::new(cfg)?))
    }
    pub fn faults(&self) -> Arc<FaultController> {
        self.faults.clone()
    }
    pub fn stats(&self) -> Arc<IoStats> {
        self.stats.clone()
    }
    /// Total bytes written (SSD wear / TBW counter).
    pub fn tbw_bytes(&self) -> u64 {
        self.stats.bytes_written()
    }
    pub fn snapshot_committed(&self) -> Vec<u8> {
        self.image.durable_snapshot()
    }
    pub fn drop_unflushed_and_reset(&self, seed: u64) {
        self.image.crash(seed);
        self.faults.revive();
    }
}

impl CacheStore for VirtualCacheStore {
    fn capacity_bytes(&self) -> u64 {
        self.cfg.capacity_bytes
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.faults.check_alive()?;
        self.stats.begin_read();
        simulate(self.cfg.latency_us);
        let res = self.image.read(offset, buf);
        self.stats.end_read();
        res?;
        self.stats.reads.fetch_add(1, Ordering::Relaxed);
        self.stats.bytes_read.fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.faults.on_write()?;
        simulate(self.cfg.latency_us);
        self.faults.check_alive()?;
        self.image.write(offset, buf)?;
        self.stats.writes.fetch_add(1, Ordering::Relaxed);
        self.stats.bytes_written.fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn flush(&self) -> io::Result<()> {
        self.faults.check_alive()?;
        self.image.flush()?;
        self.stats.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rw_roundtrip_memory_and_tempfile() {
        for backing in [Backing::Memory, Backing::TempFile, Backing::Sparse] {
            let d = VirtualDisk::new(VirtualDiskConfig { capacity_bytes: 1 << 20, backing, ..Default::default() }).unwrap();
            d.write_at(4096, &[7u8; 1024]).unwrap();
            let mut b = [0u8; 1024];
            d.read_at(4096, &mut b).unwrap();
            assert_eq!(b, [7u8; 1024]);
            assert!(d.read_at((1 << 20) - 10, &mut b).is_err());
        }
    }

    #[test]
    fn sparse_disk_handles_multi_tib_and_chunk_crossing_io() {
        let cap = 20u64 << 40;
        let cfg = VirtualDiskConfig { capacity_bytes: cap, backing: Backing::Sparse, ..Default::default() };
        let d = VirtualDisk::new(cfg.clone()).unwrap();
        let data: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
        for off in [(2u64 << 40) - 1000, cap - data.len() as u64] {
            d.write_at(off, &data).unwrap();
            let mut b = vec![0xFFu8; data.len()];
            d.read_at(off, &mut b).unwrap();
            assert!(b == data, "mismatch at {off}");
        }
        let mut b = [0xFFu8; 512];
        d.read_at(1 << 40, &mut b).unwrap();
        assert_eq!(b, [0u8; 512], "unwritten ranges read as zeroes");
        assert!(d.read_at(cap - 511, &mut b).is_err());
        assert!(VirtualDisk::new(VirtualDiskConfig { volatile_write_cache: true, ..cfg }).is_err());
    }

    #[test]
    fn volatile_cache_loses_unflushed_writes() {
        let d = VirtualDisk::new(VirtualDiskConfig {
            capacity_bytes: 1 << 20,
            volatile_write_cache: true,
            ..Default::default()
        })
        .unwrap();
        d.write_at(0, &[1u8; 512]).unwrap();
        d.flush().unwrap();
        d.write_at(512, &[2u8; 512]).unwrap();
        assert_eq!(&d.snapshot_committed()[0..512], &[1u8; 512][..]);
        assert_eq!(&d.snapshot_committed()[512..1024], &[0u8; 512][..]);
        d.faults().crash_now();
        assert!(d.write_at(0, &[3u8; 512]).is_err());
        d.drop_unflushed_and_reset(1);
        let mut b = [0u8; 512];
        d.read_at(0, &mut b).unwrap();
        assert_eq!(b, [1u8; 512]); // flushed data always survives
    }

    #[test]
    fn fail_after_writes_triggers_crash() {
        let s = VirtualCacheStore::new(VirtualCacheConfig::default()).unwrap();
        s.faults().fail_after_writes(2);
        s.write_at(0, &[1; 16]).unwrap();
        s.write_at(0, &[1; 16]).unwrap();
        assert!(s.write_at(0, &[1; 16]).is_err());
        assert!(s.faults().is_crashed());
        assert!(s.read_at(0, &mut [0; 16]).is_err());
    }

    #[test]
    fn hdd_latency_is_simulated() {
        let d = VirtualDisk::new(VirtualDiskConfig {
            capacity_bytes: 64 << 20,
            seek_latency_us: 5000,
            ..Default::default()
        })
        .unwrap();
        let t = Instant::now();
        let mut b = [0u8; 512];
        d.read_at(32 << 20, &mut b).unwrap();
        assert!(t.elapsed() >= Duration::from_millis(4));
    }
}

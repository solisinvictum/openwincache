//! Deferred writes in the RAM L1 (`ram_defer_write`): read-your-writes, drain on every
//! lifecycle step, write-space backpressure, flush errors and crash consistency.
//! The crash fuzz checks that a crash only loses deferred writes that were never covered by a
//! successful `flush_all_dirty`, never older data and never a torn or foreign sector.

use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::{BlockDevice, CacheEngine, EngineConfig};
use openwincache_protocol::{CacheMode, EnginePolicy, ServiceMode};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::sync::Arc;
use std::time::Duration;

const MIB: u64 = 1024 * 1024;
const BS: u64 = 65536;

/// The suite runs with `OWC_RAM_DEFER_SECS>0`, which forces deferred writes on in every engine.
fn defer_forced() -> bool {
    std::env::var("OWC_RAM_DEFER_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).is_some_and(|v| v > 0)
}

fn defer_off() -> bool {
    // The suite may run with `OWC_RAM_DEFER_SECS=0`, which forces deferred writes off.
    std::env::var("OWC_RAM_DEFER_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()) == Some(0)
}

fn devs(hdd_mib: u64, ssd_mib: u64, ssd_volatile: bool) -> (Arc<VirtualDisk>, Arc<VirtualCacheStore>) {
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: hdd_mib * MIB,
        sector_size: 512,
        backing: Backing::Memory,
        volatile_write_cache: true,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: ssd_mib * MIB,
        backing: Backing::Memory,
        latency_us: 0,
        volatile_write_cache: ssd_volatile,
    })
    .unwrap();
    (hdd, ssd)
}

fn cfg(mode: CacheMode, defer: bool, pct: u8) -> EngineConfig {
    EngineConfig {
        service_mode: ServiceMode::Sandbox,
        cache_mode: mode,
        policy: EnginePolicy { defer_write_secs: 0, ..EnginePolicy::default() },
        iscsi_endpoint: "127.0.0.1:0".into(),
        fg_idle_gap: Duration::from_millis(0),
        ram_cache_bytes: 64 * MIB,
        ram_cache_lock: false,
        ram_defer_write: defer,
        ram_write_pct: pct,
        ram_defer_latency: Duration::from_secs(1),
        ..Default::default()
    }
}

fn open(hdd: &Arc<VirtualDisk>, ssd: &Arc<VirtualCacheStore>, c: EngineConfig) -> Arc<CacheEngine> {
    CacheEngine::new(hdd.clone(), ssd.clone(), c).unwrap()
}

fn pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Abrupt kill without `shutdown`: deferred writes are lost unless flushed. The RAM flusher is
/// stopped first so no flush round of the dead engine runs on after the "crash".
/// Background promotions also hold the engine briefly; wait until the test holds the only
/// reference so the engine is gone when this returns (a later crash point, still a crash).
fn crash(eng: Arc<CacheEngine>) {
    eng.stop_ram_flusher();
    let t0 = std::time::Instant::now();
    loop {
        if Arc::strong_count(&eng) == 1 {
            std::thread::sleep(Duration::from_millis(2));
            if Arc::strong_count(&eng) == 1 {
                break;
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(10), "background thread keeps the engine alive");
        std::thread::sleep(Duration::from_millis(1));
    }
    let w = Arc::downgrade(&eng);
    drop(eng);
    assert!(w.upgrade().is_none(), "engine still referenced after crash");
}

fn read_all(eng: &CacheEngine, off: u64, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    eng.read(off, &mut b).unwrap();
    b
}

// ---- crash fuzz -------------------------------------------------------------------------------

fn make_sector(lba: u64, gen: u64) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..8].copy_from_slice(&lba.to_le_bytes());
    s[8..16].copy_from_slice(&gen.to_le_bytes());
    s[16..508].fill((lba ^ gen.wrapping_mul(0x9E37_79B9)) as u8);
    let crc = crc32c::crc32c(&s[0..508]);
    s[508..512].copy_from_slice(&crc.to_le_bytes());
    s
}

fn verify_sector(lba: u64, data: &[u8]) -> Option<u64> {
    if data.iter().all(|&b| b == 0) {
        return Some(0);
    }
    let got_lba = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let gen = u64::from_le_bytes(data[8..16].try_into().ok()?);
    let crc = u32::from_le_bytes(data[508..512].try_into().ok()?);
    if got_lba != lba || crc32c::crc32c(&data[0..508]) != crc {
        return None;
    }
    Some(gen)
}

/// Per-sector oracle. `floor` is known durable, `hist` holds every generation written since then
/// (acknowledged or failed); after a crash a sector must hold `floor` or one of `hist`.
struct Oracle {
    floor: Vec<u64>,
    hist: Vec<Vec<u64>>,
    /// Newest acknowledged generation (what a read in the same run must return) ...
    acked: Vec<u64>,
    /// ... or one of these failed in-flight writes.
    inflight: Vec<Vec<u64>>,
    /// No acknowledged write may be lost (no deferred writes, durable SSD journal): after a crash
    /// a sector must hold `acked` or a failed in-flight generation.
    strict: bool,
}

impl Oracle {
    fn new(n: usize, strict: bool) -> Self {
        Oracle {
            floor: vec![0; n],
            hist: vec![Vec::new(); n],
            acked: vec![0; n],
            inflight: vec![Vec::new(); n],
            strict,
        }
    }
    fn after_crash_ok(&self, s: usize, got: u64) -> bool {
        if self.strict {
            got == self.acked[s] || self.inflight[s].contains(&got)
        } else {
            got == self.floor[s] || self.hist[s].contains(&got)
        }
    }
    /// Observed content after a restart becomes the new durable baseline.
    fn rebase(&mut self, s: usize, got: u64) {
        self.floor[s] = got;
        self.acked[s] = got;
        self.hist[s].clear();
        self.inflight[s].clear();
    }
    fn flushed(&mut self) {
        for s in 0..self.floor.len() {
            self.floor[s] = self.acked[s];
            let f = self.floor[s];
            // A failed write newer than the acknowledged state may still be on the medium.
            self.hist[s].retain(|&g| g > f);
        }
    }
}

fn crash_fuzz(mode: CacheMode, ssd_volatile: bool, seed: u64, iters: u64) {
    crash_fuzz_ex(mode, ssd_volatile, seed, iters, true)
}

fn describe(s: u64, d: &[u8]) -> String {
    format!(
        "lba {} gen {} zeros {} head {:02x?}",
        u64::from_le_bytes(d[0..8].try_into().unwrap()),
        u64::from_le_bytes(d[8..16].try_into().unwrap()),
        d.iter().filter(|&&b| b == 0).count(),
        &d[16..24]
    ) + &format!(" (want lba {s})")
}

fn crash_fuzz_ex(mode: CacheMode, ssd_volatile: bool, seed: u64, iters: u64, defer: bool) {
    if defer && defer_off() {
        eprintln!("skipped: OWC_RAM_DEFER_SECS=0");
        return;
    }
    let hdd_bytes = 6 * MIB;
    let sectors = (hdd_bytes / 512) as usize;
    let (hdd, ssd) = devs(6, 2, ssd_volatile);
    // Deferred writes and a volatile SSD journal may lose acknowledged non-FUA writes.
    // The suite may force deferred writes on via `OWC_RAM_DEFER_SECS` (then `defer=false` is not honored).
    let mut o = Oracle::new(sectors, !defer && !ssd_volatile && !defer_forced());
    let mut rng = StdRng::seed_from_u64(seed);
    let mut gen_counter = 1u64;

    for iter in 0..iters {
        let pct = [5u8, 10, 25, 50][rng.gen_range(0..4)];
        let eng = open(&hdd, &ssd, cfg(mode, defer, pct));
        // Everything readable after the restart must be an allowed generation.
        let img = read_all(&eng, 0, hdd_bytes as usize);
        for s in 0..sectors {
            let got = verify_sector(s as u64, &img[s * 512..(s + 1) * 512])
                .unwrap_or_else(|| {
                    let disk = hdd.snapshot_committed();
                    let t = eng.telemetry();
                    panic!(
                        "iter {iter}: corrupted sector at LBA {s}: {} | hdd: {} | floor {} hist {:?} | reloaded {} used {} dirty {}",
                        describe(s as u64, &img[s * 512..(s + 1) * 512]),
                        describe(s as u64, &disk[s * 512..(s + 1) * 512]),
                        o.floor[s],
                        o.hist[s],
                        eng.was_index_reloaded(),
                        t.cache_used_bytes,
                        t.dirty_bytes
                    )
                });
            assert!(
                o.after_crash_ok(s, got),
                "iter {iter}: LBA {s} holds gen {got}, floor {} hist {:?} acked {} inflight {:?}",
                o.floor[s],
                o.hist[s],
                o.acked[s],
                o.inflight[s]
            );
            o.rebase(s, got);
        }

        let ops = rng.gen_range(8..40);
        let inject_crash = rng.gen_bool(0.5);
        let crash_op = rng.gen_range(0..ops);
        for op in 0..ops {
            let count = if rng.gen_bool(0.15) {
                rng.gen_range(512..=2048) // 256 KiB..1 MiB: pressure on the write space
            } else {
                rng.gen_range(1..=160)
            };
            let lba = rng.gen_range(0..sectors - count) as u64;
            let mut payload = Vec::with_capacity(count * 512);
            let mut gens = Vec::with_capacity(count);
            for s in 0..count {
                let g = gen_counter;
                gen_counter += 1;
                payload.extend_from_slice(&make_sector(lba + s as u64, g));
                gens.push(g);
                o.inflight[lba as usize + s].push(g);
                o.hist[lba as usize + s].push(g);
            }
            if inject_crash && op == crash_op {
                if rng.gen_bool(0.5) {
                    hdd.faults().fail_after_writes(rng.gen_range(0..=3));
                } else {
                    ssd.faults().fail_after_writes(rng.gen_range(0..=2));
                }
            }
            let fua = rng.gen_bool(0.2);
            match eng.write(lba * 512, &payload, fua) {
                Ok(()) => {
                    for (s, g) in gens.into_iter().enumerate() {
                        o.acked[lba as usize + s] = g;
                        o.inflight[lba as usize + s].clear();
                    }
                }
                Err(_) => break,
            }
            if rng.gen_bool(0.3) {
                let rl = rng.gen_range(0..sectors - 256) as u64;
                let rc = rng.gen_range(1..=256usize);
                let mut rbuf = vec![0u8; rc * 512];
                if eng.read(rl * 512, &mut rbuf).is_ok() {
                    for s in 0..rc {
                        let idx = rl as usize + s;
                        let got = verify_sector(idx as u64, &rbuf[s * 512..(s + 1) * 512])
                            .unwrap_or_else(|| panic!("iter {iter}: torn read at LBA {idx}"));
                        assert!(
                            got == o.acked[idx] || o.inflight[idx].contains(&got),
                            "iter {iter}: read LBA {idx} got {got}, acked {} inflight {:?}",
                            o.acked[idx],
                            o.inflight[idx]
                        );
                    }
                }
            }
            if rng.gen_bool(0.08) {
                if eng.flush_all_dirty().is_err() {
                    break;
                }
                o.flushed();
            }
            if rng.gen_bool(0.01) {
                // Let the age-based flusher run.
                std::thread::sleep(Duration::from_millis(1300));
            }
        }
        if rng.gen_bool(0.1) && eng.shutdown().is_ok() {
            o.flushed();
        }
        crash(eng);
        hdd.drop_unflushed_and_reset(iter * 2 + 1);
        ssd.drop_unflushed_and_reset(iter * 2 + 2);
    }

    // Final recovery without deferred writes, drain to the HDD and verify the committed image.
    let eng = open(&hdd, &ssd, cfg(mode, false, 25));
    eng.flush_all_dirty().unwrap();
    eng.shutdown().unwrap();
    drop(eng);
    let disk = hdd.snapshot_committed();
    for s in 0..sectors {
        let got = verify_sector(s as u64, &disk[s * 512..(s + 1) * 512])
            .unwrap_or_else(|| panic!("final: corrupted sector at LBA {s}"));
        assert!(
            o.after_crash_ok(s, got),
            "final: LBA {s} holds gen {got}, floor {} hist {:?} acked {} inflight {:?}",
            o.floor[s],
            o.hist[s],
            o.acked[s],
            o.inflight[s]
        );
    }
}

#[test]
fn defer_crash_fuzz_write_through() {
    crash_fuzz(CacheMode::WriteThrough, false, 0x2026_1216, 120);
}

#[test]
fn defer_crash_fuzz_write_back() {
    crash_fuzz(CacheMode::WriteBack, false, 0x2026_1217, 120);
}

#[test]
fn defer_crash_fuzz_write_back_volatile_ssd() {
    crash_fuzz(CacheMode::WriteBack, true, 0x2026_1218, 120);
}

/// Same harness without deferred writes (baseline for the engine without the L1 write path).
#[test]
fn nodefer_crash_fuzz_write_back() {
    crash_fuzz_ex(CacheMode::WriteBack, false, 0x2026_1217, 120, false);
}

#[test]
fn nodefer_crash_fuzz_write_back_volatile_ssd() {
    crash_fuzz_ex(CacheMode::WriteBack, true, 0x2026_1218, 120, false);
}

// ---- lifecycle --------------------------------------------------------------------------------

fn skip() -> bool {
    if defer_off() {
        eprintln!("skipped: OWC_RAM_DEFER_SECS=0");
        return true;
    }
    false
}

/// Deferred data is readable at once (also unaligned) and survives a clean shutdown in both modes.
#[test]
fn read_your_writes_and_shutdown_drains() {
    if skip() {
        return;
    }
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, ssd) = devs(32, 16, true);
        let eng = open(&hdd, &ssd, cfg(mode, true, 25));
        let base = pattern(1, 4 * MIB as usize);
        eng.write(0, &base, false).unwrap();
        // Unaligned overwrite (partial sectors on both ends).
        let patch = pattern(2, 70_001);
        eng.write(12_345, &patch, false).unwrap();
        let mut want = base.clone();
        want[12_345..12_345 + patch.len()].copy_from_slice(&patch);
        assert_eq!(read_all(&eng, 0, want.len()), want, "{mode:?}: read-your-writes");
        assert!(eng.l1_dirty_bytes() > 0, "{mode:?}: writes should be deferred");
        let t = eng.telemetry();
        assert!(t.ram.defer_write && t.ram.deferred_writes > 0);
        eng.shutdown().unwrap();
        assert_eq!(eng.l1_dirty_bytes(), 0);
        drop(eng);
        hdd.drop_unflushed_and_reset(7);
        ssd.drop_unflushed_and_reset(8);
        let eng = open(&hdd, &ssd, cfg(mode, false, 25));
        assert_eq!(read_all(&eng, 0, want.len()), want, "{mode:?}: after shutdown + power loss");
        eng.shutdown().unwrap();
    }
}

/// A partial cold miss on a block whose newer data sits only in the RAM L1 (deferred, not in the
/// journal) must not promote the stale HDD block: after the flush and a restart (empty L1) the
/// whole block has to come back merged.
#[test]
fn partial_miss_on_block_with_deferred_l1_data_is_not_promoted_stale() {
    if skip() {
        return;
    }
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, ssd) = devs(32, 16, false);
        let mut want = pattern(11, 8 * BS as usize);
        hdd.write_at(0, &want).unwrap();
        let mut c = cfg(mode, true, 25);
        c.policy.sequential_bypass = false;
        c.policy.sequential_promotion_hits = 1;
        c.policy.readahead_blocks = 0;
        let eng = open(&hdd, &ssd, c);
        let new = pattern(12, 4096);
        eng.write(2 * BS, &new, false).unwrap();
        want[2 * BS as usize..2 * BS as usize + 4096].copy_from_slice(&new);
        assert!(eng.l1_dirty_bytes() > 0, "{mode:?}: write should be deferred");
        let off = 2 * BS + 16384;
        assert_eq!(read_all(&eng, off, 4096), want[off as usize..off as usize + 4096], "{mode:?}");
        assert!(eng.wait_promotions_idle(Duration::from_secs(10)));
        eng.flush_all_dirty().unwrap();
        assert!(eng.wait_promotions_idle(Duration::from_secs(10)));
        eng.shutdown().unwrap();
        drop(eng);
        let eng = open(&hdd, &ssd, cfg(mode, false, 25));
        assert_eq!(read_all(&eng, 2 * BS, BS as usize), want[2 * BS as usize..3 * BS as usize], "{mode:?}: merged block");
        eng.shutdown().unwrap();
    }
}

/// `flush_all_dirty` makes deferred data durable; a crash afterwards loses nothing.
#[test]
fn flush_all_dirty_then_crash_keeps_data() {
    if skip() {
        return;
    }
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, ssd) = devs(32, 16, true);
        let eng = open(&hdd, &ssd, cfg(mode, true, 25));
        let d = pattern(3, 3 * MIB as usize);
        eng.write(5 * MIB, &d, false).unwrap();
        eng.flush_all_dirty().unwrap();
        assert_eq!(eng.l1_dirty_bytes(), 0);
        crash(eng);
        hdd.drop_unflushed_and_reset(9);
        ssd.drop_unflushed_and_reset(10);
        let eng = open(&hdd, &ssd, cfg(mode, false, 25));
        assert_eq!(read_all(&eng, 5 * MIB, d.len()), d, "{mode:?}");
        eng.shutdown().unwrap();
    }
}

/// Dirty data older than the latency is flushed by the background flusher.
#[test]
fn background_flusher_cleans_by_age() {
    if skip() {
        return;
    }
    let (hdd, ssd) = devs(32, 16, true);
    let eng = open(&hdd, &ssd, cfg(CacheMode::WriteThrough, true, 25));
    let d = pattern(4, MIB as usize);
    eng.write(0, &d, false).unwrap();
    assert!(eng.l1_dirty_bytes() > 0);
    let t0 = std::time::Instant::now();
    while eng.l1_dirty_bytes() > 0 {
        assert!(t0.elapsed() < Duration::from_secs(10), "flusher did not clean");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Latency is 1 s; allow some slack for timer granularity.
    assert!(t0.elapsed() >= Duration::from_millis(900), "flushed before the latency");
    // Write-through: the data is on the HDD and durable.
    assert_eq!(&hdd.snapshot_committed()[..d.len()], &d[..]);
    let t = eng.telemetry();
    assert!(t.ram.flushes > 0 && t.ram.flushed_bytes >= d.len() as u64);
    eng.shutdown().unwrap();
}

/// Mode switches and cache resets drain deferred data into the old mode's target first.
#[test]
fn mode_switch_and_reset_drain() {
    if skip() {
        return;
    }
    let (hdd, ssd) = devs(32, 16, true);
    let eng = open(&hdd, &ssd, cfg(CacheMode::WriteBack, true, 25));
    let a = pattern(5, 2 * MIB as usize);
    eng.write(0, &a, false).unwrap();
    assert!(eng.l1_dirty_bytes() > 0);
    eng.set_cache_mode(CacheMode::WriteThrough).unwrap();
    assert_eq!(eng.l1_dirty_bytes(), 0);
    // Write-back journal was flushed by the switch: the HDD holds the data.
    assert_eq!(&hdd.snapshot_committed()[..a.len()], &a[..]);

    let b = pattern(6, 2 * MIB as usize);
    eng.write(4 * MIB, &b, false).unwrap();
    eng.set_cache_mode(CacheMode::WriteBack).unwrap();
    assert_eq!(eng.l1_dirty_bytes(), 0);
    assert_eq!(&hdd.snapshot_committed()[4 * MIB as usize..6 * MIB as usize], &b[..]);

    let c = pattern(7, 2 * MIB as usize);
    eng.write(8 * MIB, &c, false).unwrap();
    eng.reset_cache().unwrap();
    assert_eq!(eng.l1_dirty_bytes(), 0);
    assert_eq!(&hdd.snapshot_committed()[8 * MIB as usize..10 * MIB as usize], &c[..]);
    assert_eq!(read_all(&eng, 8 * MIB, c.len()), c);
    eng.shutdown().unwrap();
}

/// More data than the write space: writes fall back to synchronous writes or wait, nothing is
/// lost and the dirty amount never exceeds the write space.
#[test]
fn write_space_backpressure() {
    if skip() {
        return;
    }
    let (hdd, ssd) = devs(64, 32, false);
    let eng = open(&hdd, &ssd, cfg(CacheMode::WriteThrough, true, 5));
    let cap = eng.telemetry().ram.write_space_bytes;
    assert!(cap > 0);
    let d = pattern(8, 24 * MIB as usize);
    for (i, ch) in d.chunks(256 * 1024).enumerate() {
        eng.write(i as u64 * 256 * 1024, ch, false).unwrap();
        assert!(eng.l1_dirty_bytes() <= cap, "dirty above write space");
    }
    let t = eng.telemetry();
    assert!(t.ram.sync_fallbacks + t.ram.backpressure_waits > 0, "no backpressure seen");
    assert_eq!(read_all(&eng, 0, d.len()), d);
    eng.shutdown().unwrap();
    assert_eq!(&hdd.snapshot_committed()[..d.len()], &d[..]);
}

/// Concurrent writers and readers on overlapping blocks with deferred writes and flushes.
#[test]
fn concurrent_writers_and_readers() {
    if skip() {
        return;
    }
    let (hdd, ssd) = devs(16, 16, false);
    let eng = open(&hdd, &ssd, cfg(CacheMode::WriteBack, true, 10));
    // Each thread owns its 4 KiB stripes inside shared 64 KiB blocks.
    let threads: Vec<_> = (0..4u64)
        .map(|t| {
            let eng = eng.clone();
            std::thread::spawn(move || {
                let mut rng = StdRng::seed_from_u64(t);
                for i in 0..400u64 {
                    let blk = rng.gen_range(0..64u64);
                    let off = blk * BS + t * 4096;
                    let d = pattern(t * 1_000_000 + i, 4096);
                    eng.write(off, &d, false).unwrap();
                    let mut r = vec![0u8; 4096];
                    eng.read(off, &mut r).unwrap();
                    assert_eq!(r, d, "thread {t} lost its own write");
                    if i % 97 == 0 {
                        eng.flush_all_dirty().unwrap();
                    }
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    eng.shutdown().unwrap();
}

/// A failing lower tier keeps the data dirty and readable; after recovery it is flushed.
#[test]
fn flush_error_keeps_data_dirty() {
    if skip() {
        return;
    }
    let (hdd, ssd) = devs(32, 16, false);
    let eng = open(&hdd, &ssd, cfg(CacheMode::WriteThrough, true, 25));
    let d = pattern(9, MIB as usize);
    eng.write(MIB, &d, false).unwrap();
    hdd.faults().fail_after_writes(0);
    assert!(eng.flush_all_dirty().is_err());
    assert!(eng.l1_dirty_bytes() > 0, "failed flush must keep the data dirty");
    hdd.faults().revive();
    assert_eq!(read_all(&eng, MIB, d.len()), d);
    eng.flush_all_dirty().unwrap();
    assert_eq!(eng.l1_dirty_bytes(), 0);
    assert_eq!(&hdd.snapshot_committed()[MIB as usize..2 * MIB as usize], &d[..]);
    assert!(eng.telemetry().ram.flush_errors > 0);
    eng.shutdown().unwrap();
}

/// A failed L1 drain must not skip the write-back journal drain (the HDD is fine, the L1 flush
/// into the SSD journal fails).
#[test]
fn flush_all_dirty_drains_journal_even_if_l1_drain_fails() {
    if skip() {
        return;
    }
    let (hdd, ssd) = devs(32, 16, false);
    let eng = open(&hdd, &ssd, cfg(CacheMode::WriteBack, false, 25));
    let j = pattern(11, 256 * 1024);
    eng.write(0, &j, false).unwrap();
    eng.pause_flusher(true);
    eng.shutdown().unwrap();
    drop(eng);
    // Reopen with deferral; put journal data and deferred data side by side.
    let eng = open(&hdd, &ssd, cfg(CacheMode::WriteBack, true, 25));
    eng.pause_flusher(true);
    let big = pattern(14, 40 * MIB as usize);
    // Larger than half the write space: goes to the journal synchronously.
    eng.write(8 * MIB, &big[..20 * MIB as usize], false).unwrap();
    assert!(eng.telemetry().dirty_bytes > 0, "journal should hold data");
    let a = pattern(13, 128 * 1024);
    eng.write(4 * MIB, &a, false).unwrap();
    assert!(eng.l1_dirty_bytes() > 0);
    ssd.faults().fail_after_writes(0);
    assert!(eng.flush_all_dirty().is_err());
    ssd.faults().revive();
    eng.flush_all_dirty().unwrap();
    assert_eq!(eng.l1_dirty_bytes(), 0);
    assert_eq!(eng.telemetry().dirty_bytes, 0, "journal must be drained");
    let disk = hdd.snapshot_committed();
    assert_eq!(&disk[..j.len()], &j[..]);
    assert_eq!(&disk[4 * MIB as usize..4 * MIB as usize + a.len()], &a[..]);
    assert_eq!(&disk[8 * MIB as usize..28 * MIB as usize], &big[..20 * MIB as usize]);
    eng.shutdown().unwrap();
}

/// UNMAP drops fully covered dirty sectors; partially covered ones keep the written bytes.
#[test]
fn unmap_over_dirty_data() {
    if skip() {
        return;
    }
    let (hdd, ssd) = devs(32, 16, false);
    let eng = open(&hdd, &ssd, cfg(CacheMode::WriteThrough, true, 25));
    hdd.write_at(0, &vec![0x11; BS as usize * 2]).unwrap();
    let d = pattern(10, BS as usize * 2);
    eng.write(0, &d, false).unwrap();
    eng.unmap(&[(4096, 8192 + 100)]).unwrap();
    eng.flush_all_dirty().unwrap();
    let r = read_all(&eng, 0, d.len());
    // Untouched sectors keep the deferred data.
    assert_eq!(&r[..4096], &d[..4096]);
    assert_eq!(&r[12_800..], &d[12_800..]);
    // The partially unmapped sector at 12288..12800 keeps the bytes outside the UNMAP.
    assert_eq!(&r[12_388..12_800], &d[12_388..12_800]);
    // Fully unmapped sectors must not resurrect the deferred data later.
    let disk = hdd.snapshot_committed();
    assert_ne!(&disk[4096..12_288], &d[4096..12_288]);
    // Reads of the unmapped range match the lower tier (no stale overlay or cache hit).
    assert_eq!(&r[4096..12_288], &disk[4096..12_288]);
    assert_eq!(&r[12_288..12_388], &disk[12_288..12_388]);
    assert_eq!(&read_all(&eng, 0, d.len())[..], &disk[..d.len()]);
    eng.shutdown().unwrap();
}

// ---- interleavings (feature `test-hooks`) -----------------------------------------------------

#[cfg(feature = "test-hooks")]
mod interleave {
    use super::*;
    use openwincache_engine::engine::{L1Hook, L1HookPoint};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Mutex;

    struct Pause {
        reached: Receiver<()>,
        go: Sender<()>,
    }

    /// Pauses the first thread reaching `(point, block)` until `release()`.
    fn pause_at(eng: &CacheEngine, point: L1HookPoint, block: u64) -> Pause {
        let (reached_tx, reached) = channel();
        let (go, go_rx) = channel::<()>();
        let armed = Arc::new(AtomicBool::new(true));
        let go_rx = Arc::new(Mutex::new(go_rx));
        let reached_tx = Arc::new(Mutex::new(reached_tx));
        let hook: L1Hook = Arc::new(move |p, b| {
            if p == point && b == block && armed.swap(false, Ordering::SeqCst) {
                reached_tx.lock().unwrap().send(()).unwrap();
                go_rx.lock().unwrap().recv_timeout(Duration::from_secs(30)).unwrap();
            }
        });
        eng.set_l1_hook(Some(hook));
        Pause { reached, go }
    }

    impl Pause {
        fn wait(&self) {
            self.reached.recv_timeout(Duration::from_secs(30)).expect("hook point not reached");
        }
        fn release(&self) {
            self.go.send(()).unwrap();
        }
    }

    fn evict(eng: &CacheEngine, block: u64) {
        let mut buf = vec![0u8; BS as usize];
        // Backwards: a forward pass is a scan and would not evict (L1 scan admission).
        for b in (1000..3600u64).rev() {
            eng.read(b * BS, &mut buf).unwrap();
        }
        assert!(!eng.l1_resident(block), "block {block} was not evicted");
    }

    fn mk(mode: CacheMode) -> (Arc<VirtualDisk>, Arc<VirtualCacheStore>, Arc<CacheEngine>) {
        let (hdd, ssd) = devs(320, 32, true);
        let mut c = cfg(mode, true, 25);
        c.checkpoint_interval = Duration::ZERO;
        let eng = open(&hdd, &ssd, c);
        (hdd, ssd, eng)
    }

    /// A rewrite between a background flush's lower write and its cleaning (gates are free then)
    /// keeps the block dirty with the new data; the stale snapshot must not clean it, a later round
    /// flushes the newest data. (`flush_all_dirty` holds all gates, so it cannot interleave.)
    #[test]
    fn rewrite_during_background_flush() {
        if skip() {
            return;
        }
        for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
            let (hdd, ssd, eng) = mk(mode);
            let blk = 9;
            let d1 = pattern(3, BS as usize);
            let d2 = pattern(4, BS as usize);
            let p = pause_at(&eng, L1HookPoint::FlushBeforeClean, blk);
            eng.write(blk * BS, &d1, false).unwrap();
            p.wait();
            eng.write(blk * BS, &d2, false).unwrap();
            p.release();
            eng.set_l1_hook(None);
            assert!(eng.l1_dirty_bytes() > 0, "{mode:?}: rewritten block must stay dirty");
            assert_eq!(read_all(&eng, blk * BS, BS as usize), d2, "{mode:?}");
            let t0 = std::time::Instant::now();
            while eng.l1_dirty_bytes() > 0 {
                assert!(t0.elapsed() < Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(20));
            }
            crash(eng);
            hdd.drop_unflushed_and_reset(1);
            ssd.drop_unflushed_and_reset(2);
            let eng = open(&hdd, &ssd, cfg(mode, false, 25));
            assert_eq!(read_all(&eng, blk * BS, BS as usize), d2, "{mode:?}: after crash");
            eng.shutdown().unwrap();
        }
    }

    /// UNMAP while a background flush of the same block waits for cleaning: the UNMAP wins, nothing stays
    /// dirty, and the flusher does not resurrect the unmapped data in the L1.
    #[test]
    fn unmap_during_flush() {
        if skip() {
            return;
        }
        let (hdd, _ssd, eng) = mk(CacheMode::WriteThrough);
        let blk = 11;
        hdd.write_at(blk * BS, &vec![0x33; BS as usize]).unwrap();
        let d = pattern(5, BS as usize);
        let p = pause_at(&eng, L1HookPoint::FlushBeforeClean, blk);
        eng.write(blk * BS, &d, false).unwrap();
        p.wait();
        eng.unmap(&[(blk * BS, BS)]).unwrap();
        assert_eq!(eng.l1_dirty_bytes(), 0, "UNMAP drops the dirty block");
        p.release();
        eng.set_l1_hook(None);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(eng.l1_dirty_bytes(), 0);
        assert!(eng.telemetry().ram.dirty_bytes == 0);
        // The flusher's clean step must not re-install the block, and reads match the lower tier.
        assert_eq!(eng.l1_valid_mask(blk), 0, "flusher resurrected the unmapped block in the L1");
        let disk = hdd.snapshot_committed();
        let lo = (blk * BS) as usize;
        assert_eq!(read_all(&eng, blk * BS, BS as usize), &disk[lo..lo + BS as usize]);
        eng.shutdown().unwrap();
    }

    /// A reader that captured the dirty overlay must not install it after a newer write, flush
    /// and eviction of the block.
    #[test]
    fn reader_fill_after_flush_and_evict_is_rejected() {
        if skip() {
            return;
        }
        for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
            let (_hdd, _ssd, eng) = mk(mode);
            let blk = 13;
            let d1 = pattern(6, BS as usize);
            let d2 = pattern(7, BS as usize);
            // A partial dirty block: the reader goes to the lower tier for the rest.
            eng.write(blk * BS, &d1[..8192], false).unwrap();
            let p = pause_at(&eng, L1HookPoint::AfterLowerRead, blk);
            let reader = {
                let eng = eng.clone();
                std::thread::spawn(move || read_all(&eng, blk * BS, BS as usize))
            };
            p.wait();
            eng.set_l1_hook(None);
            eng.write(blk * BS, &d2, false).unwrap();
            eng.flush_all_dirty().unwrap();
            evict(&eng, blk);
            p.release();
            let r = reader.join().unwrap();
            assert_eq!(&r[..8192], &d1[..8192], "{mode:?}: reader lost the dirty overlay");
            assert_eq!(read_all(&eng, blk * BS, BS as usize), d2, "{mode:?}: stale fill installed");
            eng.shutdown().unwrap();
        }
    }

    /// Blocks b and b+4096 share a write gate stripe: concurrent deferred writes, sync fallbacks
    /// and flushes across the stripe boundary must neither deadlock nor lose data.
    #[test]
    fn gate_stripe_collision_no_deadlock() {
        if skip() {
            return;
        }
        let (hdd, ssd) = devs(640, 32, false);
        let eng = open(&hdd, &ssd, cfg(CacheMode::WriteThrough, true, 5));
        let stop = Arc::new(AtomicBool::new(false));
        let flusher = {
            let (eng, stop) = (eng.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    eng.flush_all_dirty().unwrap();
                    std::thread::sleep(Duration::from_millis(3));
                }
            })
        };
        let bases = [10u64, 10 + 4096, 4095, 4095 + 4096 - 2];
        let writers: Vec<_> = bases
            .iter()
            .enumerate()
            .map(|(t, &b0)| {
                let eng = eng.clone();
                std::thread::spawn(move || {
                    for i in 0..150u64 {
                        // Spans two or three blocks, partly unaligned.
                        let off = b0 * BS + (i % 7) * 4096 + 512 * (t as u64 % 2);
                        let d = pattern(t as u64 * 1000 + i, (BS + 8192) as usize);
                        eng.write(off, &d, false).unwrap();
                        assert_eq!(read_all(&eng, off, d.len()), d, "writer {t} iteration {i}");
                    }
                })
            })
            .collect();
        let t0 = std::time::Instant::now();
        for w in writers {
            w.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        flusher.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(120), "suspiciously slow (gate contention)");
        eng.shutdown().unwrap();
    }
}

/// Merged lower reads over a scattered L1 hit pattern must keep deferred sectors: a missed block
/// is read from the lower tiers and patched with its deferred sectors, and a resident dirty block
/// is served from the L1 (never merged as a gap).
#[test]
fn scattered_l1_hits_with_deferred_sectors() {
    if skip() {
        return;
    }
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, ssd) = devs(32, 16, true);
        // Long defer latency: the writes must still be deferred when the merged read runs.
        let eng = open(&hdd, &ssd, EngineConfig { ram_defer_latency: Duration::from_secs(60), ..cfg(mode, true, 25) });
        let base = 4 * MIB;
        let mut want = pattern(9, MIB as usize);
        hdd.write_at(base, &want).unwrap();
        for i in (0..16u64).step_by(2) {
            read_all(&eng, base + i * BS, BS as usize);
        }
        assert!(eng.wait_promotions_idle(Duration::from_secs(10)));
        assert!(eng.telemetry().cache_used_bytes >= 8 * BS, "{mode:?}: hit blocks not in the L2");
        // Deferred sectors: one in a missed block, one in a resident block, one spanning both.
        for (at, seed) in [(3 * BS + 8192, 21u64), (4 * BS, 22), (7 * BS - 4096, 23)] {
            let p = pattern(seed, if seed == 23 { 8192 } else { 4096 });
            eng.write(base + at, &p, false).unwrap();
            want[at as usize..at as usize + p.len()].copy_from_slice(&p);
        }
        assert!(eng.l1_dirty_bytes() > 0, "{mode:?}: writes were not deferred");
        assert!(read_all(&eng, base, MIB as usize) == want, "{mode:?}: first read");
        assert!(eng.l1_dirty_bytes() > 0, "{mode:?}: writes flushed before the merged read finished");
        assert!(eng.telemetry().ram.merged_reads >= 1, "{mode:?}: no merged read");
        assert!(read_all(&eng, base + 512, MIB as usize - 1024) == want[512..MIB as usize - 512], "{mode:?}: second read");
        eng.shutdown().unwrap();
        let mut on_hdd = vec![0u8; MIB as usize];
        hdd.read_at(base, &mut on_hdd).unwrap();
        assert!(on_hdd == want, "{mode:?}: drained data differs");
    }
}

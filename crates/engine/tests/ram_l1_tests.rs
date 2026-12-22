//! RAM L1 cache: hit path, readback, coherence against a reference model, and concurrency.

use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::{BlockDevice, CacheEngine, EngineConfig};
use openwincache_protocol::CacheMode;
use rand::{Rng, SeedableRng};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// True if the environment forces deferred writes on (`OWC_RAM_DEFER_SECS=N`). Tests that check
/// the synchronous write path (journal contents, sync hooks, durability of acknowledged writes
/// across a crash) do not apply then; `ram_defer_tests` covers that mode.
fn defer_forced() -> bool {
    std::env::var("OWC_RAM_DEFER_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).is_some_and(|n| n > 0)
}

const MIB: u64 = 1024 * 1024;
const SECTOR: usize = 4096;

fn mk(hdd_mb: u64, ssd_mb: u64, ram_mb: u64, mode: CacheMode) -> (Arc<VirtualDisk>, Arc<VirtualCacheStore>, Arc<CacheEngine>) {
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: hdd_mb * MIB,
        sector_size: 512,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: ssd_mb * MIB,
        backing: Backing::Memory,
        latency_us: 0,
        ..Default::default()
    })
    .unwrap();
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd.clone(),
        EngineConfig {
            cache_mode: mode,
            ram_cache_bytes: ram_mb * MIB,
            ram_cache_lock: false,
            checkpoint_interval: Duration::ZERO,
            ..Default::default()
        },
    )
    .unwrap();
    (hdd, ssd, eng)
}

fn fill_pattern(buf: &mut [u8], seed: u64) {
    let mut r = rand::rngs::StdRng::seed_from_u64(seed);
    r.fill(buf);
}

#[test]
fn l1_hit_avoids_lower_tiers_and_reports_telemetry() {
    let (hdd, ssd, eng) = mk(256, 64, 64, CacheMode::WriteThrough);
    assert!(eng.telemetry().ram.capacity_bytes >= 64 * MIB);
    let mut data = vec![0u8; 65536];
    fill_pattern(&mut data, 1);
    hdd.write_at(3 * 65536, &data).unwrap();

    let mut buf = vec![0u8; 65536];
    eng.read(3 * 65536, &mut buf).unwrap();
    assert_eq!(buf, data);
    let (hr, sr) = (hdd.stats().reads(), ssd.stats().reads());
    for _ in 0..5 {
        buf.fill(0);
        eng.read(3 * 65536, &mut buf).unwrap();
        assert_eq!(buf, data);
        let mut small = vec![0u8; 512];
        eng.read(3 * 65536 + 4096 + 512, &mut small).unwrap();
        assert_eq!(&small[..], &data[4096 + 512..4096 + 1024]);
    }
    assert_eq!(hdd.stats().reads(), hr, "L1 hit must not read the HDD");
    assert_eq!(ssd.stats().reads(), sr, "L1 hit must not read the SSD");
    let t = eng.telemetry().ram;
    assert!(t.hits >= 10 && t.used_bytes >= 65536, "{t:?}");
    eng.shutdown().unwrap();
}

#[test]
fn write_readback_served_from_ram_in_both_modes() {
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, ssd, eng) = mk(256, 64, 64, mode);
        let mut data = vec![0u8; 128 * 1024];
        fill_pattern(&mut data, 2);
        eng.write(10 * 65536, &data, false).unwrap();
        let (hr, sr) = (hdd.stats().reads(), ssd.stats().reads());
        let mut buf = vec![0u8; data.len()];
        eng.read(10 * 65536, &mut buf).unwrap();
        assert_eq!(buf, data);
        assert_eq!((hdd.stats().reads(), ssd.stats().reads()), (hr, sr), "{mode:?}");
        eng.flush_all_dirty().unwrap();
        let mut on_hdd = vec![0u8; data.len()];
        hdd.read_at(10 * 65536, &mut on_hdd).unwrap();
        assert_eq!(on_hdd, data, "{mode:?}");
        eng.shutdown().unwrap();
    }
}

#[test]
fn unmap_keeps_l1_coherent_with_lower_tiers() {
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, _ssd, eng) = mk(256, 64, 64, mode);
        let mut old = vec![0u8; 65536];
        fill_pattern(&mut old, 3);
        hdd.write_at(20 * 65536, &old).unwrap();
        let mut buf = vec![0u8; 65536];
        eng.read(20 * 65536, &mut buf).unwrap();
        let mut new = vec![0u8; 65536];
        fill_pattern(&mut new, 4);
        eng.write(20 * 65536, &new, false).unwrap();
        eng.unmap(&[(20 * 65536 + 8192, 16384)]).unwrap();
        eng.read(20 * 65536, &mut buf).unwrap();
        // Whatever the lower tiers now return for the unmapped range, the L1 must agree with it.
        let lower = {
            eng.reset_cache().unwrap();
            let mut l = vec![0u8; 65536];
            eng.read(20 * 65536, &mut l).unwrap();
            l
        };
        assert_eq!(&buf[..8192], &new[..8192], "{mode:?}");
        assert_eq!(&buf[24576..], &new[24576..], "{mode:?}");
        assert_eq!(&buf[8192..24576], &lower[8192..24576], "{mode:?}: stale L1 after UNMAP");
        eng.shutdown().unwrap();
    }
}

#[test]
fn failed_write_does_not_leave_data_in_l1() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd, _ssd, eng) = mk(256, 64, 64, CacheMode::WriteThrough);
    let mut old = vec![0u8; 65536];
    fill_pattern(&mut old, 5);
    hdd.write_at(30 * 65536, &old).unwrap();
    let mut buf = vec![0u8; 65536];
    eng.read(30 * 65536, &mut buf).unwrap();
    hdd.faults().fail_after_writes(0);
    let new = vec![0xEEu8; 65536];
    assert!(eng.write(30 * 65536, &new, false).is_err());
    hdd.faults().revive();
    eng.read(30 * 65536, &mut buf).unwrap();
    let mut on_hdd = vec![0u8; 65536];
    hdd.read_at(30 * 65536, &mut on_hdd).unwrap();
    assert_eq!(buf, on_hdd, "L1 must not serve data of a failed write");
    eng.shutdown().unwrap();
}

#[test]
fn reset_cache_clears_l1() {
    let (_hdd, _ssd, eng) = mk(256, 64, 64, CacheMode::WriteThrough);
    let mut buf = vec![0u8; 65536];
    for b in 0..32u64 {
        eng.read(b * 65536, &mut buf).unwrap();
    }
    assert!(eng.telemetry().ram.used_bytes > 0);
    eng.reset_cache().unwrap();
    assert_eq!(eng.telemetry().ram.used_bytes, 0);
    eng.shutdown().unwrap();
}

/// Random reads, writes (512-byte granularity, unaligned, crossing blocks, up to the last
/// sector) and UNMAPs against a byte-exact model; the L1 (64 MiB) is smaller than the disk so
/// evictions happen constantly.
#[test]
fn random_ops_match_reference_model() {
    for (mode, seed) in [(CacheMode::WriteThrough, 11u64), (CacheMode::WriteBack, 12u64)] {
        let disk = 192 * MIB;
        let (hdd, _ssd, eng) = mk(disk / MIB, 48, 64, mode);
        let mut model = vec![0u8; disk as usize];
        fill_pattern(&mut model, seed ^ 0xABCD);
        hdd.write_at(0, &model).unwrap();
        // Bytes whose content is undefined after UNMAP until rewritten.
        let mut unknown = vec![false; (disk / 512) as usize];
        let mut r = rand::rngs::StdRng::seed_from_u64(seed);
        let mut buf = vec![0u8; 512 * 1024];
        for op in 0..12_000u32 {
            let len = 512 * r.gen_range(1..=512u64);
            let off = if r.gen_bool(0.05) {
                disk - len // tail of the disk (partial last block handling)
            } else if r.gen_bool(0.6) {
                // hot region so L1 hits, merges and readback interleave
                512 * r.gen_range(0..(16 * MIB - len) / 512)
            } else {
                512 * r.gen_range(0..(disk - len) / 512)
            };
            let (s, e) = (off as usize, (off + len) as usize);
            match r.gen_range(0..100) {
                0..=44 => {
                    let d = &mut buf[..len as usize];
                    fill_pattern(d, seed.wrapping_mul(1_000_003) + op as u64);
                    eng.write(off, d, r.gen_bool(0.05)).unwrap();
                    model[s..e].copy_from_slice(d);
                    unknown[s / 512..e / 512].iter_mut().for_each(|u| *u = false);
                }
                45..=94 => {
                    let d = &mut buf[..len as usize];
                    eng.read(off, d).unwrap();
                    for (i, chunk) in d.chunks(512).enumerate() {
                        let sec = s / 512 + i;
                        if !unknown[sec] {
                            let m = &model[sec * 512..sec * 512 + 512];
                            assert!(chunk == m, "{mode:?} op {op}: mismatch at byte {}", sec * 512);
                        }
                    }
                }
                95..=97 => {
                    eng.unmap(&[(off, len)]).unwrap();
                    unknown[s / 512..e / 512].iter_mut().for_each(|u| *u = true);
                }
                _ => {
                    if r.gen_bool(0.5) {
                        eng.flush_all_dirty().unwrap();
                    } else {
                        eng.sync_cache().unwrap();
                    }
                }
            }
        }
        eng.flush_all_dirty().unwrap();
        let t = eng.telemetry().ram;
        assert!(t.hits > 100 && t.evictions > 0, "{mode:?}: {t:?}");
        // After a full flush the HDD must match the model everywhere it is defined.
        let mut on_hdd = vec![0u8; disk as usize];
        hdd.read_at(0, &mut on_hdd).unwrap();
        for sec in 0..unknown.len() {
            if !unknown[sec] {
                assert!(on_hdd[sec * 512..sec * 512 + 512] == model[sec * 512..sec * 512 + 512], "{mode:?}: HDD sector {sec}");
            }
        }
        eng.shutdown().unwrap();
    }
}

/// Writers own disjoint sectors and stamp each 4 KiB sector with `(id, generation)`. Readers
/// check that a sector is never torn or misplaced and never older than the last generation
/// acknowledged before the read started. Sectors are spread over 4096 blocks so the 64 MiB L1
/// evicts constantly while the journal flusher and promoter run.
#[test]
fn concurrent_mcs_readers_writers_linearizable_per_sector() {
    const NSEC: usize = 4096;
    const WRITERS: usize = 12;
    const READERS: usize = 20;
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, _ssd, eng) = mk(256, 32, 64, mode);
        let sec_off = |i: usize| ((i * 37) % 4096) as u64 * 65536 + (i % 16) as u64 * SECTOR as u64;
        let stamp = |buf: &mut [u8], i: usize, g: u64| {
            let v = ((i as u64) << 40) | g;
            for c in buf.chunks_mut(8) {
                c.copy_from_slice(&v.to_le_bytes());
            }
        };
        let mut init = vec![0u8; SECTOR];
        for i in 0..NSEC {
            stamp(&mut init, i, 0);
            hdd.write_at(sec_off(i), &init).unwrap();
        }
        let acked: Arc<Vec<AtomicU64>> = Arc::new((0..NSEC).map(|_| AtomicU64::new(0)).collect());
        let stop = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut hs = Vec::new();
        for w in 0..WRITERS {
            let (eng, acked, stop) = (eng.clone(), acked.clone(), stop.clone());
            hs.push(std::thread::spawn(move || {
                let mut r = rand::rngs::StdRng::seed_from_u64(w as u64 + 100);
                let mut g = 0u64;
                let mut buf = vec![0u8; SECTOR];
                while !stop.load(Ordering::Relaxed) {
                    let i = WRITERS * r.gen_range(0..NSEC / WRITERS) + w;
                    g += 1;
                    stamp(&mut buf, i, g);
                    eng.write(sec_off(i), &buf, false).unwrap();
                    acked[i].store(g, Ordering::SeqCst);
                }
            }));
        }
        for t in 0..READERS {
            let (eng, acked, stop) = (eng.clone(), acked.clone(), stop.clone());
            hs.push(std::thread::spawn(move || {
                let mut r = rand::rngs::StdRng::seed_from_u64(t as u64 + 500);
                let mut buf = vec![0u8; SECTOR];
                while !stop.load(Ordering::Relaxed) {
                    let i = r.gen_range(0..NSEC);
                    let lo = acked[i].load(Ordering::SeqCst);
                    eng.read(sec_off(i), &mut buf).unwrap();
                    let v = u64::from_le_bytes(buf[..8].try_into().unwrap());
                    assert!(buf.chunks(8).all(|c| c == &v.to_le_bytes()), "torn sector {i}");
                    assert_eq!(v >> 40, i as u64, "misplaced data in sector {i}");
                    assert!(v & ((1 << 40) - 1) >= lo, "stale read sector {i}: {} < {lo}", v & ((1 << 40) - 1));
                }
            }));
        }
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::Relaxed);
        for h in hs {
            h.join().unwrap();
        }
        eng.flush_all_dirty().unwrap();
        let mut buf = vec![0u8; SECTOR];
        let mut want = vec![0u8; SECTOR];
        for i in 0..NSEC {
            stamp(&mut want, i, acked[i].load(Ordering::SeqCst));
            eng.read(sec_off(i), &mut buf).unwrap();
            assert!(buf == want, "{mode:?}: final engine read sector {i}");
            hdd.read_at(sec_off(i), &mut buf).unwrap();
            assert!(buf == want, "{mode:?}: final HDD sector {i}");
        }
        let t = eng.telemetry().ram;
        assert!(t.hits > 0 && t.evictions > 0, "{mode:?}: {t:?}");
        eng.shutdown().unwrap();
    }
}

/// Repeat reads served by the L1 must still teach the SSD tier: a sequential pass that bypassed
/// the L2 the first time gets promoted once the L1 sees it again.
#[test]
fn l1_hits_keep_l2_learning() {
    let (_hdd, _ssd, eng) = mk(256, 64, 64, CacheMode::WriteThrough);
    let mut buf = vec![0u8; MIB as usize];
    for i in 0..16u64 {
        eng.read(i * MIB, &mut buf).unwrap();
    }
    assert!(eng.wait_promotions_idle(Duration::from_secs(10)));
    let first = eng.telemetry().cache_used_bytes;
    for _ in 0..2 {
        for i in 0..16u64 {
            eng.read(i * MIB, &mut buf).unwrap();
        }
    }
    assert!(eng.wait_promotions_idle(Duration::from_secs(10)));
    let t = eng.telemetry();
    eprintln!("L2 used after first pass {first}, after L1-served passes {}", t.cache_used_bytes);
    assert!(t.ram.hits > 0);
    assert_eq!(t.cache_used_bytes, 16 * MIB, "L2 did not learn the hot sequential set");
    eng.shutdown().unwrap();
}

/// Throughput of concurrent 4 KiB random reads with and without L1 (run with --ignored).
#[test]
#[ignore]
fn bench_l1_concurrent_4k_reads() {
    for (ram, threads) in [(0u64, 1usize), (128, 1), (0, 32), (128, 32), (0, 128), (128, 128)] {
        let (_h, _s, eng) = mk(256, 128, ram, CacheMode::WriteThrough);
        let span = 64 * MIB;
        let mut b = vec![0u8; 65536];
        for off in (0..span).step_by(65536) {
            eng.read(off, &mut b).unwrap();
            eng.read(off, &mut b).unwrap();
        }
        std::thread::sleep(Duration::from_millis(300));
        let stop = Arc::new(AtomicBool::new(false));
        let ops = Arc::new(AtomicU64::new(0));
        let hs: Vec<_> = (0..threads)
            .map(|t| {
                let (eng, stop, ops) = (eng.clone(), stop.clone(), ops.clone());
                std::thread::spawn(move || {
                    let mut r = rand::rngs::StdRng::seed_from_u64(t as u64);
                    let mut buf = vec![0u8; 4096];
                    let mut n = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let off = r.gen_range(0..span / 4096) * 4096;
                        eng.read(off, &mut buf).unwrap();
                        n += 1;
                    }
                    ops.fetch_add(n, Ordering::Relaxed);
                })
            })
            .collect();
        std::thread::sleep(Duration::from_secs(2));
        stop.store(true, Ordering::Relaxed);
        for h in hs {
            h.join().unwrap();
        }
        let t = eng.telemetry();
        println!(
            "BENCH ram={ram} threads={threads} kiops={:.0} ram_hits={} read_hits={} misses={}",
            ops.load(Ordering::Relaxed) as f64 / 2000.0,
            t.ram.hits,
            t.read_hits,
            t.read_misses
        );
        eng.shutdown().unwrap();
    }
}

/// A large read over a scattered L1 hit pattern (every other block resident, all hits also in the
/// L2) is served by one merged lower read: the result must still be exact, and the missed blocks
/// must end up in the L1 afterwards.
#[test]
fn scattered_l1_hits_merge_into_one_lower_read() {
    let (hdd, _ssd, eng) = mk(256, 64, 64, CacheMode::WriteThrough);
    let bs = 65536u64;
    let base = 32 * MIB;
    let mut data = vec![0u8; MIB as usize];
    fill_pattern(&mut data, 77);
    hdd.write_at(base, &data).unwrap();
    let mut blk = vec![0u8; bs as usize];
    for i in (0..16u64).step_by(2) {
        eng.read(base + i * bs, &mut blk).unwrap();
    }
    assert!(eng.wait_promotions_idle(Duration::from_secs(10)));
    // Merge precondition: the hit blocks (the gaps of the merged run) are also in the L2.
    assert!(eng.telemetry().cache_used_bytes >= 8 * bs, "setup: hit blocks not in the L2");
    for i in 0..16u64 {
        assert_eq!(eng.l1_valid_mask((base + i * bs) / bs) != 0, i % 2 == 0, "setup: block {i}");
    }
    // Unaligned request: partial first and last block.
    let (off, len) = (base + 1000, MIB as usize - 3000);
    let mut buf = vec![0u8; len];
    eng.read(off, &mut buf).unwrap();
    assert!(buf == data[1000..1000 + len], "merged read returned wrong data");
    assert_eq!(eng.telemetry().ram.merged_reads, 1, "scattered hits were not merged");
    let mut full = vec![0u8; MIB as usize];
    eng.read(base, &mut full).unwrap();
    assert!(full == data, "second read returned wrong data");
    for i in 0..16u64 {
        assert_eq!(eng.l1_valid_mask((base + i * bs) / bs), 0xFFFF, "block {i} not fully in the L1");
    }
    eng.shutdown().unwrap();
}

/// Scan admission: a cyclic sequential scan over a set larger than the L1 keeps the part that fit
/// resident (no LRU thrash), so later passes hit the L1 for most of its capacity.
#[test]
fn cyclic_scan_larger_than_l1_keeps_a_stable_part() {
    let (_hdd, _ssd, eng) = mk(512, 256, 64, CacheMode::WriteThrough);
    let cap = eng.telemetry().ram.capacity_bytes;
    let set = cap + cap / 2;
    let mut buf = vec![0u8; MIB as usize];
    let pass = |eng: &CacheEngine, buf: &mut [u8]| {
        for off in (0..set).step_by(MIB as usize) {
            eng.read(off, buf).unwrap();
        }
    };
    pass(&eng, &mut buf);
    let h0 = eng.telemetry().ram.hit_bytes;
    pass(&eng, &mut buf);
    pass(&eng, &mut buf);
    let t = eng.telemetry().ram;
    let per_pass = (t.hit_bytes - h0) / 2;
    eprintln!("L1 cap {cap} set {set} hit bytes per pass {per_pass} scan_skips {}", t.scan_skips);
    assert!(t.scan_skips > 0, "scan admission never skipped a fill");
    assert!(per_pass >= cap * 8 / 10, "cyclic scan thrashed the L1: {per_pass} of {cap} per pass");
    eng.shutdown().unwrap();
}

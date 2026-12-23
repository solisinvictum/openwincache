//! Drain-time limit (`max_dirty_drain_secs`): scattered small writes must be throttled by the
//! estimated HDD drain time, not only by dirty bytes.

use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::{CacheEngine, EngineConfig};
use openwincache_protocol::{CacheMode, EnginePolicy, TelemetrySnapshot};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;
const HDD_MIB: u64 = 256;
const WRITES: usize = 1500;

fn defer_forced() -> bool {
    std::env::var("OWC_RAM_DEFER_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).is_some_and(|n| n > 0)
}

fn block_data(i: usize) -> Vec<u8> {
    vec![(i % 251) as u8 + 1; 4096]
}

/// Random 4 KiB writes to distinct 64 KiB blocks of a seeky HDD, with a 30 s defer window so only
/// the limits can force flushing. Returns telemetry right after the writes and the shutdown time.
fn run(drain_secs: u32) -> (TelemetrySnapshot, Duration, Vec<u64>, Arc<VirtualDisk>, Arc<VirtualCacheStore>) {
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: HDD_MIB * MIB,
        sector_size: 512,
        backing: Backing::Memory,
        seek_latency_us: 1000,
        bandwidth_mb_s: Some(200),
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: 512 * MIB,
        backing: Backing::Memory,
        latency_us: 0,
        ..Default::default()
    })
    .unwrap();
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd.clone(),
        EngineConfig {
            cache_mode: CacheMode::WriteBack,
            fg_idle_gap: Duration::from_millis(0),
            policy: EnginePolicy { defer_write_secs: 30, max_dirty_drain_secs: drain_secs, ..EnginePolicy::default() },
            ..Default::default()
        },
    )
    .unwrap();

    // Deterministic permutation of the 64 KiB blocks.
    let nblocks = (HDD_MIB * MIB / 65536) as usize;
    let mut order: Vec<u64> = (0..nblocks as u64).collect();
    let mut x: u64 = 0x2026_1222_0435;
    for i in (1..order.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        order.swap(i, (x % (i as u64 + 1)) as usize);
    }
    let offs: Vec<u64> = order[..WRITES].iter().map(|b| b * 65536).collect();
    let mut max_est = 0f64;
    for (i, &off) in offs.iter().enumerate() {
        eng.write(off, &block_data(i), false).unwrap();
        if drain_secs > 0 && i % 50 == 0 {
            max_est = max_est.max(eng.telemetry().est_drain_secs);
        }
    }
    let t = eng.telemetry();
    if drain_secs > 0 {
        // Sampled during the run: the limit must hold throughout, not only at the end.
        assert!(max_est <= drain_secs as f64 + 0.1, "est_drain exceeded the limit during writes: {max_est}");
    }
    let t0 = Instant::now();
    eng.shutdown().unwrap();
    (t, t0.elapsed(), offs, hdd, ssd)
}

fn verify(hdd: &VirtualDisk, offs: &[u64]) {
    use openwincache_engine::BlockDevice;
    let mut buf = vec![0u8; 4096];
    for (i, &off) in offs.iter().enumerate() {
        hdd.read_at(off, &mut buf).unwrap();
        assert_eq!(buf, block_data(i), "write {i} at {off} missing on HDD after shutdown");
    }
}

#[test]
fn drain_limit_throttles_scattered_writes() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (t, shut, offs, hdd, _ssd) = run(1);
    eprintln!(
        "limited: est_drain={:.2}s runs={} dirty={} seek_us={} seq={:.0}MB/s shutdown={:?}",
        t.est_drain_secs, t.dirty_runs, t.dirty_bytes, t.drain_seek_us, t.drain_seq_mb_s, shut
    );
    assert!(t.est_drain_secs <= 1.1, "est_drain {} above limit", t.est_drain_secs);
    assert!(t.dirty_runs < WRITES as u64, "limit never forced a flush");
    // The byte limit is far above the 6 MB written here, so only the drain-time limit can have
    // forced those flushes.
    assert!(EnginePolicy::default().max_dirty_bytes > 16 * (WRITES as u64 * 4096));
    assert!(t.bytes_written_to_hdd > 0);
    assert!(
        t.drain_seek_us < openwincache_engine::flusher::DRAIN_SEEK_US_INIT / 2,
        "seek cost was not calibrated: {}",
        t.drain_seek_us
    );
    // Drain at shutdown must roughly match the estimate (generous bound for slow CI).
    assert!(shut < Duration::from_secs(10), "shutdown drain took {shut:?}");
    verify(&hdd, &offs);
}

/// The drain calibration lives in the superblock: a restart on the same cache and disk must start
/// from the learned values instead of the conservative initial ones.
#[test]
fn drain_calibration_survives_restart() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    use openwincache_engine::flusher::{restore_gap_costs, DRAIN_SEEK_US_INIT};
    use openwincache_engine::superblock::SuperblockManager;
    let (t, _shut, _offs, hdd, ssd) = run(1);
    assert!(t.drain_seek_us < DRAIN_SEEK_US_INIT / 2, "not calibrated: {}", t.drain_seek_us);
    // `drain_seek_us` is the per-run prediction for the dirty set of the moment, so it is no
    // stable value to compare across a restart; the learned model is the per-class gap costs and
    // the bandwidth (this small-run load only calibrates the gap costs), which must come back
    // from the superblock.
    let learned = |ssd: &Arc<VirtualCacheStore>| {
        let sb = SuperblockManager::new(ssd.clone()).load().unwrap().expect("superblock");
        (restore_gap_costs(&sb.drain_gap_costs), sb.drain_seq_bps)
    };
    let (gaps, bps) = learned(&ssd);
    assert!(gaps.iter().any(|&c| c > 0), "no gap cost learned: {gaps:?}");
    let eng = CacheEngine::new(
        hdd,
        ssd.clone(),
        EngineConfig { cache_mode: CacheMode::WriteBack, ..Default::default() },
    )
    .unwrap();
    let r = eng.telemetry();
    eprintln!("before restart seq={:.0}MB/s after restart seq={:.0}MB/s gaps={gaps:?}", t.drain_seq_mb_s, r.drain_seq_mb_s);
    assert!(
        (r.drain_seq_mb_s - bps as f64 / (1024.0 * 1024.0)).abs() < 1.0,
        "bandwidth calibration lost on restart: {} MB/s, stored {} B/s",
        r.drain_seq_mb_s,
        bps
    );
    eng.shutdown().unwrap();
    // A restart without new flushes must keep the learned costs, not reset them.
    assert_eq!(learned(&ssd), (gaps, bps), "restart lost the drain model");
}

#[test]
fn drain_limit_off_keeps_scattered_writes_deferred() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (t, _shut, offs, hdd, _ssd) = run(0);
    eprintln!("unlimited: est_drain={:.2}s runs={} dirty={}", t.est_drain_secs, t.dirty_runs, t.dirty_bytes);
    // Nothing may be flushed early: every write is still dirty when the burst ends.
    assert_eq!(t.dirty_bytes, WRITES as u64 * 4096, "control run flushed before the defer window");
    // Real cost on this disk is ~1500 x 1 ms + 6 MB / 200 MB/s = 1.5 s, independent of whether
    // the seek estimate is still the uncalibrated start value.
    assert!(t.est_drain_secs > 1.2, "control run should exceed the 1 s limit of the limited run");
    verify(&hdd, &offs);
}

#[test]
fn drain_limit_is_clamped_to_the_maximum() {
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 16 * MIB,
        sector_size: 512,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: 16 * MIB,
        backing: Backing::Memory,
        latency_us: 0,
        ..Default::default()
    })
    .unwrap();
    let eng = CacheEngine::new(
        hdd,
        ssd,
        EngineConfig {
            policy: EnginePolicy { max_dirty_drain_secs: u32::MAX, ..EnginePolicy::default() },
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(eng.policy().1.max_dirty_drain_secs, openwincache_protocol::MAX_DIRTY_DRAIN_SECS);
    eng.set_policy(EnginePolicy { max_dirty_drain_secs: 7200, ..EnginePolicy::default() });
    assert_eq!(eng.policy().1.max_dirty_drain_secs, openwincache_protocol::MAX_DIRTY_DRAIN_SECS);
    eng.set_policy(EnginePolicy { max_dirty_drain_secs: 0, ..EnginePolicy::default() });
    assert_eq!(eng.policy().1.max_dirty_drain_secs, 0, "0 = off must survive");
    eng.shutdown().unwrap();
}

/// Regression (ThinkPad 22.12.2026): a large sequential burst followed by scattered writes kept
/// the estimated drain time over the limit until the oldest-first flusher had drained almost
/// everything. Writers were blocked for about a minute, the virtual disk driver timed out and
/// Windows dropped the disk. The limit must throttle writers, never stall them.
#[test]
fn drain_limit_never_stalls_writers_after_sequential_burst() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: HDD_MIB * MIB,
        sector_size: 512,
        backing: Backing::Memory,
        seek_latency_us: 1000,
        bandwidth_mb_s: Some(5),
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: 512 * MIB,
        backing: Backing::Memory,
        latency_us: 0,
        ..Default::default()
    })
    .unwrap();
    let pol = |drain: u32| EnginePolicy {
        defer_write_secs: 30,
        max_dirty_bytes: 1024 * MIB,
        max_dirty_drain_secs: drain,
        ..EnginePolicy::default()
    };
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig {
            cache_mode: CacheMode::WriteBack,
            fg_idle_gap: Duration::from_millis(0),
            policy: pol(0),
            ..Default::default()
        },
    )
    .unwrap();
    // 48 MiB sequential burst without a drain limit: ~9.6 s of HDD work at 5 MB/s.
    let seq = vec![0x5Au8; MIB as usize];
    for i in 0..48u64 {
        eng.write(i * MIB, &seq, false).unwrap();
    }
    assert!(eng.telemetry().dirty_bytes >= 48 * MIB, "burst was flushed before the defer window");
    // Now a 1 s drain limit and scattered writes behind the burst.
    eng.set_policy(pol(1));
    let offs: Vec<u64> = (0..120u64).map(|i| 128 * MIB + i * 7 * 65536).collect();
    let mut worst = Duration::ZERO;
    for (i, &off) in offs.iter().enumerate() {
        let t0 = Instant::now();
        eng.write(off, &block_data(i), false).unwrap();
        worst = worst.max(t0.elapsed());
    }
    let t = eng.telemetry();
    eprintln!("worst write latency {worst:?}, est_drain={:.2}s dirty={}", t.est_drain_secs, t.dirty_bytes);
    assert!(worst < Duration::from_millis(1500), "writer stalled for {worst:?}");
    eng.shutdown().unwrap();
    verify(&hdd, &offs);
    use openwincache_engine::BlockDevice;
    let mut buf = vec![0u8; MIB as usize];
    hdd.read_at(47 * MIB, &mut buf).unwrap();
    assert_eq!(buf, seq, "sequential burst missing on HDD after shutdown");
}

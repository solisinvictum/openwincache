//! Deterministic interleaving tests for the RAM L1 coherence protocol.
//! Run with `cargo test -p openwincache-engine --features test-hooks --test ram_l1_interleave_tests`.
#![cfg(feature = "test-hooks")]

use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::engine::{L1Hook, L1HookPoint};
use openwincache_engine::{BlockDevice, CacheEngine, EngineConfig};
use openwincache_protocol::CacheMode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// True if the environment forces deferred writes on (`OWC_RAM_DEFER_SECS=N`). Tests that check
/// the synchronous write path (journal contents, sync hooks, durability of acknowledged writes
/// across a crash) do not apply then; `ram_defer_tests` covers that mode.
fn defer_forced() -> bool {
    std::env::var("OWC_RAM_DEFER_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).is_some_and(|n| n > 0)
}

const MIB: u64 = 1024 * 1024;
const BS: u64 = 65536;

fn mk(mode: CacheMode) -> (Arc<VirtualDisk>, Arc<CacheEngine>) {
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 256 * MIB,
        sector_size: 512,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: 32 * MIB,
        backing: Backing::Memory,
        latency_us: 0,
        ..Default::default()
    })
    .unwrap();
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig {
            cache_mode: mode,
            ram_cache_bytes: 64 * MIB,
            ram_cache_lock: false,
            checkpoint_interval: Duration::ZERO,
            ..Default::default()
        },
    )
    .unwrap();
    (hdd, eng)
}

/// Pauses the first thread reaching `(point, block)` until `release()`.
struct Pause {
    reached: Receiver<()>,
    go: Sender<()>,
}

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

fn read_block(eng: &CacheEngine, block: u64) -> Vec<u8> {
    let mut buf = vec![0u8; BS as usize];
    eng.read(block * BS, &mut buf).unwrap();
    buf
}

/// A fill that read pre-write data must not be installed after the write completed and its L1
/// entry was evicted.
#[test]
fn fill_started_before_write_is_rejected() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, eng) = mk(mode);
        let blk = 5;
        hdd.write_at(blk * BS, &vec![0x11; BS as usize]).unwrap();
        let p = pause_at(&eng, L1HookPoint::AfterLowerRead, blk);
        let reader = {
            let eng = eng.clone();
            std::thread::spawn(move || read_block(&eng, blk))
        };
        p.wait();
        eng.set_l1_hook(None);
        eng.write(blk * BS, &vec![0x22; BS as usize], false).unwrap();
        evict(&eng, blk);
        p.release();
        assert!(reader.join().unwrap().iter().all(|&x| x == 0x11));
        assert!(read_block(&eng, blk).iter().all(|&x| x == 0x22), "{mode:?}: stale fill installed");
        eng.shutdown().unwrap();
    }
}

/// A sub-sector write to an uncached block: a concurrent fill with the old sector content must be
/// dropped by the write's post-step.
#[test]
fn fill_during_partial_write_is_invalidated() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, eng) = mk(mode);
        let blk = 7;
        hdd.write_at(blk * BS, &vec![0x11; BS as usize]).unwrap();
        let p = pause_at(&eng, L1HookPoint::BeforeLowerWrite, blk);
        let writer = {
            let eng = eng.clone();
            std::thread::spawn(move || eng.write(blk * BS + 512, &[0x33; 512], false).unwrap())
        };
        p.wait();
        eng.set_l1_hook(None);
        // Reads the old content from the lower tiers and fills all sectors.
        assert!(read_block(&eng, blk).iter().all(|&x| x == 0x11));
        p.release();
        writer.join().unwrap();
        let b = read_block(&eng, blk);
        assert!(b[..512].iter().all(|&x| x == 0x11), "{mode:?}");
        assert!(b[512..1024].iter().all(|&x| x == 0x33), "{mode:?}: partial write lost (stale L1)");
        assert!(b[1024..].iter().all(|&x| x == 0x11), "{mode:?}");
        eng.shutdown().unwrap();
    }
}

/// The written block is evicted while the lower write is in flight and refilled with old data;
/// the write's post-step must invalidate the refill.
#[test]
fn eviction_and_refill_during_write_is_invalidated() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
        let (hdd, eng) = mk(mode);
        let blk = 9;
        hdd.write_at(blk * BS, &vec![0x11; BS as usize]).unwrap();
        let p = pause_at(&eng, L1HookPoint::BeforeLowerWrite, blk);
        let writer = {
            let eng = eng.clone();
            std::thread::spawn(move || eng.write(blk * BS, &vec![0x44; BS as usize], false).unwrap())
        };
        p.wait();
        eng.set_l1_hook(None);
        evict(&eng, blk);
        // Refill from the lower tiers, which still hold the old data.
        assert!(read_block(&eng, blk).iter().all(|&x| x == 0x11));
        p.release();
        writer.join().unwrap();
        assert!(read_block(&eng, blk).iter().all(|&x| x == 0x44), "{mode:?}: stale refill survived");
        eng.shutdown().unwrap();
    }
}

/// A fill carrying pre-UNMAP overlay data must not be installed after the UNMAP.
#[test]
fn fill_racing_unmap_is_rejected() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd, eng) = mk(CacheMode::WriteBack);
    let blk = 11;
    hdd.write_at(blk * BS, &vec![0x11; BS as usize]).unwrap();
    eng.write(blk * BS, &vec![0x55; BS as usize], false).unwrap();
    evict(&eng, blk);
    let p = pause_at(&eng, L1HookPoint::AfterLowerRead, blk);
    let reader = {
        let eng = eng.clone();
        std::thread::spawn(move || read_block(&eng, blk))
    };
    p.wait();
    eng.set_l1_hook(None);
    eng.unmap(&[(blk * BS, BS)]).unwrap();
    p.release();
    reader.join().unwrap();
    let after = read_block(&eng, blk);
    eng.reset_cache().unwrap();
    let lower = read_block(&eng, blk);
    assert_eq!(after, lower, "L1 disagrees with the lower tiers after UNMAP");
    eng.shutdown().unwrap();
}

/// A fill racing `reset_cache` must not survive it.
#[test]
fn fill_racing_reset_is_rejected() {
    let (hdd, eng) = mk(CacheMode::WriteThrough);
    let blk = 13;
    hdd.write_at(blk * BS, &vec![0x11; BS as usize]).unwrap();
    let p = pause_at(&eng, L1HookPoint::AfterLowerRead, blk);
    let reader = {
        let eng = eng.clone();
        std::thread::spawn(move || read_block(&eng, blk))
    };
    p.wait();
    eng.set_l1_hook(None);
    eng.reset_cache().unwrap();
    p.release();
    reader.join().unwrap();
    assert!(!eng.l1_resident(blk), "fill survived reset_cache");
    eng.shutdown().unwrap();
}

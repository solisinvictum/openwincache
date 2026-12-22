use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::rules::RuleAction;
use openwincache_engine::{BlockDevice, CacheEngine, EngineConfig};
use openwincache_protocol::{CacheMode, EnginePolicy, PrewarmPhase, WorkloadProfile};
use std::sync::Arc;
use std::time::Duration;

/// True if the environment forces deferred writes on (`OWC_RAM_DEFER_SECS=N`). Tests that check
/// the synchronous write path (journal contents, sync hooks, durability of acknowledged writes
/// across a crash) do not apply then; `ram_defer_tests` covers that mode.
fn defer_forced() -> bool {
    std::env::var("OWC_RAM_DEFER_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).is_some_and(|n| n > 0)
}

fn mk_devs(hdd_mb: u64, cache_mb: u64, seek_us: u64, smr_every: u64, smr_us: u64) -> (Arc<VirtualDisk>, Arc<VirtualCacheStore>) {
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: hdd_mb * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        seek_latency_us: seek_us,
        smr_spike_every_n_writes: smr_every,
        smr_spike_us: smr_us,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: cache_mb * 1024 * 1024,
        backing: Backing::Memory,
        latency_us: 0,
        ..Default::default()
    })
    .unwrap();
    (hdd, ssd)
}

/// Waits for the engine's async promoter to drain instead of sleeping a fixed interval, so tests
/// stay deterministic on slow or heavily loaded CI runners.
fn wait_for_promos(eng: &CacheEngine) {
    assert!(
        eng.wait_promotions_idle(Duration::from_secs(10)),
        "async promotions did not settle within 10s"
    );
}

#[test]
fn write_through_caches_reads_and_invalidates_on_write() {
    let (hdd, ssd) = mk_devs(8, 2, 0, 0, 0);
    let pat = vec![0xA5u8; 65536];
    hdd.write_at(0, &pat).unwrap();

    let eng = CacheEngine::new(hdd.clone(), ssd.clone(), EngineConfig::default()).unwrap();
    let mut buf = vec![0u8; 65536];

    // Cold read -> HDD miss -> async promotion
    eng.read(0, &mut buf).unwrap();
    assert_eq!(buf, pat);
    wait_for_promos(&eng);

    let hdd_reads_after_cold = hdd.stats().reads();
    // Warm read -> SSD hit (no additional HDD reads!)
    eng.read(0, &mut buf).unwrap();
    assert_eq!(buf, pat);
    assert_eq!(hdd.stats().reads(), hdd_reads_after_cold);
    assert!(eng.telemetry().read_hits >= 1);

    // Write-through invalidates before returning -> subsequent read MUST see new data
    let new_pat = vec![0x5Au8; 65536];
    eng.write(0, &new_pat, false).unwrap();
    eng.read(0, &mut buf).unwrap();
    assert_eq!(buf, new_pat);

    eng.shutdown().unwrap();
}

#[test]
fn clean_and_unclean_shutdown_behavior() {
    let (hdd, ssd) = mk_devs(8, 2, 0, 0, 0);
    hdd.write_at(0, &[1u8; 65536]).unwrap();

    // First run + clean shutdown persists the read-cache index
    {
        let eng = CacheEngine::new(hdd.clone(), ssd.clone(), EngineConfig::default()).unwrap();
        assert!(!eng.was_clean_start());
        assert!(!eng.was_index_reloaded());
        let mut b = vec![0u8; 65536];
        eng.read(0, &mut b).unwrap();
        wait_for_promos(&eng);
        eng.shutdown().unwrap();
    }

    // Second run sees clean_shutdown = true AND reloads the warm read cache with 0 HDD reads,
    // then performs a write + simulates an unclean drop (BSOD/crash)
    {
        let eng = CacheEngine::new(hdd.clone(), ssd.clone(), EngineConfig::default()).unwrap();
        assert!(eng.was_clean_start());
        assert!(eng.was_index_reloaded(), "clean restart should reload persisted read cache");
        assert_eq!(eng.telemetry().cache_used_bytes, 65536);

        let hdd_reads_before = hdd.stats().reads();
        let mut b = vec![0u8; 65536];
        eng.read(0, &mut b).unwrap();
        assert_eq!(b, [1u8; 65536]);
        assert_eq!(hdd.stats().reads(), hdd_reads_before, "reloaded block must hit SSD with 0 HDD reads");

        // Write invalidates + fences crash-safe flag, then drop WITHOUT calling shutdown()
        eng.write(0, &[5u8; 65536], false).unwrap();
        drop(eng);
    }

    // Update HDD directly -> third run must see unclean start + fenced index and NOT serve stale data
    hdd.write_at(0, &[9u8; 65536]).unwrap();
    let eng = CacheEngine::new(hdd.clone(), ssd.clone(), EngineConfig::default()).unwrap();
    assert!(!eng.was_clean_start());
    assert!(!eng.was_index_reloaded());
    let mut b = vec![0u8; 65536];
    eng.read(0, &mut b).unwrap();
    assert_eq!(b, [9u8; 65536]);
    eng.shutdown().unwrap();
}

#[test]
fn workload_profiles_behave_as_designed() {
    // Gaming & Apps bypasses long sequential reads
    let (hdd, ssd) = mk_devs(16, 2, 0, 0, 0);
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd.clone(),
        EngineConfig {
            policy: EnginePolicy::for_profile(WorkloadProfile::GamingAndApps),
            ..Default::default()
        },
    )
    .unwrap();
    let mut b = vec![0u8; 512 * 1024]; // 512 KiB sequential read >= 256 KiB threshold
    eng.read(0, &mut b).unwrap();
    eng.read(512 * 1024, &mut b).unwrap();
    wait_for_promos(&eng);
    assert!(eng.telemetry().sequential_bypasses > 0);
    assert_eq!(eng.telemetry().cache_used_bytes, 0);
    eng.shutdown().unwrap();

    // Media & Video caches sequential streams AND performs read-ahead
    let (hdd2, ssd2) = mk_devs(16, 4, 0, 0, 0);
    let eng2 = CacheEngine::new(
        hdd2,
        ssd2,
        EngineConfig {
            policy: EnginePolicy::for_profile(WorkloadProfile::MediaAndVideo),
            ..Default::default()
        },
    )
    .unwrap();
    let mut b2 = vec![0u8; 64 * 1024];
    eng2.read(0, &mut b2).unwrap();
    eng2.read(64 * 1024, &mut b2).unwrap(); // sequential stream -> triggers read-ahead of 4 blocks
    wait_for_promos(&eng2);
    assert!(eng2.telemetry().promotions >= 4, "media profile should cache + read-ahead");
    eng2.shutdown().unwrap();
}

#[test]
fn rules_precedence_and_prewarm() {
    let (hdd, ssd) = mk_devs(8, 2, 0, 0, 0);
    hdd.write_at(0, &[7u8; 128 * 1024]).unwrap();
    let eng = CacheEngine::new(hdd.clone(), ssd, EngineConfig::default()).unwrap();
    eng.set_profile(WorkloadProfile::GamingAndApps); // bypasses sequential by default

    // Pin blocks 0..128K, but Exclude 64K..128K (Exclude > Pin > Profile)
    eng.rules().register_virtual_extent(0, 128 * 1024, RuleAction::Pin);
    eng.rules().register_virtual_extent(64 * 1024, 64 * 1024, RuleAction::Exclude);
    eng.rules().register_virtual_folder("V:\\Games\\Hot", vec![(0, 64 * 1024)]);

    let warmed = eng.prewarm_folder("V:\\Games\\Hot").unwrap();
    assert_eq!(warmed, 1);

    // Block 0 is now warm hit; block 1 (excluded) must bypass even on repeated reads
    let hdd_before = hdd.stats().reads();
    let mut b = vec![0u8; 65536];
    eng.read(0, &mut b).unwrap();
    assert_eq!(b, [7u8; 65536]);
    assert_eq!(hdd.stats().reads(), hdd_before, "prewarmed block must hit SSD");

    eng.read(64 * 1024, &mut b).unwrap();
    wait_for_promos(&eng);
    eng.read(64 * 1024, &mut b).unwrap();
    assert!(eng.telemetry().sequential_bypasses > 0);
    eng.shutdown().unwrap();
}

#[test]
fn write_back_three_tier_flush_and_write_to_read_promotion() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd, ssd) = mk_devs(8, 2, 0, 4, 2000);
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd.clone(),
        EngineConfig {
            cache_mode: CacheMode::WriteBack,
            fg_idle_gap: Duration::from_millis(0),
            ..Default::default()
        },
    )
    .unwrap();
    // Keep the background trickle flusher from flushing block 0 before the dirty read below;
    // `flush_all_dirty()` still flushes explicitly while paused.
    eng.pause_flusher(true);

    // Write block 0 (read after write -> promoted on flush) & block 2 (write-once -> NOT promoted)
    let d0 = vec![0x11u8; 65536];
    let d2 = vec![0x22u8; 65536];
    eng.write(0, &d0, false).unwrap();
    eng.write(2 * 65536, &d2, false).unwrap();

    // Read block 0 while dirty -> tier 1 dirty hit + marks read_after_write
    let mut r = vec![0u8; 65536];
    eng.read(0, &mut r).unwrap();
    assert_eq!(r, d0);
    assert!(eng.telemetry().dirty_hits >= 1);

    // Flush dirty blocks to HDD
    eng.flush_all_dirty().unwrap();
    wait_for_promos(&eng);

    let mut on_hdd = vec![0u8; 65536];
    hdd.read_at(0, &mut on_hdd).unwrap();
    assert_eq!(on_hdd, d0);
    hdd.read_at(2 * 65536, &mut on_hdd).unwrap();
    assert_eq!(on_hdd, d2);

    // Block 0 (read_after_write) should be warm in read cache; block 2 should NOT have been promoted
    let hdd_reads = hdd.stats().reads();
    eng.read(0, &mut r).unwrap();
    assert_eq!(hdd.stats().reads(), hdd_reads, "read-after-write block stayed in read cache");

    eng.shutdown().unwrap();
}

#[test]
fn block_size_change_drains_dirty_journal_before_reformat() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    let cfg = |kb: u32| EngineConfig {
        cache_mode: CacheMode::WriteBack,
        fg_idle_gap: Duration::from_secs(60),
        policy: EnginePolicy { block_size_kb: kb, ..Default::default() },
        ..Default::default()
    };
    let eng = CacheEngine::new(hdd.clone(), ssd.clone(), cfg(16)).unwrap();
    eng.pause_flusher(true);
    eng.write(65536, &vec![0x5Au8; 32768], true).unwrap();
    drop(eng);
    assert!(openwincache_engine::engine::store_has_dirty_journal(ssd.clone()).unwrap());
    let mut before = vec![0u8; 32768];
    hdd.read_at(65536, &mut before).unwrap();
    assert_ne!(before, vec![0x5Au8; 32768], "data must still be only in the journal");

    // Reopen with another block size: the old journal is replayed before the reformat.
    let eng = CacheEngine::new(hdd.clone(), ssd.clone(), cfg(64)).unwrap();
    let mut after = vec![0u8; 32768];
    hdd.read_at(65536, &mut after).unwrap();
    assert_eq!(after, vec![0x5Au8; 32768], "acknowledged write-back data lost on layout change");
    eng.shutdown().unwrap();
}

#[test]
fn zeroed_hdd_fingerprint_is_no_wildcard_for_dirty_replay() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd_a, ssd) = mk_devs(8, 2, 0, 0, 0);
    hdd_a.set_fingerprint(0xAAAA_1111);
    let eng = CacheEngine::new(
        hdd_a.clone(),
        ssd.clone(),
        EngineConfig { cache_mode: CacheMode::WriteBack, fg_idle_gap: Duration::from_secs(60), ..Default::default() },
    )
    .unwrap();
    eng.pause_flusher(true);
    eng.write(0, &vec![0xABu8; 65536], true).unwrap();
    drop(eng);
    // Same capacity, but this disk reports no fingerprint: no replay of disk A's journal.
    let hdd_b = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 8 * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    hdd_b.set_fingerprint(0);
    assert!(CacheEngine::new(
        hdd_b.clone(),
        ssd.clone(),
        EngineConfig { cache_mode: CacheMode::WriteBack, ..Default::default() },
    )
    .is_err());
}

#[test]
fn hdd_fingerprint_mismatch_refuses_dirty_replay_but_allows_clean_reformat() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd_a, ssd) = mk_devs(8, 2, 0, 0, 0);
    hdd_a.set_fingerprint(0xAAAA_1111);
    let hdd_b = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 8 * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    hdd_b.set_fingerprint(0xBBBB_2222);

    // 1. Write dirty data in Write-Back mode with flusher paused, then crash (drop without shutdown)
    let eng_a = CacheEngine::new(
        hdd_a.clone(),
        ssd.clone(),
        EngineConfig {
            cache_mode: CacheMode::WriteBack,
            fg_idle_gap: Duration::from_secs(60),
            ..Default::default()
        },
    )
    .unwrap();
    eng_a.pause_flusher(true);
    eng_a.write(0, &vec![0xABu8; 65536], true).unwrap();
    assert!(eng_a.telemetry().dirty_bytes > 0);
    drop(eng_a);

    assert!(openwincache_engine::engine::store_has_dirty_journal(ssd.clone()).unwrap());

    // 2. Opening the same SSD cache against HDD B must REFUSE to replay HDD A's dirty journal!
    let err = CacheEngine::new(
        hdd_b.clone(),
        ssd.clone(),
        EngineConfig { cache_mode: CacheMode::WriteBack, ..Default::default() },
    )
    .err()
    .expect("must refuse dirty cache belonging to another disk");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // 3. Reopening against HDD A recovers and cleanly shuts down (flushing dirty data to HDD A)
    let eng_a2 = CacheEngine::new(
        hdd_a.clone(),
        ssd.clone(),
        EngineConfig { cache_mode: CacheMode::WriteBack, ..Default::default() },
    )
    .unwrap();
    eng_a2.shutdown().unwrap();
    assert!(!openwincache_engine::engine::store_has_dirty_journal(ssd.clone()).unwrap());

    // 4. Now that the cache is cleanly flushed, pointing it at HDD B reformats cleanly!
    let eng_b = CacheEngine::new(
        hdd_b.clone(),
        ssd.clone(),
        EngineConfig { cache_mode: CacheMode::WriteThrough, ..Default::default() },
    )
    .unwrap();
    eng_b.shutdown().unwrap();
}

#[test]
fn prewarm_replaces_cold_cache_protects_hot_and_pinned_and_never_self_evicts() {
    // Small 2 MiB cache store (~20-26 read slots of 64 KiB each) vs 8 MiB HDD (128 blocks).
    let (hdd, ssd) = mk_devs(8, 2, 0, 0, 0);
    for b in 0..128u64 {
        hdd.write_at(b * 65536, &vec![(b as u8).wrapping_add(1); 65536]).unwrap();
    }
    let eng = CacheEngine::new(hdd.clone(), ssd, EngineConfig::default()).unwrap();
    let cap_blocks = eng.telemetry().cache_capacity_bytes / 65536;
    assert!(cap_blocks >= 8 && cap_blocks < 64, "unexpected cache slots: {cap_blocks}");

    let mut buf = vec![0u8; 65536];
    // Seed 3 actively HOT blocks (blocks 0..3): cold miss -> promote, then 2 warm hits (freq == 2).
    for b in 0..3u64 {
        eng.read(b * 65536, &mut buf).unwrap();
    }
    wait_for_promos(&eng);
    for _ in 0..2 {
        for b in 0..3u64 {
            eng.read(b * 65536, &mut buf).unwrap();
        }
    }
    // Seed 2 COLD one-hit blocks (blocks 3..5): promoted to probation with freq == 0.
    for b in 3..5u64 {
        eng.read(b * 65536, &mut buf).unwrap();
    }
    wait_for_promos(&eng);
    assert_eq!(eng.telemetry().cache_used_bytes, 5 * 65536);

    // Pre-warm a virtual folder larger than the entire cache (100 blocks = 6.25 MiB).
    // Include an excluded block (block 10) to verify exclusions are respected too.
    eng.rules().register_virtual_extent(10 * 65536, 65536, RuleAction::Exclude);
    eng.rules().register_virtual_folder("V:\\HugeFolder", vec![(5 * 65536, 100 * 65536)]);

    let started = eng.start_prewarm("V:\\HugeFolder").unwrap();
    assert!(started.phase.is_active());

    for _ in 0..200 {
        if !eng.telemetry().prewarm.phase.is_active() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let final_t = eng.telemetry();
    assert_eq!(final_t.prewarm.phase, PrewarmPhase::Completed);
    assert!(final_t.prewarm.capped_by_capacity, "should report capacity cap");
    assert_eq!(final_t.cache_used_bytes, final_t.cache_capacity_bytes);
    // Must replace ONLY the 2 cold blocks (3..5), keep the 3 hot blocks (0..3), and NEVER self-evict!
    assert_eq!(final_t.evictions, 2, "must evict only the 2 cold blocks, zero self-thrashing");
    assert_eq!(final_t.prewarm.replaced_bytes, 2 * 65536);
    assert_eq!(
        final_t.prewarm.warmed_bytes,
        (cap_blocks - 3) * 65536,
        "should warm free slots + the 2 cold slots without touching the 3 hot blocks"
    );

    // All 3 actively hot blocks must still be warm SSD hits!
    let hdd_before = hdd.stats().reads();
    for b in 0..3u64 {
        eng.read(b * 65536, &mut buf).unwrap();
        assert_eq!(buf[0], (b as u8).wrapping_add(1));
    }
    assert_eq!(hdd.stats().reads(), hdd_before, "actively hot blocks must remain warm");

    // Pre-warming a SECOND folder when the cache is 100% full (with idle blocks from the 1st pre-warm)
    // SHOULD replace those idle blocks while still protecting the 3 hot blocks!
    eng.rules().register_virtual_folder("V:\\SecondFolder", vec![(110 * 65536, 4 * 65536)]);
    let st2 = eng.start_prewarm("V:\\SecondFolder").unwrap();
    assert!(st2.phase.is_active());
    for _ in 0..200 {
        if !eng.telemetry().prewarm.phase.is_active() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let t2 = eng.telemetry();
    assert_eq!(t2.prewarm.phase, PrewarmPhase::Completed);
    assert_eq!(t2.prewarm.warmed_bytes, 4 * 65536);
    assert_eq!(t2.prewarm.replaced_bytes, 4 * 65536);

    // Now make EVERY resident block actively hot (pin all slots via reset + pinned pre-warm) -> CacheFull!
    eng.reset_cache().unwrap();
    eng.rules().clear_virtual_extents();
    eng.rules().register_virtual_extent(0, cap_blocks * 65536, RuleAction::Pin);
    eng.rules().register_virtual_folder("V:\\PinnedAll", vec![(0, cap_blocks * 65536)]);
    assert_eq!(eng.prewarm_folder("V:\\PinnedAll").unwrap(), cap_blocks);

    eng.rules().register_virtual_folder("V:\\BlockedByPins", vec![(100 * 65536, 4 * 65536)]);
    let hdd_reads_full = hdd.stats().reads();
    let evictions_before = eng.telemetry().evictions;
    let full_status = eng.start_prewarm("V:\\BlockedByPins").unwrap();
    assert_eq!(full_status.phase, PrewarmPhase::CacheFull);
    assert_eq!(hdd.stats().reads(), hdd_reads_full, "must not read HDD when all slots are protected");
    assert_eq!(eng.telemetry().evictions, evictions_before);

    eng.shutdown().unwrap();
}

#[test]
fn async_prewarm_cancel_stops_promptly_and_keeps_already_cached_blocks() {
    // Pre-warm reads LBA-sorted 1 MiB batches back-to-back, which the virtual disk treats as
    // sequential (no seek penalty). Throttle bandwidth so EVERY batch costs real time
    // (~64 ms per 1 MiB at 16 MB/s, ~0.5 s for the whole folder); otherwise everything after
    // the first batch completes instantly and a slow CI runner may miss the cancel window.
    let (_, ssd) = mk_devs(16, 8, 0, 0, 0);
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 16 * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        seek_latency_us: 20_000,
        bandwidth_mb_s: Some(16),
        ..Default::default()
    })
    .unwrap();
    // Only block 0's contents are checked below; skip filling the rest to keep setup fast.
    hdd.write_at(0, &vec![0xCCu8; 65536]).unwrap();
    let eng = CacheEngine::new(hdd.clone(), ssd, EngineConfig::default()).unwrap();

    // Register 80 non-contiguous-ish / large-span blocks (5 batches of 16 blocks = ~100ms+ total).
    eng.rules().register_virtual_folder("V:\\BigGame", vec![(0, 128 * 65536)]);
    let started = eng.start_prewarm("V:\\BigGame").unwrap();
    assert!(started.phase.is_active());

    // Wait until at least one batch has warmed, then cancel!
    for _ in 0..100 {
        if eng.telemetry().prewarm.warmed_bytes > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(eng.cancel_prewarm(), "prewarm should still be running when cancelled");

    for _ in 0..200 {
        if !eng.telemetry().prewarm.phase.is_active() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let st = eng.telemetry().prewarm;
    assert_eq!(st.phase, PrewarmPhase::Cancelled);
    assert!(st.warmed_bytes > 0, "some blocks should have warmed before cancel");
    assert!(st.warmed_bytes < st.total_bytes, "cancel should stop before warming entire folder");

    // Block 0 was warmed before cancel and must stay resident in the SSD cache.
    let hdd_before = hdd.stats().reads();
    let mut buf = vec![0u8; 65536];
    eng.read(0, &mut buf).unwrap();
    assert_eq!(buf, [0xCCu8; 65536]);
    assert_eq!(hdd.stats().reads(), hdd_before, "already-warmed data must remain cached after cancel");

    eng.shutdown().unwrap();
}

#[test]
fn persistent_cache_file_reloads_after_restart_with_zero_hdd_reads() {
    use openwincache_engine::backend::windows_disk::CacheFileStore;

    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("persist_test.owc");
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 8 * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    hdd.set_fingerprint(0xF00D_1234);
    for b in 0..16u64 {
        hdd.write_at(b * 65536, &vec![(b as u8).wrapping_add(0x20); 65536]).unwrap();
    }

    // Session 1: open real CacheFileStore, warm 16 blocks, shut down cleanly (file stays on disk)
    {
        let store: Arc<dyn openwincache_engine::CacheStore> =
            Arc::new(CacheFileStore::open(&cache_path, 4 * 1024 * 1024, 0, false).unwrap());
        let eng = CacheEngine::new(
            hdd.clone(),
            store,
            EngineConfig { external_state_token: 1, ..Default::default() },
        )
        .unwrap();
        // Read twice (or pre-warm) so Balanced profile's sequential filter promotes all 16 blocks
        let mut buf = vec![0u8; 65536];
        for _ in 0..2 {
            for b in 0..16u64 {
                eng.read(b * 65536, &mut buf).unwrap();
            }
            wait_for_promos(&eng);
        }
        assert_eq!(eng.telemetry().cache_used_bytes, 16 * 65536);
        eng.shutdown().unwrap();
    }

    // Session 2: reopen the exact same CacheFileStore -> cache reloads immediately, 0 HDD reads!
    {
        let store: Arc<dyn openwincache_engine::CacheStore> =
            Arc::new(CacheFileStore::open(&cache_path, 4 * 1024 * 1024, 0, false).unwrap());
        let eng = CacheEngine::new(
            hdd.clone(),
            store,
            EngineConfig { external_state_token: 1, ..Default::default() },
        )
        .unwrap();
        assert!(eng.was_clean_start());
        assert!(eng.was_index_reloaded());
        assert_eq!(eng.telemetry().cache_used_bytes, 16 * 65536);

        let hdd_before = hdd.stats().reads();
        let mut buf = vec![0u8; 65536];
        for b in 0..16u64 {
            eng.read(b * 65536, &mut buf).unwrap();
            assert_eq!(buf[0], (b as u8).wrapping_add(0x20));
        }
        assert_eq!(hdd.stats().reads(), hdd_before, "all 16 blocks must be served from reloaded cache file");
        eng.shutdown().unwrap();
    }
}

#[test]
fn periodic_checkpoint_survives_readonly_crash_but_fences_after_write() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    for b in 0..8u64 {
        hdd.write_at(b * 65536, &vec![(b as u8) + 10; 65536]).unwrap();
    }

    // 1. Warm blocks -> trigger checkpoint -> crash (drop WITHOUT shutdown) during read-only use
    {
        let eng = CacheEngine::new(hdd.clone(), ssd.clone(), EngineConfig::default()).unwrap();
        let mut buf = vec![0u8; 65536];
        for _ in 0..2 {
            for b in 0..8u64 {
                eng.read(b * 65536, &mut buf).unwrap();
            }
            wait_for_promos(&eng);
        }
        assert!(eng.checkpoint_read_index().unwrap(), "checkpoint should commit");
        drop(eng); // simulates BSOD / power loss with zero writes after checkpoint
    }

    // 2. Restart after read-only crash -> checkpointed index reloads safely!
    {
        let eng = CacheEngine::new(hdd.clone(), ssd.clone(), EngineConfig::default()).unwrap();
        assert!(!eng.was_clean_start());
        assert!(eng.was_index_reloaded(), "read-only crash must safely reload last checkpoint");
        assert_eq!(eng.telemetry().cache_used_bytes, 8 * 65536);

        let hdd_before = hdd.stats().reads();
        let mut buf = vec![0u8; 65536];
        eng.read(3 * 65536, &mut buf).unwrap();
        assert_eq!(buf[0], 13);
        assert_eq!(hdd.stats().reads(), hdd_before);

        // Now perform a write and crash BEFORE the next checkpoint
        eng.write(3 * 65536, &vec![0xEEu8; 65536], false).unwrap();
        drop(eng);
    }

    // 3. Restart after post-write crash -> stale checkpoint MUST be refused, serving fresh HDD data!
    {
        let eng = CacheEngine::new(hdd.clone(), ssd.clone(), EngineConfig::default()).unwrap();
        assert!(!eng.was_index_reloaded(), "crash after write must not reload pre-write checkpoint");
        assert_eq!(eng.telemetry().cache_used_bytes, 0);
        let mut buf = vec![0u8; 65536];
        eng.read(3 * 65536, &mut buf).unwrap();
        assert_eq!(buf[0], 0xEE);
        eng.shutdown().unwrap();
    }
}

#[test]
fn external_hdd_change_or_token_mismatch_or_reset_invalidates_persisted_index() {
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    hdd.write_at(0, &[0x11u8; 65536]).unwrap();
    hdd.write_at(65536, &[0x22u8; 65536]).unwrap();

    // Warm & clean shutdown with external_state_token = 42
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig { external_state_token: 42, ..Default::default() },
        )
        .unwrap();
        let mut b = vec![0u8; 65536];
        eng.read(0, &mut b).unwrap();
        eng.read(65536, &mut b).unwrap();
        wait_for_promos(&eng);
        eng.shutdown().unwrap();
    }

    // Reopen with a DIFFERENT external_state_token (simulating NTFS USN change while Online) -> cold!
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig { external_state_token: 99, ..Default::default() },
        )
        .unwrap();
        assert!(!eng.was_index_reloaded());
        assert_eq!(eng.telemetry().cache_used_bytes, 0);
        // Re-warm and shut down cleanly with token 99
        let mut b = vec![0u8; 65536];
        eng.read(0, &mut b).unwrap();
        wait_for_promos(&eng);
        eng.shutdown().unwrap();
    }

    // Mutate sector 0 directly on HDD (simulating raw offline change) -> hdd_state_hash catches it!
    hdd.write_at(0, &[0x77u8; 65536]).unwrap();
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig { external_state_token: 99, ..Default::default() },
        )
        .unwrap();
        assert!(!eng.was_index_reloaded());
        let mut b = vec![0u8; 65536];
        eng.read(0, &mut b).unwrap();
        assert_eq!(b[0], 0x77);
        wait_for_promos(&eng);
        // Reset cache -> shutdown -> next restart must stay cold
        eng.reset_cache().unwrap();
        eng.shutdown().unwrap();
    }

    let eng = CacheEngine::new(
        hdd.clone(),
        ssd.clone(),
        EngineConfig { external_state_token: 99, ..Default::default() },
    )
    .unwrap();
    assert!(!eng.was_index_reloaded());
    assert_eq!(eng.telemetry().cache_used_bytes, 0);
    eng.shutdown().unwrap();
}

#[test]
fn contiguous_multiblock_read_coalesces_ssd_hits_and_slices_exact_bytes() {
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    for b in 0..8u64 {
        let mut block = vec![0u8; 65536];
        for (i, byte) in block.iter_mut().enumerate() {
            *byte = ((b as usize * 13 + i) & 0xFF) as u8;
        }
        hdd.write_at(b * 65536, &block).unwrap();
    }

    let eng = CacheEngine::new(hdd.clone(), ssd.clone(), EngineConfig::default()).unwrap();
    // Pre-warm blocks 0..8 sequentially so they land in contiguous SSD slots
    eng.rules().register_virtual_folder("V:\\Seq", vec![(0, 8 * 65536)]);
    assert_eq!(eng.prewarm_folder("V:\\Seq").unwrap(), 8);

    // Read 256 KiB (4 contiguous blocks) -> must coalesce into 1 single SSD read call!
    let ssd_reads_before = ssd.stats().reads();
    let hdd_reads_before = hdd.stats().reads();
    let mut got = vec![0u8; 256 * 1024];
    eng.read(0, &mut got).unwrap();
    assert_eq!(hdd.stats().reads(), hdd_reads_before);
    assert_eq!(ssd.stats().reads() - ssd_reads_before, 1, "4 contiguous blocks should coalesce into 1 SSD read");

    // Verify unaligned multi-block slice across block boundaries (offset 512, len 150_000)
    let mut slice_got = vec![0u8; 150_000];
    let mut slice_exp = vec![0u8; 150_000];
    eng.read(512, &mut slice_got).unwrap();
    hdd.read_at(512, &mut slice_exp).unwrap();
    assert_eq!(slice_got, slice_exp);
    eng.shutdown().unwrap();
}

#[test]
fn multiblock_cold_miss_coalesces_hdd_read_and_promotes_without_second_hdd_read() {
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    for b in 0..8u64 {
        hdd.write_at(b * 65536, &vec![(b as u8).wrapping_add(0x40); 65536]).unwrap();
    }
    // Use MediaAndVideo so sequential cold reads promote on the first touch.
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig {
            policy: EnginePolicy::for_profile(WorkloadProfile::MediaAndVideo),
            ..Default::default()
        },
    )
    .unwrap();
    let hdd_reads_before = hdd.stats().reads();
    let mut buf = vec![0u8; 256 * 1024]; // 4 contiguous cold blocks
    eng.read(0, &mut buf).unwrap();
    // 4 contiguous cold blocks must be fetched in ONE coalesced HDD read!
    assert_eq!(
        hdd.stats().reads() - hdd_reads_before,
        1,
        "4 contiguous miss blocks should coalesce into 1 HDD read"
    );
    wait_for_promos(&eng);
    // Subsequent warm read must hit SSD with 0 HDD reads.
    let hdd_after_promo = hdd.stats().reads();
    let mut warm = vec![0u8; 256 * 1024];
    eng.read(0, &mut warm).unwrap();
    assert_eq!(warm, buf);
    assert_eq!(hdd.stats().reads(), hdd_after_promo);
    eng.shutdown().unwrap();
}

/// Promote on the first touch, no sequential filter and no read-ahead: the HDD read counts in
/// the partial-miss tests then depend only on the miss path, not on profile thresholds or
/// asynchronous read-ahead.
fn first_touch_policy() -> EnginePolicy {
    let mut policy = EnginePolicy::default();
    policy.sequential_bypass = false;
    policy.sequential_promotion_hits = 1;
    policy.readahead_blocks = 0;
    policy
}

fn pattern_hdd(hdd: &VirtualDisk, blocks: u64) -> Vec<u8> {
    let mut img = vec![0u8; (blocks * 65536) as usize];
    for (i, x) in img.iter_mut().enumerate() {
        *x = (i as u32).wrapping_mul(2654435761).rotate_right(13) as u8;
    }
    hdd.write_at(0, &img).unwrap();
    img
}

#[test]
fn partial_block_cold_miss_reads_hdd_once_and_promotes_whole_block() {
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    let img = pattern_hdd(&hdd, 8);
    let eng = CacheEngine::new(hdd.clone(), ssd, EngineConfig { policy: first_touch_policy(), ..Default::default() })
        .unwrap();
    let r0 = hdd.stats().reads();

    // Single-block path: 4 KiB in the middle of block 3.
    let off = 3 * 65536 + 8192;
    let mut buf = vec![0u8; 4096];
    eng.read(off, &mut buf).unwrap();
    assert_eq!(buf, img[off as usize..off as usize + 4096]);
    wait_for_promos(&eng);
    assert_eq!(hdd.stats().reads() - r0, 1, "partial miss + promotion must cost exactly one HDD read");

    // Whole block 3 must now be served from the SSD with the right content.
    let r1 = hdd.stats().reads();
    let mut blk = vec![0u8; 65536];
    eng.read(3 * 65536, &mut blk).unwrap();
    assert_eq!(blk, img[3 * 65536..4 * 65536]);
    wait_for_promos(&eng);
    assert_eq!(hdd.stats().reads(), r1, "promoted block must hit");
    eng.shutdown().unwrap();
}

#[test]
fn unaligned_multiblock_cold_miss_reads_edges_whole_in_one_hdd_read() {
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    let img = pattern_hdd(&hdd, 8);
    let eng = CacheEngine::new(hdd.clone(), ssd, EngineConfig { policy: first_touch_policy(), ..Default::default() })
        .unwrap();
    let r0 = hdd.stats().reads();

    // 128 KiB starting 32 KiB into block 1: block 1 tail, block 2 whole, block 3 head.
    let off = 65536 + 32768;
    let mut buf = vec![0u8; 131072];
    eng.read(off, &mut buf).unwrap();
    assert_eq!(buf, img[off as usize..off as usize + 131072]);
    wait_for_promos(&eng);
    assert_eq!(hdd.stats().reads() - r0, 1, "one coalesced HDD read, no promo re-reads");

    let r1 = hdd.stats().reads();
    let mut warm = vec![0u8; 3 * 65536];
    eng.read(65536, &mut warm).unwrap();
    assert_eq!(warm, img[65536..4 * 65536]);
    wait_for_promos(&eng);
    assert_eq!(hdd.stats().reads(), r1, "blocks 1..=3 must all be cached whole");
    eng.shutdown().unwrap();
}

#[test]
fn backlogged_promoter_never_rereads_foreground_miss_blocks_from_hdd() {
    let (hdd, _) = mk_devs(64, 64, 0, 0, 0);
    // Slow SSD: the promoter falls far behind a cold sequential stream.
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: 64 * 1024 * 1024,
        backing: Backing::Memory,
        latency_us: 3000,
        ..Default::default()
    })
    .unwrap();
    let img = pattern_hdd(&hdd, 512);
    let mut policy = EnginePolicy::default();
    policy.sequential_bypass = false;
    policy.sequential_promotion_hits = 1;
    policy.readahead_blocks = 0;
    let eng = CacheEngine::new(hdd.clone(), ssd, EngineConfig { policy, ..Default::default() }).unwrap();
    let r0 = hdd.stats().reads();
    let mut buf = vec![0u8; 1 << 20];
    for i in 0..32u64 {
        let off = i << 20;
        eng.read(off, &mut buf).unwrap();
        assert_eq!(buf, img[off as usize..(off as usize) + (1 << 20)]);
    }
    assert!(
        eng.wait_promotions_idle(Duration::from_secs(30)),
        "async promotions did not settle within 30s"
    );
    assert_eq!(hdd.stats().reads() - r0, 32, "one HDD read per 1 MiB request, no promo re-reads");
    eng.shutdown().unwrap();
}

#[test]
fn partial_miss_on_block_with_dirty_overlay_is_not_promoted_from_stale_hdd() {
    if defer_forced() {
        return;
    }
    let (hdd, ssd) = mk_devs(8, 8, 0, 0, 0);
    let mut img = pattern_hdd(&hdd, 8);
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig { cache_mode: CacheMode::WriteBack, ..Default::default() },
    )
    .unwrap();
    eng.pause_flusher(true);
    // Dirty 4 KiB at the start of block 2 (journal only), then read a different part of block 2.
    let new = vec![0xEEu8; 4096];
    eng.write(2 * 65536, &new, false).unwrap();
    img[2 * 65536..2 * 65536 + 4096].copy_from_slice(&new);
    let mut buf = vec![0u8; 4096];
    eng.read(2 * 65536 + 16384, &mut buf).unwrap();
    assert_eq!(buf, img[2 * 65536 + 16384..2 * 65536 + 20480]);
    wait_for_promos(&eng);
    // Flush first: while the overlay exists it would mask a stale promoted base block. Without
    // it the whole block comes from the read cache or the HDD, and a stale promotion of the
    // pre-write HDD image would show the old bytes in the first 4 KiB.
    eng.pause_flusher(false);
    eng.flush_all_dirty().unwrap();
    wait_for_promos(&eng);
    let mut blk = vec![0u8; 65536];
    eng.read(2 * 65536, &mut blk).unwrap();
    assert_eq!(blk, img[2 * 65536..3 * 65536], "merged data after the flush");
    eng.shutdown().unwrap();
    let mut after = vec![0u8; 65536];
    hdd.read_at(2 * 65536, &mut after).unwrap();
    assert_eq!(after, img[2 * 65536..3 * 65536], "flushed HDD content");
}

#[test]
fn partial_miss_in_short_last_block_reads_once_and_promotes_padded_block() {
    // Capacity is not a multiple of the 64 KiB block: the last block holds only 4 KiB.
    let cap = 8 * 1024 * 1024 + 4096;
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: cap,
        sector_size: 512,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    let (_, ssd) = mk_devs(1, 4, 0, 0, 0);
    let img: Vec<u8> = (0..cap as usize).map(|i| (i as u32).wrapping_mul(2654435761).rotate_right(7) as u8).collect();
    hdd.write_at(0, &img).unwrap();
    let eng = CacheEngine::new(hdd.clone(), ssd, EngineConfig { policy: first_touch_policy(), ..Default::default() })
        .unwrap();
    let last = cap - 4096;
    let r0 = hdd.stats().reads();
    let mut buf = vec![0u8; 2048];
    eng.read(last + 1024, &mut buf).unwrap();
    assert_eq!(buf, img[(last + 1024) as usize..(last + 3072) as usize]);
    wait_for_promos(&eng);
    assert_eq!(hdd.stats().reads() - r0, 1, "tail partial miss + promotion: one HDD read");
    let mut tail = vec![0u8; 4096];
    eng.read(last, &mut tail).unwrap();
    assert_eq!(tail, img[last as usize..], "whole short last block, no padding leaked");
    wait_for_promos(&eng);
    assert_eq!(hdd.stats().reads() - r0, 1, "short last block served from the cache");
    eng.shutdown().unwrap();
}

#[test]
fn write_between_partial_miss_and_promotion_never_caches_the_prefetched_block() {
    // The prefetched whole block from the miss must be dropped when the block is written before
    // the promoter commits it (version fence), whatever the interleaving.
    for round in 0..20u64 {
        let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
        let img = pattern_hdd(&hdd, 8);
        let eng = CacheEngine::new(hdd.clone(), ssd, EngineConfig { policy: first_touch_policy(), ..Default::default() })
            .unwrap();
        let b = 1 + round % 6;
        let mut buf = vec![0u8; 4096];
        eng.read(b * 65536 + 8192, &mut buf).unwrap();
        assert_eq!(buf, img[(b * 65536 + 8192) as usize..(b * 65536 + 12288) as usize]);
        let new = vec![(0x30 + round) as u8; 65536];
        eng.write(b * 65536, &new, false).unwrap();
        wait_for_promos(&eng);
        let mut blk = vec![0u8; 65536];
        eng.read(b * 65536, &mut blk).unwrap();
        assert_eq!(blk, new, "round {round}: stale prefetched block served after a write");
        eng.shutdown().unwrap();
    }
}

#[test]
fn dirty_middle_block_does_not_cost_clean_edge_blocks_a_second_hdd_read() {
    if defer_forced() {
        return;
    }
    let (hdd, ssd) = mk_devs(8, 8, 0, 0, 0);
    let mut img = pattern_hdd(&hdd, 8);
    let mut policy = EnginePolicy::default();
    policy.sequential_bypass = false;
    policy.sequential_promotion_hits = 1;
    policy.readahead_blocks = 0;
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig { cache_mode: CacheMode::WriteBack, policy, ..Default::default() },
    )
    .unwrap();
    eng.pause_flusher(true);
    // Block 2 is dirty (journal only); blocks 1 and 3 are clean and only partially requested.
    let new = vec![0xEEu8; 4096];
    eng.write(2 * 65536 + 8192, &new, false).unwrap();
    img[2 * 65536 + 8192..2 * 65536 + 12288].copy_from_slice(&new);
    let (start, end) = (65536 + 4096, 3 * 65536 + 32768);
    let r0 = hdd.stats().reads();
    let mut buf = vec![0u8; end - start];
    eng.read(start as u64, &mut buf).unwrap();
    assert_eq!(buf, img[start..end]);
    wait_for_promos(&eng);
    assert_eq!(hdd.stats().reads() - r0, 1, "edge blocks read whole once, no promo re-reads");
    // The clean edge blocks are cached now: reading them again needs no HDD access.
    let mut blk = vec![0u8; 65536];
    for b in [1usize, 3] {
        eng.read((b * 65536) as u64, &mut blk).unwrap();
        assert_eq!(blk, img[b * 65536..(b + 1) * 65536]);
    }
    assert_eq!(hdd.stats().reads() - r0, 1, "edge blocks served from the cache");
    eng.pause_flusher(false);
    eng.shutdown().unwrap();
}

#[test]
fn failed_shutdown_is_not_reported_as_success_on_a_second_call() {
    let (hdd, ssd) = mk_devs(8, 8, 0, 0, 0);
    pattern_hdd(&hdd, 8);
    let eng = CacheEngine::new(hdd, ssd.clone(), EngineConfig::default()).unwrap();
    let mut buf = vec![0u8; 65536];
    eng.read(0, &mut buf).unwrap();
    ssd.faults().fail_after_writes(0);
    assert!(eng.shutdown().is_err(), "superblock write on a dead SSD must fail");
    assert!(eng.shutdown().is_err(), "second call must repeat the failure, not report Ok");
}

#[test]
fn clean_shutdown_when_buffer_empty_skips_redundant_hdd_flush_and_index_rewrite() {
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    hdd.write_at(0, &[0x55u8; 65536]).unwrap();

    let eng = CacheEngine::new(
        hdd.clone(),
        ssd.clone(),
        EngineConfig {
            cache_mode: CacheMode::WriteBack,
            fg_idle_gap: Duration::from_millis(0),
            ..Default::default()
        },
    )
    .unwrap();
    let mut b = vec![0u8; 65536];
    eng.read(0, &mut b).unwrap();
    wait_for_promos(&eng);
    assert!(eng.checkpoint_read_index().unwrap());

    // Nothing dirty and index already checkpointed clean -> shutdown must skip HDD flush & HDD seeks!
    let hdd_flushes_before = hdd.stats().flushes();
    let hdd_reads_before = hdd.stats().reads();
    let ssd_bytes_before = ssd.stats().bytes_written();
    eng.shutdown().unwrap();
    assert_eq!(hdd.stats().flushes(), hdd_flushes_before, "clean shutdown must not flush idle HDD");
    assert_eq!(hdd.stats().reads(), hdd_reads_before, "clean shutdown with no writes must reuse cached HDD hash");
    // Only sketch + superblock written (NOT a full index rewrite)
    let ssd_delta = ssd.stats().bytes_written() - ssd_bytes_before;
    assert!(ssd_delta <= 64 * 1024, "expected only sketch+superblock write, got {ssd_delta} bytes");

    // Reopen must still reload the persisted read cache cleanly!
    let eng2 = CacheEngine::new(hdd, ssd, EngineConfig::default()).unwrap();
    assert!(eng2.was_clean_start());
    assert!(eng2.was_index_reloaded());
    assert_eq!(eng2.telemetry().cache_used_bytes, 65536);
    eng2.shutdown().unwrap();
}

#[test]
fn relaunch_after_online_stop_then_readonly_crash_reloads_with_running_state_token() {
    use openwincache_engine::IndexReloadReason;
    const TOKEN_OFFLINE: u64 = 1;
    const TOKEN_USN_1: u64 = 0xABCD_1234_5678_9001;
    const TOKEN_USN_2: u64 = 0xABCD_1234_5678_9999;

    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    for b in 0..8u64 {
        hdd.write_at(b * 65536, &vec![(b as u8) + 0x30; 65536]).unwrap();
    }

    // Session 1: warm cache, simulate Exit (HDD brought Online with USN token TOKEN_USN_1).
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                external_state_token: TOKEN_OFFLINE,
                running_state_token: Some(TOKEN_OFFLINE),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(eng.index_reload_reason(), IndexReloadReason::FreshLayout);
        let mut buf = vec![0u8; 65536];
        for _ in 0..2 {
            for b in 0..8u64 {
                eng.read(b * 65536, &mut buf).unwrap();
            }
            wait_for_promos(&eng);
        }
        eng.set_external_state_token(TOKEN_USN_1);
        eng.shutdown().unwrap();
    }

    // Session 2: relaunch sees matching TOKEN_USN_1, reloads, stamps running_state_token = TOKEN_OFFLINE,
    // and then crashes without shutdown during read-only use.
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                external_state_token: TOKEN_USN_1,
                running_state_token: Some(TOKEN_OFFLINE),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(eng.was_index_reloaded());
        assert_eq!(eng.index_reload_reason(), IndexReloadReason::Reloaded);
        assert_eq!(eng.telemetry().cache_used_bytes, 8 * 65536);
        drop(eng); // read-only crash while physical HDD is offline
    }

    // Session 3 (reboot after crash): HDD remained offline -> TOKEN_OFFLINE matches running token -> reloads!
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                external_state_token: TOKEN_OFFLINE,
                running_state_token: Some(TOKEN_OFFLINE),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!eng.was_clean_start());
        assert!(eng.was_index_reloaded());
        assert_eq!(eng.index_reload_reason(), IndexReloadReason::Reloaded);
        assert_eq!(eng.telemetry().cache_used_bytes, 8 * 65536);
        eng.set_external_state_token(TOKEN_USN_1);
        eng.shutdown().unwrap();
    }

    // Session 4: if external USN changed while Online, startup refuses reload with ExternalStateMismatch.
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                external_state_token: TOKEN_USN_2,
                running_state_token: Some(TOKEN_OFFLINE),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!eng.was_index_reloaded());
        assert_eq!(eng.index_reload_reason(), IndexReloadReason::ExternalStateMismatch);
        eng.shutdown().unwrap();
    }
}

#[test]
fn data_writes_away_from_metadata_samples_avoid_hdd_hash_seeks_and_idle_shutdown_skips_sketch() {
    use openwincache_engine::IndexReloadReason;
    let (hdd, ssd) = mk_devs(8, 4, 0, 0, 0);
    hdd.write_at(0, &[0x11u8; 65536]).unwrap();
    hdd.write_at(2 * 1024 * 1024, &[0x22u8; 65536]).unwrap();

    // Session 1: warm block 0, write to offset 2 MiB (far from 0 / 4096 / 1 MiB / tail),
    // verify checkpoint and shutdown perform ZERO extra HDD reads!
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                cache_mode: CacheMode::WriteThrough,
                checkpoint_interval: Duration::ZERO,
                ..Default::default()
            },
        )
        .unwrap();
        let mut buf = vec![0u8; 65536];
        eng.read(0, &mut buf).unwrap();
        wait_for_promos(&eng);

        eng.write(2 * 1024 * 1024, &[0x33u8; 4096], false).unwrap();
        let hdd_reads_before = hdd.stats().reads();
        assert!(eng.checkpoint_read_index().unwrap());
        assert_eq!(
            hdd.stats().reads(),
            hdd_reads_before,
            "checkpoint after non-metadata write must not seek HDD"
        );
        eng.shutdown().unwrap();
        assert_eq!(
            hdd.stats().reads(),
            hdd_reads_before,
            "shutdown after non-metadata write must not seek HDD"
        );
    }

    // Session 2: reload cleanly with 0 reads, call pause_flusher(false) in WriteThrough mode,
    // and shut down idle -> skips both index rewrite AND sketch rewrite (only 4 KiB superblock)!
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                cache_mode: CacheMode::WriteThrough,
                checkpoint_interval: Duration::ZERO,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(eng.was_clean_start());
        assert!(eng.was_index_reloaded());
        assert_eq!(eng.index_reload_reason(), IndexReloadReason::Reloaded);
        eng.pause_flusher(false);

        let ssd_written_before = ssd.stats().bytes_written();
        eng.shutdown().unwrap();
        let delta = ssd.stats().bytes_written() - ssd_written_before;
        assert_eq!(delta, 4096, "idle shutdown should write only 1 superblock (4 KiB), wrote {delta}");
    }

    // Session 3: write overlapping offset 0 (metadata sample!) MUST refresh hdd_state_hash so
    // Session 4 still reloads cleanly and serves the updated data.
    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                cache_mode: CacheMode::WriteThrough,
                checkpoint_interval: Duration::ZERO,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(eng.was_index_reloaded());
        eng.write(0, &[0x99u8; 4096], false).unwrap();
        let mut buf = vec![0u8; 65536];
        eng.read(65536, &mut buf).unwrap();
        wait_for_promos(&eng);
        eng.shutdown().unwrap();
    }

    {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                cache_mode: CacheMode::WriteThrough,
                checkpoint_interval: Duration::ZERO,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(eng.was_index_reloaded(), "updated hdd_state_hash must allow reload");
        let mut buf = vec![0u8; 4096];
        eng.read(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x99));
        eng.shutdown().unwrap();
    }
}

#[test]
fn defer_write_holds_coalesces_overwrites_and_skips_unmapped_temps() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd, ssd) = mk_devs(16, 8, 0, 0, 0);
    let mut pol = EnginePolicy::for_profile(WorkloadProfile::Balanced);
    pol.defer_write_secs = 2;
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig {
            cache_mode: CacheMode::WriteBack,
            policy: pol,
            fg_idle_gap: Duration::from_millis(0),
            ..Default::default()
        },
    )
    .unwrap();

    // Repeatedly overwrite block 0 (v1 -> v2 -> v3) and write a short-lived temp file at block 4.
    eng.write(0, &vec![0x11u8; 65536], false).unwrap();
    eng.write(4 * 65536, &vec![0xEEu8; 65536], false).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    eng.write(0, &vec![0x22u8; 65536], false).unwrap();
    eng.write(0, &vec![0x33u8; 65536], false).unwrap();

    // Still well inside the 2s defer window: nothing should have been flushed to HDD yet.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(hdd.stats().writes(), 0, "dirty writes must wait during defer-write window");
    assert!(eng.telemetry().dirty_bytes > 0);

    // Delete the short-lived temp file (block 4) via SCSI UNMAP before the timer expires.
    let discarded = eng.unmap(&[(4 * 65536, 65536)]).unwrap();
    assert_eq!(discarded, 65536);

    // Wait for the 2s defer-write window to elapse and flush cleanly on its own.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while eng.telemetry().dirty_bytes > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(eng.telemetry().dirty_bytes, 0, "deferred dirty writes must flush after delay");

    // All 3 overwrites to block 0 coalesced into a single 64 KiB HDD write, and UNMAP'd block 4
    // never touched the HDD at all.
    assert_eq!(
        hdd.stats().bytes_written(),
        65536,
        "expected exactly one coalesced 64 KiB HDD write (not 3 overwrites or temp block)"
    );
    let mut b0 = vec![0u8; 65536];
    let mut b4 = vec![0u8; 65536];
    hdd.read_at(0, &mut b0).unwrap();
    hdd.read_at(4 * 65536, &mut b4).unwrap();
    assert!(b0.iter().all(|&x| x == 0x33), "final coalesced version must land on HDD");
    assert!(b4.iter().all(|&x| x == 0), "UNMAP'd temp block must never touch HDD");

    eng.shutdown().unwrap();
}

#[test]
fn defer_write_wakes_on_policy_change_high_water_and_crash_recovery() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    let (hdd, ssd) = mk_devs(16, 4, 0, 0, 0);
    let mut pol = EnginePolicy::for_profile(WorkloadProfile::Balanced);
    pol.defer_write_secs = 60;
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd.clone(),
        EngineConfig {
            cache_mode: CacheMode::WriteBack,
            policy: pol.clone(),
            fg_idle_gap: Duration::from_millis(0),
            ..Default::default()
        },
    )
    .unwrap();

    // 1. Long 60s defer holds a small write, then switching to MediaAndVideo (0s) wakes immediately.
    eng.write(0, &vec![0xAAu8; 65536], false).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(hdd.stats().writes(), 0, "60s defer must hold small write");

    eng.set_profile(WorkloadProfile::MediaAndVideo);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while eng.telemetry().dirty_bytes > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(eng.telemetry().dirty_bytes, 0, "lowering defer delay via profile must wake flusher");

    // 2. Restore 60s defer and exceed 50% of the ~490 KiB journal -> high-water mark flushes early.
    eng.set_policy(pol.clone());
    let jcap = eng.telemetry().journal_capacity_bytes;
    let writes_before = hdd.stats().writes();
    let chunk = vec![0xBBu8; 65536];
    let blocks_to_half = ((jcap / 2) / 65536) + 2;
    for b in 1..=blocks_to_half {
        eng.write(b * 65536, &chunk, false).unwrap();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while hdd.stats().writes() == writes_before && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        hdd.stats().writes() > writes_before,
        "high-water journal fill (>=50%) must bypass defer-write delay"
    );
    eng.flush_all_dirty().unwrap();

    // 3. Crash-recovered overlays flush immediately on restart even when defer_write_secs is 60.
    eng.pause_flusher(true);
    eng.write(10 * 65536, &vec![0xCCu8; 65536], true).unwrap();
    assert!(eng.telemetry().dirty_bytes >= 65536);
    drop(eng);

    let eng2 = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig {
            cache_mode: CacheMode::WriteBack,
            policy: pol,
            fg_idle_gap: Duration::from_millis(0),
            ..Default::default()
        },
    )
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while eng2.telemetry().dirty_bytes > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        eng2.telemetry().dirty_bytes,
        0,
        "crash-recovered overlays must flush immediately without waiting for defer_write_secs"
    );
    let mut b10 = vec![0u8; 65536];
    hdd.read_at(10 * 65536, &mut b10).unwrap();
    assert!(b10.iter().all(|&x| x == 0xCC));
    eng2.shutdown().unwrap();
}

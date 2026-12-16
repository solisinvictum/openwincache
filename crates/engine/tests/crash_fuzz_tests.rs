use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::{CacheEngine, EngineConfig};
use openwincache_protocol::{CacheMode, EnginePolicy, ServiceMode};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use std::time::Duration;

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

#[test]
fn write_back_crash_fuzz_220_runs_zero_corruption() {
    // Deferred writes (forced on by the environment) may lose acknowledged writes by design;
    // `ram_defer_tests` covers crash consistency for that mode.
    if std::env::var("OWC_RAM_DEFER_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).is_some_and(|n| n > 0) {
        eprintln!("skipped: OWC_RAM_DEFER_SECS set");
        return;
    }
    let hdd_bytes = 6 * 1024 * 1024u64;
    let cache_bytes = 2 * 1024 * 1024u64;
    let sectors = (hdd_bytes / 512) as usize;

    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: hdd_bytes,
        sector_size: 512,
        backing: Backing::Memory,
        volatile_write_cache: true,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: cache_bytes,
        backing: Backing::Memory,
        volatile_write_cache: false,
        ..Default::default()
    })
    .unwrap();

    let mut oracle_gen = vec![0u64; sectors];
    let mut allowed_inflight: Vec<Vec<u64>> = vec![Vec::new(); sectors];
    let mut rng = StdRng::seed_from_u64(0x2026_1129);
    let mut gen_counter = 1u64;

    for iter in 0..220u64 {
        let eng = CacheEngine::new(
            hdd.clone(),
            ssd.clone(),
            EngineConfig {
                service_mode: ServiceMode::Sandbox,
                cache_mode: CacheMode::WriteBack,
                policy: EnginePolicy { defer_write_secs: 0, ..EnginePolicy::default() },
                iscsi_endpoint: "127.0.0.1:0".into(),
                fg_idle_gap: Duration::from_millis(0),
                ..Default::default()
            },
        )
        .unwrap();

        let ops = rng.gen_range(8..22);
        let inject_crash = rng.gen_bool(0.55);
        for op in 0..ops {
            let lba = rng.gen_range(0..sectors.saturating_sub(256)) as u64;
            let count = rng.gen_range(1..=160) as usize; // 512B..80 KiB overlapping unaligned writes
            let mut payload = Vec::with_capacity(count * 512);
            let mut gens = Vec::with_capacity(count);
            for s in 0..count {
                let g = gen_counter;
                gen_counter += 1;
                payload.extend_from_slice(&make_sector(lba + s as u64, g));
                gens.push(g);
                allowed_inflight[lba as usize + s].push(g);
            }
            if inject_crash && op == ops - 1 {
                if rng.gen_bool(0.5) {
                    hdd.faults().fail_after_writes(rng.gen_range(0..=2));
                } else {
                    ssd.faults().fail_after_writes(rng.gen_range(0..=1));
                }
            }
            let fua = rng.gen_bool(0.35);
            match eng.write(lba * 512, &payload, fua) {
                Ok(()) => {
                    for (s, g) in gens.into_iter().enumerate() {
                        oracle_gen[lba as usize + s] = g;
                        allowed_inflight[lba as usize + s].clear();
                    }
                }
                Err(_) => break,
            }
            if rng.gen_bool(0.2) {
                let mut rbuf = vec![0u8; count * 512];
                if eng.read(lba * 512, &mut rbuf).is_ok() {
                    for s in 0..count {
                        let got = verify_sector(lba + s as u64, &rbuf[s * 512..(s + 1) * 512])
                            .expect("valid sector");
                        let idx = lba as usize + s;
                        assert!(
                            got == oracle_gen[idx] || allowed_inflight[idx].contains(&got),
                            "iter {iter} read mismatch at lba {}",
                            idx
                        );
                    }
                }
            }
        }
        // Abrupt kill (no shutdown())
        drop(eng);
        hdd.drop_unflushed_and_reset(iter + 1);
        ssd.faults().revive();
    }

    // Final recovery + flush + full-disk verification
    let eng = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig {
            service_mode: ServiceMode::Sandbox,
            cache_mode: CacheMode::WriteBack,
            policy: EnginePolicy::default(),
            iscsi_endpoint: "127.0.0.1:0".into(),
            fg_idle_gap: Duration::from_millis(0),
            ..Default::default()
        },
    )
    .unwrap();
    eng.flush_all_dirty().unwrap();
    eng.shutdown().unwrap();

    let disk = hdd.snapshot_committed();
    for s in 0..sectors {
        let got = verify_sector(s as u64, &disk[s * 512..(s + 1) * 512])
            .unwrap_or_else(|| panic!("corrupted sector checksum at LBA {s}"));
        let ok = got == oracle_gen[s] || allowed_inflight[s].contains(&got);
        assert!(ok, "lost/stale completed write at LBA {s}: got {got}, expected {} or {:?}", oracle_gen[s], allowed_inflight[s]);
    }
}

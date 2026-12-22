use openwincache_engine::backend::virtual_dev::{
    Backing, VirtualCacheConfig, VirtualCacheStore, VirtualDisk, VirtualDiskConfig,
};
use openwincache_engine::iscsi::{IscsiInitiatorClient, IscsiTargetServer, DEFAULT_TARGET_IQN};
use openwincache_engine::iscsi::target::ChapConfig;
use openwincache_engine::{CacheEngine, EngineConfig, IndexReloadReason};
use openwincache_protocol::{CacheMode, EnginePolicy, ServiceMode};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// True if the environment forces deferred writes on (`OWC_RAM_DEFER_SECS=N`). Tests that check
/// the synchronous write path (journal contents, sync hooks, durability of acknowledged writes
/// across a crash) do not apply then; `ram_defer_tests` covers that mode.
fn defer_forced() -> bool {
    std::env::var("OWC_RAM_DEFER_SECS").ok().and_then(|v| v.trim().parse::<u64>().ok()).is_some_and(|n| n > 0)
}

#[test]
fn loopback_iscsi_full_protocol_and_cache_speedup() {
    // 16 MiB virtual HDD with 5 ms seek latency, 4 MiB fast virtual SSD
    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 16 * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        seek_latency_us: 5000,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: 4 * 1024 * 1024,
        backing: Backing::Memory,
        latency_us: 0,
        ..Default::default()
    })
    .unwrap();

    let engine = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig {
            service_mode: ServiceMode::Sandbox,
            cache_mode: CacheMode::WriteThrough,
            policy: EnginePolicy::default(),
            iscsi_endpoint: "127.0.0.1:0".into(),
            fg_idle_gap: Duration::from_millis(10),
            ..Default::default()
        },
    )
    .unwrap();

    let srv = IscsiTargetServer::start(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        DEFAULT_TARGET_IQN,
        engine.clone(),
    )
    .unwrap();
    let addr = srv.local_addr();

    // 1. Discovery
    let found = IscsiInitiatorClient::discover(addr).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, DEFAULT_TARGET_IQN);

    // 2. Normal login + SCSI discovery commands
    let mut client = IscsiInitiatorClient::connect(addr, DEFAULT_TARGET_IQN).unwrap();
    client.nop_ping().unwrap();
    client.test_unit_ready().unwrap();

    let inq = client.inquiry().unwrap();
    assert_eq!(&inq[8..16], b"OWCACHE ");
    assert!(!client.inquiry_vpd(0x00).unwrap().is_empty());
    assert!(!client.inquiry_vpd(0x80).unwrap().is_empty());
    assert!(!client.inquiry_vpd(0x83).unwrap().is_empty());
    assert!(!client.inquiry_vpd(0xB0).unwrap().is_empty());
    assert!(!client.report_luns().unwrap().is_empty());
    assert!(!client.mode_sense_10(0x08).unwrap().is_empty());

    let (cap10, sec10) = client.read_capacity_10().unwrap();
    let (cap16, sec16) = client.read_capacity().unwrap();
    assert_eq!(sec10, 512);
    assert_eq!(sec16, 512);
    assert_eq!(cap10, cap16);
    assert_eq!(cap16, (16 * 1024 * 1024) / 512);

    // 3. Large R2T write (128 KiB > 64 KiB immediate data) + FUA + Sync
    let big: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    client.write_blocks(0, &big, 512, true).unwrap();
    client.synchronize_cache().unwrap();

    // Write 6 blocks spaced > 1.2 MiB apart so every cold read incurs a full 5 ms seek.
    let lbas = [2560u64, 5120, 7680, 10240, 12800, 15360];
    let pat = vec![0x5Eu8; 65536];
    for &lba in &lbas {
        client.write_blocks(lba, &pat, 512, false).unwrap();
    }

    // Cold reads -> HDD misses (6 seeks * 5ms >= 25ms)
    let t0 = Instant::now();
    for &lba in &lbas {
        let got = client.read_blocks(lba, 128, 512).unwrap();
        assert_eq!(got, pat);
    }
    let cold_elapsed = t0.elapsed();
    assert!(cold_elapsed >= Duration::from_millis(25), "cold_elapsed={cold_elapsed:?}");

    std::thread::sleep(Duration::from_millis(100)); // allow async SSD promotions
    let hdd_reads_after_cold = hdd.stats().reads();

    // Warm reads -> SSD cache hits (0 additional HDD reads, much faster than cold)
    let t1 = Instant::now();
    for &lba in &lbas {
        let got = client.read_blocks(lba, 128, 512).unwrap();
        assert_eq!(got, pat);
    }
    let warm_elapsed = t1.elapsed();
    assert_eq!(hdd.stats().reads(), hdd_reads_after_cold, "warm reads must not hit HDD");
    assert!(engine.telemetry().read_hits >= lbas.len() as u64);
    assert!(warm_elapsed < cold_elapsed, "warm={warm_elapsed:?} should beat cold={cold_elapsed:?}");

    client.logout().unwrap();
    srv.shutdown();
    engine.shutdown().unwrap();
}

#[test]
fn iscsi_target_handles_tmf_pipelined_cmds_during_r2t_and_underflow() {
    use openwincache_engine::iscsi::pdu::*;
    use std::net::TcpStream;

    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 8 * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: 2 * 1024 * 1024,
        backing: Backing::Memory,
        ..Default::default()
    })
    .unwrap();
    let engine = CacheEngine::new(hdd, ssd, EngineConfig::default()).unwrap();
    let srv = IscsiTargetServer::start(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        DEFAULT_TARGET_IQN,
        engine.clone(),
    )
    .unwrap();

    let mut stream = TcpStream::connect(srv.local_addr()).unwrap();
    stream.set_nodelay(true).unwrap();

    // 1. Login to FullFeature
    let mut login = Pdu::new(OP_LOGIN_REQ);
    login.set_flags(0x80 | (1 << 2) | 3);
    login.set_isid(&[0x40, 0, 1, 2, 3, 4]);
    login.set_itt(1);
    login.set_u32_at(24, 1);
    login.data = encode_kv(&[
        ("InitiatorName", "iqn.2026-04.org.openwincache:pipeline-test"),
        ("SessionType", "Normal"),
        ("TargetName", DEFAULT_TARGET_IQN),
    ]);
    login.write_to(&mut stream).unwrap();
    let lresp = Pdu::read_from(&mut stream).unwrap();
    assert_eq!(lresp.opcode(), OP_LOGIN_RESP);

    // 2. INQUIRY requesting 96 bytes (standard INQUIRY returns 36 -> must set Underflow bit + residual 60)
    let mut inq = Pdu::new(OP_SCSI_CMD);
    inq.set_flags(0xC0); // F + R
    inq.set_itt(2);
    inq.set_u32_at(20, 96);
    inq.set_u32_at(24, 2);
    inq.bhs[32] = 0x12;
    inq.bhs[36] = 96;
    inq.write_to(&mut stream).unwrap();
    let inq_resp = Pdu::read_from(&mut stream).unwrap();
    assert_eq!(inq_resp.opcode(), OP_DATA_IN);
    assert_eq!(inq_resp.data.len(), 36);
    assert_ne!(inq_resp.flags() & 0x04, 0, "must set underflow bit");
    assert_eq!(inq_resp.u32_at(44), 60, "residual count must equal 96 - 36");

    // 3. Task Management Function (LUN RESET) must reply OP_TMF_RESP without closing connection
    let mut tmf = Pdu::new(OP_TMF_REQ);
    tmf.set_immediate(true);
    tmf.set_flags(0x80 | 5); // F=1, LUN RESET
    tmf.set_itt(3);
    tmf.set_u32_at(24, 3);
    tmf.write_to(&mut stream).unwrap();
    let tmf_resp = Pdu::read_from(&mut stream).unwrap();
    assert_eq!(tmf_resp.opcode(), OP_TMF_RESP);
    assert_eq!(tmf_resp.bhs[2], 0x00);

    // 4. Start 128 KiB write (64 KiB immediate -> triggers R2T), then interleave NOP-Out + pipelined TUR before Data-Out!
    let payload: Vec<u8> = (0..131072usize).map(|i| (i & 0xFF) as u8).collect();
    let mut wcmd = Pdu::new(OP_SCSI_CMD);
    wcmd.set_flags(0xA0); // F + W
    wcmd.set_itt(10);
    wcmd.set_u32_at(20, 131072);
    wcmd.set_u32_at(24, 3);
    wcmd.bhs[32] = 0x2A; // WRITE(10)
    wcmd.bhs[34..38].copy_from_slice(&0u32.to_be_bytes());
    wcmd.bhs[39..41].copy_from_slice(&256u16.to_be_bytes());
    wcmd.data = payload[..65536].to_vec();
    wcmd.write_to(&mut stream).unwrap();

    let r2t = Pdu::read_from(&mut stream).unwrap();
    assert_eq!(r2t.opcode(), OP_R2T);
    let ttt = r2t.u32_at(20);

    // Send NOP-Out mid-R2T
    let mut nop = Pdu::new(OP_NOP_OUT);
    nop.set_immediate(true);
    nop.set_final(true);
    nop.set_itt(11);
    nop.set_u32_at(20, 0xFFFF_FFFF);
    nop.set_u32_at(24, 4);
    nop.data = b"mid-r2t".to_vec();
    nop.write_to(&mut stream).unwrap();
    let nop_in = Pdu::read_from(&mut stream).unwrap();
    assert_eq!(nop_in.opcode(), OP_NOP_IN);
    assert_eq!(nop_in.data, b"mid-r2t");

    // Pipeline a TEST UNIT READY mid-R2T, THEN send the Data-Out!
    let mut tur = Pdu::new(OP_SCSI_CMD);
    tur.set_flags(0x80);
    tur.set_itt(12);
    tur.set_u32_at(24, 4);
    tur.write_to(&mut stream).unwrap();

    let mut dout = Pdu::new(OP_DATA_OUT);
    dout.set_final(true);
    dout.set_itt(10);
    dout.set_u32_at(20, ttt);
    dout.set_u32_at(40, 65536);
    dout.data = payload[65536..].to_vec();
    dout.write_to(&mut stream).unwrap();

    let wresp = Pdu::read_from(&mut stream).unwrap();
    assert_eq!(wresp.opcode(), OP_SCSI_RESP);
    assert_eq!(wresp.itt(), 10);
    assert_eq!(wresp.bhs[3], 0x00);

    let tur_resp = Pdu::read_from(&mut stream).unwrap();
    assert_eq!(tur_resp.opcode(), OP_SCSI_RESP);
    assert_eq!(tur_resp.itt(), 12);
    assert_eq!(tur_resp.bhs[3], 0x00);

    drop(stream);
    srv.shutdown();
    engine.shutdown().unwrap();
}

#[test]
fn loopback_iscsi_unmap_cancels_pending_writeback_without_hdd_writes() {
    if defer_forced() {
        eprintln!("skipped: deferred writes forced on");
        return;
    }
    use openwincache_engine::BlockDevice;

    let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
        capacity_bytes: 16 * 1024 * 1024,
        sector_size: 512,
        backing: Backing::Memory,
        seek_latency_us: 0,
        ..Default::default()
    })
    .unwrap();
    let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
        capacity_bytes: 8 * 1024 * 1024,
        backing: Backing::Memory,
        latency_us: 0,
        ..Default::default()
    })
    .unwrap();

    let engine = CacheEngine::new(
        hdd.clone(),
        ssd,
        EngineConfig {
            service_mode: ServiceMode::Sandbox,
            cache_mode: CacheMode::WriteBack,
            policy: EnginePolicy::default(),
            iscsi_endpoint: "127.0.0.1:0".into(),
            fg_idle_gap: Duration::from_millis(10),
            ..Default::default()
        },
    )
    .unwrap();
    // Pause background trickle flusher so the simulated copy stays buffered in the write-back journal.
    engine.pause_flusher(true);

    let srv = IscsiTargetServer::start(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        DEFAULT_TARGET_IQN,
        engine.clone(),
    )
    .unwrap();

    let mut client = IscsiInitiatorClient::connect(srv.local_addr(), DEFAULT_TARGET_IQN).unwrap();

    // 1. Verify Thin Provisioning / UNMAP capability advertisement (VPD 0x00, 0xB0, 0xB2)
    let vpd00 = client.inquiry_vpd(0x00).unwrap();
    assert!(vpd00[4..].contains(&0xB2), "VPD 0x00 must list Logical Block Provisioning (0xB2)");
    let vpd_b0 = client.inquiry_vpd(0xB0).unwrap();
    let max_unmap_lbas = u32::from_be_bytes(vpd_b0[20..24].try_into().unwrap());
    let max_unmap_descs = u32::from_be_bytes(vpd_b0[24..28].try_into().unwrap());
    assert!(max_unmap_lbas > 0, "VPD 0xB0 must advertise non-zero max UNMAP LBA count");
    assert!(max_unmap_descs > 0, "VPD 0xB0 must advertise non-zero max UNMAP descriptor count");
    let vpd_b2 = client.inquiry_vpd(0xB2).unwrap();
    assert_eq!(vpd_b2[1], 0xB2);
    assert_ne!(vpd_b2[5] & 0x80, 0, "VPD 0xB2 must set LBPU=1");
    assert_eq!(vpd_b2[5] & 0x04, 0, "VPD 0xB2 must keep LBPRZ=0");

    // 2. Simulate copying a 512 KiB file (LBA 2048..3072) + 4 KiB NTFS metadata (LBA 100..108)
    let cancelled_file = vec![0xABu8; 512 * 1024];
    let metadata = vec![0x42u8; 4096];
    client.write_blocks(2048, &cancelled_file, 512, false).unwrap();
    client.write_blocks(100, &metadata, 512, false).unwrap();
    assert_eq!(engine.telemetry().dirty_bytes, 512 * 1024 + 4096);
    assert_eq!(hdd.stats().writes(), 0, "nothing should have hit HDD while flusher is paused");

    // 3. Simulate transfer cancel -> NTFS deletes partial file -> sends SCSI UNMAP for LBA 2048..3072
    client.unmap(&[(2048, 1024)]).unwrap();
    assert_eq!(
        engine.telemetry().dirty_bytes,
        4096,
        "cancelled file bytes must be discarded from dirty journal immediately"
    );

    // 4. Flush remaining dirty data -> ONLY the 4 KiB metadata should be written to HDD!
    engine.flush_all_dirty().unwrap();
    assert_eq!(engine.telemetry().dirty_bytes, 0);
    assert_eq!(
        hdd.stats().bytes_written(),
        4096,
        "cancelled 512 KiB payload must NEVER be written to HDD"
    );

    // Verify metadata landed on HDD while the cancelled file's LBAs stayed untouched (zeroes).
    let mut meta_got = vec![0u8; 4096];
    hdd.read_at(100 * 512, &mut meta_got).unwrap();
    assert_eq!(meta_got, metadata);
    let mut cancelled_got = vec![0xFFu8; 4096];
    hdd.read_at(2048 * 512, &mut cancelled_got).unwrap();
    assert!(cancelled_got.iter().all(|&b| b == 0), "cancelled LBAs on HDD must remain untouched");

    // 5. Reusing the previously unmapped LBAs for a new write works and flushes cleanly.
    let reused = vec![0x77u8; 8192];
    client.write_blocks(2048, &reused, 512, false).unwrap();
    engine.flush_all_dirty().unwrap();
    let mut reused_got = vec![0u8; 8192];
    hdd.read_at(2048 * 512, &mut reused_got).unwrap();
    assert_eq!(reused_got, reused);

    client.logout().unwrap();
    srv.shutdown();
    engine.shutdown().unwrap();
}

mod pipelined_reads {
    use super::*;
    use openwincache_engine::iscsi::pdu::*;
    use std::collections::HashMap;
    use std::net::TcpStream;

    const DISK: usize = 8 * 1024 * 1024;

    fn pattern(off: usize) -> u8 {
        ((off / 512) as u8) ^ ((off % 251) as u8)
    }

    fn setup() -> (IscsiTargetServer, std::sync::Arc<CacheEngine>) {
        let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
            capacity_bytes: DISK as u64,
            sector_size: 512,
            backing: Backing::Memory,
            ..Default::default()
        })
        .unwrap();
        let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
            capacity_bytes: 4 * 1024 * 1024,
            backing: Backing::Memory,
            ..Default::default()
        })
        .unwrap();
        let engine = CacheEngine::new(hdd, ssd, EngineConfig::default()).unwrap();
        let srv = IscsiTargetServer::start(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            DEFAULT_TARGET_IQN,
            engine.clone(),
        )
        .unwrap();
        // Fill the first 2 MiB with a known pattern through the target itself.
        let mut c = IscsiInitiatorClient::connect(srv.local_addr(), DEFAULT_TARGET_IQN).unwrap();
        let data: Vec<u8> = (0..2 * 1024 * 1024).map(pattern).collect();
        for (i, chunk) in data.chunks(256 * 1024).enumerate() {
            c.write_blocks((i * 512) as u64, chunk, 512, false).unwrap();
        }
        c.logout().unwrap();
        (srv, engine)
    }

    fn login(addr: SocketAddr) -> TcpStream {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut login = Pdu::new(OP_LOGIN_REQ);
        login.set_flags(0x80 | (1 << 2) | 3);
        login.set_isid(&[0x40, 0, 1, 2, 3, 5]);
        login.set_itt(1);
        login.set_u32_at(24, 1);
        login.data = encode_kv(&[
            ("InitiatorName", "iqn.2026-04.org.openwincache:pipelined-reads"),
            ("SessionType", "Normal"),
            ("TargetName", DEFAULT_TARGET_IQN),
            ("MaxRecvDataSegmentLength", "65536"),
        ]);
        login.write_to(&mut s).unwrap();
        let r = Pdu::read_from(&mut s).unwrap();
        assert_eq!(r.opcode(), OP_LOGIN_RESP);
        s
    }

    fn read10(itt: u32, cmd_sn: u32, offset: usize, len: usize) -> Pdu {
        let mut p = Pdu::new(OP_SCSI_CMD);
        p.set_flags(0xC0); // F + R
        p.set_itt(itt);
        p.set_u32_at(20, len as u32);
        p.set_u32_at(24, cmd_sn);
        p.bhs[32] = 0x28;
        p.bhs[34..38].copy_from_slice(&((offset / 512) as u32).to_be_bytes());
        p.bhs[39..41].copy_from_slice(&((len / 512) as u16).to_be_bytes());
        p
    }

    #[derive(Default)]
    struct Collected {
        data: HashMap<u32, Vec<u8>>,
        status_itts: Vec<u32>,
        nop_seen: bool,
    }

    /// Reads PDUs until `n_status` responses carrying a StatSN arrived; checks that StatSNs are
    /// consecutive in wire order and that Data-In PDUs never exceed MaxRecvDataSegmentLength.
    fn collect(s: &mut TcpStream, n_status: usize, next_sn: &mut Option<u32>, out: &mut Collected) {
        let mut seen = 0;
        while seen < n_status {
            let p = Pdu::read_from(s).unwrap();
            let has_status = match p.opcode() {
                OP_DATA_IN => {
                    assert!(p.data.len() <= 65536, "Data-In PDU exceeds negotiated segment size");
                    let off = p.u32_at(40) as usize;
                    let buf = out.data.entry(p.itt()).or_default();
                    if buf.len() < off + p.data.len() {
                        buf.resize(off + p.data.len(), 0);
                    }
                    buf[off..off + p.data.len()].copy_from_slice(&p.data);
                    p.flags() & 0x01 != 0
                }
                OP_SCSI_RESP => {
                    assert_eq!(p.bhs[3], 0, "SCSI status for itt {}", p.itt());
                    true
                }
                OP_NOP_IN => {
                    out.nop_seen = true;
                    true
                }
                op => panic!("unexpected opcode {op:#x}"),
            };
            if has_status {
                let sn = p.u32_at(24);
                if let Some(exp) = *next_sn {
                    assert_eq!(sn, exp, "StatSN out of order");
                }
                *next_sn = Some(sn.wrapping_add(1));
                if p.opcode() != OP_NOP_IN {
                    out.status_itts.push(p.itt());
                }
                seen += 1;
            }
        }
    }

    #[test]
    fn pipelined_reads_keep_statsn_order_and_data() {
        let (srv, engine) = setup();
        let mut s = login(srv.local_addr());
        let sizes = [4096usize, 65536, 512, 131072, 262144, 8192, 1048576, 4096];
        let mut expected = HashMap::new();
        let mut cmd_sn = 1u32;
        let mut off = 0usize;
        for i in 0..48u32 {
            let len = sizes[i as usize % sizes.len()];
            off = (off + 3 * 4096 + len) % (2 * 1024 * 1024 - len);
            off -= off % 512;
            read10(100 + i, cmd_sn, off, len).write_to(&mut s).unwrap();
            cmd_sn += 1;
            expected.insert(100 + i, (off, len));
        }
        let mut next_sn = None;
        let mut got = Collected::default();
        collect(&mut s, expected.len(), &mut next_sn, &mut got);
        assert_eq!(got.status_itts.len(), expected.len());
        for (itt, (off, len)) in &expected {
            let d = &got.data[itt];
            assert_eq!(d.len(), *len, "itt {itt}");
            assert!(d.iter().enumerate().all(|(i, b)| *b == pattern(off + i)), "data mismatch itt {itt}");
        }
        drop(s);
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn write_and_nop_act_as_barrier_between_pipelined_reads() {
        let (srv, engine) = setup();
        let mut s = login(srv.local_addr());
        let region = 64 * 1024; // [64K, 68K)
        // Several reads of the region, then a WRITE (all data immediate), then reads again + NOP.
        for i in 0..8u32 {
            read10(200 + i, 1 + i, region, 4096).write_to(&mut s).unwrap();
        }
        let mut w = Pdu::new(OP_SCSI_CMD);
        w.set_flags(0xA0); // F + W
        w.set_itt(300);
        w.set_u32_at(20, 4096);
        w.set_u32_at(24, 9);
        w.bhs[32] = 0x2A;
        w.bhs[34..38].copy_from_slice(&((region / 512) as u32).to_be_bytes());
        w.bhs[39..41].copy_from_slice(&8u16.to_be_bytes());
        w.data = vec![0xAB; 4096];
        w.write_to(&mut s).unwrap();
        for i in 0..8u32 {
            read10(400 + i, 10 + i, region, 4096).write_to(&mut s).unwrap();
        }
        let mut nop = Pdu::new(OP_NOP_OUT);
        nop.set_immediate(true);
        nop.set_final(true);
        nop.set_itt(500);
        nop.set_u32_at(20, 0xFFFF_FFFF);
        nop.set_u32_at(24, 18);
        nop.data = b"barrier".to_vec();
        nop.write_to(&mut s).unwrap();

        let mut next_sn = None;
        let mut got = Collected::default();
        collect(&mut s, 8 + 1 + 8 + 1, &mut next_sn, &mut got);
        assert!(got.nop_seen);
        // The WRITE response comes after every earlier READ and before every later one.
        let wpos = got.status_itts.iter().position(|&i| i == 300).unwrap();
        assert!(got.status_itts[..wpos].iter().all(|&i| (200..208).contains(&i)));
        assert!(got.status_itts[wpos + 1..].iter().all(|&i| (400..408).contains(&i)));
        for i in 0..8u32 {
            let old = &got.data[&(200 + i)];
            assert!(old.iter().enumerate().all(|(k, b)| *b == pattern(region + k)), "read {i} before write saw new data");
            assert!(got.data[&(400 + i)].iter().all(|b| *b == 0xAB), "read {i} after write saw old data");
        }
        drop(s);
        srv.shutdown();
        engine.shutdown().unwrap();
    }
}

/// Security-audit regression tests (findings 2, 14, 15, 16, 18).
mod security_audit {
    use super::*;
    use openwincache_engine::iscsi::pdu::*;
    use std::net::TcpStream;

    const DISK: usize = 8 * 1024 * 1024;

    fn engine() -> std::sync::Arc<CacheEngine> {
        let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
            capacity_bytes: DISK as u64,
            sector_size: 512,
            backing: Backing::Memory,
            ..Default::default()
        })
        .unwrap();
        let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
            capacity_bytes: 2 * 1024 * 1024,
            backing: Backing::Memory,
            ..Default::default()
        })
        .unwrap();
        CacheEngine::new(hdd, ssd, EngineConfig::default()).unwrap()
    }

    /// Raw login on a fresh connection; returns (stream, login response).
    fn raw_login(addr: SocketAddr, isid: [u8; 6], tsih: u16) -> (TcpStream, Pdu) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut l = Pdu::new(OP_LOGIN_REQ);
        l.set_flags(0x80 | (1 << 2) | 3);
        l.set_isid(&isid);
        l.set_u16_at(14, tsih);
        l.set_itt(1);
        l.set_u32_at(24, 1);
        l.data = encode_kv(&[
            ("InitiatorName", "iqn.2026-04.org.openwincache:audit-test"),
            ("SessionType", "Normal"),
            ("TargetName", DEFAULT_TARGET_IQN),
            ("MaxConnections", "2"),
        ]);
        l.write_to(&mut s).unwrap();
        let r = Pdu::read_from(&mut s).unwrap();
        assert_eq!(r.opcode(), OP_LOGIN_RESP);
        (s, r)
    }

    #[test]
    fn chap_login_success_and_failure() {
        let engine = engine();
        let secret = b"audit-secret-12".to_vec();
        let srv = IscsiTargetServer::start_with_chap(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            DEFAULT_TARGET_IQN,
            engine.clone(),
            Some(ChapConfig { username: "owc".to_string(), secret: secret.clone() }),
        )
        .unwrap();
        // Correct secret: login + a SCSI command work.
        let mut c = IscsiInitiatorClient::connect_chap(srv.local_addr(), DEFAULT_TARGET_IQN, "owc", &secret).unwrap();
        c.test_unit_ready().unwrap();
        c.logout().unwrap();
        // Wrong secret: the CHAP_R check fails and the login is rejected (status class 2, detail 1).
        let err = IscsiInitiatorClient::connect_chap(srv.local_addr(), DEFAULT_TARGET_IQN, "owc", b"wrong-secret-1").err().expect("login with a wrong secret must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        // Skipping the security stage (straight to the operational stage) is an auth failure.
        let (mut raw, r) = raw_login(srv.local_addr(), [0x40, 0, 1, 2, 3, 5], 0);
        assert_eq!((r.bhs[36], r.bhs[37]), (2, 1), "login without CHAP must be rejected");
        assert_eq!(r.u16_at(14), 0, "no session for an unauthenticated login");
        assert!(Pdu::read_from(&mut raw).is_err(), "connection must be closed");
        // A client without a secret cannot log in either.
        assert!(IscsiInitiatorClient::connect(srv.local_addr(), DEFAULT_TARGET_IQN).is_err());
        // No CHAP config on a second target keeps the legacy AuthMethod=None behaviour.
        let srv2 = IscsiTargetServer::start(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            DEFAULT_TARGET_IQN,
            engine.clone(),
        )
        .unwrap();
        let mut c2 = IscsiInitiatorClient::connect(srv2.local_addr(), DEFAULT_TARGET_IQN).unwrap();
        c2.test_unit_ready().unwrap();
        c2.logout().unwrap();
        srv.shutdown();
        srv2.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn lba_wraparound_and_oversized_transfer_rejected() {
        let engine = engine();
        let srv = IscsiTargetServer::start(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            DEFAULT_TARGET_IQN,
            engine.clone(),
        )
        .unwrap();
        let (mut s, r) = raw_login(srv.local_addr(), [0x40, 0, 1, 2, 3, 9], 0);
        assert_eq!(r.bhs[36], 0);

        // WRITE(16) with LBA 2^55: 2^55 * 512 wraps to 0 without checked arithmetic and would
        // silently write block 0; it must now be rejected as LBA OUT OF RANGE (0x21).
        let mut w = Pdu::new(OP_SCSI_CMD);
        w.set_flags(0xA0); // F + W
        w.set_itt(10);
        w.set_u32_at(20, 512);
        w.set_u32_at(24, 2);
        w.bhs[32] = 0x8A;
        w.bhs[34..42].copy_from_slice(&0x0020_0000_0000_0000u64.to_be_bytes());
        w.bhs[42..46].copy_from_slice(&1u32.to_be_bytes());
        w.data = vec![0xAB; 512];
        w.write_to(&mut s).unwrap();
        let resp = Pdu::read_from(&mut s).unwrap();
        assert_eq!(resp.opcode(), OP_SCSI_RESP);
        assert_eq!(resp.bhs[3], 0x02, "wraparound LBA must be CHECK CONDITION");
        assert_eq!(resp.data[2 + 2], 0x05, "sense key ILLEGAL REQUEST");
        assert_eq!(resp.data[2 + 12], 0x21, "ASC LBA OUT OF RANGE");

        // READ(16) with 2^31 blocks (1 TiB) exceeds MAX_TRANSFER and must be rejected with
        // INVALID FIELD IN CDB (0x24) before any allocation.
        let mut rd = Pdu::new(OP_SCSI_CMD);
        rd.set_flags(0xC0); // F + R
        rd.set_itt(11);
        rd.set_u32_at(20, 0x8000_0000);
        rd.set_u32_at(24, 3);
        rd.bhs[32] = 0x88;
        rd.bhs[42..46].copy_from_slice(&0x8000_0000u32.to_be_bytes());
        rd.write_to(&mut s).unwrap();
        let resp = Pdu::read_from(&mut s).unwrap();
        assert_eq!(resp.opcode(), OP_SCSI_RESP);
        assert_eq!(resp.bhs[3], 0x02);
        assert_eq!(resp.data[2 + 12], 0x24, "oversized READ must be INVALID FIELD IN CDB");
        drop(s);
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn malformed_data_out_closes_connection() {
        let engine = engine();
        let srv = IscsiTargetServer::start(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            DEFAULT_TARGET_IQN,
            engine.clone(),
        )
        .unwrap();
        let (mut s, r) = raw_login(srv.local_addr(), [0x40, 0, 1, 2, 4, 1], 0);
        assert_eq!(r.bhs[36], 0);

        // 4 KiB WRITE without immediate data -> one R2T for 4096 bytes.
        let mut w = Pdu::new(OP_SCSI_CMD);
        w.set_flags(0xA0);
        w.set_itt(20);
        w.set_u32_at(20, 4096);
        w.set_u32_at(24, 2);
        w.bhs[32] = 0x2A;
        w.bhs[34..38].copy_from_slice(&0u32.to_be_bytes());
        w.bhs[39..41].copy_from_slice(&8u16.to_be_bytes());
        w.write_to(&mut s).unwrap();
        let r2t = Pdu::read_from(&mut s).unwrap();
        assert_eq!(r2t.opcode(), OP_R2T);
        assert_eq!(r2t.u32_at(44), 4096);

        // Data-Out with a wrong TTT must be rejected: the connection is closed instead of the
        // payload being silently appended at offset 0.
        let mut dout = Pdu::new(OP_DATA_OUT);
        dout.set_final(true);
        dout.set_itt(20);
        dout.set_u32_at(20, 0xDEAD_BEEF);
        dout.set_u32_at(36, 0);
        dout.set_u32_at(40, 0);
        dout.data = vec![0x11; 4096];
        dout.write_to(&mut s).unwrap();
        let err = Pdu::read_from(&mut s).unwrap_err();
        assert!(
            matches!(err.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted),
            "connection must be closed, got {err:?}"
        );
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn isid_mismatch_on_additional_connection_rejected() {
        let engine = engine();
        let srv = IscsiTargetServer::start(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            DEFAULT_TARGET_IQN,
            engine.clone(),
        )
        .unwrap();
        srv.set_max_connections(2);
        let (_c1, r1) = raw_login(srv.local_addr(), [0x40, 0, 1, 2, 3, 7], 0);
        assert_eq!(r1.bhs[36], 0);
        let tsih = r1.u16_at(14);
        assert_ne!(tsih, 0);
        // Same ISID joins; a different ISID is rejected (target failure).
        let (_c2, r2) = raw_login(srv.local_addr(), [0x40, 0, 1, 2, 3, 7], tsih);
        assert_eq!(r2.bhs[36], 0);
        let (_c3, r3) = raw_login(srv.local_addr(), [0x40, 0, 9, 9, 9, 9], tsih);
        assert_eq!((r3.bhs[36], r3.bhs[37]), (0x02, 0x0A), "ISID mismatch must be rejected");
        srv.shutdown();
        engine.shutdown().unwrap();
    }
}

/// Multiple connections per session (MC/S, ErrorRecoveryLevel 0).
mod mcs {
    use super::*;
    use openwincache_engine::iscsi::pdu::*;
    use std::net::TcpStream;

    const DISK: usize = 8 * 1024 * 1024;
    const ISID: [u8; 6] = [0x40, 0, 1, 2, 3, 6];

    fn setup(max_conns: u32) -> (IscsiTargetServer, std::sync::Arc<CacheEngine>) {
        let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
            capacity_bytes: DISK as u64,
            sector_size: 512,
            backing: Backing::Memory,
            ..Default::default()
        })
        .unwrap();
        let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
            capacity_bytes: 4 * 1024 * 1024,
            backing: Backing::Memory,
            ..Default::default()
        })
        .unwrap();
        let engine = CacheEngine::new(hdd, ssd, EngineConfig::default()).unwrap();
        let srv = IscsiTargetServer::start(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            DEFAULT_TARGET_IQN,
            engine.clone(),
        )
        .unwrap();
        srv.set_max_connections(max_conns);
        (srv, engine)
    }

    /// Logs in with `tsih` (0 = new session). Returns the stream and the login response.
    fn login(addr: SocketAddr, tsih: u16, cid: u16, cmd_sn: u32) -> (TcpStream, Pdu) {
        login_kv(addr, tsih, cid, cmd_sn, &[])
    }

    /// Like `login`, with extra keys for the request.
    fn login_kv(addr: SocketAddr, tsih: u16, cid: u16, cmd_sn: u32, extra: &[(&str, &str)]) -> (TcpStream, Pdu) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_nodelay(true).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut login = Pdu::new(OP_LOGIN_REQ);
        login.set_immediate(true);
        login.set_flags(0x80 | (1 << 2) | 3);
        login.set_isid(&ISID);
        login.set_u16_at(14, tsih);
        login.set_itt(1);
        login.set_u16_at(20, cid);
        login.set_u32_at(24, cmd_sn);
        let mut kv = vec![
            ("InitiatorName", "iqn.2026-04.org.openwincache:mcs-test"),
            ("MaxRecvDataSegmentLength", "65536"),
        ];
        if tsih == 0 {
            kv.extend([("SessionType", "Normal"), ("TargetName", DEFAULT_TARGET_IQN), ("MaxConnections", "4")]);
        }
        kv.extend_from_slice(extra);
        login.data = encode_kv(&kv);
        login.write_to(&mut s).unwrap();
        let r = Pdu::read_from(&mut s).unwrap();
        assert_eq!(r.opcode(), OP_LOGIN_RESP);
        (s, r)
    }

    fn read10(itt: u32, cmd_sn: u32, offset: usize, len: usize) -> Pdu {
        let mut p = Pdu::new(OP_SCSI_CMD);
        p.set_flags(0xC0); // F + R
        p.set_itt(itt);
        p.set_u32_at(20, len as u32);
        p.set_u32_at(24, cmd_sn);
        p.bhs[32] = 0x28;
        p.bhs[34..38].copy_from_slice(&((offset / 512) as u32).to_be_bytes());
        p.bhs[39..41].copy_from_slice(&((len / 512) as u16).to_be_bytes());
        p
    }

    /// WRITE(10) of `total` bytes, of which `data` is sent as immediate data.
    fn write10(itt: u32, cmd_sn: u32, offset: usize, total: usize, data: &[u8]) -> Pdu {
        let mut p = Pdu::new(OP_SCSI_CMD);
        p.set_flags(0xA0); // F + W
        p.set_itt(itt);
        p.set_u32_at(20, total as u32);
        p.set_u32_at(24, cmd_sn);
        p.bhs[32] = 0x2A;
        p.bhs[34..38].copy_from_slice(&((offset / 512) as u32).to_be_bytes());
        p.bhs[39..41].copy_from_slice(&((total / 512) as u16).to_be_bytes());
        p.data = data.to_vec();
        p
    }

    /// Reads one complete response (Data-In sequence or SCSI Response). Returns (itt, data).
    fn response(s: &mut TcpStream) -> (u32, Vec<u8>, Pdu) {
        let mut data = Vec::new();
        loop {
            let p = Pdu::read_from(s).unwrap();
            match p.opcode() {
                OP_DATA_IN => {
                    data.extend_from_slice(&p.data);
                    if p.flags() & 0x01 != 0 {
                        return (p.itt(), data, p);
                    }
                }
                OP_SCSI_RESP => {
                    assert_eq!(p.bhs[3], 0, "SCSI status itt {}", p.itt());
                    return (p.itt(), data, p);
                }
                op => panic!("unexpected opcode {op:#x}"),
            }
        }
    }

    /// True if nothing arrives on `s` within `ms` milliseconds.
    fn silent(s: &mut TcpStream, ms: u64) -> bool {
        s.set_read_timeout(Some(Duration::from_millis(ms))).unwrap();
        let mut b = [0u8; 1];
        let r = s.peek(&mut b);
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        matches!(r, Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut)
    }

    fn logout(s: &mut TcpStream, itt: u32, cmd_sn: u32, reason: u8) {
        let mut p = Pdu::new(OP_LOGOUT_REQ);
        p.set_immediate(true);
        p.set_flags(0x80 | reason);
        p.set_itt(itt);
        p.set_u32_at(24, cmd_sn);
        p.write_to(s).unwrap();
        let r = Pdu::read_from(s).unwrap();
        assert_eq!(r.opcode(), OP_LOGOUT_RESP);
    }

    fn kv(p: &Pdu, key: &str) -> Option<String> {
        parse_kv(&p.data).into_iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    #[test]
    fn second_connection_joins_session_and_limits_apply() {
        let (srv, engine) = setup(2);
        let (mut c1, r1) = login(srv.local_addr(), 0, 1, 1);
        assert_eq!(r1.bhs[36], 0);
        let tsih = r1.u16_at(14);
        assert_ne!(tsih, 0);
        assert_eq!(kv(&r1, "MaxConnections").as_deref(), Some("2"));
        assert_eq!(r1.u32_at(28), 1, "ExpCmdSN after login = login CmdSN");

        let (mut c2, r2) = login(srv.local_addr(), tsih, 2, 1);
        assert_eq!((r2.bhs[36], r2.bhs[37]), (0, 0));
        assert_eq!(r2.u16_at(14), tsih);

        // Third connection exceeds MaxConnections=2; unknown TSIH does not exist.
        let (_c3, r3) = login(srv.local_addr(), tsih, 3, 1);
        assert_eq!((r3.bhs[36], r3.bhs[37]), (0x02, 0x06));
        let (_c4, r4) = login(srv.local_addr(), tsih.wrapping_add(7), 4, 1);
        assert_eq!((r4.bhs[36], r4.bhs[37]), (0x02, 0x0A));

        // Interleave READs over both connections; ExpCmdSN is session-wide.
        let mut sn = 1u32;
        for i in 0..16u32 {
            let s = if i % 2 == 0 { &mut c1 } else { &mut c2 };
            read10(100 + i, sn, (i as usize) * 4096, 4096).write_to(s).unwrap();
            let (itt, data, last) = response(s);
            assert_eq!(itt, 100 + i);
            assert_eq!(data.len(), 4096);
            sn += 1;
            assert_eq!(last.u32_at(28), sn, "ExpCmdSN after cmd {i}");
        }
        logout(&mut c2, 900, sn, 1);
        drop(c2);
        // The session survives the removed connection.
        read10(200, sn, 0, 512).write_to(&mut c1).unwrap();
        assert_eq!(response(&mut c1).0, 200);
        logout(&mut c1, 901, sn + 1, 0);
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn session_without_negotiated_max_connections_allows_one_connection() {
        let (srv, engine) = setup(4);
        // Leading login in two stages; MaxConnections is not offered (RFC 3720 default 1).
        let mut s = TcpStream::connect(srv.local_addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut l = Pdu::new(OP_LOGIN_REQ);
        l.set_immediate(true);
        l.set_flags(0x80 | 1); // T=1, CSG=0 (security), NSG=1
        l.set_isid(&ISID);
        l.set_itt(1);
        l.set_u32_at(24, 1);
        l.data = encode_kv(&[
            ("InitiatorName", "iqn.2026-04.org.openwincache:mcs-test"),
            ("SessionType", "Normal"),
            ("TargetName", DEFAULT_TARGET_IQN),
            ("AuthMethod", "None"),
        ]);
        l.write_to(&mut s).unwrap();
        let r = Pdu::read_from(&mut s).unwrap();
        assert_eq!(r.bhs[36], 0);
        let tsih = r.u16_at(14);
        let mut l2 = Pdu::new(OP_LOGIN_REQ);
        l2.set_immediate(true);
        l2.set_flags(0x80 | (1 << 2) | 3);
        l2.set_isid(&ISID);
        l2.set_u16_at(14, tsih);
        l2.set_itt(1);
        l2.set_u32_at(24, 1);
        l2.data = encode_kv(&[("MaxRecvDataSegmentLength", "65536")]);
        l2.write_to(&mut s).unwrap();
        let r2 = Pdu::read_from(&mut s).unwrap();
        assert_eq!(r2.bhs[36], 0);
        assert_eq!(kv(&r2, "MaxConnections"), None);
        let (_c2, r3) = login(srv.local_addr(), tsih, 2, 1);
        assert_eq!((r3.bhs[36], r3.bhs[37]), (0x02, 0x06));
        logout(&mut s, 900, 1, 0);
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn cmdsn_gap_holds_later_command_on_other_connection() {
        let (srv, engine) = setup(2);
        let (mut c1, r1) = login(srv.local_addr(), 0, 1, 10);
        let tsih = r1.u16_at(14);
        let (mut c2, _) = login(srv.local_addr(), tsih, 2, 10);
        let region = 128 * 1024;

        // WRITE with CmdSN 11 arrives first on c2; it must wait for CmdSN 10.
        write10(300, 11, region, 4096, &[0xAB; 4096]).write_to(&mut c2).unwrap();
        assert!(silent(&mut c2, 300), "CmdSN 11 executed before CmdSN 10");
        // READ CmdSN 10 on c1 runs first and sees the old data (zeros).
        read10(301, 10, region, 4096).write_to(&mut c1).unwrap();
        let (itt, old, _) = response(&mut c1);
        assert_eq!(itt, 301);
        assert!(old.iter().all(|b| *b == 0), "READ 10 saw data of WRITE 11");
        let (itt, _, w) = response(&mut c2);
        assert_eq!(itt, 300);
        assert_eq!(w.u32_at(28), 12);
        // READ CmdSN 12 sees the new data.
        read10(302, 12, region, 4096).write_to(&mut c1).unwrap();
        let (_, new, _) = response(&mut c1);
        assert!(new.iter().all(|b| *b == 0xAB));
        logout(&mut c1, 902, 13, 0);
        drop(c2);
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn tmf_on_other_connection_aborts_write_waiting_for_data_out() {
        let (srv, engine) = setup(2);
        let (mut c1, r1) = login(srv.local_addr(), 0, 1, 1);
        let tsih = r1.u16_at(14);
        let (mut c2, _) = login(srv.local_addr(), tsih, 2, 1);

        // 128 KiB WRITE with 64 KiB immediate data -> R2T; the Data-Out never comes.
        write10(400, 1, 0, 131072, &[0x11; 65536]).write_to(&mut c2).unwrap();
        let r2t = Pdu::read_from(&mut c2).unwrap();
        assert_eq!(r2t.opcode(), OP_R2T);

        let mut tmf = Pdu::new(OP_TMF_REQ);
        tmf.set_immediate(true);
        tmf.set_flags(0x80 | 1); // ABORT TASK
        tmf.set_itt(401);
        tmf.set_u32_at(20, 400);
        tmf.set_u32_at(24, 2);
        let t0 = Instant::now();
        tmf.write_to(&mut c1).unwrap();
        let resp = Pdu::read_from(&mut c1).unwrap();
        assert_eq!(resp.opcode(), OP_TMF_RESP);
        assert!(t0.elapsed() < Duration::from_secs(3), "TMF waited {:?}", t0.elapsed());

        // The aborted WRITE gets no response; the session continues with the next CmdSN.
        read10(402, 2, 0, 4096).write_to(&mut c2).unwrap();
        let (itt, _, _) = response(&mut c2);
        assert_eq!(itt, 402);
        logout(&mut c1, 903, 3, 0);
        drop(c2);
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn max_burst_length_and_session_count_are_session_wide() {
        let (srv, engine) = setup(2);
        let sessions = || engine.iscsi_sessions.load(std::sync::atomic::Ordering::Relaxed);
        let (c1, r1) = login_kv(srv.local_addr(), 0, 1, 1, &[("MaxBurstLength", "16384")]);
        assert_eq!(kv(&r1, "MaxBurstLength").as_deref(), Some("16384"));
        let tsih = r1.u16_at(14);
        let (mut c2, r2) = login(srv.local_addr(), tsih, 2, 1);
        assert_eq!(r2.bhs[36], 0);
        assert_eq!(sessions(), 1, "two connections of one session count once");

        // 64 KiB WRITE without immediate data on the non-leading connection: the R2T must
        // honour the MaxBurstLength negotiated by the leading login.
        write10(500, 1, 0, 65536, &[]).write_to(&mut c2).unwrap();
        let r2t = Pdu::read_from(&mut c2).unwrap();
        assert_eq!(r2t.opcode(), OP_R2T);
        assert_eq!(r2t.u32_at(44), 16384, "R2T desired length");

        // No Logout: ErrorRecoveryLevel 0 ends the session, the count must drop to zero.
        drop(c2);
        let _ = c1.shutdown(std::net::Shutdown::Both);
        drop(c1);
        let t0 = Instant::now();
        while sessions() != 0 && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(sessions(), 0, "session count after teardown");
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    #[test]
    fn lost_connection_fails_whole_session() {
        let (srv, engine) = setup(2);
        let (c1, r1) = login(srv.local_addr(), 0, 1, 1);
        let tsih = r1.u16_at(14);
        let (c2, _) = login(srv.local_addr(), tsih, 2, 1);
        drop(c2); // no Logout: ErrorRecoveryLevel 0 ends the session
        let t0 = Instant::now();
        let mut b = [0u8; 1];
        let n = loop {
            match c1.peek(&mut b) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break 0,
            }
        };
        assert_eq!(n, 0, "first connection should be closed");
        assert!(t0.elapsed() < Duration::from_secs(5));
        // A new connection to the dead session is rejected.
        let (_c3, r3) = login(srv.local_addr(), tsih, 3, 1);
        assert_eq!((r3.bhs[36], r3.bhs[37]), (0x02, 0x0A));
        srv.shutdown();
        engine.shutdown().unwrap();
    }

    /// The service is killed and restarted while Windows keeps its disk mounted: Windows logs in again
    /// on the same port and must find every write it was told is done, flushed or not.
    #[test]
    fn initiator_continues_after_the_target_process_died() {
        for mode in [CacheMode::WriteThrough, CacheMode::WriteBack] {
            // No volatile write cache: what a killed process wrote stays written.
            let hdd = VirtualDisk::new_shared(VirtualDiskConfig {
                capacity_bytes: DISK as u64,
                sector_size: 512,
                backing: Backing::Memory,
                ..Default::default()
            })
            .unwrap();
            let ssd = VirtualCacheStore::new_shared(VirtualCacheConfig {
                capacity_bytes: 4 * 1024 * 1024,
                backing: Backing::Memory,
                ..Default::default()
            })
            .unwrap();
            let start = |port: u16| {
                let cfg = EngineConfig {
                    cache_mode: mode,
                    policy: EnginePolicy { defer_write_secs: 3600, ..Default::default() },
                    ..Default::default()
                };
                let engine = CacheEngine::new(hdd.clone(), ssd.clone(), cfg).unwrap();
                let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                (IscsiTargetServer::start(addr, DEFAULT_TARGET_IQN, engine.clone()).unwrap(), engine)
            };
            let chunk = |i: u32| vec![i as u8 + 1; 4096];

            let (srv, engine) = start(0);
            let addr = srv.local_addr();
            let (mut c, r) = login(addr, 0, 1, 1);
            let old_tsih = r.u16_at(14);
            for i in 0..40u32 {
                // Overlapping writes: the newest one must win.
                write10(i + 2, 1 + i, i as usize * 2048, 4096, &chunk(i)).write_to(&mut c).unwrap();
                response(&mut c);
            }
            assert_eq!(engine.telemetry().dirty_bytes > 0, mode == CacheMode::WriteBack);

            hdd.faults().crash_now();
            ssd.faults().crash_now();
            srv.shutdown();
            assert!(engine.wait_promotions_idle(Duration::from_secs(10)));
            drop(engine);
            hdd.drop_unflushed_and_reset(1);
            ssd.drop_unflushed_and_reset(2);

            let (srv, engine) = start(addr.port());
            assert!(!engine.was_clean_start());
            assert_ne!(engine.index_reload_reason(), IndexReloadReason::FreshLayout);
            assert_eq!(engine.iscsi_sessions.load(Ordering::Relaxed), 0);
            // The old session is unknown, so an initiator falls back to a new one with the same ISID.
            let (_c, r) = login(addr, old_tsih, 1, 41);
            assert_eq!((r.bhs[36], r.bhs[37]), (0x02, 0x0A));
            assert_eq!(engine.iscsi_sessions.load(Ordering::Relaxed), 0);
            let (mut c, r) = login(addr, 0, 1, 41);
            assert_eq!((r.bhs[36], r.bhs[37]), (0, 0));
            assert_eq!(engine.iscsi_sessions.load(Ordering::Relaxed), 1);
            for i in 0..40u32 {
                read10(i + 2, 41 + i, i as usize * 2048, 2048).write_to(&mut c).unwrap();
                let (_, data, _) = response(&mut c);
                assert_eq!(data, chunk(i)[..2048], "{mode:?} write {i}");
            }
            srv.shutdown();
            engine.shutdown().unwrap();
        }
    }
}

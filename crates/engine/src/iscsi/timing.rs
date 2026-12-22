//! Optional per-phase timing of the iSCSI target hot path (cargo feature `iscsi-timing`).
//!
//! Without the feature every function here is an inlined no-op, so release builds are unchanged.
//! With the feature, a background thread appends one line per size bucket every 2 s to
//! `%ProgramData%\OpenWinCache\logs\iscsi-timing.log` (override: `OWC_ISCSI_TIMING_LOG`).
//!
//! Phases per SCSI READ:
//! - `wait`:   time blocked in `Pdu::read_from` until the command arrived (initiator / TCP side;
//!   ~0 means the command was already queued in the socket buffer)
//! - `engine`: `CacheEngine::read`
//! - `send`:   building the Data-In PDU(s) + `write_all` (includes the TX copy, see `copy`)

#[cfg(feature = "iscsi-timing")]
mod imp {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    /// Waits longer than this are counted as idle and excluded from the averages.
    const IDLE_NS: u64 = 100_000_000;
    const BUCKETS: usize = 5;
    const BUCKET_NAMES: [&str; BUCKETS] = ["<=4k", "<=64k", "<=256k", "<=1m", ">1m"];
    /// Wait histogram edges in ns: <20us (already queued), <100us, <1ms, <100ms, idle.
    const WAIT_EDGES: [u64; 4] = [20_000, 100_000, 1_000_000, IDLE_NS];

    #[derive(Default)]
    struct Bucket {
        n: AtomicU64,
        bytes: AtomicU64,
        wait_ns: AtomicU64,
        engine_ns: AtomicU64,
        send_ns: AtomicU64,
        engine_max_ns: AtomicU64,
        send_max_ns: AtomicU64,
        wait_hist: [AtomicU64; 5],
    }

    #[derive(Default)]
    struct Stats {
        reads: [Bucket; BUCKETS],
        other_n: AtomicU64,
        other_wait_ns: AtomicU64,
        other_ns: AtomicU64,
        copy_ns: AtomicU64,
        copy_bytes: AtomicU64,
    }

    fn stats() -> &'static Stats {
        static S: OnceLock<Stats> = OnceLock::new();
        let s = S.get_or_init(Stats::default);
        static DUMPER: OnceLock<()> = OnceLock::new();
        DUMPER.get_or_init(|| {
            let _ = std::thread::Builder::new()
                .name("owc-iscsi-timing".into())
                .spawn(dump_loop);
        });
        s
    }

    fn bucket_of(len: usize) -> usize {
        match len {
            0..=4096 => 0,
            4097..=65536 => 1,
            65537..=262144 => 2,
            262145..=1048576 => 3,
            _ => 4,
        }
    }

    #[derive(Clone, Copy)]
    pub struct Stamp(Instant);

    impl Stamp {
        #[inline]
        pub fn now() -> Self {
            Stamp(Instant::now())
        }
        #[inline]
        pub fn elapsed_ns(&self) -> u64 {
            self.0.elapsed().as_nanos() as u64
        }
    }

    fn wait_slot(wait_ns: u64) -> usize {
        WAIT_EDGES.iter().position(|&e| wait_ns < e).unwrap_or(4)
    }

    pub fn record_read(len: usize, wait_ns: u64, engine_ns: u64, send_ns: u64) {
        let b = &stats().reads[bucket_of(len)];
        b.n.fetch_add(1, Relaxed);
        b.bytes.fetch_add(len as u64, Relaxed);
        if wait_ns < IDLE_NS {
            b.wait_ns.fetch_add(wait_ns, Relaxed);
        }
        b.wait_hist[wait_slot(wait_ns)].fetch_add(1, Relaxed);
        b.engine_ns.fetch_add(engine_ns, Relaxed);
        b.send_ns.fetch_add(send_ns, Relaxed);
        b.engine_max_ns.fetch_max(engine_ns, Relaxed);
        b.send_max_ns.fetch_max(send_ns, Relaxed);
    }

    /// Any SCSI command that did not take the READ fast path (writes, flush, unmap, inquiry, ...).
    pub fn record_other(wait_ns: u64, total_ns: u64) {
        let s = stats();
        s.other_n.fetch_add(1, Relaxed);
        if wait_ns < IDLE_NS {
            s.other_wait_ns.fetch_add(wait_ns, Relaxed);
        }
        s.other_ns.fetch_add(total_ns, Relaxed);
    }

    pub fn add_copy(bytes: usize, ns: u64) {
        let s = stats();
        s.copy_ns.fetch_add(ns, Relaxed);
        s.copy_bytes.fetch_add(bytes as u64, Relaxed);
    }

    fn log_path() -> std::path::PathBuf {
        if let Some(p) = std::env::var_os("OWC_ISCSI_TIMING_LOG") {
            return p.into();
        }
        let base = std::env::var_os("ProgramData")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
        base.join("OpenWinCache").join("logs").join("iscsi-timing.log")
    }

    fn us(ns: u64, n: u64) -> f64 {
        if n == 0 { 0.0 } else { ns as f64 / n as f64 / 1000.0 }
    }

    /// Opens the log for appending without following a planted symlink/junction: this runs as
    /// LocalSystem, a redirected path would let it append to an arbitrary file.
    fn open_log(path: &std::path::Path) -> std::io::Result<std::fs::File> {
        let mut o = std::fs::OpenOptions::new();
        o.create(true).append(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            let f = o.open(path)?;
            if f.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "timing log is a reparse point"));
            }
            return Ok(f);
        }
        #[allow(unreachable_code)]
        o.open(path)
    }

    fn dump_loop() {
        let path = log_path();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let period = Duration::from_secs(2);
        let s = stats();
        // Previous snapshot per bucket: n, bytes, wait, engine, send, hist[5]
        let mut prev = [[0u64; 10]; BUCKETS];
        let mut prev_other = [0u64; 3];
        let mut prev_copy = [0u64; 2];
        let start = Instant::now();
        loop {
            std::thread::sleep(period);
            let mut lines = Vec::new();
            let t = start.elapsed().as_secs_f64();
            for (i, b) in s.reads.iter().enumerate() {
                let cur = [
                    b.n.load(Relaxed),
                    b.bytes.load(Relaxed),
                    b.wait_ns.load(Relaxed),
                    b.engine_ns.load(Relaxed),
                    b.send_ns.load(Relaxed),
                    b.wait_hist[0].load(Relaxed),
                    b.wait_hist[1].load(Relaxed),
                    b.wait_hist[2].load(Relaxed),
                    b.wait_hist[3].load(Relaxed),
                    b.wait_hist[4].load(Relaxed),
                ];
                let d: Vec<u64> = cur.iter().zip(prev[i].iter()).map(|(c, p)| c - p).collect();
                prev[i] = cur;
                let n = d[0];
                if n == 0 {
                    continue;
                }
                let emax = b.engine_max_ns.swap(0, Relaxed);
                let smax = b.send_max_ns.swap(0, Relaxed);
                let busy_n = n - d[9];
                lines.push(format!(
                    "t={t:.1} read {:>6} n={n} iops={:.0} mibps={:.1} wait_us={:.1} engine_us={:.1} send_us={:.1} engine_max_us={:.0} send_max_us={:.0} wait_hist[<20us,<100us,<1ms,<100ms,idle]={},{},{},{},{}",
                    BUCKET_NAMES[i],
                    n as f64 / period.as_secs_f64(),
                    d[1] as f64 / 1048576.0 / period.as_secs_f64(),
                    us(d[2], busy_n),
                    us(d[3], n),
                    us(d[4], n),
                    emax as f64 / 1000.0,
                    smax as f64 / 1000.0,
                    d[5], d[6], d[7], d[8], d[9],
                ));
            }
            let oc = [s.other_n.load(Relaxed), s.other_wait_ns.load(Relaxed), s.other_ns.load(Relaxed)];
            let on = oc[0] - prev_other[0];
            if on > 0 {
                lines.push(format!(
                    "t={t:.1} other n={on} wait_us={:.1} handle_us={:.1}",
                    us(oc[1] - prev_other[1], on),
                    us(oc[2] - prev_other[2], on)
                ));
            }
            prev_other = oc;
            let cc = [s.copy_ns.load(Relaxed), s.copy_bytes.load(Relaxed)];
            let (cns, cb) = (cc[0] - prev_copy[0], cc[1] - prev_copy[1]);
            if cb > 0 {
                lines.push(format!(
                    "t={t:.1} txcopy mib={:.1} ms={:.1} gibps={:.2}",
                    cb as f64 / 1048576.0,
                    cns as f64 / 1e6,
                    (cb as f64 / 1073741824.0) / (cns as f64 / 1e9).max(1e-9)
                ));
            }
            prev_copy = cc;
            if lines.is_empty() {
                continue;
            }
            if let Ok(mut f) = open_log(&path) {
                for l in lines {
                    let _ = writeln!(f, "{l}");
                }
            }
        }
    }
}

#[cfg(not(feature = "iscsi-timing"))]
mod imp {
    #[derive(Clone, Copy)]
    pub struct Stamp;

    impl Stamp {
        #[inline(always)]
        pub fn now() -> Self {
            Stamp
        }
        #[inline(always)]
        pub fn elapsed_ns(&self) -> u64 {
            0
        }
    }

    #[inline(always)]
    pub fn record_read(_len: usize, _wait_ns: u64, _engine_ns: u64, _send_ns: u64) {}
    #[inline(always)]
    pub fn record_other(_wait_ns: u64, _total_ns: u64) {}
    #[inline(always)]
    pub fn add_copy(_bytes: usize, _ns: u64) {}
}

pub use imp::*;

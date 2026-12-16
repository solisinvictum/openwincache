//! Loopback RFC 3720 iSCSI target server bound to `127.0.0.1:<port>`.

use crate::engine::CacheEngine;
use crate::iscsi::pdu::*;
use crate::iscsi::scsi::{self, ScsiAction, STATUS_GOOD};
use crate::iscsi::timing;
use crate::iscsi::DEFAULT_TARGET_IQN;
use parking_lot::{Condvar, Mutex};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

const CMD_WINDOW: u32 = 32;

/// Sessions by TSIH; the value is the session-wide CmdSN counter shared by all connections.
/// Entries are weak, so a session disappears once its last connection is gone.
#[derive(Default)]
struct SessionTable {
    next_tsih: u16,
    map: HashMap<u16, Weak<AtomicU32>>,
}

type Sessions = Arc<Mutex<SessionTable>>;

impl SessionTable {
    fn create(&mut self, initial_exp: u32) -> (u16, Arc<AtomicU32>) {
        self.map.retain(|_, w| w.strong_count() > 0);
        loop {
            self.next_tsih = self.next_tsih.wrapping_add(1);
            if self.next_tsih != 0 && !self.map.contains_key(&self.next_tsih) {
                break;
            }
        }
        let ctr = Arc::new(AtomicU32::new(initial_exp));
        self.map.insert(self.next_tsih, Arc::downgrade(&ctr));
        (self.next_tsih, ctr)
    }
    fn get(&self, tsih: u16) -> Option<Arc<AtomicU32>> {
        self.map.get(&tsih).and_then(Weak::upgrade)
    }
}

/// Maximum connections per session offered to the initiator (`OWC_ISCSI_MAX_CONNS`, default 1).
fn max_conns_setting() -> u32 {
    std::env::var("OWC_ISCSI_MAX_CONNS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map_or(1, |n| n.clamp(1, 16))
}

pub struct IscsiTargetServer {
    addr: SocketAddr,
    target_iqn: String,
    stop: Arc<AtomicBool>,
    active_streams: Arc<Mutex<Vec<(u64, TcpStream)>>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl IscsiTargetServer {
    pub fn start(
        bind_addr: SocketAddr,
        target_iqn: impl Into<String>,
        engine: Arc<CacheEngine>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let target_iqn = target_iqn.into();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        let iqn_c = target_iqn.clone();
        let active_streams: Arc<Mutex<Vec<(u64, TcpStream)>>> = Arc::new(Mutex::new(Vec::new()));
        let active_c = active_streams.clone();
        let sessions: Sessions = Arc::new(Mutex::new(SessionTable::default()));

        let accept_thread = std::thread::Builder::new()
            .name("owc-iscsi-accept".into())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                let mut next_conn_id = 1u64;
                while !stop_c.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            tune_loopback_socket(&stream);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let conn_id = next_conn_id;
                            next_conn_id += 1;
                            if let Ok(dup) = stream.try_clone() {
                                active_c.lock().push((conn_id, dup));
                            }
                            let eng = engine.clone();
                            let st = stop_c.clone();
                            let iqn = iqn_c.clone();
                            let addr_s = addr.to_string();
                            let active_rm = active_c.clone();
                            let sess = sessions.clone();
                            workers.retain(|w| !w.is_finished());
                            if let Ok(j) = std::thread::Builder::new()
                                .name("owc-iscsi-conn".into())
                                .spawn(move || {
                                    serve_connection(stream, eng, st, iqn, addr_s, sess);
                                    active_rm.lock().retain(|(id, _)| *id != conn_id);
                                })
                            {
                                workers.push(j);
                            } else {
                                active_c.lock().retain(|(id, _)| *id != conn_id);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => break,
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            })?;

        Ok(IscsiTargetServer {
            addr,
            target_iqn,
            stop,
            active_streams,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn target_iqn(&self) -> &str {
        &self.target_iqn
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Shut down all active client sockets immediately so worker threads exit without waiting
        // for the 500 ms socket read timeout.
        for (_, s) in self.active_streams.lock().drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(t) = self.accept_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for IscsiTargetServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Default number of read worker threads per connection (override: `OWC_ISCSI_READ_WORKERS`;
/// `0` serves READs inline on the connection thread, i.e. strictly serial like before).
const DEFAULT_READ_WORKERS: usize = 8;
/// Upper bound for queued + running + unsent READs per connection before the receive loop blocks.
const MAX_INFLIGHT_READS: usize = 32;
/// READs up to this size are served inline when the pipeline is empty (QD1 latency); larger
/// ones always go to the pool so commands arriving a few microseconds later are not stalled.
const INLINE_READ_MAX: usize = 16 * 1024;
/// Read buffers kept for reuse per connection.
const MAX_FREE_BUFS: usize = 16;

fn read_workers_setting() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("OWC_ISCSI_READ_WORKERS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map_or(DEFAULT_READ_WORKERS, |n| n.min(64))
    })
}

/// Bytes already received on `stream` but not yet read (`None` if unknown).
fn pending_rx_bytes(stream: &TcpStream) -> Option<usize> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        const FIONREAD: i32 = 0x4004_667F;
        extern "system" {
            fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> i32;
        }
        let mut n: u32 = 0;
        let rc = unsafe { ioctlsocket(stream.as_raw_socket() as usize, FIONREAD, &mut n) };
        if rc == 0 {
            Some(n as usize)
        } else {
            None
        }
    }
    #[cfg(not(windows))]
    {
        let _ = stream;
        None
    }
}

/// A LUN-0 SCSI READ that is served by the read worker pool.
#[derive(Clone, Copy)]
struct ReadJob {
    lun: u64,
    itt: u32,
    expected_len: usize,
    offset: u64,
    len: usize,
    max_seg: usize,
    cdb: [u8; 16],
    wait_ns: u64,
}

/// A READ whose data is ready and waits to be sent.
struct ReadDone {
    job: ReadJob,
    /// Payload at `[BHS_LEN..]` for single-PDU responses, at `[0..]` otherwise.
    buf: Vec<u8>,
    engine_ns: u64,
    /// Set when the engine read failed: the generic SCSI result to send instead.
    err: Option<scsi::ScsiResult>,
}

#[derive(Default)]
struct ReadQueue {
    jobs: VecDeque<ReadJob>,
    /// READs queued, running or waiting to be sent.
    inflight: usize,
    closed: bool,
}

/// State shared between the receive loop and the read workers of one connection.
///
/// Ordering rules:
/// - Every PDU that carries a StatSN is sent while holding `tx`, and its StatSN is taken while
///   holding `tx`, so StatSNs appear on the wire in increasing order.
/// - Finished READs go to `outq`; whoever gets `tx` via `try_lock` sends everything queued
///   (flat combining), so no thread ever sleeps on `tx` (avoids a lock convoy).
/// - A READ leaves `inflight` only after its response was written. The receive loop sends on
///   its own handle only when `inflight == 0`, i.e. when nobody else writes.
struct ConnShared {
    stat_sn: AtomicU32,
    /// Connection-local CmdSN counter, used until the connection belongs to a session.
    exp_cmd_sn: AtomicU32,
    /// Session-wide CmdSN counter (MC/S), set once during login.
    sess_cmd_sn: OnceLock<Arc<AtomicU32>>,
    tx: Mutex<TcpStream>,
    /// Extra handle used only to shut the socket down without taking `tx`.
    ctl: TcpStream,
    queue: Mutex<ReadQueue>,
    outq: Mutex<VecDeque<ReadDone>>,
    free_bufs: Mutex<Vec<Vec<u8>>>,
    work_cv: Condvar,
    idle_cv: Condvar,
    failed: AtomicBool,
}

impl ConnShared {
    fn next_stat_sn(&self) -> u32 {
        self.stat_sn.fetch_add(1, Ordering::AcqRel)
    }
    fn cmd_sn_ctr(&self) -> &AtomicU32 {
        self.sess_cmd_sn.get().map_or(&self.exp_cmd_sn, |a| a.as_ref())
    }
    fn exp_cmd_sn(&self) -> u32 {
        self.cmd_sn_ctr().load(Ordering::Acquire)
    }
    /// Writes ExpCmdSN and MaxCmdSN from one snapshot (the receive loop may advance it).
    fn put_cmd_sns(&self, p: &mut Pdu) {
        let exp = self.exp_cmd_sn();
        p.set_u32_at(28, exp);
        p.set_u32_at(32, exp.wrapping_add(CMD_WINDOW));
    }
    /// Marks the connection broken and wakes the receive loop (blocked in a socket read).
    fn fail(&self) {
        self.failed.store(true, Ordering::SeqCst);
        let _ = self.ctl.shutdown(Shutdown::Both);
    }
    fn inflight(&self) -> usize {
        self.queue.lock().inflight
    }
    fn take_buf(&self) -> Vec<u8> {
        self.free_bufs.lock().pop().unwrap_or_default()
    }
    fn recycle_buf(&self, buf: Vec<u8>) {
        let mut f = self.free_bufs.lock();
        if f.len() < MAX_FREE_BUFS {
            f.push(buf);
        }
    }
    fn finish_one(&self) {
        let mut q = self.queue.lock();
        q.inflight -= 1;
        drop(q);
        self.idle_cv.notify_all();
    }

    /// Sends queued READ responses if no other thread is sending right now. The current sender
    /// re-checks the queue after releasing `tx`, so nothing pushed before a failed `try_lock`
    /// is left behind.
    fn flush_out(&self) {
        loop {
            let Some(mut w) = self.tx.try_lock() else {
                return;
            };
            loop {
                let next = self.outq.lock().pop_front();
                let Some(mut d) = next else {
                    break;
                };
                if !self.failed.load(Ordering::SeqCst) && send_read_done(&mut w, self, &mut d).is_err() {
                    self.fail();
                }
                self.recycle_buf(std::mem::take(&mut d.buf));
                self.finish_one();
            }
            drop(w);
            if self.outq.lock().is_empty() {
                return;
            }
        }
    }
}

struct ConnState {
    sh: Arc<ConnShared>,
    max_recv_seg: usize,
    max_burst_len: usize,
    discovery: bool,
    full_feature: bool,
    target_iqn: String,
    listen_addr: String,
    ttt_gen: AtomicU32,
    sessions: Sessions,
    tsih: u16,
    /// Non-leading connection added to an existing session (MC/S).
    secondary: bool,
    max_conns: u32,
}

impl ConnState {
    fn next_stat_sn(&mut self) -> u32 {
        self.sh.next_stat_sn()
    }
    fn exp_cmd_sn(&self) -> u32 {
        self.sh.exp_cmd_sn()
    }
    fn set_sns(&self, p: &mut Pdu) {
        p.set_u32_at(24, self.sh.stat_sn.load(Ordering::Acquire));
        self.put_cmd_sns(p);
    }
    fn put_cmd_sns(&self, p: &mut Pdu) {
        self.sh.put_cmd_sns(p);
    }
    fn advance_cmd_sn(&mut self, pdu: &Pdu) {
        let cmd_sn = pdu.u32_at(24);
        // A non-leading login must not move the session-wide counter.
        if self.secondary && !self.full_feature {
            return;
        }
        if !pdu.immediate() || !self.full_feature {
            let next = cmd_sn.wrapping_add(1);
            let ctr = self.sh.cmd_sn_ctr();
            if !self.full_feature {
                ctr.store(next, Ordering::Release);
                return;
            }
            // Advance ExpCmdSN monotonically in serial-number arithmetic; several connections
            // of one session may race here.
            let mut exp = ctr.load(Ordering::Acquire);
            while (next.wrapping_sub(exp) as i32) > 0 {
                match ctr.compare_exchange_weak(exp, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(cur) => exp = cur,
                }
            }
        }
    }
}

fn send_nop_in(stream: &mut TcpStream, cs: &mut ConnState, pdu: &Pdu) -> io::Result<()> {
    let mut resp = Pdu::new(OP_NOP_IN);
    resp.set_final(true);
    resp.set_lun(pdu.lun());
    resp.set_itt(pdu.itt());
    resp.set_u32_at(20, 0xFFFF_FFFF);
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    cs.put_cmd_sns(&mut resp);
    resp.data = pdu.data.clone();
    resp.write_to(stream)
}

fn send_tmf_resp(stream: &mut TcpStream, cs: &mut ConnState, pdu: &Pdu, response_code: u8) -> io::Result<()> {
    let mut resp = Pdu::new(OP_TMF_RESP);
    resp.set_final(true);
    resp.bhs[2] = response_code; // 0x00 = Function Complete
    resp.set_itt(pdu.itt());
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    cs.put_cmd_sns(&mut resp);
    resp.write_to(stream)
}

/// Returns the job for a SCSI command that can take the READ fast path (LUN 0, in range).
fn fast_read_job(engine: &CacheEngine, cs: &ConnState, req: &Pdu, wait_ns: u64) -> Option<ReadJob> {
    let cdb: [u8; 16] = req.bhs[32..48].try_into().unwrap();
    let sector = engine.sector_size().max(512) as u64;
    let ScsiAction::Read { offset, len } = scsi::parse_transfer(&cdb, sector) else {
        return None;
    };
    let lun = req.lun();
    let lun_num = (lun >> 48) & 0x3FFF;
    if lun_num != 0 || len == 0 || !offset.checked_add(len as u64).is_some_and(|e| e <= engine.hdd_capacity()) {
        return None;
    }
    Some(ReadJob {
        lun,
        itt: req.itt(),
        expected_len: req.u32_at(20) as usize,
        offset,
        len,
        max_seg: cs.max_recv_seg.max(4096),
        cdb,
        wait_ns,
    })
}

fn data_in_header(job: &ReadJob, sh: &ConnShared, sn: u32, dsn: u32, off: usize, last: bool, send_len: usize) -> Pdu {
    let mut p = Pdu::new(OP_DATA_IN);
    p.set_flags(if last { 0x81 } else { 0x00 }); // F + S on final PDU
    p.set_lun(job.lun);
    p.set_itt(job.itt);
    p.set_u32_at(20, 0xFFFF_FFFF);
    p.set_u32_at(24, sn);
    sh.put_cmd_sns(&mut p);
    p.set_u32_at(36, dsn);
    p.set_u32_at(40, off as u32);
    if last && job.expected_len > send_len {
        p.bhs[1] |= 0x04; // underflow
        p.set_u32_at(44, (job.expected_len - send_len) as u32);
    }
    p
}

/// Reads the data of `job` from the engine into `buf` (layout see `ReadDone::buf`).
fn read_job_data(engine: &CacheEngine, job: ReadJob, mut buf: Vec<u8>) -> ReadDone {
    let len = job.len;
    let send_len = len.min(job.expected_len);
    let pad_len = (4 - (send_len % 4)) % 4;
    // When the response fits in one Data-In PDU, reserve BHS_LEN bytes in front of the payload so
    // [BHS | payload | pad] goes out in ONE write without copying the payload.
    let base = if send_len <= job.max_seg { BHS_LEN } else { 0 };
    let need = base + len.max(send_len + pad_len);
    if buf.len() < need {
        buf.resize(need, 0);
    }
    let engine_start = timing::Stamp::now();
    let err = match engine.read(job.offset, &mut buf[base..base + len]) {
        Ok(()) => None,
        // Let the generic SCSI path produce the proper status / sense data.
        Err(_) => Some(scsi::execute(engine, job.lun, &job.cdb, &[])),
    };
    ReadDone { job, buf, engine_ns: engine_start.elapsed_ns(), err }
}

/// Sends a finished READ as Data-In PDU(s) with status. Caller holds `tx` (or is the only writer).
fn send_read_done(w: &mut TcpStream, sh: &ConnShared, d: &mut ReadDone) -> io::Result<()> {
    use std::io::Write;
    let job = &d.job;
    if let Some(res) = &d.err {
        return send_scsi_result(w, sh, job.lun, job.itt, job.expected_len, job.max_seg, true, res);
    }
    let send_start = timing::Stamp::now();
    let send_len = job.len.min(job.expected_len);
    let pad_len = (4 - (send_len % 4)) % 4;
    let sn = sh.next_stat_sn();
    let buf = &mut d.buf;
    if send_len <= job.max_seg {
        let mut p = data_in_header(job, sh, sn, 0, 0, true, send_len);
        p.bhs[4] = 0;
        p.bhs[5] = ((send_len >> 16) & 0xFF) as u8;
        p.bhs[6] = ((send_len >> 8) & 0xFF) as u8;
        p.bhs[7] = (send_len & 0xFF) as u8;
        let total_wire = BHS_LEN + send_len + pad_len;
        buf[..BHS_LEN].copy_from_slice(&p.bhs);
        if pad_len > 0 {
            buf[BHS_LEN + send_len..total_wire].fill(0);
        }
        w.write_all(&buf[..total_wire])?;
    } else {
        let mut off = 0usize;
        let mut dsn = 0u32;
        while off < send_len {
            let chunk = (send_len - off).min(job.max_seg);
            let last = off + chunk == send_len;
            let mut p = data_in_header(job, sh, sn, dsn, off, last, send_len);
            p.write_with_data_to(&buf[off..off + chunk], w)?;
            off += chunk;
            dsn += 1;
        }
    }
    timing::record_read(job.len, job.wait_ns, d.engine_ns, send_start.elapsed_ns());
    Ok(())
}

fn read_worker(engine: Arc<CacheEngine>, sh: Arc<ConnShared>) {
    loop {
        let job = {
            let mut q = sh.queue.lock();
            loop {
                if q.closed {
                    return;
                }
                if let Some(j) = q.jobs.pop_front() {
                    break j;
                }
                sh.work_cv.wait(&mut q);
            }
        };
        if sh.failed.load(Ordering::SeqCst) {
            // Connection is going away: drop the job without touching the disk.
            sh.finish_one();
            continue;
        }
        let done = read_job_data(&engine, job, sh.take_buf());
        sh.outq.lock().push_back(done);
        sh.flush_out();
    }
}

/// Read worker pool of one connection, spawned lazily on the first queued READ.
struct ReadPool {
    sh: Arc<ConnShared>,
    engine: Arc<CacheEngine>,
    size: usize,
    workers: Vec<JoinHandle<()>>,
}

impl ReadPool {
    /// Queues `job`; returns it back if no worker thread is available.
    fn submit(&mut self, job: ReadJob) -> Option<ReadJob> {
        if self.workers.len() < self.size {
            let (eng, sh) = (self.engine.clone(), self.sh.clone());
            match std::thread::Builder::new()
                .name("owc-iscsi-read".into())
                .spawn(move || read_worker(eng, sh))
            {
                Ok(j) => self.workers.push(j),
                Err(_) => self.size = self.workers.len(),
            }
            if self.workers.is_empty() {
                return Some(job);
            }
        }
        let mut q = self.sh.queue.lock();
        while q.inflight >= MAX_INFLIGHT_READS {
            self.sh.idle_cv.wait(&mut q);
        }
        q.inflight += 1;
        q.jobs.push_back(job);
        drop(q);
        self.sh.work_cv.notify_one();
        None
    }

    /// Blocks until every READ has been answered (barrier before any other PDU).
    fn wait_idle(&self) {
        let mut q = self.sh.queue.lock();
        while q.inflight > 0 {
            self.sh.idle_cv.wait(&mut q);
        }
    }

    fn close(&mut self) {
        self.sh.queue.lock().closed = true;
        self.sh.work_cv.notify_all();
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

fn serve_connection(
    mut stream: TcpStream,
    engine: Arc<CacheEngine>,
    stop: Arc<AtomicBool>,
    target_iqn: String,
    listen_addr: String,
    sessions: Sessions,
) {
    let (tx, ctl) = match (stream.try_clone(), stream.try_clone()) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return,
    };
    engine.iscsi_sessions.fetch_add(1, Ordering::Relaxed);
    let sh = Arc::new(ConnShared {
        stat_sn: AtomicU32::new(1),
        exp_cmd_sn: AtomicU32::new(1),
        sess_cmd_sn: OnceLock::new(),
        tx: Mutex::new(tx),
        ctl,
        queue: Mutex::new(ReadQueue::default()),
        outq: Mutex::new(VecDeque::new()),
        free_bufs: Mutex::new(Vec::new()),
        work_cv: Condvar::new(),
        idle_cv: Condvar::new(),
        failed: AtomicBool::new(false),
    });
    let mut cs = ConnState {
        sh: sh.clone(),
        max_recv_seg: 262_144,
        max_burst_len: 1_048_576,
        discovery: false,
        full_feature: false,
        target_iqn: if target_iqn.is_empty() { DEFAULT_TARGET_IQN.into() } else { target_iqn },
        listen_addr,
        ttt_gen: AtomicU32::new(1),
        sessions,
        tsih: 0,
        secondary: false,
        max_conns: max_conns_setting(),
    };
    let mut pool = ReadPool { sh: sh.clone(), engine: engine.clone(), size: read_workers_setting(), workers: Vec::new() };
    let mut pending: VecDeque<Pdu> = VecDeque::new();
    let mut read_buf: Vec<u8> = Vec::new();
    let mut write_buf: Vec<u8> = Vec::new();

    while !stop.load(Ordering::SeqCst) && !sh.failed.load(Ordering::SeqCst) {
        let wait_start = timing::Stamp::now();
        let (pdu, wait_ns) = if let Some(p) = pending.pop_front() {
            (p, 0)
        } else {
            match Pdu::read_from(&mut stream) {
                Ok(p) => (p, wait_start.elapsed_ns()),
                Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                    continue;
                }
                Err(_) => break,
            }
        };
        cs.advance_cmd_sn(&pdu);

        // READ fast path.
        if pdu.opcode() == OP_SCSI_CMD {
            if let Some(job) = fast_read_job(&engine, &cs, &pdu, wait_ns) {
                // Nothing in flight and nothing else received yet (QD1): serve inline, a thread
                // hand-off would only add wake-up latency. Otherwise hand it to the pool.
                let inline = pool.size == 0
                    || (job.len <= INLINE_READ_MAX
                        && pending.is_empty()
                        && sh.inflight() == 0
                        && pending_rx_bytes(&stream) == Some(0));
                let job = if inline { Some(job) } else { pool.submit(job) };
                if let Some(job) = job {
                    let mut d = read_job_data(&engine, job, std::mem::take(&mut read_buf));
                    // inflight == 0 here, so nobody else writes; the lock is uncontended.
                    let res = send_read_done(&mut sh.tx.lock(), &sh, &mut d);
                    read_buf = std::mem::take(&mut d.buf);
                    if res.is_err() {
                        break;
                    }
                }
                continue;
            }
        }

        // Everything else runs strictly serially after all outstanding READs have been answered.
        pool.wait_idle();
        if sh.failed.load(Ordering::SeqCst) {
            break;
        }

        match pdu.opcode() {
            OP_LOGIN_REQ => {
                if handle_login(&mut stream, &mut cs, &pdu).is_err() {
                    break;
                }
            }
            OP_TEXT_REQ => {
                if handle_text(&mut stream, &mut cs, &pdu).is_err() {
                    break;
                }
            }
            OP_NOP_OUT => {
                if send_nop_in(&mut stream, &mut cs, &pdu).is_err() {
                    break;
                }
            }
            OP_TMF_REQ => {
                if send_tmf_resp(&mut stream, &mut cs, &pdu, 0x00).is_err() {
                    break;
                }
            }
            OP_SCSI_CMD => {
                let cmd_start = timing::Stamp::now();
                let res = handle_scsi(&mut stream, &mut cs, &engine, &pdu, &stop, &mut pending, &mut write_buf);
                timing::record_other(wait_ns, cmd_start.elapsed_ns());
                if res.is_err() {
                    break;
                }
            }
            OP_LOGOUT_REQ => {
                let mut resp = Pdu::new(OP_LOGOUT_RESP);
                resp.set_final(true);
                resp.set_itt(pdu.itt());
                let sn = cs.next_stat_sn();
                resp.set_u32_at(24, sn);
                cs.put_cmd_sns(&mut resp);
                let _ = resp.write_to(&mut stream);
                break;
            }
            OP_DATA_OUT => {
                // Orphaned Data-Out (e.g. after an aborted task); ignore rather than dropping the session.
                continue;
            }
            _ => break,
        }
    }
    // Any exit path ends the session: unblock workers stuck in a socket write, then join them.
    sh.fail();
    pool.close();
    engine.iscsi_sessions.fetch_sub(1, Ordering::Relaxed);
}

fn handle_login(stream: &mut TcpStream, cs: &mut ConnState, req: &Pdu) -> io::Result<()> {
    let flags = req.flags();
    let transit = (flags & 0x80) != 0;
    let csg = (flags >> 2) & 0x03;
    let nsg = flags & 0x03;
    let kvs = parse_kv(&req.data);

    let mut out_kv: Vec<(&str, String)> = Vec::new();
    let mut offered_first_burst: Option<usize> = None;
    let mut offered_max_burst: Option<usize> = None;
    for (k, v) in &kvs {
        match k.as_str() {
            "SessionType" => {
                cs.discovery = v.eq_ignore_ascii_case("Discovery");
            }
            "AuthMethod" => {
                out_kv.push(("AuthMethod", "None".into()));
            }
            "MaxRecvDataSegmentLength" => {
                if let Ok(n) = v.parse::<usize>() {
                    cs.max_recv_seg = n.clamp(4096, 1024 * 1024);
                }
            }
            "HeaderDigest" => out_kv.push(("HeaderDigest", "None".into())),
            "DataDigest" => out_kv.push(("DataDigest", "None".into())),
            "InitialR2T" => out_kv.push(("InitialR2T", "Yes".into())),
            "ImmediateData" => out_kv.push(("ImmediateData", "Yes".into())),
            "DataPDUInOrder" => out_kv.push(("DataPDUInOrder", "Yes".into())),
            "DataSequenceInOrder" => out_kv.push(("DataSequenceInOrder", "Yes".into())),
            "DefaultTime2Wait" => out_kv.push(("DefaultTime2Wait", "2".into())),
            "DefaultTime2Retain" => out_kv.push(("DefaultTime2Retain", "0".into())),
            "ErrorRecoveryLevel" => out_kv.push(("ErrorRecoveryLevel", "0".into())),
            "MaxConnections" => {
                let offered = v.parse::<u32>().unwrap_or(1).max(1);
                out_kv.push(("MaxConnections", offered.min(cs.max_conns).to_string()));
            }
            "MaxOutstandingR2T" => out_kv.push(("MaxOutstandingR2T", "1".into())),
            "FirstBurstLength" => {
                offered_first_burst = v.parse::<usize>().ok();
            }
            "MaxBurstLength" => {
                offered_max_burst = v.parse::<usize>().ok();
            }
            _ => {}
        }
    }
    if offered_max_burst.is_some() || offered_first_burst.is_some() {
        let max_b = offered_max_burst.map_or(1_048_576, |n| n.clamp(4096, 1_048_576));
        cs.max_burst_len = max_b;
        if offered_max_burst.is_some() {
            out_kv.push(("MaxBurstLength", max_b.to_string()));
        }
        if let Some(fb) = offered_first_burst {
            let negotiated_fb = fb.clamp(4096, 262_144).min(max_b);
            out_kv.push(("FirstBurstLength", negotiated_fb.to_string()));
        }
    }
    if csg == 1 && transit {
        out_kv.push(("TargetPortalGroupTag", "1".into()));
        if !out_kv.iter().any(|(k, _)| *k == "MaxRecvDataSegmentLength") {
            out_kv.push(("MaxRecvDataSegmentLength", "1048576".into()));
        }
    }

    // Session binding: TSIH 0 starts a new session, anything else adds this connection to it.
    let mut reject = false;
    if cs.tsih == 0 {
        let req_tsih = req.u16_at(14);
        if req_tsih == 0 {
            let (tsih, ctr) = cs.sessions.lock().create(cs.exp_cmd_sn());
            cs.tsih = tsih;
            let _ = cs.sh.sess_cmd_sn.set(ctr);
        } else if let Some(ctr) = cs.sessions.lock().get(req_tsih) {
            cs.tsih = req_tsih;
            cs.secondary = true;
            let _ = cs.sh.sess_cmd_sn.set(ctr);
        } else {
            reject = true;
        }
    }

    let mut resp = Pdu::new(OP_LOGIN_RESP);
    resp.set_isid(&req.isid());
    resp.set_itt(req.itt());
    if reject {
        // Status class 2 (initiator error), detail 0x0A: session does not exist.
        resp.set_flags((csg << 2) | nsg);
        resp.bhs[36] = 0x02;
        resp.bhs[37] = 0x0A;
        let sn = cs.next_stat_sn();
        resp.set_u32_at(24, sn);
        cs.put_cmd_sns(&mut resp);
        resp.write_to(stream)?;
        return Err(io::Error::new(io::ErrorKind::NotFound, "login for unknown TSIH"));
    }
    resp.set_flags((if transit { 0x80 } else { 0 }) | (csg << 2) | nsg);
    resp.set_u16_at(14, cs.tsih);
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    cs.put_cmd_sns(&mut resp);

    let refs: Vec<(&str, &str)> = out_kv.iter().map(|(k, v)| (*k, v.as_str())).collect();
    resp.data = encode_kv(&refs);
    resp.write_to(stream)?;

    if transit && nsg == 3 {
        cs.full_feature = true;
    }
    Ok(())
}

fn handle_text(stream: &mut TcpStream, cs: &mut ConnState, req: &Pdu) -> io::Result<()> {
    let kvs = parse_kv(&req.data);
    let mut data = Vec::new();
    for (k, v) in kvs {
        if k == "SendTargets" && (v == "All" || v == cs.target_iqn) {
            let portal = format!("{},1", cs.listen_addr);
            data.extend_from_slice(&encode_kv(&[
                ("TargetName", &cs.target_iqn),
                ("TargetAddress", &portal),
            ]));
        }
    }
    let mut resp = Pdu::new(OP_TEXT_RESP);
    resp.set_final(true);
    resp.set_itt(req.itt());
    resp.set_u32_at(20, 0xFFFF_FFFF);
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    cs.put_cmd_sns(&mut resp);
    resp.data = data;
    resp.write_to(stream)
}

fn handle_scsi(
    stream: &mut TcpStream,
    cs: &mut ConnState,
    engine: &CacheEngine,
    req: &Pdu,
    stop: &AtomicBool,
    pending: &mut VecDeque<Pdu>,
    write_buf: &mut Vec<u8>,
) -> io::Result<()> {
    let lun = req.lun();
    let itt = req.itt();
    let expected_len = req.u32_at(20) as usize;
    let cdb: [u8; 16] = req.bhs[32..48].try_into().unwrap();
    let sector = engine.sector_size().max(512) as u64;
    let action = scsi::parse_transfer(&cdb, sector);

    write_buf.clear();
    let data_out_len = match action {
        ScsiAction::Write { len, .. } | ScsiAction::Unmap { param_len: len } => Some(len),
        _ => None,
    };
    if let Some(len) = data_out_len {
        if len > 0 {
            if write_buf.capacity() < len {
                write_buf.reserve(len - write_buf.len());
            }
            write_buf.extend_from_slice(&req.data);
            if write_buf.len() < len {
                let mut r2t_sn = 0u32;
                let ttt = cs.ttt_gen.fetch_add(1, Ordering::Relaxed);
                let burst_max = cs.max_burst_len.max(65_536);
                while write_buf.len() < len {
                    let remaining = (len - write_buf.len()).min(burst_max);
                    let mut r2t = Pdu::new(OP_R2T);
                    r2t.set_final(true);
                    r2t.set_lun(lun);
                    r2t.set_itt(itt);
                    r2t.set_u32_at(20, ttt);
                    cs.set_sns(&mut r2t);
                    r2t.set_u32_at(36, r2t_sn);
                    r2t.set_u32_at(40, write_buf.len() as u32);
                    r2t.set_u32_at(44, remaining as u32);
                    r2t.write_to(stream)?;
                    r2t_sn += 1;

                    let mut seq_received = 0usize;
                    while seq_received < remaining {
                        let pdu = loop {
                            if stop.load(Ordering::SeqCst) {
                                return Err(io::ErrorKind::Interrupted.into());
                            }
                            match Pdu::read_from(stream) {
                                Ok(p) => break p,
                                Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => continue,
                                Err(e) => return Err(e),
                            }
                        };
                        match pdu.opcode() {
                            OP_DATA_OUT => {
                                if pdu.itt() != itt {
                                    continue;
                                }
                                write_buf.extend_from_slice(&pdu.data);
                                seq_received += pdu.data.len();
                                if pdu.final_bit() {
                                    break;
                                }
                            }
                            OP_NOP_OUT => {
                                cs.advance_cmd_sn(&pdu);
                                send_nop_in(stream, cs, &pdu)?;
                            }
                            OP_TMF_REQ => {
                                cs.advance_cmd_sn(&pdu);
                                let func = pdu.flags() & 0x7F;
                                let ref_itt = pdu.u32_at(20);
                                send_tmf_resp(stream, cs, &pdu, 0x00)?;
                                if (func == 1 && ref_itt == itt) || matches!(func, 2 | 5) {
                                    return Ok(());
                                }
                            }
                            OP_SCSI_CMD | OP_TEXT_REQ | OP_LOGOUT_REQ => {
                                // Windows msiscsi.sys may pipeline commands within MaxCmdSN while R2T is active.
                                pending.push_back(pdu);
                            }
                            _ => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("unexpected iSCSI opcode {:#x} during R2T", pdu.opcode()),
                                ));
                            }
                        }
                    }
                }
            }
            write_buf.truncate(len);
        }
    }

    let res = scsi::execute(engine, lun, &cdb, write_buf);
    let is_read = matches!(action, ScsiAction::Read { .. });
    let max_seg = cs.max_recv_seg.max(4096);
    send_scsi_result(stream, &cs.sh, lun, itt, expected_len, max_seg, is_read, &res)
}

/// Sends the outcome of `scsi::execute`: Data-In with status for READ data and small control
/// responses (INQUIRY, READ CAPACITY, MODE SENSE, REPORT LUNS), otherwise a SCSI Response
/// (with sense data on error).
#[allow(clippy::too_many_arguments)]
fn send_scsi_result(
    stream: &mut TcpStream,
    sh: &ConnShared,
    lun: u64,
    itt: u32,
    expected_len: usize,
    max_seg: usize,
    is_read: bool,
    res: &scsi::ScsiResult,
) -> io::Result<()> {
    if res.status == STATUS_GOOD && !res.data_in.is_empty() && is_read {
        let send_len = res.data_in.len().min(expected_len);
        let data = &res.data_in[..send_len];
        let mut off = 0usize;
        let mut dsn = 0u32;
        let sn = sh.next_stat_sn();
        while off < send_len {
            let chunk = (send_len - off).min(max_seg);
            let is_last = off + chunk == send_len;
            let mut p = Pdu::new(OP_DATA_IN);
            p.set_flags(if is_last { 0x81 } else { 0x00 }); // F + S on final PDU
            p.set_lun(lun);
            p.set_itt(itt);
            p.set_u32_at(20, 0xFFFF_FFFF);
            p.set_u32_at(24, sn);
            sh.put_cmd_sns(&mut p);
            p.set_u32_at(36, dsn);
            p.set_u32_at(40, off as u32);
            if is_last && expected_len > send_len {
                p.bhs[1] |= 0x04; // underflow
                p.set_u32_at(44, (expected_len - send_len) as u32);
            }
            p.write_with_data_to(&data[off..off + chunk], stream)?;
            off += chunk;
            dsn += 1;
        }
        return Ok(());
    }

    let sn = sh.next_stat_sn();
    if res.status == STATUS_GOOD && !res.data_in.is_empty() {
        let send_len = if expected_len > 0 {
            res.data_in.len().min(expected_len)
        } else {
            res.data_in.len()
        };
        let mut din = Pdu::new(OP_DATA_IN);
        let mut flags = 0x81u8; // F + S
        if expected_len > send_len {
            flags |= 0x04; // underflow
            din.set_u32_at(44, (expected_len - send_len) as u32);
        } else if expected_len > 0 && res.data_in.len() > expected_len {
            flags |= 0x02; // overflow
            din.set_u32_at(44, (res.data_in.len() - expected_len) as u32);
        }
        din.set_flags(flags);
        din.set_lun(lun);
        din.set_itt(itt);
        din.set_u32_at(20, 0xFFFF_FFFF);
        din.set_u32_at(24, sn);
        sh.put_cmd_sns(&mut din);
        return din.write_with_data_to(&res.data_in[..send_len], stream);
    }

    let mut resp = Pdu::new(OP_SCSI_RESP);
    resp.set_final(true);
    resp.bhs[3] = res.status;
    resp.set_itt(itt);
    resp.set_u32_at(24, sn);
    sh.put_cmd_sns(&mut resp);
    if !res.sense.is_empty() {
        let slen = res.sense.len() as u16;
        resp.data.extend_from_slice(&slen.to_be_bytes());
        resp.data.extend_from_slice(&res.sense);
    }
    resp.write_to(stream)
}

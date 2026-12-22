//! Loopback RFC 3720 iSCSI target server bound to `127.0.0.1:<port>`.

use crate::engine::CacheEngine;
use crate::iscsi::chap;
use crate::iscsi::pdu::*;
use crate::iscsi::scsi::{self, ScsiAction, STATUS_GOOD};
use crate::iscsi::timing;
use crate::iscsi::DEFAULT_TARGET_IQN;
use parking_lot::{Condvar, Mutex};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CMD_WINDOW: u32 = 32;

/// How long a sequencer wait sleeps before re-checking stop/failure flags.
const SEQ_POLL: Duration = Duration::from_millis(100);

/// Upper bound for concurrently accepted TCP connections (finding 21): any local user can open
/// loopback sockets; without a cap each accept spawns a thread and pins a cloned socket.
const MAX_TOTAL_CONNS: usize = 64;

/// Upper bound for PDUs queued while a WRITE waits for Data-Out (finding 20).
const MAX_PENDING: usize = 256;

/// A WRITE whose R2T gets no Data-Out progress for this long fails the connection (finding 19).
const DATA_OUT_TIMEOUT: Duration = Duration::from_secs(20);

/// CHAP (RFC 1994 / RFC 3720 11.3.3, MD5) credentials of the target. When set, every login must
/// prove the secret with a CHAP_R before the full-feature phase is reached.
pub struct ChapConfig {
    pub username: String,
    pub secret: Vec<u8>,
}

/// CHAP progress of one connection's login (security negotiation stage).
#[derive(Clone, PartialEq, Eq)]
enum ChapState {
    /// No AuthMethod agreed yet.
    Idle,
    /// AuthMethod=CHAP agreed; waiting for CHAP_A.
    MethodAgreed,
    /// CHAP_I/CHAP_C sent; waiting for CHAP_N/CHAP_R.
    Challenged { id: u8, challenge: Vec<u8> },
    /// The initiator proved the secret.
    Done,
}

/// Sequencer state of one session (all connections).
#[derive(Default)]
struct SeqState {
    /// Next CmdSN to dispatch. Non-immediate commands are dispatched strictly in CmdSN order.
    exp: u32,
    /// False until the first non-immediate command; lets the first CmdSN be either the login
    /// CmdSN (RFC 3720) or one past it (what some initiators, e.g. the built-in test client, send).
    synced: bool,
    /// A non-READ PDU is executing; nothing else is dispatched until it is done.
    exclusive: bool,
    /// Incremented by every aborting TMF.
    abort_epoch: u64,
    /// Recent aborts as (epoch, referenced task); `None` = all tasks. Bounded, see `mark_abort`.
    aborts: VecDeque<(u64, Option<u32>)>,
}

/// An iSCSI session with one or more connections (MC/S, ErrorRecoveryLevel 0).
///
/// Ordering rules:
/// - Non-immediate PDUs are dispatched in CmdSN order across all connections (RFC 3720 3.2.2.1).
/// - A READ passes its turn on as soon as it is queued, so READs run in parallel.
/// - Any other PDU first waits until every READ of the session was answered, then runs
///   `exclusive`: later PDUs may take their turn but are not dispatched until it is done.
///   This makes non-READs a session-wide barrier, as they are within one connection.
struct Session {
    /// Mirror of `seq.exp` for lock-free reads when building responses.
    exp_cmd_sn: AtomicU32,
    seq: Mutex<SeqState>,
    cv: Condvar,
    /// READs dispatched on any connection and not yet answered. Incremented under `seq`;
    /// decremented without it, the lock is only taken for the wake-up on the last one.
    reads: AtomicUsize,
    failed: AtomicBool,
    conns: Mutex<Vec<Weak<ConnShared>>>,
    /// ISID of the leading login: additional connections (TSIH != 0) must present the same ISID
    /// or the login is rejected (finding 14).
    isid: [u8; 6],
    /// MaxConnections negotiated by the leading login (1 if the initiator did not offer it).
    max_conns: AtomicU32,
    /// MaxBurstLength negotiated by the leading login; session-wide, so R2Ts on every
    /// connection honour it.
    max_burst_len: AtomicUsize,
    /// Counted in `iscsi_sessions` from creation until drop (once per session, not per connection).
    engine: Arc<CacheEngine>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.engine.iscsi_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Result of waiting for a CmdSN turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Turn {
    /// The PDU had the next CmdSN; finishing it advances ExpCmdSN.
    Ordered,
    /// Immediate PDU or a CmdSN that was already passed: runs without moving ExpCmdSN.
    Unordered,
}

impl Session {
    fn new(initial_exp: u32, isid: [u8; 6], engine: Arc<CacheEngine>) -> Self {
        engine.iscsi_sessions.fetch_add(1, Ordering::Relaxed);
        Session {
            exp_cmd_sn: AtomicU32::new(initial_exp),
            seq: Mutex::new(SeqState { exp: initial_exp, ..Default::default() }),
            cv: Condvar::new(),
            reads: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            conns: Mutex::new(Vec::new()),
            isid,
            max_conns: AtomicU32::new(1),
            max_burst_len: AtomicUsize::new(1_048_576),
            engine,
        }
    }

    fn exp_cmd_sn(&self) -> u32 {
        self.exp_cmd_sn.load(Ordering::Acquire)
    }

    fn is_failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    fn live_conns(&self) -> usize {
        let mut c = self.conns.lock();
        c.retain(|w| w.strong_count() > 0);
        c.len()
    }

    /// Adds a connection if the negotiated MaxConnections allows it (check and add are atomic).
    fn try_attach(&self, sh: &Arc<ConnShared>) -> bool {
        let mut c = self.conns.lock();
        c.retain(|w| w.strong_count() > 0);
        if c.len() as u32 >= self.max_conns.load(Ordering::Relaxed) {
            return false;
        }
        c.push(Arc::downgrade(sh));
        true
    }

    fn detach(&self, sh: &Arc<ConnShared>) {
        self.conns.lock().retain(|w| w.strong_count() > 0 && !std::ptr::eq(w.as_ptr(), Arc::as_ptr(sh)));
    }

    /// Ends the session: every connection is shut down and every waiter released.
    fn fail_all(&self) {
        self.failed.store(true, Ordering::SeqCst);
        let conns: Vec<Arc<ConnShared>> = self.conns.lock().iter().filter_map(Weak::upgrade).collect();
        for c in conns {
            c.fail();
        }
        let _g = self.seq.lock();
        self.cv.notify_all();
    }

    fn advance(&self, st: &mut SeqState) {
        st.exp = st.exp.wrapping_add(1);
        self.exp_cmd_sn.store(st.exp, Ordering::Release);
    }

    /// Waits (with `st` locked) until `cmd_sn` is the next CmdSN. `None` = immediate PDU.
    fn wait_turn(&self, st: &mut parking_lot::MutexGuard<'_, SeqState>, cmd_sn: Option<u32>, stop: &AtomicBool) -> io::Result<Turn> {
        let Some(sn) = cmd_sn else {
            return Ok(Turn::Unordered);
        };
        if !st.synced {
            st.synced = true;
            // Only while the session has a single connection: with more, CmdSN+1 may simply
            // have overtaken the first command on another connection. A first CmdSN up to
            // MaxCmdSN ahead is adopted instead of deadlocking the connection (finding 26).
            let d = sn.wrapping_sub(st.exp) as i32;
            if d > 0 && d <= CMD_WINDOW as i32 && self.live_conns() <= 1 {
                st.exp = sn;
                self.exp_cmd_sn.store(sn, Ordering::Release);
            }
        }
        loop {
            if self.is_failed() || stop.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let d = sn.wrapping_sub(st.exp) as i32;
            if d == 0 {
                return Ok(Turn::Ordered);
            }
            if d < 0 {
                return Ok(Turn::Unordered);
            }
            if d as u32 > CMD_WINDOW {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "CmdSN far beyond MaxCmdSN"));
            }
            self.cv.wait_for(st, SEQ_POLL);
        }
    }

    /// Dispatches a READ: waits for its turn, counts it and passes the turn on at once.
    fn begin_read(&self, cmd_sn: Option<u32>, stop: &AtomicBool) -> io::Result<()> {
        let mut st = self.seq.lock();
        let turn = self.wait_turn(&mut st, cmd_sn, stop)?;
        // An immediate READ must still not overtake a running non-READ.
        while st.exclusive {
            if self.is_failed() || stop.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            self.cv.wait_for(&mut st, SEQ_POLL);
        }
        self.reads.fetch_add(1, Ordering::AcqRel);
        if turn == Turn::Ordered {
            self.advance(&mut st);
            self.cv.notify_all();
        }
        Ok(())
    }

    /// A READ counted by `begin_read` was answered (or dropped).
    fn read_done(&self) {
        if self.reads.fetch_sub(1, Ordering::AcqRel) == 1 {
            // Taking the lock orders this wake-up after a waiter's check of `reads`.
            let _g = self.seq.lock();
            self.cv.notify_all();
        }
    }

    /// Starts a non-READ PDU: waits for its turn, then until no READ and no other non-READ of
    /// the session is running. The returned guard ends the exclusive phase when dropped.
    fn begin_exclusive<'a>(&'a self, cmd_sn: Option<u32>, stop: &AtomicBool) -> io::Result<ExclusiveGuard<'a>> {
        let mut st = self.seq.lock();
        let turn = self.wait_turn(&mut st, cmd_sn, stop)?;
        while self.reads.load(Ordering::Acquire) > 0 || st.exclusive {
            if self.is_failed() || stop.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            self.cv.wait_for(&mut st, SEQ_POLL);
        }
        st.exclusive = true;
        if turn == Turn::Ordered {
            // Later CmdSNs may take their turn now, but they wait for `exclusive` to clear.
            self.advance(&mut st);
            self.cv.notify_all();
        }
        Ok(ExclusiveGuard { sess: self })
    }

    /// Records an aborting TMF so a WRITE waiting for Data-Out on another connection gives up.
    fn mark_abort(&self, itt: Option<u32>) {
        let mut st = self.seq.lock();
        st.abort_epoch += 1;
        let e = st.abort_epoch;
        st.aborts.push_back((e, itt));
        // Only commands waiting for Data-Out look at this, and there is at most one per
        // connection, so a short history is enough.
        while st.aborts.len() > 64 {
            st.aborts.pop_front();
        }
        self.cv.notify_all();
    }

    fn abort_epoch(&self) -> u64 {
        self.seq.lock().abort_epoch
    }

    /// True for a non-immediate CmdSN older than ExpCmdSN: a stale/duplicate command that must
    /// not be executed again (finding 29).
    fn is_stale(&self, cmd_sn: u32) -> bool {
        (cmd_sn.wrapping_sub(self.exp_cmd_sn()) as i32) < 0
    }

    /// True if a TMF since `epoch` aborted the task `itt` (or all tasks).
    fn aborted_since(&self, epoch: u64, itt: u32) -> bool {
        let st = self.seq.lock();
        st.aborts.iter().any(|&(e, a)| e > epoch && a.map_or(true, |i| i == itt))
    }
}

struct ExclusiveGuard<'a> {
    sess: &'a Session,
}

impl Drop for ExclusiveGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.sess.seq.lock();
        st.exclusive = false;
        self.sess.cv.notify_all();
    }
}

/// Sessions by TSIH. Entries are weak, so a session disappears once its last connection is gone.
#[derive(Default)]
struct SessionTable {
    map: HashMap<u16, Weak<Session>>,
}

type Sessions = Arc<Mutex<SessionTable>>;

impl SessionTable {
    /// Creates a session with a random, non-zero, unused TSIH. The search is bounded (finding
    /// 27): `None` when the 16-bit TSIH space is exhausted, so logins fail instead of spinning.
    fn create(&mut self, initial_exp: u32, isid: [u8; 6], engine: Arc<CacheEngine>) -> Option<(u16, Arc<Session>)> {
        self.map.retain(|_, w| w.strong_count() > 0);
        let mut rng = rand::thread_rng();
        for _ in 0..u16::MAX as usize {
            let cand = rand::Rng::gen_range(&mut rng, 1..=u16::MAX);
            if !self.map.contains_key(&cand) {
                let s = Arc::new(Session::new(initial_exp, isid, engine));
                self.map.insert(cand, Arc::downgrade(&s));
                return Some((cand, s));
            }
        }
        None
    }
    fn get(&self, tsih: u16) -> Option<Arc<Session>> {
        self.map.get(&tsih).and_then(Weak::upgrade)
    }
}

/// Default connections per session (MC/S) when `OWC_ISCSI_MAX_CONNS` is not set: one per four
/// logical CPUs, 2..=8. The Microsoft initiator drains a single loopback connection at well under
/// 1 GB/s, so SSD-speed cache hits need several; on a 32-thread CPU sequential reads scaled
/// linearly up to 8 connections (see the connection-count measurements in the MC/S PR).
pub fn default_max_connections() -> u32 {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    (cpus / 4).clamp(2, 8) as u32
}

/// Maximum connections per session: `OWC_ISCSI_MAX_CONNS` (1..=16, 1 disables MC/S), else
/// [`default_max_connections`]. Shared by the target and the service login.
pub fn max_connections_setting() -> u32 {
    std::env::var("OWC_ISCSI_MAX_CONNS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map_or_else(default_max_connections, |n| n.clamp(1, 16))
}

pub struct IscsiTargetServer {
    addr: SocketAddr,
    target_iqn: String,
    stop: Arc<AtomicBool>,
    active_streams: Arc<Mutex<Vec<(u64, TcpStream)>>>,
    accept_thread: Option<JoinHandle<()>>,
    max_conns: Arc<AtomicU32>,
}

impl IscsiTargetServer {
    pub fn start(
        bind_addr: SocketAddr,
        target_iqn: impl Into<String>,
        engine: Arc<CacheEngine>,
    ) -> io::Result<Self> {
        Self::start_with_chap(bind_addr, target_iqn, engine, None)
    }

    /// Like [`Self::start`], but with optional CHAP authentication: when `chap` is set, every
    /// login must answer the per-login challenge with a correct CHAP_R (finding 2).
    pub fn start_with_chap(
        bind_addr: SocketAddr,
        target_iqn: impl Into<String>,
        engine: Arc<CacheEngine>,
        chap: Option<ChapConfig>,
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
        let max_conns = Arc::new(AtomicU32::new(max_connections_setting()));
        let max_conns_c = max_conns.clone();
        let chap = chap.map(Arc::new);

        let accept_thread = std::thread::Builder::new()
            .name("owc-iscsi-accept".into())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                let mut next_conn_id = 1u64;
                while !stop_c.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            // Cap concurrent connections (finding 21): excess sockets are dropped
                            // before a thread and a cloned handle are spent on them.
                            if active_c.lock().len() >= MAX_TOTAL_CONNS {
                                drop(stream);
                                continue;
                            }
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
                            let mc = max_conns_c.clone();
                            let chap_c = chap.clone();
                            workers.retain(|w| !w.is_finished());
                            if let Ok(j) = std::thread::Builder::new()
                                .name("owc-iscsi-conn".into())
                                .spawn(move || {
                                    serve_connection(stream, eng, st, iqn, addr_s, sess, mc, chap_c);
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
            max_conns,
        })
    }

    /// Maximum connections per session (MC/S) granted to logins from now on (1..=16).
    /// Defaults to [`max_connections_setting`].
    pub fn set_max_connections(&self, n: u32) {
        self.max_conns.store(n.clamp(1, 16), Ordering::Relaxed);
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

/// Read worker threads of a session, split across its connections when `OWC_ISCSI_READ_WORKERS`
/// is not set. More in total made 4K random reads slower (64 workers with 8 connections halved
/// QD32 IOPS compared with 32).
const SESSION_READ_WORKERS: usize = 32;
/// Bounds for the per-connection default.
const MIN_READ_WORKERS: usize = 2;
const MAX_READ_WORKERS: usize = 8;
/// Upper bound for queued + running + unsent READs per connection before the receive loop blocks.
const MAX_INFLIGHT_READS: usize = 32;
/// READs up to this size are served inline when the pipeline is empty (QD1 latency); larger
/// ones always go to the pool so commands arriving a few microseconds later are not stalled.
const INLINE_READ_MAX: usize = 16 * 1024;
/// Read buffers kept for reuse per connection.
const MAX_FREE_BUFS: usize = 16;

/// Read worker threads per connection: `OWC_ISCSI_READ_WORKERS` (`0` serves READs inline on the
/// connection thread, i.e. strictly serial), else `SESSION_READ_WORKERS` split across the
/// configured connections per session (8 with one connection, 4 with eight).
fn read_workers_setting() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("OWC_ISCSI_READ_WORKERS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map_or_else(
                || (SESSION_READ_WORKERS / max_connections_setting() as usize).clamp(MIN_READ_WORKERS, MAX_READ_WORKERS),
                |n| n.min(64),
            )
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
    /// Login CmdSN, reported as ExpCmdSN until the connection belongs to a session.
    exp_cmd_sn: AtomicU32,
    /// The session this connection belongs to, set once during login.
    sess: OnceLock<Arc<Session>>,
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
    fn exp_cmd_sn(&self) -> u32 {
        match self.sess.get() {
            Some(s) => s.exp_cmd_sn(),
            None => self.exp_cmd_sn.load(Ordering::Acquire),
        }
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
        self.session_read_done();
    }
    /// Releases the session-wide READ count taken by `Session::begin_read`.
    fn session_read_done(&self) {
        if let Some(s) = self.sess.get() {
            s.read_done();
        }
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
    engine: Arc<CacheEngine>,
    discovery: bool,
    full_feature: bool,
    target_iqn: String,
    listen_addr: String,
    ttt_gen: AtomicU32,
    sessions: Sessions,
    tsih: u16,
    /// Target limit for MaxConnections, read at each login.
    max_conns: Arc<AtomicU32>,
    /// This connection created the session (its login negotiates session-wide keys).
    leading: bool,
    /// CHAP configuration of the target; `None` = no authentication (legacy behaviour).
    chap: Option<Arc<ChapConfig>>,
    /// CHAP progress of this connection's login.
    chap_state: ChapState,
    /// TargetPortalGroupTag was sent (RFC 7143: in the first Login Response of a Normal session).
    tpgt_sent: bool,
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
    fn session(&self) -> Option<Arc<Session>> {
        self.sh.sess.get().cloned()
    }
}

/// True for PDUs that carry a CmdSN which the sequencer must order.
fn takes_cmd_sn(pdu: &Pdu) -> bool {
    !pdu.immediate() && matches!(pdu.opcode(), OP_SCSI_CMD | OP_NOP_OUT | OP_TMF_REQ | OP_TEXT_REQ | OP_LOGOUT_REQ)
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
    // Discovery sessions never take the data path (finding 28).
    if cs.discovery {
        return None;
    }
    let cdb: [u8; 16] = req.bhs[32..48].try_into().unwrap();
    let sector = engine.sector_size().max(512) as u64;
    let ScsiAction::Read { offset, len } = scsi::parse_transfer(&cdb, sector) else {
        return None;
    };
    let lun = req.lun();
    let lun_num = (lun >> 48) & 0x3FFF;
    if lun_num != 0 || len == 0 || len > scsi::MAX_TRANSFER || !offset.checked_add(len as u64).is_some_and(|e| e <= engine.hdd_capacity()) {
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
        // Account for READs that never ran or were never sent, so the session-wide READ count
        // (the barrier for other connections) does not stay up.
        let left = {
            let mut q = self.sh.queue.lock();
            q.jobs.clear();
            std::mem::take(&mut q.inflight)
        };
        self.sh.outq.lock().clear();
        self.sh.idle_cv.notify_all();
        for _ in 0..left {
            self.sh.session_read_done();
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
    max_conns: Arc<AtomicU32>,
    chap: Option<Arc<ChapConfig>>,
) {
    let (tx, ctl) = match (stream.try_clone(), stream.try_clone()) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return,
    };
    let sh = Arc::new(ConnShared {
        stat_sn: AtomicU32::new(1),
        exp_cmd_sn: AtomicU32::new(1),
        sess: OnceLock::new(),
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
        engine: engine.clone(),
        discovery: false,
        full_feature: false,
        target_iqn: if target_iqn.is_empty() { DEFAULT_TARGET_IQN.into() } else { target_iqn },
        listen_addr,
        ttt_gen: AtomicU32::new(1),
        sessions,
        tsih: 0,
        max_conns,
        leading: false,
        chap,
        chap_state: ChapState::Idle,
        tpgt_sent: false,
    };
    let mut sess: Option<Arc<Session>> = None;
    // Clean exit via Logout; `close_session` = logout reason 0 (close the whole session).
    let mut logged_out = false;
    let mut close_session = false;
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
        if !cs.full_feature {
            if pdu.opcode() != OP_LOGIN_REQ {
                break;
            }
            // The login CmdSN is the first CmdSN of the session (login PDUs are immediate).
            if sess.is_none() {
                sh.exp_cmd_sn.store(pdu.u32_at(24), Ordering::Release);
            }
            let res = handle_login(&mut stream, &mut cs, &pdu);
            if sess.is_none() {
                sess = cs.session();
            }
            if res.is_err() {
                break;
            }
            continue;
        }
        let cmd_sn = takes_cmd_sn(&pdu).then(|| pdu.u32_at(24));

        // Stale/duplicate CmdSNs older than ExpCmdSN are not executed again (finding 29);
        // immediate PDUs (cmd_sn == None) still run.
        if let (Some(sn), Some(s)) = (cmd_sn, sess.as_ref()) {
            if s.is_stale(sn) {
                continue;
            }
        }

        // READ fast path.
        if pdu.opcode() == OP_SCSI_CMD {
            if let Some(job) = fast_read_job(&engine, &cs, &pdu, wait_ns) {
                if let Some(s) = &sess {
                    if s.begin_read(cmd_sn, &stop).is_err() {
                        break;
                    }
                }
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
                    sh.session_read_done();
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
        if pdu.opcode() == OP_TMF_REQ {
            if let Some(s) = &sess {
                // Aborting functions: ABORT TASK (1) only hits the referenced task, the others
                // (task set, ACA, LUN and target resets) hit everything.
                match pdu.flags() & 0x7F {
                    1 => s.mark_abort(Some(pdu.u32_at(20))),
                    2..=7 => s.mark_abort(None),
                    _ => {}
                }
            }
        }
        // A NOP-Out ping (immediate) needs no session-wide ordering; everything else waits for
        // its CmdSN turn and for all READs of the session.
        let _excl = match &sess {
            Some(s) if !(pdu.opcode() == OP_NOP_OUT && cmd_sn.is_none()) => match s.begin_exclusive(cmd_sn, &stop) {
                Ok(g) => Some(g),
                Err(_) => break,
            },
            _ => None,
        };

        match pdu.opcode() {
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
                logged_out = true;
                // Reason 0 closes the session, 1 (and 2, recovery is not supported) only this connection.
                close_session = pdu.flags() & 0x7F == 0;
                break;
            }
            OP_DATA_OUT => {
                // Orphaned Data-Out (e.g. after an aborted task); ignore rather than dropping the session.
                continue;
            }
            _ => break,
        }
    }
    // Any exit path ends this connection: unblock workers stuck in a socket write, then join them.
    sh.fail();
    pool.close();
    if let Some(s) = &sess {
        s.detach(&sh);
        // ErrorRecoveryLevel 0: losing a connection without Logout fails the whole session.
        if !logged_out || close_session {
            s.fail_all();
        }
    }
}

fn handle_login(stream: &mut TcpStream, cs: &mut ConnState, req: &Pdu) -> io::Result<()> {
    let flags = req.flags();
    let transit = (flags & 0x80) != 0;
    let csg = (flags >> 2) & 0x03;
    let nsg = flags & 0x03;
    let kvs = parse_kv(&req.data);

    let mut out_kv: Vec<(&str, String)> = Vec::new();
    let mut offered_first_burst: Option<usize> = None;
    let mut negotiated_max_conns: Option<u32> = None;
    let mut offered_max_burst: Option<usize> = None;
    let mut offered_target_name: Option<String> = None;
    let mut auth_refused = false;
    for (k, v) in &kvs {
        match k.as_str() {
            "SessionType" => {
                cs.discovery = v.eq_ignore_ascii_case("Discovery");
            }
            "TargetName" => {
                offered_target_name = Some(v.clone());
            }
            "AuthMethod" => {
                if cs.chap.is_some() {
                    // With CHAP configured nothing else is accepted (finding 2).
                    if v.split(',').any(|m| m.trim().eq_ignore_ascii_case("CHAP")) {
                        if cs.chap_state == ChapState::Idle {
                            cs.chap_state = ChapState::MethodAgreed;
                        }
                        out_kv.push(("AuthMethod", "CHAP".into()));
                    } else {
                        auth_refused = true;
                    }
                } else {
                    out_kv.push(("AuthMethod", "None".into()));
                }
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
                let n = offered.min(cs.max_conns.load(Ordering::Relaxed).clamp(1, 16));
                negotiated_max_conns = Some(n);
                out_kv.push(("MaxConnections", n.to_string()));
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
    let mut negotiated_max_burst: Option<usize> = None;
    if offered_max_burst.is_some() || offered_first_burst.is_some() {
        let max_b = offered_max_burst.map_or(1_048_576, |n| n.clamp(4096, 1_048_576));
        negotiated_max_burst = Some(max_b);
        if offered_max_burst.is_some() {
            out_kv.push(("MaxBurstLength", max_b.to_string()));
        }
        if let Some(fb) = offered_first_burst {
            let negotiated_fb = fb.clamp(4096, 262_144).min(max_b);
            out_kv.push(("FirstBurstLength", negotiated_fb.to_string()));
        }
    }
    if !cs.discovery && !cs.tpgt_sent && (csg == 0 || transit) {
        out_kv.push(("TargetPortalGroupTag", "1".into()));
        cs.tpgt_sent = true;
    }
    if csg == 1 && transit {
        if !out_kv.iter().any(|(k, _)| *k == "MaxRecvDataSegmentLength") {
            out_kv.push(("MaxRecvDataSegmentLength", "1048576".into()));
        }
    }

    // Login status (class, detail) when the login is rejected; None = accept.
    let mut reject: Option<(u8, u8)> = None;

    // A Normal session must address our IQN (finding 2).
    if !cs.discovery {
        if let Some(tn) = &offered_target_name {
            if tn != &cs.target_iqn {
                reject = Some((2, 0x03)); // initiator error: target not found
            }
        }
    }

    // CHAP (finding 2, RFC 7143 12.1.3): with a configured secret the security stage must be
    // completed with a correct CHAP_R before the login may leave it; the operational stage and
    // the session binding are only reachable afterwards.
    if let (Some(cfg), None) = (cs.chap.clone(), reject) {
        let get = |key: &str| kvs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
        if auth_refused || (csg != 0 && cs.chap_state != ChapState::Done) {
            reject = Some((2, 1)); // authentication failure
        } else if csg == 0 {
            if let Some(r) = get("CHAP_R") {
                let ok = match (&cs.chap_state, chap::decode_hex(r), get("CHAP_N")) {
                    (ChapState::Challenged { id, challenge }, Some(resp), Some(_name)) => {
                        chap::ct_eq(&resp, &chap::response(*id, &cfg.secret, challenge))
                    }
                    _ => false,
                };
                if ok {
                    cs.chap_state = ChapState::Done;
                } else {
                    reject = Some((2, 1));
                }
            } else if let Some(a) = get("CHAP_A") {
                if cs.chap_state != ChapState::MethodAgreed
                    || !a.split(',').any(|x| x.trim() == chap::CHAP_ALG_MD5)
                {
                    reject = Some((2, 1));
                } else {
                    use rand::Rng;
                    let mut rng = rand::thread_rng();
                    let id: u8 = rng.gen();
                    let mut challenge = vec![0u8; chap::CHALLENGE_LEN];
                    rng.fill(&mut challenge[..]);
                    out_kv.push(("CHAP_A", chap::CHAP_ALG_MD5.into()));
                    out_kv.push(("CHAP_I", id.to_string()));
                    out_kv.push(("CHAP_C", chap::encode_hex(&challenge)));
                    cs.chap_state = ChapState::Challenged { id, challenge };
                }
            }
        }
    }
    let authenticated = cs.chap.is_none() || cs.chap_state == ChapState::Done;
    // In the security stage the target stays (T=0) until the initiator is authenticated.
    let transit = transit && authenticated;

    // Session binding: TSIH 0 starts a new session, anything else adds this connection to it.
    if reject.is_none() && authenticated && cs.tsih == 0 {
        let req_tsih = req.u16_at(14);
        if req_tsih == 0 {
            match cs.sessions.lock().create(cs.exp_cmd_sn(), req.isid(), cs.engine.clone()) {
                Some((tsih, s)) => {
                    let _ = s.try_attach(&cs.sh);
                    cs.tsih = tsih;
                    cs.leading = true;
                    let _ = cs.sh.sess.set(s);
                }
                // 0x0302: out of resources, the 16-bit TSIH space is exhausted (finding 27).
                None => reject = Some((3, 0x02)),
            }
        } else {
            let found = cs.sessions.lock().get(req_tsih);
            match found {
                // 0x0A: session does not exist.
                Some(s) if s.is_failed() => reject = Some((2, 0x0A)),
                None => reject = Some((2, 0x0A)),
                // Additional connections must present the leading login's ISID (finding 14).
                Some(s) if s.isid != req.isid() => reject = Some((2, 0x0A)),
                // 0x06: too many connections on this session.
                Some(s) if !s.try_attach(&cs.sh) => reject = Some((2, 0x06)),
                Some(s) => {
                    cs.tsih = req_tsih;
                    let _ = cs.sh.sess.set(s);
                }
            }
        }
    }

    // The leading login fixes the session's MaxConnections (RFC 3720 default 1) and
    // MaxBurstLength (both session-wide keys). They may arrive in a later login PDU than the
    // one that created the session.
    if let (true, Some(s)) = (cs.leading, cs.sh.sess.get()) {
        if let Some(n) = negotiated_max_conns {
            s.max_conns.store(n, Ordering::Relaxed);
        }
        if let Some(b) = negotiated_max_burst {
            s.max_burst_len.store(b, Ordering::Relaxed);
        }
    }

    let mut resp = Pdu::new(OP_LOGIN_RESP);
    resp.set_isid(&req.isid());
    resp.set_itt(req.itt());
    if let Some((class, detail)) = reject {
        resp.set_flags((csg << 2) | nsg);
        resp.bhs[36] = class;
        resp.bhs[37] = detail;
        let sn = cs.next_stat_sn();
        resp.set_u32_at(24, sn);
        cs.put_cmd_sns(&mut resp);
        resp.write_to(stream)?;
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "login rejected"));
    }
    resp.set_flags((if transit { 0x80 } else { 0 }) | (csg << 2) | nsg);
    resp.set_u16_at(14, cs.tsih);
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    cs.put_cmd_sns(&mut resp);

    let refs: Vec<(&str, &str)> = out_kv.iter().map(|(k, v)| (*k, v.as_str())).collect();
    resp.data = encode_kv(&refs);
    resp.write_to(stream)?;

    if transit && nsg == 3 && authenticated && cs.tsih != 0 {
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

    // Discovery sessions may not run data-bearing commands (finding 28).
    if cs.discovery && matches!(action, ScsiAction::Read { .. } | ScsiAction::Write { .. } | ScsiAction::Unmap { .. }) {
        let res = scsi::ScsiResult::check(0x05, 0x20, 0x00); // INVALID COMMAND OPERATION CODE
        let max_seg = cs.max_recv_seg.max(4096);
        return send_scsi_result(stream, &cs.sh, lun, itt, expected_len, max_seg, false, &res);
    }

    // A TMF on another connection may abort this command while it waits for Data-Out.
    let sess = cs.session();
    let abort_epoch = sess.as_ref().map_or(0, |s| s.abort_epoch());
    let aborted = |s: &Option<Arc<Session>>| s.as_ref().is_some_and(|s| s.aborted_since(abort_epoch, itt));

    write_buf.clear();
    let data_out_len = match action {
        ScsiAction::Write { len, .. } | ScsiAction::Unmap { param_len: len } => Some(len),
        _ => None,
    };
    if let Some(len) = data_out_len {
        // Bound the transfer before allocating or waiting for Data-Out (findings 15/16): the
        // CDB length can be up to 2 TiB, and Vec::reserve would abort the process on failure.
        if len > scsi::MAX_TRANSFER {
            let res = scsi::ScsiResult::check(0x05, 0x24, 0x00); // INVALID FIELD IN CDB
            let max_seg = cs.max_recv_seg.max(4096);
            return send_scsi_result(stream, &cs.sh, lun, itt, expected_len, max_seg, false, &res);
        }
        if let ScsiAction::Write { offset, .. } = action {
            if !offset.checked_add(len as u64).is_some_and(|e| e <= engine.hdd_capacity()) {
                let res = scsi::ScsiResult::check(0x05, 0x21, 0x00); // LBA OUT OF RANGE
                let max_seg = cs.max_recv_seg.max(4096);
                return send_scsi_result(stream, &cs.sh, lun, itt, expected_len, max_seg, false, &res);
            }
        }
        if len > 0 {
            if write_buf.capacity() < len {
                write_buf.reserve(len - write_buf.len());
            }
            write_buf.extend_from_slice(&req.data);
            if write_buf.len() < len {
                let mut r2t_sn = 0u32;
                // Negotiated value is 4096..=1 MiB; never exceed it in an R2T.
                let burst_max = cs.session().map_or(1_048_576, |s| s.max_burst_len.load(Ordering::Relaxed));
                while write_buf.len() < len {
                    let remaining = (len - write_buf.len()).min(burst_max);
                    // A unique TTT per R2T (finding 25).
                    let ttt = cs.ttt_gen.fetch_add(1, Ordering::Relaxed);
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
                    let mut expected_dsn = 0u32;
                    // Deadline for Data-Out progress: an initiator that ignores the R2T must not
                    // hold the session-wide exclusive barrier forever (finding 19).
                    let mut last_progress = Instant::now();
                    while seq_received < remaining {
                        let pdu = loop {
                            if stop.load(Ordering::SeqCst) || cs.sh.failed.load(Ordering::SeqCst) {
                                return Err(io::ErrorKind::Interrupted.into());
                            }
                            if aborted(&sess) {
                                // Aborted tasks get no response (RFC 3720 10.6).
                                return Ok(());
                            }
                            if last_progress.elapsed() >= DATA_OUT_TIMEOUT {
                                return Err(io::Error::new(io::ErrorKind::TimedOut, "no Data-Out progress for R2T"));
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
                                // Validate echoed TTT, DataSN sequence, buffer offset and length
                                // (finding 18); a violation closes the connection instead of
                                // silently concatenating malformed data.
                                if pdu.u32_at(20) != ttt
                                    || pdu.u32_at(36) != expected_dsn
                                    || pdu.u32_at(40) as usize != write_buf.len()
                                    || pdu.data.is_empty()
                                    || pdu.data.len() > remaining - seq_received
                                {
                                    return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed Data-Out during R2T"));
                                }
                                last_progress = Instant::now();
                                expected_dsn += 1;
                                write_buf.extend_from_slice(&pdu.data);
                                seq_received += pdu.data.len();
                                if pdu.final_bit() {
                                    break;
                                }
                            }
                            OP_NOP_OUT | OP_TMF_REQ if !pdu.immediate() => {
                                // Needs a later CmdSN turn; this command holds the current one.
                                if pending.len() >= MAX_PENDING {
                                    return Err(io::Error::new(io::ErrorKind::OutOfMemory, "pending queue full"));
                                }
                                pending.push_back(pdu);
                            }
                            OP_NOP_OUT => {
                                send_nop_in(stream, cs, &pdu)?;
                            }
                            OP_TMF_REQ => {
                                let func = pdu.flags() & 0x7F;
                                let ref_itt = pdu.u32_at(20);
                                // Mark the abort like the normal path so a WRITE waiting for
                                // Data-Out on another connection wakes up (finding 22).
                                if let Some(s) = &sess {
                                    match func {
                                        1 => s.mark_abort(Some(ref_itt)),
                                        2..=7 => s.mark_abort(None),
                                        _ => {}
                                    }
                                }
                                send_tmf_resp(stream, cs, &pdu, 0x00)?;
                                // ABORT TASK for this command, or a function that aborts all tasks.
                                if (func == 1 && ref_itt == itt) || matches!(func, 2..=7) {
                                    return Ok(());
                                }
                            }
                            OP_SCSI_CMD | OP_TEXT_REQ | OP_LOGOUT_REQ => {
                                // Windows msiscsi.sys may pipeline commands within MaxCmdSN while R2T is active.
                                if pending.len() >= MAX_PENDING {
                                    return Err(io::Error::new(io::ErrorKind::OutOfMemory, "pending queue full"));
                                }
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

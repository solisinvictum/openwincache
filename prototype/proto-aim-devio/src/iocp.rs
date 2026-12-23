// IOCP worker model for the DevIoDrv exchange loop (default; --legacy-workers = old model).
//
// Why: deviodrv hands a client request to the server IRP that has waited LONGEST (FIFO,
// irpfwd.cpp InsertTail/RemoveHead). In the legacy model every buffer has its own thread
// blocked on its own event, so each request wakes the coldest sleeping thread, often on a
// core in a deep C-state. That wake-up, not the 3-5 us of engine work, dominates the
// per-request latency (L1 hit QD1 56-84 us, 37-42 us with C-states disabled).
//
// Here all N exchange buffers ("slots") complete on ONE completion port and M threads pull
// completions from it. The port wakes threads LIFO (the most recently active, warm one) and
// limits how many run at once (`--iocp-conc`). FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: when a
// client request is already queued, deviodrv completes EXCHANGE_IO synchronously (in-thread,
// irpfwd.cpp:660-674) and the same thread serves the next request right away without any
// port round trip. After serving, up to `--spinners` threads poll the port for `--spin-us`
// before they block, so a request arriving shortly after the previous one finds an awake
// thread. Idle = every thread blocks, no CPU cost.

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, BOOL, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::SetFileCompletionNotificationModes;
use windows_sys::Win32::System::Memory::{VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentProcessorNumber, GetCurrentThread, SetProcessInformation,
    SetThreadInformation, SetThreadPriority, SetThreadSelectedCpuSets, ProcessPowerThrottling, ThreadPowerThrottling,
    WaitForSingleObject, INFINITE, PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, THREAD_POWER_THROTTLING_CURRENT_VERSION, THREAD_POWER_THROTTLING_EXECUTION_SPEED,
    THREAD_POWER_THROTTLING_STATE,
};
use windows_sys::Win32::System::SystemInformation::{
    CpuSetInformation, GetSystemCpuSetInformation, SYSTEM_CPU_SET_INFORMATION,
};

#[link(name = "kernel32")]
extern "system" {
    fn QueryThreadCycleTime(thread: HANDLE, cycles: *mut u64) -> BOOL;
}

/// Where the io threads may run. Hybrid CPUs (P+E cores) put background service threads on
/// E-cores, where one EXCHANGE_IO repost costs 35-48 us instead of 13-20 us (ThinkPad i9-13980HX).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CpuPolicy {
    /// Leave scheduling to Windows (old behaviour).
    Any,
    /// Opt the process and the io threads out of EcoQoS (power throttling).
    Auto,
    /// Auto, plus pin the io threads to the CPU sets of the highest efficiency class (P-cores).
    PCores,
}

/// Process-wide part of the CPU policy, call once before the io threads start.
pub(crate) fn apply_process_cpu_policy(p: CpuPolicy) {
    if p == CpuPolicy::Any {
        return;
    }
    let st = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: 0, // controlled and off = never throttle
    };
    let ok = unsafe {
        SetProcessInformation(
            GetCurrentProcess(),
            ProcessPowerThrottling,
            &st as *const _ as *const c_void,
            std::mem::size_of_val(&st) as u32,
        )
    };
    if ok == 0 {
        logln(&format!("cpu policy: SetProcessInformation(PowerThrottling) failed: {}", last_err()));
    }
}

/// CPU set ids of the highest efficiency class; empty when the CPU is not hybrid or the query fails.
fn performance_cpu_sets() -> Vec<u32> {
    let mut len = 0u32;
    unsafe { GetSystemCpuSetInformation(ptr::null_mut(), 0, &mut len, GetCurrentProcess(), 0) };
    if len == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u64; (len as usize + 7) / 8];
    if unsafe {
        GetSystemCpuSetInformation(buf.as_mut_ptr() as *mut SYSTEM_CPU_SET_INFORMATION, len, &mut len, GetCurrentProcess(), 0)
    } == 0
    {
        return Vec::new();
    }
    let base = buf.as_ptr() as *const u8;
    let mut sets = Vec::new();
    let mut off = 0usize;
    while off + 8 <= len as usize {
        // Entries are variable sized: Size (u32) + Type (u32) + payload.
        let e = unsafe { &*(base.add(off) as *const SYSTEM_CPU_SET_INFORMATION) };
        if e.Size == 0 {
            break;
        }
        if e.Type == CpuSetInformation {
            let c = unsafe { &e.Anonymous.CpuSet };
            sets.push((c.EfficiencyClass, c.Id));
        }
        off += e.Size as usize;
    }
    let Some(max) = sets.iter().map(|x| x.0).max() else { return Vec::new() };
    if sets.iter().all(|x| x.0 == max) {
        return Vec::new(); // not hybrid: nothing to prefer
    }
    sets.into_iter().filter(|x| x.0 == max).map(|x| x.1).collect()
}

/// Per-thread part of the CPU policy, called by each io thread.
fn apply_thread_cpu_policy(p: CpuPolicy, pcores: &[u32]) {
    if p == CpuPolicy::Any {
        return;
    }
    let st = THREAD_POWER_THROTTLING_STATE {
        Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: 0,
    };
    unsafe {
        SetThreadInformation(
            GetCurrentThread(),
            ThreadPowerThrottling,
            &st as *const _ as *const c_void,
            std::mem::size_of_val(&st) as u32,
        )
    };
    if p == CpuPolicy::PCores
        && !pcores.is_empty()
        && unsafe { SetThreadSelectedCpuSets(GetCurrentThread(), pcores.as_ptr(), pcores.len() as u32) } == 0
    {
        logln(&format!("cpu policy: SetThreadSelectedCpuSets failed: {}", last_err()));
    }
}

fn thread_cycles() -> u64 {
    let mut c = 0u64;
    unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut c) };
    c
}
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, DeviceIoControl, GetQueuedCompletionStatus, PostQueuedCompletionStatus,
    OVERLAPPED,
};

use crate::{
    last_err, logln, serve_request, shutdown_engine, w64, BackendSpec, Ctx, Serve, HDR_OFFSET, HEADER_SIZE,
    IOCTL_DEVIODRV_EXCHANGE_IO, IOCTL_DEVIODRV_LOCK_MEMORY, REQ_INFO, REQ_NULL, SERVICE_MODE,
};
use crate::backend::{DiskBackend, EngineBackend, SparseBackend};

const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: u8 = 1;
const FILE_SKIP_SET_EVENT_ON_HANDLE: u8 = 2;
const KEY_DEVICE: usize = 1;
const KEY_EXIT: usize = 2;

// Counters for the io-stats line: how requests reached a thread.
pub(crate) static IO_INLINE: AtomicU64 = AtomicU64::new(0); // sync EXCHANGE_IO success, served inline
pub(crate) static IO_SPIN_HITS: AtomicU64 = AtomicU64::new(0); // completion found while spinning
pub(crate) static IO_BLOCK_WAKES: AtomicU64 = AtomicU64::new(0); // completion after a blocking wait
pub(crate) static IO_POSTS: AtomicU64 = AtomicU64::new(0); // EXCHANGE_IO submissions after a request
pub(crate) static IO_POST_NS: AtomicU64 = AtomicU64::new(0); // time spent inside those DeviceIoControl calls
pub(crate) static IO_POST_CYC: AtomicU64 = AtomicU64::new(0); // CPU cycles of this thread inside them
/// Per logical CPU (where the post started): posts, wall ns, thread cycles. Diagnostics for hybrid CPUs.
pub(crate) const POST_CPUS: usize = 64;
pub(crate) static POST_CPU_N: [AtomicU64; POST_CPUS] = [const { AtomicU64::new(0) }; POST_CPUS];
pub(crate) static POST_CPU_NS: [AtomicU64; POST_CPUS] = [const { AtomicU64::new(0) }; POST_CPUS];
pub(crate) static POST_CPU_CYC: [AtomicU64; POST_CPUS] = [const { AtomicU64::new(0) }; POST_CPUS];
pub(crate) static POST_MIGRATED: AtomicU64 = AtomicU64::new(0); // post ended on another CPU

/// OVERLAPPED plus the slot index, so a dequeued OVERLAPPED* maps back to its slot.
#[repr(C)]
struct SlotOv {
    ov: OVERLAPPED,
    idx: usize,
}

/// One page-locked exchange buffer. A slot is only ever touched by the thread that owns its
/// current completion (or the thread that posts it), so no locking is needed.
struct Slot {
    base: *mut u8,
    /// Buffer id = the base address VALUE; the IOCTL input points at this (heap, stable).
    id: Box<usize>,
    /// Leaked on purpose: the kernel may write them after we gave up (see legacy worker).
    lock: *mut SlotOv,
    exch: *mut SlotOv,
    lock_evt: HANDLE,
    locked: AtomicBool,
    exch_pending: AtomicBool,
}

struct Shared {
    ctx: Arc<Ctx>,
    port: HANDLE,
    slots: Vec<Slot>,
    done: AtomicBool,
    spinners: AtomicUsize,
    errors_logged: AtomicUsize,
    shutdown_logged: AtomicBool,
    /// Leader/follower: true while one thread owns the port (waits/spins on it). The others
    /// park on `lead_cv`, so a completion always goes to the (spinning) leader and never wakes
    /// a cold blocked waiter first. The leader hands over as soon as it got a packet.
    lead: Mutex<bool>,
    lead_cv: Condvar,
    /// CPU set ids of the P-cores (CpuPolicy::PCores), empty = no restriction.
    pcores: Vec<u32>,
}
unsafe impl Send for Shared {}
unsafe impl Sync for Shared {}

impl Shared {
    fn device(&self) -> HANDLE {
        self.ctx.device.0
    }

    /// Stop every thread (idempotent): blocked threads get an exit packet each.
    fn stop_all(&self) {
        if !self.done.swap(true, Ordering::SeqCst) {
            for _ in 0..self.ctx.io_threads {
                unsafe { PostQueuedCompletionStatus(self.port, 0, KEY_EXIT, ptr::null()) };
            }
            // Wake parked followers; taking the lock orders this after their `done` check.
            drop(self.lead.lock().unwrap_or_else(|p| p.into_inner()));
            self.lead_cv.notify_all();
        }
    }

    /// Become the port leader (false = stopping).
    fn acquire_lead(&self) -> bool {
        let mut g = self.lead.lock().unwrap_or_else(|p| p.into_inner());
        while *g && !self.done.load(Ordering::SeqCst) {
            g = self.lead_cv.wait(g).unwrap_or_else(|p| p.into_inner());
        }
        if self.done.load(Ordering::SeqCst) {
            return false;
        }
        *g = true;
        true
    }

    /// Hand the port to a parked follower (woken in parallel to the request we now serve).
    fn release_lead(&self) {
        *self.lead.lock().unwrap_or_else(|p| p.into_inner()) = false;
        self.lead_cv.notify_one();
    }

    /// Hand the buffer to the driver (LOCK_MEMORY stays pending for the whole session).
    fn lock_slot(&self, i: usize) -> bool {
        let s = &self.slots[i];
        let ok = unsafe {
            // hEvent | 1: completion is signalled on the event only, never queued to the port.
            (*s.lock).ov.hEvent = (s.lock_evt as usize | 1) as HANDLE;
            DeviceIoControl(
                self.device(),
                IOCTL_DEVIODRV_LOCK_MEMORY,
                &*s.id as *const usize as *const c_void,
                8,
                s.base as *mut c_void,
                self.ctx.buf_total as u32,
                ptr::null_mut(),
                &mut (*s.lock).ov,
            )
        };
        let status = if ok != 0 { 0 } else { last_err() };
        if status != ERROR_IO_PENDING {
            logln(&format!("LOCK_MEMORY slot {}: driver did not retain the lock (status {})", i, status));
            return false;
        }
        s.locked.store(true, Ordering::SeqCst);
        true
    }

    /// Submit EXCHANGE_IO for slot `i`. Ok(true) = completed synchronously (the next request
    /// is already in the buffer, no port packet), Ok(false) = pending (arrives on the port).
    fn post(&self, i: usize) -> Result<bool, u32> {
        let s = &self.slots[i];
        s.exch_pending.store(true, Ordering::SeqCst);
        let ok = unsafe {
            *s.exch = SlotOv { ov: std::mem::zeroed(), idx: i };
            DeviceIoControl(
                self.device(),
                IOCTL_DEVIODRV_EXCHANGE_IO,
                &*s.id as *const usize as *const c_void,
                8,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut (*s.exch).ov,
            )
        };
        if ok != 0 {
            s.exch_pending.store(false, Ordering::SeqCst);
            return Ok(true);
        }
        match last_err() {
            ERROR_IO_PENDING => Ok(false),
            e => {
                // Synchronous failure: no packet is queued (skip mode or not).
                s.exch_pending.store(false, Ordering::SeqCst);
                Err(e)
            }
        }
    }

    /// Wait for the next completion: spin first (bounded), then block.
    /// Returns (ok, key, overlapped, error).
    fn dequeue(&self) -> (bool, usize, *mut OVERLAPPED, u32) {
        let ctx = &self.ctx;
        let mut bytes = 0u32;
        let mut key = 0usize;
        let mut ov: *mut OVERLAPPED = ptr::null_mut();
        if ctx.spin_us > 0 && !self.done.load(Ordering::Relaxed) {
            if self.spinners.fetch_add(1, Ordering::AcqRel) < ctx.spinners {
                let until = Instant::now() + Duration::from_micros(ctx.spin_us);
                loop {
                    let ok: BOOL = unsafe { GetQueuedCompletionStatus(self.port, &mut bytes, &mut key, &mut ov, 0) };
                    if ok != 0 || !ov.is_null() {
                        self.spinners.fetch_sub(1, Ordering::AcqRel);
                        IO_SPIN_HITS.fetch_add(1, Ordering::Relaxed);
                        return (ok != 0, key, ov, if ok != 0 { 0 } else { last_err() });
                    }
                    if key == KEY_EXIT || self.done.load(Ordering::Relaxed) || Instant::now() >= until {
                        break;
                    }
                    std::hint::spin_loop();
                }
            }
            self.spinners.fetch_sub(1, Ordering::AcqRel);
        }
        let ok: BOOL = unsafe { GetQueuedCompletionStatus(self.port, &mut bytes, &mut key, &mut ov, INFINITE) };
        if !ov.is_null() {
            IO_BLOCK_WAKES.fetch_add(1, Ordering::Relaxed);
        }
        (ok != 0, key, ov, if ok != 0 { 0 } else { last_err() })
    }

    /// An exchange failed: detach (err 55), cancel, buffer too small. Shuts the engine down
    /// durably (once-guarded) and stops all threads.
    fn on_exchange_error(&self, slot: usize, err: u32) {
        if self.errors_logged.fetch_add(1, Ordering::SeqCst) == 0 {
            if err == ERROR_INSUFFICIENT_BUFFER {
                logln(&format!(
                    "EXIT: EXCHANGE_IO ERROR_INSUFFICIENT_BUFFER on slot {}, raise --window (current max transfer {} B)",
                    slot,
                    self.ctx.buf_total - HEADER_SIZE
                ));
            } else {
                logln(&format!("EXIT: EXCHANGE_IO failed err={} (slot {})", err, slot));
            }
        }
        // Detach (aim_ll -D) does not deliver REQ_CLOSE: every pending EXCHANGE_IO fails with
        // err=55. Treat it as a clean stop and drain the engine before the process ends.
        if let BackendSpec::Engine(_) = &self.ctx.backend {
            match shutdown_engine(&self.ctx) {
                Ok(()) => {
                    if !self.shutdown_logged.swap(true, Ordering::SeqCst) {
                        logln("engine.shutdown() on stop ok");
                    }
                }
                Err(se) => logln(&format!("engine.shutdown() on stop failed: {}", se)),
            }
        }
        self.stop_all();
        if err == ERROR_INSUFFICIENT_BUFFER && !SERVICE_MODE.load(Ordering::SeqCst) {
            std::process::exit(3);
        }
    }

    /// First completed exchange: bring the other slots up (like the legacy pool, which only
    /// grows after the first exchange so slot 0 answers the driver's INFO).
    fn start_rest(&self, spawned: &AtomicBool) {
        if self.slots.len() <= 1 || spawned.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut up = 0;
        for i in 1..self.slots.len() {
            if self.done.load(Ordering::SeqCst) || !self.lock_slot(i) {
                break;
            }
            unsafe { w64(self.slots[i].base, 0, REQ_NULL) };
            match self.post(i) {
                Ok(false) => up += 1,
                Ok(true) => {
                    // A client request was already waiting: let a pool thread serve it.
                    unsafe { PostQueuedCompletionStatus(self.port, 0, KEY_DEVICE, &(*self.slots[i].exch).ov) };
                    up += 1;
                }
                Err(e) => {
                    self.on_exchange_error(i, e);
                    break;
                }
            }
        }
        logln(&format!(
            "iocp: {} exchange slots up, {} threads{}, conc {}, spin {} us x{}",
            up + 1,
            self.ctx.io_threads,
            if self.ctx.leader { " (leader/follower)" } else { "" },
            self.ctx.iocp_conc,
            self.ctx.spin_us,
            self.ctx.spinners
        ));
    }
}

fn make_backend(ctx: &Ctx) -> Box<dyn DiskBackend> {
    match &ctx.backend {
        BackendSpec::Sparse { path, write_through } => Box::new(SparseBackend::open(path, ctx.size, *write_through)),
        BackendSpec::Engine(e) => Box::new(EngineBackend::new(e.clone())),
    }
}

fn thread_loop(sh: &Shared) {
    let ctx = &sh.ctx;
    apply_thread_cpu_policy(ctx.cpu_policy, &sh.pcores);
    if ctx.io_priority != 0 && unsafe { SetThreadPriority(GetCurrentThread(), ctx.io_priority) } == 0 {
        logln(&format!("iocp: SetThreadPriority({}) failed: {}", ctx.io_priority, last_err()));
    }
    let backend = make_backend(ctx);
    let max_transfer = ctx.buf_total - HEADER_SIZE;
    'outer: loop {
        if sh.done.load(Ordering::SeqCst) {
            break;
        }
        if ctx.leader && !sh.acquire_lead() {
            break;
        }
        let (ok, key, ov, err) = sh.dequeue();
        if ctx.leader {
            sh.release_lead();
        }
        if key == KEY_EXIT && ov.is_null() {
            break;
        }
        if ov.is_null() {
            // GetQueuedCompletionStatus itself failed (port closed?): stop.
            logln(&format!("EXIT: GetQueuedCompletionStatus failed err={}", err));
            sh.stop_all();
            break;
        }
        let i = unsafe { (*(ov as *mut SlotOv)).idx };
        if i >= sh.slots.len() {
            logln(&format!("iocp: completion for unknown slot {} ignored", i));
            continue;
        }
        sh.slots[i].exch_pending.store(false, Ordering::SeqCst);
        let mut err = if ok { 0 } else { err };
        // Serve this slot, and keep serving it inline as long as the driver completes the
        // resubmitted EXCHANGE_IO synchronously (client requests already queued).
        loop {
            if err != 0 {
                sh.on_exchange_error(i, err);
                break 'outer;
            }
            if ctx.stopping.load(Ordering::SeqCst) || sh.done.load(Ordering::SeqCst) {
                sh.stop_all();
                break 'outer;
            }
            sh.start_rest(&ctx.spawned_rest);
            if serve_request(ctx, backend.as_ref(), sh.slots[i].base, max_transfer, true) == Serve::Stop {
                sh.stop_all();
                break 'outer;
            }
            let cpu0 = unsafe { GetCurrentProcessorNumber() } as usize;
            let (t0, c0) = (Instant::now(), thread_cycles());
            let r = sh.post(i);
            let (dc, dn) = (thread_cycles().wrapping_sub(c0), t0.elapsed().as_nanos() as u64);
            if unsafe { GetCurrentProcessorNumber() } as usize != cpu0 {
                POST_MIGRATED.fetch_add(1, Ordering::Relaxed);
            }
            if cpu0 < POST_CPUS {
                POST_CPU_N[cpu0].fetch_add(1, Ordering::Relaxed);
                POST_CPU_NS[cpu0].fetch_add(dn, Ordering::Relaxed);
                POST_CPU_CYC[cpu0].fetch_add(dc, Ordering::Relaxed);
            }
            IO_POST_CYC.fetch_add(dc, Ordering::Relaxed);
            IO_POST_NS.fetch_add(dn, Ordering::Relaxed);
            IO_POSTS.fetch_add(1, Ordering::Relaxed);
            match r {
                Ok(true) => {
                    IO_INLINE.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                Ok(false) => break,
                Err(e) => err = e,
            }
        }
    }
    drop(backend);
}

/// Entry of the IOCP server (replaces the legacy worker 0). Returns after every thread
/// stopped and the driver released the buffers it still referenced.
pub(crate) fn run_iocp(ctx: Arc<Ctx>) {
    let device = ctx.device.0;
    let port = unsafe { CreateIoCompletionPort(device, ptr::null_mut(), KEY_DEVICE, ctx.iocp_conc) };
    if port.is_null() {
        logln(&format!("CreateIoCompletionPort failed: {} - falling back to legacy workers", last_err()));
        crate::run_worker(ctx, true);
        return;
    }
    if unsafe {
        SetFileCompletionNotificationModes(device, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE)
    } == 0
    {
        // Without skip mode a synchronous success would ALSO queue a packet and the slot would
        // be served twice. Cannot undo the port association, so this is fatal.
        logln(&format!("SetFileCompletionNotificationModes failed: {}", last_err()));
        let _ = shutdown_engine(&ctx);
        if SERVICE_MODE.load(Ordering::SeqCst) {
            return;
        }
        std::process::exit(1);
    }

    let mut slots = Vec::with_capacity(ctx.qd);
    for i in 0..ctx.qd {
        let base =
            unsafe { VirtualAlloc(ptr::null(), ctx.buf_total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) as *mut u8 };
        let lock_evt = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if base.is_null() || lock_evt.is_null() {
            logln(&format!("slot {}: VirtualAlloc/CreateEventW failed: {}", i, last_err()));
            if i == 0 {
                let _ = shutdown_engine(&ctx);
                if SERVICE_MODE.load(Ordering::SeqCst) {
                    return;
                }
                std::process::exit(1);
            }
            break; // run with fewer slots
        }
        let zero = || Box::into_raw(Box::new(SlotOv { ov: unsafe { std::mem::zeroed() }, idx: i }));
        slots.push(Slot {
            base,
            id: Box::new(base as usize),
            lock: zero(),
            exch: zero(),
            lock_evt,
            locked: AtomicBool::new(false),
            exch_pending: AtomicBool::new(false),
        });
    }
    let sh = Arc::new(Shared {
        ctx: ctx.clone(),
        port,
        slots,
        done: AtomicBool::new(false),
        spinners: AtomicUsize::new(0),
        errors_logged: AtomicUsize::new(0),
        shutdown_logged: AtomicBool::new(false),
        lead: Mutex::new(false),
        lead_cv: Condvar::new(),
        pcores: if ctx.cpu_policy == CpuPolicy::PCores { performance_cpu_sets() } else { Vec::new() },
    });
    apply_process_cpu_policy(ctx.cpu_policy);
    if ctx.cpu_policy == CpuPolicy::PCores {
        logln(&format!("cpu policy: io threads on {} P-core cpu sets", sh.pcores.len()));
    }

    // Slot 0 announces geometry (INFO) with its first exchange.
    let started = sh.lock_slot(0) && {
        unsafe {
            let b = sh.slots[0].base;
            w64(b, 0, REQ_INFO);
            w64(b, HDR_OFFSET, ctx.size);
            w64(b, HDR_OFFSET + 8, ctx.sector);
            w64(b, HDR_OFFSET + 16, ctx.flags);
        }
        match sh.post(0) {
            Ok(false) => true,
            Ok(true) => {
                unsafe { PostQueuedCompletionStatus(port, 0, KEY_DEVICE, &(*sh.slots[0].exch).ov) };
                true
            }
            Err(e) => {
                sh.on_exchange_error(0, e);
                false
            }
        }
    };
    if !started {
        let _ = shutdown_engine(&ctx);
        sh.stop_all();
    }

    let mut threads = Vec::new();
    if started {
        for t in 1..ctx.io_threads {
            let s = sh.clone();
            match std::thread::Builder::new().name(format!("owc-io-{}", t)).spawn(move || thread_loop(&s)) {
                Ok(h) => threads.push(h),
                Err(e) => logln(&format!("iocp: spawning io thread {} failed: {}", t, e)),
            }
        }
        thread_loop(&sh);
    }
    sh.stop_all();
    for h in threads {
        let _ = h.join();
    }
    release(&sh);
}

/// Cancel what the driver still holds and free the buffers it let go of (leak the rest).
fn release(sh: &Shared) {
    let device = sh.device();
    let mut pending: Vec<usize> = Vec::new();
    for (i, s) in sh.slots.iter().enumerate() {
        if s.exch_pending.load(Ordering::SeqCst) {
            unsafe { CancelIoEx(device, &(*s.exch).ov) };
            pending.push(i);
        }
    }
    // Cancelled exchanges still complete through the port: drain them (bounded).
    let deadline = Instant::now() + Duration::from_secs(2);
    while !pending.is_empty() && Instant::now() < deadline {
        let (mut bytes, mut key, mut ov) = (0u32, 0usize, ptr::null_mut::<OVERLAPPED>());
        let ok = unsafe { GetQueuedCompletionStatus(sh.port, &mut bytes, &mut key, &mut ov, 200) };
        if ok == 0 && ov.is_null() && last_err() == WAIT_TIMEOUT {
            continue;
        }
        if !ov.is_null() {
            let i = unsafe { (*(ov as *mut SlotOv)).idx };
            pending.retain(|&p| p != i);
            if let Some(s) = sh.slots.get(i) {
                s.exch_pending.store(false, Ordering::SeqCst);
            }
        }
    }
    let mut leaked = 0;
    for s in &sh.slots {
        let mut released = !s.exch_pending.load(Ordering::SeqCst);
        if s.locked.load(Ordering::SeqCst) {
            unsafe { CancelIoEx(device, &(*s.lock).ov) };
            if unsafe { WaitForSingleObject(s.lock_evt, 2000) } != WAIT_OBJECT_0 {
                released = false;
            }
        }
        if released {
            unsafe {
                VirtualFree(s.base as *mut c_void, 0, MEM_RELEASE);
                CloseHandle(s.lock_evt);
            }
        } else {
            leaked += 1;
        }
    }
    if leaked > 0 {
        logln(&format!("iocp exit: driver still holds {} exchange buffer(s), leaking them", leaked));
    }
    // The port stays associated with the device handle until it closes; close our reference.
    unsafe { CloseHandle(sh.port) };
}

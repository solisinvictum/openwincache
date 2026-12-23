// Phase 1 prototype: AIM (Arsenal Image Mounter) DevIoDrv async proxy server.
//
// The phdskmnt miniport presents a virtual SCSI disk to Windows and forwards
// its IO to this user-mode server over the DevIoDrv async protocol. We open a
// named DevIoDrv instance, hand the driver one or more page-locked exchange
// buffers (IOCTL_DEVIODRV_LOCK_MEMORY, stays pending), and then loop on
// IOCTL_DEVIODRV_EXCHANGE_IO (overlapped): each completion delivers one client
// request (READ/WRITE/UNMAP/ZERO/INFO/CLOSE) in the buffer, which we service
// against a sparse backing file and answer in place.
//
// QD > 1: we run a pool of N worker threads, each with its own locked buffer
// and its own outstanding EXCHANGE_IO. The driver spreads client IRPs across
// the available buffers, so several IOs can be in flight at once (the Phase 0
// SHM prototype could not do this: single slot, strictly serialized).
//
// Protocol details and byte offsets: ../DEVIODRV-PROTOCOL.md
// Backend is a dummy sparse file (one handle per worker -> independent file
// pointers, no shared-pointer race); later replaced by the OWC cache engine.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::io::Write;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

mod backend;
mod iocp;
mod rawdisk;
mod service;
use backend::{
    build_engine, raw_mark_clean, spawn_telemetry_log, telemetry_line, DiskBackend, EngineBackend, EngineOpts, HddSource,
    SparseBackend,
};
use openwincache_protocol::{CacheMode, RamFlushMode, WorkloadProfile, MAX_DEFER_WRITE_SECS};
use std::time::{Duration, Instant};

use openwincache_engine::CacheEngine;

static LOG: Mutex<Option<std::fs::File>> = Mutex::new(None);
fn logln(s: &str) {
    if let Ok(mut g) = LOG.lock() {
        if let Some(f) = g.as_mut() {
            let _ = writeln!(f, "[{:?}] {}", std::thread::current().id(), s);
            let _ = f.flush();
        }
    }
}

// Engine handle for the console control handler. On a system shutdown/reboot the
// scheduled task is terminated and this process is killed without a REQ_CLOSE or
// a detach, so the durable engine shutdown (which persists the warm cache index
// and marks the superblock clean) would be skipped and the cache would come back
// cold. The control handler below flushes the engine on CTRL_SHUTDOWN/LOGOFF/CLOSE
// so the SSD cache survives a reboot warm.
// The control handler runs on its own OS thread and must not overlap worker
// cache IO with the engine drain, and two shutdown events (reboot + detach) must
// not both write the A/B superblock. shutdown_engine serializes and once-guards
// the shutdown: it sets `stopping` (workers stop issuing new IO), takes the
// io_lock WRITE guard (waits for every in-flight backend call to finish), then
// runs engine.shutdown() (drain L1 + journal, persist index, mark superblock
// clean). The handle to the shared Ctx lives here so the handler can reach it.
static SHUTDOWN_CTX: Mutex<Option<Arc<Ctx>>> = Mutex::new(None);
static SHUTDOWN_SERIAL: Mutex<()> = Mutex::new(());
static SHUTDOWN_DONE: AtomicBool = AtomicBool::new(false);
/// Set by the console ctrl handler for CLOSE/LOGOFF/SHUTDOWN before it drains the engine.
static IN_CTRL_DEADLINE: AtomicBool = AtomicBool::new(false);
/// Set by the service mode: the SCM thread owns process exit, workers must never exit the
/// process themselves (that skips SERVICE_STOPPED and hides why the disk went away).
pub(crate) static SERVICE_MODE: AtomicBool = AtomicBool::new(false);

fn shutdown_engine(ctx: &Ctx) -> Result<(), String> {
    let _serial = SHUTDOWN_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
    if SHUTDOWN_DONE.load(Ordering::SeqCst) {
        return Ok(());
    }
    // Stop new IO, then quiesce: the write guard is only granted once all worker
    // read guards (in-flight backend read/write/unmap/flush) have been released.
    ctx.stopping.store(true, Ordering::SeqCst);
    let _io = ctx.io_lock.write().unwrap_or_else(|p| p.into_inner());
    let res = if let BackendSpec::Engine(e) = &ctx.backend {
        e.shutdown().map_err(|se| format!("{}", se))
    } else {
        Ok(())
    };
    backend::TELEMETRY_STOP.store(true, Ordering::Release);
    // After the drain: dirty must be 0 and hdd_w shows what was written back. Skipped inside
    // the CTRL_SHUTDOWN/LOGOFF/CLOSE deadline (no extra locks/allocations there).
    if let (BackendSpec::Engine(e), false) = (&ctx.backend, IN_CTRL_DEADLINE.load(Ordering::SeqCst)) {
        logln(&format!("shutdown ({}): {}", if res.is_ok() { "ok" } else { "FAILED" }, telemetry_line(e)));
    }
    // Raw disk: the engine is quiesced and durable -> stamp the identity marker clean
    // (still under io_lock, so no worker IO can interleave). A failed stamp fails the
    // shutdown, so callers do not report a clean stop. DONE is only set on full success,
    // so a later call retries the stamp (engine.shutdown() itself is once-guarded).
    let res = res.and_then(|()| raw_mark_clean().map_err(|e| format!("marking the raw disk clean failed: {}", e)));
    if res.is_ok() {
        SHUTDOWN_DONE.store(true, Ordering::SeqCst);
    }
    res
}

unsafe extern "system" fn ctrl_handler(ctrl_type: u32) -> BOOL {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => {
            // Console Ctrl+C/Break: flush warm before the default handler kills us.
            let guard = SHUTDOWN_CTX.lock().unwrap_or_else(|p| p.into_inner());
            let ok = match guard.as_ref() {
                Some(ctx) => shutdown_engine(ctx).is_ok(),
                None => true,
            };
            std::process::exit(if ok { 0 } else { 1 });
        }
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
            // Keep the handler minimal: no logging/alloc before the drain, because
            // Windows terminates the process a few seconds after this event.
            IN_CTRL_DEADLINE.store(true, Ordering::SeqCst);
            let guard = SHUTDOWN_CTX.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(ctx) = guard.as_ref() {
                let _ = shutdown_engine(ctx);
                logln("ctrl handler: engine shutdown complete");
            }
            TRUE
        }
        _ => FALSE,
    }
}

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, BOOL, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER,
    ERROR_IO_PENDING, FALSE, HANDLE, INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, SetEndOfFile, SetFilePointerEx, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_ALWAYS,
};
use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};

// --- imdproxy / DevIoDrv constants (see DEVIODRV-PROTOCOL.md) ---------------

const REQ_NULL: u64 = 0;
const REQ_INFO: u64 = 1;
const REQ_READ: u64 = 2;
const REQ_WRITE: u64 = 3;
const REQ_CLOSE: u64 = 5;
const REQ_UNMAP: u64 = 6;
const REQ_ZERO: u64 = 7;

const FLAG_SUPPORTS_UNMAP: u64 = 0x02;
const FLAG_SUPPORTS_ZERO: u64 = 0x04;

const HEADER_SIZE: usize = 4096; // IMDPROXY_HEADER_SIZE, payload starts here
const HDR_OFFSET: usize = 24; // IMDPROXY_DEVIODRV_BUFFER_HEADER.SizeOf (3 * u64)

// CTL_CODE(0x8372, func, METHOD_OUT_DIRECT=2, FILE_READ_ACCESS|FILE_WRITE_ACCESS=3)
const IOCTL_DEVIODRV_LOCK_MEMORY: u32 =
    (0x8372u32 << 16) | ((0x0001u32 | 0x0002u32) << 14) | (0x8D1u32 << 2) | 2;
const IOCTL_DEVIODRV_EXCHANGE_IO: u32 =
    (0x8372u32 << 16) | ((0x0001u32 | 0x0002u32) << 14) | (0x8D0u32 << 2) | 2;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const ERROR_INVALID_FUNCTION: u64 = 1;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
fn last_err() -> u32 {
    unsafe { GetLastError() }
}

// HANDLE is a raw pointer; wrap it so the device handle can be shared across
// worker threads (overlapped DeviceIoControl with a distinct OVERLAPPED per
// call is safe on a single shared handle).
#[derive(Clone, Copy)]
struct SendHandle(HANDLE);
unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}

// --- backing store ----------------------------------------------------------
// The disk backends (sparse-file dummy + OWC cache engine) live in backend.rs,
// behind the `DiskBackend` trait. Only the one-time sparse-file setup for the
// dummy backend stays here (it is pure Win32 and only needed before serving).

// One-time setup: mark the backing file sparse and set its logical length.
fn setup_backing(path: &str, size: u64) {
    if size > i64::MAX as u64 {
        eprintln!("size {} exceeds i64::MAX", size);
        std::process::exit(1);
    }
    let h = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            0 as HANDLE,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        eprintln!("CreateFileW('{}') setup failed: {}", path, last_err());
        std::process::exit(1);
    }
    let mut ret: u32 = 0;
    unsafe {
        DeviceIoControl(h, FSCTL_SET_SPARSE, ptr::null(), 0, ptr::null_mut(), 0, &mut ret, ptr::null_mut());
        let mut newpos: i64 = 0;
        SetFilePointerEx(h, size as i64, &mut newpos, FILE_BEGIN);
        if SetEndOfFile(h) == 0 {
            eprintln!("SetEndOfFile failed: {}", last_err());
            std::process::exit(1);
        }
        CloseHandle(h);
    }
}

// --- buffer accessors --------------------------------------------------------

#[inline]
unsafe fn r64(base: *mut u8, off: usize) -> u64 {
    ptr::read_unaligned(base.add(off) as *const u64)
}
#[inline]
unsafe fn w64(base: *mut u8, off: usize, v: u64) {
    ptr::write_unaligned(base.add(off) as *mut u64, v)
}

// --- shared config -----------------------------------------------------------

/// Which backend a worker services requests against.
enum BackendSpec {
    /// Sparse backing file; opened per worker (own file pointer).
    Sparse { path: String, write_through: bool },
    /// Shared OWC cache engine (one instance for all workers).
    Engine(Arc<CacheEngine>),
}

struct Ctx {
    device: SendHandle,
    size: u64,
    sector: u64,
    flags: u64,
    buf_total: usize, // total exchange-buffer bytes = window + HEADER_SIZE
    qd: usize,
    spawned_rest: AtomicBool,
    /// IOCP model (see iocp.rs): threads, port concurrency (0 = #CPUs), bounded spinning.
    legacy: bool,
    leader: bool,
    io_priority: i32,
    cpu_policy: iocp::CpuPolicy,
    io_threads: usize,
    iocp_conc: u32,
    spin_us: u64,
    spinners: usize,
    // Set true once a shutdown starts; workers then stop issuing new backend IO.
    stopping: AtomicBool,
    // Read = a worker is inside a backend call; write = shutdown_engine quiescing.
    io_lock: RwLock<()>,
    backend: BackendSpec,
}

// NOTE: for the DevIoDrv path this is effectively a no-op. deviodrv.sys's
// IRP_MJ_CREATE handler (dispatch.cpp) calls DevIoDrvCreateFileTableEntry(FileObject)
// and never reads the SECURITY_DESCRIPTOR we attach here, so a custom SDDL does NOT
// restrict who may open the named instance. Access is governed solely by the DACL of
// the base \Device\DevIoDrv control object (set by the AIM driver) plus name
// collision. The enforceable hardening is therefore an unguessable --name (see
// owc-engine-up.ps1). The flag is kept because the SECURITY_ATTRIBUTES plumbing is
// harmless and may matter for other object types, but it is not a security boundary.
fn make_security_attributes(sddl: &str) -> Option<Box<SECURITY_ATTRIBUTES>> {
    if sddl.is_empty() {
        return None;
    }
    let mut psd: *mut c_void = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), 1, &mut psd, ptr::null_mut())
    };
    if ok == 0 {
        eprintln!("ConvertStringSecurityDescriptor('{}') failed: {}", sddl, last_err());
        std::process::exit(1);
    }
    Some(Box::new(SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: psd,
        bInheritHandle: 0,
    }))
}

// --- request service statistics ---------------------------------------------
// Time a worker spends on a request (exchange completion -> next EXCHANGE_IO) and how many
// requests the workers serve at the same time. Tells driver-side serialization (concurrency ~1
// despite a deep client queue) apart from slow backend work (long service time).

static IO_REQS: AtomicU64 = AtomicU64::new(0);
static IO_SVC_NS: AtomicU64 = AtomicU64::new(0);
static IO_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static IO_ACTIVE_SUM: AtomicU64 = AtomicU64::new(0);
static IO_ACTIVE_PEAK: AtomicUsize = AtomicUsize::new(0);

fn spawn_io_stats_log(every: Duration) {
    std::thread::Builder::new()
        .name("io-stats".into())
        .spawn(move || {
            let (mut r0, mut s0, mut a0, mut i0, mut p0, mut b0, mut pc0, mut pn0, mut pk0) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
            loop {
                std::thread::sleep(every);
                let (r, s, a) = (
                    IO_REQS.load(Ordering::Relaxed),
                    IO_SVC_NS.load(Ordering::Relaxed),
                    IO_ACTIVE_SUM.load(Ordering::Relaxed),
                );
                let peak = IO_ACTIVE_PEAK.swap(0, Ordering::Relaxed);
                let (il, sp, bw) = (
                    iocp::IO_INLINE.load(Ordering::Relaxed),
                    iocp::IO_SPIN_HITS.load(Ordering::Relaxed),
                    iocp::IO_BLOCK_WAKES.load(Ordering::Relaxed),
                );
                let (pc, pn) = (iocp::IO_POSTS.load(Ordering::Relaxed), iocp::IO_POST_NS.load(Ordering::Relaxed));
                let pk = iocp::IO_POST_CYC.load(Ordering::Relaxed);
                let n = r - r0;
                if n > 0 {
                    logln(&format!(
                        "io: {} req/s, service avg {:.1} us, concurrent avg {:.2} peak {}, inline {} spin {} wake {}, post avg {:.1} us {:.0} kcyc",
                        n / every.as_secs().max(1),
                        (s - s0) as f64 / n as f64 / 1000.0,
                        (a - a0) as f64 / n as f64,
                        peak,
                        il - i0,
                        sp - p0,
                        bw - b0,
                        if pc > pc0 { (pn - pn0) as f64 / (pc - pc0) as f64 / 1000.0 } else { 0.0 },
                        if pc > pc0 { (pk - pk0) as f64 / (pc - pc0) as f64 / 1000.0 } else { 0.0 }
                    ));
                }
                (r0, s0, a0, i0, p0, b0, pc0, pn0, pk0) = (r, s, a, il, sp, bw, pc, pn, pk);
                if n > 0 {
                    // cpu:posts/avg us/avg kcyc, only CPUs with >1 % of the posts
                    let mut parts = Vec::new();
                    let total: u64 = iocp::POST_CPU_N.iter().map(|x| x.load(Ordering::Relaxed)).sum();
                    if total == 0 {
                        continue;
                    }
                    for c in 0..iocp::POST_CPUS {
                        let k = iocp::POST_CPU_N[c].swap(0, Ordering::Relaxed);
                        let ns = iocp::POST_CPU_NS[c].swap(0, Ordering::Relaxed);
                        let cy = iocp::POST_CPU_CYC[c].swap(0, Ordering::Relaxed);
                        if k > 0 && k * 100 > total {
                            parts.push(format!("{}:{}/{:.1}/{:.0}", c, k, ns as f64 / k as f64 / 1000.0, cy as f64 / k as f64 / 1000.0));
                        }
                    }
                    logln(&format!(
                        "io-post: migrated {} | {}",
                        iocp::POST_MIGRATED.swap(0, Ordering::Relaxed),
                        parts.join(" ")
                    ));
                }
            }
        })
        .expect("spawn io-stats thread");
}

/// Run the exchange server until CLOSE / detach / shutdown: IOCP model by default,
/// the thread-per-buffer model with --legacy-workers.
pub(crate) fn run_server(ctx: Arc<Ctx>) {
    if ctx.legacy {
        run_worker(ctx, true);
    } else {
        iocp::run_iocp(ctx);
    }
}

// --- one exchange worker (legacy model) --------------------------------------

fn run_worker(ctx: Arc<Ctx>, send_info: bool) {
    let device = ctx.device.0;
    let backend: Box<dyn DiskBackend> = match &ctx.backend {
        BackendSpec::Sparse { path, write_through } => {
            Box::new(SparseBackend::open(path, ctx.size, *write_through))
        }
        BackendSpec::Engine(e) => Box::new(EngineBackend::new(e.clone())),
    };
    let max_transfer = ctx.buf_total - HEADER_SIZE;

    // Page-locked exchange buffer. VirtualAlloc gives page-aligned, zeroed,
    // stable memory; the LOCK_MEMORY IRP builds an MDL over it and stays
    // pending for the whole session, so we must never free it while running.
    let base = unsafe {
        VirtualAlloc(ptr::null(), ctx.buf_total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) as *mut u8
    };
    if base.is_null() {
        eprintln!("VirtualAlloc({}) failed: {}", ctx.buf_total, last_err());
        let _ = shutdown_engine(&ctx); // flush any already-served writes warm
        std::process::exit(1);
    }
    // The driver keys a locked buffer by the 8-byte VALUE of its base address
    // (the "buffer id"), passed as the IOCTL *input* buffer. LOCK_MEMORY and
    // every EXCHANGE_IO must present the same id so the driver matches the
    // exchange to the right locked buffer (irpfwd.cpp GetMatchingMemoryBuffer).
    // So lpInBuffer points at `id_val` (not at the data buffer itself).
    let id_val: usize = base as usize;
    let id_ptr = &id_val as *const usize as *const c_void;

    let lock_evt = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    let req_evt = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if lock_evt == 0 as HANDLE || req_evt == 0 as HANDLE {
        eprintln!("CreateEventW failed: {}", last_err());
        let _ = shutdown_engine(&ctx);
        std::process::exit(1);
    }
    // The OVERLAPPED structs live on the heap and are leaked on purpose: the kernel writes
    // the completion status into them whenever the IRP finishes, which for LOCK_MEMORY can
    // be after this function returned (it completes when the device handle closes). A stack
    // OVERLAPPED would then be written into a dead stack frame.
    let ovs: &'static mut [OVERLAPPED; 2] = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
    let [lock_ov, exch_ov] = ovs;
    let mut exch_pending = false;

    // LOCK_MEMORY: hand the buffer to the driver; the IRP stays pending.
    lock_ov.hEvent = lock_evt;
    let ok = unsafe {
        DeviceIoControl(
            device,
            IOCTL_DEVIODRV_LOCK_MEMORY,
            id_ptr,
            8,
            base as *mut c_void, // the real buffer (METHOD_OUT_DIRECT -> MDL)
            ctx.buf_total as u32,
            ptr::null_mut(),
            &mut *lock_ov,
        )
    };
    let status = if ok != 0 { 0 } else { last_err() };
    if status != ERROR_IO_PENDING {
        eprintln!("LOCK_MEMORY: driver did not retain the lock (status {})", status);
        let _ = shutdown_engine(&ctx);
        std::process::exit(1);
    }

    // First exchange of this worker: the very first worker announces geometry
    // (INFO), additional workers just poll (NULL). Offset 0 is written only
    // once here; inside the loop the driver owns the header and we only write
    // the response struct at HDR_OFFSET.
    if send_info {
        unsafe {
            w64(base, 0, REQ_INFO);
            w64(base, HDR_OFFSET, ctx.size); // file_size
            w64(base, HDR_OFFSET + 8, ctx.sector); // req_alignment
            w64(base, HDR_OFFSET + 16, ctx.flags); // flags
        }
    } else {
        unsafe { w64(base, 0, REQ_NULL) };
    }

    loop {
        unsafe {
            ResetEvent(req_evt);
            *exch_ov = std::mem::zeroed();
            exch_ov.hEvent = req_evt;
        }
        let ok = unsafe {
            DeviceIoControl(
                device,
                IOCTL_DEVIODRV_EXCHANGE_IO,
                id_ptr,
                8,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut *exch_ov,
            )
        };
        let mut err = if ok != 0 { 0 } else { last_err() };
        if err == ERROR_IO_PENDING {
            exch_pending = true;
            let w = unsafe { WaitForSingleObject(req_evt, INFINITE) };
            if w != WAIT_OBJECT_0 {
                logln(&format!("EXIT: wait on req_evt returned {} (err {})", w, last_err()));
                break;
            }
            exch_pending = false;
            let mut transferred: u32 = 0;
            err = if unsafe { GetOverlappedResult(device, &mut *exch_ov, &mut transferred, 0) } != 0 {
                0
            } else {
                last_err()
            };
        }

        if err == ERROR_INSUFFICIENT_BUFFER {
            // Live buffer-grow is not implemented in the prototype: pick a
            // bigger --window instead. Fatal so the limit is obvious.
            logln(&format!(
                "EXIT: EXCHANGE_IO ERROR_INSUFFICIENT_BUFFER, raise --window (current max transfer {} B; hdr {:#x} {:#x} {:#x} {:#x})",
                max_transfer,
                unsafe { r64(base, 0) },
                unsafe { r64(base, 8) },
                unsafe { r64(base, HDR_OFFSET) },
                unsafe { r64(base, HDR_OFFSET + 8) }
            ));
            let _ = shutdown_engine(&ctx);
            std::process::exit(3);
        }
        if err != 0 {
            logln(&format!("EXIT: EXCHANGE_IO failed err={}", err));
            // Detach (aim_ll -D) does NOT deliver REQ_CLOSE; the pending
            // EXCHANGE_IO just fails with err=55 (ERROR_DEV_NOT_EXIST). Treat
            // that as a clean stop: the main worker durably shuts the engine
            // down (stop flushers, drain L1 + journal to the HDD, persist the
            // index, mark the superblock clean) so writes survive on a
            // persistent backing. process::exit skips Drop, so main() returning
            // after this would otherwise never flush.
            if send_info {
                if let BackendSpec::Engine(_) = &ctx.backend {
                    match shutdown_engine(&ctx) {
                        Ok(()) => logln("engine.shutdown() on stop ok"),
                        Err(se) => logln(&format!("engine.shutdown() on stop failed: {}", se)),
                    }
                }
            }
            break;
        }

        // A shutdown (reboot / ctrl handler) started: stop issuing new IO.
        if ctx.stopping.load(Ordering::SeqCst) {
            break;
        }

        // First successful exchange: bring the rest of the worker pool up,
        // mirroring the reference server which only grows buffers on demand.
        if send_info && ctx.qd > 1 && !ctx.spawned_rest.swap(true, Ordering::SeqCst) {
            for _ in 1..ctx.qd {
                let c = ctx.clone();
                std::thread::spawn(move || run_worker(c, false));
            }
            logln(&format!("spawned {} extra exchange workers", ctx.qd - 1));
        }

        if serve_request(&ctx, backend.as_ref(), base, max_transfer, send_info) == Serve::Stop {
            break;
        }
        // Loop: resubmit EXCHANGE_IO. Do NOT touch offset 0 or io_tag@8 - the
        // driver already set the header for the request we just answered.
    }

    // The LOCK_MEMORY IRP (and an exchange IRP when the wait failed) may still be pending and
    // reference `base` and the events. Cancel only our own requests and wait briefly; free the
    // buffer and the events only once the driver let go of them, otherwise leak them (one
    // buffer per worker per session) rather than hand the driver freed memory.
    let mut released = true;
    unsafe {
        let pending: [(*mut OVERLAPPED, HANDLE, bool); 2] =
            [(&mut *lock_ov, lock_evt, true), (&mut *exch_ov, req_evt, exch_pending)];
        for (ov, evt, is_pending) in pending {
            if !is_pending {
                continue;
            }
            CancelIoEx(device, ov);
            if WaitForSingleObject(evt, 2000) != WAIT_OBJECT_0 {
                released = false;
            }
        }
        if released {
            VirtualFree(base as *mut c_void, 0, MEM_RELEASE);
            CloseHandle(lock_evt);
            CloseHandle(req_evt);
        } else {
            logln("worker exit: driver still holds the exchange buffer, leaking it");
        }
    }
    drop(backend); // SparseBackend::drop closes its own file handle
}

/// Outcome of serving one exchange request.
#[derive(PartialEq, Eq)]
enum Serve {
    /// Answer written in place: resubmit EXCHANGE_IO for this buffer.
    Next,
    /// Stop serving (shutdown started, REQ_CLOSE, ...).
    Stop,
}

/// Serve the request the driver placed in `base` and write the response in place.
/// `is_main`: this worker owns the durable engine shutdown on REQ_CLOSE.
fn serve_request(ctx: &Ctx, backend: &dyn DiskBackend, base: *mut u8, max_transfer: usize, is_main: bool) -> Serve {
    let mut svc_start: Option<Instant> = None;
    let code = unsafe { r64(base, HDR_OFFSET) };
    if code == REQ_READ || code == REQ_WRITE {
        svc_start = Some(Instant::now());
        let a = IO_ACTIVE.fetch_add(1, Ordering::Relaxed) + 1;
        IO_ACTIVE_SUM.fetch_add(a as u64, Ordering::Relaxed);
        IO_ACTIVE_PEAK.fetch_max(a, Ordering::Relaxed);
    }
    match code {
        REQ_INFO => unsafe {
            w64(base, HDR_OFFSET, ctx.size);
            w64(base, HDR_OFFSET + 8, ctx.sector);
            w64(base, HDR_OFFSET + 16, ctx.flags);
        },
        REQ_READ => {
            let offset = unsafe { r64(base, HDR_OFFSET + 8) };
            let length = unsafe { r64(base, HDR_OFFSET + 16) } as usize;
            // An oversized read fails like an oversized write instead of returning a
            // silently shortened buffer (the window is fixed, see ERROR_INSUFFICIENT_BUFFER).
            let ok = if length <= max_transfer {
                let dst = unsafe { std::slice::from_raw_parts_mut(base.add(HEADER_SIZE), length) };
                let _io = ctx.io_lock.read().unwrap_or_else(|p| p.into_inner());
                if ctx.stopping.load(Ordering::SeqCst) {
                    return Serve::Stop;
                }
                backend.read(offset, dst)
            } else {
                logln(&format!("READ of {} B exceeds the {} B window - failing it", length, max_transfer));
                false
            };
            unsafe {
                w64(base, HDR_OFFSET, if ok { 0 } else { 1 }); // errorno
                w64(base, HDR_OFFSET + 8, if ok { length as u64 } else { 0 }); // length
            }
        }
        REQ_WRITE => {
            let offset = unsafe { r64(base, HDR_OFFSET + 8) };
            let length = unsafe { r64(base, HDR_OFFSET + 16) } as usize;
            let ok = if length <= max_transfer {
                let src = unsafe { std::slice::from_raw_parts(base.add(HEADER_SIZE), length) };
                let _io = ctx.io_lock.read().unwrap_or_else(|p| p.into_inner());
                if ctx.stopping.load(Ordering::SeqCst) {
                    return Serve::Stop;
                }
                backend.write(offset, src)
            } else {
                false
            };
            unsafe {
                w64(base, HDR_OFFSET, if ok { 0 } else { 1 });
                w64(base, HDR_OFFSET + 8, if ok { length as u64 } else { 0 });
            }
        }
        REQ_UNMAP | REQ_ZERO => {
            // { request_code@HDR, length@HDR+8 }; length = bytes of
            // DEVICE_DATA_SET_RANGE[] in the payload, each {i64 off, u64 len}.
            let bytes = unsafe { r64(base, HDR_OFFSET + 8) } as usize;
            // ZERO must make the ranges read back as zeros. Only the sparse backend does
            // that (FSCTL_SET_ZERO_DATA); the engine's unmap merely drops cached/dirty
            // data, so the old on-disk content would reappear. ZERO is not advertised
            // for the engine; should the driver send it anyway, fail it loudly.
            let zero_unsupported = code == REQ_ZERO && ctx.flags & FLAG_SUPPORTS_ZERO == 0;
            if zero_unsupported {
                logln("REQ_ZERO received but not supported by this backend - failing the request");
            }
            let ok = if zero_unsupported || bytes > max_transfer || bytes % 16 != 0 {
                false
            } else {
                let mut ranges = Vec::with_capacity(bytes / 16);
                for i in 0..(bytes / 16) {
                    let roff = unsafe { r64(base, HEADER_SIZE + i * 16) };
                    let rlen = unsafe { r64(base, HEADER_SIZE + i * 16 + 8) };
                    ranges.push((roff, rlen));
                }
                let _io = ctx.io_lock.read().unwrap_or_else(|p| p.into_inner());
                if ctx.stopping.load(Ordering::SeqCst) {
                    return Serve::Stop;
                }
                backend.unmap(&ranges)
            };
            unsafe { w64(base, HDR_OFFSET, if ok { 0 } else { 1 }) };
        }
        REQ_CLOSE => {
            logln(&format!("REQ_CLOSE received from the driver (main worker: {})", is_main));
            {
                let _io = ctx.io_lock.read().unwrap_or_else(|p| p.into_inner());
                backend.flush();
            }
            if is_main {
                // Main worker: durably shut the engine down (stop flushers,
                // drain L1 + journal to the HDD, persist the index, mark the
                // superblock clean) before exit. process::exit skips Drop, so
                // the engine shutdown must be explicit here. shutdown_engine
                // quiesces worker IO (stopping flag + io_lock write guard) so
                // no backend call overlaps the drain, and is once-guarded.
                let mut code = 0;
                if let BackendSpec::Engine(_) = &ctx.backend {
                    match shutdown_engine(&ctx) {
                        Ok(()) => logln("engine.shutdown() on close ok"),
                        Err(err) => {
                            logln(&format!("engine.shutdown() failed: {}", err));
                            code = 1;
                        }
                    }
                }
                if SERVICE_MODE.load(Ordering::SeqCst) {
                    return Serve::Stop; // the service thread sees the worker gone and reports STOPPED
                }
                std::process::exit(code); // main worker: stop the whole server
            }
            return Serve::Stop;
        }
        other => {
            logln(&format!("unsupported request code {}", other));
            unsafe { w64(base, HDR_OFFSET, ERROR_INVALID_FUNCTION) };
        }
    }
    if let Some(t0) = svc_start {
        IO_SVC_NS.fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
        IO_REQS.fetch_add(1, Ordering::Relaxed);
        IO_ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
    Serve::Next
}

// --- args + main -------------------------------------------------------------

struct Args {
    name: String,
    path: String,
    size: u64,
    window: usize,
    sector: u64,
    qd: usize,
    write_through: bool,
    sddl: String,
    dummy: bool,
    cache: u64,
    ram: u64,
    hdd_file: String,
    cache_file: String,
    raw_serial: String,
    raw_size: u64,
    raw_init: bool,
    engine_opts: EngineOpts,
    /// Set when a cache option could not be parsed (reported with the usage text).
    bad_opt: Option<String>,
    /// `--log <path>` (opened by main, also used by --install-service for the dir ACL).
    log_path: Option<String>,
    /// `--service`: run under the SCM (attach/detach via aim_ll, see service.rs).
    service: bool,
    /// `--aim-ll <path>` for the service mode (default: aim_ll.exe next to this exe).
    aim_ll: String,
    legacy: bool,
    leader: bool,
    io_priority: i32,
    cpu_policy: iocp::CpuPolicy,
    io_threads: usize,
    iocp_conc: u32,
    spin_us: u64,
    spinners: usize,
}

fn parse_size(s: &str) -> u64 {
    let s = s.trim();
    if s.is_empty() {
        return 0;
    }
    let (num, mul) = match s.chars().last().unwrap() {
        'K' | 'k' => (&s[..s.len() - 1], 1024u64),
        'M' | 'm' => (&s[..s.len() - 1], 1024 * 1024),
        'G' | 'g' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        'T' | 't' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    // checked_mul so a huge suffixed size (e.g. 16777216T) cannot wrap silently;
    // on overflow return 0, which parse_args rejects via the `size == 0` check.
    num.trim().parse::<u64>().unwrap_or(0).checked_mul(mul).unwrap_or(0)
}

/// Collect every invalid option (not just the last one) for the usage message.
fn bad(acc: &mut Option<String>, msg: String) {
    match acc {
        Some(s) => {
            s.push_str("; ");
            s.push_str(&msg);
        }
        None => *acc = Some(msg),
    }
}

fn parse_args(argv: &[String]) -> Args {
    let mut a = Args {
        name: "owcdev".into(),
        path: String::new(),
        size: 0,
        // Data window = max transfer per IO. 2 MiB was too small: NTFS log replay after an
        // unclean dismount issues reads > 2 MiB and the prototype cannot grow the buffer live.
        window: 32 * 1024 * 1024,
        sector: 512,
        qd: 4,
        write_through: false,
        sddl: String::new(),
        dummy: false,
        cache: 0,
        ram: 0,
        hdd_file: String::new(),
        cache_file: String::new(),
        raw_serial: String::new(),
        raw_size: 0,
        raw_init: false,
        engine_opts: EngineOpts::default(),
        bad_opt: None,
        log_path: None,
        service: false,
        aim_ll: std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("aim_ll.exe").to_string_lossy().into_owned()))
            .unwrap_or_else(|| "aim_ll.exe".into()),
        legacy: false,
        leader: true,
        io_priority: 0,
        cpu_policy: iocp::CpuPolicy::Auto,
        io_threads: 0,
        iocp_conc: 0,
        spin_us: 50,
        spinners: 1,
    };
    let mut name_set = false;
    let mut i = 1;
    while i < argv.len() {
        let k = argv[i].clone();
        let mut next = || {
            i += 1;
            argv.get(i).cloned().unwrap_or_default()
        };
        match k.as_str() {
            "--name" => {
                a.name = next();
                name_set = true;
            }
            "--log" => a.log_path = Some(next()),
            "--service" => a.service = true,
            "--aim-ll" => a.aim_ll = next(),
            // read the instance name from a file so it is not exposed on the long-running
            // server command line (see owc-engine-up.ps1); trimmed. The file lives in the
            // hardened working dir (SYSTEM+Admins only).
            "--name-file" => {
                let f = next();
                a.name = std::fs::read_to_string(&f).unwrap_or_default().trim().to_string();
                name_set = true;
            }
            "--file" => a.path = next(),
            "--size" => a.size = parse_size(&next()),
            "--window" => a.window = parse_size(&next()) as usize,
            "--sector" => {
                let v = next();
                match v.trim().parse() {
                    Ok(n) => a.sector = n,
                    Err(_) => bad(&mut a.bad_opt, format!("--sector '{}' (512|4096)", v)),
                }
            }
            "--qd" => {
                let v = next();
                match v.trim().parse() {
                    Ok(n) => a.qd = n,
                    Err(_) => bad(&mut a.bad_opt, format!("--qd '{}' (1..256)", v)),
                }
            }
            "--legacy-workers" => a.legacy = true,
            "--no-leader" => a.leader = false,
            "--cpu" => {
                let v = next();
                match v.trim() {
                    "any" => a.cpu_policy = iocp::CpuPolicy::Any,
                    "auto" => a.cpu_policy = iocp::CpuPolicy::Auto,
                    "pcores" => a.cpu_policy = iocp::CpuPolicy::PCores,
                    _ => bad(&mut a.bad_opt, format!("--cpu '{}' (any|auto|pcores)", v)),
                }
            }
            "--io-priority" => {
                let v = next();
                match v.trim().parse::<i32>() {
                    Ok(n) if (-2..=2).contains(&n) || n == 15 => a.io_priority = n,
                    _ => bad(&mut a.bad_opt, format!("--io-priority '{}' (-2..2 or 15, thread priority of the io threads)", v)),
                }
            }
            "--io-threads" => {
                let v = next();
                match v.trim().parse::<usize>() {
                    Ok(n) if (1..=256).contains(&n) => a.io_threads = n,
                    _ => bad(&mut a.bad_opt, format!("--io-threads '{}' (1..256)", v)),
                }
            }
            "--iocp-conc" => {
                let v = next();
                match v.trim().parse::<u32>() {
                    Ok(n) if n <= 256 => a.iocp_conc = n,
                    _ => bad(&mut a.bad_opt, format!("--iocp-conc '{}' (0..256, 0 = #CPUs)", v)),
                }
            }
            "--spin-us" => {
                let v = next();
                match v.trim().parse::<u64>() {
                    Ok(n) if n <= 10_000 => a.spin_us = n,
                    _ => bad(&mut a.bad_opt, format!("--spin-us '{}' (0..10000, 0 = off)", v)),
                }
            }
            "--spinners" => {
                let v = next();
                match v.trim().parse::<usize>() {
                    Ok(n) if n <= 256 => a.spinners = n,
                    _ => bad(&mut a.bad_opt, format!("--spinners '{}' (0..256)", v)),
                }
            }
            "--wt" => a.write_through = true,
            "--dummy" => a.dummy = true,
            "--cache" => a.cache = parse_size(&next()),
            "--ram" => a.ram = parse_size(&next()),
            "--hdd-file" => a.hdd_file = next(),
            "--cache-file" => a.cache_file = next(),
            "--sddl" => a.sddl = next(),
            "--raw-disk-serial" => a.raw_serial = next(),
            "--raw-disk-size" => a.raw_size = parse_size(&next()),
            "--raw-disk-init" => a.raw_init = true,
            "--cache-mode" => match next().to_ascii_lowercase().as_str() {
                "wt" | "write-through" => a.engine_opts.cache_mode = CacheMode::WriteThrough,
                "wb" | "write-back" => a.engine_opts.cache_mode = CacheMode::WriteBack,
                v => bad(&mut a.bad_opt, format!("--cache-mode '{}' (wt|wb)", v)),
            },
            "--profile" => match next().to_ascii_lowercase().as_str() {
                "balanced" => a.engine_opts.profile = WorkloadProfile::Balanced,
                "gaming" => a.engine_opts.profile = WorkloadProfile::GamingAndApps,
                "media" => a.engine_opts.profile = WorkloadProfile::MediaAndVideo,
                v => bad(&mut a.bad_opt, format!("--profile '{}' (balanced|gaming|media)", v)),
            },
            "--defer-write-secs" => {
                let v = next();
                match v.trim().parse::<u32>() {
                    Ok(n) if n <= MAX_DEFER_WRITE_SECS => a.engine_opts.defer_write_secs = Some(n),
                    _ => bad(&mut a.bad_opt, format!("--defer-write-secs '{}' (0..={})", v, MAX_DEFER_WRITE_SECS)),
                }
            }
            "--max-dirty" => {
                let v = next();
                match parse_size(&v) {
                    0 => bad(&mut a.bad_opt, format!("--max-dirty '{}' (bytes|..K/M/G, > 0)", v)),
                    n => a.engine_opts.max_dirty_bytes = Some(n),
                }
            }
            "--max-drain-secs" => {
                let v = next();
                match v.trim().parse::<u32>() {
                    Ok(n) if n <= 3600 => a.engine_opts.max_dirty_drain_secs = Some(n),
                    _ => bad(&mut a.bad_opt, format!("--max-drain-secs '{}' (0..=3600, 0 = off)", v)),
                }
            }
            "--ram-defer-write" => a.engine_opts.ram_defer_write = true,
            "--ram-write-pct" => {
                let v = next();
                match v.trim().parse::<u8>() {
                    Ok(n) if (5..=95).contains(&n) => a.engine_opts.ram_write_pct = Some(n),
                    _ => bad(&mut a.bad_opt, format!("--ram-write-pct '{}' (5..=95)", v)),
                }
            }
            "--ram-defer-latency" => {
                let v = next();
                match v.trim().parse::<u32>() {
                    Ok(n) if (1..=3600).contains(&n) => a.engine_opts.ram_defer_latency_secs = Some(n),
                    _ => bad(&mut a.bad_opt, format!("--ram-defer-latency '{}' (1..=3600 s)", v)),
                }
            }
            "--ram-flush-mode" => match next().to_ascii_lowercase().as_str() {
                "native" => a.engine_opts.ram_flush_mode = RamFlushMode::Native,
                "intelligent" => a.engine_opts.ram_flush_mode = RamFlushMode::Intelligent,
                "idle" => a.engine_opts.ram_flush_mode = RamFlushMode::IdleFlush,
                "buffer" => a.engine_opts.ram_flush_mode = RamFlushMode::Buffer,
                "average" => a.engine_opts.ram_flush_mode = RamFlushMode::Average,
                v => bad(&mut a.bad_opt, format!("--ram-flush-mode '{}' (native|intelligent|idle|buffer|average)", v)),
            },
            // Unknown options (typos, --key=value spellings) must not silently fall back to
            // defaults, e.g. write-through instead of the intended write-back setup.
            other => bad(&mut a.bad_opt, format!("unknown option '{}'", other)),
        }
        i += 1;
    }
    if a.service {
        // Unguessable DevIoDrv instance name per service start (the name is the only access
        // barrier for the instance, see make_security_attributes) and never on a command line.
        // A --name/--name-file in the service binPath is ignored for that reason.
        if name_set {
            eprintln!("note: --name/--name-file ignored in service mode (random instance name)");
        }
        a.name = format!("owc-{:032x}", rand::random::<u128>());
    }
    let raw = !a.raw_serial.is_empty() || a.raw_size != 0 || a.raw_init;
    let raw_bad = raw && (a.raw_serial.trim().is_empty() || a.raw_size == 0 || a.dummy || !a.hdd_file.is_empty());
    if raw && !raw_bad {
        a.size = a.raw_size; // exposed size comes from the disk; keep the size check happy
    }
    if let Some(b) = &a.bad_opt {
        eprintln!("invalid option: {}", b);
    }
    if a.bad_opt.is_some() || raw_bad || a.size == 0 || (a.dummy && a.path.is_empty()) || a.name.is_empty() {
        eprintln!("usage: proto-aim-devio --name <obj> --size <bytes|..K/M/G/T> [--sector 512|4096] [--window 32M] [--qd 4] [--sddl <sddl>]");
        eprintln!("  engine backend (default): caches a virtual HDD through the OWC CacheEngine");
        eprintln!("    [--cache <bytes>] SSD cache size (default 64M)  [--ram <bytes>] L1 RAM cache (default 0)");
        eprintln!("    [--hdd-file <path>] persistent HDD image (survives stop/start + reboot; default ephemeral temp file)");
        eprintln!("    [--cache-file <path>] persistent SSD cache (keeps the cache WARM across restart; default ephemeral temp file)");
        eprintln!("    [--cache-mode wt|wb] write-through (default) or write-back (SSD journal, flushed later)");
        eprintln!("    [--profile balanced|gaming|media] engine policy preset (default balanced)");
        eprintln!("    [--defer-write-secs 0..300] [--max-dirty <bytes, min 16M>] override the profile's write-back delay / dirty limit");
        eprintln!("    [--max-drain-secs 0..3600] limit dirty data by estimated HDD drain time (default 90, 0 = off)");
        eprintln!("    [--ram-defer-write] acknowledge writes from the RAM L1 and flush them later (needs --ram;");
        eprintln!("        RISK: acknowledged data still in RAM is lost on a crash or power loss)");
        eprintln!("    [--ram-write-pct 5..95] share of the L1 for deferred writes (default 25)");
        eprintln!("    [--ram-defer-latency 1..3600] target age of deferred writes in s (default 10)");
        eprintln!("    [--ram-flush-mode native|intelligent|idle|buffer|average] when deferred writes are flushed");
        eprintln!("    [--raw-disk-serial <serial> --raw-disk-size <exact raw bytes> [--raw-disk-init]]");
        eprintln!("        cache a REAL physical disk (selected by serial + exact size, taken offline, opened");
        eprintln!("        exclusively; last 16 MiB reserved). --raw-disk-init is required once to take over a");
        eprintln!("        disk without an OWC marker and DESTROYS its partition table. Excludes --hdd-file/--size.");
        eprintln!("  dummy backend: --dummy --file <backing> [--wt]   (sparse file, transport test only)");
        eprintln!("  io model: [--io-threads N (default min(qd, #CPUs))] [--iocp-conc K (0 = #CPUs)]");
        eprintln!("    [--spin-us U (default 50, 0 = off)] [--spinners S (default 1)] [--no-leader] [--io-priority -2..2|15] [--cpu any|auto|pcores (default auto)] [--legacy-workers]");
        eprintln!("  [--log <path>] append a log;  service: --install-service <server args incl. --log, --aim-ll <path>>");
        eprintln!("    | --uninstall-service   (--service is what the SCM runs; it attaches/detaches via aim_ll)");
        std::process::exit(2);
    }
    if !a.dummy && a.cache == 0 {
        a.cache = 64 * 1024 * 1024;
    }
    if a.qd == 0 {
        a.qd = 1;
    }
    if a.qd > 256 {
        a.qd = 256; // cap: each worker page-locks a buf_total buffer + a thread
    }
    if a.io_threads == 0 {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        a.io_threads = a.qd.min(cpus).max(1);
    }
    a
}

fn main() {
    std::panic::set_hook(Box::new(|pi| logln(&format!("PANIC: {}", pi))));
    let argv: Vec<String> = std::env::args().collect();
    match argv.get(1).map(String::as_str) {
        Some("--uninstall-service") => std::process::exit(service::uninstall()),
        Some("--install-service") => {
            // Validate the server args exactly like the service will parse them.
            let mut sub = vec![argv[0].clone()];
            sub.extend_from_slice(&argv[2..]);
            if sub.iter().any(|a| a == "--service" || a == "--install-service" || a == "--uninstall-service") {
                eprintln!("install: pass only server args after --install-service");
                std::process::exit(2);
            }
            let args = parse_args(&sub);
            std::process::exit(service::install(&argv[2..], &args));
        }
        _ => {}
    }
    let args = parse_args(&argv);
    if let Some(p) = &args.log_path {
        if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            *LOG.lock().unwrap() = Some(f);
        }
    }
    if args.service {
        service::run_service(args);
    }
    let (ctx, device) = setup(&args);

    // Slot/worker 0 announces geometry (INFO) and, after its first exchange,
    // the rest of the pool comes up. Runs until CLOSE / detach.
    run_server(ctx);

    unsafe { CloseHandle(device) };
}

/// Claim the HDD, build the engine and open the DevIoDrv instance (fatal errors exit the
/// process). Returns the shared context and the device handle; the caller runs worker 0.
fn setup(args: &Args) -> (Arc<Ctx>, HANDLE) {
    if args.window == 0 || args.window as u64 > (u32::MAX as u64 - HEADER_SIZE as u64) {
        eprintln!("invalid window {}", args.window);
        std::process::exit(2);
    }
    let buf_total = HEADER_SIZE
        .checked_add(args.window)
        .expect("buffer size overflow");

    // A 0 or >u32 sector would truncate to invalid geometry when cast to u32 for
    // the engine / written into the INFO header.
    if args.sector == 0 || args.sector > u32::MAX as u64 {
        eprintln!("invalid sector {}", args.sector);
        std::process::exit(2);
    }

    let (backend_spec, disk_size, disk_sector) = if args.dummy {
        setup_backing(&args.path, args.size);
        (
            BackendSpec::Sparse { path: args.path.clone(), write_through: args.write_through },
            args.size,
            args.sector,
        )
    } else {
        let hdd_file = if args.hdd_file.is_empty() { None } else { Some(args.hdd_file.as_str()) };
        let cache_file = if args.cache_file.is_empty() { None } else { Some(args.cache_file.as_str()) };
        let hdd_src = if !args.raw_serial.is_empty() {
            HddSource::Raw(rawdisk::RawSpec { serial: &args.raw_serial, size: args.raw_size, init: args.raw_init })
        } else if let Some(p) = hdd_file {
            HddSource::File(p)
        } else {
            HddSource::Ephemeral
        };
        let hdd_desc = if !args.raw_serial.is_empty() {
            format!("raw disk serial '{}'", args.raw_serial)
        } else {
            hdd_file.unwrap_or("<ephemeral temp file>").to_string()
        };
        let engine = build_engine(args.size, args.sector as u32, args.cache, args.ram, hdd_src, cache_file, &args.engine_opts);
        let size = engine.hdd_capacity();
        let sector = engine.sector_size() as u64;
        // The reload reason tells us whether the persistent cache came back warm
        // (`Reloaded`) or started cold (`FreshLayout`/`ExternalStateMismatch`/...).
        let t = engine.telemetry();
        eprintln!(
            "engine backend: hdd_capacity={} B sector={} cache={} B ram={} B hdd={} cache_file={} reload={:?} cache_used={} B",
            size, sector, args.cache, args.ram,
            hdd_desc,
            cache_file.unwrap_or("<ephemeral temp file>"),
            engine.index_reload_reason(), t.cache_used_bytes
        );
        let msg = format!(
            "engine backend: hdd={} cache_file={} reload={:?} | {}",
            hdd_desc, cache_file.unwrap_or("<ephemeral>"), engine.index_reload_reason(), telemetry_line(&engine)
        );
        logln(&msg);
        let (_, p) = engine.policy();
        logln(&format!(
            "engine policy: defer_write_secs={} max_dirty={} B max_drain_secs={} seq_bypass={} readahead={} ram_defer_write={}",
            p.defer_write_secs, p.max_dirty_bytes, p.max_dirty_drain_secs, p.sequential_bypass, p.readahead_blocks,
            if args.engine_opts.ram_defer_write && args.ram > 0 {
                format!(
                    "on write_pct={:?} latency_s={:?} flush_mode={:?}",
                    args.engine_opts.ram_write_pct, args.engine_opts.ram_defer_latency_secs, args.engine_opts.ram_flush_mode
                )
            } else {
                "off".to_string()
            }
        ));
        spawn_telemetry_log(engine.clone(), Duration::from_secs(10));
        spawn_io_stats_log(Duration::from_secs(10));
        (BackendSpec::Engine(engine), size, sector)
    };

    // Open the named DevIoDrv instance. CREATE_NEW -> the driver creates the
    // server end of the channel; phdskmnt later opens the same name as client.
    let devpath = format!("\\\\?\\DevIoDrv\\{}", args.name);
    let sa = make_security_attributes(&args.sddl);
    let psa: *const SECURITY_ATTRIBUTES = match &sa {
        Some(b) => b.as_ref() as *const SECURITY_ATTRIBUTES,
        None => ptr::null(),
    };
    let device = unsafe {
        CreateFileW(
            wide(&devpath).as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            psa,
            CREATE_NEW,
            FILE_FLAG_OVERLAPPED,
            0 as HANDLE,
        )
    };
    if device == INVALID_HANDLE_VALUE {
        let e = last_err();
        eprintln!("CreateFileW('{}') failed: {} (is deviodrv.sys loaded? name already in use?)", devpath, e);
        if e == ERROR_ALREADY_EXISTS {
            eprintln!("  the DevIoDrv instance already exists - pick another --name");
        }
        // The engine already wrote its fresh layout; shut it down cleanly so the
        // superblock is marked clean (no worker exists yet, call it directly).
        if let BackendSpec::Engine(eng) = &backend_spec {
            match eng.shutdown() {
                Ok(()) => {
                    if let Err(e) = raw_mark_clean() {
                        logln(&format!("marking the raw disk clean on device-open failure failed: {}", e));
                    }
                }
                Err(se) => logln(&format!("engine.shutdown() on device-open failure: {}", se)),
            }
        }
        std::process::exit(1);
    }

    // ZERO only where the backend really zeroes (see the REQ_ZERO dispatch).
    let flags = match &backend_spec {
        BackendSpec::Sparse { .. } => FLAG_SUPPORTS_UNMAP | FLAG_SUPPORTS_ZERO,
        BackendSpec::Engine(_) => FLAG_SUPPORTS_UNMAP,
    };
    eprintln!(
        "proto-aim-devio ready: dev='{}' size={} B sector={} window={} B qd={}",
        devpath, disk_size, disk_sector, args.window, args.qd
    );
    logln(&format!(
        "io model: {}",
        if args.legacy {
            format!("legacy workers x{}", args.qd)
        } else {
            format!(
                "iocp slots {} threads {}{} prio {} cpu {:?} conc {} spin {} us x{}",
                args.qd,
                args.io_threads,
                if args.leader { " leader/follower" } else { "" },
                args.io_priority,
                args.cpu_policy,
                args.iocp_conc,
                args.spin_us,
                args.spinners
            )
        }
    ));
    eprintln!("  (attach the virtual disk with aim_ll against DevIoDrv object '{}')", args.name);

    let ctx = Arc::new(Ctx {
        device: SendHandle(device),
        size: disk_size,
        sector: disk_sector,
        flags,
        buf_total,
        qd: args.qd,
        spawned_rest: AtomicBool::new(false),
        legacy: args.legacy,
        leader: args.leader,
        io_priority: args.io_priority,
        cpu_policy: args.cpu_policy,
        io_threads: args.io_threads,
        iocp_conc: args.iocp_conc,
        spin_us: args.spin_us,
        spinners: args.spinners,
        stopping: AtomicBool::new(false),
        io_lock: RwLock::new(()),
        backend: backend_spec,
    });

    // Register the shutdown hook now that the device is open and ctx exists, so a
    // system shutdown/reboot (CTRL_SHUTDOWN/LOGOFF/CLOSE) or Ctrl+C/Break flushes
    // the engine warm. shutdown_engine quiesces worker IO and is once-guarded.
    // Not in service mode: a service receives CTRL_LOGOFF_EVENT whenever ANY user logs off,
    // which would stop the engine under a live disk. The SCM path (STOP/PRESHUTDOWN) owns the
    // shutdown there.
    if let (BackendSpec::Engine(_), false) = (&ctx.backend, args.service) {
        *SHUTDOWN_CTX.lock().unwrap_or_else(|p| p.into_inner()) = Some(ctx.clone());
        if unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), TRUE) } == 0 {
            eprintln!("SetConsoleCtrlHandler failed: {}", last_err());
        }
    }

    (ctx, device)
}

//! Windows Service Control Manager (SCM) integration with PRESHUTDOWN, checkpoint heartbeats,
//! and deadlock-free POWEREVENT support.

use openwincache_engine::CacheEngine;
use parking_lot::Mutex;
use std::ffi::c_void;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_POWEREVENT, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
    SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

const PBT_APMSUSPEND: u32 = 0x0004;
const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;

static SCM_CTX: Mutex<Option<ScmState>> = Mutex::new(None);
static CHECKPOINT: AtomicU32 = AtomicU32::new(1);
static OS_SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);
/// Set once `SERVICE_RUNNING` was reported; later start-pending bumps must not regress the status.
static RUNNING_REPORTED: AtomicBool = AtomicBool::new(false);
/// Last state handed to `SetServiceStatus`. Held across the call so concurrent reporters (start
/// bumps, the stop heartbeat, service_main) are serialized and the state never moves backwards.
static LAST_STATE: Mutex<u32> = Mutex::new(0);

/// Order of the lifecycle states; a report with a lower rank than the last one is dropped.
fn state_rank(state: u32) -> u8 {
    match state {
        s if s == SERVICE_START_PENDING.0 => 1,
        s if s == SERVICE_RUNNING.0 => 2,
        s if s == SERVICE_STOP_PENDING.0 => 3,
        s if s == SERVICE_STOPPED.0 => 4,
        _ => 0,
    }
}

/// Returns `true` if the SCM stop was triggered by `SERVICE_CONTROL_PRESHUTDOWN` (OS reboot/shutdown)
/// rather than a manual `SERVICE_CONTROL_STOP`.
pub fn is_os_shutdown() -> bool {
    OS_SHUTDOWN_FLAG.load(Ordering::SeqCst)
}

struct ScmState {
    status_handle: isize,
    stop_flag: Arc<AtomicBool>,
    heartbeat_stop: Arc<AtomicBool>,
    engine: Option<Arc<CacheEngine>>,
    runner: Option<Box<dyn FnOnce(Arc<AtomicBool>) -> io::Result<()> + Send>>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_status(handle: isize, state: u32, accept: u32, exit_code: u32, checkpoint: u32, wait_hint_ms: u32) {
    if handle == 0 {
        return;
    }
    let mut last = LAST_STATE.lock();
    if state_rank(state) < state_rank(*last) {
        // e.g. a START_PENDING bump racing notify_running, or a late stop heartbeat after
        // SERVICE_STOPPED: reporting it would hide STOP/PRESHUTDOWN from the SCM. Same-rank
        // reports (checkpoint bumps, a final STOPPED with its exit code) still go through.
        return;
    }
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE(state),
        dwControlsAccepted: accept,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint_ms,
    };
    // Only a report the SCM accepted raises the floor; a failed one must not block a retry.
    match unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(handle as *mut c_void), &st) } {
        Ok(()) => *last = state,
        Err(e) => tracing::warn!(state, error = %e, "SetServiceStatus failed"),
    }
}

fn spawn_stop_heartbeat(handle: isize, done: Arc<AtomicBool>) {
    let _ = std::thread::Builder::new().name("owc-scm-heartbeat".into()).spawn(move || {
        while !done.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(2));
            if done.load(Ordering::SeqCst) {
                break;
            }
            let cp = CHECKPOINT.fetch_add(1, Ordering::Relaxed);
            set_status(handle, SERVICE_STOP_PENDING.0, 0, 0, cp, 30_000);
        }
    });
}

unsafe extern "system" fn ctrl_handler(
    control: u32,
    event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN => {
            if control == SERVICE_CONTROL_PRESHUTDOWN {
                OS_SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
            }
            let info = {
                let guard = SCM_CTX.lock();
                guard.as_ref().map(|st| {
                    let already = st.stop_flag.swap(true, Ordering::SeqCst);
                    (st.status_handle, st.heartbeat_stop.clone(), already)
                })
            };
            if let Some((h, hb_done, already_stopping)) = info {
                let cp = CHECKPOINT.fetch_add(1, Ordering::Relaxed);
                set_status(h, SERVICE_STOP_PENDING.0, 0, 0, cp, 30_000);
                if !already_stopping {
                    spawn_stop_heartbeat(h, hb_done);
                }
            }
            0
        }
        SERVICE_CONTROL_POWEREVENT => {
            // Clone engine Arc and release SCM_CTX BEFORE flushing so we never deadlock STOP/PRESHUTDOWN.
            let eng = {
                let guard = SCM_CTX.lock();
                guard.as_ref().and_then(|st| st.engine.clone())
            };
            if let Some(eng) = eng {
                if event_type == PBT_APMSUSPEND {
                    eng.pause_flusher(true);
                    if let Err(e) = eng.flush_all_dirty() {
                        tracing::error!(error = %e, "failed to flush dirty writes on PBT_APMSUSPEND");
                    }
                } else if event_type == PBT_APMRESUMEAUTOMATIC {
                    eng.pause_flusher(false);
                }
            }
            0
        }
        _ => 0,
    }
}

/// Reports `SERVICE_RUNNING` once initialization (config load + IPC pipe bind) is complete.
pub fn notify_running() {
    let h = {
        let guard = SCM_CTX.lock();
        guard.as_ref().map_or(0, |st| st.status_handle)
    };
    if h != 0 {
        RUNNING_REPORTED.store(true, Ordering::SeqCst);
        set_status(
            h,
            SERVICE_RUNNING.0,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_POWEREVENT,
            0,
            0,
            0,
        );
    }
}

/// Bumps the `SERVICE_START_PENDING` checkpoint during longer startup operations (e.g. MSiSCSI login).
///
/// No-op once the service reported `SERVICE_RUNNING`: a cache started later (setup wizard, boot
/// retry) must never flip the status back to START_PENDING, which would stop the SCM from
/// delivering STOP and PRESHUTDOWN (the HDD would then never be flushed cleanly at shutdown).
pub fn bump_start_pending() {
    if RUNNING_REPORTED.load(Ordering::SeqCst) {
        return;
    }
    let h = {
        let guard = SCM_CTX.lock();
        guard.as_ref().map_or(0, |st| st.status_handle)
    };
    if h != 0 {
        let cp = CHECKPOINT.fetch_add(1, Ordering::Relaxed);
        set_status(h, SERVICE_START_PENDING.0, 0, 0, cp, 20_000);
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let name = wide("OpenWinCache");
    let Ok(h) = RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(ctrl_handler), None) else {
        return;
    };
    let raw_h = h.0 as isize;
    CHECKPOINT.store(1, Ordering::SeqCst);
    set_status(raw_h, SERVICE_START_PENDING.0, 0, 0, 1, 20_000);

    let (stop_flag, hb_stop, runner) = {
        let mut g = SCM_CTX.lock();
        let st = g.as_mut().unwrap();
        st.status_handle = raw_h;
        (st.stop_flag.clone(), st.heartbeat_stop.clone(), st.runner.take())
    };

    let code = match runner {
        Some(f) => match f(stop_flag) {
            Ok(()) => 0,
            Err(e) => {
                tracing::error!(error = %e, "OpenWinCache service exited with error");
                1
            }
        },
        None => 0,
    };
    hb_stop.store(true, Ordering::SeqCst);
    set_status(raw_h, SERVICE_STOPPED.0, 0, code, 0, 0);
}

pub fn register_engine_for_power(engine: Option<Arc<CacheEngine>>) {
    if let Some(st) = SCM_CTX.lock().as_mut() {
        st.engine = engine;
    }
}

pub fn run_as_service(
    runner: impl FnOnce(Arc<AtomicBool>) -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    OS_SHUTDOWN_FLAG.store(false, Ordering::SeqCst);
    RUNNING_REPORTED.store(false, Ordering::SeqCst);
    *SCM_CTX.lock() = Some(ScmState {
        status_handle: 0,
        stop_flag: Arc::new(AtomicBool::new(false)),
        heartbeat_stop: Arc::new(AtomicBool::new(false)),
        engine: None,
        runner: Some(Box::new(runner)),
    });
    let mut name = wide("OpenWinCache");
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: windows::core::PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
        .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))
}

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! `openwincache-ui`: Windows 11 Fluent 2 desktop wizard & dashboard.
//! Connects over Named Pipe while open; exiting closes the window, frees all GPU resources,
//! and cleanly terminates any UI-launched virtual sandbox child process.
//!
//! In production (the default) the UI is single-instance, makes sure the `openwincache-tray`
//! icon is running, and automatically starts the `OpenWinCache` Windows Service if it is stopped
//! (e.g. after "Exit" from the tray or after it was ended from Task Manager). `--sandbox` is a
//! developer-only mode that launches/attaches to a virtual sandbox service instead.

mod elevation;
mod errors;
mod folder_picker;
mod i18n;
mod prefs;
mod updater;

use clap::Parser;
use errors::FolderTarget;
use i18n::{t, tf};
use openwincache_protocol::{
    instance, pipe, svcctl, CacheBackendKind, CacheMode, CacheRule, CacheRuleKind, DiskInfo, EnginePolicy,
    IpcRequest, IpcResponse, PartitionInfo, PrewarmPhase, PrewarmStatus, ServiceMode, SetupConfig,
    SetupState, TelemetrySnapshot, VolumeInfo, WorkloadProfile, DEFAULT_ISCSI_PORT,
    DEFAULT_PIPE_NAME, SANDBOX_PIPE_NAME,
};
use parking_lot::Mutex;
use slint::{ModelRc, SharedString, VecModel};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant};

slint::include_modules!();

const GB_BYTES: u64 = 1024 * 1024 * 1024;
const RESERVE_GB: i32 = 5;

#[derive(Parser)]
#[command(name = "openwincache-ui", about = "OpenWinCache desktop UI")]
struct Args {
    #[arg(long)]
    sandbox: bool,
    #[arg(long)]
    pipe: Option<String>,
    #[arg(long)]
    software_renderer: bool,
    #[arg(long, hide = true)]
    dump_snapshot: Option<PathBuf>,
    #[arg(long, hide = true)]
    snapshot_step: Option<i32>,
    #[arg(long, hide = true)]
    snapshot_nav: Option<i32>,
    #[arg(long, hide = true)]
    snapshot_height: Option<u32>,
    #[arg(long, hide = true)]
    no_auto_elevate: bool,
    /// Don't launch the notification-area icon (used by dev tooling).
    #[arg(long, hide = true)]
    no_tray: bool,
    /// Open the "What's new" release notes popup on startup (dev/testing).
    #[arg(long, hide = true)]
    show_release_notes: bool,
    /// Populate a simulated update on the Updates page & banner (dev/testing).
    #[arg(long, hide = true)]
    simulate_update: bool,
}

enum UiCmd {
    Ipc(IpcRequest),
    LaunchSandbox,
}

/// Lightweight wake-up signal so background polling threads react immediately to user actions
/// without busy-looping or blocking one another.
struct Nudge {
    flag: StdMutex<bool>,
    cv: Condvar,
}

impl Nudge {
    fn new() -> Self {
        Nudge { flag: StdMutex::new(false), cv: Condvar::new() }
    }
    fn notify(&self) {
        if let Ok(mut f) = self.flag.lock() {
            *f = true;
            self.cv.notify_all();
        }
    }
    fn wait_timeout(&self, dur: Duration) {
        if let Ok(mut f) = self.flag.lock() {
            if !*f {
                let (guard, _) = self.cv.wait_timeout(f, dur).unwrap_or_else(|e| e.into_inner());
                f = guard;
            }
            *f = false;
        }
    }
}

enum PollMsg {
    Connected {
        setup: SetupState,
        telemetry: Option<TelemetrySnapshot>,
        policy: Option<(WorkloadProfile, EnginePolicy)>,
        rules: Vec<CacheRule>,
    },
    StorageSnapshot {
        disks: Option<Vec<DiskInfo>>,
        volumes: Option<Vec<VolumeInfo>>,
        partitions: Option<Vec<PartitionInfo>>,
    },
    Disconnected {
        is_error: bool,
        message: String,
    },
    ActionResult {
        is_setup: bool,
        is_policy: bool,
        silent_on_ok: bool,
        ok: bool,
        message: String,
    },
    SandboxLaunchDone {
        ok: bool,
        message: String,
    },
    /// The service is stopped and this (unelevated) user may not start it: relaunch elevated.
    NeedsElevation {
        message: String,
    },
}

fn set_status(a: &AppWindow, severity: &str, message: impl Into<String>) {
    let msg: SharedString = message.into().into();
    if a.get_status_visible()
        && a.get_status_severity().as_str() == severity
        && a.get_status_message() == msg
    {
        return;
    }
    a.set_status_severity(severity.into());
    a.set_status_message(msg);
    a.set_status_visible(true);
}

fn clear_status(a: &AppWindow) {
    a.set_status_visible(false);
    a.set_status_message("".into());
}

struct ManagedSandboxChild {
    child: Option<Child>,
    pipe_name: String,
}

impl ManagedSandboxChild {
    fn shutdown(&mut self) {
        if let Some(mut ch) = self.child.take() {
            let _ = pipe::request(&self.pipe_name, &IpcRequest::Shutdown, Duration::from_secs(2));
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = ch.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }
}

impl Drop for ManagedSandboxChild {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn fmt_mib(bytes: u64) -> String {
    if bytes >= GB_BYTES {
        format!("{:.2} GiB", bytes as f64 / GB_BYTES as f64)
    } else {
        format!("{:.1} MiB", bytes as f64 / 1_048_576.0)
    }
}

fn fmt_disk_size(bytes: u64) -> String {
    let gb = bytes as f64 / GB_BYTES as f64;
    if gb >= 1000.0 {
        format!("{:.2} TB", gb / 1000.0)
    } else if gb >= 1.0 {
        format!("{:.0} GB", gb)
    } else {
        fmt_mib(bytes)
    }
}

fn fmt_uptime(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn bytes_to_gb_i32(bytes: u64) -> i32 {
    (bytes / GB_BYTES).min(i32::MAX as u64) as i32
}

fn max_cache_gb_for_free(free_bytes: u64) -> i32 {
    let free_gb = bytes_to_gb_i32(free_bytes);
    (free_gb - RESERVE_GB).max(0)
}

/// Maximum cache file size (in GB) on a volume with `free_bytes` free when an existing cache file
/// of `existing_gb` already occupies space on that volume: keeping or shrinking `existing_gb` is
/// always allowed, and growing can use any free space above `RESERVE_GB`.
fn max_cache_gb_with_existing(free_bytes: u64, existing_gb: i32) -> i32 {
    let existing = existing_gb.max(0);
    max_cache_gb_for_free(free_bytes).saturating_add(existing).max(existing)
}

fn existing_cache_file_gb(path: &str) -> i32 {
    let trimmed = path.trim();
    // Runs on the UI thread: never touch a UNC or relative path (an unreachable SMB host would
    // block the event loop for the network timeout on every poll).
    if trimmed.is_empty() || openwincache_protocol::extract_drive_letter(trimmed).is_none() {
        return 0;
    }
    std::fs::metadata(trimmed).map(|m| bytes_to_gb_i32(m.len())).unwrap_or(0)
}

fn saved_cache_gb_on_volume(cfg: Option<&SetupConfig>, drive_letter: &str) -> i32 {
    let Some(cfg) = cfg else { return 0 };
    let CacheBackendKind::CacheFile { ref path } = cfg.cache_backend else { return 0 };
    if let Some(letter) = openwincache_protocol::extract_drive_letter(path) {
        if letter.eq_ignore_ascii_case(drive_letter) {
            return existing_cache_file_gb(path).max(cfg.cache_size_gb as i32);
        }
    }
    0
}

/// The sandbox service next to this UI. No bare-name fallback: a PATH lookup would run whatever
/// `openwincache-svc.exe` a user-writable PATH entry provides, possibly from an elevated UI.
fn find_service_exe() -> Option<PathBuf> {
    // An elevated UI spawns the sandbox service elevated: only the installed copy is trusted then.
    if elevation::is_elevated() {
        if let Ok(found) = openwincache_protocol::svcctl::trusted_install_exe("openwincache-svc.exe") {
            if found.is_some() {
                return found;
            }
            return sibling_exe("openwincache-svc.exe");
        }
        return None;
    }
    sibling_exe("openwincache-svc.exe")
}

fn sibling_exe(name: &str) -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let p = dir.join(name);
    p.exists().then_some(p)
}

/// A second launch (Start menu, desktop shortcut, tray) just raises the running window.
fn raise_existing_instance() {
    #[cfg(windows)]
    unsafe {
        // ASFW_ANY: we were just launched by the user, so we may hand foreground rights over.
        let _ = windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(u32::MAX);
    }
    instance::signal(instance::UI_SHOW_EVENT);
}

/// Starts the notification-area icon if it isn't running (it is single-instance itself).
fn ensure_tray_running() {
    if instance::instance_exists(instance::TRAY_MUTEX) {
        return;
    }
    // The tray belongs to the user's normal session; an elevated UI must not start it (it would
    // run elevated, and from wherever this UI was launched).
    if elevation::is_elevated() {
        return;
    }
    if let Some(tray) = sibling_exe("openwincache-tray.exe") {
        if let Err(e) = Command::new(&tray).spawn() {
            eprintln!("[openwincache-ui] Failed to start {}: {e}", tray.display());
        }
    }
}

/// Restores and focuses this process's top-level window.
fn bring_to_front(a: &AppWindow) {
    let _ = a.window().show();
    a.window().set_minimized(false);
    #[cfg(windows)]
    unsafe {
        use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
        use windows::Win32::System::Threading::GetCurrentThreadId;
        use windows::Win32::UI::WindowsAndMessaging::{
            EnumThreadWindows, IsIconic, IsWindowVisible, SetForegroundWindow, ShowWindow,
            SW_RESTORE,
        };
        unsafe extern "system" fn first_visible(hwnd: HWND, out: LPARAM) -> BOOL {
            if IsWindowVisible(hwnd).as_bool() {
                *(out.0 as *mut isize) = hwnd.0 as isize;
                return false.into();
            }
            true.into()
        }
        let mut found: isize = 0;
        let _ = EnumThreadWindows(
            GetCurrentThreadId(),
            Some(first_visible),
            LPARAM(&mut found as *mut isize as isize),
        );
        if found != 0 {
            let hwnd = HWND(found as *mut std::ffi::c_void);
            if IsIconic(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

/// Listens for the tray's / a second launch's "show" request and the tray's "exit" request.
fn spawn_instance_signal_listener(weak: slint::Weak<AppWindow>, closing: Arc<AtomicBool>) {
    let (Ok((show, _)), Ok((exit, _))) = (
        instance::NamedEvent::create(instance::UI_SHOW_EVENT),
        instance::NamedEvent::create(instance::UI_EXIT_EVENT),
    ) else {
        eprintln!("[openwincache-ui] Could not create instance events; tray integration disabled");
        return;
    };
    // Ignore stale signals from before this process started.
    show.reset();
    exit.reset();
    let _ = std::thread::Builder::new().name("owc-ui-instance".into()).spawn(move || {
        while !closing.load(Ordering::Relaxed) {
            if exit.wait(Duration::from_millis(200)) {
                // Tray "Exit OpenWinCache": close now so we don't restart the service it stops.
                closing.store(true, Ordering::SeqCst);
                let _ = slint::invoke_from_event_loop(|| {
                    let _ = slint::quit_event_loop();
                });
                break;
            }
            if show.wait(Duration::ZERO) {
                show.reset();
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(a) = w.upgrade() {
                        bring_to_front(&a);
                    }
                });
            }
        }
    });
}

/// Keeps the production Windows Service running while the UI is open: when the pipe is
/// unreachable it checks the SCM and starts a stopped service (a few attempts, then a "Try again"
/// error), so users never have to start the service by hand — including after it was stopped
/// from the tray or ended from Task Manager.
struct ServiceSupervisor {
    is_elevated: bool,
    last_start: Option<Instant>,
    attempts: u32,
    elevation_requested: bool,
    /// When we started showing "starting/connecting" without reaching the service.
    waiting_since: Option<Instant>,
}

const MAX_START_ATTEMPTS: u32 = 3;
const START_SETTLE: Duration = Duration::from_secs(5);
/// Startup normally takes a few seconds; give up the spinner promptly instead of hanging.
const MAX_WAIT: Duration = Duration::from_secs(30);

impl ServiceSupervisor {
    fn new(is_elevated: bool) -> Self {
        ServiceSupervisor {
            is_elevated,
            last_start: None,
            attempts: 0,
            elevation_requested: false,
            waiting_since: None,
        }
    }

    /// "Try again" from the UI.
    fn reset(&mut self) {
        self.last_start = None;
        self.attempts = 0;
        self.elevation_requested = false;
        self.waiting_since = None;
    }

    fn on_connected(&mut self) {
        self.last_start = None;
        self.attempts = 0;
        self.waiting_since = None;
    }

    fn progress_msg(&mut self, msg: &str) -> Option<PollMsg> {
        let since = *self.waiting_since.get_or_insert_with(Instant::now);
        if since.elapsed() > MAX_WAIT {
            return Self::error(
                "OpenWinCache is taking unusually long to start. It may still be preparing your drive — \
                 choose Try again in a moment, or restart your PC if this keeps happening.",
            );
        }
        Some(PollMsg::Disconnected { is_error: false, message: msg.into() })
    }

    fn error(msg: &str) -> Option<PollMsg> {
        Some(PollMsg::Disconnected { is_error: true, message: msg.into() })
    }

    /// Returns a replacement status message for the disconnected view (or `None` to keep the
    /// pipe error as-is).
    fn on_disconnected(&mut self) -> Option<PollMsg> {
        use svcctl::ServiceState;
        let state = match svcctl::query(svcctl::SERVICE_NAME) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[openwincache-ui] SCM query failed: {e}");
                return None;
            }
        };
        match state {
            ServiceState::NotInstalled => Self::error(
                t("The OpenWinCache service isn't installed on this PC. Reinstall OpenWinCache to fix this."),
            ),
            ServiceState::StartPending => self.progress_msg(t("Starting OpenWinCache…")),
            ServiceState::StopPending => self.progress_msg(t("OpenWinCache is finishing a restart…")),
            ServiceState::Running | ServiceState::Other(_) => {
                self.progress_msg(t("Connecting to OpenWinCache…"))
            }
            ServiceState::Stopped => {
                if self.last_start.is_some_and(|t| t.elapsed() < START_SETTLE) {
                    return self.progress_msg(t("Starting OpenWinCache…"));
                }
                if self.attempts >= MAX_START_ATTEMPTS {
                    return Self::error(
                        "OpenWinCache couldn't start its background service. Try again, or restart your PC. \
                         Details are in %ProgramData%\\OpenWinCache\\logs.",
                    );
                }
                self.last_start = Some(Instant::now());
                self.attempts += 1;
                match svcctl::start(svcctl::SERVICE_NAME) {
                    Ok(()) => self.progress_msg(t("Starting OpenWinCache…")),
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        // Older installs don't grant users start rights on the service.
                        self.attempts = MAX_START_ATTEMPTS;
                        if !self.is_elevated && !self.elevation_requested {
                            self.elevation_requested = true;
                            Some(PollMsg::NeedsElevation {
                                message: t("OpenWinCache needs administrator permission to start its service.")
                                    .into(),
                            })
                        } else {
                            Self::error(
                                "OpenWinCache needs administrator permission to start its service. \
                                 Choose Try again and approve the Windows prompt.",
                            )
                        }
                    }
                    Err(e) => {
                        eprintln!("[openwincache-ui] StartService failed: {e}");
                        self.progress_msg(t("Starting OpenWinCache…"))
                    }
                }
            }
        }
    }
}

/// `OPENWINCACHE_LANG` (dev override) wins over the persisted preference.
fn preferred_language(prefs: &prefs::UiPrefs) -> &'static str {
    match std::env::var("OPENWINCACHE_LANG") {
        Ok(value) if !value.trim().is_empty() => i18n::resolve_language(&value),
        _ => i18n::resolve_language(&prefs.language),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.software_renderer {
        std::env::set_var("SLINT_BACKEND", "winit-software");
    }

    let initial_pipe = if let Some(p) = args.pipe.clone() {
        p
    } else if args.sandbox {
        SANDBOX_PIPE_NAME.to_string()
    } else {
        DEFAULT_PIPE_NAME.to_string()
    };
    // End-user mode: talk to the installed Windows Service, start it when needed, single instance.
    let manage_service =
        !args.sandbox && initial_pipe == DEFAULT_PIPE_NAME && args.dump_snapshot.is_none();

    let _instance_guard = if manage_service {
        // The elevated relaunch waits for its unelevated parent to exit and release the lock.
        let wait = if args.no_auto_elevate { Duration::from_secs(15) } else { Duration::ZERO };
        match instance::acquire_instance(instance::UI_MUTEX, wait) {
            Ok(instance::InstanceLock::Acquired(g)) => Some(g),
            Ok(instance::InstanceLock::AlreadyRunning) => {
                raise_existing_instance();
                return Ok(());
            }
            Err(e) => {
                eprintln!("[openwincache-ui] single-instance check failed: {e}");
                None
            }
        }
    } else {
        None
    };
    if manage_service && !args.no_tray {
        ensure_tray_running();
    }

    let is_elevated = elevation::is_elevated();
    let allow_auto_elevate = !args.sandbox && !args.no_auto_elevate && args.dump_snapshot.is_none();
    let mut auto_elevate_done = !allow_auto_elevate || is_elevated;
    if !auto_elevate_done && elevation::production_service_is_running(&initial_pipe) {
        auto_elevate_done = true;
        match elevation::relaunch_as_admin(0) {
            elevation::ElevateOutcome::Launched => return Ok(()),
            elevation::ElevateOutcome::Cancelled => {}
            elevation::ElevateOutcome::Failed(e) => {
                eprintln!("[openwincache-ui] Pre-launch UAC elevation failed: {e}");
            }
        }
    }

    let prefs_path = prefs::default_path();
    let ui_prefs = prefs::load(&prefs_path);
    let language = preferred_language(&ui_prefs);
    i18n::set_pt_active(language == "pt-BR");

    let app = AppWindow::new()?;
    // Bundled catalogs: index 0 holds the original English strings, `pt-BR` the translation.
    let _ = slint::select_bundled_translation(language);
    app.set_language_index(ui_prefs.language_index());
    app.set_is_elevated(is_elevated);
    let weak = app.as_weak();
    let (cmd_tx, cmd_rx) = mpsc::channel::<UiCmd>();

    let active_pipe = Arc::new(Mutex::new(initial_pipe));
    let managed_sandbox = Arc::new(Mutex::new(ManagedSandboxChild {
        child: None,
        pipe_name: SANDBOX_PIPE_NAME.to_string(),
    }));
    let cached_volumes = Arc::new(Mutex::new(Vec::<VolumeInfo>::new()));
    let cached_disks = Arc::new(Mutex::new(Vec::<DiskInfo>::new()));
    let last_setup_cfg = Arc::new(Mutex::new(None::<SetupConfig>));
    let last_seen_setup_error = Arc::new(Mutex::new(None::<String>));
    let last_policy = Arc::new(Mutex::new(None::<(WorkloadProfile, EnginePolicy)>));
    let wizard_initialized = Arc::new(Mutex::new(false));
    let picker_open = Arc::new(AtomicBool::new(false));
    let elevating = Arc::new(AtomicBool::new(false));
    let auto_elevate_attempted = Arc::new(AtomicBool::new(auto_elevate_done));
    let ui_closing = Arc::new(AtomicBool::new(false));
    let is_connected_bg = Arc::new(AtomicBool::new(false));
    let service_retry = Arc::new(AtomicBool::new(false));
    if manage_service {
        spawn_instance_signal_listener(app.as_weak(), ui_closing.clone());
    }
    let telemetry_nudge = Arc::new(Nudge::new());
    let storage_nudge = Arc::new(Nudge::new());
    let updater_nudge = Arc::new(Nudge::new());
    let updater_manual_req = Arc::new(AtomicBool::new(false));
    let updater_rt = Arc::new(Mutex::new(UpdaterRuntime::init(
        manage_service && args.dump_snapshot.is_none() && !args.simulate_update,
    )));

    // Initialize version, channel, cached update state, and "What's new" popup on launch.
    init_updater_ui(
        &app,
        &updater_rt,
        args.simulate_update,
        args.show_release_notes,
        args.dump_snapshot.is_none(),
    );

    // Language picker in Settings: swap the bundled Slint catalog and the Rust-side catalog live,
    // then persist the choice for the next launch (the tray reads the same file).
    {
        let weak_lang = weak.clone();
        let lang_path = prefs_path.clone();
        app.on_set_language(move |index| {
            let updated = prefs::UiPrefs::from_language_index(index);
            if let Err(e) = prefs::save(&lang_path, &updated) {
                eprintln!("[openwincache-ui] failed to save language preference: {e}");
            }
            let language = i18n::resolve_language(&updated.language);
            i18n::set_pt_active(language == "pt-BR");
            let _ = slint::select_bundled_translation(language);
            if let Some(a) = weak_lang.upgrade() {
                a.set_language_index(index);
                // Rust-generated labels re-translate on the next poll; drop any stale one-shot
                // banner and refresh now so the switch feels immediate.
                a.set_status_visible(false);
                a.invoke_refresh_now();
            }
        });
    }

    // Background updater thread: checks GitHub Releases on launch (in production when auto-check
    // is enabled), every 24 hours while open, and immediately on manual "Check for updates".
    if args.dump_snapshot.is_none() {
        let rt_bg = updater_rt.clone();
        let weak_upd = weak.clone();
        let closing = ui_closing.clone();
        let upd_nudge = updater_nudge.clone();
        let manual_flag = updater_manual_req.clone();
        let run_startup_auto = manage_service && !args.simulate_update;
        std::thread::Builder::new().name("owc-ui-updater".into()).spawn(move || {
            const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
            if run_startup_auto {
                // Brief grace delay so the window paints and connects to the service first.
                upd_nudge.wait_timeout(Duration::from_millis(1500));
                if closing.load(Ordering::Relaxed) {
                    return;
                }
                let manual = manual_flag.swap(false, Ordering::SeqCst);
                let auto_on = rt_bg.lock().state.auto_check;
                if manual || auto_on {
                    run_update_check(&rt_bg, &weak_upd, manual);
                }
            }
            loop {
                if closing.load(Ordering::Relaxed) {
                    break;
                }
                upd_nudge.wait_timeout(CHECK_INTERVAL);
                if closing.load(Ordering::Relaxed) {
                    break;
                }
                let manual = manual_flag.swap(false, Ordering::SeqCst);
                let auto_on = rt_bg.lock().state.auto_check;
                if manual || (run_startup_auto && auto_on) {
                    run_update_check(&rt_bg, &weak_upd, manual);
                }
            }
        })?;
    }

    // Thread 1: Fast live telemetry & setup-state poller.
    // Runs strictly lightweight IPC calls so Hit Rate, Cache Used, I/O counters, and
    // Pre-warm progress update automatically every 250-500ms without ever stalling on
    // slow storage IOCTLs or mutating user actions.
    {
        let pipe_bg = active_pipe.clone();
        let weak_tel = weak.clone();
        let closing = ui_closing.clone();
        let connected_flag = is_connected_bg.clone();
        let tel_nudge = telemetry_nudge.clone();
        let st_nudge = storage_nudge.clone();
        let retry = service_retry.clone();
        std::thread::Builder::new().name("owc-ui-telemetry".into()).spawn(move || {
            let mut was_connected = false;
            let mut supervisor = ServiceSupervisor::new(is_elevated);
            loop {
                if closing.load(Ordering::Relaxed) {
                    break;
                }
                let mut msg = poll_telemetry_once(&pipe_bg);
                if retry.swap(false, Ordering::SeqCst) {
                    supervisor.reset();
                }
                if manage_service {
                    if let PollMsg::Disconnected { .. } = msg {
                        if let Some(m) = supervisor.on_disconnected() {
                            msg = m;
                        }
                    } else {
                        supervisor.on_connected();
                    }
                }
                let mut prewarm_active = false;
                if let PollMsg::Connected { ref telemetry, .. } = msg {
                    if let Some(ref t) = telemetry {
                        prewarm_active = t.prewarm.phase.is_active();
                    }
                    connected_flag.store(true, Ordering::Relaxed);
                    if !was_connected {
                        was_connected = true;
                        st_nudge.notify();
                    }
                } else {
                    connected_flag.store(false, Ordering::Relaxed);
                    was_connected = false;
                }
                let w = weak_tel.clone();
                if slint::invoke_from_event_loop(move || {
                    if let Some(a) = w.upgrade() {
                        apply_poll(&a, msg);
                    }
                })
                .is_err()
                {
                    break;
                }
                // Poll faster while pre-warming so the live progress bar & cache usage climb smoothly.
                let interval = if prewarm_active {
                    Duration::from_millis(250)
                } else {
                    Duration::from_millis(500)
                };
                tel_nudge.wait_timeout(interval);
            }
        })?;
    }

    // Thread 2: Background storage discovery (disks, volumes, partitions).
    // Isolated from telemetry so Windows storage IOCTLs never pause live metric updates.
    {
        let pipe_bg = active_pipe.clone();
        let weak_st = weak.clone();
        let closing = ui_closing.clone();
        let connected_flag = is_connected_bg.clone();
        let st_nudge = storage_nudge.clone();
        std::thread::Builder::new().name("owc-ui-storage".into()).spawn(move || {
            loop {
                if closing.load(Ordering::Relaxed) {
                    break;
                }
                if connected_flag.load(Ordering::Relaxed) {
                    let pipe_now = pipe_bg.lock().clone();
                    let msg = poll_storage_once(&pipe_now);
                    let w = weak_st.clone();
                    if slint::invoke_from_event_loop(move || {
                        if let Some(a) = w.upgrade() {
                            apply_poll(&a, msg);
                        }
                    })
                    .is_err()
                    {
                        break;
                    }
                    st_nudge.wait_timeout(Duration::from_secs(15));
                } else {
                    st_nudge.wait_timeout(Duration::from_secs(2));
                }
            }
        })?;
    }

    // Thread 3: Action executor for mutating IPC requests and sandbox launching.
    // Runs independently of telemetry polling so slow actions (Flush, Reset, Resize, Setup)
    // never freeze live metrics on the dashboard.
    {
        let pipe_bg = active_pipe.clone();
        let sb_bg = managed_sandbox.clone();
        let disks_bg = cached_disks.clone();
        let cfg_bg = last_setup_cfg.clone();
        let weak_act = weak.clone();
        let tel_nudge = telemetry_nudge.clone();
        let st_nudge = storage_nudge.clone();
        std::thread::Builder::new().name("owc-ui-actions".into()).spawn(move || {
            while let Ok(cmd) = cmd_rx.recv() {
                match cmd {
                    UiCmd::LaunchSandbox => {
                        let res = launch_sandbox_child(&sb_bg, &pipe_bg);
                        let (ok, message) = match res {
                            Ok(m) => (true, m),
                            Err(e) => (false, e),
                        };
                        let w = weak_act.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(a) = w.upgrade() {
                                apply_poll(&a, PollMsg::SandboxLaunchDone { ok, message });
                            }
                        });
                        tel_nudge.notify();
                        st_nudge.notify();
                    }
                    UiCmd::Ipc(req) => {
                        let is_setup = matches!(req, IpcRequest::ApplySetup(_));
                        let is_policy =
                            matches!(req, IpcRequest::SetPolicy(_) | IpcRequest::SetProfile(_));
                        let silent_on_ok = matches!(
                            req,
                            IpcRequest::TriggerPrewarm { .. } | IpcRequest::CancelPrewarm
                        );
                        let is_slow = matches!(
                            req,
                            IpcRequest::ApplySetup(_)
                                | IpcRequest::DeactivateSetup
                                | IpcRequest::DeactivateWithCleanup { .. }
                                | IpcRequest::FlushDirty
                                | IpcRequest::ResetCache
                                | IpcRequest::ResizeCache { .. }
                        );
                        let touches_storage = matches!(
                            req,
                            IpcRequest::ApplySetup(_)
                                | IpcRequest::DeactivateSetup
                                | IpcRequest::DeactivateWithCleanup { .. }
                                | IpcRequest::ResizeCache { .. }
                        );
                        let pipe_now = pipe_bg.lock().clone();
                        let timeout = if is_slow {
                            Duration::from_secs(180)
                        } else {
                            Duration::from_secs(10)
                        };
                        let allowed =
                            errors::cached_drive_letters(&disks_bg.lock(), cfg_bg.lock().as_ref());
                        let (ok, message) = match pipe::request(&pipe_now, &req, timeout) {
                            Ok(IpcResponse::Ok(s)) => (true, errors::translate_ipc_ok(&req, &s)),
                            Ok(IpcResponse::Error { code, message }) => {
                                eprintln!("[openwincache-ui] IPC error [{code}]: {message}");
                                (false, errors::translate_ipc_error(&code, &message, &allowed))
                            }
                            Ok(_) => (true, "Done.".into()),
                            Err(e) => {
                                eprintln!("[openwincache-ui] IPC transport error: {e}");
                                (false, errors::translate_transport_error(&e))
                            }
                        };
                        let w = weak_act.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(a) = w.upgrade() {
                                apply_poll(
                                    &a,
                                    PollMsg::ActionResult {
                                        is_setup,
                                        is_policy,
                                        silent_on_ok,
                                        ok,
                                        message,
                                    },
                                );
                            }
                        });
                        tel_nudge.notify();
                        if touches_storage {
                            st_nudge.notify();
                        }
                    }
                }
            }
        })?;
    }

    // Developer sandbox mode: attach to (or launch) the virtual sandbox service automatically.
    if args.sandbox && args.dump_snapshot.is_none() {
        app.set_sandbox_launching(true);
        set_status(&app, "info", t("Starting the virtual sandbox…"));
        let _ = cmd_tx.send(UiCmd::LaunchSandbox);
    }
    {
        let tel_nudge = telemetry_nudge.clone();
        let st_nudge = storage_nudge.clone();
        let retry = service_retry.clone();
        let w = app.as_weak();
        let tx = cmd_tx.clone();
        let sandbox = args.sandbox;
        app.on_refresh_now(move || {
            if let Some(a) = w.upgrade() {
                if !a.get_connected() && a.get_status_severity() == "critical" {
                    if sandbox && !a.get_sandbox_launching() {
                        a.set_sandbox_launching(true);
                        set_status(&a, "info", t("Starting the virtual sandbox…"));
                        let _ = tx.send(UiCmd::LaunchSandbox);
                    } else {
                        set_status(&a, "info", t("Connecting to OpenWinCache…"));
                    }
                }
            }
            retry.store(true, Ordering::SeqCst);
            tel_nudge.notify();
            st_nudge.notify();
        });
    }
    {
        let w = app.as_weak();
        app.on_select_volume(move |letter, disk_num, total_gb, free_gb, max_cache_gb| {
            if let Some(a) = w.upgrade() {
                a.set_selected_volume_letter(letter.clone());
                a.set_selected_ssd_disk_num(disk_num);
                a.set_wizard_volume_total_gb(total_gb);
                a.set_wizard_volume_free_gb(free_gb);
                a.set_wizard_max_cache_gb(max_cache_gb.max(1));
                let cur = a.get_wizard_cache_gb();
                let clamped = cur.clamp(1, max_cache_gb.max(1));
                a.set_wizard_cache_gb(clamped);
                a.set_cache_file_path(format!("{}\\OpenWinCache\\cache.owc", letter).into());
                if a.get_selected_hdd_disk() == disk_num {
                    a.set_selected_hdd_disk(-1);
                    a.set_selected_hdd_label("".into());
                }
            }
        });
    }
    {
        let w = app.as_weak();
        app.on_select_partition(move |disk_num, part_num, size_gb| {
            if let Some(a) = w.upgrade() {
                a.set_selected_part_disk(disk_num);
                a.set_selected_part_num(part_num);
                a.set_selected_ssd_disk_num(disk_num);
                a.set_wizard_cache_gb(size_gb.max(1));
                a.set_wizard_max_cache_gb(size_gb.max(1));
                if a.get_selected_hdd_disk() == disk_num {
                    a.set_selected_hdd_disk(-1);
                    a.set_selected_hdd_label("".into());
                }
            }
        });
    }
    {
        let w = app.as_weak();
        app.on_select_hdd(move |disk_num, label| {
            if let Some(a) = w.upgrade() {
                a.set_selected_hdd_disk(disk_num);
                a.set_selected_hdd_label(label);
            }
        });
    }
    {
        let w = app.as_weak();
        let vols = cached_volumes.clone();
        app.on_update_cache_file_path(move |path| {
            if let Some(a) = w.upgrade() {
                apply_cache_file_path(&a, &vols.lock(), path.as_str());
            }
        });
    }
    {
        let w = app.as_weak();
        let vols = cached_volumes.clone();
        let po = picker_open.clone();
        app.on_browse_cache_folder(move || {
            let Some(a) = w.upgrade() else { return };
            let cur = a.get_cache_file_path().to_string();
            let hint = if !cur.trim().is_empty() {
                Some(cur)
            } else {
                let letter = a.get_selected_volume_letter().to_string();
                (!letter.trim().is_empty()).then_some(letter)
            };
            let vols_cb = vols.clone();
            spawn_folder_picker(
                w.clone(),
                po.clone(),
                t("Choose a folder for the cache file"),
                hint,
                move |app_win, folder| {
                    let existing = app_win.get_cache_file_path().to_string();
                    let new_path = folder_picker::cache_file_path_in_folder(&folder, &existing);
                    apply_cache_file_path(app_win, &vols_cb.lock(), &new_path);
                },
            );
        });
    }
    {
        let tx = cmd_tx.clone();
        let w = app.as_weak();
        let disks = cached_disks.clone();
        let last_cfg = last_setup_cfg.clone();
        app.on_apply_setup(move || {
            if let Some(a) = w.upgrade() {
                // -1 means "nothing selected": never let it fall through to Disk 0 / Partition 1.
                if a.get_selected_hdd_disk() < 0 {
                    a.set_wizard_error(t("Select the hard drive to accelerate first.").into());
                    return;
                }
                if a.get_cache_method() == 1 && (a.get_selected_part_disk() < 0 || a.get_selected_part_num() < 1) {
                    a.set_wizard_error(t("Select the cache partition first.").into());
                    return;
                }
                let backend = if a.get_cache_method() == 1 {
                    CacheBackendKind::DedicatedPartition {
                        disk_number: a.get_selected_part_disk() as u32,
                        partition_number: a.get_selected_part_num() as u32,
                    }
                } else {
                    CacheBackendKind::CacheFile {
                        path: a.get_cache_file_path().trim().to_string(),
                    }
                };
                let prof = match a.get_wizard_priority().as_str() {
                    "Gaming" | "GamingAndApps" => WorkloadProfile::GamingAndApps,
                    "Media" | "MediaAndVideo" => WorkloadProfile::MediaAndVideo,
                    "Custom" => WorkloadProfile::Custom,
                    _ => WorkloadProfile::Balanced,
                };
                let target_hdd_disk = a.get_selected_hdd_disk() as u32;
                let selected_disk = disks
                    .lock()
                    .iter()
                    .find(|d| d.disk_number == target_hdd_disk)
                    .cloned();
                let prev_same_hdd = last_cfg
                    .lock()
                    .clone()
                    .filter(|c| c.target_hdd_disk == target_hdd_disk);
                let live_letters = selected_disk
                    .as_ref()
                    .map(|d| d.drive_letters.clone())
                    .unwrap_or_default();
                let target_drive_letters = if !live_letters.is_empty() {
                    live_letters
                } else {
                    prev_same_hdd.as_ref().map(|c| c.target_drive_letters.clone()).unwrap_or_default()
                };
                let pick_str = |live: Option<&str>, prev: Option<&str>| -> String {
                    live.filter(|s| !s.is_empty())
                        .or_else(|| prev.filter(|s| !s.is_empty()))
                        .unwrap_or_default()
                        .to_string()
                };
                let live_size = selected_disk.as_ref().map(|d| d.size_bytes).unwrap_or(0);
                let cfg = SetupConfig {
                    cache_backend: backend,
                    target_hdd_disk,
                    target_hdd_label: a.get_selected_hdd_label().to_string(),
                    target_hdd_guid: pick_str(
                        selected_disk.as_ref().map(|d| d.disk_guid.as_str()),
                        prev_same_hdd.as_ref().map(|c| c.target_hdd_guid.as_str()),
                    ),
                    target_hdd_serial: pick_str(
                        selected_disk.as_ref().map(|d| d.serial_number.as_str()),
                        prev_same_hdd.as_ref().map(|c| c.target_hdd_serial.as_str()),
                    ),
                    target_hdd_model: pick_str(
                        selected_disk.as_ref().map(|d| d.model.as_str()),
                        prev_same_hdd.as_ref().map(|c| c.target_hdd_model.as_str()),
                    ),
                    target_hdd_size_bytes: if live_size > 0 {
                        live_size
                    } else {
                        prev_same_hdd.as_ref().map(|c| c.target_hdd_size_bytes).unwrap_or(0)
                    },
                    target_drive_letters,
                    cache_size_gb: a.get_wizard_cache_gb().max(1) as u32,
                    cache_mode: if a.get_wizard_write_back() {
                        CacheMode::WriteBack
                    } else {
                        CacheMode::WriteThrough
                    },
                    profile: prof,
                    policy: EnginePolicy::for_profile(prof),
                    rules: prev_same_hdd.map(|c| c.rules).unwrap_or_default(),
                    attach_msiscsi: true,
                    iscsi_port: DEFAULT_ISCSI_PORT,
                    ram_cache_mib: openwincache_protocol::DEFAULT_RAM_CACHE_MIB,
                    ..Default::default()
                };
                a.set_wizard_busy(true);
                a.set_wizard_error("".into());
                let _ = tx.send(UiCmd::Ipc(IpcRequest::ApplySetup(cfg)));
            }
        });
    }
    {
        let st_nudge = storage_nudge.clone();
        let w = app.as_weak();
        let last_cfg = last_setup_cfg.clone();
        let vols = cached_volumes.clone();
        app.on_open_wizard(move || {
            st_nudge.notify();
            if let Some(a) = w.upgrade() {
                if let Some(cfg) = last_cfg.lock().clone() {
                    prefill_wizard_from_config(&a, &cfg, &vols.lock());
                    a.set_wizard_can_cancel(true);
                } else {
                    a.set_wizard_can_cancel(false);
                }
                a.set_wizard_step(0);
                a.set_wizard_error("".into());
                a.set_show_wizard(true);
            }
        });
    }
    {
        let w = app.as_weak();
        app.on_cancel_wizard(move || {
            if let Some(a) = w.upgrade() {
                a.set_show_wizard(false);
                a.set_wizard_error("".into());
            }
        });
    }
    {
        let tx = cmd_tx.clone();
        let w = app.as_weak();
        let wiz_init = wizard_initialized.clone();
        app.on_deactivate_setup(move |delete_cache_file| {
            *wiz_init.lock() = false;
            if let Some(a) = w.upgrade() {
                set_status(&a, "info", t("Flushing pending writes and stopping caching…"));
            }
            let _ = tx.send(UiCmd::Ipc(IpcRequest::DeactivateWithCleanup {
                delete_cache_file,
            }));
        });
    }
    {
        let tx = cmd_tx.clone();
        let w = app.as_weak();
        app.on_flush_dirty(move || {
            if let Some(a) = w.upgrade() {
                set_status(&a, "info", t("Flushing pending writes to the hard drive…"));
            }
            let _ = tx.send(UiCmd::Ipc(IpcRequest::FlushDirty));
        });
    }
    {
        let tx = cmd_tx.clone();
        let w = app.as_weak();
        app.on_reset_cache(move || {
            if let Some(a) = w.upgrade() {
                set_status(&a, "info", t("Clearing cache…"));
            }
            let _ = tx.send(UiCmd::Ipc(IpcRequest::ResetCache));
        });
    }
    {
        let tx = cmd_tx.clone();
        let w = app.as_weak();
        app.on_select_profile(move |p| {
            let prof = match p.as_str() {
                "Gaming" => WorkloadProfile::GamingAndApps,
                "Media" => WorkloadProfile::MediaAndVideo,
                _ => WorkloadProfile::Balanced,
            };
            if let Some(a) = w.upgrade() {
                a.set_policy_dirty(false);
            }
            let _ = tx.send(UiCmd::Ipc(IpcRequest::SetProfile(prof)));
        });
    }
    {
        let tx = cmd_tx.clone();
        let weak_pol = app.as_weak();
        let lp = last_policy.clone();
        app.on_apply_policy(move || {
            if let Some(a) = weak_pol.upgrade() {
                let mut pol = lp
                    .lock()
                    .as_ref()
                    .map(|(_, p)| p.clone())
                    .unwrap_or_default();
                pol.sequential_bypass = a.get_seq_bypass();
                pol.sequential_threshold_kb = a.get_seq_threshold_kb().max(64) as u32;
                pol.decay_interval_gb = a.get_decay_gb().max(1) as u64;
                pol.readahead_blocks = a.get_readahead_blocks().max(0) as u32;
                pol.probation_ratio_pct = a.get_probation_pct().clamp(1, 90) as u8;
                pol.write_to_read_promotion = a.get_write_to_read();
                pol.defer_write_secs = a
                    .get_defer_write_secs()
                    .clamp(0, openwincache_protocol::MAX_DEFER_WRITE_SECS as i32)
                    as u32;
                let _ = tx.send(UiCmd::Ipc(IpcRequest::SetPolicy(pol)));
            }
        });
    }
    {
        let weak_disc = app.as_weak();
        let lp = last_policy.clone();
        app.on_discard_policy(move || {
            if let Some(a) = weak_disc.upgrade() {
                if let Some((profile, pol)) = lp.lock().clone() {
                    sync_policy_to_ui(&a, profile, &pol);
                }
                a.set_policy_dirty(false);
            }
        });
    }
    {
        let tx = cmd_tx.clone();
        app.on_set_cache_mode(move |wb| {
            let _ = tx.send(UiCmd::Ipc(IpcRequest::SetCacheMode(if wb {
                CacheMode::WriteBack
            } else {
                CacheMode::WriteThrough
            })));
        });
    }
    {
        let tx = cmd_tx.clone();
        let w = app.as_weak();
        let disks = cached_disks.clone();
        let last_cfg = last_setup_cfg.clone();
        app.on_add_rule(move |kind, val| {
            let val = val.trim().to_string();
            if val.is_empty() {
                return;
            }
            let rk = match kind.as_str() {
                "ext" => CacheRuleKind::ExcludeExtension(val),
                "pin" | "excl" => {
                    let allowed =
                        errors::cached_drive_letters(&disks.lock(), last_cfg.lock().as_ref());
                    match errors::validate_folder_for_cached_drive(
                        &val,
                        &allowed,
                        FolderTarget::Rule,
                    ) {
                        Ok(valid) => {
                            if kind.as_str() == "pin" {
                                CacheRuleKind::PinFolder(valid)
                            } else {
                                CacheRuleKind::ExcludeFolder(valid)
                            }
                        }
                        Err(msg) => {
                            if let Some(a) = w.upgrade() {
                                set_status(&a, "critical", msg);
                            }
                            return;
                        }
                    }
                }
                _ => CacheRuleKind::ExcludeFolder(val),
            };
            if let Some(a) = w.upgrade() {
                a.set_rule_input_text("".into());
            }
            let _ = tx.send(UiCmd::Ipc(IpcRequest::AddRule(rk)));
        });
    }
    {
        let tx = cmd_tx.clone();
        app.on_remove_rule(move |id| {
            let _ = tx.send(UiCmd::Ipc(IpcRequest::RemoveRule(id as u64)));
        });
    }
    {
        let tx = cmd_tx.clone();
        let w = app.as_weak();
        let disks = cached_disks.clone();
        let last_cfg = last_setup_cfg.clone();
        app.on_prewarm_folder(move |folder| {
            let f = folder.trim().to_string();
            if f.is_empty() {
                return;
            }
            let allowed = errors::cached_drive_letters(&disks.lock(), last_cfg.lock().as_ref());
            match errors::validate_folder_for_cached_drive(&f, &allowed, FolderTarget::Prewarm) {
                Ok(valid) => {
                    if let Some(a) = w.upgrade() {
                        a.set_prewarm_cancelling(false);
                        if a.get_status_severity() == "critical" {
                            clear_status(&a);
                        }
                    }
                    let _ = tx.send(UiCmd::Ipc(IpcRequest::TriggerPrewarm { folder: valid }));
                }
                Err(msg) => {
                    if let Some(a) = w.upgrade() {
                        set_status(&a, "critical", msg);
                    }
                }
            }
        });
    }
    {
        let pipe_cancel = active_pipe.clone();
        let tel_nudge = telemetry_nudge.clone();
        let w = app.as_weak();
        app.on_cancel_prewarm(move || {
            if let Some(a) = w.upgrade() {
                a.set_prewarm_cancelling(true);
            }
            // Dispatch CancelPrewarm on a dedicated one-shot thread so it never waits
            // behind any other IPC command.
            // One request in flight at a time: repeated clicks must not pile up threads.
            static CANCEL_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
            if CANCEL_IN_FLIGHT.swap(true, Ordering::SeqCst) {
                return;
            }
            let pipe_now = pipe_cancel.lock().clone();
            let nudge = tel_nudge.clone();
            let spawned = std::thread::Builder::new().name("owc-prewarm-cancel".into()).spawn(move || {
                // Cleared on unwind too, or a panic would disable Cancel for good.
                struct Release;
                impl Drop for Release {
                    fn drop(&mut self) {
                        CANCEL_IN_FLIGHT.store(false, Ordering::SeqCst);
                    }
                }
                let _release = Release;
                let _ = pipe::request(&pipe_now, &IpcRequest::CancelPrewarm, Duration::from_secs(5));
                nudge.notify();
            });
            if spawned.is_err() {
                CANCEL_IN_FLIGHT.store(false, Ordering::SeqCst);
            }
        });
    }
    {
        let w = app.as_weak();
        let disks = cached_disks.clone();
        let last_cfg = last_setup_cfg.clone();
        let po = picker_open.clone();
        app.on_browse_rule_folder(move |kind, cur| {
            let title = if kind.as_str() == "pin" {
                t("Choose a folder to always cache")
            } else {
                t("Choose a folder to exclude")
            };
            let cur_s = cur.trim().to_string();
            let hint = if !cur_s.is_empty() {
                Some(cur_s)
            } else {
                active_hdd_initial_dir(&disks.lock(), last_cfg.lock().as_ref())
            };
            let disks_cb = disks.clone();
            let cfg_cb = last_cfg.clone();
            spawn_folder_picker(w.clone(), po.clone(), title, hint, move |app_win, folder| {
                let allowed =
                    errors::cached_drive_letters(&disks_cb.lock(), cfg_cb.lock().as_ref());
                match errors::validate_folder_for_cached_drive(
                    &folder,
                    &allowed,
                    FolderTarget::Rule,
                ) {
                    Ok(valid) => {
                        app_win.set_rule_input_text(valid.into());
                        if app_win.get_status_severity() == "critical" {
                            clear_status(app_win);
                        }
                    }
                    Err(msg) => {
                        set_status(app_win, "critical", msg);
                    }
                }
            });
        });
    }
    {
        let w = app.as_weak();
        let disks = cached_disks.clone();
        let last_cfg = last_setup_cfg.clone();
        let po = picker_open.clone();
        app.on_browse_prewarm_folder(move |cur| {
            let cur_s = cur.trim().to_string();
            let hint = if !cur_s.is_empty() {
                Some(cur_s)
            } else {
                active_hdd_initial_dir(&disks.lock(), last_cfg.lock().as_ref())
            };
            let disks_cb = disks.clone();
            let cfg_cb = last_cfg.clone();
            spawn_folder_picker(
                w.clone(),
                po.clone(),
                t("Choose a folder to pre-warm"),
                hint,
                move |app_win, folder| {
                    let allowed =
                        errors::cached_drive_letters(&disks_cb.lock(), cfg_cb.lock().as_ref());
                    match errors::validate_folder_for_cached_drive(
                        &folder,
                        &allowed,
                        FolderTarget::Prewarm,
                    ) {
                        Ok(valid) => {
                            app_win.set_prewarm_folder_path(valid.into());
                            if app_win.get_status_severity() == "critical" {
                                clear_status(app_win);
                            }
                        }
                        Err(msg) => {
                            set_status(app_win, "critical", msg);
                        }
                    }
                },
            );
        });
    }
    {
        let tx = cmd_tx.clone();
        let w = app.as_weak();
        app.on_apply_resize_gb(move |gb| {
            if let Some(a) = w.upgrade() {
                set_status(
                    &a,
                    "info",
                    tf(
                        "Resizing cache to {gb} GB…",
                        &[("gb", &gb.max(1).to_string())],
                    ),
                );
            }
            let _ = tx.send(UiCmd::Ipc(IpcRequest::ResizeCache {
                new_size_bytes: gb.max(1) as u64 * GB_BYTES,
            }));
        });
    }
    {
        let w = app.as_weak();
        let elev = elevating.clone();
        app.on_restart_as_admin(move || {
            spawn_relaunch_as_admin(w.clone(), elev.clone());
        });
    }
    wire_updater_callbacks(
        &app,
        updater_rt.clone(),
        updater_nudge.clone(),
        updater_manual_req.clone(),
    );

    // `apply_poll` runs on the UI thread and reaches these Rust-side caches through a thread-local.
    UI_SHARED.with(|cell| {
        *cell.borrow_mut() = Some(UiSharedState {
            cached_volumes,
            cached_disks,
            last_setup_cfg,
            last_seen_setup_error,
            last_policy,
            wizard_initialized,
            is_elevated,
            elevating,
            auto_elevate_attempted,
        });
    });

    if let Some(snap_path) = args.dump_snapshot.clone() {
        if let Some(h) = args.snapshot_height {
            app.window().set_size(slint::LogicalSize::new(1100.0, h as f32));
        }
        let w1 = app.as_weak();
        let step_opt = args.snapshot_step;
        let nav_opt = args.snapshot_nav;
        slint::Timer::single_shot(Duration::from_millis(1000), move || {
            if let Some(a) = w1.upgrade() {
                if let Some(st) = step_opt {
                    a.set_show_wizard(true);
                    a.set_wizard_step(st);
                }
                if let Some(nv) = nav_opt {
                    a.set_show_wizard(false);
                    a.set_active_nav(nv);
                }
                let w2 = a.as_weak();
                let sp = snap_path.clone();
                slint::Timer::single_shot(Duration::from_millis(250), move || {
                    if let Some(a2) = w2.upgrade() {
                        if let Ok(buf) = a2.window().take_snapshot() {
                            let _ = write_rgba_bmp(&sp, &buf);
                        }
                    }
                    let _ = slint::quit_event_loop();
                });
            }
        });
    }

    app.run()?;

    // Wake and stop background worker threads cleanly, and shut down any UI-launched sandbox child.
    ui_closing.store(true, Ordering::SeqCst);
    updater_rt.lock().download_cancel.store(true, Ordering::SeqCst);
    telemetry_nudge.notify();
    storage_nudge.notify();
    updater_nudge.notify();
    managed_sandbox.lock().shutdown();
    Ok(())
}

fn write_rgba_bmp(
    path: &std::path::Path,
    buf: &slint::SharedPixelBuffer<slint::Rgba8Pixel>,
) -> std::io::Result<()> {
    let w = buf.width();
    let h = buf.height();
    let pixel_bytes = (w as usize) * (h as usize) * 4;
    let file_size = 54 + pixel_bytes;
    let mut out = Vec::with_capacity(file_size);
    // BITMAPFILEHEADER (14 bytes)
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(file_size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes, negative height = top-down)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(-(h as i32)).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for p in buf.as_slice() {
        out.extend_from_slice(&[p.b, p.g, p.r, p.a]);
    }
    std::fs::write(path, out)
}

struct UiSharedState {
    cached_volumes: Arc<Mutex<Vec<VolumeInfo>>>,
    cached_disks: Arc<Mutex<Vec<DiskInfo>>>,
    last_setup_cfg: Arc<Mutex<Option<SetupConfig>>>,
    last_seen_setup_error: Arc<Mutex<Option<String>>>,
    last_policy: Arc<Mutex<Option<(WorkloadProfile, EnginePolicy)>>>,
    wizard_initialized: Arc<Mutex<bool>>,
    is_elevated: bool,
    elevating: Arc<AtomicBool>,
    auto_elevate_attempted: Arc<AtomicBool>,
}

fn spawn_relaunch_as_admin(weak: slint::Weak<AppWindow>, elevating: Arc<AtomicBool>) {
    if elevating.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return;
    }
    if let Some(a) = weak.upgrade() {
        a.set_elevating(true);
    }
    let owner_hwnd = folder_picker::current_owner_hwnd();
    let elev_bg = elevating.clone();
    let weak_bg = weak.clone();
    let spawn_res = std::thread::Builder::new().name("owc-elevate".into()).spawn(move || {
        let outcome = elevation::relaunch_as_admin(owner_hwnd);
        elev_bg.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(a) = weak_bg.upgrade() {
                a.set_elevating(false);
                match outcome {
                    elevation::ElevateOutcome::Launched => {
                        let _ = slint::quit_event_loop();
                    }
                    elevation::ElevateOutcome::Cancelled => {}
                    elevation::ElevateOutcome::Failed(e) => {
                        eprintln!("[openwincache-ui] UAC elevation failed: {e}");
                        set_status(&a, "critical", errors::friendly_elevation_error());
                    }
                }
            }
        });
    });
    if let Err(e) = spawn_res {
        elevating.store(false, Ordering::SeqCst);
        eprintln!("[openwincache-ui] Failed to spawn elevation thread: {e}");
        if let Some(a) = weak.upgrade() {
            a.set_elevating(false);
            set_status(&a, "critical", errors::friendly_elevation_error());
        }
    }
}

fn apply_cache_file_path(a: &AppWindow, volumes: &[VolumeInfo], path: &str) {
    a.set_cache_file_path(path.into());
    let p = path.trim();
    if p.len() >= 2 && p.as_bytes()[1] == b':' {
        let letter = format!("{}:", p.chars().next().unwrap().to_ascii_uppercase());
        if let Some(v) = volumes.iter().find(|v| v.drive_letter == letter) {
            let disk_num = v.disk_number.map_or(-1, |n| n as i32);
            let existing_gb = existing_cache_file_gb(p);
            let max_gb = max_cache_gb_with_existing(v.free_bytes, existing_gb).max(1);
            a.set_selected_volume_letter(v.drive_letter.clone().into());
            a.set_selected_ssd_disk_num(disk_num);
            a.set_wizard_volume_total_gb(bytes_to_gb_i32(v.total_bytes));
            a.set_wizard_volume_free_gb(bytes_to_gb_i32(v.free_bytes));
            a.set_wizard_max_cache_gb(max_gb);
            let cur = a.get_wizard_cache_gb();
            a.set_wizard_cache_gb(cur.clamp(1, max_gb));
            if disk_num >= 0 && a.get_selected_hdd_disk() == disk_num {
                a.set_selected_hdd_disk(-1);
                a.set_selected_hdd_label("".into());
            }
        }
    }
}

fn active_hdd_initial_dir(disks: &[DiskInfo], cfg: Option<&SetupConfig>) -> Option<String> {
    errors::cached_drive_letters(disks, cfg).into_iter().next()
}

fn spawn_folder_picker<F>(
    weak: slint::Weak<AppWindow>,
    picker_open: Arc<AtomicBool>,
    title: &'static str,
    initial_hint: Option<String>,
    on_selected: F,
) where
    F: FnOnce(&AppWindow, String) + Send + 'static,
{
    if picker_open.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
        return;
    }
    if let Some(a) = weak.upgrade() {
        a.set_folder_picker_open(true);
    }
    let owner_hwnd = folder_picker::current_owner_hwnd();
    let po_bg = picker_open.clone();
    let weak_bg = weak.clone();
    let spawn_res = std::thread::Builder::new().name("owc-folder-picker".into()).spawn(move || {
        let result = folder_picker::pick_folder(owner_hwnd, title, initial_hint.as_deref());
        po_bg.store(false, Ordering::SeqCst);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(a) = weak_bg.upgrade() {
                a.set_folder_picker_open(false);
                match result {
                    Ok(Some(folder)) => on_selected(&a, folder),
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("[openwincache-ui] Folder picker error: {e}");
                        set_status(&a, "critical", errors::friendly_folder_picker_error());
                    }
                }
            }
        });
    });
    if let Err(e) = spawn_res {
        picker_open.store(false, Ordering::SeqCst);
        eprintln!("[openwincache-ui] Failed to spawn folder picker thread: {e}");
        if let Some(a) = weak.upgrade() {
            a.set_folder_picker_open(false);
            set_status(&a, "critical", errors::friendly_folder_picker_error());
        }
    }
}

fn sync_policy_to_ui(a: &AppWindow, profile: WorkloadProfile, pol: &EnginePolicy) {
    a.set_active_profile(format!("{profile:?}").into());
    a.set_seq_bypass(pol.sequential_bypass);
    a.set_seq_threshold_kb(pol.sequential_threshold_kb as i32);
    a.set_readahead_blocks(pol.readahead_blocks as i32);
    a.set_probation_pct(pol.probation_ratio_pct as i32);
    a.set_write_to_read(pol.write_to_read_promotion);
    a.set_defer_write_secs(pol.defer_write_secs as i32);
    a.set_decay_gb(pol.decay_interval_gb as i32);
}

thread_local! {
    static UI_SHARED: std::cell::RefCell<Option<UiSharedState>> = const { std::cell::RefCell::new(None) };
    static SPEEDUP_SMOOTHER: std::cell::RefCell<SpeedupSmoother> = std::cell::RefCell::new(SpeedupSmoother::new());
}

/// Smooths the dashboard "Speed-up" tile over a rolling window and refreshes its text on a calm
/// cadence (every 8 seconds after the first reading) so it displays a stable average / range
/// instead of jittering every half second.
struct SpeedupSmoother {
    samples: std::collections::VecDeque<f64>,
    last_published_at: Option<Instant>,
    published_ready: bool,
    has_numeric_display: bool,
}

impl SpeedupSmoother {
    const MAX_SAMPLES: usize = 32;
    const REFRESH_INTERVAL: Duration = Duration::from_secs(8);

    fn new() -> Self {
        SpeedupSmoother {
            samples: std::collections::VecDeque::with_capacity(Self::MAX_SAMPLES),
            last_published_at: None,
            published_ready: false,
            has_numeric_display: false,
        }
    }

    fn reset(&mut self) {
        self.samples.clear();
        self.last_published_at = None;
        self.published_ready = false;
        self.has_numeric_display = false;
    }

    fn observe(&mut self, hdd_us: u64, ssd_us: u64, now: Instant) -> Option<String> {
        if hdd_us == 0 || ssd_us == 0 {
            if !self.has_numeric_display && !self.published_ready {
                self.published_ready = true;
                return Some("Ready".into());
            }
            return None;
        }
        let ratio = (hdd_us as f64 / ssd_us.max(1) as f64).clamp(1.0, 999.0);
        if self.samples.len() >= Self::MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(ratio);

        let due = match self.last_published_at {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= Self::REFRESH_INTERVAL,
        };
        if !due {
            return None;
        }
        self.last_published_at = Some(now);
        self.has_numeric_display = true;
        Some(Self::format_summary(&self.samples))
    }

    fn format_summary(samples: &std::collections::VecDeque<f64>) -> String {
        let mut sorted: Vec<f64> = samples.iter().copied().collect();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let n = sorted.len();
        if n == 0 {
            return t("Ready").into();
        }
        if n < 4 {
            let avg = sorted.iter().sum::<f64>() / n as f64;
            let value = if avg >= 10.0 {
                format!("{avg:.0}")
            } else {
                format!("{avg:.1}")
            };
            return tf("~{value}x faster", &[("value", &value)]);
        }
        // Interquartile range (25th..=75th percentile) resists one-off latency spikes while
        // giving the user a realistic, steady speed-up range.
        let lo_idx = n / 4;
        let hi_idx = ((n * 3) / 4).min(n - 1);
        let lo = sorted[lo_idx];
        let hi = sorted[hi_idx];
        let core = &sorted[lo_idx..=hi_idx];
        let avg = core.iter().sum::<f64>() / core.len() as f64;

        if avg >= 10.0 {
            let lo_r = lo.round().max(1.0);
            let hi_r = hi.round().max(lo_r);
            if hi_r - lo_r >= 2.0 {
                tf(
                    "{lo}–{hi}x faster",
                    &[
                        ("lo", &format!("{lo_r:.0}")),
                        ("hi", &format!("{hi_r:.0}")),
                    ],
                )
            } else {
                tf(
                    "~{value}x faster",
                    &[("value", &format!("{:.0}", avg.round().max(1.0)))],
                )
            }
        } else if hi - lo >= 0.8 {
            tf(
                "{lo}–{hi}x faster",
                &[
                    ("lo", &format!("{lo:.1}")),
                    ("hi", &format!("{hi:.1}")),
                ],
            )
        } else {
            tf("~{value}x faster", &[("value", &format!("{avg:.1}"))])
        }
    }
}

fn launch_sandbox_child(
    sb_guard: &Arc<Mutex<ManagedSandboxChild>>,
    active_pipe: &Arc<Mutex<String>>,
) -> Result<String, String> {
    {
        let mut g = sb_guard.lock();
        g.shutdown();
    }
    // Check if sandbox pipe is already alive
    if matches!(
        pipe::request(SANDBOX_PIPE_NAME, &IpcRequest::Ping, Duration::from_millis(300)),
        Ok(IpcResponse::Pong)
    ) {
        *active_pipe.lock() = SANDBOX_PIPE_NAME.to_string();
        return Ok(t("Connected to the running virtual sandbox.").into());
    }

    let svc = find_service_exe().ok_or_else(|| {
        eprintln!("[openwincache-ui] openwincache-svc.exe not found next to the UI");
        errors::friendly_sandbox_launch_error(false)
    })?;
    let child = Command::new(&svc)
        .args([
            "--sandbox",
            "--await-setup",
            "--port",
            "13260",
            "--pipe",
            SANDBOX_PIPE_NAME,
        ])
        .spawn()
        .map_err(|e| {
            eprintln!("[openwincache-ui] Failed to launch {}: {e}", svc.display());
            errors::friendly_sandbox_launch_error(false)
        })?;

    {
        let mut g = sb_guard.lock();
        g.child = Some(child);
        g.pipe_name = SANDBOX_PIPE_NAME.to_string();
    }

    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if matches!(
            pipe::request(SANDBOX_PIPE_NAME, &IpcRequest::Ping, Duration::from_millis(400)),
            Ok(IpcResponse::Pong)
        ) {
            *active_pipe.lock() = SANDBOX_PIPE_NAME.to_string();
            return Ok(t("Virtual sandbox started (no real drives are touched).").into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(errors::friendly_sandbox_launch_error(true))
}

fn disconnected_poll_msg(res: std::io::Result<IpcResponse>) -> PollMsg {
    match res {
        Ok(IpcResponse::Error { code, message }) => {
            eprintln!("[openwincache-ui] Service poll error [{code}]: {message}");
            PollMsg::Disconnected {
                is_error: true,
                message: errors::translate_ipc_error(&code, &message, &[]),
            }
        }
        Err(e) => {
            let (is_error, message) = errors::translate_disconnect_error(&e);
            PollMsg::Disconnected { is_error, message }
        }
        _ => PollMsg::Disconnected {
            is_error: true,
            message: t("Received an unexpected response from the OpenWinCache service. Try reconnecting.")
                .into(),
        },
    }
}

fn poll_telemetry_once(active_pipe: &Arc<Mutex<String>>) -> PollMsg {
    let pipe_name = active_pipe.lock().clone();
    let setup = match pipe::request(&pipe_name, &IpcRequest::GetSetupState, Duration::from_secs(2))
    {
        Ok(IpcResponse::SetupState(s)) => s,
        other => return disconnected_poll_msg(other),
    };

    let (telemetry, policy, rules) = if setup.running {
        let t = match pipe::request(&pipe_name, &IpcRequest::GetTelemetry, Duration::from_secs(2))
        {
            Ok(IpcResponse::Telemetry(t)) => Some(t),
            _ => None,
        };
        let pol = match pipe::request(&pipe_name, &IpcRequest::GetPolicy, Duration::from_secs(2)) {
            Ok(IpcResponse::Policy { profile, policy }) => Some((profile, policy)),
            _ => None,
        };
        let r = match pipe::request(&pipe_name, &IpcRequest::ListRules, Duration::from_secs(2)) {
            Ok(IpcResponse::Rules(r)) => r,
            _ => vec![],
        };
        (t, pol, r)
    } else {
        (None, None, vec![])
    };

    PollMsg::Connected { setup, telemetry, policy, rules }
}

fn poll_storage_once(pipe_name: &str) -> PollMsg {
    let disks = match pipe::request(pipe_name, &IpcRequest::ListDisks, Duration::from_secs(3)) {
        Ok(IpcResponse::Disks(d)) => Some(d),
        _ => None,
    };
    let volumes = match pipe::request(pipe_name, &IpcRequest::ListVolumes, Duration::from_secs(3)) {
        Ok(IpcResponse::Volumes(v)) => Some(v),
        _ => None,
    };
    let partitions =
        match pipe::request(pipe_name, &IpcRequest::ListPartitions, Duration::from_secs(3)) {
            Ok(IpcResponse::Partitions(p)) => Some(p),
            _ => None,
        };
    PollMsg::StorageSnapshot { disks, volumes, partitions }
}

fn sync_prewarm_to_ui(a: &AppWindow, p: &PrewarmStatus) {
    let active = p.phase.is_active();
    a.set_prewarm_active(active);
    if !active {
        a.set_prewarm_cancelling(false);
    }
    match p.phase {
        PrewarmPhase::Idle => {
            a.set_prewarm_phase("idle".into());
            a.set_prewarm_progress(0.0);
            a.set_prewarm_title("".into());
            a.set_prewarm_detail("".into());
            a.set_prewarm_badge("".into());
            a.set_prewarm_badge_kind("neutral".into());
        }
        PrewarmPhase::Scanning => {
            a.set_prewarm_phase("scanning".into());
            a.set_prewarm_progress(0.0);
            a.set_prewarm_title(
                tf("Scanning \"{folder}\"", &[("folder", p.folder.as_str())]).into(),
            );
            a.set_prewarm_badge(t("Scanning").into());
            a.set_prewarm_badge_kind("accent".into());
            let detail = if p.files_scanned > 0 {
                tf(
                    "{count} files inspected — ranking highest-impact files for available cache capacity…",
                    &[("count", &p.files_scanned.to_string())],
                )
            } else {
                t("Inspecting folder contents and applying cache rules…").into()
            };
            a.set_prewarm_detail(detail.into());
        }
        PrewarmPhase::Warming => {
            let ratio = if p.total_bytes == 0 {
                1.0
            } else {
                (p.warmed_bytes as f32 / p.total_bytes as f32).clamp(0.0, 1.0)
            };
            let pct = (ratio * 100.0).round() as u32;
            a.set_prewarm_phase("warming".into());
            a.set_prewarm_progress(ratio);
            a.set_prewarm_title(
                tf("Pre-warming \"{folder}\"", &[("folder", p.folder.as_str())]).into(),
            );
            a.set_prewarm_badge(format!("{pct}%").into());
            a.set_prewarm_badge_kind("accent".into());
            let mut detail = tf(
                "{warmed} / {total} warmed  ·  {files} files selected",
                &[
                    ("warmed", &fmt_mib(p.warmed_bytes)),
                    ("total", &fmt_mib(p.total_bytes)),
                    ("files", &p.files_selected.to_string()),
                ],
            );
            if p.replaced_bytes > 0 {
                detail.push_str(&tf(
                    "  ·  {size} of older cold cache replaced",
                    &[("size", &fmt_mib(p.replaced_bytes))],
                ));
            }
            if p.capped_by_capacity && p.files_skipped > 0 {
                detail.push_str(&tf(
                    "  ·  {files} skipped to protect hot/pinned data",
                    &[("files", &p.files_skipped.to_string())],
                ));
            } else if p.already_cached_bytes > 0 {
                detail.push_str(&tf(
                    "  ·  {size} already cached",
                    &[("size", &fmt_mib(p.already_cached_bytes))],
                ));
            }
            a.set_prewarm_detail(detail.into());
        }
        PrewarmPhase::Completed => {
            a.set_prewarm_phase("completed".into());
            a.set_prewarm_progress(1.0);
            a.set_prewarm_title(
                tf(
                    "Finished pre-warming \"{folder}\"",
                    &[("folder", p.folder.as_str())],
                )
                .into(),
            );
            if p.capped_by_capacity {
                a.set_prewarm_badge(t("Smart-capped").into());
                a.set_prewarm_badge_kind("caution".into());
            } else {
                a.set_prewarm_badge(t("Completed").into());
                a.set_prewarm_badge_kind("success".into());
            }
            let detail = if p.warmed_bytes == 0 && p.already_cached_bytes > 0 {
                tf(
                    "All eligible files ({count}) were already in the SSD cache. No disk reads were needed.",
                    &[("count", &fmt_mib(p.already_cached_bytes))],
                )
            } else if p.warmed_bytes == 0 {
                t("No eligible files needed pre-warming (folder is empty or excluded by rules).").into()
            } else {
                let mut parts = Vec::new();
                if p.replaced_bytes > 0 {
                    parts.push(tf(
                        "replaced {size} of older cold cache",
                        &[("size", &fmt_mib(p.replaced_bytes))],
                    ));
                }
                if p.already_cached_bytes > 0 {
                    parts.push(tf(
                        "{size} already cached",
                        &[("size", &fmt_mib(p.already_cached_bytes))],
                    ));
                }
                if p.capped_by_capacity && p.files_skipped > 0 {
                    parts.push(tf(
                        "{files} larger or lower-priority files skipped to protect hot/pinned cache",
                        &[("files", &p.files_skipped.to_string())],
                    ));
                }
                if parts.is_empty() {
                    tf(
                        "Warmed {warmed} across {files} files into your SSD cache.",
                        &[
                            ("warmed", &fmt_mib(p.warmed_bytes)),
                            ("files", &p.files_selected.to_string()),
                        ],
                    )
                } else {
                    tf(
                        "Warmed {warmed} across {files} files ({details}).",
                        &[
                            ("warmed", &fmt_mib(p.warmed_bytes)),
                            ("files", &p.files_selected.to_string()),
                            ("details", &parts.join("; ")),
                        ],
                    )
                }
            };
            a.set_prewarm_detail(detail.into());
        }
        PrewarmPhase::Cancelled => {
            let ratio = if p.total_bytes > 0 {
                (p.warmed_bytes as f32 / p.total_bytes as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            a.set_prewarm_phase("cancelled".into());
            a.set_prewarm_progress(ratio);
            a.set_prewarm_title(
                tf(
                    "Pre-warm cancelled for \"{folder}\"",
                    &[("folder", p.folder.as_str())],
                )
                .into(),
            );
            a.set_prewarm_badge(t("Cancelled").into());
            a.set_prewarm_badge_kind("caution".into());
            let detail = if p.warmed_bytes > 0 {
                tf(
                    "{size} was warmed before cancelling and remains in your SSD cache.",
                    &[("size", &fmt_mib(p.warmed_bytes))],
                )
            } else {
                t("Stopped before any new data was cached.").into()
            };
            a.set_prewarm_detail(detail.into());
        }
        PrewarmPhase::CacheFull => {
            a.set_prewarm_phase("cache_full".into());
            a.set_prewarm_progress(0.0);
            a.set_prewarm_title(t("Cache is full of protected data").into());
            a.set_prewarm_badge(t("Protected").into());
            a.set_prewarm_badge_kind("caution".into());
            a.set_prewarm_detail(
                t("All cache space is currently held by pinned folders or actively hot files, so nothing was evicted. Clear the cache or increase its size in Storage to make room.")
                    .into(),
            );
        }
        PrewarmPhase::Failed => {
            a.set_prewarm_phase("failed".into());
            a.set_prewarm_progress(0.0);
            a.set_prewarm_title(
                tf(
                    "Pre-warm failed for \"{folder}\"",
                    &[("folder", p.folder.as_str())],
                )
                .into(),
            );
            a.set_prewarm_badge(t("Failed").into());
            a.set_prewarm_badge_kind("critical".into());
            a.set_prewarm_detail(
                p.error
                    .clone()
                    .unwrap_or_else(|| t("An I/O error occurred while reading the folder.").into())
                    .into(),
            );
        }
    }
}

fn init_wizard_defaults(
    a: &AppWindow,
    disks: &[DiskInfo],
    volumes: &[VolumeInfo],
    partitions: &[PartitionInfo],
) {
    // Pick best volume for Cache File: non-system SSD with most free space, else any SSD with >=1GB free, else largest volume
    let best_vol = volumes
        .iter()
        .filter(|v| v.is_ssd && !v.is_system && max_cache_gb_for_free(v.free_bytes) >= 1)
        .max_by_key(|v| v.free_bytes)
        .or_else(|| {
            volumes
                .iter()
                .filter(|v| v.is_ssd && max_cache_gb_for_free(v.free_bytes) >= 1)
                .max_by_key(|v| v.free_bytes)
        })
        .or_else(|| {
            volumes
                .iter()
                .filter(|v| max_cache_gb_for_free(v.free_bytes) >= 1)
                .max_by_key(|v| v.free_bytes)
        });

    let mut ssd_disk_num = -1;
    if let Some(v) = best_vol {
        let max_gb = max_cache_gb_for_free(v.free_bytes).max(1);
        ssd_disk_num = v.disk_number.map_or(-1, |n| n as i32);
        a.set_selected_volume_letter(v.drive_letter.clone().into());
        a.set_selected_ssd_disk_num(ssd_disk_num);
        a.set_cache_file_path(format!("{}\\OpenWinCache\\cache.owc", v.drive_letter).into());
        a.set_wizard_volume_total_gb(bytes_to_gb_i32(v.total_bytes));
        a.set_wizard_volume_free_gb(bytes_to_gb_i32(v.free_bytes));
        a.set_wizard_max_cache_gb(max_gb);
        a.set_wizard_cache_gb(64.min(max_gb).max(1));
    }

    if let Some(p) = partitions.iter().find(|p| p.is_opencache_gpt && !p.is_system_disk) {
        a.set_selected_part_disk(p.disk_number as i32);
        a.set_selected_part_num(p.partition_number as i32);
    }

    // Pick first eligible secondary HDD
    let best_hdd = disks
        .iter()
        .find(|d| !d.is_system_or_boot && !d.is_ssd && d.disk_number as i32 != ssd_disk_num)
        .or_else(|| {
            disks
                .iter()
                .find(|d| !d.is_system_or_boot && d.disk_number as i32 != ssd_disk_num)
        });
    if let Some(h) = best_hdd {
        let letters = h.drive_letters.join(", ");
        let lbl = if letters.is_empty() {
            tf(
                "Disk {number} — {model}",
                &[
                    ("number", &h.disk_number.to_string()),
                    ("model", h.model.as_str()),
                ],
            )
        } else {
            tf(
                "Disk {number} — {model} ({letters})",
                &[
                    ("number", &h.disk_number.to_string()),
                    ("model", h.model.as_str()),
                    ("letters", &letters),
                ],
            )
        };
        a.set_selected_hdd_disk(h.disk_number as i32);
        a.set_selected_hdd_label(lbl.into());
    }

    a.set_cache_method(0);
    a.set_wizard_priority("Balanced".into());
    a.set_wizard_write_back(false);
    a.set_wizard_step(0);
    a.set_wizard_can_cancel(false);
}

fn prefill_wizard_from_config(a: &AppWindow, cfg: &SetupConfig, volumes: &[VolumeInfo]) {
    match &cfg.cache_backend {
        CacheBackendKind::CacheFile { path } => {
            a.set_cache_method(0);
            a.set_cache_file_path(path.clone().into());
            if path.len() >= 2 && path.as_bytes()[1] == b':' {
                let letter = format!("{}:", path.chars().next().unwrap().to_ascii_uppercase());
                if let Some(v) = volumes.iter().find(|v| v.drive_letter == letter) {
                    let existing_gb = existing_cache_file_gb(path).max(cfg.cache_size_gb as i32);
                    let max_gb = max_cache_gb_with_existing(v.free_bytes, existing_gb);
                    a.set_selected_volume_letter(v.drive_letter.clone().into());
                    a.set_selected_ssd_disk_num(v.disk_number.map_or(-1, |n| n as i32));
                    a.set_wizard_volume_total_gb(bytes_to_gb_i32(v.total_bytes));
                    a.set_wizard_volume_free_gb(bytes_to_gb_i32(v.free_bytes));
                    a.set_wizard_max_cache_gb(max_gb.max(1));
                }
            }
        }
        CacheBackendKind::DedicatedPartition { disk_number, partition_number } => {
            a.set_cache_method(1);
            a.set_selected_part_disk(*disk_number as i32);
            a.set_selected_part_num(*partition_number as i32);
            a.set_selected_ssd_disk_num(*disk_number as i32);
        }
        _ => {
            a.set_cache_method(0);
        }
    }
    a.set_selected_hdd_disk(cfg.target_hdd_disk as i32);
    a.set_selected_hdd_label(cfg.target_hdd_label.clone().into());
    a.set_wizard_cache_gb((cfg.cache_size_gb as i32).max(1));
    a.set_wizard_write_back(cfg.cache_mode == CacheMode::WriteBack);
    let prio = match cfg.profile {
        WorkloadProfile::GamingAndApps => "Gaming",
        WorkloadProfile::MediaAndVideo => "Media",
        WorkloadProfile::Custom => "Custom",
        WorkloadProfile::Balanced => "Balanced",
    };
    a.set_wizard_priority(prio.into());
}

fn apply_poll(a: &AppWindow, msg: PollMsg) {
    match msg {
        PollMsg::NeedsElevation { message } => {
            a.set_connected(false);
            a.set_mode_badge("Disconnected".into());
            set_status(a, "critical", message);
            let elev = UI_SHARED.with(|cell| {
                cell.borrow().as_ref().filter(|s| !s.is_elevated).map(|s| s.elevating.clone())
            });
            if let Some(elev) = elev {
                spawn_relaunch_as_admin(a.as_weak(), elev);
            }
        }
        PollMsg::SandboxLaunchDone { ok, message } => {
            a.set_sandbox_launching(false);
            set_status(a, if ok { "success" } else { "critical" }, message);
            if !ok {
                a.set_connected(false);
            }
        }
        PollMsg::Disconnected { is_error, message } => {
            let was_connected = a.get_connected();
            a.set_connected(false);
            a.set_mode_badge("Disconnected".into());
            SPEEDUP_SMOOTHER.with(|s| s.borrow_mut().reset());
            if !a.get_sandbox_launching() {
                let keep_existing_error =
                    !was_connected && !is_error && a.get_status_visible() && a.get_status_severity() == "critical";
                if !keep_existing_error {
                    set_status(a, if is_error { "critical" } else { "info" }, message);
                }
            }
        }
        PollMsg::ActionResult { is_setup, is_policy, silent_on_ok, ok, message } => {
            if is_setup {
                a.set_wizard_busy(false);
                if ok {
                    a.set_wizard_error("".into());
                    a.set_show_wizard(false);
                    a.set_wizard_can_cancel(false);
                } else {
                    a.set_wizard_error(message.clone().into());
                }
            }
            if is_policy && ok {
                a.set_policy_dirty(false);
            }
            if !ok || !silent_on_ok {
                set_status(a, if ok { "success" } else { "critical" }, message);
            }
        }
        PollMsg::StorageSnapshot { disks, volumes, partitions } => {
            let (cur_disks, cur_cfg) = UI_SHARED.with(|cell| {
                if let Some(ref shared) = *cell.borrow() {
                    if let Some(ref v) = volumes {
                        *shared.cached_volumes.lock() = v.clone();
                    }
                    if let Some(ref d) = disks {
                        *shared.cached_disks.lock() = d.clone();
                    }
                    let d_snap = shared.cached_disks.lock().clone();
                    let v_snap = shared.cached_volumes.lock().clone();
                    let p_snap = partitions.as_deref().unwrap_or(&[]);
                    let cfg_snap = shared.last_setup_cfg.lock().clone();

                    let mut init = shared.wizard_initialized.lock();
                    if a.get_connected()
                        && !a.get_configured()
                        && !*init
                        && (!d_snap.is_empty() || !v_snap.is_empty())
                    {
                        if let Some(ref cfg) = cfg_snap {
                            prefill_wizard_from_config(a, cfg, &v_snap);
                        } else {
                            init_wizard_defaults(a, &d_snap, &v_snap, p_snap);
                        }
                        *init = true;
                    }
                    (d_snap, cfg_snap)
                } else {
                    (disks.clone().unwrap_or_default(), None)
                }
            });

            if let Some(ref volumes) = volumes {
                let vol_rows: Vec<VolumeRow> = volumes
                    .iter()
                    .map(|v| {
                        let used_ratio = if v.total_bytes == 0 {
                            0.0
                        } else {
                            (v.total_bytes.saturating_sub(v.free_bytes)) as f32 / v.total_bytes as f32
                        };
                        VolumeRow {
                            letter: v.drive_letter.clone().into(),
                            label: v.label.clone().into(),
                            filesystem: v.filesystem.clone().into(),
                            disk_number: v.disk_number.map_or(-1, |n| n as i32),
                            disk_model: v.disk_model.clone().into(),
                            total_gb: bytes_to_gb_i32(v.total_bytes),
                            free_gb: bytes_to_gb_i32(v.free_bytes),
                            max_cache_gb: max_cache_gb_with_existing(
                                v.free_bytes,
                                saved_cache_gb_on_volume(cur_cfg.as_ref(), &v.drive_letter),
                            ),
                            used_ratio,
                            is_ssd: v.is_ssd,
                            is_system: v.is_system,
                            is_virtual: v.is_virtual,
                        }
                    })
                    .collect();
                a.set_volumes(ModelRc::from(Rc::new(VecModel::from(vol_rows))));
            }

            if let Some(ref partitions) = partitions {
                let part_rows: Vec<PartitionRow> = partitions
                    .iter()
                    .map(|p| PartitionRow {
                        disk_number: p.disk_number as i32,
                        disk_model: p.disk_model.clone().into(),
                        partition_number: p.partition_number as i32,
                        size_gb: bytes_to_gb_i32(p.size_bytes),
                        is_opencache_gpt: p.is_opencache_gpt,
                        is_system: p.is_system_disk,
                        is_ssd: p.is_ssd,
                        is_virtual: p.is_virtual,
                        label: p.label.clone().into(),
                        eligible: p.is_opencache_gpt && !p.is_system_disk,
                    })
                    .collect();
                a.set_partitions(ModelRc::from(Rc::new(VecModel::from(part_rows))));
            }

            if let Some(ref disks) = disks {
                let disk_rows: Vec<DiskRow> = disks
                    .iter()
                    .map(|d| DiskRow {
                        number: d.disk_number as i32,
                        model: d.model.clone().into(),
                        size: fmt_disk_size(d.size_bytes).into(),
                        size_gb: bytes_to_gb_i32(d.size_bytes),
                        bus: if d.bus_type.is_empty() {
                            "Storage".into()
                        } else {
                            d.bus_type.clone().into()
                        },
                        letters: d.drive_letters.join(", ").into(),
                        is_ssd: d.is_ssd,
                        is_system: d.is_system_or_boot,
                        is_offline: d.is_offline,
                        is_virtual: d.is_virtual,
                        status: format!(
                            "{}{}",
                            if d.is_system_or_boot {
                                t("System/Protected")
                            } else if d.is_virtual {
                                if d.is_ssd { t("Virtual SSD") } else { t("Virtual HDD") }
                            } else if d.is_ssd {
                                "SSD"
                            } else {
                                "HDD"
                            },
                            if d.is_offline { t(" (Offline)") } else { "" }
                        )
                        .into(),
                    })
                    .collect();
                a.set_disks(ModelRc::from(Rc::new(VecModel::from(disk_rows))));
            }

            let allowed_drives = errors::cached_drive_letters(&cur_disks, cur_cfg.as_ref());
            a.set_cached_drive_hint(errors::format_drive_list(&allowed_drives).into());
            a.set_cached_drive_example(
                allowed_drives
                    .first()
                    .map_or_else(|| r"D:\Games\MyGame".into(), |d| format!(r"{d}\Games\MyGame"))
                    .into(),
            );
        }
        PollMsg::Connected { setup, telemetry, policy, rules } => {
            let was_connected = a.get_connected();
            a.set_connected(true);
            if !was_connected && a.get_status_severity() == "info" {
                clear_status(a);
            }
            a.set_configured(setup.configured && setup.running);
            a.set_service_starting(setup.starting);
            a.set_mode_badge(
                match setup.service_mode {
                    ServiceMode::Sandbox => "SANDBOX",
                    ServiceMode::Production => "PRODUCTION",
                }
                .into(),
            );

            let (cur_disks, cur_volumes, trigger_auto_elevate, new_setup_err) = UI_SHARED.with(|cell| {
                if let Some(ref shared) = *cell.borrow() {
                    *shared.last_setup_cfg.lock() = setup.config.clone();

                    let d_snap = shared.cached_disks.lock().clone();
                    let v_snap = shared.cached_volumes.lock().clone();

                    let mut init = shared.wizard_initialized.lock();
                    if !setup.running && !*init && (!d_snap.is_empty() || !v_snap.is_empty()) {
                        if let Some(ref cfg) = setup.config {
                            prefill_wizard_from_config(a, cfg, &v_snap);
                            if setup.last_error.is_some() && !setup.starting {
                                a.set_wizard_step(4);
                            }
                        } else {
                            init_wizard_defaults(a, &d_snap, &v_snap, &[]);
                        }
                        *init = true;
                    }
                    let mut last_err = shared.last_seen_setup_error.lock();
                    let err_changed = if setup.running || setup.starting {
                        *last_err = None;
                        None
                    } else if *last_err != setup.last_error {
                        *last_err = setup.last_error.clone();
                        setup.last_error.clone()
                    } else {
                        None
                    };
                    let elev_arc = if setup.service_mode == ServiceMode::Production
                        && !shared.is_elevated
                        && !shared.auto_elevate_attempted.swap(true, Ordering::SeqCst)
                    {
                        Some(shared.elevating.clone())
                    } else {
                        None
                    };
                    (d_snap, v_snap, elev_arc, err_changed)
                } else {
                    (Vec::new(), Vec::new(), None, None)
                }
            });

            if let Some(elev_arc) = trigger_auto_elevate {
                spawn_relaunch_as_admin(a.as_weak(), elev_arc);
            }

            let allowed_drives = errors::cached_drive_letters(&cur_disks, setup.config.as_ref());
            a.set_cached_drive_hint(errors::format_drive_list(&allowed_drives).into());
            a.set_cached_drive_example(
                allowed_drives
                    .first()
                    .map_or_else(|| r"D:\Games\MyGame".into(), |d| format!(r"{d}\Games\MyGame"))
                    .into(),
            );

            if let Some(ref err) = new_setup_err {
                if !setup.running && !a.get_wizard_busy() {
                    a.set_wizard_error(errors::translate_last_setup_error(err).into());
                    if setup.config.is_some() && a.get_wizard_step() == 0 {
                        a.set_wizard_step(4);
                    }
                }
            }

            let volumes = &cur_volumes;

            // Active config summary
            if let Some(ref cfg) = setup.config {
                let ssd_summary = match &cfg.cache_backend {
                    CacheBackendKind::CacheFile { path } => {
                        tf("SSD Cache File ({path})", &[("path", path.as_str())])
                    }
                    CacheBackendKind::DedicatedPartition { disk_number, partition_number } => tf(
                        "SSD Partition (Disk {disk_number} Part {partition_number})",
                        &[
                            ("disk_number", &disk_number.to_string()),
                            ("partition_number", &partition_number.to_string()),
                        ],
                    ),
                    CacheBackendKind::VirtualMemory => t("Virtual SSD (In-Memory)").into(),
                    CacheBackendKind::VirtualTempFile => t("Virtual SSD (Temp File)").into(),
                };
                let hdd_summary = if cfg.target_hdd_label.is_empty() {
                    tf(
                        "Disk {number}",
                        &[("number", &cfg.target_hdd_disk.to_string())],
                    )
                } else {
                    cfg.target_hdd_label.clone()
                };
                a.set_ssd_summary(ssd_summary.clone().into());
                a.set_hdd_summary(hdd_summary.clone().into());
                a.set_active_topology(format!("{ssd_summary}\n-> {hdd_summary}").into());
                a.set_active_backend_detail(
                    tf(
                        "Allocated size: {gb} GB",
                        &[("gb", &cfg.cache_size_gb.max(1).to_string())],
                    )
                    .into(),
                );
                let is_part =
                    matches!(cfg.cache_backend, CacheBackendKind::DedicatedPartition { .. });
                a.set_is_partition_backend(is_part);
                a.set_active_cache_gb((cfg.cache_size_gb as i32).max(1));

                // Max resize bound based on host volume if CacheFile (accounts for existing file + 5 GB reserve).
                let mut max_resize = (cfg.cache_size_gb as i32).max(1);
                if let CacheBackendKind::CacheFile { path } = &cfg.cache_backend {
                    if path.len() >= 2 && path.as_bytes()[1] == b':' {
                        let letter =
                            format!("{}:", path.chars().next().unwrap().to_ascii_uppercase());
                        if let Some(v) = volumes.iter().find(|v| v.drive_letter == letter) {
                            let existing_gb =
                                existing_cache_file_gb(path).max(cfg.cache_size_gb as i32);
                            max_resize =
                                max_cache_gb_with_existing(v.free_bytes, existing_gb).max(1);
                        }
                    }
                } else if setup.service_mode == ServiceMode::Sandbox {
                    max_resize = 256;
                }
                a.set_max_resize_gb(max_resize);
                if a.get_active_nav() != 3 {
                    a.set_resize_gb((cfg.cache_size_gb as i32).clamp(1, max_resize));
                } else if a.get_resize_gb() > max_resize {
                    a.set_resize_gb(max_resize);
                }
            }

            if let Some(t) = telemetry {
                a.set_is_write_back(t.cache_mode == CacheMode::WriteBack);
                a.set_cache_mode_label(
                    match t.cache_mode {
                        CacheMode::WriteThrough => crate::i18n::t("Write-Through"),
                        CacheMode::WriteBack => crate::i18n::t("Write-Back"),
                    }
                    .into(),
                );
                a.set_iscsi_endpoint(
                    tf(
                        "{endpoint} ({sessions} active)",
                        &[
                            ("endpoint", t.iscsi_endpoint.as_str()),
                            ("sessions", &t.iscsi_connected_sessions.to_string()),
                        ],
                    )
                    .into(),
                );
                a.set_uptime_text(fmt_uptime(t.uptime_secs).into());
                a.set_hit_rate_pct(t.hit_rate_pct as f32);
                a.set_hit_rate_text(format!("{:.1}%", t.hit_rate_pct).into());
                a.set_cache_usage_text(
                    format!(
                        "{} / {}",
                        fmt_mib(t.cache_used_bytes),
                        fmt_mib(t.cache_capacity_bytes)
                    )
                    .into(),
                );
                let ratio = if t.cache_capacity_bytes == 0 {
                    0.0
                } else {
                    t.cache_used_bytes as f32 / t.cache_capacity_bytes as f32
                };
                a.set_cache_usage_ratio(ratio);
                a.set_io_ssd_text(
                    tf(
                        "Read: {read}  |  Written (Wear): {written}",
                        &[
                            ("read", &fmt_mib(t.bytes_read_from_ssd)),
                            ("written", &fmt_mib(t.bytes_written_to_ssd)),
                        ],
                    )
                    .into(),
                );
                a.set_io_hdd_text(
                    tf(
                        "Read: {read}  |  Written: {written}",
                        &[
                            ("read", &fmt_mib(t.bytes_read_from_hdd)),
                            ("written", &fmt_mib(t.bytes_written_to_hdd)),
                        ],
                    )
                    .into(),
                );
                let now = Instant::now();
                if let Some(speedup) = SPEEDUP_SMOOTHER.with(|s| {
                    s.borrow_mut().observe(t.hdd_latency_ewma_us, t.ssd_latency_ewma_us, now)
                }) {
                    a.set_latency_speedup_text(speedup.into());
                }
                a.set_latency_text(
                    tf(
                        "HDD EWMA: {hdd} us  |  SSD EWMA: {ssd} us",
                        &[
                            ("hdd", &t.hdd_latency_ewma_us.to_string()),
                            ("ssd", &t.ssd_latency_ewma_us.to_string()),
                        ],
                    )
                    .into(),
                );
                a.set_journal_text(
                    format!(
                        "{} / {} ({:.1}%)",
                        fmt_mib(t.dirty_bytes),
                        fmt_mib(t.journal_capacity_bytes),
                        t.journal_fill_pct
                    )
                    .into(),
                );
                a.set_journal_ratio((t.journal_fill_pct / 100.0) as f32);
                a.set_counters_text(
                    tf(
                        "Hits: {hits}  |  Misses: {misses}  |  Dirty Hits: {dirty}  |  Evictions: {evictions}  |  Bypasses: {bypasses}",
                        &[
                            ("hits", &t.read_hits.to_string()),
                            ("misses", &t.read_misses.to_string()),
                            ("dirty", &t.dirty_hits.to_string()),
                            ("evictions", &t.evictions.to_string()),
                            ("bypasses", &t.sequential_bypasses.to_string()),
                        ],
                    )
                    .into(),
                );
                sync_prewarm_to_ui(a, &t.prewarm);
            }

            if let Some((profile, pol)) = policy {
                UI_SHARED.with(|cell| {
                    if let Some(ref shared) = *cell.borrow() {
                        *shared.last_policy.lock() = Some((profile, pol.clone()));
                    }
                });
                if !a.get_policy_dirty() {
                    sync_policy_to_ui(a, profile, &pol);
                }
            }

            let rule_rows: Vec<RuleRow> = rules
                .into_iter()
                .map(|r| {
                    let (kind, target) = match r.kind {
                        CacheRuleKind::ExcludeExtension(e) => ("Exclude Ext", e),
                        CacheRuleKind::ExcludeFolder(p) => ("Exclude Dir", p),
                        CacheRuleKind::PinFolder(p) => ("Pin Dir", p),
                    };
                    RuleRow {
                        id: r.id as i32,
                        kind: SharedString::from(kind),
                        target: SharedString::from(target),
                        enabled: r.enabled,
                    }
                })
                .collect();
            a.set_rules(ModelRc::from(Rc::new(VecModel::from(rule_rows))));
        }
    }
}

// ════════════════════════════════════════════════════════════════════
//  In-app updater & "What's new" release notes integration
// ════════════════════════════════════════════════════════════════════

struct UpdaterRuntime {
    state_path: PathBuf,
    state: updater::state::UiUpdateState,
    current_version: updater::version::AppVersion,
    available: Option<updater::version::AvailableUpdate>,
    downloaded_installer: Option<(String, PathBuf)>,
    /// SHA-256 the downloaded installer was verified against; checked again right before launch.
    downloaded_installer_sha256: Option<String>,
    release_notes_url: String,
    checking: bool,
    downloading: bool,
    launching: bool,
    download_cancel: Arc<AtomicBool>,
    persist: bool,
}

impl UpdaterRuntime {
    fn init(persist: bool) -> Self {
        let state_path = updater::state::default_state_path();
        let current_version = updater::current_version();
        let state = if persist {
            updater::state::load_state(&state_path)
        } else {
            updater::state::UiUpdateState::default()
        };
        let release_notes_url = updater::release_tag_url(&current_version);
        UpdaterRuntime {
            state_path,
            state,
            current_version,
            available: None,
            downloaded_installer: None,
            downloaded_installer_sha256: None,
            release_notes_url,
            checking: false,
            downloading: false,
            launching: false,
            download_cancel: Arc::new(AtomicBool::new(false)),
            persist,
        }
    }

    fn save(&self) {
        if self.persist {
            if let Err(e) = updater::state::save_state(&self.state_path, &self.state) {
                eprintln!("[openwincache-ui] Failed to save ui-state.json: {e}");
            }
        }
    }
}

fn note_blocks_to_model(md: &str) -> ModelRc<ReleaseNoteBlock> {
    let rows: Vec<ReleaseNoteBlock> = updater::notes::parse_markdown_notes(md)
        .into_iter()
        .map(|b| ReleaseNoteBlock {
            kind: b.kind.as_str().into(),
            lead: b.lead.into(),
            text: b.text.into(),
        })
        .collect();
    ModelRc::from(Rc::new(VecModel::from(rows)))
}

fn apply_available_update_to_ui(
    a: &AppWindow,
    upd: Option<&updater::version::AvailableUpdate>,
    state: &updater::state::UiUpdateState,
    downloaded_installer: Option<&(String, PathBuf)>,
    checked_now: bool,
) {
    a.set_update_last_checked(updater::fmt_last_checked(state.last_check_unix_secs).into());
    a.set_update_error("".into());
    if let Some(u) = upd {
        let ver_str = u.version.to_string();
        let ready = downloaded_installer
            .is_some_and(|(v, p)| v == &ver_str && p.is_file());
        a.set_available_version(ver_str.into());
        a.set_available_title(u.title.clone().into());
        a.set_available_date(updater::notes::format_release_date(&u.published_at).into());
        a.set_available_is_prerelease(u.is_prerelease);
        a.set_available_has_installer(u.installer.is_some());
        a.set_available_size(
            u.installer
                .as_ref()
                .filter(|i| i.size_bytes > 0)
                .map(|i| updater::fmt_download_size(i.size_bytes))
                .unwrap_or_default()
                .into(),
        );
        a.set_available_notes(note_blocks_to_model(&u.body));
        a.set_update_phase(if ready { "ready" } else { "available" }.into());
        a.set_update_banner_visible(!state.is_banner_dismissed(&u.version));
    } else {
        a.set_available_version("".into());
        a.set_available_title("".into());
        a.set_available_date("".into());
        a.set_available_is_prerelease(false);
        a.set_available_has_installer(false);
        a.set_available_size("".into());
        a.set_available_notes(ModelRc::from(Rc::new(VecModel::<ReleaseNoteBlock>::default())));
        a.set_update_banner_visible(false);
        a.set_update_phase(if checked_now { "up-to-date" } else { "idle" }.into());
    }
}

fn apply_release_notes_data_to_ui(a: &AppWindow, data: &updater::state::ReleaseNotesData) {
    a.set_release_notes_version(format!("v{}", data.version).into());
    let clean_title = data.title.trim();
    let redundant = clean_title.is_empty()
        || clean_title.eq_ignore_ascii_case(&format!("OpenWinCache {}", data.version))
        || clean_title.eq_ignore_ascii_case(&format!("OpenWinCache v{}", data.version));
    a.set_release_notes_title(
        if redundant {
            t("What's new in OpenWinCache").into()
        } else {
            clean_title.into()
        },
    );
    a.set_release_notes_date(updater::notes::format_release_date(&data.published_at).into());
    a.set_release_notes_is_prerelease(data.is_prerelease);
    a.set_release_notes_loading(false);
    a.set_release_notes_error("".into());
    a.set_release_notes_blocks(note_blocks_to_model(&data.body));
}

fn open_current_release_notes_modal(
    a: &AppWindow,
    rt: &Arc<Mutex<UpdaterRuntime>>,
    allow_network: bool,
    simulated: bool,
) {
    let (current, local, fallback_url) = {
        let mut g = rt.lock();
        let cur = g.current_version.clone();
        let local = if simulated {
            let sim = updater::simulated_update(&cur);
            Some(updater::state::ReleaseNotesData {
                version: cur.to_string(),
                title: t("What's new in OpenWinCache").into(),
                published_at: sim.published_at,
                body: sim.body.replace(&sim.version.to_string(), &cur.to_string()),
                html_url: updater::release_tag_url(&cur),
                is_prerelease: cur.is_prerelease(),
            })
        } else {
            updater::resolve_local_release_notes(&g.state, &cur)
        };
        let url = local
            .as_ref()
            .map(|d| d.html_url.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| updater::release_tag_url(&cur));
        g.release_notes_url = url.clone();
        // Record version seen immediately so alt-F4 won't keep popping up the same dialog.
        g.state.last_seen_version = Some(cur.to_string());
        g.save();
        (cur, local, url)
    };

    a.set_release_notes_open(true);
    if let Some(data) = local {
        apply_release_notes_data_to_ui(a, &data);
        return;
    }

    a.set_release_notes_version(format!("v{current}").into());
    a.set_release_notes_title(t("What's new in OpenWinCache").into());
    a.set_release_notes_date("".into());
    a.set_release_notes_is_prerelease(current.is_prerelease());
    a.set_release_notes_blocks(ModelRc::from(Rc::new(VecModel::<ReleaseNoteBlock>::default())));
    a.set_release_notes_error("".into());

    if !allow_network {
        a.set_release_notes_loading(false);
        return;
    }

    a.set_release_notes_loading(true);
    let weak = a.as_weak();
    let rt_bg = rt.clone();
    let _ = std::thread::Builder::new().name("owc-release-notes".into()).spawn(move || {
        let res = updater::fetch_release_notes_for_version(&current);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(win) = weak.upgrade() {
                match res {
                    Ok(data) => {
                        {
                            let mut g = rt_bg.lock();
                            if !data.html_url.is_empty() {
                                g.release_notes_url = data.html_url.clone();
                            }
                        }
                        apply_release_notes_data_to_ui(&win, &data);
                    }
                    Err(err) => {
                        {
                            let mut g = rt_bg.lock();
                            g.release_notes_url = fallback_url;
                        }
                        win.set_release_notes_loading(false);
                        win.set_release_notes_error(err.into());
                    }
                }
            }
        });
    });
}

fn init_updater_ui(
    a: &AppWindow,
    rt: &Arc<Mutex<UpdaterRuntime>>,
    simulate_update: bool,
    force_show_notes: bool,
    allow_network: bool,
) {
    let should_auto_show_notes = {
        let mut g = rt.lock();
        let cur = g.current_version.clone();
        let (channel, pinned_now) = g.state.ensure_channel_pinned(&cur);
        let mut needs_save = pinned_now;
        a.set_app_version(cur.to_string().into());
        a.set_app_is_prerelease(cur.is_prerelease());
        a.set_update_channel(channel.as_code().into());
        a.set_auto_check_updates(g.state.auto_check);
        a.set_update_last_checked(updater::fmt_last_checked(g.state.last_check_unix_secs).into());

        if simulate_update {
            let sim = updater::simulated_update(&cur);
            g.available = Some(sim.clone());
            apply_available_update_to_ui(a, Some(&sim), &g.state, None, true);
        } else if !g.state.cached_releases.is_empty() {
            let upd = updater::version::select_update(&cur, channel, &g.state.cached_releases);
            g.available = upd.clone();
            apply_available_update_to_ui(
                a,
                upd.as_ref(),
                &g.state,
                g.downloaded_installer.as_ref(),
                g.state.last_check_unix_secs.is_some(),
            );
        }

        let show_notes = if force_show_notes {
            true
        } else if g.state.should_show_whats_new(&cur) {
            true
        } else {
            if g.state.last_seen_version.is_none() {
                g.state.mark_version_seen(&cur);
                needs_save = true;
            }
            false
        };
        if needs_save {
            g.save();
        }
        show_notes
    };

    if should_auto_show_notes {
        open_current_release_notes_modal(a, rt, allow_network, simulate_update);
    }
}

fn run_update_check(
    rt: &Arc<Mutex<UpdaterRuntime>>,
    weak: &slint::Weak<AppWindow>,
    is_manual: bool,
) {
    let (mut state_snapshot, current) = {
        let mut g = rt.lock();
        if g.checking || g.downloading || g.launching {
            return;
        }
        g.checking = true;
        (g.state.clone(), g.current_version.clone())
    };

    if is_manual {
        let w = weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(a) = w.upgrade() {
                a.set_update_phase("checking".into());
                a.set_update_error("".into());
            }
        });
    }

    // A panic while parsing a release response must not leave `checking` set forever.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        updater::check_for_updates(&mut state_snapshot, &current)
    }))
    .unwrap_or_else(|_| Err(t("The update check failed unexpectedly.").to_string()));

    let (ok_update, saved_state, downloaded, skip_ui_update) = {
        let mut g = rt.lock();
        g.checking = false;
        let busy = g.downloading || g.launching;
        match &result {
            Ok(_) => {
                // Preserve any user changes (such as a channel switch) made while the network
                // request was in flight, and always recompute strictly against the current channel.
                g.state.cached_releases = state_snapshot.cached_releases;
                g.state.github_etag = state_snapshot.github_etag;
                g.state.last_check_unix_secs = state_snapshot.last_check_unix_secs;
                let ch = g.state.effective_channel(&g.current_version);
                g.available =
                    updater::version::select_update(&g.current_version, ch, &g.state.cached_releases);
                g.save();
                (Ok(g.available.clone()), g.state.clone(), g.downloaded_installer.clone(), busy)
            }
            Err(e) => (Err(e.clone()), g.state.clone(), g.downloaded_installer.clone(), busy),
        }
    };

    if skip_ui_update {
        return;
    }

    let w = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(a) = w.upgrade() {
            match ok_update {
                Ok(upd) => {
                    apply_available_update_to_ui(
                        &a,
                        upd.as_ref(),
                        &saved_state,
                        downloaded.as_ref(),
                        true,
                    );
                }
                Err(err) => {
                    if is_manual {
                        a.set_update_phase("error".into());
                        a.set_update_error(err.into());
                    }
                }
            }
        }
    });
}

fn spawn_open_url(url: String) {
    let _ = std::thread::Builder::new().name("owc-open-url".into()).spawn(move || {
        if let Err(e) = updater::http::open_url_in_browser(&url) {
            eprintln!("[openwincache-ui] Failed to open URL {url}: {e}");
        }
    });
}

fn spawn_launch_installer(
    rt: Arc<Mutex<UpdaterRuntime>>,
    weak: slint::Weak<AppWindow>,
    exe_path: PathBuf,
    expected_sha256: String,
) {
    // Guard against double-clicks while Setup is launching, and save pending release notes before
    // launching Setup so the updated build shows them offline.
    {
        let mut g = rt.lock();
        if g.launching {
            return;
        }
        g.launching = true;
        if let Some(ref u) = g.available {
            g.state.pending_release_notes = Some(updater::state::ReleaseNotesData {
                version: u.version.to_string(),
                title: u.title.clone(),
                published_at: u.published_at.clone(),
                body: u.body.clone(),
                html_url: u.html_url.clone(),
                is_prerelease: u.is_prerelease,
            });
            g.save();
        }
    }

    if let Some(a) = weak.upgrade() {
        a.set_update_phase("launching".into());
    }

    let rt_done = rt.clone();
    let weak_err = weak.clone();
    let spawned = std::thread::Builder::new().name("owc-launch-setup".into()).spawn(move || {
        let res = std::panic::catch_unwind(|| updater::http::launch_installer(&exe_path, &expected_sha256))
            .unwrap_or_else(|_| Err(t("Setup could not be started (internal error).").to_string()));
        if !matches!(res, Ok(updater::http::LaunchOutcome::Launched)) {
            rt_done.lock().launching = false;
        }
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(a) = weak.upgrade() {
                match res {
                    Ok(updater::http::LaunchOutcome::Launched) => {
                        let _ = slint::quit_event_loop();
                    }
                    Ok(updater::http::LaunchOutcome::Cancelled) => {
                        a.set_update_phase("ready".into());
                        set_status(
                            &a,
                            "info",
                            t("Setup prompt was cancelled. Select Install now whenever you're ready."),
                        );
                    }
                    Err(e) => {
                        a.set_update_phase("ready".into());
                        set_status(&a, "critical", e);
                    }
                }
            }
        });
    });
    if let Err(e) = spawned {
        rt.lock().launching = false;
        if let Some(a) = weak_err.upgrade() {
            a.set_update_phase("ready".into());
            set_status(&a, "critical", e.to_string());
        }
    }
}

fn spawn_update_download(rt: Arc<Mutex<UpdaterRuntime>>, weak: slint::Weak<AppWindow>) {
    let (update, cancel_flag) = {
        let mut g = rt.lock();
        if g.downloading || g.launching {
            return;
        }
        let Some(u) = g.available.clone() else {
            return;
        };
        g.downloading = true;
        g.download_cancel.store(false, Ordering::SeqCst);
        (u, g.download_cancel.clone())
    };

    if let Some(a) = weak.upgrade() {
        a.set_update_phase("downloading".into());
        a.set_download_progress(0.0);
        a.set_download_detail(t("Connecting to GitHub…").into());
        a.set_update_error("".into());
    }

    let rt_spawn = rt.clone();
    let weak_spawn = weak.clone();
    let spawned = std::thread::Builder::new().name("owc-update-dl".into()).spawn(move || {
        let mut last_ui_tick = Instant::now() - Duration::from_secs(1);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        updater::download_and_verify_update(&update, &cancel_flag, |stage| match stage {
            updater::DownloadStage::Downloading { downloaded, total } => {
                if last_ui_tick.elapsed() < Duration::from_millis(80) && downloaded < total {
                    return;
                }
                last_ui_tick = Instant::now();
                let ratio = if total > 0 {
                    (downloaded as f32 / total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let detail = if total > 0 {
                    let pct = (ratio * 100.0).round() as u32;
                    format!(
                        "{} / {}  ·  {}%",
                        updater::fmt_download_size(downloaded),
                        updater::fmt_download_size(total),
                        pct
                    )
                } else {
                    tf(
                        "Downloaded {size}…",
                        &[("size", &updater::fmt_download_size(downloaded))],
                    )
                };
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(a) = w.upgrade() {
                        a.set_update_phase("downloading".into());
                        a.set_download_progress(ratio);
                        a.set_download_detail(detail.into());
                    }
                });
            }
            updater::DownloadStage::Verifying => {
                let w = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(a) = w.upgrade() {
                        a.set_update_phase("verifying".into());
                        a.set_download_progress(1.0);
                    }
                });
            }
        })
        }))
        .unwrap_or_else(|_| Err(t("The update download failed unexpectedly.").to_string()));

        let cancelled = cancel_flag.load(Ordering::Relaxed);
        {
            let mut g = rt.lock();
            g.downloading = false;
            if let Ok((ref path, ref sha)) = res {
                g.downloaded_installer = Some((update.version.to_string(), path.clone()));
                g.downloaded_installer_sha256 = Some(sha.clone());
            }
        }

        let w = weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(a) = w.upgrade() {
                match res {
                    Ok(_) => {
                        a.set_update_phase("ready".into());
                        a.set_download_progress(1.0);
                        a.set_download_detail("".into());
                    }
                    Err(e) if cancelled => {
                        a.set_update_phase("available".into());
                        a.set_download_progress(0.0);
                        a.set_download_detail("".into());
                        set_status(&a, "info", e);
                    }
                    Err(e) => {
                        a.set_update_phase("available".into());
                        a.set_download_progress(0.0);
                        a.set_download_detail("".into());
                        set_status(&a, "critical", e);
                    }
                }
            }
        });
    });
    if let Err(e) = spawned {
        rt_spawn.lock().downloading = false;
        if let Some(a) = weak_spawn.upgrade() {
            a.set_update_phase("available".into());
            a.set_download_progress(0.0);
            a.set_download_detail("".into());
            set_status(&a, "critical", e.to_string());
        }
    }
}

fn wire_updater_callbacks(
    app: &AppWindow,
    rt: Arc<Mutex<UpdaterRuntime>>,
    nudge: Arc<Nudge>,
    manual_flag: Arc<AtomicBool>,
) {
    {
        let n = nudge.clone();
        let mf = manual_flag.clone();
        app.on_check_for_updates(move || {
            mf.store(true, Ordering::SeqCst);
            n.notify();
        });
    }
    {
        let w = app.as_weak();
        let rt_ch = rt.clone();
        let n = nudge.clone();
        let mf = manual_flag.clone();
        app.on_set_update_channel(move |code| {
            let channel = updater::version::ReleaseChannel::from_code(code.as_str());
            let (upd, state_snap, dl_snap, need_fetch) = {
                let mut g = rt_ch.lock();
                if g.downloading || g.launching {
                    return;
                }
                g.state.channel = Some(channel);
                g.state.dismissed_version = None;
                let upd = updater::version::select_update(
                    &g.current_version,
                    channel,
                    &g.state.cached_releases,
                );
                g.available = upd.clone();
                g.save();
                let need_fetch = g.state.cached_releases.is_empty();
                (upd, g.state.clone(), g.downloaded_installer.clone(), need_fetch)
            };
            if let Some(a) = w.upgrade() {
                a.set_update_channel(channel.as_code().into());
                apply_available_update_to_ui(
                    &a,
                    upd.as_ref(),
                    &state_snap,
                    dl_snap.as_ref(),
                    !need_fetch,
                );
            }
            if need_fetch {
                mf.store(true, Ordering::SeqCst);
                n.notify();
            }
        });
    }
    {
        let rt_ac = rt.clone();
        app.on_set_auto_check_updates(move |enabled| {
            let mut g = rt_ac.lock();
            g.state.auto_check = enabled;
            g.save();
        });
    }
    {
        let w = app.as_weak();
        let rt_dis = rt.clone();
        app.on_dismiss_update_banner(move || {
            {
                let mut g = rt_dis.lock();
                if let Some(ref u) = g.available {
                    g.state.dismissed_version = Some(u.version.to_string());
                    g.save();
                }
            }
            if let Some(a) = w.upgrade() {
                a.set_update_banner_visible(false);
            }
        });
    }
    {
        let w = app.as_weak();
        let rt_dl = rt.clone();
        app.on_download_update(move || {
            spawn_update_download(rt_dl.clone(), w.clone());
        });
    }
    {
        let rt_cancel = rt.clone();
        app.on_cancel_download(move || {
            rt_cancel.lock().download_cancel.store(true, Ordering::SeqCst);
        });
    }
    {
        let w = app.as_weak();
        let rt_inst = rt.clone();
        app.on_install_update(move || {
            let path = {
                let g = rt_inst.lock();
                if g.downloading || g.launching {
                    return;
                }
                let expected_ver = g.available.as_ref().map(|u| u.version.to_string());
                g.downloaded_installer
                    .as_ref()
                    .filter(|(v, p)| expected_ver.as_deref() == Some(v.as_str()) && p.is_file())
                    .map(|(_, p)| p.clone())
                    .zip(g.downloaded_installer_sha256.clone())
            };
            if let Some((exe_path, sha256)) = path {
                spawn_launch_installer(rt_inst.clone(), w.clone(), exe_path, sha256);
            } else {
                spawn_update_download(rt_inst.clone(), w.clone());
            }
        });
    }
    {
        let rt_url = rt.clone();
        app.on_open_available_release_url(move || {
            let url = {
                let g = rt_url.lock();
                g.available
                    .as_ref()
                    .map(|u| u.html_url.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| updater::RELEASES_PAGE_URL.to_string())
            };
            spawn_open_url(url);
        });
    }
    {
        let w = app.as_weak();
        let rt_rn = rt.clone();
        app.on_open_current_release_notes(move || {
            if let Some(a) = w.upgrade() {
                open_current_release_notes_modal(&a, &rt_rn, true, false);
            }
        });
    }
    {
        let w = app.as_weak();
        let rt_close = rt.clone();
        app.on_close_release_notes(move || {
            {
                let mut g = rt_close.lock();
                let cur = g.current_version.clone();
                g.state.mark_version_seen(&cur);
                g.save();
            }
            if let Some(a) = w.upgrade() {
                a.set_release_notes_open(false);
            }
        });
    }
    {
        let rt_gh = rt.clone();
        app.on_open_release_notes_github(move || {
            let url = rt_gh.lock().release_notes_url.clone();
            spawn_open_url(url);
        });
    }
    {
        app.on_open_repo_url(move || {
            spawn_open_url(updater::REPO_URL.to_string());
        });
    }
}

#[cfg(test)]
mod speedup_tests {
    use super::*;

    #[test]
    fn speedup_smoother_publishes_immediately_then_holds_for_interval_and_shows_range() {
        let mut sm = SpeedupSmoother::new();
        let t0 = Instant::now();

        // No latency yet -> "Ready" once, then silent
        assert_eq!(sm.observe(0, 0, t0), Some("Ready".into()));
        assert_eq!(sm.observe(0, 0, t0 + Duration::from_secs(1)), None);

        // First real measurement publishes immediately
        let first = sm.observe(15_000, 1_000, t0 + Duration::from_secs(2));
        assert_eq!(first, Some("~15x faster".into()));

        // Rapid fluctuations inside the 8-second refresh window do NOT jitter the UI
        for i in 1..=7 {
            let hdd = if i % 2 == 0 { 22_000 } else { 10_000 };
            assert_eq!(sm.observe(hdd, 1_000, t0 + Duration::from_secs(2 + i)), None);
        }

        // After 8 seconds, emits a calm interquartile range rather than a jumpy single tick
        let next = sm
            .observe(18_000, 1_000, t0 + Duration::from_secs(10))
            .expect("should refresh after 8s");
        assert!(next.contains('\u{2013}') && next.ends_with("x faster"), "unexpected range: {next}");
    }

    #[test]
    fn speedup_smoother_collapses_tight_window_to_single_average() {
        let mut sm = SpeedupSmoother::new();
        let t0 = Instant::now();
        let _ = sm.observe(12_000, 1_000, t0);
        for i in 1..=7 {
            assert_eq!(sm.observe(12_000 + (i % 2) * 200, 1_000, t0 + Duration::from_secs(i)), None);
        }
        let summary = sm
            .observe(12_100, 1_000, t0 + Duration::from_secs(8))
            .expect("refresh due after 8s");
        assert_eq!(summary, "~12x faster");
    }

    #[test]
    fn max_cache_gb_accounts_for_existing_file_and_5gb_reserve() {
        assert_eq!(RESERVE_GB, 5);
        // Brand-new cache file: reserves 5 GB free.
        assert_eq!(max_cache_gb_for_free(4 * GB_BYTES), 0);
        assert_eq!(max_cache_gb_for_free(5 * GB_BYTES), 0);
        assert_eq!(max_cache_gb_for_free(20 * GB_BYTES), 15);

        // Existing 10 GB cache file on a drive with only 2 GB free: keeping/shrinking up to 10 GB
        // is allowed (0 additional space needed), growing is capped at 10 GB.
        assert_eq!(max_cache_gb_with_existing(2 * GB_BYTES, 10), 10);

        // Existing 10 GB cache file on a drive with 12 GB free: 7 GB above the 5 GB reserve can
        // be used to grow up to 17 GB.
        assert_eq!(max_cache_gb_with_existing(12 * GB_BYTES, 10), 17);
    }
}

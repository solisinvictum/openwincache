#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! `openwincache-tray`: lightweight notification-area icon for OpenWinCache.
//!
//! - Shows whether caching is active (badge color + tooltip), polling the service every few
//!   seconds with two tiny read-only Named Pipe requests (works unelevated).
//! - Click opens (or raises) the desktop UI; the menu toggles "Start with Windows" and offers
//!   "Exit OpenWinCache", which closes the UI and cleanly stops the service (pending writes are
//!   flushed by the service's normal stop path).
//! - Raw Win32 only: one hidden window + one polling thread (~1-3 MB RAM, ~0% CPU).
//!
//! CLI (used by the installer): `--set-autostart on|off`, `--quit`.

mod autostart;
mod i18n;
mod icons;

use i18n::{t, tf};
use openwincache_protocol::svcctl::{self, ServiceState, SERVICE_NAME};
use openwincache_protocol::{
    instance, pipe, CacheMode, IpcRequest, IpcResponse, SetupState, TelemetrySnapshot,
    DEFAULT_PIPE_NAME,
};
use std::cell::RefCell;
use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_CANCELLED, HWND, LPARAM, LRESULT, POINT, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{
    ShellExecuteExW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP,
    NIIF_INFO, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION,
    NIN_SELECT, NOTIFYICONDATAW, NOTIFYICON_VERSION_4, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GetCursorPos, GetMessageW,
    GetSystemMetrics, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetMenuDefaultItem, SetProcessDPIAware,
    TrackPopupMenu, TranslateMessage, HICON, IDYES, MB_DEFBUTTON1, MB_ICONERROR,
    MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_SETFOREGROUND, MB_YESNO, MF_CHECKED,
    MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, SM_CXSMICON, SW_HIDE, TPM_BOTTOMALIGN,
    TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WM_APP, WM_CLOSE,
    WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION, WM_NULL, WM_QUERYENDSESSION,
    WNDCLASSW, WS_OVERLAPPED,
};

const CLASS_NAME: PCWSTR = w!("OpenWinCacheTrayWindow");
const APP_TITLE: PCWSTR = w!("OpenWinCache");
const WM_TRAYICON: u32 = WM_APP + 1;
const WM_STATUS_CHANGED: u32 = WM_APP + 2;
const WM_ACTION_DONE: u32 = WM_APP + 3;
const ICON_UID: u32 = 1;
/// `NIN_SELECT | NINF_KEY`: icon activated with the keyboard (not exported by windows-rs).
const NIN_KEYSELECT: u32 = NIN_SELECT | 0x1;

const CMD_OPEN: usize = 100;
const CMD_START: usize = 101;
const CMD_AUTOSTART: usize = 102;
const CMD_EXIT: usize = 103;

const ACTION_EXIT: usize = 1;
const ACTION_START: usize = 2;

const POLL_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Health {
    Active,
    Attention,
    Stopped,
    Error,
}

#[derive(Clone, PartialEq, Debug)]
struct Status {
    health: Health,
    service: ServiceState,
    /// First tooltip line / menu header.
    headline: String,
    /// Optional second tooltip line.
    detail: String,
}

impl Status {
    fn initial() -> Self {
        Status {
            health: Health::Attention,
            service: ServiceState::Other(0),
            headline: t("Checking OpenWinCache…").into(),
            detail: String::new(),
        }
    }
}

struct Balloon {
    title: String,
    text: String,
    warning: bool,
}

/// State shared between the poll thread / worker threads and the UI thread.
struct Shared {
    status: Mutex<Status>,
    balloon: Mutex<Option<Balloon>>,
    action_error: Mutex<Option<String>>,
    nudge: (Mutex<bool>, Condvar),
}

static SHARED: Shared = Shared {
    status: Mutex::new(Status {
        health: Health::Attention,
        service: ServiceState::Other(0),
        headline: String::new(),
        detail: String::new(),
    }),
    balloon: Mutex::new(None),
    action_error: Mutex::new(None),
    nudge: (Mutex::new(false), Condvar::new()),
};

static HWND_RAW: AtomicIsize = AtomicIsize::new(0);
/// Set while we are deliberately stopping the service so the poller doesn't warn about it.
static STOPPING_BY_US: AtomicBool = AtomicBool::new(false);
static BUSY: AtomicBool = AtomicBool::new(false);
/// Last observed write-back dirty bytes so stop tooltips accurately say whether writes are flushing.
static LAST_DIRTY_BYTES: AtomicU64 = AtomicU64::new(0);

struct TrayUi {
    hwnd: HWND,
    icons: [HICON; 4],
    taskbar_created: u32,
}

thread_local! {
    static UI: RefCell<Option<TrayUi>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_into(dst: &mut [u16], s: &str) {
    let max = dst.len().saturating_sub(1);
    let mut n = 0;
    for (i, c) in s.encode_utf16().take(max).enumerate() {
        dst[i] = c;
        n = i + 1;
    }
    dst[n] = 0;
}

fn sibling_exe(name: &str) -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// The command-line helper is elevated through UAC, so it is only taken from the directory of the
/// installed service (admin-only by construction), never from wherever this tray happens to run.
fn trusted_cli_exe() -> Result<PathBuf, String> {
    match openwincache_protocol::svcctl::trusted_install_exe("openwincache-cli.exe") {
        Ok(Some(exe)) => Ok(exe),
        Ok(None) => Err(t("OpenWinCache service is not installed").to_string()),
        Err(e) => Err(tf(
            "The OpenWinCache helper {path} is missing. Please reinstall OpenWinCache.",
            &[("path", &e.to_string())],
        )),
    }
}

fn post(msg: u32, wparam: usize) {
    let raw = HWND_RAW.load(Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            let _ = PostMessageW(HWND(raw as *mut c_void), msg, WPARAM(wparam), LPARAM(0));
        }
    }
}

fn nudge_poller() {
    let (lock, cv) = &SHARED.nudge;
    if let Ok(mut f) = lock.lock() {
        *f = true;
        cv.notify_all();
    }
}

fn message_box(hwnd: HWND, text: &str, flags: windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_STYLE) -> bool {
    let t = wide(text);
    let r = unsafe { MessageBoxW(hwnd, PCWSTR(t.as_ptr()), APP_TITLE, flags | MB_SETFOREGROUND) };
    r == IDYES
}

// ───────────────────────────────────────────────────────────── status polling

fn fmt_bytes(b: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if b as f64 >= GIB {
        format!("{:.1} GiB", b as f64 / GIB)
    } else {
        format!("{:.0} MiB", b as f64 / (1024.0 * 1024.0))
    }
}

fn running_status(setup: &SetupState, tel: Option<&TelemetrySnapshot>) -> Status {
    let drives = setup
        .config
        .as_ref()
        .map(|c| c.target_drive_letters.join(", "))
        .filter(|s| !s.is_empty());
    let headline = match drives {
        Some(d) => tf("OpenWinCache: caching {drives}", &[("drives", &d)]),
        None => t("OpenWinCache: caching active").into(),
    };
    let detail = match tel {
        Some(tel) => {
            LAST_DIRTY_BYTES.store(
                if tel.cache_mode == CacheMode::WriteBack { tel.dirty_bytes } else { 0 },
                Ordering::Relaxed,
            );
            let mode = match tel.cache_mode {
                CacheMode::WriteBack => t("Write-back"),
                CacheMode::WriteThrough => t("Write-through"),
            };
            let rate = format!("{:.0}", tel.hit_rate_pct);
            if tel.cache_mode == CacheMode::WriteBack && tel.dirty_bytes > 0 {
                tf(
                    "{mode} · {rate}% hits · {pending} pending",
                    &[
                        ("mode", mode),
                        ("rate", &rate),
                        ("pending", &fmt_bytes(tel.dirty_bytes)),
                    ],
                )
            } else {
                tf(
                    "{mode} · {rate}% hits",
                    &[("mode", mode), ("rate", &rate)],
                )
            }
        }
        None => String::new(),
    };
    Status { health: Health::Active, service: ServiceState::Running, headline, detail }
}

fn poll_status() -> Status {
    let service = match svcctl::query(SERVICE_NAME) {
        Ok(s) => s,
        Err(_) => ServiceState::Other(0),
    };
    let st = |health, headline: &str, detail: &str| Status {
        health,
        service,
        headline: headline.into(),
        detail: detail.into(),
    };
    match service {
        ServiceState::NotInstalled => {
            st(Health::Stopped, t("OpenWinCache service is not installed"), t("Reinstall OpenWinCache to enable caching"))
        }
        ServiceState::Stopped => {
            st(Health::Stopped, t("OpenWinCache is not running"), t("Open OpenWinCache to start caching"))
        }
        ServiceState::StartPending => st(Health::Attention, t("OpenWinCache is starting…"), ""),
        ServiceState::StopPending => {
            let dirty = LAST_DIRTY_BYTES.load(Ordering::Relaxed);
            if dirty > 0 {
                st(
                    Health::Attention,
                    t("OpenWinCache is stopping…"),
                    &tf(
                        "Saving {size} of pending writes and disconnecting",
                        &[("size", &fmt_bytes(dirty))],
                    ),
                )
            } else {
                st(
                    Health::Attention,
                    t("OpenWinCache is stopping…"),
                    t("Saving cache metadata and disconnecting"),
                )
            }
        }
        ServiceState::Running | ServiceState::Other(_) => {
            match pipe::request(DEFAULT_PIPE_NAME, &IpcRequest::GetSetupState, Duration::from_secs(2)) {
                Ok(IpcResponse::SetupState(setup)) if setup.running => {
                    let tel = match pipe::request(
                        DEFAULT_PIPE_NAME,
                        &IpcRequest::GetTelemetry,
                        Duration::from_secs(2),
                    ) {
                        Ok(IpcResponse::Telemetry(t)) => Some(t),
                        _ => None,
                    };
                    running_status(&setup, tel.as_ref())
                }
                Ok(IpcResponse::SetupState(setup)) if setup.starting => st(
                    Health::Attention,
                    t("OpenWinCache is starting…"),
                    t("Waiting for your drives to be ready"),
                ),
                Ok(IpcResponse::SetupState(setup)) if !setup.configured => {
                    st(Health::Attention, t("OpenWinCache is not set up yet"), t("Click to choose a drive to speed up"))
                }
                Ok(IpcResponse::SetupState(_)) => {
                    st(Health::Error, t("OpenWinCache: caching is paused"), t("Click to see what went wrong"))
                }
                _ if service == ServiceState::Running => {
                    st(Health::Attention, t("OpenWinCache is starting…"), "")
                }
                _ => st(Health::Error, t("Can't reach the OpenWinCache service"), ""),
            }
        }
    }
}

fn spawn_poller() {
    let _ = std::thread::Builder::new().name("owc-tray-poll".into()).spawn(|| {
        let mut prev: Option<Status> = None;
        let mut was_active = false;
        let mut down_polls = 0u32;
        loop {
            let st = poll_status();
            // Warn once if caching stops unexpectedly (crash / killed) and doesn't come back quickly
            // (the SCM restarts a crashed service within seconds).
            if st.health == Health::Active {
                was_active = true;
                down_polls = 0;
            } else if was_active
                && matches!(st.health, Health::Stopped | Health::Error)
                && !STOPPING_BY_US.load(Ordering::SeqCst)
            {
                down_polls += 1;
                if down_polls == 3 {
                    was_active = false;
                    *SHARED.balloon.lock().unwrap() = Some(Balloon {
                        title: t("OpenWinCache stopped caching").into(),
                        text: t("The OpenWinCache service stopped unexpectedly. Open OpenWinCache to start it again.")
                            .into(),
                        warning: true,
                    });
                    post(WM_STATUS_CHANGED, 1);
                }
            }
            if prev.as_ref() != Some(&st) {
                *SHARED.status.lock().unwrap() = st.clone();
                prev = Some(st);
                post(WM_STATUS_CHANGED, 0);
            }
            let (lock, cv) = &SHARED.nudge;
            let mut f = lock.lock().unwrap();
            if !*f {
                f = cv.wait_timeout(f, POLL_INTERVAL).unwrap().0;
            }
            *f = false;
        }
    });
}

// ───────────────────────────────────────────────────────────── notify icon

fn icon_for(ui: &TrayUi, health: Health) -> HICON {
    ui.icons[match health {
        Health::Active => 0,
        Health::Attention => 1,
        Health::Stopped => 2,
        Health::Error => 3,
    }]
}

fn base_nid(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ICON_UID,
        ..Default::default()
    }
}

fn tooltip_text(st: &Status) -> String {
    if BUSY.load(Ordering::SeqCst) && STOPPING_BY_US.load(Ordering::SeqCst) {
        let dirty = LAST_DIRTY_BYTES.load(Ordering::Relaxed);
        return if dirty > 0 {
            tf(
                "OpenWinCache: stopping…\nSaving {size} of pending writes",
                &[("size", &fmt_bytes(dirty))],
            )
        } else {
            t("OpenWinCache: stopping…\nDisconnecting cache").into()
        };
    }
    if st.headline.is_empty() {
        return "OpenWinCache".into();
    }
    if st.detail.is_empty() {
        st.headline.clone()
    } else {
        format!("{}\n{}", st.headline, st.detail)
    }
}

fn update_icon(add: bool) {
    let st = SHARED.status.lock().unwrap().clone();
    UI.with(|cell| {
        let guard = cell.borrow();
        let Some(ui) = guard.as_ref() else { return };
        let mut nid = base_nid(ui.hwnd);
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.uCallbackMessage = WM_TRAYICON;
        let health = if BUSY.load(Ordering::SeqCst) { Health::Attention } else { st.health };
        nid.hIcon = icon_for(ui, health);
        copy_into(&mut nid.szTip, &tooltip_text(&st));
        unsafe {
            if add {
                let _ = Shell_NotifyIconW(NIM_ADD, &nid);
                nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                let _ = Shell_NotifyIconW(NIM_SETVERSION, &nid);
            } else if !Shell_NotifyIconW(NIM_MODIFY, &nid).as_bool() {
                // Explorer may have restarted without us seeing TaskbarCreated.
                let _ = Shell_NotifyIconW(NIM_ADD, &nid);
                nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                let _ = Shell_NotifyIconW(NIM_SETVERSION, &nid);
            }
        }
    });
}

fn show_balloon(b: &Balloon) {
    UI.with(|cell| {
        let guard = cell.borrow();
        let Some(ui) = guard.as_ref() else { return };
        let mut nid = base_nid(ui.hwnd);
        nid.uFlags = NIF_INFO;
        copy_into(&mut nid.szInfoTitle, &b.title);
        copy_into(&mut nid.szInfo, &b.text);
        nid.dwInfoFlags = if b.warning { NIIF_WARNING } else { NIIF_INFO };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    });
}

fn remove_icon(hwnd: HWND) {
    let nid = base_nid(hwnd);
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
}

// ───────────────────────────────────────────────────────────── actions

/// Raises the running UI, or launches it.
fn open_ui(hwnd: HWND) {
    if instance::instance_exists(instance::UI_MUTEX) {
        unsafe {
            let _ = AllowSetForegroundWindow(u32::MAX); // ASFW_ANY: let the UI take focus
        }
        instance::signal(instance::UI_SHOW_EVENT);
        return;
    }
    // An elevated tray would start the UI elevated too: then only the installed copy is trusted.
    let exe = if openwincache_protocol::pipe::is_current_process_elevated() {
        match openwincache_protocol::svcctl::trusted_install_exe("openwincache-ui.exe") {
            Ok(Some(p)) => p,
            Ok(None) => sibling_exe("openwincache-ui.exe"),
            Err(e) => {
                message_box(
                    hwnd,
                    &tf(
                        "The OpenWinCache helper {path} is missing. Please reinstall OpenWinCache.",
                        &[("path", &e.to_string())],
                    ),
                    MB_OK | MB_ICONERROR,
                );
                return;
            }
        }
    } else {
        sibling_exe("openwincache-ui.exe")
    };
    if let Err(e) = std::process::Command::new(&exe).spawn() {
        message_box(
            hwnd,
            &tf(
                "Couldn't open OpenWinCache ({path}): {error}",
                &[("path", &exe.display().to_string()), ("error", &e.to_string())],
            ),
            MB_OK | MB_ICONERROR,
        );
    }
}

/// Runs `openwincache-cli.exe <args>` through UAC and waits for it. Used only when the service's
/// security descriptor doesn't let this (unelevated) user start/stop it directly.
fn run_elevated_cli(args: &str, timeout: Duration) -> Result<(), String> {
    let exe = trusted_cli_exe()?;
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let params = wide(args);
    let verb = wide("runas");
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    match unsafe { ShellExecuteExW(&mut sei) } {
        Ok(()) => {}
        Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => {
            return Err(t("Administrator permission was not granted.").into())
        }
        Err(e) => {
            return Err(tf(
                "Couldn't run {path}: {error}",
                &[("path", &exe.display().to_string()), ("error", &e.to_string())],
            ))
        }
    }
    if sei.hProcess.is_invalid() {
        return Ok(());
    }
    let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
    let waited = unsafe { WaitForSingleObject(sei.hProcess, ms) };
    let mut code = 0u32;
    unsafe {
        let _ = GetExitCodeProcess(sei.hProcess, &mut code);
        let _ = CloseHandle(sei.hProcess);
    }
    if waited != WAIT_OBJECT_0 {
        return Ok(()); // still working in the background; the poller will show progress
    }
    match code {
        0 | 2 => Ok(()), // 2 = still finishing (timeout); the service completes on its own
        _ => Err(t("The OpenWinCache service could not be changed. See %ProgramData%\\OpenWinCache\\logs.").into()),
    }
}

fn stop_service() -> Result<(), String> {
    const TIMEOUT: Duration = Duration::from_secs(180);
    match svcctl::stop_and_wait(SERVICE_NAME, TIMEOUT) {
        // Not reaching STOPPED within the timeout only means a large write-back flush is still
        // running; the service finishes it and stops on its own.
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            run_elevated_cli("service stop --timeout 180", TIMEOUT + Duration::from_secs(10))
        }
        Err(e) => Err(tf(
            "Couldn't stop the OpenWinCache service: {error}",
            &[("error", &e.to_string())],
        )),
    }
}

fn start_service() -> Result<(), String> {
    match svcctl::start(SERVICE_NAME) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            run_elevated_cli("service start --timeout 60", Duration::from_secs(70))
        }
        Err(e) => Err(tf(
            "Couldn't start the OpenWinCache service: {error}",
            &[("error", &e.to_string())],
        )),
    }
}

fn spawn_action(action: usize, f: impl FnOnce() -> Result<(), String> + Send + 'static) {
    BUSY.store(true, Ordering::SeqCst);
    update_icon(false);
    let spawned = std::thread::Builder::new().name("owc-tray-action".into()).spawn(move || {
        // A panic in the action must still clear BUSY, or the tray ignores every click.
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
            .unwrap_or_else(|_| Err(t("The action failed unexpectedly.").to_string()));
        *SHARED.action_error.lock().unwrap_or_else(|e| e.into_inner()) = res.err();
        nudge_poller();
        post(WM_ACTION_DONE, action);
    });
    if let Err(e) = spawned {
        *SHARED.action_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.to_string());
        post(WM_ACTION_DONE, action);
    }
}

fn exit_openwincache(hwnd: HWND) {
    let service = SHARED.status.lock().unwrap().service;
    let service_active = matches!(
        service,
        ServiceState::Running | ServiceState::StartPending | ServiceState::Other(_)
    );
    if service_active
        && !message_box(
            hwnd,
            t("Exit OpenWinCache?\n\nCaching stops and any pending writes are saved to your hard drive first. Your drive keeps working normally, just without the SSD cache.\n\nOpen OpenWinCache again any time to resume caching."),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON1,
        )
    {
        return;
    }
    // Close the UI first: an open UI would notice the stopped service and start it again.
    let close_ui = || {
        instance::signal(instance::UI_EXIT_EVENT);
        for _ in 0..40 {
            if !instance::instance_exists(instance::UI_MUTEX) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    };
    if !service_active && service != ServiceState::StopPending {
        close_ui();
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
        return;
    }
    STOPPING_BY_US.store(true, Ordering::SeqCst);
    spawn_action(ACTION_EXIT, move || {
        close_ui();
        stop_service()
    });
}

fn show_menu(hwnd: HWND) {
    if BUSY.load(Ordering::SeqCst) {
        return;
    }
    let st = SHARED.status.lock().unwrap().clone();
    let autostart_on = autostart::is_enabled();
    unsafe {
        let Ok(menu) = CreatePopupMenu() else { return };
        let header = wide(if st.headline.is_empty() { "OpenWinCache" } else { &st.headline });
        let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, PCWSTR(header.as_ptr()));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let open_item = wide(t("Open OpenWinCache"));
        let _ = AppendMenuW(menu, MF_STRING, CMD_OPEN, PCWSTR(open_item.as_ptr()));
        if st.service == ServiceState::Stopped {
            let start_item = wide(t("Start caching"));
            let _ = AppendMenuW(menu, MF_STRING, CMD_START, PCWSTR(start_item.as_ptr()));
        }
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let flags = if autostart_on { MF_STRING | MF_CHECKED } else { MF_STRING };
        let autostart_item = wide(t("Start with Windows"));
        let _ = AppendMenuW(menu, flags, CMD_AUTOSTART, PCWSTR(autostart_item.as_ptr()));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let exit_item = wide(t("Exit OpenWinCache"));
        let _ = AppendMenuW(menu, MF_STRING, CMD_EXIT, PCWSTR(exit_item.as_ptr()));
        let _ = SetMenuDefaultItem(menu, CMD_OPEN as u32, 0);

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        // Required so the menu closes when the user clicks elsewhere.
        let _ = SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            None,
        )
        .0 as usize;
        let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);

        match cmd {
            CMD_OPEN => open_ui(hwnd),
            CMD_START => spawn_action(ACTION_START, start_service),
            CMD_AUTOSTART => {
                if let Err(e) = autostart::set_enabled(!autostart_on) {
                    message_box(
                        hwnd,
                        &tf(
                            "Couldn't change the startup setting: {error}",
                            &[("error", &e.to_string())],
                        ),
                        MB_OK | MB_ICONERROR,
                    );
                }
            }
            CMD_EXIT => exit_openwincache(hwnd),
            _ => {}
        }
    }
}

// ───────────────────────────────────────────────────────────── window

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let taskbar_created = UI.with(|c| c.borrow().as_ref().map_or(0, |u| u.taskbar_created));
    match msg {
        WM_TRAYICON => {
            // NOTIFYICON_VERSION_4: LOWORD(lParam) = event.
            let event = (lparam.0 as u32) & 0xFFFF;
            match event {
                NIN_SELECT | NIN_KEYSELECT => {
                    if !BUSY.load(Ordering::SeqCst) {
                        open_ui(hwnd);
                    }
                }
                WM_CONTEXTMENU => show_menu(hwnd),
                _ => {}
            }
            LRESULT(0)
        }
        WM_STATUS_CHANGED => {
            update_icon(false);
            if wparam.0 == 1 {
                if let Some(b) = SHARED.balloon.lock().unwrap().take() {
                    show_balloon(&b);
                }
            }
            LRESULT(0)
        }
        WM_ACTION_DONE => {
            BUSY.store(false, Ordering::SeqCst);
            let err = SHARED.action_error.lock().unwrap().take();
            match (wparam.0, err) {
                (ACTION_EXIT, None) => {
                    let _ = DestroyWindow(hwnd);
                }
                (ACTION_EXIT, Some(e)) => {
                    STOPPING_BY_US.store(false, Ordering::SeqCst);
                    update_icon(false);
                    message_box(hwnd, &e, MB_OK | MB_ICONERROR);
                }
                (_, Some(e)) => {
                    update_icon(false);
                    message_box(hwnd, &e, MB_OK | MB_ICONINFORMATION);
                }
                _ => update_icon(false),
            }
            LRESULT(0)
        }
        WM_QUERYENDSESSION => LRESULT(1),
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                remove_icon(hwnd);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            // From the installer (`--quit` / taskkill) or Windows: leave the service alone.
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            remove_icon(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        m if taskbar_created != 0 && m == taskbar_created => {
            update_icon(true);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn run() -> Result<(), String> {
    let _lock = match instance::acquire_instance(instance::TRAY_MUTEX, Duration::from_millis(0)) {
        Ok(instance::InstanceLock::Acquired(g)) => g,
        Ok(instance::InstanceLock::AlreadyRunning) => return Ok(()),
        Err(e) => return Err(format!("single-instance check failed: {e}")),
    };

    unsafe {
        let _ = SetProcessDPIAware();
        let hinst = GetModuleHandleW(PCWSTR::null()).map_err(|e| e.to_string())?;
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinst.into(),
            lpszClassName: CLASS_NAME,
            ..Default::default()
        };
        if RegisterClassW(&wc) == 0 {
            return Err("RegisterClassW failed".into());
        }
        // A hidden top-level window (not message-only) so it receives TaskbarCreated and the
        // installer's WM_CLOSE.
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS_NAME,
            w!("OpenWinCache Tray"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            HWND::default(),
            None,
            hinst,
            None,
        )
        .map_err(|e| e.to_string())?;
        HWND_RAW.store(hwnd.0 as isize, Ordering::SeqCst);

        let size = GetSystemMetrics(SM_CXSMICON).max(16);
        let base = icons::app_icon(size).unwrap_or_default();
        let badge = |rgb| icons::badged(base, size, rgb).unwrap_or(base);
        let icons_arr = [
            badge((0x13, 0xA1, 0x0E)), // active: green
            badge((0xFF, 0xB9, 0x00)), // attention: amber
            badge((0x8A, 0x8A, 0x8A)), // stopped: gray
            badge((0xD1, 0x34, 0x38)), // error: red
        ];
        UI.with(|c| {
            *c.borrow_mut() = Some(TrayUi {
                hwnd,
                icons: icons_arr,
                taskbar_created: RegisterWindowMessageW(w!("TaskbarCreated")),
            })
        });
        *SHARED.status.lock().unwrap() = Status::initial();
        update_icon(true);
        spawn_poller();

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        UI.with(|c| {
            if let Some(ui) = c.borrow_mut().take() {
                for i in ui.icons {
                    if i != base {
                        icons::destroy(i);
                    }
                }
            }
        });
        icons::destroy(base);
    }
    Ok(())
}

fn main() {
    // args_os: std::env::args() panics on a command line that is not valid UTF-16.
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    match args.first().map(String::as_str) {
        Some("--set-autostart") => {
            let on = !matches!(args.get(1).map(String::as_str), Some("off" | "0" | "false"));
            if let Err(e) = autostart::set_enabled(on) {
                eprintln!("openwincache-tray: {e}");
                std::process::exit(1);
            }
        }
        Some("--quit") => {
            // Close a running tray in this session (the service is left untouched).
            if let Ok(h) = unsafe { FindWindowW(CLASS_NAME, PCWSTR::null()) } {
                unsafe {
                    let _ = PostMessageW(h, WM_CLOSE, WPARAM(0), LPARAM(0));
                }
            }
        }
        Some(other) if other.starts_with('-') && other != "--background" => {
            eprintln!("usage: openwincache-tray [--set-autostart on|off | --quit]");
            std::process::exit(2);
        }
        _ => {
            if let Err(e) = run() {
                eprintln!("openwincache-tray: {e}");
                std::process::exit(1);
            }
        }
    }
}

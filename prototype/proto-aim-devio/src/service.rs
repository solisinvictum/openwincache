// Phase 2 M2 steps 3+4: run proto-aim-devio as a Windows service.
//
// `--service`      : SCM entry point (StartServiceCtrlDispatcherW). Start = claim/engine/server
//                    (crate::setup) + worker pool + `aim_ll` attach + virtual disk online.
//                    STOP and PRESHUTDOWN = flush + lock + dismount the virtual volumes and take
//                    the virtual disk offline (engine set_disk_offline), `aim_ll -D` (the pending
//                    EXCHANGE_IO fails with 55 -> main worker runs shutdown_engine: drain to the
//                    HDD, persist the index, stamp the raw marker clean), then SERVICE_STOPPED.
// `--install-service <server args>` / `--uninstall-service`: register / remove the service
//                    (LocalSystem, auto start, depends on deviodrv, PreshutdownTimeout 180 s) and
//                    restrict the exe / cache / log directories to SYSTEM + Administrators.
//
// The SCM status handshake follows openwincache/crates/service/src/scm.rs: START_PENDING and
// STOP_PENDING are kept alive by a heartbeat thread that bumps dwCheckPoint every 2 s, so a
// long journal replay at start or a long write-back drain at stop is never declared hung.

use std::ffi::c_void;
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use openwincache_engine::backend::windows_disk::{allow_physical_access, list_physical_disks, set_disk_offline};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ProgressInvokeNever, TreeSetNamedSecurityInfoW,
    SE_FILE_OBJECT, TREE_SEC_INFO_RESET,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};

use crate::{logln, run_server, setup, shutdown_engine, wide, Args};

pub const SERVICE_NAME: &str = "OWCProtoEngine";
const PRESHUTDOWN_TIMEOUT_MS: u32 = 180_000;
/// How long the stop path waits for the main worker to finish its own engine drain after the
/// detach before it calls shutdown_engine itself (which then waits on the same serial lock).
const WORKER_EXIT_WAIT: Duration = Duration::from_secs(60);
const ERROR_SERVICE_EXISTS: u32 = 1073;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
/// Directory DACL for exe, cache file and log: SYSTEM + Administrators full, inheritance off.
const DATA_DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

static SERVICE_ARGS: Mutex<Option<Args>> = Mutex::new(None);
static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static STOP_EVENT: AtomicUsize = AtomicUsize::new(0);
static CHECKPOINT: AtomicU32 = AtomicU32::new(1);
/// Current pending state the heartbeat reports (0 = no heartbeat).
static PENDING_STATE: AtomicU32 = AtomicU32::new(0);
static PRESHUTDOWN_SEEN: AtomicBool = AtomicBool::new(false);
/// Serializes SetServiceStatus so a heartbeat can never re-report STOP_PENDING after STOPPED.
static STATUS_LOCK: Mutex<()> = Mutex::new(());

fn last_err() -> u32 {
    unsafe { GetLastError() }
}

fn set_status(state: u32, accept: u32, exit_code: u32, checkpoint: u32, wait_hint_ms: u32) {
    let h = STATUS_HANDLE.load(Ordering::SeqCst);
    if h == 0 {
        return;
    }
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accept,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint_ms,
    };
    unsafe { SetServiceStatus(h as SERVICE_STATUS_HANDLE, &st) };
}

/// Report `state` (START_PENDING / STOP_PENDING) now and keep bumping the checkpoint every 2 s
/// until another state is reported through `report_final`.
fn report_pending(state: u32) {
    let _g = STATUS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    PENDING_STATE.store(state, Ordering::SeqCst);
    let cp = CHECKPOINT.fetch_add(1, Ordering::SeqCst);
    set_status(state, 0, 0, cp, 30_000);
}

fn report_final(state: u32, accept: u32, exit_code: u32) {
    let _g = STATUS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    PENDING_STATE.store(0, Ordering::SeqCst);
    set_status(state, accept, exit_code, 0, 0);
}

fn spawn_heartbeat() {
    let r = std::thread::Builder::new().name("owc-scm-heartbeat".into()).spawn(|| loop {
        std::thread::sleep(Duration::from_secs(2));
        let _g = STATUS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let st = PENDING_STATE.load(Ordering::SeqCst);
        if st != 0 {
            let cp = CHECKPOINT.fetch_add(1, Ordering::SeqCst);
            set_status(st, 0, 0, cp, 30_000);
        }
    });
    if let Err(e) = r {
        // Without checkpoints a drain longer than the 30 s wait hint may be declared hung.
        logln(&format!("service: WARNING heartbeat thread not started: {}", e));
    }
}

unsafe extern "system" fn ctrl_handler(control: u32, _event: u32, _data: *mut c_void, _ctx: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN => {
            if control == SERVICE_CONTROL_PRESHUTDOWN {
                PRESHUTDOWN_SEEN.store(true, Ordering::SeqCst);
            }
            report_pending(SERVICE_STOP_PENDING);
            let ev = STOP_EVENT.load(Ordering::SeqCst);
            if ev != 0 {
                SetEvent(ev as HANDLE);
            }
            0 // NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

/// Entry for `--service`: hands the parsed server args to service_main and blocks in the SCM
/// dispatcher until the service stopped.
pub fn run_service(args: Args) -> ! {
    *SERVICE_ARGS.lock().unwrap() = Some(args);
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: ptr::null_mut(), lpServiceProc: None },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        let e = last_err();
        logln(&format!("service: StartServiceCtrlDispatcherW failed: {} (not started by the SCM?)", e));
        eprintln!("--service must be started by the SCM (use --install-service), error {}", e);
        std::process::exit(1);
    }
    std::process::exit(0);
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(SERVICE_NAME);
    let h = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(ctrl_handler), ptr::null());
    if h.is_null() {
        logln(&format!("service: RegisterServiceCtrlHandlerExW failed: {}", last_err()));
        return;
    }
    STATUS_HANDLE.store(h as usize, Ordering::SeqCst);
    let ev = CreateEventW(ptr::null(), 1, 0, ptr::null());
    if ev.is_null() {
        // Without the stop event the control loop could never see STOP/PRESHUTDOWN.
        logln(&format!("service: CreateEventW failed: {}", last_err()));
        report_final(SERVICE_STOPPED, 0, 1);
        return;
    }
    STOP_EVENT.store(ev as usize, Ordering::SeqCst);
    spawn_heartbeat();
    report_pending(SERVICE_START_PENDING);

    let args = SERVICE_ARGS.lock().unwrap().take();
    let code = match args {
        Some(a) => serve(a),
        None => 1,
    };
    logln(&format!("service: SERVICE_STOPPED (exit code {})", code));
    report_final(SERVICE_STOPPED, 0, code);
}

/// Find the AIM virtual disk we exposed (vendor "Arsenal", exact exposed size).
fn find_virtual_disk(size: u64) -> Option<(u32, bool)> {
    let disks = list_physical_disks().ok()?;
    let mut hits = disks
        .iter()
        .filter(|d| d.size_bytes == size && d.model.to_ascii_lowercase().contains("arsenal"));
    let d = hits.next()?;
    if hits.next().is_some() {
        logln(&format!("service: more than one AIM disk with {} B, not touching any", size));
        return None;
    }
    Some((d.disk_number, d.is_offline))
}

/// Pull "Created device <id>" out of aim_ll's output.
fn parse_device_id(out: &str) -> Option<String> {
    let i = out.find("Created device ")? + "Created device ".len();
    let id: String = out[i..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if id.is_empty() {
        None
    } else {
        Some(id)
    }
}

fn run_aim(aim: &str, a: &[&str]) -> Result<String, String> {
    match Command::new(aim).args(a).output() {
        Ok(o) => {
            let s = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            if o.status.success() {
                Ok(s)
            } else {
                Err(format!("exit {:?}: {}", o.status.code(), s.trim()))
            }
        }
        Err(e) => Err(format!("spawn {}: {}", aim, e)),
    }
}

fn serve(args: Args) -> u32 {
    logln(&format!("service: starting {} (devio name hidden, aim_ll='{}')", SERVICE_NAME, args.aim_ll));
    crate::SERVICE_MODE.store(true, Ordering::SeqCst);
    allow_physical_access();
    let aim = args.aim_ll.clone();
    if !std::path::Path::new(&aim).is_file() {
        logln(&format!("service: aim_ll not found at '{}' (--aim-ll)", aim));
        return 2;
    }
    // Claim + engine + DevIoDrv instance (process::exit on fatal errors, logged by setup).
    let (ctx, device) = setup(&args);
    let devpath = format!("\\\\?\\DevIoDrv\\{}", args.name);
    let worker = {
        let c = ctx.clone();
        std::thread::Builder::new().name("owc-worker-0".into()).spawn(move || run_server(c)).expect("spawn worker")
    };

    let sector = ctx.sector.to_string();
    let dev_id = match run_aim(&aim, &["-a", "-o", "par", "-f", &devpath, "-s", "0", "-S", &sector]) {
        Ok(out) => match {
            logln(&format!("service: aim_ll attach: {}", out.split_whitespace().collect::<Vec<_>>().join(" ")));
            parse_device_id(&out)
        } {
            Some(id) => id,
            None => {
                logln(&format!("service: attach gave no device id: {}", out.trim()));
                return stop_engine_only(&ctx, 3);
            }
        },
        Err(e) => {
            logln(&format!("service: attach failed: {}", e));
            return stop_engine_only(&ctx, 3);
        }
    };
    logln(&format!("service: attached AIM device {}", dev_id));

    // The virtual disk may arrive offline (persisted attribute from our own last stop, or SAN
    // policy): bring it online so its volumes mount.
    let mut found = None;
    for _ in 0..40 {
        found = find_virtual_disk(ctx.size);
        if found.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    match found {
        Some((n, true)) => match set_disk_offline(n, false) {
            Ok(()) => logln(&format!("service: virtual disk #{} brought online", n)),
            Err(e) => logln(&format!("service: virtual disk #{} online failed: {}", n, e)),
        },
        Some((n, false)) => logln(&format!("service: virtual disk #{} online", n)),
        None => logln("service: virtual disk not found after attach (continuing)"),
    }

    report_final(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN, 0);
    logln("service: SERVICE_RUNNING");

    // Run until STOP/PRESHUTDOWN, or until the worker exits by itself (external detach).
    let ev = STOP_EVENT.load(Ordering::SeqCst) as HANDLE;
    let mut worker_gone = false;
    loop {
        if unsafe { WaitForSingleObject(ev, 1000) } == WAIT_OBJECT_0 {
            break;
        }
        if worker.is_finished() {
            worker_gone = true;
            break;
        }
    }
    report_pending(SERVICE_STOP_PENDING);
    let t0 = Instant::now();
    logln(&format!(
        "service: stop requested ({})",
        if worker_gone {
            "worker exited on its own"
        } else if PRESHUTDOWN_SEEN.load(Ordering::SeqCst) {
            "PRESHUTDOWN"
        } else {
            "STOP"
        }
    ));

    // The driver removed the disk under us (REQ_CLOSE): not a clean stop, the SCM must see it.
    let mut code = if worker_gone { 7 } else { 0 };
    if !worker_gone {
        // 1. Flush + lock + dismount every lettered volume of the virtual disk, then take it
        //    offline: a bare detach is a surprise removal and drops the NTFS lazy writer.
        //    If that fails the detach below is a surprise removal: still detach (the engine must
        //    be drained before the OS goes down), but do not report the stop as clean.
        let mut offline_ok = false;
        for attempt in 0..2 {
            match find_virtual_disk(ctx.size) {
                Some((n, _)) => match set_disk_offline(n, true) {
                    Ok(()) => {
                        logln(&format!("service: virtual disk #{} flushed, dismounted, offline", n));
                        offline_ok = true;
                        break;
                    }
                    Err(e) => logln(&format!("service: offline virtual disk #{} failed (attempt {}): {}", n, attempt + 1, e)),
                },
                None => logln(&format!("service: virtual disk not found at stop (attempt {})", attempt + 1)),
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        if !offline_ok {
            logln("service: WARNING detaching without a clean dismount (NTFS lazy-writer data may be lost)");
            code = 6;
        }
        // 2. Detach -> pending EXCHANGE_IO fails (55) -> main worker drains the engine.
        match run_aim(&aim, &["-D", "-u", &dev_id]) {
            Ok(_) => logln(&format!("service: detached AIM device {}", dev_id)),
            Err(e) => {
                logln(&format!("service: detach -D failed: {}; trying forced -R", e));
                if let Err(e) = run_aim(&aim, &["-R", "-u", &dev_id]) {
                    logln(&format!("service: forced detach failed: {}", e));
                    code = 4;
                }
            }
        }
        let deadline = Instant::now() + WORKER_EXIT_WAIT;
        while !worker.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        if !worker.is_finished() {
            logln("service: main worker did not exit after detach, draining the engine directly");
        }
    }
    // 3. Once-guarded: a no-op if the worker already shut the engine down after the detach.
    match shutdown_engine(&ctx) {
        Ok(()) => logln(&format!("service: engine shutdown ok ({} ms)", t0.elapsed().as_millis())),
        Err(e) => {
            logln(&format!("service: engine shutdown FAILED: {}", e));
            code = 5;
        }
    }
    if worker.is_finished() {
        unsafe { CloseHandle(device) };
    }
    code
}

/// Startup failed after the engine was built: shut it down cleanly (marker clean), no detach.
fn stop_engine_only(ctx: &crate::Ctx, code: u32) -> u32 {
    if let Err(e) = shutdown_engine(ctx) {
        logln(&format!("service: engine shutdown after failed start: {}", e));
    }
    code
}

// ------------------------------------------------------------------ install / uninstall

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn open_scm() -> Result<Sc, String> {
    let h = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if h.is_null() {
        return Err(format!("OpenSCManagerW failed: {} (run elevated)", last_err()));
    }
    Ok(Sc(h))
}

/// Quote one argument for a Windows command line so that CommandLineToArgvW / the MSVC CRT
/// parse it back unchanged (embedded quotes and backslashes before a quote are escaped).
fn quote(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '\n', '\x0b', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat('\\').take(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat('\\').take(backslashes * 2));
    out.push('"');
    out
}

fn is_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')) || p.starts_with("\\\\")
}

/// Only dedicated program/data directories may be locked down: never a drive root, anything
/// below the Windows directory or a user profile, or a well-known shared root itself.
fn dir_is_dedicated(dir: &str) -> Result<(), String> {
    dir_is_dedicated_lexical(dir)?;
    // A junction or symlink could point a harmless-looking path at a protected directory:
    // check the resolved path as well (it must exist, the ACL is applied to it).
    let real = std::fs::canonicalize(dir).map_err(|e| format!("'{}' cannot be resolved: {}", dir, e))?;
    let real = real.to_string_lossy().into_owned();
    let real = match real.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{}", rest),
        None => real.strip_prefix(r"\\?\").unwrap_or(&real).to_string(),
    };
    dir_is_dedicated_lexical(&real).map_err(|e| format!("'{}' resolves to '{}': {}", dir, real, e))
}

fn dir_is_dedicated_lexical(dir: &str) -> Result<(), String> {
    let norm = |p: &str| p.trim_end_matches(['\\', '/']).replace('/', "\\").to_ascii_lowercase();
    let d = norm(dir.strip_prefix(r"\\?\").unwrap_or(dir));
    if d.len() <= 2 || !is_absolute(&format!("{}\\", d)) {
        return Err(format!("'{}' is a drive root or not absolute", dir));
    }
    let env = |k: &str| std::env::var(k).ok().map(|v| norm(&v)).filter(|v| v.len() > 2);
    let sysroot = env("SystemRoot").unwrap_or_else(|| r"c:\windows".into());
    let users = env("PUBLIC")
        .and_then(|p| std::path::Path::new(&p).parent().map(|x| x.to_string_lossy().into_owned()))
        .unwrap_or_else(|| r"c:\users".into());
    for under in [sysroot, users] {
        if d == under || d.starts_with(&format!("{}\\", under)) {
            return Err(format!("'{}' is inside '{}'", dir, under));
        }
    }
    for k in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData", "SystemDrive"] {
        if let Some(v) = env(k) {
            if d == v {
                return Err(format!("'{}' is the shared directory %{}%", dir, k));
            }
        }
    }
    Ok(())
}

/// Restrict `dir` to SYSTEM + Administrators (protected DACL, propagated to children).
fn harden_dir(dir: &str) -> Result<(), String> {
    dir_is_dedicated(dir).map_err(|e| format!("refusing to change the ACL: {} (use a dedicated directory)", e))?;
    let mut psd: *mut c_void = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(DATA_DIR_SDDL).as_ptr(), 1, &mut psd, ptr::null_mut())
    } == 0
    {
        return Err(format!("ConvertStringSecurityDescriptor: {}", last_err()));
    }
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    let ok = unsafe { GetSecurityDescriptorDacl(psd, &mut present, &mut dacl, &mut defaulted) };
    let mut owner: PSID = ptr::null_mut();
    let ok_owner = unsafe { GetSecurityDescriptorOwner(psd, &mut owner, &mut defaulted) };
    let r = if ok == 0 || present == 0 || ok_owner == 0 || owner.is_null() {
        Err(format!("GetSecurityDescriptorDacl/Owner: {}", last_err()))
    } else {
        // Owner AND DACL, on the directory and everything below it: a non-admin owner keeps
        // implicit WRITE_DAC and could re-open the directory (or a pre-planted child) after
        // the DACL was locked down. RESET replaces the children's explicit ACEs as well.
        let w = wide(dir);
        let e = unsafe {
            TreeSetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                ptr::null_mut(),
                dacl,
                ptr::null(),
                TREE_SEC_INFO_RESET,
                None,
                ProgressInvokeNever,
                ptr::null(),
            )
        };
        if e == 0 {
            Ok(())
        } else {
            Err(format!("TreeSetNamedSecurityInfoW({}): {}", dir, e))
        }
    };
    unsafe { LocalFree(psd as _) };
    r
}

/// `--install-service <server args>`: `server_args` are validated by the caller (parse_args).
pub fn install(server_args: &[String], args: &Args) -> i32 {
    // The service runs as LocalSystem with cwd System32: every path must be absolute.
    let path_opts = ["--cache-file", "--hdd-file", "--log", "--aim-ll", "--name-file", "--file"];
    for w in server_args.windows(2) {
        if path_opts.contains(&w[0].as_str()) && !is_absolute(&w[1]) {
            eprintln!("install: {} '{}' must be an absolute path", w[0], w[1]);
            return 2;
        }
    }
    if let Some(last) = server_args.last() {
        if path_opts.contains(&last.as_str()) {
            eprintln!("install: {} needs a value", last);
            return 2;
        }
    }
    if args.dummy {
        eprintln!("install: the dummy backend is not supported as a service");
        return 2;
    }
    if !server_args.iter().any(|a| a == "--log") {
        eprintln!("install: --log <absolute path> is required (a service has no console)");
        return 2;
    }
    if !std::path::Path::new(&args.aim_ll).is_file() {
        eprintln!("install: aim_ll not found at '{}' (pass --aim-ll <path>)", args.aim_ll);
        return 2;
    }
    let exe = match std::env::current_exe() {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(e) => {
            eprintln!("install: current_exe: {}", e);
            return 1;
        }
    };
    let mut bin = format!("{} --service", quote(&exe));
    let mut has_aim = false;
    for a in server_args {
        has_aim |= a == "--aim-ll";
        bin.push(' ');
        bin.push_str(&quote(a));
    }
    if !has_aim {
        bin.push_str(" --aim-ll ");
        bin.push_str(&quote(&args.aim_ll));
    }

    // Lock down the directories the SYSTEM service executes from and writes to.
    let mut dirs: Vec<String> = Vec::new();
    let parent = |p: &str| std::path::Path::new(p).parent().map(|d| d.to_string_lossy().into_owned());
    // aim_ll runs as LocalSystem on every start/stop: its directory must be locked down too.
    // --hdd-file holds the disk contents the SYSTEM service serves: its directory too.
    // (--name-file is ignored in service mode, --file/--dummy is refused above.)
    for p in [
        Some(exe.clone()),
        Some(args.cache_file.clone()),
        args.log_path.clone(),
        Some(args.aim_ll.clone()),
        Some(args.hdd_file.clone()),
    ]
        .into_iter()
        .flatten()
    {
        if p.is_empty() {
            continue;
        }
        if let Some(d) = parent(&p) {
            if !d.is_empty() && !dirs.iter().any(|x| x.eq_ignore_ascii_case(&d)) {
                dirs.push(d);
            }
        }
    }
    // Refuse unsuitable directories before anything is changed; the ACLs are applied only
    // after the service was created (no locked-down dirs left behind by a failed install).
    for d in &dirs {
        if let Err(e) = dir_is_dedicated(d) {
            eprintln!("install: refusing: {} (exe, cache file, log and aim_ll need dedicated directories)", e);
            return 2;
        }
    }

    let scm = match open_scm() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("install: {}", e);
            return 1;
        }
    };
    let name = wide(SERVICE_NAME);
    let disp = wide("OpenWinCache prototype engine (AIM DevIoDrv)");
    let binw = wide(&bin);
    // deviodrv must be loaded before we create our DevIoDrv instance (double-NUL list).
    let deps: Vec<u16> = "deviodrv\0\0".encode_utf16().collect();
    let h = unsafe {
        CreateServiceW(
            scm.0,
            name.as_ptr(),
            disp.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            binw.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            deps.as_ptr(),
            ptr::null(), // LocalSystem
            ptr::null(),
        )
    };
    if h.is_null() {
        let e = last_err();
        if e == ERROR_SERVICE_EXISTS {
            eprintln!("install: service {} already exists (run --uninstall-service first)", SERVICE_NAME);
        } else {
            eprintln!("install: CreateServiceW failed: {}", e);
        }
        return 1;
    }
    let svc = Sc(h);
    for d in &dirs {
        match harden_dir(d) {
            Ok(()) => println!("install: ACL SYSTEM+Administrators on {}", d),
            Err(e) => {
                eprintln!("install: hardening {} failed: {} - removing the service again", d, e);
                unsafe { DeleteService(svc.0) };
                return 1;
            }
        }
    }
    let pre = SERVICE_PRESHUTDOWN_INFO { dwPreshutdownTimeout: PRESHUTDOWN_TIMEOUT_MS };
    if unsafe { ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_PRESHUTDOWN_INFO, &pre as *const _ as *const c_void) } == 0 {
        eprintln!("install: warning: PreshutdownTimeout not set: {}", last_err());
    }
    let mut desc = wide("Caches a disk through the OpenWinCache engine; flushes write-back data on stop and shutdown.");
    let d = SERVICE_DESCRIPTIONW { lpDescription: desc.as_mut_ptr() };
    unsafe { ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, &d as *const _ as *const c_void) };
    println!("install: service {} created (auto start, LocalSystem, preshutdown {} s)", SERVICE_NAME, PRESHUTDOWN_TIMEOUT_MS / 1000);
    println!("install: binPath = {}", bin);
    0
}

/// `--uninstall-service`: stop (waits for the write-back drain) and delete the service.
pub fn uninstall() -> i32 {
    let scm = match open_scm() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("uninstall: {}", e);
            return 1;
        }
    };
    let name = wide(SERVICE_NAME);
    let h = unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_ALL_ACCESS) };
    if h.is_null() {
        let e = last_err();
        if e == ERROR_SERVICE_DOES_NOT_EXIST {
            println!("uninstall: service {} not installed", SERVICE_NAME);
            return 0;
        }
        eprintln!("uninstall: OpenServiceW failed: {}", e);
        return 1;
    }
    let svc = Sc(h);
    let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    if unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } == 0 {
        let e = last_err();
        if e != ERROR_SERVICE_NOT_ACTIVE {
            eprintln!("uninstall: stop request failed: {} (deleting anyway, it is removed once stopped)", e);
        }
    } else {
        println!("uninstall: stopping (write-back drain may take a while)...");
    }
    let deadline = Instant::now() + Duration::from_millis(PRESHUTDOWN_TIMEOUT_MS as u64 + 30_000);
    loop {
        if unsafe { QueryServiceStatus(svc.0, &mut st) } == 0 || st.dwCurrentState == SERVICE_STOPPED {
            break;
        }
        if Instant::now() > deadline {
            eprintln!("uninstall: service still in state {} after the timeout", st.dwCurrentState);
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    if unsafe { DeleteService(svc.0) } == 0 {
        eprintln!("uninstall: DeleteService failed: {}", last_err());
        return 1;
    }
    println!("uninstall: service {} deleted (state {})", SERVICE_NAME, st.dwCurrentState);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_id_and_paths() {
        assert_eq!(parse_device_id("Creating device...\r\nCreated device 000001 -> \\\\?\\x").as_deref(), Some("000001"));
        assert_eq!(parse_device_id("nothing"), None);
        assert!(is_absolute(r"C:\owc-m1\srv.log"));
        assert!(is_absolute(r"\\?\C:\x"));
        assert!(!is_absolute("srv.log"));
        assert!(!is_absolute(r"owc\srv.log"));
        assert_eq!(quote(r"C:\Program Files\x.exe"), "\"C:\\Program Files\\x.exe\"");
        assert_eq!(quote("--qd"), "--qd");
        assert!(dir_is_dedicated(r"C:\owc-m1").is_ok());
        assert!(dir_is_dedicated(r"C:\ProgramData\OWC").is_ok());
        assert!(dir_is_dedicated(r"D:\").is_err());
        assert!(dir_is_dedicated("D:").is_err());
        assert!(dir_is_dedicated(r"C:\Windows\System32").is_err());
        assert!(dir_is_dedicated(r"C:\Users\owc\Downloads").is_err());
        assert!(dir_is_dedicated(r"relative\dir").is_err());
    }
}

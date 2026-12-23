//! Production-only dynamic bindings to Microsoft's `iscsidsc.dll` (`MSiSCSI` initiator).
//! Never invoked in sandbox or test mode.

use std::ffi::c_void;
use std::io;
use std::time::{Duration, Instant};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW,
    SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS,
};

// Verified against Windows SDK `shared/iscsierr.h`.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ISDSC_NON_SPECIFIC_ERROR: u32 = 0xEFFF_0001;
const ISDSC_LOGIN_FAILED: u32 = 0xEFFF_0002;
const ISDSC_CONNECTION_FAILED: u32 = 0xEFFF_0003;
const ISDSC_TARGET_ERROR: u32 = 0xEFFF_0012;
const ISDSC_SERVICE_UNAVAILABLE: u32 = 0xEFFF_0013;
const ISDSC_OUT_OF_RESOURCES: u32 = 0xEFFF_0014;
const ISDSC_CONNECTION_ALREADY_EXISTS: u32 = 0xEFFF_0015;
const ISDSC_SESSION_ALREADY_EXISTS: u32 = 0xEFFF_0016;
const ISDSC_TARGET_ALREADY_EXISTS: u32 = 0xEFFF_0018;
const ISDSC_INVALID_SESSION_ID: u32 = 0xEFFF_001C;
const ISDSC_SESSION_BUSY: u32 = 0xEFFF_001F;
const ISDSC_SERVICE_DID_NOT_RESPOND: u32 = 0xEFFF_0039;
const ISDSC_SERVICE_NOT_RUNNING: u32 = 0xEFFF_003E;
const ISDSC_TARGET_ALREADY_LOGGED_IN: u32 = 0xEFFF_003F;
const ISDSC_DEVICE_BUSY_ON_SESSION: u32 = 0xEFFF_0040;

/// Upper bound for MC/S connections per session (MSiSCSI target limit); extra settings are clamped.
const MAX_MC_CONNS: u32 = 16;
/// Cap for the session-list buffer in `find_sessions_for_target` (16 MiB).
const MAX_SESSION_BUF_BYTES: u32 = 16 * 1024 * 1024;

fn is_busy_status(rc: u32) -> bool {
    matches!(rc, ISDSC_SESSION_BUSY | ISDSC_DEVICE_BUSY_ON_SESSION)
}

fn is_stale_login_status(rc: u32) -> bool {
    matches!(
        rc,
        ISDSC_TARGET_ALREADY_LOGGED_IN
            | ISDSC_SESSION_ALREADY_EXISTS
            | ISDSC_CONNECTION_ALREADY_EXISTS
            | ISDSC_LOGIN_FAILED
            | ISDSC_CONNECTION_FAILED
    )
}

fn isdsc_name(rc: u32) -> &'static str {
    match rc {
        ISDSC_NON_SPECIFIC_ERROR => "ISDSC_NON_SPECIFIC_ERROR",
        ISDSC_LOGIN_FAILED => "ISDSC_LOGIN_FAILED",
        ISDSC_CONNECTION_FAILED => "ISDSC_CONNECTION_FAILED",
        ISDSC_TARGET_ERROR => "ISDSC_TARGET_ERROR",
        ISDSC_SERVICE_UNAVAILABLE => "ISDSC_SERVICE_UNAVAILABLE",
        ISDSC_OUT_OF_RESOURCES => "ISDSC_OUT_OF_RESOURCES",
        ISDSC_CONNECTION_ALREADY_EXISTS => "ISDSC_CONNECTION_ALREADY_EXISTS",
        ISDSC_SESSION_ALREADY_EXISTS => "ISDSC_SESSION_ALREADY_EXISTS",
        ISDSC_TARGET_ALREADY_EXISTS => "ISDSC_TARGET_ALREADY_EXISTS",
        ISDSC_INVALID_SESSION_ID => "ISDSC_INVALID_SESSION_ID",
        ISDSC_SESSION_BUSY => "ISDSC_SESSION_BUSY",
        ISDSC_SERVICE_DID_NOT_RESPOND => "ISDSC_SERVICE_DID_NOT_RESPOND",
        ISDSC_SERVICE_NOT_RUNNING => "ISDSC_SERVICE_NOT_RUNNING",
        ISDSC_TARGET_ALREADY_LOGGED_IN => "ISDSC_TARGET_ALREADY_LOGGED_IN",
        ISDSC_DEVICE_BUSY_ON_SESSION => "ISDSC_DEVICE_BUSY_ON_SESSION",
        _ => "ISDSC_ERROR",
    }
}

fn format_isdsc_error(op: &str, rc: u32) -> io::Error {
    if is_busy_status(rc) {
        return io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "MSiSCSI {op} failed ({}, {rc:#010x}): the cached drive is currently in use by another program; close open files on it and try again",
                isdsc_name(rc)
            ),
        );
    }
    io::Error::other(format!("MSiSCSI {op} failed ({}, code {rc:#010x})", isdsc_name(rc)))
}

unsafe fn read_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 512 && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Ensures the Windows `MSiSCSI` initiator service is running, starting it if needed and waiting
/// up to 15 seconds until SCM reports `SERVICE_RUNNING`.
pub fn ensure_msiscsi_running() -> io::Result<()> {
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))?;
        let name = wide("MSiSCSI");
        let svc = OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_QUERY_STATUS | SERVICE_START);
        let res = match svc {
            Ok(s) => {
                let mut st = SERVICE_STATUS::default();
                let mut out = QueryServiceStatus(s, &mut st)
                    .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32));
                if out.is_ok() && st.dwCurrentState != SERVICE_RUNNING {
                    if let Err(e) = StartServiceW(s, None) {
                        let code = (e.code().0 & 0xFFFF) as i32;
                        // ERROR_SERVICE_ALREADY_RUNNING (1056) is fine; continue polling.
                        if code != 1056 {
                            out = Err(io::Error::from_raw_os_error(code));
                        }
                    }
                    if out.is_ok() {
                        let deadline = Instant::now() + Duration::from_secs(15);
                        loop {
                            if QueryServiceStatus(s, &mut st).is_ok()
                                && st.dwCurrentState == SERVICE_RUNNING
                            {
                                break;
                            }
                            if Instant::now() >= deadline {
                                out = Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "timed out waiting for Windows MSiSCSI service to reach SERVICE_RUNNING",
                                ));
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }
                }
                let _ = CloseServiceHandle(s);
                out
            }
            Err(e) => Err(io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32)),
        };
        let _ = CloseServiceHandle(scm);
        res
    }
}

#[repr(C)]
struct IscsiTargetPortalW {
    symbolic_name: [u16; 256],
    address: [u16; 256],
    socket: u16,
}

#[repr(C)]
struct IscsiLoginOptions {
    version: u32,
    information_specified: u32,
    login_flags: u32,
    auth_type: u32,
    header_digest: u32,
    data_digest: u32,
    maximum_connections: u32,
    default_time2_wait: u32,
    default_time2_retain: u32,
    username_length: u32,
    password_length: u32,
    username: *mut u8,
    password: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IscsiUniqueSessionId {
    pub adapter_unique: u64,
    pub adapter_specific: u64,
}

/// Matches `ISCSI_SESSION_INFOW` in Windows SDK `um/iscsidsc.h`.
#[repr(C)]
struct IscsiSessionInfoW {
    session_id: IscsiUniqueSessionId,
    initiator_name: *mut u16,
    target_node_name: *mut u16,
    target_name: *mut u16,
    isid: [u8; 6],
    tsid: [u8; 2],
    connection_count: u32,
    connections: *mut c_void,
}

type FnGetSessionList = unsafe extern "system" fn(
    buffer_size: *mut u32,
    session_count: *mut u32,
    session_info: *mut c_void,
) -> u32;

type FnAddStaticTarget = unsafe extern "system" fn(
    target_name: PCWSTR,
    target_alias: PCWSTR,
    target_flags: u32,
    persist: i32,
    mappings: *const c_void,
    login_options: *const IscsiLoginOptions,
    target_portal: *const IscsiTargetPortalW,
) -> u32;

type FnRemoveStaticTarget = unsafe extern "system" fn(target_name: PCWSTR) -> u32;

type FnLoginTarget = unsafe extern "system" fn(
    target_name: PCWSTR,
    is_informational: i32,
    initiator_instance: PCWSTR,
    initiator_port_num: u32,
    target_portal: *const IscsiTargetPortalW,
    security_flags: u64,
    mappings: *const c_void,
    login_options: *const IscsiLoginOptions,
    key_size: u32,
    key: *const u8,
    is_persistent: i32,
    unique_session_id: *mut IscsiUniqueSessionId,
    unique_connection_id: *mut IscsiUniqueSessionId,
) -> u32;

type FnLogoutTarget = unsafe extern "system" fn(unique_session_id: *const IscsiUniqueSessionId) -> u32;

/// `AddIScsiConnectionW` from `um/iscsidsc.h`.
type FnAddConnection = unsafe extern "system" fn(
    unique_session_id: *const IscsiUniqueSessionId,
    reserved: *const c_void,
    initiator_port_num: u32,
    target_portal: *const IscsiTargetPortalW,
    security_flags: u64,
    login_options: *const IscsiLoginOptions,
    key_size: u32,
    key: *const u8,
    connection_id: *mut IscsiUniqueSessionId,
) -> u32;

/// Connections per session (MC/S): `OWC_ISCSI_MAX_CONNS` override, else the engine default;
/// `None` = one connection. Clamped to `MAX_MC_CONNS` so the add-connections loop stays bounded.
fn max_conns_setting() -> Option<u32> {
    let n = openwincache_engine::iscsi::target::max_connections_setting();
    (n > 1).then_some(n.min(MAX_MC_CONNS))
}

/// CHAP credentials for the loopback login (MSiSCSI `ISCSI_CHAP_AUTH_TYPE`).
pub struct ChapCreds {
    pub username: String,
    pub password: Vec<u8>,
}

pub struct MsIscsiApi {
    dll: HMODULE,
}

unsafe impl Send for MsIscsiApi {}
unsafe impl Sync for MsIscsiApi {}

impl MsIscsiApi {
    pub fn load() -> io::Result<Self> {
        let name = wide("iscsidsc.dll");
        // LOAD_LIBRARY_SEARCH_SYSTEM32: load only from the %System32% directory, never from the app dir, CWD or PATH.
        let dll = unsafe {
            LoadLibraryExW(PCWSTR(name.as_ptr()), HANDLE::default(), LOAD_LIBRARY_SEARCH_SYSTEM32)
        }
        .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))?;
        Ok(MsIscsiApi { dll })
    }

    fn portal(ip: &str, port: u16) -> IscsiTargetPortalW {
        let mut p = IscsiTargetPortalW { symbolic_name: [0; 256], address: [0; 256], socket: port };
        for (i, u) in ip.encode_utf16().take(255).enumerate() {
            p.address[i] = u;
        }
        p
    }

    /// Lists all active MSiSCSI session IDs currently attached to `target_iqn`.
    pub fn find_sessions_for_target(&self, target_iqn: &str) -> io::Result<Vec<IscsiUniqueSessionId>> {
        let get_fn: FnGetSessionList = unsafe {
            let Some(p) = GetProcAddress(self.dll, PCSTR(b"GetIScsiSessionListW\0".as_ptr())) else {
                return Ok(Vec::new());
            };
            std::mem::transmute(p)
        };
        let mut buf_size = 0u32;
        let mut count = 0u32;
        let rc = unsafe { get_fn(&mut buf_size, &mut count, std::ptr::null_mut()) };
        if rc == 0 {
            return Ok(Vec::new());
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || buf_size == 0 {
            return Ok(Vec::new());
        }

        for _ in 0..3 {
            // Never allocate on an unbounded API-reported size (corrupted state could claim ~4 GiB).
            if buf_size > MAX_SESSION_BUF_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("MSiSCSI session list buffer too large ({buf_size} bytes)"),
                ));
            }
            let words = (buf_size as usize).div_ceil(8).max(1);
            let mut aligned_buf = vec![0u64; words];
            let mut cur_size = (words * 8) as u32;
            count = 0;
            let rc = unsafe {
                get_fn(&mut cur_size, &mut count, aligned_buf.as_mut_ptr() as *mut c_void)
            };
            if rc == ERROR_INSUFFICIENT_BUFFER {
                buf_size = cur_size.max(buf_size.saturating_mul(2));
                continue;
            }
            if rc != 0 {
                return Ok(Vec::new());
            }
            let elem_size = std::mem::size_of::<IscsiSessionInfoW>();
            let max_elems = (words * 8) / elem_size;
            let n = (count as usize).min(max_elems);
            let infos = aligned_buf.as_ptr() as *const IscsiSessionInfoW;
            let mut matched = Vec::new();
            for i in 0..n {
                let info = unsafe { &*infos.add(i) };
                let tname = unsafe { read_wide_ptr(info.target_name) };
                let tnode = unsafe { read_wide_ptr(info.target_node_name) };
                if tname.eq_ignore_ascii_case(target_iqn) || tnode.eq_ignore_ascii_case(target_iqn) {
                    matched.push(info.session_id);
                }
            }
            return Ok(matched);
        }
        Ok(Vec::new())
    }

    fn wait_sessions_gone(&self, target_iqn: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            match self.find_sessions_for_target(target_iqn) {
                Ok(s) if s.is_empty() => break,
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "session list query failed while waiting for teardown");
                    break;
                }
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Logs out any active/orphaned MSiSCSI sessions targeting `target_iqn`.
    /// Returns `Ok(true)` if at least one session was found and logged out.
    pub fn logout_sessions_for_target(&self, target_iqn: &str, force: bool) -> io::Result<bool> {
        let sessions = self.find_sessions_for_target(target_iqn)?;
        if sessions.is_empty() {
            return Ok(false);
        }
        let logout_fn: FnLogoutTarget = unsafe {
            let p = GetProcAddress(self.dll, PCSTR(b"LogoutIScsiTarget\0".as_ptr()))
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LogoutIScsiTarget"))?;
            std::mem::transmute(p)
        };
        tracing::info!(
            target = target_iqn,
            count = sessions.len(),
            force,
            "logging out existing MSiSCSI session(s) for target"
        );
        let attempts = if force { 6 } else { 4 };
        for sid in &sessions {
            let mut last_rc = 0u32;
            for i in 0..attempts {
                last_rc = unsafe { logout_fn(sid) };
                if last_rc == 0 || last_rc == ISDSC_INVALID_SESSION_ID {
                    last_rc = 0;
                    break;
                }
                if is_busy_status(last_rc) && i + 1 < attempts {
                    std::thread::sleep(Duration::from_millis(350));
                    continue;
                }
                break;
            }
            if last_rc != 0 {
                if !force {
                    return Err(format_isdsc_error("LogoutIScsiTarget", last_rc));
                }
                tracing::warn!(
                    rc = format_args!("{last_rc:#010x}"),
                    name = isdsc_name(last_rc),
                    "forced LogoutIScsiTarget returned non-zero for stale session"
                );
            }
        }
        self.wait_sessions_gone(target_iqn, Duration::from_secs(3));
        Ok(true)
    }

    pub fn add_and_login_loopback(
        &self,
        target_iqn: &str,
        ip: &str,
        port: u16,
        chap: Option<&ChapCreds>,
    ) -> io::Result<IscsiUniqueSessionId> {
        let max_conns = max_conns_setting();
        match self.login_loopback(target_iqn, ip, port, max_conns, chap) {
            Err(e) if max_conns.is_some() => {
                // An initiator that refuses the MC/S login still gets a working single-connection session.
                tracing::warn!(error = %e, "MC/S login failed, retrying with one connection");
                self.login_loopback(target_iqn, ip, port, None, chap)
            }
            r => r,
        }
    }

    fn login_loopback(
        &self,
        target_iqn: &str,
        ip: &str,
        port: u16,
        max_conns: Option<u32>,
        chap: Option<&ChapCreds>,
    ) -> io::Result<IscsiUniqueSessionId> {
        let add_fn: FnAddStaticTarget = unsafe {
            let p = GetProcAddress(self.dll, PCSTR(b"AddIScsiStaticTargetW\0".as_ptr()))
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "AddIScsiStaticTargetW"))?;
            std::mem::transmute(p)
        };
        let login_fn: FnLoginTarget = unsafe {
            let p = GetProcAddress(self.dll, PCSTR(b"LoginIScsiTargetW\0".as_ptr()))
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "LoginIScsiTargetW"))?;
            std::mem::transmute(p)
        };
        let iqn = wide(target_iqn);
        let portal = Self::portal(ip, port);
        // MC/S: more than one connection per session when max_conns is set.
        // CHAP (ISCSI_CHAP_AUTH_TYPE = 1): AUTH_TYPE (0x80) | USERNAME (0x20) | PASSWORD (0x40)
        // in information_specified; the buffers must stay alive for the duration of the calls.
        let chap_user = chap.map(|c| c.username.as_bytes().to_vec());
        let chap_pass = chap.map(|c| c.password.clone());
        let (info_specified, auth_type, ulen, plen, uptr, pptr) = match (&chap_user, &chap_pass) {
            (Some(u), Some(p)) => (
                (if max_conns.is_some() { 0x0000_0004 } else { 0 }) | 0x80 | 0x20 | 0x40,
                1,
                u.len() as u32,
                p.len() as u32,
                u.as_ptr() as *mut u8,
                p.as_ptr() as *mut u8,
            ),
            _ => (
                if max_conns.is_some() { 0x0000_0004 } else { 0 },
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ),
        };
        let opts = IscsiLoginOptions {
            version: 0,
            // ISCSI_LOGIN_OPTIONS_MAXIMUM_CONNECTIONS
            information_specified: info_specified,
            login_flags: 0,
            auth_type,
            header_digest: 0,
            data_digest: 0,
            maximum_connections: max_conns.unwrap_or(1),
            default_time2_wait: 2,
            default_time2_retain: 0,
            username_length: ulen,
            password_length: plen,
            username: uptr,
            password: pptr,
        };

        let mut last_rc = 0u32;
        for attempt in 0..2 {
            let rc = unsafe {
                add_fn(PCWSTR(iqn.as_ptr()), PCWSTR::null(), 0, 0, std::ptr::null(), &opts, &portal)
            };
            if rc != 0 && rc != ISDSC_TARGET_ALREADY_EXISTS {
                tracing::warn!(
                    rc = format_args!("{rc:#010x}"),
                    name = isdsc_name(rc),
                    "AddIScsiStaticTargetW returned non-zero"
                );
            }
            let mut sid = IscsiUniqueSessionId::default();
            let mut cid = IscsiUniqueSessionId::default();
            last_rc = unsafe {
                login_fn(
                    PCWSTR(iqn.as_ptr()),
                    0,
                    PCWSTR::null(),
                    0xFFFF_FFFF,
                    &portal,
                    0,
                    std::ptr::null(),
                    &opts,
                    0,
                    std::ptr::null(),
                    0,
                    &mut sid,
                    &mut cid,
                )
            };
            if last_rc == 0 {
                if let Some(n) = max_conns {
                    self.add_connections(&sid, &portal, &opts, n - 1);
                }
                return Ok(sid);
            }
            tracing::warn!(
                attempt,
                rc = format_args!("{last_rc:#010x}"),
                name = isdsc_name(last_rc),
                "LoginIScsiTargetW failed"
            );
            if attempt == 0 && is_stale_login_status(last_rc) {
                let _ = self.logout_sessions_for_target(target_iqn, true);
                self.remove_static_target(target_iqn);
                std::thread::sleep(Duration::from_millis(300));
                continue;
            }
            break;
        }

        // Clean up static target entry so failed setup never leaves stale MSiSCSI state behind.
        self.remove_static_target(target_iqn);
        Err(format_isdsc_error("LoginIScsiTargetW", last_rc))
    }

    /// Adds up to `extra` connections to session `sid` (MC/S). Failures are logged and leave the
    /// session running with the connections it has.
    fn add_connections(&self, sid: &IscsiUniqueSessionId, portal: &IscsiTargetPortalW, opts: &IscsiLoginOptions, extra: u32) {
        let add_fn: FnAddConnection = unsafe {
            let Some(p) = GetProcAddress(self.dll, PCSTR(b"AddIScsiConnectionW\0".as_ptr())) else {
                tracing::warn!("AddIScsiConnectionW not found, staying with one connection");
                return;
            };
            std::mem::transmute(p)
        };
        let mut added = 0u32;
        for _ in 0..extra {
            let mut cid = IscsiUniqueSessionId::default();
            let rc = unsafe {
                add_fn(sid, std::ptr::null(), 0xFFFF_FFFF, portal, 0, opts, 0, std::ptr::null(), &mut cid)
            };
            if rc != 0 {
                tracing::warn!(
                    rc = format_args!("{rc:#010x}"),
                    name = isdsc_name(rc),
                    added,
                    "AddIScsiConnectionW failed"
                );
                break;
            }
            added += 1;
        }
        tracing::info!(connections = added + 1, "iSCSI session connections");
    }

    /// Best-effort cleanup of any stale static target entry left behind after an unclean crash.
    pub fn remove_static_target(&self, target_iqn: &str) {
        unsafe {
            if let Some(f) = GetProcAddress(self.dll, PCSTR(b"RemoveIScsiStaticTargetW\0".as_ptr())) {
                let rem_fn: FnRemoveStaticTarget = std::mem::transmute(f);
                let iqn = wide(target_iqn);
                let _ = rem_fn(PCWSTR(iqn.as_ptr()));
            }
        }
    }

    /// Logs out the loopback iSCSI session and removes the static target.
    ///
    /// Returns `Ok(true)` if the session logged out cleanly, or `Ok(false)` when `force == true`
    /// and Windows reported the session busy (caller should shut down the loopback target socket
    /// immediately and then call `remove_static_target` instead of blocking on a 3s poll).
    /// When `force` is `false` (user-initiated stop/reconfigure), returns an error if Windows reports
    /// a busy session/device (`ISDSC_SESSION_BUSY` / `ISDSC_DEVICE_BUSY_ON_SESSION`) or any other
    /// logout failure instead of tearing down the iSCSI target underneath an active Windows session.
    pub fn logout_and_remove(
        &self,
        target_iqn: &str,
        sid: &IscsiUniqueSessionId,
        force: bool,
    ) -> io::Result<bool> {
        let mut logged_out_cleanly = true;
        unsafe {
            if let Some(f) = GetProcAddress(self.dll, PCSTR(b"LogoutIScsiTarget\0".as_ptr())) {
                let logout_fn: FnLogoutTarget = std::mem::transmute(f);
                let attempts = if force { 3 } else { 4 };
                let retry_ms = if force { 200 } else { 300 };
                let mut last_rc = 0u32;
                for i in 0..attempts {
                    last_rc = logout_fn(sid);
                    if last_rc == 0 || last_rc == ISDSC_INVALID_SESSION_ID {
                        last_rc = 0;
                        break;
                    }
                    if is_busy_status(last_rc) && i + 1 < attempts {
                        std::thread::sleep(Duration::from_millis(retry_ms));
                        continue;
                    }
                    break;
                }
                if last_rc != 0 {
                    if !force {
                        return Err(format_isdsc_error("LogoutIScsiTarget", last_rc));
                    }
                    logged_out_cleanly = false;
                    tracing::warn!(
                        rc = format_args!("{last_rc:#010x}"),
                        name = isdsc_name(last_rc),
                        force,
                        "LogoutIScsiTarget returned non-zero; proceeding to drop target socket immediately"
                    );
                }
            } else {
                // Without the logout entry point no session teardown happened: never remove the
                // static target as if the session were gone.
                logged_out_cleanly = false;
                tracing::warn!("LogoutIScsiTarget not found in iscsidsc.dll; keeping static target");
            }
        }
        // Only wait for session teardown when logout actually succeeded — if forced logout failed
        // with busy, the session won't disappear until the caller closes IscsiTargetServer!
        if logged_out_cleanly {
            self.wait_sessions_gone(target_iqn, Duration::from_secs(2));
            self.remove_static_target(target_iqn);
        }
        Ok(logged_out_cleanly)
    }
}

/// Best-effort cleanup of any stale active session + static target left behind after a crash
/// or interrupted session teardown.
pub fn cleanup_stale_target(target_iqn: &str) {
    if let Ok(api) = MsIscsiApi::load() {
        let _ = api.logout_sessions_for_target(target_iqn, true);
        api.remove_static_target(target_iqn);
    }
}

/// The session Windows still holds for `target_iqn`, if there is exactly one.
pub fn existing_session(target_iqn: &str) -> Option<(MsIscsiApi, IscsiUniqueSessionId)> {
    let api = MsIscsiApi::load().ok()?;
    match api.find_sessions_for_target(target_iqn).ok()?[..] {
        [sid] => Some((api, sid)),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconnectOutcome {
    Connected,
    /// Windows gave up on the session and removed its disk.
    SessionGone,
    TimedOut,
}

/// Waits until Windows has logged in again (`connected`) to a target that just came back.
/// `tick` runs once per poll.
pub fn wait_for_reconnect(
    connected: impl Fn() -> bool,
    session_exists: impl Fn() -> bool,
    mut tick: impl FnMut(),
    timeout: Duration,
    poll: Duration,
) -> ReconnectOutcome {
    let deadline = Instant::now() + timeout;
    loop {
        if !session_exists() {
            return ReconnectOutcome::SessionGone;
        }
        if connected() {
            return ReconnectOutcome::Connected;
        }
        if Instant::now() >= deadline {
            return ReconnectOutcome::TimedOut;
        }
        tick();
        std::thread::sleep(poll);
    }
}

impl Drop for MsIscsiApi {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.dll);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn wait(connected: impl Fn() -> bool, session_exists: impl Fn() -> bool, ticks: &Cell<u32>) -> ReconnectOutcome {
        wait_for_reconnect(
            connected,
            session_exists,
            || ticks.set(ticks.get() + 1),
            Duration::from_millis(60),
            Duration::from_millis(1),
        )
    }

    #[test]
    fn reconnect_wait_reports_what_windows_did() {
        let ticks = Cell::new(0);
        assert_eq!(wait(|| ticks.get() >= 3, || true, &ticks), ReconnectOutcome::Connected);
        assert_eq!(ticks.get(), 3);

        // Stop waiting as soon as Windows drops the session, even if a login was seen before.
        ticks.set(0);
        assert_eq!(wait(|| false, || ticks.get() < 2, &ticks), ReconnectOutcome::SessionGone);
        assert_eq!(ticks.get(), 2);
        assert_eq!(wait(|| true, || false, &ticks), ReconnectOutcome::SessionGone);

        assert_eq!(wait(|| false, || true, &ticks), ReconnectOutcome::TimedOut);
    }
}

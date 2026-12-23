//! Length-prefixed JSON over Windows Named Pipes: client + multi-client overlapped server.
//!
//! Frame: `u32` little-endian length, then a JSON payload (max 4 MiB).
//! The server uses overlapped I/O and `WaitForMultipleObjects([io_event, shutdown_event])`
//! so `PipeServer::shutdown()` never blocks indefinitely.

use crate::{IpcRequest, IpcResponse};
use std::ffi::c_void;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    GetLengthSid, GetTokenInformation, IsValidSid, RevertToSelf, TokenElevation, TokenUser,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

pub const MAX_FRAME: usize = 4 * 1024 * 1024;

/// `start + d`, saturating far in the future instead of panicking on overflow.
fn deadline_after(start: Instant, d: Duration) -> Instant {
    start.checked_add(d).unwrap_or_else(|| start + Duration::from_secs(365 * 24 * 3600))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn werr(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32)
}

fn is_code(e: &windows::core::Error, c: windows::Win32::Foundation::WIN32_ERROR) -> bool {
    e.code() == c.to_hresult()
}

#[derive(Clone, Copy)]
struct SendHandle(isize);
unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}
impl SendHandle {
    fn new(h: HANDLE) -> Self {
        SendHandle(h.0 as isize)
    }
    fn get(&self) -> HANDLE {
        HANDLE(self.0 as *mut c_void)
    }
}

// ---------------------------------------------------------------- client side

/// Overlapped client I/O bounded by `deadline`. On timeout the pending I/O is cancelled and
/// `ErrorKind::TimedOut` is returned, so a stalled or squatted pipe server cannot hang the
/// caller forever.
fn client_io(
    h: HANDLE,
    deadline: Instant,
    start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
) -> io::Result<usize> {
    let ev = Event::new()?;
    let mut ov = OVERLAPPED { hEvent: ev.handle(), ..Default::default() };
    let timeout = deadline.saturating_duration_since(Instant::now());
    match start(&mut ov) {
        Ok(()) => {}
        Err(e) if is_code(&e, ERROR_IO_PENDING) => {
            let w =
                unsafe { WaitForSingleObject(ev.handle(), timeout.as_millis().min(u32::MAX as u128) as u32) };
            if w != WAIT_OBJECT_0 {
                unsafe {
                    let _ = CancelIoEx(h, Some(&ov));
                    let mut n = 0u32;
                    let _ = GetOverlappedResult(h, &ov, &mut n, true);
                }
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        Err(e) if is_code(&e, ERROR_BROKEN_PIPE) || is_code(&e, ERROR_PIPE_NOT_CONNECTED) => {
            return Ok(0)
        }
        Err(e) => return Err(werr(e)),
    }
    let mut n = 0u32;
    match unsafe { GetOverlappedResult(h, &ov, &mut n, false) } {
        Ok(()) => Ok(n as usize),
        Err(e) if is_code(&e, ERROR_BROKEN_PIPE) || is_code(&e, ERROR_PIPE_NOT_CONNECTED) => Ok(0),
        Err(e) => Err(werr(e)),
    }
}

fn client_read_exact(h: HANDLE, deadline: Instant, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let slice = &mut buf[done..];
        let n = client_io(h, deadline, |ov| unsafe { ReadFile(h, Some(slice), None, Some(ov)) })?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        done += n;
    }
    Ok(())
}

fn client_write_all(h: HANDLE, deadline: Instant, buf: &[u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let slice = &buf[done..];
        let n = client_io(h, deadline, |ov| unsafe { WriteFile(h, Some(slice), None, Some(ov)) })?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        done += n;
    }
    Ok(())
}

/// Well-known SID of the LocalSystem account (S-1-5-18), as raw SID bytes.
const LOCAL_SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// Well-known SID of BUILTIN\Administrators (S-1-5-32-544), as raw SID bytes. A LocalSystem
/// token has this group as its default owner, so objects created by the service carry it.
const ADMINISTRATORS_SID: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];

/// Raw bytes of a valid SID (revision, sub-authority count, 6-byte authority, 4 bytes per sub-authority).
unsafe fn sid_bytes(sid: PSID) -> Option<Vec<u8>> {
    if sid.0.is_null() || !IsValidSid(sid).as_bool() {
        return None;
    }
    let len = GetLengthSid(sid) as usize;
    Some(std::slice::from_raw_parts(sid.0 as *const u8, len).to_vec())
}

/// SID of the user this process runs as.
fn current_user_sid() -> Option<Vec<u8>> {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return None;
        }
        // TOKEN_USER + SID (at most 68 bytes); u64 storage keeps the struct aligned.
        let mut buf = [0u64; 32];
        let mut ret = 0u32;
        let r = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            std::mem::size_of_val(&buf) as u32,
            &mut ret,
        );
        let _ = CloseHandle(token);
        if r.is_err() {
            return None;
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_bytes(tu.User.Sid)
    }
}

/// Owner SID of the pipe object behind a connected client handle. Needs only READ_CONTROL on the
/// handle (part of GENERIC_READ), no handle to the server process, so it works for unelevated
/// clients talking to a LocalSystem service.
fn pipe_owner_sid(h: HANDLE) -> Option<Vec<u8>> {
    unsafe {
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        );
        if err.0 != 0 {
            return None;
        }
        let out = sid_bytes(owner);
        let _ = LocalFree(HLOCAL(sd.0));
        out
    }
}

/// Verifies who created the pipe a client connected to: the owner of the pipe object must be
/// LocalSystem or BUILTIN\Administrators (the default owner of objects a LocalSystem service or an
/// elevated process creates). An unprivileged user cannot make either well-known SID the owner of
/// an object (CreateNamedPipeW fails with ERROR_INVALID_OWNER), so this stops pipe-name squatting,
/// where a local user pre-creates `\\.\pipe\openwincache` and spoofs responses. Unlike checking
/// the server process (session or token), this needs no access to the server process, which
/// unelevated clients do not get for a LocalSystem service.
///
/// A pipe owned by the client's own user is accepted only for other pipe names (sandbox and test
/// servers run as the user). For the production pipe it is refused: an unelevated process of the
/// same user could otherwise spoof the service to an elevated UI of that user.
fn pipe_server_is_trusted(h: HANDLE, pipe_name: &str) -> bool {
    let Some(sid) = pipe_owner_sid(h) else {
        return false;
    };
    if sid == LOCAL_SYSTEM_SID || sid == ADMINISTRATORS_SID {
        return true;
    }
    !pipe_name.eq_ignore_ascii_case(crate::DEFAULT_PIPE_NAME) && Some(&sid) == current_user_sid().as_ref()
}

/// Connects to `pipe_name`, sends one request, and returns the reply.
pub fn request(pipe_name: &str, req: &IpcRequest, timeout: Duration) -> io::Result<IpcResponse> {
    let name = wide(pipe_name);
    let start = Instant::now();
    let handle = loop {
        let r = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                0xC000_0000, // GENERIC_READ | GENERIC_WRITE (no FILE_CREATE_PIPE_INSTANCE)
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                HANDLE::default(),
            )
        };
        match r {
            Ok(h) => break h,
            Err(e) if is_code(&e, ERROR_PIPE_BUSY) => {
                let left = timeout.saturating_sub(start.elapsed());
                if left.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                unsafe {
                    let _ = WaitNamedPipeW(PCWSTR(name.as_ptr()), left.as_millis().min(5000) as u32);
                }
            }
            Err(e) => return Err(werr(e)),
        }
    };
    let result = (|| {
        // Reject squatted pipes before sending anything: the server must be the real service.
        if !pipe_server_is_trusted(handle, pipe_name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pipe server is not the OpenWinCache service (possible pipe-name squatting)",
            ));
        }
        let deadline = deadline_after(start, timeout);
        let payload = serde_json::to_vec(req).map_err(io::Error::other)?;
        if payload.len() > MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
        }
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        client_write_all(handle, deadline, &frame)?;
        let mut len = [0u8; 4];
        client_read_exact(handle, deadline, &mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
        }
        let mut body = vec![0u8; len];
        client_read_exact(handle, deadline, &mut body)?;
        serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    })();
    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}

// ---------------------------------------------------------------- server side

struct Event(SendHandle);
impl Event {
    fn new() -> io::Result<Self> {
        let h = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(werr)?;
        Ok(Event(SendHandle::new(h)))
    }
    fn handle(&self) -> HANDLE {
        self.0.get()
    }
}
impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0.get());
        }
    }
}

/// Overlapped I/O wrapper that can be interrupted by the shutdown event or by an idle timeout.
/// Returns number of bytes transferred, or `Interrupted` on shutdown / `TimedOut` on timeout.
fn overlapped_io(
    h: HANDLE,
    shutdown: HANDLE,
    deadline: Instant,
    start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
) -> io::Result<usize> {
    let ev = Event::new()?;
    let mut ov = OVERLAPPED { hEvent: ev.handle(), ..Default::default() };
    let timeout = deadline.saturating_duration_since(Instant::now());
    match start(&mut ov) {
        Ok(()) => {}
        Err(e) if is_code(&e, ERROR_IO_PENDING) => {
            let w = unsafe {
                WaitForMultipleObjects(
                    &[ev.handle(), shutdown],
                    false,
                    timeout.as_millis().min(u32::MAX as u128) as u32,
                )
            };
            if w.0 != WAIT_OBJECT_0.0 {
                // Shutdown event or idle timeout: cancel and reap the pending I/O.
                unsafe {
                    let _ = CancelIoEx(h, Some(&ov));
                    let mut n = 0u32;
                    let _ = GetOverlappedResult(h, &ov, &mut n, true);
                }
                if w.0 == WAIT_OBJECT_0.0 + 1 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        Err(e) if is_code(&e, ERROR_BROKEN_PIPE) || is_code(&e, ERROR_PIPE_NOT_CONNECTED) => {
            return Ok(0)
        }
        Err(e) => return Err(werr(e)),
    }
    let mut n = 0u32;
    match unsafe { GetOverlappedResult(h, &ov, &mut n, false) } {
        Ok(()) => Ok(n as usize),
        Err(e) if is_code(&e, ERROR_BROKEN_PIPE) || is_code(&e, ERROR_PIPE_NOT_CONNECTED) => Ok(0),
        Err(e) => Err(werr(e)),
    }
}

fn srv_read_exact(h: HANDLE, shutdown: HANDLE, deadline: Instant, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let slice = &mut buf[done..];
        let n = overlapped_io(h, shutdown, deadline, |ov| unsafe { ReadFile(h, Some(slice), None, Some(ov)) })?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        done += n;
    }
    Ok(())
}

fn srv_write_all(h: HANDLE, shutdown: HANDLE, deadline: Instant, buf: &[u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let slice = &buf[done..];
        let n = overlapped_io(h, shutdown, deadline, |ov| unsafe { WriteFile(h, Some(slice), None, Some(ov)) })?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        done += n;
    }
    Ok(())
}

/// Checks whether the current process token is elevated (Administrator).
pub fn is_current_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        let mut elevated = false;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_ok() {
            let mut te = TOKEN_ELEVATION::default();
            let mut ret = 0u32;
            if GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut te as *mut _ as *mut c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret,
            )
            .is_ok()
            {
                elevated = te.TokenIsElevated != 0;
            }
            let _ = CloseHandle(token);
        }
        elevated
    }
}

/// Checks whether the pipe client's token is elevated (must be called after reading data).
pub fn is_client_elevated(pipe: HANDLE) -> bool {
    unsafe {
        if ImpersonateNamedPipeClient(pipe).is_err() {
            return false;
        }
        let mut token = HANDLE::default();
        let mut elevated = false;
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token).is_ok() {
            let mut te = TOKEN_ELEVATION::default();
            let mut ret = 0u32;
            if GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut te as *mut _ as *mut c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret,
            )
            .is_ok()
            {
                elevated = te.TokenIsElevated != 0;
            }
            let _ = CloseHandle(token);
        }
        let _ = RevertToSelf();
        elevated
    }
}

pub type Handler = dyn Fn(IpcRequest) -> IpcResponse + Send + Sync + 'static;

/// Maximum number of concurrent client sessions. Idle clients must not be able to exhaust the
/// 255 pipe instances; connections beyond this cap are closed immediately.
const MAX_SESSIONS: usize = 64;
static SESSIONS: AtomicUsize = AtomicUsize::new(0);

/// Idle timeout between requests and body timeout after a header arrived (#10).
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// Ensures the connected pipe instance is disconnected and its handle closed even if the
/// session handler panics, so a panic cannot leak pipe instances.
struct PipeGuard(HANDLE);
impl Drop for PipeGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = DisconnectNamedPipe(self.0);
            let _ = CloseHandle(self.0);
        }
    }
}

pub struct PipeServer {
    shutdown: Arc<Event>,
    thread: Option<JoinHandle<()>>,
    pub name: String,
}

/// SDDL for production pipes created by LocalSystem:
/// - LocalSystem (SY), Builtin Admins (BA), and Owner Rights (OW): full access (GA)
/// - Authenticated Users (AU): read/write data + attributes + synchronize (`0x0012019b`),
///   deliberately excluding `FILE_CREATE_PIPE_INSTANCE` (0x4) so unprivileged users can connect
///   for read-only telemetry while `is_client_elevated` enforces admin for mutating calls.
const PROD_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x0012019b;;;AU)";

fn create_instance(name: &[u16], first: bool, with_prod_dacl: bool) -> io::Result<HANDLE> {
    let mut mode = PIPE_ACCESS_DUPLEX.0 | FILE_FLAG_OVERLAPPED.0;
    if first {
        mode |= FILE_FLAG_FIRST_PIPE_INSTANCE.0;
    }

    let mut sd = PSECURITY_DESCRIPTOR::default();
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: false.into(),
    };
    let sa_opt = if with_prod_dacl {
        let sddl = wide(PROD_PIPE_SDDL);
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        };
        if ok.is_ok() && !sd.0.is_null() {
            sa.lpSecurityDescriptor = sd.0;
            Some(&sa as *const SECURITY_ATTRIBUTES)
        } else {
            None
        }
    } else {
        None
    };

    let h = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(mode),
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            255,
            64 * 1024,
            64 * 1024,
            0,
            sa_opt,
        )
    };
    let err = if h == INVALID_HANDLE_VALUE || h.is_invalid() {
        Some(io::Error::from_raw_os_error(unsafe { GetLastError() }.0 as i32))
    } else {
        None
    };
    if !sd.0.is_null() {
        unsafe {
            let _ = LocalFree(HLOCAL(sd.0));
        }
    }
    if let Some(e) = err {
        return Err(e);
    }
    Ok(h)
}

/// Starts a multi-client Named Pipe server.
/// `enforce_admin`: when true (production), requests with `requires_admin()` from a non-elevated
/// client are rejected with `access_denied`, and the pipe DACL grants Authenticated Users
/// connect/read/write access (without `FILE_CREATE_PIPE_INSTANCE`) so non-elevated UIs can view
/// telemetry from a `LocalSystem` service. In sandbox mode pass `false`.
pub fn serve(
    pipe_name: &str,
    enforce_admin: bool,
    handler: Arc<Handler>,
) -> io::Result<PipeServer> {
    let name = wide(pipe_name);
    let first = create_instance(&name, true, enforce_admin).map_err(|e| {
        // A pre-created pipe object (squatting) makes the first instance fail with these codes.
        let squatted = matches!(
            e.raw_os_error(),
            Some(c) if c == ERROR_ACCESS_DENIED.0 as i32 || c == ERROR_PIPE_BUSY.0 as i32
        );
        if squatted {
            io::Error::new(
                e.kind(),
                format!(
                    "pipe {pipe_name}: could not create the first instance ({e}); \
                     another process may have pre-created the pipe name (pipe-name squatting)"
                ),
            )
        } else {
            e
        }
    })?;
    let shutdown = Arc::new(Event::new()?);
    let sd = shutdown.clone();
    let first = SendHandle::new(first);
    let thread = std::thread::Builder::new().name("owc-pipe-accept".into()).spawn(move || {
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let mut next = Some(first.get());
        loop {
            let inst = match next.take() {
                Some(h) => h,
                None => match create_instance(&name, false, enforce_admin) {
                    Ok(h) => h,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                        if unsafe { WaitForMultipleObjects(&[sd.handle()], false, 0) }.0
                            == WAIT_OBJECT_0.0
                        {
                            break;
                        }
                        continue;
                    }
                },
            };
            let connected = overlapped_connect(inst, sd.handle());
            match connected {
                Ok(()) => {
                    // Create the replacement listening instance BEFORE spawning the worker so the
                    // pipe never transiently drops to 0 open instances under concurrent load.
                    next = create_instance(&name, false, enforce_admin).ok();
                    // Cap concurrent sessions; close the new connection immediately when full.
                    if SESSIONS.fetch_add(1, Ordering::Relaxed) >= MAX_SESSIONS {
                        SESSIONS.fetch_sub(1, Ordering::Relaxed);
                        unsafe {
                            let _ = DisconnectNamedPipe(inst);
                            let _ = CloseHandle(inst);
                        }
                        continue;
                    }
                    let h = SendHandle::new(inst);
                    let handler = handler.clone();
                    let sd2 = sd.clone();
                    workers.retain(|w| !w.is_finished());
                    if let Ok(j) = std::thread::Builder::new().name("owc-pipe-client".into()).spawn(
                        move || {
                            // The guard disconnects and closes the instance even on panic.
                            let _guard = PipeGuard(h.get());
                            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                client_session(h.get(), sd2.handle(), enforce_admin, &*handler);
                            }));
                            if res.is_err() {
                                eprintln!("openwincache: pipe client session panicked; connection closed");
                            }
                            SESSIONS.fetch_sub(1, Ordering::Relaxed);
                        },
                    ) {
                        workers.push(j);
                    } else {
                        SESSIONS.fetch_sub(1, Ordering::Relaxed);
                        unsafe {
                            let _ = CloseHandle(h.get());
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    unsafe {
                        let _ = CloseHandle(inst);
                    }
                    break;
                }
                Err(_) => {
                    // Transient client disconnect before ConnectNamedPipe completed; close this
                    // instance and keep serving unless shutdown was requested.
                    unsafe {
                        let _ = CloseHandle(inst);
                    }
                    if unsafe { WaitForMultipleObjects(&[sd.handle()], false, 0) }.0
                        == WAIT_OBJECT_0.0
                    {
                        break;
                    }
                }
            }
        }
        if let Some(h) = next.take() {
            unsafe {
                let _ = CloseHandle(h);
            }
        }
        for w in workers {
            let _ = w.join();
        }
    })?;
    Ok(PipeServer { shutdown, thread: Some(thread), name: pipe_name.to_string() })
}

fn overlapped_connect(inst: HANDLE, shutdown: HANDLE) -> io::Result<()> {
    let ev = Event::new()?;
    let mut ov = OVERLAPPED { hEvent: ev.handle(), ..Default::default() };
    match unsafe { ConnectNamedPipe(inst, Some(&mut ov)) } {
        Ok(()) => Ok(()),
        Err(e) if is_code(&e, ERROR_PIPE_CONNECTED) => Ok(()),
        Err(e) if is_code(&e, ERROR_IO_PENDING) => {
            let w = unsafe { WaitForMultipleObjects(&[ev.handle(), shutdown], false, INFINITE) };
            if w.0 == WAIT_OBJECT_0.0 {
                Ok(())
            } else {
                unsafe {
                    let _ = CancelIoEx(inst, Some(&ov));
                    let mut n = 0u32;
                    let _ = GetOverlappedResult(inst, &ov, &mut n, true);
                }
                Err(io::ErrorKind::Interrupted.into())
            }
        }
        Err(e) => Err(werr(e)),
    }
}

fn client_session(h: HANDLE, shutdown: HANDLE, enforce_admin: bool, handler: &Handler) {
    loop {
        // Idle timeout between requests; a client that sends nothing is dropped after 30 s.
        let header_deadline = deadline_after(Instant::now(), IDLE_TIMEOUT);
        let mut len = [0u8; 4];
        if srv_read_exact(h, shutdown, header_deadline, &mut len).is_err() {
            return;
        }
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_FRAME {
            return;
        }
        // Body must arrive within 10 s once the header arrived.
        let body_deadline = deadline_after(Instant::now(), BODY_TIMEOUT);
        let mut body = vec![0u8; len];
        if srv_read_exact(h, shutdown, body_deadline, &mut body).is_err() {
            return;
        }
        let resp = match serde_json::from_slice::<IpcRequest>(&body) {
            Err(e) => IpcResponse::Error { code: "bad_request".into(), message: e.to_string() },
            Ok(req) => {
                if enforce_admin && req.requires_admin() && !is_client_elevated(h) {
                    IpcResponse::Error {
                        code: "access_denied".into(),
                        message: "administrator privileges required".into(),
                    }
                } else {
                    handler(req)
                }
            }
        };
        let mut payload = match serde_json::to_vec(&resp) {
            Ok(p) => p,
            Err(_) => return,
        };
        if payload.len() > MAX_FRAME {
            // Never send a frame the client would reject; reply with a small error instead.
            payload = match serde_json::to_vec(&IpcResponse::Error {
                code: "response_too_large".into(),
                message: format!("response exceeds the {MAX_FRAME} byte frame limit"),
            }) {
                Ok(p) => p,
                Err(_) => return,
            };
        }
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        let write_deadline = deadline_after(Instant::now(), IDLE_TIMEOUT);
        if srv_write_all(h, shutdown, write_deadline, &frame).is_err() {
            return;
        }
    }
}

impl PipeServer {
    /// Signals shutdown and joins all server threads. Never blocks indefinitely.
    pub fn shutdown(mut self) {
        self.stop();
    }
    fn stop(&mut self) {
        unsafe {
            let _ = SetEvent(self.shutdown.handle());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

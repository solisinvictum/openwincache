//! Per-session named kernel objects that coordinate the desktop UI and the tray icon:
//!
//! - a single-instance mutex per app (`UI_MUTEX`, `TRAY_MUTEX`),
//! - a "show yourself" event the tray / a second UI launch sets to raise the existing UI window,
//! - an "exit" event the tray sets so the UI closes before the service is stopped (otherwise
//!   the UI would notice the stopped service and start it again).
//!
//! The UI is usually elevated while the tray is not, so objects are created with an explicit
//! DACL granting the interactive user access plus a *low* mandatory integrity label; otherwise a
//! medium-integrity tray could not signal objects created by a high-integrity UI (no-write-up).

use std::io;
use std::time::Duration;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    ERROR_FILE_NOT_FOUND, HANDLE, HLOCAL, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, OpenMutexW, ResetEvent, SetEvent, WaitForSingleObject,
    EVENT_MODIFY_STATE, MUTEX_MODIFY_STATE, SYNCHRONIZATION_SYNCHRONIZE,
};

pub const UI_MUTEX: &str = r"Local\OpenWinCache.UI";
pub const UI_SHOW_EVENT: &str = r"Local\OpenWinCache.UI.Show";
pub const UI_EXIT_EVENT: &str = r"Local\OpenWinCache.UI.Exit";
pub const TRAY_MUTEX: &str = r"Local\OpenWinCache.Tray";

/// DACLs for the shared named objects: Authenticated Users get only the rights they need
/// (no WRITE_DAC/WRITE_OWNER, so they cannot rewrite the DACL or squat via ownership), while
/// SYSTEM and Admins keep full access. The creator owns the object and keeps implicit full
/// control. Low mandatory label (no-write-up) lets a medium-integrity tray signal objects of a
/// high-integrity UI.
const MUTEX_SDDL: &str = "D:(A;;0x00100001;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;LW)";
const EVENT_SDDL: &str = "D:(A;;0x00100002;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;LW)";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn to_io(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error((e.code().0 as u32 & 0xFFFF) as i32)
}

/// Owned security descriptor freed with `LocalFree`.
struct SharedSd(PSECURITY_DESCRIPTOR);

impl SharedSd {
    fn new(sddl: &str) -> Option<Self> {
        let sddl = wide(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        };
        (ok.is_ok() && !sd.0.is_null()).then_some(SharedSd(sd))
    }

    fn attrs(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for SharedSd {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(HLOCAL(self.0 .0));
        }
    }
}

/// Owned kernel handle.
pub struct NamedHandle(HANDLE);

unsafe impl Send for NamedHandle {}
unsafe impl Sync for NamedHandle {}

impl Drop for NamedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Result of trying to become the single running instance.
pub enum InstanceLock {
    /// This process owns the instance mutex until the guard is dropped (or the process exits).
    Acquired(NamedHandle),
    /// Another instance already owns it.
    AlreadyRunning,
}

/// Creates/opens the named mutex `name` and tries to own it, waiting up to `wait` for a previous
/// owner to exit (used by the elevated UI relaunch, whose unelevated parent is still exiting).
pub fn acquire_instance(name: &str, wait: Duration) -> io::Result<InstanceLock> {
    let wname = wide(name);
    // Open an existing mutex with only the rights we need. CreateMutexW would request full
    // access on an existing object and fail against a restrictive DACL (e.g. a squatter's),
    // so fall back to CreateMutexW only when the object does not exist yet.
    let h = match unsafe {
        OpenMutexW(MUTEX_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(wname.as_ptr()))
    } {
        Ok(h) => h,
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {
            let sd = SharedSd::new(MUTEX_SDDL);
            let sa = sd.as_ref().map(|s| s.attrs());
            match unsafe {
                CreateMutexW(sa.as_ref().map(|a| a as *const _), false, PCWSTR(wname.as_ptr()))
            } {
                Ok(h) => h,
                // Exists but was created by someone whose DACL denies us: definitely another instance.
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    return Ok(InstanceLock::AlreadyRunning)
                }
                Err(e) => return Err(to_io(e)),
            }
        }
        // Exists but the existing object's DACL denies us: another instance (or a squatter).
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => return Ok(InstanceLock::AlreadyRunning),
        Err(e) => return Err(to_io(e)),
    };
    let guard = NamedHandle(h);
    let ms = wait.as_millis().min(u32::MAX as u128) as u32;
    let r = unsafe { WaitForSingleObject(guard.0, ms) };
    if r == WAIT_OBJECT_0 || r == WAIT_ABANDONED {
        Ok(InstanceLock::Acquired(guard))
    } else {
        Ok(InstanceLock::AlreadyRunning)
    }
}

/// Returns true if some process currently holds/created the named mutex.
pub fn instance_exists(name: &str) -> bool {
    let wname = wide(name);
    match unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(wname.as_ptr())) } {
        Ok(h) => {
            drop(NamedHandle(h));
            true
        }
        Err(e) => e.code() != ERROR_FILE_NOT_FOUND.to_hresult(),
    }
}

/// Manual-reset named event shared between UI and tray.
pub struct NamedEvent(NamedHandle);

impl NamedEvent {
    /// Creates the event (or opens it if another process already did). Starts non-signaled when
    /// created; an existing event keeps its current state.
    pub fn create(name: &str) -> io::Result<(Self, bool)> {
        let wname = wide(name);
        // Open an existing event with only the rights we need (CreateEventW would request full
        // access on an existing object and fail against a restrictive DACL).
        match unsafe {
            OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(wname.as_ptr()))
        } {
            Ok(h) => return Ok((NamedEvent(NamedHandle(h)), true)),
            Err(e) if e.code() != ERROR_FILE_NOT_FOUND.to_hresult() => return Err(to_io(e)),
            _ => {}
        }
        let sd = SharedSd::new(EVENT_SDDL);
        let sa = sd.as_ref().map(|s| s.attrs());
        let h = unsafe {
            CreateEventW(sa.as_ref().map(|a| a as *const _), true, false, PCWSTR(wname.as_ptr()))
        }
        .map_err(to_io)?;
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        Ok((NamedEvent(NamedHandle(h)), existed))
    }

    /// Opens an existing event for signaling. `Ok(None)` if nobody has created it.
    pub fn open(name: &str) -> io::Result<Option<Self>> {
        let wname = wide(name);
        match unsafe {
            OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(wname.as_ptr()))
        } {
            Ok(h) => Ok(Some(NamedEvent(NamedHandle(h)))),
            Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(None),
            Err(e) => Err(to_io(e)),
        }
    }

    pub fn set(&self) {
        unsafe {
            let _ = SetEvent(self.0 .0);
        }
    }

    pub fn reset(&self) {
        unsafe {
            let _ = ResetEvent(self.0 .0);
        }
    }

    /// Waits up to `timeout` for the event; returns true if it is signaled.
    pub fn wait(&self, timeout: Duration) -> bool {
        let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        unsafe { WaitForSingleObject(self.0 .0, ms) == WAIT_OBJECT_0 }
    }
}

/// Signals the named event if it exists. Returns true if a listener had created it.
pub fn signal(name: &str) -> bool {
    match NamedEvent::open(name) {
        Ok(Some(ev)) => {
            ev.set();
            true
        }
        _ => false,
    }
}

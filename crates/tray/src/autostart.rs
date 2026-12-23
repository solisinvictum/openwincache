//! Per-user "Start with Windows" toggle via `HKCU\...\CurrentVersion\Run`.
//!
//! Task Manager's Startup tab can disable a Run entry without deleting it by writing a flag to
//! `Explorer\StartupApproved\Run`; we honor that flag when reporting the state and clear it when
//! the user re-enables autostart from the tray.

use std::io;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ,
    RRF_RT_REG_BINARY, RRF_RT_REG_SZ,
};

const RUN_KEY: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
const APPROVED_KEY: PCWSTR =
    w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run");
const VALUE_NAME: PCWSTR = w!("OpenWinCache");

fn check(rc: WIN32_ERROR) -> io::Result<()> {
    if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc.0 as i32))
    }
}

/// True when the Run entry exists and Task Manager has not disabled it.
pub fn is_enabled() -> bool {
    let mut size = 0u32;
    let rc = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, RUN_KEY, VALUE_NAME, RRF_RT_REG_SZ, None, None, Some(&mut size))
    };
    if rc != ERROR_SUCCESS {
        return false;
    }
    // Size first: Task Manager's StartupApproved value is usually 12 bytes, but a longer one must
    // not fail with ERROR_MORE_DATA and be misread as "enabled".
    let approved = |buf: Option<&mut Vec<u8>>, len: &mut u32| unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            APPROVED_KEY,
            VALUE_NAME,
            RRF_RT_REG_BINARY,
            None,
            buf.map(|b| b.as_mut_ptr().cast()),
            Some(len),
        )
    };
    let mut len = 0u32;
    if approved(None, &mut len) != ERROR_SUCCESS || len == 0 || len > 4096 {
        // No StartupApproved entry: Windows runs the Run value.
        return true;
    }
    // The value can grow between the probe and the read (ERROR_MORE_DATA updates `len`): retry.
    for _ in 0..3 {
        if len == 0 || len > 4096 {
            return true;
        }
        let mut buf = vec![0u8; len as usize];
        let rc = approved(Some(&mut buf), &mut len);
        if rc == ERROR_MORE_DATA {
            continue;
        }
        // 0x02/0x06 = enabled, 0x03/0x07 = disabled by the user in Task Manager.
        return !(rc == ERROR_SUCCESS && len > 0 && buf[0] & 1 == 1);
    }
    true
}

pub fn set_enabled(enabled: bool) -> io::Result<()> {
    if enabled {
        let exe = std::env::current_exe()?;
        let cmd = format!("\"{}\"", exe.display());
        let data: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
        let rc = unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                RUN_KEY,
                VALUE_NAME,
                REG_SZ.0,
                Some(data.as_ptr().cast()),
                (data.len() * 2) as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc.0 as i32));
        }
    } else {
        check(unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN_KEY, VALUE_NAME) })?;
    }
    // Clear any Task Manager "disabled" marker so our toggle is authoritative.
    let _ = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, APPROVED_KEY, VALUE_NAME) };
    Ok(())
}

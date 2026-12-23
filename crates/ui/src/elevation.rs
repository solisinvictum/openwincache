//! Contextual Windows UAC self-elevation for `openwincache-ui`.
//!
//! Sandbox mode (`--sandbox` or connecting to a `ServiceMode::Sandbox` service) never requires
//! administrator privileges. When connecting to a `ServiceMode::Production` service, mutating
//! IPC actions (including initial setup) require an elevated client token, so this module
//! relaunches the UI via `ShellExecuteExW` (`"runas"`).

use openwincache_protocol::{pipe, IpcRequest, IpcResponse, ServiceMode};
use std::time::Duration;

pub const NO_AUTO_ELEVATE_FLAG: &str = "--no-auto-elevate";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevateOutcome {
    /// Elevated child process was launched; the current unelevated process should exit.
    Launched,
    /// User declined/cancelled the Windows UAC prompt.
    Cancelled,
    /// Elevation could not be started for another OS reason.
    Failed(String),
}

pub fn is_elevated() -> bool {
    pipe::is_current_process_elevated()
}

/// Probes `pipe_name` quickly before creating the window to detect whether a running
/// `ServiceMode::Production` service is already listening.
///
/// Returns `false` if the service is not running, is in `Sandbox` mode, or cannot be queried.
pub fn production_service_is_running(pipe_name: &str) -> bool {
    matches!(
        pipe::request(pipe_name, &IpcRequest::GetSetupState, Duration::from_millis(300)),
        Ok(IpcResponse::SetupState(state)) if state.service_mode == ServiceMode::Production
    )
}

/// Quotes a single argument according to Windows `CommandLineToArgvW` rules.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds the relaunch parameter string from the current process's argv (excluding `argv[0]`),
/// appending `--no-auto-elevate` so a relaunched instance can never enter a UAC prompt loop.
pub fn build_relaunch_params(raw_args_without_exe: &[String]) -> String {
    let mut forwarded: Vec<String> = Vec::with_capacity(raw_args_without_exe.len() + 1);
    let mut has_guard = false;
    for arg in raw_args_without_exe {
        if arg == NO_AUTO_ELEVATE_FLAG {
            has_guard = true;
        }
        forwarded.push(quote_windows_arg(arg));
    }
    if !has_guard {
        forwarded.push(NO_AUTO_ELEVATE_FLAG.to_string());
    }
    forwarded.join(" ")
}

/// Relaunches the current `openwincache-ui.exe` executable with Windows UAC elevation (`runas`).
#[cfg(windows)]
pub fn relaunch_as_admin(owner_hwnd: isize) -> ElevateOutcome {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND, RPC_E_CHANGED_MODE};
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return ElevateOutcome::Failed(format!("Could not locate executable: {e}")),
    };
    // With the service installed, only the copy in its (admin-only) directory may be elevated: a
    // UI started from a user-writable folder could be swapped under its own running image.
    match openwincache_protocol::svcctl::installed_service_dir() {
        Ok(Some(dir)) => {
            if !exe.parent().is_some_and(|p| openwincache_protocol::svcctl::same_dir(p, &dir)) {
                return ElevateOutcome::Failed(format!(
                    "Refusing to elevate {}: only the installed copy in {} can be run as administrator",
                    exe.display(),
                    dir.display()
                ));
            }
        }
        Ok(None) => {}
        // Installed, but its directory is unknown: fail closed.
        Err(e) => return ElevateOutcome::Failed(format!("Could not verify the installed OpenWinCache: {e}")),
    }

    // args_os: std::env::args() panics on a command line that is not valid UTF-16.
    let raw_args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let params = build_relaunch_params(&raw_args);

    let verb_w: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let file_w: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let _com_guard = if hr.is_ok() {
        ComGuard(true)
    } else if hr == RPC_E_CHANGED_MODE {
        ComGuard(false)
    } else {
        ComGuard(false)
    };

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        hwnd: HWND(owner_hwnd as *mut c_void),
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    match unsafe { ShellExecuteExW(&mut sei) } {
        Ok(()) => ElevateOutcome::Launched,
        Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => ElevateOutcome::Cancelled,
        Err(e) => ElevateOutcome::Failed(e.to_string()),
    }
}

#[cfg(not(windows))]
pub fn relaunch_as_admin(_owner_hwnd: isize) -> ElevateOutcome {
    ElevateOutcome::Failed("UAC elevation is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_windows_arg_handles_plain_spaces_quotes_and_backslashes() {
        assert_eq!(quote_windows_arg("--pipe"), "--pipe");
        assert_eq!(quote_windows_arg(""), r#""""#);
        assert_eq!(quote_windows_arg(r"C:\Program Files\OpenWinCache"), r#""C:\Program Files\OpenWinCache""#);
        assert_eq!(quote_windows_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_windows_arg(r"C:\Dir With Space\"), r#""C:\Dir With Space\\""#);
    }

    #[test]
    fn build_relaunch_params_appends_guard_flag_once() {
        let p = build_relaunch_params(&[]);
        assert_eq!(p, NO_AUTO_ELEVATE_FLAG);

        let p2 = build_relaunch_params(&[
            "--pipe".into(),
            r"\\.\pipe\custom pipe".into(),
            "--software-renderer".into(),
        ]);
        assert_eq!(
            p2,
            format!(r#"--pipe "\\.\pipe\custom pipe" --software-renderer {NO_AUTO_ELEVATE_FLAG}"#)
        );

        let p3 = build_relaunch_params(&[NO_AUTO_ELEVATE_FLAG.into(), "--software-renderer".into()]);
        assert_eq!(p3, format!("{NO_AUTO_ELEVATE_FLAG} --software-renderer"));
    }

    #[test]
    fn production_probe_returns_false_for_missing_pipe() {
        assert!(!production_service_is_running(r"\\.\pipe\openwincache-nonexistent-probe-test"));
    }
}

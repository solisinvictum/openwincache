//! Native Windows HTTPS client (WinHTTP) + ShellExecute helpers for opening URLs and launching
//! downloaded Windows Setup installers.
//!
//! Uses Windows SChannel TLS and the system proxy configuration with zero extra Rust dependencies.

use crate::updater::sha256::Sha256;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub enum FetchResult {
    Ok { body: Vec<u8>, etag: Option<String> },
    NotModified,
}

pub struct DownloadOutcome {
    pub bytes_written: u64,
    pub sha256_hex: String,
}

pub enum LaunchOutcome {
    Launched,
    Cancelled,
}

/// Largest installer download accepted (a Setup.exe is a few MB; bounds a runaway response).
pub const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;

/// True for the GitHub hosts updates may come from (`host` without port, any case).
fn is_trusted_github_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let label_ok = |l: &str| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    host.split('.').all(label_ok)
        && (host == "api.github.com" || host == "github.com" || host.ends_with(".githubusercontent.com"))
}

/// Validates that an update URL uses HTTPS on the default port and points to a trusted GitHub
/// host. User info (`user@host`) is rejected: WinHTTP would connect to the part after the `@`.
pub fn validate_github_https_url(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "Update URL must use HTTPS.".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains(['@', '\\']) || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Refusing malformed update URL.".into());
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if port.is_some_and(|p| p != "443") {
        return Err("Update URL must use the default HTTPS port.".into());
    }
    if !is_trusted_github_host(host) {
        return Err(format!("Refusing untrusted update host: {host}"));
    }
    Ok(())
}

/// An ETag is sent back verbatim in `If-None-Match`: only a bounded, printable ASCII value without
/// CR/LF is used (it comes from the server and from the local state file).
pub fn is_valid_etag(tag: &str) -> bool {
    !tag.is_empty() && tag.len() <= 512 && tag.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND, RPC_E_CHANGED_MODE};
    use windows::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl,
        WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
        URL_COMPONENTS, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE,
        WINHTTP_FLAG_SECURE, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_ETAG,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpQueryOption,
        WinHttpSetOption, WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP, WINHTTP_OPTION_URL,
    };
    const INTERNET_SCHEME_HTTPS: i32 = 2;
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct WinHttpHandle(*mut c_void);

    impl WinHttpHandle {
        fn new(h: *mut c_void) -> Result<Self, String> {
            if h.is_null() {
                Err(format!(
                    "WinHTTP error: {}",
                    std::io::Error::last_os_error()
                ))
            } else {
                Ok(WinHttpHandle(h))
            }
        }
    }

    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    struct CrackedUrl {
        host: Vec<u16>,
        path: Vec<u16>,
        port: u16,
    }

    fn crack_https_url(url: &str) -> Result<CrackedUrl, String> {
        validate_github_https_url(url)?;
        let url_w: Vec<u16> = url.encode_utf16().collect();
        let mut host_buf = vec![0u16; 256];
        let mut path_buf = vec![0u16; 2048];
        let mut extra_buf = vec![0u16; 2048];
        let mut comps = URL_COMPONENTS {
            dwStructSize: std::mem::size_of::<URL_COMPONENTS>() as u32,
            lpszHostName: PWSTR(host_buf.as_mut_ptr()),
            dwHostNameLength: host_buf.len() as u32,
            lpszUrlPath: PWSTR(path_buf.as_mut_ptr()),
            dwUrlPathLength: path_buf.len() as u32,
            lpszExtraInfo: PWSTR(extra_buf.as_mut_ptr()),
            dwExtraInfoLength: extra_buf.len() as u32,
            ..Default::default()
        };
        unsafe {
            WinHttpCrackUrl(&url_w, 0, &mut comps)
                .map_err(|e| format!("Invalid URL: {e}"))?;
        }
        if comps.nScheme.0 != INTERNET_SCHEME_HTTPS {
            return Err("Update URL must use HTTPS.".into());
        }
        let host_len = comps.dwHostNameLength as usize;
        // Check what WinHTTP will actually connect to, not only the string check above.
        if comps.nPort != 443 || !is_trusted_github_host(&String::from_utf16_lossy(&host_buf[..host_len.min(host_buf.len())])) {
            return Err("Refusing untrusted update host.".into());
        }
        let path_len = comps.dwUrlPathLength as usize;
        let extra_len = comps.dwExtraInfoLength as usize;

        let mut host = host_buf[..host_len].to_vec();
        host.push(0);

        let mut path = Vec::with_capacity(path_len + extra_len + 2);
        if path_len == 0 {
            path.push('/' as u16);
        } else {
            path.extend_from_slice(&path_buf[..path_len]);
        }
        if extra_len > 0 {
            path.extend_from_slice(&extra_buf[..extra_len]);
        }
        path.push(0);

        Ok(CrackedUrl {
            host,
            path,
            port: comps.nPort,
        })
    }

    fn open_request(
        url: &str,
        user_agent: &str,
        etag: Option<&str>,
        accept_github: bool,
        receive_timeout_ms: i32,
    ) -> Result<(WinHttpHandle, WinHttpHandle, WinHttpHandle), String> {
        let cracked = crack_https_url(url)?;
        let ua_w = wide(user_agent);
        let session = unsafe {
            let h = WinHttpOpen(
                PCWSTR(ua_w.as_ptr()),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            );
            if h.is_null() {
                WinHttpOpen(
                    PCWSTR(ua_w.as_ptr()),
                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    0,
                )
            } else {
                h
            }
        };
        let session = WinHttpHandle::new(session)?;
        unsafe {
            let _ = WinHttpSetTimeouts(session.0, 15_000, 15_000, 30_000, receive_timeout_ms);
        }

        let connect = WinHttpHandle::new(unsafe {
            WinHttpConnect(session.0, PCWSTR(cracked.host.as_ptr()), cracked.port, 0)
        })?;

        let verb_w = wide("GET");
        let request = WinHttpHandle::new(unsafe {
            WinHttpOpenRequest(
                connect.0,
                PCWSTR(verb_w.as_ptr()),
                PCWSTR(cracked.path.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        })?;

        let mut headers = String::new();
        if accept_github {
            headers.push_str("Accept: application/vnd.github+json\r\n");
            headers.push_str("X-GitHub-Api-Version: 2022-11-28\r\n");
        }
        if let Some(tag) = etag.map(str::trim).filter(|s| is_valid_etag(s)) {
            headers.push_str(&format!("If-None-Match: {tag}\r\n"));
        }
        if !headers.is_empty() {
            let hdr_w: Vec<u16> = headers.encode_utf16().collect();
            unsafe {
                WinHttpAddRequestHeaders(
                    request.0,
                    &hdr_w,
                    WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
                )
                .map_err(|e| format!("Failed to set HTTP headers: {e}"))?;
            }
        }

        // GitHub redirects asset downloads to its CDN: redirects stay allowed, but never to plain
        // HTTP (the WinHTTP default, set explicitly), and the final URL is checked below.
        let policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP.to_ne_bytes();
        unsafe {
            WinHttpSetOption(Some(request.0 as *const c_void), WINHTTP_OPTION_REDIRECT_POLICY, Some(&policy))
                .map_err(|e| format!("Failed to set redirect policy: {e}"))?;
        }

        unsafe {
            WinHttpSendRequest(request.0, None, None, 0, 0, 0)
                .map_err(|e| format!("Could not reach GitHub ({e}). Check your internet connection."))?;
            WinHttpReceiveResponse(request.0, std::ptr::null_mut())
                .map_err(|e| format!("Did not receive a response from GitHub ({e})."))?;
        }
        let final_url = query_final_url(request.0)?;
        validate_github_https_url(&final_url)
            .map_err(|e| format!("Update download was redirected to an untrusted location: {e}"))?;

        Ok((session, connect, request))
    }

    /// The URL the response came from (after redirects).
    fn query_final_url(req: *mut c_void) -> Result<String, String> {
        let mut buf = vec![0u16; 4096];
        let mut size = (buf.len() * 2) as u32;
        unsafe {
            WinHttpQueryOption(req, WINHTTP_OPTION_URL, Some(buf.as_mut_ptr() as *mut c_void), &mut size)
                .map_err(|e| format!("Could not read the response URL: {e}"))?;
        }
        let len = (size as usize / 2).min(buf.len());
        Ok(String::from_utf16_lossy(&buf[..len]).trim_end_matches('\0').to_string())
    }

    fn query_status_code(req: *mut c_void) -> Result<u32, String> {
        let mut status: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        unsafe {
            WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(&mut status as *mut u32 as *mut c_void),
                &mut size,
                std::ptr::null_mut(),
            )
            .map_err(|e| format!("Could not read HTTP status: {e}"))?;
        }
        Ok(status)
    }

    fn query_header_string(req: *mut c_void, query: u32) -> Option<String> {
        let mut buf = [0u16; 512];
        let mut size = (buf.len() * 2) as u32;
        let ok = unsafe {
            WinHttpQueryHeaders(
                req,
                query,
                PCWSTR::null(),
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut size,
                std::ptr::null_mut(),
            )
            .is_ok()
        };
        if !ok || size == 0 {
            return None;
        }
        let len_u16 = (size as usize / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..len_u16]);
        let trimmed = s.trim_end_matches('\0').trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }

    pub fn http_get_bytes(
        url: &str,
        user_agent: &str,
        etag: Option<&str>,
        accept_github: bool,
    ) -> Result<FetchResult, String> {
        let (_sess, _conn, req) = open_request(url, user_agent, etag, accept_github, 30_000)?;
        let status = query_status_code(req.0)?;
        if status == 304 {
            return Ok(FetchResult::NotModified);
        }
        if status == 403 || status == 429 {
            return Err(
                "GitHub API rate limit reached. Try checking again in a few minutes.".into(),
            );
        }
        if status != 200 {
            return Err(format!("GitHub returned HTTP {status}."));
        }

        let etag_out = query_header_string(req.0, WINHTTP_QUERY_ETAG).filter(|t| is_valid_etag(t));
        let mut body = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let mut avail = 0u32;
            unsafe {
                WinHttpQueryDataAvailable(req.0, &mut avail)
                    .map_err(|e| format!("Error reading response: {e}"))?;
            }
            if avail == 0 {
                break;
            }
            let to_read = (avail as usize).min(chunk.len()) as u32;
            let mut read = 0u32;
            unsafe {
                WinHttpReadData(req.0, chunk.as_mut_ptr() as *mut c_void, to_read, &mut read)
                    .map_err(|e| format!("Error reading response: {e}"))?;
            }
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read as usize]);
            // Guard against unexpectedly huge JSON responses (16 MiB cap)
            if body.len() > 16 * 1024 * 1024 {
                return Err("Response exceeded maximum allowed size.".into());
            }
        }
        Ok(FetchResult::Ok { body, etag: etag_out })
    }

    pub fn http_download_to_file(
        url: &str,
        dest: &Path,
        expected_size_hint: u64,
        user_agent: &str,
        cancel: &AtomicBool,
        mut on_progress: impl FnMut(u64, u64),
    ) -> Result<DownloadOutcome, String> {
        let (_sess, _conn, req) = open_request(url, user_agent, None, false, 60_000)?;
        let status = query_status_code(req.0)?;
        if status != 200 {
            return Err(format!("Download failed (HTTP {status})."));
        }

        let total_bytes = query_header_string(req.0, WINHTTP_QUERY_CONTENT_LENGTH)
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(expected_size_hint);
        if total_bytes > MAX_INSTALLER_BYTES {
            return Err("Download failed: the installer is larger than allowed.".into());
        }

        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Could not create download folder: {e}"))?;
        }
        let mut file = std::fs::File::create(dest)
            .map_err(|e| format!("Could not create download file: {e}"))?;

        let mut hasher = Sha256::new();
        let mut downloaded = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        on_progress(0, total_bytes);

        loop {
            if cancel.load(Ordering::Relaxed) {
                drop(file);
                let _ = std::fs::remove_file(dest);
                return Err("Download cancelled.".into());
            }
            let mut avail = 0u32;
            unsafe {
                WinHttpQueryDataAvailable(req.0, &mut avail)
                    .map_err(|e| format!("Download interrupted: {e}"))?;
            }
            if avail == 0 {
                break;
            }
            let to_read = (avail as usize).min(buf.len()) as u32;
            let mut read = 0u32;
            unsafe {
                WinHttpReadData(req.0, buf.as_mut_ptr() as *mut c_void, to_read, &mut read)
                    .map_err(|e| format!("Download interrupted: {e}"))?;
            }
            if read == 0 {
                break;
            }
            if downloaded + read as u64 > MAX_INSTALLER_BYTES {
                drop(file);
                let _ = std::fs::remove_file(dest);
                return Err("Download failed: the installer is larger than allowed.".into());
            }
            let slice = &buf[..read as usize];
            file.write_all(slice)
                .map_err(|e| format!("Failed writing installer to disk: {e}"))?;
            hasher.update(slice);
            downloaded += read as u64;
            on_progress(downloaded, total_bytes);
        }

        file.flush()
            .map_err(|e| format!("Failed flushing installer file: {e}"))?;
        Ok(DownloadOutcome {
            bytes_written: downloaded,
            sha256_hex: hasher.finalize_hex(),
        })
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    fn init_com() -> ComGuard {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        ComGuard(hr.is_ok() && hr != RPC_E_CHANGED_MODE)
    }

    pub fn open_url_in_browser(url: &str) -> Result<(), String> {
        validate_github_https_url(url)?;
        let _com = init_com();
        let verb_w = wide("open");
        let url_w = wide(url);
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            hwnd: HWND::default(),
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(url_w.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        unsafe {
            ShellExecuteExW(&mut sei).map_err(|e| format!("Could not open browser: {e}"))?;
        }
        Ok(())
    }

    /// Launches the downloaded installer (UAC elevates it) after checking its SHA-256 once more.
    /// The file stays open without write or delete sharing until Setup has started, so nothing
    /// can swap it between the check and the launch.
    pub fn launch_installer(exe_path: &Path, expected_sha256: &str) -> Result<LaunchOutcome, String> {
        use std::io::Read;
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let mut locked = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(exe_path)
            .map_err(|_| "Downloaded installer file could not be found.".to_string())?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = locked
                .read(&mut buf)
                .map_err(|e| format!("Could not read the downloaded installer: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        if !hasher.finalize_hex().eq_ignore_ascii_case(expected_sha256) {
            drop(locked);
            let _ = std::fs::remove_file(exe_path);
            return Err("The downloaded installer changed after verification and was deleted. Download it again.".into());
        }
        let _com = init_com();
        let verb_w = wide("open");
        let file_w: Vec<u16> = exe_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            hwnd: HWND::default(),
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(file_w.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        let res = unsafe { ShellExecuteExW(&mut sei) };
        drop(locked);
        match res {
            Ok(()) => Ok(LaunchOutcome::Launched),
            Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => Ok(LaunchOutcome::Cancelled),
            Err(e) => Err(format!("Could not start installer: {e}")),
        }
    }
}

#[cfg(windows)]
pub use win::{http_download_to_file, http_get_bytes, launch_installer, open_url_in_browser};

#[cfg(not(windows))]
pub fn http_get_bytes(
    _url: &str,
    _user_agent: &str,
    _etag: Option<&str>,
    _accept_github: bool,
) -> Result<FetchResult, String> {
    Err("Update checks are only supported on Windows.".into())
}

#[cfg(not(windows))]
pub fn http_download_to_file(
    _url: &str,
    _dest: &Path,
    _expected_size_hint: u64,
    _user_agent: &str,
    _cancel: &AtomicBool,
    _on_progress: impl FnMut(u64, u64),
) -> Result<DownloadOutcome, String> {
    Err("Update downloads are only supported on Windows.".into())
}

#[cfg(not(windows))]
pub fn open_url_in_browser(_url: &str) -> Result<(), String> {
    Err("Opening URLs is only supported on Windows.".into())
}

#[cfg(not(windows))]
pub fn launch_installer(_exe_path: &Path, _expected_sha256: &str) -> Result<LaunchOutcome, String> {
    Err("Launching installers is only supported on Windows.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_github_https_urls_only() {
        assert!(validate_github_https_url(
            "https://api.github.com/repos/openwincache/openwincache/releases"
        )
        .is_ok());
        assert!(validate_github_https_url(
            "https://github.com/openwincache/openwincache/releases/download/v0.2.0/setup.exe"
        )
        .is_ok());
        assert!(validate_github_https_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        )
        .is_ok());
        assert!(validate_github_https_url("http://github.com/openwincache/openwincache").is_err());
        assert!(validate_github_https_url("https://evil.example.com/setup.exe").is_err());
        assert!(validate_github_https_url("https://notgithub.com/setup.exe").is_err());
        // Review 83c26f4c: user info would make WinHTTP connect to the host after the `@`.
        assert!(validate_github_https_url("https://github.com:443@evil.com/setup.exe").is_err());
        assert!(validate_github_https_url("https://github.com@evil.com/setup.exe").is_err());
        assert!(validate_github_https_url("https://github.com:8443/setup.exe").is_err());
        assert!(validate_github_https_url("https://github.com:443/setup.exe").is_ok());
        assert!(validate_github_https_url("https://evil.com\\.github.com/setup.exe").is_err());
    }

    #[test]
    fn etags_are_printable_ascii_only() {
        assert!(is_valid_etag("W/\"abc123\""));
        assert!(!is_valid_etag("\"x\"\r\nX-Injected: 1"));
        assert!(!is_valid_etag(""));
        assert!(!is_valid_etag(&"a".repeat(513)));
    }
}

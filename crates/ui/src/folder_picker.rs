//! Native Windows Explorer folder picker built on the Common Item Dialog (`IFileOpenDialog`).
//! Runs on a dedicated COM STA thread so the Slint event loop stays responsive while modal.

use crate::i18n::t;
use std::path::{Path, PathBuf};

pub const DEFAULT_CACHE_FILENAME: &str = "cache.owc";

/// Returns the active Win32 window handle for the calling UI thread, encoded as `isize`
/// so it can be sent to the folder-picker STA worker thread.
pub fn current_owner_hwnd() -> isize {
    #[cfg(windows)]
    unsafe {
        let hwnd = windows::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow();
        hwnd.0 as isize
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Normalizes a drive-only string like `"E:"` into `"E:\\"`.
fn normalize_drive_hint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        format!("{trimmed}\\")
    } else {
        trimmed.to_string()
    }
}

/// Resolves the deepest existing directory from a path hint (which may be a file path,
/// a not-yet-created directory, or a drive letter like `"E:"`).
pub fn resolve_initial_dir(hint: Option<&str>) -> Option<PathBuf> {
    let raw = hint?.trim();
    // `\\?\D:\...` is a valid local cache path; `\\?\UNC\...` and other device paths are not.
    let raw = match raw.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') && rest.as_bytes()[0].is_ascii_alphabetic() => rest,
        _ => raw,
    };
    // UNC/device hints: probing them blocks on SMB for the network timeout.
    if raw.is_empty() || raw.starts_with(['\\', '/']) {
        return None;
    }
    let normalized = normalize_drive_hint(raw);
    let path = Path::new(&normalized);
    for ancestor in path.ancestors() {
        if !ancestor.as_os_str().is_empty() && ancestor.is_dir() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// Builds a cache file path inside `folder`, preserving a custom filename (with an extension,
/// such as `custom.owc`) from `existing_path` when present, or defaulting to `cache.owc`.
pub fn cache_file_path_in_folder(folder: &str, existing_path: &str) -> String {
    if folder.trim().is_empty() {
        // Never produce a bare relative `cache.owc`; the empty path is rejected by validation.
        return String::new();
    }
    let filename = existing_cache_filename(existing_path).unwrap_or(DEFAULT_CACHE_FILENAME);
    let norm_folder = normalize_drive_hint(folder);
    let trimmed = norm_folder.trim_end_matches(['\\', '/']);
    let base = if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        format!("{trimmed}\\")
    } else if trimmed.is_empty() {
        norm_folder
    } else {
        trimmed.to_string()
    };
    Path::new(&base).join(filename).to_string_lossy().into_owned()
}

fn existing_cache_filename(existing_path: &str) -> Option<&str> {
    let trimmed = existing_path.trim();
    if trimmed.is_empty() || trimmed.ends_with('\\') || trimmed.ends_with('/') {
        return None;
    }
    let p = Path::new(trimmed);
    let name = p.file_name()?.to_str()?;
    // Keep the filename only if it looks like a file (has an extension like `.owc`)
    // and is not a drive token.
    if name.ends_with(':') || p.extension().is_none() || name.ends_with(['.', ' ']) {
        return None;
    }
    // Win32 maps reserved device names to devices whatever the extension (`NUL.owc` is NUL).
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved || name.contains(':') {
        return None;
    }
    Some(name)
}

/// Opens the native Windows Explorer folder picker (`IFileOpenDialog` with `FOS_PICKFOLDERS`).
/// Returns `Ok(Some(path))` if the user chose a folder, `Ok(None)` if cancelled.
///
/// Must be called from a worker thread (this function initializes COM STA for the call).
#[cfg(windows)]
pub fn pick_folder(
    owner_hwnd: isize,
    title: &str,
    initial_hint: Option<&str>,
) -> Result<Option<String>, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND, RPC_E_CHANGED_MODE};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName,
        FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
    };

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
        return Err(format!("COM initialization failed: {hr:?}"));
    };

    let dialog: IFileOpenDialog = unsafe {
        CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("Failed to create folder dialog: {e}"))?
    };

    let opts = unsafe { dialog.GetOptions().map_err(|e| e.to_string())? };
    unsafe {
        dialog
            .SetOptions(
                opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR,
            )
            .map_err(|e| e.to_string())?;
    }

    let title_wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let _ = unsafe { dialog.SetTitle(PCWSTR(title_wide.as_ptr())) };

    let ok_wide: Vec<u16> = t("Select folder").encode_utf16().chain(std::iter::once(0)).collect();
    let _ = unsafe { dialog.SetOkButtonLabel(PCWSTR(ok_wide.as_ptr())) };

    if let Some(dir) = resolve_initial_dir(initial_hint) {
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        if let Ok(item) = unsafe {
            SHCreateItemFromParsingName::<_, _, IShellItem>(PCWSTR(wide.as_ptr()), None)
        } {
            let _ = unsafe { dialog.SetFolder(&item) };
        }
    }

    let owner = HWND(owner_hwnd as *mut c_void);
    match unsafe { dialog.Show(owner) } {
        Ok(()) => {}
        Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => return Ok(None),
        Err(e) => return Err(e.to_string()),
    }

    let item: IShellItem = unsafe { dialog.GetResult().map_err(|e| e.to_string())? };
    let pwstr = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH).map_err(|e| e.to_string())? };
    let path_res = unsafe {
        let res = pwstr.to_string().map_err(|e| e.to_string());
        CoTaskMemFree(Some(pwstr.0 as *const c_void));
        res
    };
    path_res.map(Some)
}

#[cfg(not(windows))]
pub fn pick_folder(
    _owner_hwnd: isize,
    _title: &str,
    _initial_hint: Option<&str>,
) -> Result<Option<String>, String> {
    Err("Folder picker is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picker_rejects_device_names_and_empty_folders() {
        assert_eq!(cache_file_path_in_folder(r"D:\New", r"E:\c\NUL.owc"), r"D:\New\cache.owc");
        assert_eq!(cache_file_path_in_folder(r"D:\New", r"E:\c\com1.bin"), r"D:\New\cache.owc");
        assert_eq!(cache_file_path_in_folder(r"D:\New", r"E:\c\x.owc."), r"D:\New\cache.owc");
        assert_eq!(cache_file_path_in_folder(r"D:\New", r"E:\c\console.owc"), r"D:\New\console.owc");
        assert_eq!(cache_file_path_in_folder("   ", ""), "");
    }

    #[test]
    fn cache_file_path_appends_default_filename() {
        assert_eq!(
            cache_file_path_in_folder(r"E:\FastCache", ""),
            r"E:\FastCache\cache.owc"
        );
        assert_eq!(
            cache_file_path_in_folder(r"E:\FastCache\", ""),
            r"E:\FastCache\cache.owc"
        );
        assert_eq!(cache_file_path_in_folder(r"E:\", ""), r"E:\cache.owc");
        assert_eq!(cache_file_path_in_folder("E:", ""), r"E:\cache.owc");
    }

    #[test]
    fn cache_file_path_preserves_custom_filename() {
        assert_eq!(
            cache_file_path_in_folder(r"D:\CacheDir", r"E:\OpenWinCache\my_cache.owc"),
            r"D:\CacheDir\my_cache.owc"
        );
        assert_eq!(
            cache_file_path_in_folder(r"D:\", r"E:\OpenWinCache\custom.bin"),
            r"D:\custom.bin"
        );
    }

    #[test]
    fn cache_file_path_ignores_folder_like_existing_path() {
        assert_eq!(
            cache_file_path_in_folder(r"D:\CacheDir", r"E:\SomeFolder"),
            r"D:\CacheDir\cache.owc"
        );
        assert_eq!(
            cache_file_path_in_folder(r"D:\CacheDir", r"E:\SomeFolder\"),
            r"D:\CacheDir\cache.owc"
        );
    }

    #[test]
    fn resolve_initial_dir_walks_up_to_existing_parent() {
        let tmp = std::env::temp_dir();
        let nonexistent_child = tmp.join("owc_nonexistent_subdir_12345").join("cache.owc");
        let resolved = resolve_initial_dir(Some(&nonexistent_child.to_string_lossy()));
        assert_eq!(resolved.as_deref(), Some(tmp.as_path()));
        assert!(resolve_initial_dir(None).is_none());
        assert!(resolve_initial_dir(Some("   ")).is_none());
        assert!(resolve_initial_dir(Some(r"\\10.255.255.1\share\cache.owc")).is_none());
        assert!(resolve_initial_dir(Some(r"\\?\UNC\10.255.255.1\share\cache.owc")).is_none());
        let verbatim = format!(r"\\?\{}", nonexistent_child.display());
        assert_eq!(resolve_initial_dir(Some(&verbatim)).as_deref(), Some(tmp.as_path()));
    }
}

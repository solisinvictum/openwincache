//! Production disk online recovery and dual-mount safety checks.

use openwincache_engine::backend::windows_disk::{
    is_protected_system_disk, parse_volume_extents, set_disk_offline,
};
use std::ffi::c_void;
use std::io;
use std::path::Path;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;

// IOCTL codes (CTL_CODE values from winioctl.h), same as engine's windows_disk module.
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_device(path: &str) -> io::Result<HANDLE> {
    let w = wide(path);
    unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))
}

fn ioctl(h: HANDLE, code: u32, out: &mut [u8]) -> io::Result<usize> {
    let mut ret = 0u32;
    unsafe {
        DeviceIoControl(
            h,
            code,
            None,
            0,
            Some(out.as_mut_ptr() as *mut c_void),
            out.len() as u32,
            Some(&mut ret),
            None,
        )
    }
    .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))?;
    Ok(ret as usize)
}

/// Physical disk numbers hosting the volume that contains `path` (via
/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` on `\\.\X:`). Empty when the path has no drive letter.
fn volume_disk_numbers(path: &Path) -> io::Result<Vec<u32>> {
    let Some(letter) = path
        .components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .and_then(|s| s.strip_suffix(':'))
        .and_then(|s| s.chars().next())
        .filter(|c| c.is_ascii_alphabetic())
    else {
        return Ok(Vec::new());
    };
    let vol = format!(r"\\.\{}:", letter.to_ascii_uppercase());
    let h = open_device(&vol)?;
    let mut out = [0u8; 4096];
    let n = ioctl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &mut out)?;
    unsafe {
        let _ = CloseHandle(h);
    }
    Ok(parse_volume_extents(&out[..n]).into_iter().map(|e| e.0).collect())
}

/// Takes the target HDD offline for the duration of the cache run. Refuses protected
/// system/boot/pagefile disks and the disk that hosts the cache file itself.
pub fn prepare_physical_hdd(disk_number: u32, cache_file: Option<&Path>) -> io::Result<()> {
    if is_protected_system_disk(disk_number)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("PhysicalDrive{disk_number} is protected (OS/boot/pagefile); refusing"),
        ));
    }
    if let Some(cf) = cache_file {
        // Volumes without disk extents (RAM disks, some virtual drivers) cannot host the HDD.
        if volume_disk_numbers(cf).unwrap_or_default().contains(&disk_number) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "cache file {} lives on PhysicalDrive{disk_number}; refusing to offline it",
                    cf.display()
                ),
            ));
        }
    }
    set_disk_offline(disk_number, true)
}

pub fn restore_physical_hdd(disk_number: u32) -> io::Result<()> {
    set_disk_offline(disk_number, false)
}
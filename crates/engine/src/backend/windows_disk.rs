//! Real Windows storage backends for production use.
//!
//! SAFETY MODEL: nothing in this module may touch a physical disk unless the process explicitly
//! called [`allow_physical_access`]. Only production entry points (the service in `--service` /
//! `--console-prod` mode and the CLI `recover` command) ever do so. Development, the sandbox and all
//! automated tests never enable it, so raw-disk access is rejected with `PermissionDenied`.

use crate::backend::iocp::{wide, AlignedIo, IocpFile, OpenOptions};
use crate::engine::compute_hdd_fingerprint;
use crate::rules::{query_usn_journal_handle, UsnState};
use crate::traits::{BlockDevice, CacheStore};
use openwincache_protocol::{
    DiskInfo, PartitionInfo, SetupConfig, VolumeInfo, OPENCACHE_GPT_TYPE_GUID,
};
use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, GetDiskFreeSpaceExW, GetDriveTypeW, GetVolumeInformationW,
    GetFileInformationByHandle, SetEndOfFile, SetFilePointerEx, SetFileValidData,
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_SPARSE_FILE, FILE_BEGIN, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::System::IO::DeviceIoControl;

static PHYSICAL_ACCESS: AtomicBool = AtomicBool::new(false);

/// Enables raw physical-disk access for this process. Call only from production entry points.
pub fn allow_physical_access() {
    PHYSICAL_ACCESS.store(true, Ordering::SeqCst);
}
pub fn physical_access_allowed() -> bool {
    PHYSICAL_ACCESS.load(Ordering::SeqCst)
}
fn require_physical() -> io::Result<()> {
    if physical_access_allowed() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "physical disk access is disabled in this process (sandbox/test mode)",
        ))
    }
}

// IOCTL codes (CTL_CODE values from winioctl.h)
const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const IOCTL_DISK_GET_DISK_ATTRIBUTES: u32 = 0x0007_00F0;
const IOCTL_DISK_SET_DISK_ATTRIBUTES: u32 = 0x0007_C0F4;
const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
const FSCTL_LOCK_VOLUME: u32 = 0x0009_0018;
const FSCTL_DISMOUNT_VOLUME: u32 = 0x0009_0020;
const DISK_ATTRIBUTE_OFFLINE: u64 = 0x1;

const EFI_SYSTEM_PARTITION_GUID: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
const MAX_PHYSICAL_DISK_PROBE: u32 = 64;

fn werr(e: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32)
}

/// Opens a handle for querying a device/volume. Prefers `GENERIC_READ` (required by
/// `IOCTL_DISK_GET_LENGTH_INFO` and `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` on Windows) and falls
/// back to access `0` (metadata-only) if `GENERIC_READ` is denied.
fn open_read_or_query(path: &str) -> io::Result<HANDLE> {
    let w = wide(path);
    let r = unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            0x8000_0000, // GENERIC_READ
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    };
    if let Ok(h) = r {
        return Ok(h);
    }
    unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .map_err(werr)
}

fn ioctl(h: HANDLE, code: u32, input: Option<&[u8]>, out: &mut [u8]) -> io::Result<usize> {
    let mut ret = 0u32;
    unsafe {
        DeviceIoControl(
            h,
            code,
            input.map(|i| i.as_ptr() as *const c_void),
            input.map_or(0, |i| i.len() as u32),
            if out.is_empty() { None } else { Some(out.as_mut_ptr() as *mut c_void) },
            out.len() as u32,
            Some(&mut ret),
            None,
        )
    }
    .map_err(werr)?;
    Ok(ret as usize)
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn guid_to_string(b: &[u8]) -> String {
    // GUID: u32 LE, u16 LE, u16 LE, 8 bytes
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32_at(b, 0),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

// ---------------------------------------------------------------- parsing helpers (unit-tested)

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionEntry {
    pub number: u32,
    pub offset: u64,
    pub length: u64,
    pub gpt_type: Option<String>,
    pub mbr_boot_indicator: bool,
}

/// Parses an `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` buffer.
pub fn parse_drive_layout(buf: &[u8]) -> Vec<PartitionEntry> {
    const HDR: usize = 48;
    const ENTRY: usize = 144;
    if buf.len() < HDR {
        return vec![];
    }
    let style = u32_at(buf, 0);
    let count = u32_at(buf, 4) as usize;
    let mut out = Vec::new();
    for i in 0..count {
        let o = HDR + i * ENTRY;
        if o + ENTRY > buf.len() {
            break;
        }
        let pstyle = u32_at(buf, o);
        let offset = u64_at(buf, o + 8);
        let length = u64_at(buf, o + 16);
        let number = u32_at(buf, o + 24);
        if length == 0 {
            continue;
        }
        let (gpt_type, boot) = if pstyle == 1 || style == 1 {
            (Some(guid_to_string(&buf[o + 32..o + 48])), false)
        } else {
            (None, buf[o + 33] != 0)
        };
        out.push(PartitionEntry { number, offset, length, gpt_type, mbr_boot_indicator: boot });
    }
    out
}

/// Extracts a stable partition-table disk identifier from an `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` buffer:
/// `"gpt:<uuid>"` for GPT disks, `"mbr:<8-hex>"` for MBR disks, or `""` for uninitialized/raw disks.
pub fn parse_disk_guid(buf: &[u8]) -> String {
    if buf.len() < 24 {
        return String::new();
    }
    let style = u32_at(buf, 0);
    if style == 1 {
        // DRIVE_LAYOUT_INFORMATION_GPT.DiskId starts at offset 8 (16 bytes).
        let guid_bytes = &buf[8..24];
        if guid_bytes.iter().all(|&b| b == 0) {
            return String::new();
        }
        format!("gpt:{}", guid_to_string(guid_bytes))
    } else if style == 0 {
        // DRIVE_LAYOUT_INFORMATION_MBR.Signature starts at offset 8 (4 bytes).
        let sig = u32_at(buf, 8);
        if sig == 0 {
            return String::new();
        }
        format!("mbr:{sig:08x}")
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StorageDescriptorInfo {
    pub vendor: String,
    pub model: String,
    pub serial: String,
    pub bus_type: String,
}

fn cstr_at(buf: &[u8], off: usize) -> String {
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let end = buf[off..].iter().position(|&b| b == 0).map_or(buf.len(), |p| off + p);
    String::from_utf8_lossy(&buf[off..end]).trim().to_string()
}

/// Parses a `STORAGE_DEVICE_DESCRIPTOR` buffer returned by `IOCTL_STORAGE_QUERY_PROPERTY`.
pub fn parse_storage_descriptor(buf: &[u8]) -> StorageDescriptorInfo {
    if buf.len() < 32 {
        return StorageDescriptorInfo { model: "Unknown".into(), bus_type: "Storage".into(), ..Default::default() };
    }
    let vendor = cstr_at(buf, u32_at(buf, 12) as usize);
    let product = cstr_at(buf, u32_at(buf, 16) as usize);
    let serial = cstr_at(buf, u32_at(buf, 24) as usize);
    let bus_type = match u32_at(buf, 28) {
        1 => "SCSI",
        3 => "ATA",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        14 | 15 => "Virtual",
        17 => "NVMe",
        _ => "Storage",
    }
    .to_string();

    let model = if product.is_empty() {
        if vendor.is_empty() { "Unknown".into() } else { vendor.clone() }
    } else if !vendor.is_empty()
        && !product.to_ascii_lowercase().starts_with(&vendor.to_ascii_lowercase())
        && !vendor.eq_ignore_ascii_case("OWCACHE")
    {
        format!("{vendor} {product}")
    } else {
        product
    };

    StorageDescriptorInfo { vendor, model, serial, bus_type }
}

/// Returns `true` if a physical disk descriptor belongs to OpenWinCache's own loopback iSCSI disk.
pub fn is_openwincache_virtual_disk(vendor: &str, model: &str) -> bool {
    vendor.trim().eq_ignore_ascii_case("OWCACHE")
        || model.trim().to_ascii_lowercase().contains("openwincachedisk")
}

/// Flexibly resolves the saved target HDD across reboots, controller changes, USB bridges,
/// and shifted `PhysicalDriveN` indices without ever silently selecting a different drive.
pub fn match_target_hdd<'a>(disks: &'a [DiskInfo], cfg: &SetupConfig) -> Result<&'a DiskInfo, String> {
    let eligible: Vec<&DiskInfo> = disks.iter().filter(|d| !d.is_system_or_boot).collect();

    // Tier 1: Exact partition-table disk GUID / MBR signature match (survives port/number/USB changes).
    let want_guid = cfg.target_hdd_guid.trim();
    if !want_guid.is_empty() {
        let matches: Vec<&DiskInfo> = eligible
            .iter()
            .copied()
            .filter(|d| !d.disk_guid.is_empty() && d.disk_guid.eq_ignore_ascii_case(want_guid))
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0]);
        }
    }

    // Tier 2: Exact hardware serial number match (disambiguated by size if needed).
    let want_serial = cfg.target_hdd_serial.trim();
    if !want_serial.is_empty() {
        let mut matches: Vec<&DiskInfo> = eligible
            .iter()
            .copied()
            .filter(|d| {
                !d.serial_number.is_empty() && d.serial_number.eq_ignore_ascii_case(want_serial)
            })
            .collect();
        if matches.len() > 1 && cfg.target_hdd_size_bytes > 0 {
            matches.retain(|d| d.size_bytes == cfg.target_hdd_size_bytes);
        }
        if matches.len() == 1 {
            return Ok(matches[0]);
        }
    }

    // The weaker tiers below must never pick a disk whose own identity contradicts the saved
    // one: a known, different GUID or serial means it is another drive (e.g. a same-size,
    // same-model replacement), whatever its number or capacity.
    let identity_conflict = |d: &DiskInfo| {
        (!want_guid.is_empty() && !d.disk_guid.is_empty() && !d.disk_guid.eq_ignore_ascii_case(want_guid))
            || (!want_serial.is_empty()
                && !d.serial_number.is_empty()
                && !d.serial_number.eq_ignore_ascii_case(want_serial))
    };

    // Tier 3: Saved disk number, verified not to contradict saved GUID, serial or exact capacity.
    if let Some(&cand) = eligible.iter().find(|d| d.disk_number == cfg.target_hdd_disk) {
        let guid_conflict = identity_conflict(cand);
        let size_conflict = cfg.target_hdd_size_bytes > 0
            && cand.size_bytes > 0
            && cand.size_bytes != cfg.target_hdd_size_bytes;
        if !guid_conflict && !size_conflict {
            return Ok(cand);
        }
    }

    // Tier 4: Unique capacity (+ model when known) match when disk number shifted and GUID/serial were unavailable.
    if cfg.target_hdd_size_bytes > 0 {
        let want_model = cfg.target_hdd_model.trim();
        let mut matches: Vec<&DiskInfo> = eligible
            .iter()
            .copied()
            .filter(|d| d.size_bytes == cfg.target_hdd_size_bytes && !identity_conflict(d))
            .collect();
        if !want_model.is_empty() {
            let by_model: Vec<&DiskInfo> = matches
                .iter()
                .copied()
                .filter(|d| d.model.eq_ignore_ascii_case(want_model))
                .collect();
            if !by_model.is_empty() {
                matches = by_model;
            }
        }
        if matches.len() == 1 {
            return Ok(matches[0]);
        }
    }

    Err(format!(
        "target hard drive (Disk {}, {}) could not be found or no longer matches the saved disk identity",
        cfg.target_hdd_disk,
        if cfg.target_hdd_model.is_empty() {
            cfg.target_hdd_label.as_str()
        } else {
            cfg.target_hdd_model.as_str()
        }
    ))
}

/// Parses `VOLUME_DISK_EXTENTS` into (disk_number, start, length).
pub fn parse_volume_extents(buf: &[u8]) -> Vec<(u32, u64, u64)> {
    if buf.len() < 8 {
        return vec![];
    }
    let n = u32_at(buf, 0) as usize;
    let mut v = Vec::new();
    for i in 0..n {
        let o = 8 + i * 24;
        if o + 24 > buf.len() {
            break;
        }
        v.push((u32_at(buf, o), u64_at(buf, o + 8), u64_at(buf, o + 16)));
    }
    v
}

/// Facts that decide whether a disk is off-limits.
#[derive(Debug, Clone, Default)]
pub struct DiskFacts {
    pub disk_number: u32,
    pub hosts_windows_dir: bool,
    pub hosts_pagefile: bool,
    pub has_boot_or_system_partition: bool,
}

/// Pure guard logic: the OS / boot / pagefile disk is never eligible.
pub fn is_protected(f: &DiskFacts) -> bool {
    f.hosts_windows_dir || f.hosts_pagefile || f.has_boot_or_system_partition
}

fn windows_drive_letter() -> Option<char> {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n < 2 {
        return None;
    }
    char::from_u32(buf[0] as u32).map(|c| c.to_ascii_uppercase())
}

/// Opens a device for metadata IOCTLs only. Without read or write access Windows opens the device
/// directly instead of going through its file system, so this returns even while the file system is
/// stuck waiting for a disk that does not answer (our own iSCSI disk after a service crash).
fn open_query_only(path: &str) -> io::Result<HANDLE> {
    let w = wide(path);
    unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .map_err(werr)
}

fn volume_extents(letter: char) -> Vec<(u32, u64, u64)> {
    let path = format!(r"\\.\{}:", letter);
    let Ok(h) = open_query_only(&path) else { return vec![] };
    let h = OwnedHandle(h);
    let mut out = vec![0u8; 4096];
    match ioctl(h.0, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, &mut out) {
        Ok(n) => parse_volume_extents(&out[..n]),
        Err(_) => vec![],
    }
}

fn volume_disks(letter: char) -> Vec<u32> {
    volume_extents(letter).into_iter().map(|e| e.0).collect()
}

/// Returns `(drive_letter, partition_offset_bytes)` for every mounted volume residing on `disk_number`.
/// Requires physical access to be enabled.
pub fn list_disk_volume_mounts(disk_number: u32) -> io::Result<Vec<(String, u64)>> {
    require_physical()?;
    let mut out = Vec::new();
    for letter in 'A'..='Z' {
        // Find the disk first: `exists` hangs on volumes of an iSCSI disk that does not answer.
        let extent = volume_extents(letter).into_iter().find(|e| e.0 == disk_number);
        if let Some((_, start_offset, _)) = extent {
            if Path::new(&format!("{}:\\", letter)).exists() {
                out.push((format!("{}:", letter), start_offset));
            }
        }
    }
    Ok(out)
}

/// Returns the partition start byte offset for a mounted volume drive letter (e.g. `"D:"`).
/// Requires physical access to be enabled.
pub fn volume_partition_offset(drive_letter: &str) -> io::Result<u64> {
    require_physical()?;
    let norm = openwincache_protocol::normalize_drive_letter(drive_letter).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid drive letter")
    })?;
    let ch = norm.chars().next().unwrap();
    volume_extents(ch)
        .into_iter()
        .next()
        .map(|(_, start_offset, _)| start_offset)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "volume extent not found"))
}

/// Returns `true` if `disk_number` is OpenWinCache's own loopback iSCSI disk.
fn is_own_virtual_disk(disk_number: u32) -> bool {
    open_query_only(&physical_path(disk_number)).is_ok_and(|raw| {
        let h = OwnedHandle(raw);
        let desc = disk_storage_descriptor(h.0);
        is_openwincache_virtual_disk(&desc.vendor, &desc.model)
    })
}

/// Every mounted drive letter with the physical disks its volume spans, plus the Windows letter.
/// Scanned once and shared so callers never re-probe `A:`..`Z:` for every disk.
///
/// Letters on OpenWinCache's own iSCSI disk are left out without touching their file system: after a
/// crash it answers nothing until this service is back, so waiting for it would deadlock the start.
struct MountScan {
    letters: Vec<(char, Vec<u32>)>,
    windows_letter: Option<char>,
}

impl MountScan {
    fn new() -> Self {
        let mut own: HashMap<u32, bool> = HashMap::new();
        let letters = ('A'..='Z')
            .map(|l| (l, volume_disks(l)))
            .filter(|(_, disks)| !disks.iter().any(|&n| *own.entry(n).or_insert_with(|| is_own_virtual_disk(n))))
            .filter(|(l, _)| Path::new(&format!("{l}:\\")).exists())
            .collect();
        MountScan { letters, windows_letter: windows_drive_letter() }
    }

    fn letters_on(&self, disk_number: u32) -> impl Iterator<Item = char> + '_ {
        self.letters
            .iter()
            .filter(move |(_, disks)| disks.contains(&disk_number))
            .map(|(l, _)| *l)
    }

    /// Builds the protection facts for `disk_number`. `layout` is `None` when the partition table
    /// could not be read.
    fn disk_facts(
        &self,
        disk_number: u32,
        layout: Option<&[PartitionEntry]>,
        is_offline: bool,
    ) -> DiskFacts {
        let mut f = DiskFacts { disk_number, ..Default::default() };
        for letter in self.letters_on(disk_number) {
            if Some(letter) == self.windows_letter {
                f.hosts_windows_dir = true;
            }
            match std::fs::metadata(format!("{letter}:\\pagefile.sys")) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                _ => f.hosts_pagefile = true, // exists, or exists-but-inaccessible: be conservative
            }
        }
        f.has_boot_or_system_partition = match layout {
            Some(parts) => parts.iter().any(|p| {
                p.mbr_boot_indicator || p.gpt_type.as_deref() == Some(EFI_SYSTEM_PARTITION_GUID)
            }),
            // Unreadable layout: stay conservative for Online disks. Windows refuses to offline its
            // own boot/system/pagefile disk, so an Offline disk (e.g. the cached HDD kept offline
            // across a reboot) can never be the running system disk and must stay selectable.
            None => !is_offline,
        };
        f
    }
}

pub fn probe_disk_facts(disk_number: u32) -> io::Result<DiskFacts> {
    require_physical()?;
    let (layout, is_offline) = match open_read_or_query(&physical_path(disk_number)) {
        Ok(raw) => {
            let h = OwnedHandle(raw);
            (read_layout_handle(h.0).ok().map(|b| parse_drive_layout(&b)), disk_is_offline(h.0))
        }
        Err(_) => (None, false),
    };
    Ok(MountScan::new().disk_facts(disk_number, layout.as_deref(), is_offline))
}

pub fn is_protected_system_disk(disk_number: u32) -> io::Result<bool> {
    Ok(is_protected(&probe_disk_facts(disk_number)?))
}

fn physical_path(n: u32) -> String {
    format!(r"\\.\PhysicalDrive{}", n)
}

fn read_layout_handle(h: HANDLE) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; 64 * 1024];
    let len = ioctl(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, None, &mut out)?;
    out.truncate(len);
    Ok(out)
}

fn read_layout(n: u32) -> io::Result<Vec<PartitionEntry>> {
    require_physical()?;
    let h = OwnedHandle(open_read_or_query(&physical_path(n))?);
    Ok(parse_drive_layout(&read_layout_handle(h.0)?))
}

fn disk_length(h: HANDLE) -> io::Result<u64> {
    let mut out = [0u8; 8];
    ioctl(h, IOCTL_DISK_GET_LENGTH_INFO, None, &mut out)?;
    Ok(u64::from_le_bytes(out))
}

fn disk_sector_size(h: HANDLE) -> u32 {
    let mut out = [0u8; 256];
    match ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None, &mut out) {
        Ok(_) => {
            let s = u32_at(&out, 20);
            if s >= 512 { s } else { 512 }
        }
        Err(_) => 512,
    }
}

fn disk_is_offline(h: HANDLE) -> bool {
    let mut out = [0u8; 16];
    match ioctl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, None, &mut out) {
        Ok(_) => u64_at(&out, 8) & DISK_ATTRIBUTE_OFFLINE != 0,
        Err(_) => false,
    }
}

fn disk_storage_descriptor(h: HANDLE) -> StorageDescriptorInfo {
    let query = [0u8; 12]; // StorageDeviceProperty, PropertyStandardQuery
    let mut out = vec![0u8; 1024];
    match ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, Some(&query), &mut out) {
        Ok(n) => parse_storage_descriptor(&out[..n]),
        Err(_) => StorageDescriptorInfo {
            model: "Unknown".into(),
            bus_type: "Storage".into(),
            ..Default::default()
        },
    }
}

fn disk_is_ssd(h: HANDLE, bus_type: &str) -> bool {
    if bus_type.eq_ignore_ascii_case("NVMe") {
        return true;
    }
    // PropertyId = 7 (StorageDeviceSeekPenaltyProperty), QueryType = 0 (PropertyStandardQuery)
    let mut query = [0u8; 12];
    query[0..4].copy_from_slice(&7u32.to_le_bytes());
    let mut out = [0u8; 12];
    match ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, Some(&query), &mut out) {
        Ok(n) if n >= 9 => out[8] == 0,
        _ => false,
    }
}

const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;

fn list_physical_disks_inner() -> io::Result<(Vec<DiskInfo>, Vec<u32>, MountScan)> {
    require_physical()?;
    let mounts = MountScan::new();
    let mut out = Vec::new();
    let mut owc_virtual_disks = Vec::new();
    for n in 0..MAX_PHYSICAL_DISK_PROBE {
        let Ok(h) = open_read_or_query(&physical_path(n)) else { continue };
        let h = OwnedHandle(h);
        let desc = disk_storage_descriptor(h.0);
        if is_openwincache_virtual_disk(&desc.vendor, &desc.model) {
            owc_virtual_disks.push(n);
            continue;
        }
        let offline = disk_is_offline(h.0);
        // Read the partition table once: it yields both the disk GUID and the boot/ESP facts.
        let layout_raw = read_layout_handle(h.0).ok();
        let layout = layout_raw.as_deref().map(parse_drive_layout);
        let facts = mounts.disk_facts(n, layout.as_deref(), offline);
        out.push(DiskInfo {
            disk_number: n,
            model: desc.model,
            size_bytes: disk_length(h.0).unwrap_or(0),
            is_system_or_boot: is_protected(&facts),
            is_offline: offline,
            is_virtual: false,
            drive_letters: mounts.letters_on(n).map(|l| format!("{l}:")).collect(),
            is_ssd: disk_is_ssd(h.0, &desc.bus_type),
            bus_type: desc.bus_type,
            serial_number: desc.serial,
            disk_guid: layout_raw.as_deref().map(parse_disk_guid).unwrap_or_default(),
        });
    }
    Ok((out, owc_virtual_disks, mounts))
}

/// Read-only metadata listing of physical disks (filters out OpenWinCache's own loopback iSCSI disk).
/// Requires physical access to be enabled.
pub fn list_physical_disks() -> io::Result<Vec<DiskInfo>> {
    Ok(list_physical_disks_inner()?.0)
}

fn utf16_z_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len]).trim().to_string()
}

/// Read-only listing of mounted local volumes with free space and backing SSD/HDD correlation.
/// Filters out network/optical drives and volumes hosted on OpenWinCache's own loopback iSCSI disk.
pub fn list_volumes() -> io::Result<Vec<VolumeInfo>> {
    let (disks, owc_virtual_disks, mounts) = list_physical_disks_inner()?;
    let win_letter = mounts.windows_letter;
    let mut out = Vec::new();

    for (l, vol_disks) in &mounts.letters {
        // Never offer OpenWinCache's own virtual iSCSI volume as a cache storage target.
        if vol_disks.iter().any(|n| owc_virtual_disks.contains(n)) {
            continue;
        }
        let root = format!("{}:\\", l);
        let wroot = wide(&root);
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(wroot.as_ptr())) };
        if drive_type == DRIVE_REMOTE || drive_type == DRIVE_CDROM {
            continue;
        }
        let mut avail = 0u64;
        let mut total = 0u64;
        if unsafe { GetDiskFreeSpaceExW(PCWSTR(wroot.as_ptr()), Some(&mut avail), Some(&mut total), None) }
            .is_err()
        {
            continue;
        }
        let mut vol_name = [0u16; 128];
        let mut fs_name = [0u16; 64];
        let (label, filesystem) = if unsafe {
            GetVolumeInformationW(
                PCWSTR(wroot.as_ptr()),
                Some(&mut vol_name),
                None,
                None,
                None,
                Some(&mut fs_name),
            )
        }
        .is_ok()
        {
            (utf16_z_to_string(&vol_name), utf16_z_to_string(&fs_name))
        } else {
            (String::new(), String::new())
        };

        let disk_num = vol_disks.first().copied();
        let disk_meta = disk_num.and_then(|n| disks.iter().find(|d| d.disk_number == n));
        out.push(VolumeInfo {
            drive_letter: format!("{}:", l),
            label,
            filesystem,
            total_bytes: total,
            free_bytes: avail,
            disk_number: disk_num,
            disk_model: disk_meta.map_or_else(|| "Unknown".into(), |d| d.model.clone()),
            is_ssd: disk_meta.is_some_and(|d| d.is_ssd),
            is_system: Some(*l) == win_letter,
            is_virtual: false,
        });
    }
    Ok(out)
}

/// Read-only listing of physical disk partitions for Dedicated Partition setup.
pub fn list_partitions() -> io::Result<Vec<PartitionInfo>> {
    require_physical()?;
    let disks = list_physical_disks()?;
    let mut out = Vec::new();
    for d in disks {
        let Ok(layout) = read_layout(d.disk_number) else { continue };
        for p in layout {
            if p.length == 0 {
                continue;
            }
            let is_opencache_gpt = p.gpt_type.as_deref() == Some(OPENCACHE_GPT_TYPE_GUID);
            let label = if is_opencache_gpt {
                "OpenWinCache Partition".into()
            } else if d.is_system_or_boot {
                "System Disk Partition".into()
            } else {
                "Data Partition".into()
            };
            out.push(PartitionInfo {
                disk_number: d.disk_number,
                disk_model: d.model.clone(),
                partition_number: p.number,
                offset_bytes: p.offset,
                size_bytes: p.length,
                is_opencache_gpt,
                is_system_disk: d.is_system_or_boot,
                is_ssd: d.is_ssd,
                is_virtual: false,
                label,
            });
        }
    }
    Ok(out)
}

/// Flushes and attempts a clean lock+dismount on all mounted volumes belonging to `disk_number`
/// before taking the disk offline so NTFS metadata is flushed cleanly.
fn flush_disk_volumes(disk_number: u32) -> Vec<OwnedHandle> {
    let mut held = Vec::new();
    let Ok(mounts) = list_disk_volume_mounts(disk_number) else {
        return held;
    };
    for (letter, _) in mounts {
        let vol_path = format!(r"\\.\{}", letter);
        let Ok(raw) = open_rw_meta(&vol_path) else { continue };
        let h = OwnedHandle(raw);
        unsafe {
            let _ = FlushFileBuffers(h.0);
        }
        // Best-effort lock + dismount (don't hard-fail if Windows Search/Explorer briefly holds a handle).
        if ioctl(h.0, FSCTL_LOCK_VOLUME, None, &mut []).is_ok() {
            let _ = ioctl(h.0, FSCTL_DISMOUNT_VOLUME, None, &mut []);
            held.push(h);
        }
    }
    held
}

/// Takes a (non-protected) disk offline or back online, persistently.
pub fn set_disk_offline(disk_number: u32, offline: bool) -> io::Result<()> {
    require_physical()?;
    if offline && is_protected_system_disk(disk_number)? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing to offline a system/boot/pagefile disk"));
    }
    let path = physical_path(disk_number);
    // Avoid redundant volume dismounts/IOCTLs if the disk is already in the requested state.
    if let Ok(raw) = open_read_or_query(&path) {
        let qh = OwnedHandle(raw);
        if disk_is_offline(qh.0) == offline {
            return Ok(());
        }
    }

    let mut buf = [0u8; 40];
    buf[0..4].copy_from_slice(&40u32.to_le_bytes()); // Version
    buf[4] = 1; // Persist
    let attrs: u64 = if offline { DISK_ATTRIBUTE_OFFLINE } else { 0 };
    buf[8..16].copy_from_slice(&attrs.to_le_bytes());
    buf[16..24].copy_from_slice(&DISK_ATTRIBUTE_OFFLINE.to_le_bytes());

    let mut last_err = None;
    for attempt in 0..5 {
        let _locked_vols = if offline { flush_disk_volumes(disk_number) } else { Vec::new() };
        match open_rw_meta(&path).and_then(|raw| {
            let h = OwnedHandle(raw);
            ioctl(h.0, IOCTL_DISK_SET_DISK_ATTRIBUTES, Some(&buf), &mut [])
        }) {
            Ok(_) => return Ok(()),
            Err(e) => {
                let transient = matches!(e.raw_os_error(), Some(21 | 32 | 170 | 1110));
                last_err = Some(e);
                if transient && attempt < 4 {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    continue;
                }
                break;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to change disk offline state")))
}

/// Flushes a mounted volume, attempts a best-effort `FSCTL_LOCK_VOLUME`, captures its NTFS USN
/// journal position *while locked* (preventing races between USN capture and iSCSI logout), and
/// cleanly dismounts the volume (`FSCTL_DISMOUNT_VOLUME`) if locked before releasing the handle
/// so `LogoutIScsiTarget` succeeds cleanly without surprise-removal `$LogFile` replay.
///
/// On a locked volume the journal query fails with `ERROR_NOT_READY`, so the next start begins with an
/// empty cache. Do not "fix" that by reading the journal before locking: when Windows mounts the
/// original drive, NTFS also writes metadata (such as `$LogFile`) that the journal never records, so a
/// matching position does not prove that cached metadata blocks are still current.
///
/// Volume operations never touch a `PhysicalDrive` directly.
pub fn flush_dismount_and_query_usn(
    letter: &str,
    query_usn: bool,
) -> io::Result<(bool, Option<io::Result<UsnState>>)> {
    let l = letter.trim().trim_end_matches('\\');
    if l.len() != 2 || !l.ends_with(':') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad drive letter {letter:?}")));
    }
    let h = OwnedHandle(open_rw_meta(&format!(r"\\.\{l}"))?);
    unsafe { FlushFileBuffers(h.0) }.map_err(werr)?;
    let locked = ioctl(h.0, FSCTL_LOCK_VOLUME, None, &mut []).is_ok();
    let usn = if query_usn { Some(query_usn_journal_handle(h.0)) } else { None };
    if locked {
        let _ = ioctl(h.0, FSCTL_DISMOUNT_VOLUME, None, &mut []);
    }
    Ok((locked, usn))
}

fn open_rw_meta(path: &str) -> io::Result<HANDLE> {
    let w = wide(path);
    unsafe {
        CreateFileW(
            PCWSTR(w.as_ptr()),
            0xC000_0000,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .map_err(werr)
}

// ---------------------------------------------------------------- PhysicalDiskBackend

pub struct PhysicalDiskBackend {
    io: AlignedIo,
    capacity: u64,
    sector: u32,
    fingerprint: u64,
}

impl PhysicalDiskBackend {
    /// Opens `\\.\PhysicalDriveN` unbuffered + overlapped. Refuses system/boot/pagefile disks.
    pub fn open(disk_number: u32) -> io::Result<Self> {
        require_physical()?;
        if is_protected_system_disk(disk_number)? {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "refusing to open a system/boot/pagefile disk"));
        }
        let path = physical_path(disk_number);
        let (capacity, sector, desc, guid) = {
            let h = OwnedHandle(open_read_or_query(&path)?);
            let desc = disk_storage_descriptor(h.0);
            if is_openwincache_virtual_disk(&desc.vendor, &desc.model) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to open OpenWinCache's own virtual iSCSI disk as a backing HDD",
                ));
            }
            let guid = read_layout_handle(h.0).map(|b| parse_disk_guid(&b)).unwrap_or_default();
            (disk_length(h.0)?, disk_sector_size(h.0), desc, guid)
        };
        let fingerprint = compute_hdd_fingerprint(&guid, &desc.serial, &desc.model, capacity);
        let file = IocpFile::open(
            &path,
            OpenOptions { share: 3, creation: OPEN_EXISTING.0, no_buffering: true, ..Default::default() },
            sector.max(512) as usize,
            4,
        )?;
        Ok(PhysicalDiskBackend {
            io: AlignedIo::new(file, sector as u64),
            capacity,
            sector,
            fingerprint,
        })
    }
}

/// Rejects I/O of `len` bytes at `offset` that does not fit into `limit` bytes, without wrapping:
/// offsets come from on-disk metadata, which must not be able to address outside the device.
fn check_range(offset: u64, len: usize, limit: u64, what: &str) -> io::Result<()> {
    match offset.checked_add(len as u64) {
        Some(end) if end <= limit => Ok(()),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("I/O beyond {what}"))),
    }
}

/// Absolute disk offset of partition-relative `offset`, without wrapping.
fn partition_abs(base: u64, offset: u64) -> io::Result<u64> {
    base.checked_add(offset).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "partition offset overflow"))
}

impl BlockDevice for PhysicalDiskBackend {
    fn capacity_bytes(&self) -> u64 {
        self.capacity
    }
    fn sector_size(&self) -> u32 {
        self.sector
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.capacity, "disk")?;
        self.io.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.capacity, "disk")?;
        self.io.write_at(offset, buf)
    }
    fn write_batch(&self, ops: &[(u64, &[u8])]) -> io::Result<()> {
        for &(offset, buf) in ops {
            check_range(offset, buf.len(), self.capacity, "disk")?;
        }
        self.io.write_batch(ops)
    }
    fn flush(&self) -> io::Result<()> {
        self.io.file.flush()
    }
    fn is_virtual(&self) -> bool {
        false
    }
    fn disk_fingerprint(&self) -> u64 {
        self.fingerprint
    }
}

// ---------------------------------------------------------------- CacheFileStore

/// Free space always left on the host volume when creating or growing a cache file (guardrail),
/// 5 GiB by default.
pub const DEFAULT_MIN_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024;

pub struct CacheFileStore {
    io: AlignedIo,
    size: u64,
}

fn free_bytes(dir: &Path) -> io::Result<u64> {
    let w = wide(&dir.to_string_lossy());
    let mut avail = 0u64;
    unsafe { GetDiskFreeSpaceExW(PCWSTR(w.as_ptr()), Some(&mut avail), None, None) }.map_err(werr)?;
    Ok(avail)
}

/// Best-effort enables `SeManageVolumePrivilege` on the current process token so
/// `SetFileValidData` can pre-allocate multi-GB cache files without zero-filling on NTFS.
fn enable_manage_volume_privilege() {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .is_err()
        {
            return;
        }
        let priv_name = wide("SeManageVolumePrivilege");
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_name.as_ptr()), &mut luid).is_ok() {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let _ = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
        }
        let _ = CloseHandle(token);
    }
}

/// The cache file must be a plain file owned by us alone: no reparse point, no second hard link
/// (could alias a system file), not sparse (the free-space guardrail counts logical size), not a
/// device or directory (GetFileInformationByHandle fails on devices). Returns its size.
fn verify_cache_file_handle(h: HANDLE) -> io::Result<u64> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(h, &mut info) }.map_err(werr)?;
    let bad = |m: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, format!("cache file rejected: {m}")));
    let attrs = info.dwFileAttributes;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return bad("it is a symlink/junction/reparse point");
    }
    if attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return bad("it is a directory");
    }
    if attrs & FILE_ATTRIBUTE_SPARSE_FILE.0 != 0 {
        return bad("it is a sparse file");
    }
    if info.nNumberOfLinks > 1 {
        return bad("it has more than one hard link");
    }
    Ok(((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64)
}

fn set_file_size(h: HANDLE, size: u64) -> io::Result<()> {
    let size_i64 = i64::try_from(size).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file size too large"))?;
    unsafe {
        SetFilePointerEx(h, size_i64, None, FILE_BEGIN).map_err(werr)?;
        SetEndOfFile(h).map_err(werr)?;
        let _ = SetFileValidData(h, size_i64); // best effort (requires SeManageVolumePrivilege enabled before CreateFileW)
    }
    Ok(())
}

/// Validates that `path`'s host volume has enough free space to create or grow a cache file to
/// `size_bytes` while preserving at least `min_free_bytes` free.
///
/// If an existing cache file at `path` is already at least `size_bytes` (`need == 0`), opening or
/// shrinking it allocates zero additional space on the volume, so the guardrail is skipped.
/// Safe to call before stopping a running cache instance.
pub fn check_cache_file_free_space(
    path: &Path,
    size_bytes: u64,
    min_free_bytes: u64,
) -> io::Result<()> {
    let size = size_bytes / 4096 * 4096;
    if size < 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "cache size too small"));
    }
    let existing = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let need = size.saturating_sub(existing);
    if need == 0 {
        return Ok(());
    }
    // Walk up to the nearest existing ancestor directory (typically the drive root if the
    // subfolder hasn't been created yet) so we never create directories during a pre-flight check.
    let mut probe = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    while !probe.exists() {
        match probe.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(parent) => probe = parent,
            None => break,
        }
    }
    let free = free_bytes(probe)?;
    if free < need.saturating_add(min_free_bytes) {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            format!(
                "free-space guardrail: {} bytes free, need {} + {} reserved",
                free, need, min_free_bytes
            ),
        ));
    }
    Ok(())
}

impl CacheFileStore {
    /// Creates/opens an exclusive `cache.owc`. `min_free_bytes` is the free-space guardrail.
    pub fn open(path: &Path, size_bytes: u64, min_free_bytes: u64, delete_on_close: bool) -> io::Result<Self> {
        let size = size_bytes / 4096 * 4096;
        if size < 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "cache size too small"));
        }
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        check_cache_file_free_space(path, size, min_free_bytes)?;
        // Enable SeManageVolumePrivilege BEFORE CreateFileW so SetFileValidData succeeds
        // without triggering multi-GB NTFS zero-filling.
        enable_manage_volume_privilege();
        // OPEN_REPARSE_POINT: a symlink/junction planted as cache.owc is opened itself (and then
        // rejected below) instead of redirecting LocalSystem writes to its target.
        let file = IocpFile::open(
            &path.to_string_lossy(),
            OpenOptions {
                share: 0,
                creation: 4, /* OPEN_ALWAYS */
                no_buffering: true,
                delete_on_close,
                extra_flags: FILE_FLAG_OPEN_REPARSE_POINT.0,
                ..Default::default()
            },
            4096,
            4,
        )?;
        // Identity and size come from the opened handle, not the path (no check-to-open race).
        let existing = verify_cache_file_handle(file.raw_handle())?;
        let mut store = CacheFileStore { io: AlignedIo::new(file, 4096), size: existing };
        if existing != 0 {
            // Never resize or overwrite a foreign file (hosts, config.json, a binary ...) that
            // a setup request happens to name: an existing file must look like a cache store.
            let sb_bytes = 2 * crate::superblock::SB_SIZE;
            let ok = existing >= sb_bytes as u64 && {
                let mut header = vec![0u8; sb_bytes];
                store.read_at(0, &mut header)?;
                crate::superblock::header_is_owc_or_blank(&header)
            };
            if !ok {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cache file rejected: the existing file is not an OpenWinCache cache file",
                ));
            }
        }
        if existing != size {
            set_file_size(store.io.file.raw_handle(), size)?;
        }
        store.size = size;
        if existing == 0 {
            // SetFileValidData exposes whatever the volume held before. A fresh file must not
            // start with a stale but valid superblock (e.g. of a deleted cache.owc), whose
            // journal would then be replayed: overwrite both slots, slot A with the blank marker
            // (recognised by the open guard, never decoded as a superblock).
            store.write_at(0, &crate::superblock::blank_header())?;
            store.flush()?;
        }
        Ok(store)
    }

    /// Safe resize (caller must have paused the engine and dropped its read index).
    pub fn resize(&mut self, new_size: u64) -> io::Result<()> {
        let size = new_size / 4096 * 4096;
        if size < 1024 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "cache size too small"));
        }
        set_file_size(self.io.file.raw_handle(), size)?;
        self.size = size;
        Ok(())
    }
}

impl CacheStore for CacheFileStore {
    fn capacity_bytes(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.size, "cache file")?;
        self.io.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.size, "cache file")?;
        self.io.write_at(offset, buf)
    }
    fn write_batch(&self, ops: &[(u64, &[u8])]) -> io::Result<()> {
        for &(offset, buf) in ops {
            check_range(offset, buf.len(), self.size, "cache file")?;
        }
        self.io.write_batch(ops)
    }
    fn flush(&self) -> io::Result<()> {
        self.io.file.flush()
    }
}

// ---------------------------------------------------------------- DedicatedPartitionStore

/// A raw partition stamped with the OpenWinCache GPT type GUID.
pub struct DedicatedPartitionStore {
    io: AlignedIo,
    offset: u64,
    length: u64,
}

impl DedicatedPartitionStore {
    /// Finds the OpenWinCache-typed partition on `disk_number` and opens it for raw cache use.
    /// Refuses protected disks (the cache SSD may be the boot disk only via cache-file mode).
    pub fn open(disk_number: u32, partition_number: Option<u32>) -> io::Result<Self> {
        require_physical()?;
        if is_protected_system_disk(disk_number)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "dedicated-partition mode refuses system/boot disks; use cache-file mode instead",
            ));
        }
        let layout = read_layout(disk_number)?;
        let part = layout
            .into_iter()
            .find(|p| {
                p.gpt_type.as_deref() == Some(OPENCACHE_GPT_TYPE_GUID)
                    && partition_number.map_or(true, |n| n == p.number)
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no OpenWinCache partition found"))?;
        let path = physical_path(disk_number);
        let sector = {
            let h = OwnedHandle(open_read_or_query(&path)?);
            disk_sector_size(h.0)
        };
        let file = IocpFile::open(
            &path,
            OpenOptions { share: 3, creation: OPEN_EXISTING.0, no_buffering: true, ..Default::default() },
            sector.max(512) as usize,
            4,
        )?;
        Ok(DedicatedPartitionStore { io: AlignedIo::new(file, sector as u64), offset: part.offset, length: part.length })
    }
}

impl CacheStore for DedicatedPartitionStore {
    fn capacity_bytes(&self) -> u64 {
        self.length
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.length, "partition")?;
        self.io.read_at(partition_abs(self.offset, offset)?, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        check_range(offset, buf.len(), self.length, "partition")?;
        self.io.write_at(partition_abs(self.offset, offset)?, buf)
    }
    fn flush(&self) -> io::Result<()> {
        self.io.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_access_is_denied_by_default() {
        assert!(!physical_access_allowed());
        assert_eq!(list_physical_disks().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(list_volumes().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(list_partitions().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(list_disk_volume_mounts(1).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(volume_partition_offset("D:").unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(PhysicalDiskBackend::open(1).err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(set_disk_offline(1, true).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(DedicatedPartitionStore::open(1, None).err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        assert!(is_protected_system_disk(0).is_err());
    }

    #[test]
    fn guard_logic() {
        let mut f = DiskFacts::default();
        assert!(!is_protected(&f));
        f.hosts_pagefile = true;
        assert!(is_protected(&f));
        assert!(is_protected(&DiskFacts { hosts_windows_dir: true, ..Default::default() }));
        assert!(is_protected(&DiskFacts { has_boot_or_system_partition: true, ..Default::default() }));
    }

    #[test]
    fn unreadable_layout_is_protected_only_while_online() {
        // Pure: no drive letters scanned, no disk opened.
        let mounts = MountScan { letters: Vec::new(), windows_letter: None };
        assert!(is_protected(&mounts.disk_facts(3, None, false)));
        assert!(!is_protected(&mounts.disk_facts(3, None, true)));

        // A readable layout with an EFI system partition stays protected even when Offline.
        let esp = PartitionEntry {
            number: 1,
            offset: 1 << 20,
            length: 100 << 20,
            gpt_type: Some(EFI_SYSTEM_PARTITION_GUID.into()),
            mbr_boot_indicator: false,
        };
        assert!(is_protected(&mounts.disk_facts(3, Some(&[esp]), true)));
        assert!(!is_protected(&mounts.disk_facts(3, Some(&[]), false)));
    }

    #[test]
    fn parse_layout_gpt() {
        let mut buf = vec![0u8; 48 + 144 * 2];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&2u32.to_le_bytes());
        // entry 0: ESP
        let o = 48;
        buf[o..o + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&1048576u64.to_le_bytes());
        buf[o + 16..o + 24].copy_from_slice(&100_000_000u64.to_le_bytes());
        buf[o + 24..o + 28].copy_from_slice(&1u32.to_le_bytes());
        // C12A7328-F81F-11D2-BA4B-00A0C93EC93B
        let esp: [u8; 16] = [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b];
        buf[o + 32..o + 48].copy_from_slice(&esp);
        let p = parse_drive_layout(&buf);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].gpt_type.as_deref(), Some(EFI_SYSTEM_PARTITION_GUID));
        assert_eq!(p[0].offset, 1048576);
    }

    #[test]
    fn parse_extents() {
        let mut b = vec![0u8; 8 + 24];
        b[0..4].copy_from_slice(&1u32.to_le_bytes());
        b[8..12].copy_from_slice(&3u32.to_le_bytes());
        b[16..24].copy_from_slice(&4096u64.to_le_bytes());
        b[24..32].copy_from_slice(&8192u64.to_le_bytes());
        assert_eq!(parse_volume_extents(&b), vec![(3, 4096, 8192)]);
    }

    #[test]
    fn opencache_guid_is_valid_format() {
        assert_eq!(OPENCACHE_GPT_TYPE_GUID.len(), 36);
    }

    /// Exercises the real unbuffered IOCP path on a delete-on-close temp file (no raw disks).
    #[test]
    fn cache_file_store_roundtrip_unbuffered() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cache.owc");
        let s = CacheFileStore::open(&p, 4 * 1024 * 1024, 0, true).unwrap();
        assert_eq!(s.capacity_bytes(), 4 * 1024 * 1024);
        // exclusive lock: second open must fail while the first is held
        assert!(CacheFileStore::open(&p, 4 * 1024 * 1024, 0, false).is_err());
        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        s.write_at(4096 * 3 + 100, &data).unwrap(); // unaligned -> RMW
        let mut back = vec![0u8; data.len()];
        s.read_at(4096 * 3 + 100, &mut back).unwrap();
        assert_eq!(back, data);
        s.flush().unwrap();
        // free-space guardrail
        let p2 = dir.path().join("big.owc");
        assert_eq!(
            CacheFileStore::open(&p2, 4 * 1024 * 1024, u64::MAX / 2, true).err().unwrap().kind(),
            io::ErrorKind::StorageFull
        );
        // auto-creates missing parent directories (e.g., E:\OpenWinCache\cache.owc)
        let nested = dir.path().join("OpenWinCache").join("nested").join("cache.owc");
        let s3 = CacheFileStore::open(&nested, 2 * 1024 * 1024, 0, true).unwrap();
        assert_eq!(s3.capacity_bytes(), 2 * 1024 * 1024);

        // Pipelined IOCP write_batch with 4 KiB-aligned buffers
        let mut b0 = crate::aligned::AlignedBuffer::new(16 * 1024);
        let mut b1 = crate::aligned::AlignedBuffer::new(32 * 1024);
        let mut b2 = crate::aligned::AlignedBuffer::new(16 * 1024);
        b0.fill(0x11);
        b1.fill(0x22);
        b2.fill(0x33);
        s3.write_batch(&[(0, &b0), (64 * 1024, &b1), (128 * 1024, &b2)]).unwrap();
        let mut check = vec![0u8; 32 * 1024];
        s3.read_at(0, &mut check[..16 * 1024]).unwrap();
        assert!(check[..16 * 1024].iter().all(|&x| x == 0x11));
        s3.read_at(64 * 1024, &mut check).unwrap();
        assert!(check.iter().all(|&x| x == 0x22));
        s3.read_at(128 * 1024, &mut check[..16 * 1024]).unwrap();
        assert!(check[..16 * 1024].iter().all(|&x| x == 0x33));
    }

    #[test]
    fn parse_disk_guid_gpt_and_mbr() {
        let mut gpt = vec![0u8; 48];
        gpt[0..4].copy_from_slice(&1u32.to_le_bytes()); // GPT
        let guid: [u8; 16] = [0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b];
        gpt[8..24].copy_from_slice(&guid);
        assert_eq!(parse_disk_guid(&gpt), "gpt:c12a7328-f81f-11d2-ba4b-00a0c93ec93b");

        let mut mbr = vec![0u8; 48];
        mbr[0..4].copy_from_slice(&0u32.to_le_bytes()); // MBR
        mbr[8..12].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        assert_eq!(parse_disk_guid(&mbr), "mbr:deadbeef");

        let raw = vec![0u8; 48];
        assert_eq!(parse_disk_guid(&raw), "");
    }

    #[test]
    fn parse_descriptor_and_filter_own_virtual_disk() {
        let mut buf = vec![0u8; 128];
        buf[12..16].copy_from_slice(&40u32.to_le_bytes()); // vendor
        buf[16..20].copy_from_slice(&56u32.to_le_bytes()); // product
        buf[24..28].copy_from_slice(&80u32.to_le_bytes()); // serial
        buf[28..32].copy_from_slice(&9u32.to_le_bytes());  // BusTypeiScsi
        buf[40..48].copy_from_slice(b"OWCACHE\0");
        buf[56..73].copy_from_slice(b"OpenWinCacheDisk\0");
        buf[80..97].copy_from_slice(b"OWC-VIRTUAL-0001\0");
        let desc = parse_storage_descriptor(&buf);
        assert_eq!(desc.bus_type, "iSCSI");
        assert!(is_openwincache_virtual_disk(&desc.vendor, &desc.model));

        let mut real = vec![0u8; 128];
        real[12..16].copy_from_slice(&40u32.to_le_bytes());
        real[16..20].copy_from_slice(&56u32.to_le_bytes());
        real[24..28].copy_from_slice(&80u32.to_le_bytes());
        real[28..32].copy_from_slice(&11u32.to_le_bytes()); // SATA
        real[40..48].copy_from_slice(b"Seagate\0");
        real[56..68].copy_from_slice(b"ST2000DM008\0");
        real[80..89].copy_from_slice(b"ZFL12345\0");
        let d2 = parse_storage_descriptor(&real);
        assert_eq!(d2.bus_type, "SATA");
        assert_eq!(d2.model, "Seagate ST2000DM008");
        assert_eq!(d2.serial, "ZFL12345");
        assert!(!is_openwincache_virtual_disk(&d2.vendor, &d2.model));
    }

    #[test]
    fn flexible_hdd_matcher_handles_shifts_usb_bridges_and_swaps() {
        let mk = |n: u32, model: &str, size: u64, guid: &str, serial: &str, sys: bool| DiskInfo {
            disk_number: n,
            model: model.into(),
            size_bytes: size,
            is_system_or_boot: sys,
            is_offline: false,
            is_virtual: false,
            drive_letters: vec![],
            is_ssd: false,
            bus_type: "SATA".into(),
            serial_number: serial.into(),
            disk_guid: guid.into(),
        };

        let disks = vec![
            mk(0, "NVMe OS", 500_000, "gpt:os-guid", "SN-OS", true),
            mk(1, "Other Drive", 4_000_000, "gpt:other-guid", "SN-OTHER", false),
            mk(3, "WDC WD20EZBX", 2_000_000, "gpt:games-guid", "SN-GAMES", false),
        ];

        // 1. Shifted disk number (was Disk 2, now Disk 3) -> matched by GUID
        let cfg = SetupConfig {
            target_hdd_disk: 2,
            target_hdd_guid: "gpt:games-guid".into(),
            target_hdd_serial: "SN-GAMES".into(),
            target_hdd_model: "WDC WD20EZBX".into(),
            target_hdd_size_bytes: 2_000_000,
            ..Default::default()
        };
        assert_eq!(match_target_hdd(&disks, &cfg).unwrap().disk_number, 3);

        // 2. USB bridge strips serial, disk number shifted -> still matched by GUID
        let usb_disks = vec![mk(4, "USB Mass Storage", 2_000_000, "gpt:games-guid", "", false)];
        assert_eq!(match_target_hdd(&usb_disks, &cfg).unwrap().disk_number, 4);

        // 3. Raw disk (no GUID) shifted -> matched by serial
        let raw_disks = vec![mk(5, "WDC WD20EZBX", 2_000_000, "", "SN-GAMES", false)];
        assert_eq!(match_target_hdd(&raw_disks, &cfg).unwrap().disk_number, 5);

        // 4. Legacy config (no GUID, no serial, no size) -> matches saved disk_number
        let legacy = SetupConfig { target_hdd_disk: 3, ..Default::default() };
        assert_eq!(match_target_hdd(&disks, &legacy).unwrap().disk_number, 3);

        // 5. Swapped disk at old slot (Disk 1 is a completely different 4TB disk) -> refused!
        let swapped = SetupConfig {
            target_hdd_disk: 1,
            target_hdd_guid: "gpt:missing-guid".into(),
            target_hdd_serial: "SN-MISSING".into(),
            target_hdd_size_bytes: 1_000_000,
            ..Default::default()
        };
        assert!(match_target_hdd(&disks, &swapped).is_err());

        // 6. Same-size, same-model replacement (other serial, no GUID) at the saved number and
        //    as the only size match -> refused by tier 3 and tier 4.
        let replaced = vec![mk(3, "WDC WD20EZBX", 2_000_000, "", "SN-NEW", false)];
        assert!(match_target_hdd(&replaced, &cfg).is_err());
        let replaced_shifted = vec![mk(7, "WDC WD20EZBX", 2_000_000, "", "SN-NEW", false)];
        assert!(match_target_hdd(&replaced_shifted, &cfg).is_err());
    }

    #[test]
    fn cache_file_free_space_preflight_guardrail() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("does_not_exist_yet").join("cache.owc");
        // Huge reserve must fail with StorageFull when creating a new file (without creating dir).
        let err = check_cache_file_free_space(&nested, 4 * 1024 * 1024, u64::MAX / 2).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        assert!(err.to_string().contains("free-space guardrail"));
        assert!(!dir.path().join("does_not_exist_yet").exists());

        // Tiny size with 0 reserve succeeds cleanly.
        check_cache_file_free_space(&nested, 4 * 1024 * 1024, 0).unwrap();

        // Already-allocated cache file of equal or larger size allocates 0 new bytes, so it must
        // ALWAYS pass even when free space is below the reserve guardrail!
        let existing = dir.path().join("existing.owc");
        {
            let f = std::fs::File::create(&existing).unwrap();
            f.set_len(4 * 1024 * 1024).unwrap();
        }
        check_cache_file_free_space(&existing, 4 * 1024 * 1024, u64::MAX / 2).unwrap();
        check_cache_file_free_space(&existing, 2 * 1024 * 1024, u64::MAX / 2).unwrap();
        // Growing an existing file still enforces the guardrail.
        let grow_err =
            check_cache_file_free_space(&existing, 8 * 1024 * 1024, u64::MAX / 2).unwrap_err();
        assert_eq!(grow_err.kind(), io::ErrorKind::StorageFull);
    }
}

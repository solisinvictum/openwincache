// Raw whole-disk backing (Phase 2 M1): `RawDiskDevice` + disk-identity token.
//
// The cached HDD is a real `\\.\PhysicalDriveN`. Two writable views of it (a mounted volume
// plus our raw handle) or picking the wrong disk destroys data, so `claim()` follows the
// safety sequence from SECURITY-ADDENDUM.md section 2 (lean subset):
//
//   1. Select the disk by STABLE identity (serial + exact raw size), never by index. Exactly
//      one match, never the system/boot/pagefile disk (engine guard `is_system_or_boot`).
//   2. Take it offline (engine `set_disk_offline`: flush + lock + dismount its volumes, then
//      persistent OFFLINE), clear a READ_ONLY attribute, re-read the attributes and re-list
//      the disks to prove: same serial at that index, offline, no drive letter left.
//   3. Open it exclusively (`dwShareMode = 0`) unbuffered + overlapped, and prove a second
//      open fails with ERROR_SHARING_VIOLATION.
//   4. All raw I/O is 4 KiB aligned (offset, length, buffer) via the engine's `AlignedIo`
//      bounce layer, so 512e and 4Kn disks are both safe.
//   5. The last 16 MiB of the disk are a private reserve the engine never sees
//      (exposed capacity = raw - 16 MiB). It holds a duplicated 4 KiB identity marker.
//
// Identity (addendum section 4): the marker carries a random `disk_uuid` (set when the disk
// is first claimed with `--raw-disk-init`) and a `state_nonce`. The engine's external state
// token is derived from hardware identity + both values, so it is stable across clean
// restarts (warm cache reloads) but changes when:
//   * the disk is re-initialised (new disk_uuid -> also new fingerprint), or
//   * the disk is found ONLINE at claim time although our marker is present, i.e. someone
//     brought it online while we were stopped and may have modified it (new state_nonce ->
//     ExternalStateMismatch -> read-cache index starts cold; the engine's write-back journal
//     still replays, so no acknowledged write is dropped).
// The GPT disk GUID is deliberately NOT part of the token or fingerprint: it lives inside
// the exposed area (the user re-initialises it through the cache) and under write-back the
// raw copy can be stale, which would turn every restart into a spurious cold start.
//
// Engine fingerprint = f(disk_uuid, serial, model, exposed size): a cache file that belongs
// to another claim of the disk (or another disk) is rejected by the engine, and if it still
// holds dirty write-back data the engine refuses to start instead of replaying it onto the
// wrong data.

use std::io;
use std::ptr;
use std::sync::{Arc, Mutex};

use openwincache_engine::backend::iocp::{AlignedIo, IocpFile, OpenOptions as IoOpts};
use openwincache_engine::backend::windows_disk::{
    allow_physical_access, list_physical_disks, parse_storage_descriptor, set_disk_offline,
};
use openwincache_engine::engine::compute_hdd_fingerprint;
use openwincache_engine::BlockDevice;
use sha2::{Digest, Sha256};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_SHARING_VIOLATION, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};

use crate::{logln, wide};

/// Private end-of-disk reserve, never exposed to the engine (holds the identity marker).
pub const RESERVE_BYTES: u64 = 16 * 1024 * 1024;
/// Alignment for every raw I/O (offset, length, buffer). Covers 512, 512e and 4Kn.
pub const IO_ALIGN: u64 = 4096;
/// Size of one marker copy.
pub const MARKER_LEN: usize = 4096;
const MARKER_MAGIC: &[u8; 8] = b"OWCRAWM1";
const MARKER_VERSION: u32 = 1;
const MAX_SERIAL: usize = 64;
/// Distance between marker copy A and B inside the reserve.
const MARKER_COPY_GAP: u64 = 1024 * 1024;
/// Zeroed at `--raw-disk-init` so the exposed disk starts without a stale partition table.
const INIT_ZERO_HEAD: u64 = 1024 * 1024;

const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const IOCTL_DISK_GET_DISK_ATTRIBUTES: u32 = 0x0007_00F0;
const IOCTL_DISK_SET_DISK_ATTRIBUTES: u32 = 0x0007_C0F4;
const DISK_ATTRIBUTE_OFFLINE: u64 = 0x1;
const DISK_ATTRIBUTE_READ_ONLY: u64 = 0x2;
const STORAGE_ACCESS_ALIGNMENT_PROPERTY: u32 = 6;

// ------------------------------------------------------------------ marker codec (pure)

/// On-disk identity marker: copy A at the START of the reserve (`raw - 16 MiB`), copy B 1 MiB
/// later. NOT at the very end of the disk: if anyone brings the raw disk online, Windows
/// repairs the GPT and writes the backup GPT into the last ~16.5 KiB (found in the VM140 E2E,
/// it destroyed both copies at raw-4096/raw-8192 as the addendum had proposed).
/// Layout (little endian): magic[8] version u32 | len u32 | disk_uuid[16] | state_nonce[16] |
/// epoch u64 | clean u32 | logical u32 | physical u32 | pad u32 | raw_size u64 | reserve u64 |
/// serial_len u16 | serial[64] | ... zero ... | crc32c(bytes 0..4092) u32 at 4092.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub disk_uuid: [u8; 16],
    pub state_nonce: [u8; 16],
    pub epoch: u64,
    /// true = written by a clean shutdown; false = disk is (or was, at a crash) mounted.
    pub clean: bool,
    pub logical: u32,
    pub physical: u32,
    pub raw_size: u64,
    pub reserve: u64,
    pub serial: String,
}

const M_LEN_USED: u32 = 8 + 4 + 4 + 16 + 16 + 8 + 4 + 4 + 4 + 4 + 8 + 8 + 2 + MAX_SERIAL as u32;

pub fn encode_marker(m: &Marker) -> Vec<u8> {
    let mut b = vec![0u8; MARKER_LEN];
    let mut o = 0usize;
    let mut put = |b: &mut Vec<u8>, bytes: &[u8]| {
        b[o..o + bytes.len()].copy_from_slice(bytes);
        o += bytes.len();
    };
    put(&mut b, MARKER_MAGIC);
    put(&mut b, &MARKER_VERSION.to_le_bytes());
    put(&mut b, &M_LEN_USED.to_le_bytes());
    put(&mut b, &m.disk_uuid);
    put(&mut b, &m.state_nonce);
    put(&mut b, &m.epoch.to_le_bytes());
    put(&mut b, &(m.clean as u32).to_le_bytes());
    put(&mut b, &m.logical.to_le_bytes());
    put(&mut b, &m.physical.to_le_bytes());
    put(&mut b, &0u32.to_le_bytes());
    put(&mut b, &m.raw_size.to_le_bytes());
    put(&mut b, &m.reserve.to_le_bytes());
    let s = m.serial.as_bytes();
    let sl = s.len().min(MAX_SERIAL);
    put(&mut b, &(sl as u16).to_le_bytes());
    let mut ser = [0u8; MAX_SERIAL];
    ser[..sl].copy_from_slice(&s[..sl]);
    put(&mut b, &ser);
    let crc = crc32c::crc32c(&b[..MARKER_LEN - 4]);
    b[MARKER_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
    b
}

pub fn decode_marker(b: &[u8]) -> Option<Marker> {
    if b.len() != MARKER_LEN || &b[0..8] != MARKER_MAGIC {
        return None;
    }
    let crc = u32::from_le_bytes(b[MARKER_LEN - 4..].try_into().ok()?);
    if crc != crc32c::crc32c(&b[..MARKER_LEN - 4]) {
        return None;
    }
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    if u32_at(8) != MARKER_VERSION || u32_at(12) != M_LEN_USED {
        return None;
    }
    let mut disk_uuid = [0u8; 16];
    disk_uuid.copy_from_slice(&b[16..32]);
    let mut state_nonce = [0u8; 16];
    state_nonce.copy_from_slice(&b[32..48]);
    let clean = match u32_at(56) {
        0 => false,
        1 => true,
        _ => return None,
    };
    let sl = u16::from_le_bytes([b[88], b[89]]) as usize;
    if sl > MAX_SERIAL {
        return None;
    }
    let serial = String::from_utf8(b[90..90 + sl].to_vec()).ok()?;
    Some(Marker {
        disk_uuid,
        state_nonce,
        epoch: u64_at(48),
        clean,
        logical: u32_at(60),
        physical: u32_at(64),
        raw_size: u64_at(72),
        reserve: u64_at(80),
        serial,
    })
}

/// Picks the valid copy with the highest epoch (a torn write of one copy falls back to the
/// other).
pub fn pick_marker(a: Option<Marker>, b: Option<Marker>) -> Option<Marker> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y.epoch > x.epoch { y } else { x }),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Engine external-state token: SHA-256 over length-prefixed identity fields, first 8 bytes.
/// No PhysicalDrive index, no GPT GUID, nothing the user can change through the cache.
pub fn identity_token(
    serial: &str,
    model: &str,
    raw_size: u64,
    logical: u32,
    physical: u32,
    reserve: u64,
    disk_uuid: &[u8; 16],
    state_nonce: &[u8; 16],
) -> u64 {
    let mut h = Sha256::new();
    let mut field = |bytes: &[u8]| {
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
    };
    field(b"OWC-RAWID-v1");
    field(serial.trim().as_bytes());
    field(model.trim().as_bytes());
    field(&raw_size.to_le_bytes());
    field(&logical.to_le_bytes());
    field(&physical.to_le_bytes());
    field(&reserve.to_le_bytes());
    field(disk_uuid);
    field(state_nonce);
    let d = h.finalize();
    let t = u64::from_le_bytes(d[..8].try_into().unwrap());
    if t == 0 {
        1 // 0 means "no token" to the engine
    } else {
        t
    }
}

/// Exposed (virtual) size for a raw size, or None if the disk is unusable.
pub fn exposed_size(raw_size: u64) -> Option<u64> {
    if raw_size % IO_ALIGN != 0 {
        return None;
    }
    let v = raw_size.checked_sub(RESERVE_BYTES)?;
    // Need at least the init head plus something to cache.
    if v < 2 * INIT_ZERO_HEAD {
        return None;
    }
    Some(v)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ------------------------------------------------------------------ Win32 helpers

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn os_err(ctx: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{}: {}", ctx, e))
}

fn open_dev(path: &str, access: u32) -> io::Result<Handle> {
    let h = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(os_err(&format!("CreateFileW({})", path)));
    }
    Ok(Handle(h))
}

fn ioctl(h: &Handle, code: u32, input: &[u8], out: &mut [u8]) -> io::Result<usize> {
    let mut ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h.0,
            code,
            if input.is_empty() { ptr::null() } else { input.as_ptr() as *const _ },
            input.len() as u32,
            if out.is_empty() { ptr::null_mut() } else { out.as_mut_ptr() as *mut _ },
            out.len() as u32,
            &mut ret,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(os_err(&format!("DeviceIoControl(0x{:08x})", code)));
    }
    Ok(ret as usize)
}

fn get_attributes(h: &Handle) -> io::Result<u64> {
    let mut out = [0u8; 16]; // GET_DISK_ATTRIBUTES { Version, Reserved1, Attributes }
    ioctl(h, IOCTL_DISK_GET_DISK_ATTRIBUTES, &[], &mut out)?;
    Ok(u64::from_le_bytes(out[8..16].try_into().unwrap()))
}

fn set_attributes(h: &Handle, attrs: u64, mask: u64) -> io::Result<()> {
    // SET_DISK_ATTRIBUTES { Version, Persist, Reserved1[3], Attributes, AttributesMask, Reserved2[4] }.
    // Version: sizeof(SET_DISK_ATTRIBUTES) = 40 is what tools pass; the SDK docs say
    // sizeof(GET_DISK_ATTRIBUTES) = 16. Try 40 first and fall back to 16 on a parameter error.
    const ERROR_INVALID_PARAMETER: i32 = 87;
    const ERROR_REVISION_MISMATCH: i32 = 1306;
    let mut b = [0u8; 40];
    b[4] = 1; // persist across reboots
    b[8..16].copy_from_slice(&attrs.to_le_bytes());
    b[16..24].copy_from_slice(&mask.to_le_bytes());
    b[0..4].copy_from_slice(&40u32.to_le_bytes());
    match ioctl(h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &b, &mut []) {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(ERROR_INVALID_PARAMETER | ERROR_REVISION_MISMATCH)) => {
            b[0..4].copy_from_slice(&16u32.to_le_bytes());
            ioctl(h, IOCTL_DISK_SET_DISK_ATTRIBUTES, &b, &mut []).map(|_| ())
        }
        Err(e) => Err(e),
    }
}

/// DeviceIoControl on an OVERLAPPED handle (the exclusive IOCP handle). The event handle has
/// its low bit set so the completion is NOT queued to the handle's completion port.
fn ioctl_overlapped(h: HANDLE, code: u32, input: &[u8], out: &mut [u8]) -> io::Result<usize> {
    let ev = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if ev.is_null() {
        return Err(os_err("CreateEventW"));
    }
    let ev = Handle(ev);
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = (ev.0 as usize | 1) as HANDLE;
    let mut ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            h,
            code,
            if input.is_empty() { ptr::null() } else { input.as_ptr() as *const _ },
            input.len() as u32,
            if out.is_empty() { ptr::null_mut() } else { out.as_mut_ptr() as *mut _ },
            out.len() as u32,
            &mut ret,
            &mut ov,
        )
    };
    if ok == 0 {
        if unsafe { GetLastError() } != ERROR_IO_PENDING {
            return Err(os_err(&format!("DeviceIoControl(0x{:08x}) overlapped", code)));
        }
        if unsafe { GetOverlappedResult(h, &ov, &mut ret, 1) } == 0 {
            return Err(os_err(&format!("GetOverlappedResult(0x{:08x})", code)));
        }
    }
    Ok(ret as usize)
}

/// Serial number as reported by StorageDeviceProperty, read through `h` itself.
fn serial_via_handle(h: HANDLE) -> io::Result<String> {
    let q = [0u8; 12]; // PropertyId = StorageDeviceProperty (0), PropertyStandardQuery (0)
    let mut out = vec![0u8; 4096];
    let n = ioctl_overlapped(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut out)?;
    out.truncate(n);
    Ok(parse_storage_descriptor(&out).serial.trim().to_string())
}

/// (logical, physical, offset_for_sector_alignment); falls back to geometry (physical = logical).
fn sector_sizes(h: &Handle) -> io::Result<(u32, u32, u32)> {
    let mut q = [0u8; 12]; // STORAGE_PROPERTY_QUERY { PropertyId, QueryType, AdditionalParameters }
    q[0..4].copy_from_slice(&STORAGE_ACCESS_ALIGNMENT_PROPERTY.to_le_bytes());
    let mut out = [0u8; 28];
    if let Ok(n) = ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut out) {
        if n >= 28 {
            let at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
            return Ok((at(16), at(20), at(24)));
        }
    }
    let mut g = [0u8; 256];
    ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut g)?;
    let l = u32::from_le_bytes(g[20..24].try_into().unwrap());
    logln(&format!("rawdisk: access-alignment query unsupported, using geometry sector {}", l));
    Ok((l, l, 0))
}

// ------------------------------------------------------------------ RawDiskDevice

pub struct RawSpec<'a> {
    pub serial: &'a str,
    pub size: u64,
    /// Allow taking over a disk without a valid OWC marker (destroys its partition table).
    pub init: bool,
}

pub struct RawDiskDevice {
    io: AlignedIo,
    raw_size: u64,
    exposed: u64,
    logical: u32,
    fingerprint: u64,
    token: u64,
    marker: Mutex<Marker>,
}

impl RawDiskDevice {
    pub fn token(&self) -> u64 {
        self.token
    }

    fn in_bounds(&self, offset: u64, len: usize) -> bool {
        offset.checked_add(len as u64).map_or(false, |end| end <= self.exposed)
    }

    fn write_marker_copies(&self, m: &Marker) -> io::Result<()> {
        let buf = encode_marker(m);
        // Copy A, flush, copy B, flush: a torn write leaves the other copy valid.
        let (oa, ob) = marker_offsets(self.raw_size);
        self.io.write_at(oa, &buf)?;
        self.io.file.flush()?;
        self.io.write_at(ob, &buf)?;
        self.io.file.flush()
    }

    /// Stamps the marker clean. Call only after `engine.shutdown()` succeeded.
    pub fn mark_clean(&self) -> io::Result<()> {
        let mut m = self.marker.lock().unwrap_or_else(|p| p.into_inner());
        m.clean = true;
        let snapshot = m.clone();
        self.write_marker_copies(&snapshot)
    }
}

/// Byte offsets of marker copy A and B (start of the reserve, B 1 MiB further in).
pub fn marker_offsets(raw_size: u64) -> (u64, u64) {
    // Callers validate the size via `exposed_size`; saturate instead of wrapping for any other caller.
    let a = raw_size.saturating_sub(RESERVE_BYTES);
    (a, a + MARKER_COPY_GAP)
}

/// Reads marker copy A and B.
fn read_marker_copies(io: &AlignedIo, raw_size: u64) -> io::Result<(Vec<u8>, Vec<u8>)> {
    if exposed_size(raw_size).is_none() {
        return Err(io::Error::other(format!("raw size {} too small/unaligned for a marker", raw_size)));
    }
    let mut a = vec![0u8; MARKER_LEN];
    let mut b = vec![0u8; MARKER_LEN];
    let (oa, ob) = marker_offsets(raw_size);
    io.read_at(oa, &mut a)?;
    io.read_at(ob, &mut b)?;
    Ok((a, b))
}

/// Claims the disk described by `spec` and returns the device for the engine.
pub fn claim(spec: &RawSpec) -> io::Result<Arc<RawDiskDevice>> {
    let want = spec.serial.trim();
    if want.is_empty() || spec.size == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "raw disk needs --raw-disk-serial and --raw-disk-size"));
    }
    allow_physical_access();

    // 1. select by identity
    let disks = list_physical_disks()?;
    let matches: Vec<_> =
        disks.iter().filter(|d| d.serial_number.trim().eq_ignore_ascii_case(want)).collect();
    if matches.len() != 1 {
        let all: Vec<String> = disks
            .iter()
            .map(|d| format!("#{} serial='{}' size={} model='{}'", d.disk_number, d.serial_number.trim(), d.size_bytes, d.model))
            .collect();
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("expected exactly one disk with serial '{}', found {} (disks: {})", want, matches.len(), all.join("; ")),
        ));
    }
    let d = matches[0];
    if d.size_bytes != spec.size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("disk serial '{}' has {} B, expected exactly {} B - refusing", want, d.size_bytes, spec.size),
        ));
    }
    if d.is_system_or_boot || d.is_virtual {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("disk #{} is a system/boot/pagefile or virtual disk - refusing", d.disk_number)));
    }
    let n = d.disk_number;
    let serial = d.serial_number.trim().to_string();
    if serial.len() > MAX_SERIAL {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("disk serial longer than {} bytes is not supported", MAX_SERIAL)));
    }
    let model = d.model.trim().to_string();
    let was_online = !d.is_offline;
    let path = format!(r"\\.\PhysicalDrive{}", n);
    logln(&format!(
        "rawdisk: selected #{} serial='{}' model='{}' size={} offline={} letters={:?} bus={}",
        n, serial, model, d.size_bytes, d.is_offline, d.drive_letters, d.bus_type
    ));

    // 1b. Without --raw-disk-init, refuse a disk that does not carry our marker BEFORE
    // touching it (no offline/dismount of a foreign disk). Shared read-only, unbuffered;
    // re-checked authoritatively after the exclusive open.
    if !spec.init {
        let ro = AlignedIo::new(
            IocpFile::open(
                &path,
                IoOpts { read: true, write: false, share: FILE_SHARE_READ | FILE_SHARE_WRITE, creation: 3, no_buffering: true, write_through: false, delete_on_close: false, extra_flags: 0 },
                IO_ALIGN as usize,
                1,
            )?,
            IO_ALIGN,
        );
        let (a, b) = read_marker_copies(&ro, spec.size)?;
        // A marker of another disk (cloned/foreign) must not get this disk taken offline either.
        let ours = pick_marker(decode_marker(&a), decode_marker(&b)).is_some_and(|m| {
            m.raw_size == spec.size && m.reserve == RESERVE_BYTES && m.serial.eq_ignore_ascii_case(&serial)
        });
        if !ours {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("disk serial '{}' carries no valid OWC marker - refusing to claim (disk untouched). Pass --raw-disk-init to take it over (DESTROYS its partition table)", serial),
            ));
        }
    }

    // 2. offline (dismounts volumes). From here on a failure restores the previous online
    // state (and a READ_ONLY attribute claim_offline cleared), so an aborted claim does not
    // leave a formerly online disk offline or writable. Re-verify the number -> serial mapping
    // right before, to keep the window for a hotplug remap small (the exclusive handle is
    // verified again later).
    let still = list_physical_disks()?;
    if !still.iter().any(|x| x.disk_number == n && x.serial_number.trim().eq_ignore_ascii_case(&serial)) {
        return Err(io::Error::other(format!("disk #{} no longer has serial '{}' - disks changed, refusing", n, serial)));
    }
    let was_read_only = open_dev(&path, GENERIC_READ)
        .and_then(|h| get_attributes(&h))
        .map(|a| a & DISK_ATTRIBUTE_READ_ONLY != 0)
        .unwrap_or(false);
    set_disk_offline(n, true)?;
    match claim_offline(spec, n, &serial, &model, was_online, &path) {
        Ok(dev) => Ok(dev),
        Err(e) => {
            if was_read_only {
                match open_dev(&path, GENERIC_READ | GENERIC_WRITE).and_then(|h| set_attributes(&h, DISK_ATTRIBUTE_READ_ONLY, DISK_ATTRIBUTE_READ_ONLY)) {
                    Ok(()) => logln(&format!("rawdisk: claim failed, READ_ONLY restored on disk #{}", n)),
                    Err(e2) => logln(&format!("rawdisk: claim failed and READ_ONLY could NOT be restored on disk #{}: {}", n, e2)),
                }
            }
            if was_online {
                match set_disk_offline(n, false) {
                    Ok(()) => logln(&format!("rawdisk: claim failed, disk #{} brought back online", n)),
                    Err(e2) => logln(&format!("rawdisk: claim failed and disk #{} could NOT be brought back online: {}", n, e2)),
                }
            } else {
                logln(&format!("rawdisk: claim failed, disk #{} stays offline (it was offline before)", n));
            }
            Err(e)
        }
    }
}

/// Steps 2..5 of `claim` (disk already set offline by the caller).
fn claim_offline(spec: &RawSpec, n: u32, serial: &str, model: &str, was_online: bool, path: &str) -> io::Result<Arc<RawDiskDevice>> {
    let serial = serial.to_string();
    let model = model.to_string();
    let path = path.to_string();
    {
        let h = open_dev(&path, GENERIC_READ | GENERIC_WRITE)?;
        let attrs = get_attributes(&h)?;
        if attrs & DISK_ATTRIBUTE_READ_ONLY != 0 {
            set_attributes(&h, 0, DISK_ATTRIBUTE_READ_ONLY)?;
        }
        let attrs = get_attributes(&h)?;
        if attrs & DISK_ATTRIBUTE_OFFLINE == 0 || attrs & DISK_ATTRIBUTE_READ_ONLY != 0 {
            return Err(io::Error::other(format!("disk #{} attributes 0x{:x} after offline: expected OFFLINE and not READ_ONLY", n, attrs)));
        }
    }
    let again = list_physical_disks()?;
    let d2 = again
        .iter()
        .find(|x| x.disk_number == n)
        .ok_or_else(|| io::Error::other(format!("disk #{} vanished after offline", n)))?;
    if !d2.serial_number.trim().eq_ignore_ascii_case(&serial)
        || d2.size_bytes != spec.size
        || !d2.is_offline
        || !d2.drive_letters.is_empty()
        || d2.is_system_or_boot
        || d2.is_virtual
    {
        return Err(io::Error::other(format!(
            "disk #{} changed identity/state after offline (serial='{}' size={} offline={} letters={:?}) - refusing",
            n, d2.serial_number.trim(), d2.size_bytes, d2.is_offline, d2.drive_letters
        )));
    }

    // geometry (query handle closed before the exclusive open)
    let (raw_size, logical, physical, align_off) = {
        let h = open_dev(&path, GENERIC_READ)?;
        let mut len = [0u8; 8];
        ioctl(&h, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut len)?;
        let (l, p, o) = sector_sizes(&h)?;
        (u64::from_le_bytes(len), l, p, o)
    };
    if raw_size != spec.size {
        return Err(io::Error::other(format!("disk length {} != expected {}", raw_size, spec.size)));
    }
    if !matches!(logical, 512 | 4096) || !matches!(physical, 512 | 4096) || physical < logical || align_off != 0 {
        return Err(io::Error::other(format!("unsupported sector layout logical={} physical={} align_off={}", logical, physical, align_off)));
    }
    let exposed = exposed_size(raw_size).ok_or_else(|| io::Error::other(format!("raw size {} unusable (4 KiB multiple, > 16 MiB reserve + 2 MiB)", raw_size)))?;

    // 3. exclusive open + proof
    let file = IocpFile::open(
        &path,
        IoOpts { read: true, write: true, share: 0, creation: 3, no_buffering: true, write_through: false, delete_on_close: false, extra_flags: 0 },
        IO_ALIGN as usize,
        4,
    )
    .map_err(|e| {
        if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
            io::Error::new(e.kind(), format!("{} is in use by another process (exclusive open failed): {}", path, e))
        } else {
            e
        }
    })?;
    let probe = unsafe {
        CreateFileW(wide(&path).as_ptr(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, ptr::null(), OPEN_EXISTING, 0, ptr::null_mut())
    };
    if probe != INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(probe) };
        return Err(io::Error::other(format!("{}: a second open succeeded - handle is not exclusive, refusing", path)));
    }
    let probe_err = unsafe { GetLastError() };
    if probe_err != ERROR_SHARING_VIOLATION {
        return Err(io::Error::other(format!("{}: exclusivity probe failed with {} (expected sharing violation 32)", path, probe_err)));
    }
    // The disk number could in theory have been remapped (hotplug/rescan) between the listing
    // and the open: re-read the serial through the exclusive handle itself before any write.
    let serial_now = serial_via_handle(file.raw_handle().0 as HANDLE)?;
    if !serial_now.eq_ignore_ascii_case(&serial) {
        return Err(io::Error::other(format!(
            "{}: serial via exclusive handle is '{}', expected '{}' - disk remapped, refusing",
            path, serial_now, serial
        )));
    }
    // Size and sector layout decide marker offsets, exposed capacity and the identity token:
    // re-read them through the exclusive handle too (they were queried on another handle).
    let mut len_now = [0u8; 8];
    ioctl_overlapped(file.raw_handle().0 as HANDLE, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut len_now)?;
    let mut q = [0u8; 12];
    q[0..4].copy_from_slice(&STORAGE_ACCESS_ALIGNMENT_PROPERTY.to_le_bytes());
    let mut al = [0u8; 28];
    let layout_now = match ioctl_overlapped(file.raw_handle().0 as HANDLE, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut al) {
        Ok(n) if n >= 28 => {
            let at = |o: usize| u32::from_le_bytes(al[o..o + 4].try_into().unwrap());
            Some((at(16), at(20), at(24)))
        }
        _ => None, // query unsupported: the geometry fallback above was used, nothing to compare
    };
    if u64::from_le_bytes(len_now) != raw_size || layout_now.is_some_and(|l| l != (logical, physical, align_off)) {
        return Err(io::Error::other(format!(
            "{}: size/sector layout via exclusive handle ({} B, {:?}) differs from the earlier query ({} B, {}/{}/{}) - refusing",
            path, u64::from_le_bytes(len_now), layout_now, raw_size, logical, physical, align_off
        )));
    }
    let io = AlignedIo::new(file, IO_ALIGN);

    // 4. identity marker
    let (a, b) = read_marker_copies(&io, raw_size)?;
    let (ma, mb) = (decode_marker(&a), decode_marker(&b));
    // Copies that disagree (one unreadable, or different epochs) mean an interrupted marker
    // write. If that was a claim of a formerly ONLINE disk, the nonce rotation it carried may
    // be lost with the torn copy: rotate again so a possibly modified disk never reuses the
    // old token (the read cache just starts cold).
    // Same-epoch copies may legitimately differ only in `clean` (a torn mark_clean); any other
    // difference (uuid, nonce, geometry) is just as suspicious as an epoch mismatch.
    let torn = match (&ma, &mb) {
        (Some(x), Some(y)) => Marker { clean: false, ..x.clone() } != Marker { clean: false, ..y.clone() },
        (Some(_), None) | (None, Some(_)) => true,
        (None, None) => false,
    };
    let found = pick_marker(ma, mb);
    let consistent = found.as_ref().map_or(false, |m| {
        m.raw_size == raw_size
            && m.logical == logical
            && m.physical == physical
            && m.reserve == RESERVE_BYTES
            && m.serial.eq_ignore_ascii_case(&serial)
    });
    let marker = match found {
        Some(m) if consistent => {
            if !m.clean {
                logln("rawdisk: previous session did not stamp the marker clean (crash/kill); engine journal recovery applies");
            }
            let mut next = m.clone();
            next.epoch = m.epoch.checked_add(1).ok_or_else(|| io::Error::other("marker epoch overflow"))?;
            next.clean = false;
            if was_online {
                logln("rawdisk: WARNING disk was ONLINE although it carries our marker - it may have been modified out-of-band; rotating state nonce (read cache starts cold)");
                next.state_nonce = rand::random();
            } else if torn {
                logln("rawdisk: marker copies disagree (interrupted marker write); rotating state nonce (read cache starts cold)");
                next.state_nonce = rand::random();
            }
            next
        }
        other => {
            if !spec.init {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "disk serial '{}' carries no valid OWC marker ({}) - refusing to claim. Pass --raw-disk-init to take it over (DESTROYS its partition table)",
                        serial,
                        if other.is_some() { "marker present but for another geometry/serial" } else { "none found" }
                    ),
                ));
            }
            logln("rawdisk: --raw-disk-init: zeroing first 1 MiB and the 16 MiB reserve, new disk_uuid");
            let zeros = vec![0u8; INIT_ZERO_HEAD as usize];
            io.write_at(0, &zeros)?;
            let mut off = exposed;
            while off < raw_size {
                io.write_at(off, &zeros)?;
                off += INIT_ZERO_HEAD;
            }
            io.file.flush()?;
            Marker {
                disk_uuid: rand::random(),
                state_nonce: rand::random(),
                epoch: 1,
                clean: false,
                logical,
                physical,
                raw_size,
                reserve: RESERVE_BYTES,
                serial: serial.clone(),
            }
        }
    };

    let token = identity_token(&serial, &model, raw_size, logical, physical, RESERVE_BYTES, &marker.disk_uuid, &marker.state_nonce);
    let fingerprint = compute_hdd_fingerprint(&hex(&marker.disk_uuid), &serial, &model, exposed);
    let dev = RawDiskDevice { io, raw_size, exposed, logical, fingerprint, token, marker: Mutex::new(marker.clone()) };
    dev.write_marker_copies(&marker)?;
    logln(&format!(
        "rawdisk: claimed {} raw={} exposed={} logical={} physical={} disk_uuid={} epoch={} token={:016x} fingerprint={:016x}",
        path, raw_size, exposed, logical, physical, hex(&marker.disk_uuid), marker.epoch, token, fingerprint
    ));
    Ok(Arc::new(dev))
}

impl BlockDevice for RawDiskDevice {
    fn capacity_bytes(&self) -> u64 {
        self.exposed
    }
    fn sector_size(&self) -> u32 {
        self.logical
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if !self.in_bounds(offset, buf.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "read beyond exposed raw disk"));
        }
        self.io.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        if !self.in_bounds(offset, buf.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "write beyond exposed raw disk"));
        }
        self.io.write_at(offset, buf)
    }
    fn write_batch(&self, ops: &[(u64, &[u8])]) -> io::Result<()> {
        if ops.iter().any(|&(o, d)| !self.in_bounds(o, d.len())) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "batch write beyond exposed raw disk"));
        }
        self.io.write_batch(ops)
    }
    fn flush(&self) -> io::Result<()> {
        // FlushFileBuffers on a PhysicalDrive handle -> IRP_MJ_FLUSH_BUFFERS -> disk.sys sends
        // SCSI SYNCHRONIZE CACHE to the drive (drains its volatile write cache).
        self.io.file.flush()
    }
    fn is_virtual(&self) -> bool {
        false
    }
    fn disk_fingerprint(&self) -> u64 {
        self.fingerprint
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Marker {
        Marker {
            disk_uuid: [7; 16],
            state_nonce: [9; 16],
            epoch: 42,
            clean: true,
            logical: 512,
            physical: 4096,
            raw_size: 18_000_207_937_536,
            reserve: RESERVE_BYTES,
            serial: "DD564198838A3".into(),
        }
    }

    #[test]
    fn marker_roundtrip_and_crc() {
        let m = sample();
        let mut b = encode_marker(&m);
        assert_eq!(decode_marker(&b), Some(m));
        b[100] ^= 1; // inside the CRC'd area (serial padding)
        assert_eq!(decode_marker(&b), None);
        assert_eq!(decode_marker(&vec![0u8; MARKER_LEN]), None);
    }

    #[test]
    fn pick_highest_epoch() {
        let a = sample();
        let mut b = sample();
        b.epoch = 43;
        assert_eq!(pick_marker(Some(a.clone()), Some(b.clone())).unwrap().epoch, 43);
        assert_eq!(pick_marker(None, Some(a.clone())).unwrap().epoch, 42);
        assert_eq!(pick_marker(None, None), None);
    }

    #[test]
    fn toshiba_geometry() {
        let raw = 18_000_207_937_536u64;
        assert_eq!(exposed_size(raw), Some(18_000_191_160_320));
        assert_eq!(exposed_size(raw + 512), None); // not 4 KiB aligned
        assert_eq!(exposed_size(RESERVE_BYTES), None);
        // markers stay inside the reserve and far away from the backup GPT (last 16.5 KiB)
        let (a, b) = marker_offsets(raw);
        assert_eq!(a, 18_000_191_160_320);
        assert!(b + MARKER_LEN as u64 <= raw - 64 * 1024);
    }

    #[test]
    fn token_stable_and_sensitive() {
        let t = |nonce: [u8; 16]| identity_token("S", "M", 1 << 33, 512, 4096, RESERVE_BYTES, &[1; 16], &nonce);
        assert_eq!(t([2; 16]), t([2; 16]));
        assert_ne!(t([2; 16]), t([3; 16]));
        assert_ne!(t([2; 16]), 0);
    }
}

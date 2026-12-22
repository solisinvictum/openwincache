//! Windows IOCP wrapper for overlapped, optionally unbuffered file / device I/O.
//!
//! `IocpFile` opens a handle with `FILE_FLAG_OVERLAPPED`, associates it with a completion port and
//! services completions on dedicated threads. `read_at`/`write_at` are blocking from the caller's
//! point of view but many callers can be in flight concurrently.

use crate::aligned::AlignedBuffer;
use parking_lot::{Condvar, Mutex};
use std::ffi::c_void;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_IO_PENDING, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_CREATION_DISPOSITION,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_NO_BUFFERING,
    FILE_FLAG_OVERLAPPED, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_MODE,
};
use windows::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, PostQueuedCompletionStatus, OVERLAPPED,
};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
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

#[repr(C)]
struct Request {
    ov: OVERLAPPED, // must be first
    done: Mutex<Option<Result<usize, i32>>>,
    cv: Condvar,
}

#[derive(Clone, Copy, Debug)]
pub struct OpenOptions {
    pub read: bool,
    pub write: bool,
    pub share: u32,
    pub creation: u32,
    pub no_buffering: bool,
    pub write_through: bool,
    pub delete_on_close: bool,
    pub extra_flags: u32,
}

impl Default for OpenOptions {
    fn default() -> Self {
        OpenOptions {
            read: true,
            write: true,
            share: 0,
            creation: 3, // OPEN_EXISTING
            no_buffering: true,
            write_through: false,
            delete_on_close: false,
            extra_flags: 0,
        }
    }
}

pub struct IocpFile {
    handle: SendHandle,
    port: SendHandle,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    n_threads: usize,
    /// Required alignment for unbuffered I/O (0 = none).
    pub align: usize,
}

impl IocpFile {
    pub fn open(path: &str, opts: OpenOptions, align: usize, threads: usize) -> io::Result<Self> {
        let mut access = 0u32;
        if opts.read {
            access |= 0x8000_0000; // GENERIC_READ
        }
        if opts.write {
            access |= 0x4000_0000; // GENERIC_WRITE
        }
        let mut flags = FILE_FLAG_OVERLAPPED.0 | opts.extra_flags;
        if opts.no_buffering {
            flags |= FILE_FLAG_NO_BUFFERING.0;
        }
        if opts.write_through {
            flags |= FILE_FLAG_WRITE_THROUGH.0;
        }
        if opts.delete_on_close {
            flags |= FILE_FLAG_DELETE_ON_CLOSE.0;
        }
        let w = wide(path);
        let h = unsafe {
            CreateFileW(
                PCWSTR(w.as_ptr()),
                access,
                FILE_SHARE_MODE(opts.share),
                None,
                FILE_CREATION_DISPOSITION(opts.creation),
                FILE_FLAGS_AND_ATTRIBUTES(flags),
                HANDLE::default(),
            )
        }
        .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))?;
        Self::from_handle(h, align, threads)
    }

    pub fn from_handle(h: HANDLE, align: usize, threads: usize) -> io::Result<Self> {
        let port = unsafe { CreateIoCompletionPort(h, HANDLE::default(), 0, threads as u32) }
            .map_err(|e| {
                unsafe {
                    let _ = CloseHandle(h);
                }
                io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32)
            })?;
        // Build the file first: if a thread spawn fails, dropping it stops the threads already
        // started and closes the port and the handle instead of leaking them.
        let file = IocpFile {
            handle: SendHandle::new(h),
            port: SendHandle::new(port),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Mutex::new(Vec::new()),
            n_threads: threads.max(1),
            align,
        };
        for i in 0..file.n_threads {
            let p = SendHandle::new(port);
            let stop = file.stop.clone();
            let t = std::thread::Builder::new()
                .name(format!("owc-iocp-{i}"))
                .spawn(move || completion_loop(p, stop))?;
            file.threads.lock().push(t);
        }
        Ok(file)
    }

    pub fn raw_handle(&self) -> HANDLE {
        self.handle.get()
    }

    fn check_aligned(&self, offset: u64, ptr: *const u8, len: usize) -> io::Result<()> {
        if self.align > 1
            && (offset as usize % self.align != 0 || len % self.align != 0 || ptr as usize % self.align != 0)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unaligned unbuffered I/O"));
        }
        Ok(())
    }

    fn submit(&self, offset: u64, is_write: bool, ptr: *mut u8, len: usize) -> io::Result<usize> {
        let mut req = Request {
            ov: OVERLAPPED::default(),
            done: Mutex::new(None),
            cv: Condvar::new(),
        };
        req.ov.Anonymous.Anonymous.Offset = offset as u32;
        req.ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
        let ov_ptr: *mut OVERLAPPED = &mut req.ov;
        let r = unsafe {
            if is_write {
                WriteFile(self.handle.get(), Some(std::slice::from_raw_parts(ptr, len)), None, Some(ov_ptr))
            } else {
                ReadFile(self.handle.get(), Some(std::slice::from_raw_parts_mut(ptr, len)), None, Some(ov_ptr))
            }
        };
        match r {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {}
            Err(e) => return Err(io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32)),
        }
        // wait for completion (posted to the port even for synchronous completion)
        let mut g = req.done.lock();
        while g.is_none() {
            req.cv.wait(&mut g);
        }
        match g.take().unwrap() {
            Ok(n) => Ok(n),
            Err(code) => Err(io::Error::from_raw_os_error(code)),
        }
    }

    /// Raw I/O: caller guarantees alignment when the handle is unbuffered.
    pub fn read_at_raw(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.check_aligned(offset, buf.as_ptr(), buf.len())?;
        let mut done = 0usize;
        while done < buf.len() {
            let n = self.submit(offset + done as u64, false, unsafe { buf.as_mut_ptr().add(done) }, buf.len() - done)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            done += n;
        }
        Ok(())
    }

    pub fn write_at_raw(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.check_aligned(offset, buf.as_ptr(), buf.len())?;
        let mut done = 0usize;
        while done < buf.len() {
            let n = self.submit(offset + done as u64, true, unsafe { buf.as_ptr().add(done) as *mut u8 }, buf.len() - done)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            done += n;
        }
        Ok(())
    }

    /// Submits up to `MAX_INFLIGHT` aligned writes concurrently on the overlapped IOCP handle so
    /// Windows StorPort and the physical HDD's NCQ pipeline stay saturated without inter-command gaps.
    pub fn write_at_raw_batch(&self, ops: &[(u64, &[u8])]) -> io::Result<()> {
        const MAX_INFLIGHT: usize = 8;
        if ops.is_empty() {
            return Ok(());
        }
        if ops.len() == 1 {
            return self.write_at_raw(ops[0].0, ops[0].1);
        }
        for &(off, data) in ops {
            if !data.is_empty() {
                self.check_aligned(off, data.as_ptr(), data.len())?;
            }
        }

        for chunk in ops.chunks(MAX_INFLIGHT) {
            struct InFlight<'a> {
                req: Box<Request>,
                offset: u64,
                data: &'a [u8],
            }
            let mut inflight: Vec<InFlight<'_>> = Vec::with_capacity(chunk.len());
            let mut submit_err: Option<io::Error> = None;

            for &(off, data) in chunk {
                if data.is_empty() {
                    continue;
                }
                let mut req = Box::new(Request {
                    ov: OVERLAPPED::default(),
                    done: Mutex::new(None),
                    cv: Condvar::new(),
                });
                req.ov.Anonymous.Anonymous.Offset = off as u32;
                req.ov.Anonymous.Anonymous.OffsetHigh = (off >> 32) as u32;
                let ov_ptr: *mut OVERLAPPED = &mut req.ov;
                let r = unsafe { WriteFile(self.handle.get(), Some(data), None, Some(ov_ptr)) };
                match r {
                    Ok(()) => inflight.push(InFlight { req, offset: off, data }),
                    Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                        inflight.push(InFlight { req, offset: off, data });
                    }
                    Err(e) => {
                        submit_err = Some(io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32));
                        break;
                    }
                }
            }

            // Always wait for every already-submitted overlapped request before dropping `req`,
            // even if a later request failed to submit (prevents dangling OVERLAPPED pointers).
            let mut first_err = submit_err;
            let mut partials: Vec<(u64, &[u8])> = Vec::new();
            for item in inflight {
                let mut g = item.req.done.lock();
                while g.is_none() {
                    item.req.cv.wait(&mut g);
                }
                match g.take().unwrap() {
                    Ok(n) if n == item.data.len() => {}
                    Ok(0) => {
                        if first_err.is_none() {
                            first_err = Some(io::ErrorKind::WriteZero.into());
                        }
                    }
                    Ok(n) => {
                        partials.push((item.offset + n as u64, &item.data[n..]));
                    }
                    Err(code) => {
                        if first_err.is_none() {
                            first_err = Some(io::Error::from_raw_os_error(code));
                        }
                    }
                }
            }
            if let Some(e) = first_err {
                return Err(e);
            }
            for (off, rem) in partials {
                self.write_at_raw(off, rem)?;
            }
        }
        Ok(())
    }

    pub fn flush(&self) -> io::Result<()> {
        unsafe { FlushFileBuffers(self.handle.get()) }
            .map_err(|e| io::Error::from_raw_os_error((e.code().0 & 0xFFFF) as i32))
    }
}

fn completion_loop(port: SendHandle, stop: Arc<AtomicBool>) {
    loop {
        let mut bytes = 0u32;
        let mut key = 0usize;
        let mut ov: *mut OVERLAPPED = std::ptr::null_mut();
        let r = unsafe { GetQueuedCompletionStatus(port.get(), &mut bytes, &mut key, &mut ov, 1000) };
        if ov.is_null() {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            continue; // timeout
        }
        let req = unsafe { &*(ov as *const Request) };
        let res = match r {
            Ok(()) => Ok(bytes as usize),
            Err(e) => Err((e.code().0 & 0xFFFF) as i32),
        };
        // Hold the lock across `notify_one()` so `submit()` cannot observe `Some(res)`,
        // return, and destroy stack-allocated `req` while `req.cv` is still being notified.
        let mut g = req.done.lock();
        *g = Some(res);
        req.cv.notify_one();
        drop(g);
    }
}

impl Drop for IocpFile {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for _ in 0..self.n_threads {
            unsafe {
                let _ = PostQueuedCompletionStatus(self.port.get(), 0, 0, None);
            }
        }
        for t in self.threads.lock().drain(..) {
            let _ = t.join();
        }
        unsafe {
            let _ = CloseHandle(self.handle.get());
            let _ = CloseHandle(self.port.get());
        }
    }
}

/// Unaligned read/write on top of an unbuffered `IocpFile` using bounce buffers.
/// Unaligned writes are read-modify-write and hold `rmw` exclusively; every other write holds it
/// shared, so aligned writes stay concurrent but can never land between the read and the
/// write-back of an RMW (which would restore the stale sector image over them).
pub struct AlignedIo {
    pub file: IocpFile,
    rmw: parking_lot::RwLock<()>,
    sector: u64,
}

impl AlignedIo {
    pub fn new(file: IocpFile, sector: u64) -> Self {
        AlignedIo { file, rmw: parking_lot::RwLock::new(()), sector: sector.max(1) }
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let s = self.sector;
        let align = self.file.align.max(1);
        // Zero-alloc / zero-copy fast path when offset, length, and buffer address are already aligned.
        if offset % s == 0
            && (buf.len() as u64) % s == 0
            && (buf.as_ptr() as usize) % align == 0
        {
            return self.file.read_at_raw(offset, buf);
        }
        let start = offset / s * s;
        let end = sector_end(offset, buf.len(), s)?;
        let mut bounce = AlignedBuffer::new((end - start) as usize);
        self.file.read_at_raw(start, &mut bounce)?;
        let o = (offset - start) as usize;
        buf.copy_from_slice(&bounce[o..o + buf.len()]);
        Ok(())
    }

    pub fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let s = self.sector;
        let align = self.file.align.max(1);
        // Zero-alloc / zero-copy fast path when offset, length, and buffer address are already aligned.
        if offset % s == 0
            && (buf.len() as u64) % s == 0
            && (buf.as_ptr() as usize) % align == 0
        {
            let _g = self.rmw.read();
            return self.file.write_at_raw(offset, buf);
        }
        let start = offset / s * s;
        let end = sector_end(offset, buf.len(), s)?;
        let mut bounce = AlignedBuffer::new((end - start) as usize);
        let aligned = start == offset && end == offset + buf.len() as u64;
        let (_r, _w) = if aligned { (Some(self.rmw.read()), None) } else { (None, Some(self.rmw.write())) };
        if !aligned {
            self.file.read_at_raw(start, &mut bounce)?;
        }
        let o = (offset - start) as usize;
        bounce[o..o + buf.len()].copy_from_slice(buf);
        self.file.write_at_raw(start, &bounce)
    }

    /// Pipelined batch write: submits all aligned runs concurrently via IOCP (`write_at_raw_batch`),
    /// falling back to `write_at` only for unaligned runs (rare sub-sector edge cases).
    pub fn write_batch(&self, ops: &[(u64, &[u8])]) -> io::Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        if ops.len() == 1 {
            return self.write_at(ops[0].0, ops[0].1);
        }
        let s = self.sector;
        let align = self.file.align.max(1);
        let all_aligned = ops.iter().all(|&(off, data)| {
            data.is_empty()
                || (off % s == 0
                    && (data.len() as u64) % s == 0
                    && (data.as_ptr() as usize) % align == 0)
        });
        if all_aligned {
            let _g = self.rmw.read();
            return self.file.write_at_raw_batch(ops);
        }
        for &(off, data) in ops {
            self.write_at(off, data)?;
        }
        Ok(())
    }
}

/// `offset + len` rounded up to the sector size, without wrapping.
fn sector_end(offset: u64, len: usize, s: u64) -> io::Result<u64> {
    offset
        .checked_add(len as u64)
        .and_then(|e| e.checked_next_multiple_of(s))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "I/O range overflows u64"))
}

#[allow(dead_code)]
fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() }.0 as i32)
}

#[allow(dead_code)]
fn is_invalid(h: HANDLE) -> bool {
    h == INVALID_HANDLE_VALUE
}

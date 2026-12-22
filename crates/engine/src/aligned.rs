//! 4 KiB-aligned buffers and a pre-allocated pool (zero heap allocation on the hot path).

use parking_lot::Mutex;
use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

pub const ALIGN: usize = 4096;

pub struct AlignedBuffer {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for AlignedBuffer {}
unsafe impl Sync for AlignedBuffer {}

impl AlignedBuffer {
    pub fn new(len: usize) -> Self {
        let size = Self::aligned_size(len).expect("aligned buffer size overflow");
        let layout = Layout::from_size_align(size, ALIGN).expect("layout");
        let ptr = unsafe { alloc_zeroed(layout) };
        assert!(!ptr.is_null(), "allocation failure");
        AlignedBuffer { ptr, len }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr
    }
    fn alloc_size(&self) -> usize {
        Self::aligned_size(self.len).expect("aligned buffer size overflow")
    }
    /// `len` rounded up to `ALIGN` without wrapping; `None` if it exceeds what `Layout` accepts.
    fn aligned_size(len: usize) -> Option<usize> {
        let size = len.max(1).checked_next_multiple_of(ALIGN)?;
        (size <= isize::MAX as usize - (ALIGN - 1)).then_some(size)
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        let layout = Layout::from_size_align(self.alloc_size(), ALIGN).unwrap();
        unsafe { dealloc(self.ptr, layout) };
    }
}

impl Deref for AlignedBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl DerefMut for AlignedBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

struct PoolInner {
    free: Mutex<Vec<AlignedBuffer>>,
    buf_len: usize,
}

/// Pool of equally sized aligned buffers. `acquire` pops a pre-allocated buffer
/// (allocating only if the pool is exhausted); the buffer returns to the pool on drop.
#[derive(Clone)]
pub struct AlignedBufferPool {
    inner: Arc<PoolInner>,
}

pub struct PooledBuffer {
    buf: Option<AlignedBuffer>,
    pool: Arc<PoolInner>,
}

impl AlignedBufferPool {
    pub fn new(count: usize, buf_len: usize) -> Self {
        let free = (0..count).map(|_| AlignedBuffer::new(buf_len)).collect();
        AlignedBufferPool { inner: Arc::new(PoolInner { free: Mutex::new(free), buf_len }) }
    }
    pub fn buf_len(&self) -> usize {
        self.inner.buf_len
    }
    pub fn available(&self) -> usize {
        self.inner.free.lock().len()
    }
    pub fn acquire(&self) -> PooledBuffer {
        let b = self.inner.free.lock().pop().unwrap_or_else(|| AlignedBuffer::new(self.inner.buf_len));
        PooledBuffer { buf: Some(b), pool: self.inner.clone() }
    }
    /// Acquires a pre-allocated buffer without heap-allocating if the pool is temporarily empty.
    pub fn try_acquire(&self) -> Option<PooledBuffer> {
        let b = self.inner.free.lock().pop()?;
        Some(PooledBuffer { buf: Some(b), pool: self.inner.clone() })
    }
}

impl Deref for PooledBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.buf.as_ref().unwrap()
    }
}
impl DerefMut for PooledBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.buf.as_mut().unwrap()
    }
}
impl Drop for PooledBuffer {
    fn drop(&mut self) {
        if let Some(b) = self.buf.take() {
            self.pool.free.lock().push(b);
        }
    }
}

thread_local! {
    static TLS_SCRATCH: std::cell::RefCell<Option<AlignedBuffer>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` with a lock-free, thread-local 4 KiB-aligned scratch buffer of at least `min_len` bytes.
/// Eliminates global pool mutex contention and heap allocation on concurrent read-hit paths.
pub fn with_tls_aligned_buf<R>(min_len: usize, f: impl FnOnce(&mut [u8]) -> R) -> R {
    // Take the buffer out of the cell while `f` runs: a nested call on the same thread then just
    // allocates its own buffer instead of panicking on a second `borrow_mut`.
    let mut buf = TLS_SCRATCH
        .with(|cell| cell.borrow_mut().take())
        .filter(|b| b.len() >= min_len)
        .unwrap_or_else(|| AlignedBuffer::new(min_len));
    let r = f(&mut buf[..min_len]);
    // Keep at most 4 MiB per thread so one huge read does not pin its buffer forever.
    if buf.len() <= 4 * 1024 * 1024 {
        TLS_SCRATCH.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.as_ref().is_none_or(|b| b.len() < buf.len()) {
                *slot = Some(buf);
            }
        });
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_are_aligned_and_zeroed() {
        let b = AlignedBuffer::new(10_000);
        assert_eq!(b.as_ptr() as usize % ALIGN, 0);
        assert_eq!(b.len(), 10_000);
        assert!(b.iter().all(|&x| x == 0));
    }

    #[test]
    fn pool_reuses_buffers() {
        let pool = AlignedBufferPool::new(2, 65536);
        assert_eq!(pool.available(), 2);
        let a = pool.acquire();
        let b = pool.acquire();
        assert_eq!(pool.available(), 0);
        let c = pool.acquire(); // exhausted -> allocates
        drop((a, b, c));
        assert_eq!(pool.available(), 3);
    }
}

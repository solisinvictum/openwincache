//! Persistent decaying 4-bit count-min frequency sketch.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

const ROWS: usize = 4;
const MAGIC: &[u8; 8] = b"OWCSK1\0\0";
const SEEDS: [u64; ROWS] = [0x9E37_79B9_7F4A_7C15, 0xC2B2_AE3D_27D4_EB4F, 0x1656_67B1_9E37_79F9, 0x27D4_EB2F_1656_67C5];

fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

pub struct FrequencySketch {
    width: usize,                // counters per row (power of two)
    rows: Vec<Vec<AtomicU8>>,    // each byte holds two 4-bit counters
    last_decay_bytes: AtomicU64,
}

impl FrequencySketch {
    /// `width` is rounded up to a power of two (counters per row, min 64).
    pub fn new(width: usize) -> Self {
        let width = width.max(64).next_power_of_two();
        let rows = (0..ROWS).map(|_| (0..width / 2).map(|_| AtomicU8::new(0)).collect()).collect();
        FrequencySketch { width, rows, last_decay_bytes: AtomicU64::new(0) }
    }

    /// Picks a width so the whole sketch fits in `bytes` (4 rows * width/2 bytes).
    pub fn with_byte_budget(bytes: usize) -> Self {
        let counters = (bytes.saturating_sub(64) * 2 / ROWS).max(64);
        let mut w = counters.next_power_of_two();
        if w > counters {
            w /= 2;
        }
        Self::new(w.max(64))
    }

    pub fn width(&self) -> usize {
        self.width
    }
    pub fn byte_size(&self) -> usize {
        ROWS * self.width / 2
    }

    fn idx(&self, row: usize, block: u64) -> usize {
        (mix(block ^ SEEDS[row]) as usize) & (self.width - 1)
    }

    fn get(&self, row: usize, i: usize) -> u8 {
        let b = self.rows[row][i / 2].load(Ordering::Relaxed);
        if i % 2 == 0 { b & 0x0F } else { b >> 4 }
    }

    fn incr_counter(&self, row: usize, i: usize) {
        let cell = &self.rows[row][i / 2];
        let shift = if i % 2 == 0 { 0 } else { 4 };
        let mut cur = cell.load(Ordering::Relaxed);
        loop {
            let v = (cur >> shift) & 0x0F;
            if v >= 15 {
                break;
            }
            match cell.compare_exchange_weak(cur, cur + (1 << shift), Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }

    pub fn estimate(&self, block: u64) -> u8 {
        (0..ROWS).map(|r| self.get(r, self.idx(r, block))).min().unwrap()
    }

    /// Conservative-update increment; returns the new estimate.
    pub fn increment(&self, block: u64) -> u8 {
        let idxs: [usize; ROWS] = std::array::from_fn(|r| self.idx(r, block));
        let min = (0..ROWS).map(|r| self.get(r, idxs[r])).min().unwrap();
        if min >= 15 {
            return 15;
        }
        for r in 0..ROWS {
            if self.get(r, idxs[r]) == min {
                self.incr_counter(r, idxs[r]);
            }
        }
        min + 1
    }

    /// Halves every counter (time decay).
    pub fn halve(&self) {
        for row in &self.rows {
            for cell in row {
                let mut cur = cell.load(Ordering::Relaxed);
                loop {
                    let next = (cur >> 1) & 0x77;
                    match cell.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                        Ok(_) => break,
                        Err(v) => cur = v,
                    }
                }
            }
        }
    }

    /// True (and resets the reference point) once `decay_interval_gb` GiB were read since last decay.
    pub fn should_decay(&self, bytes_read_total: u64, decay_interval_gb: u64) -> bool {
        if decay_interval_gb == 0 {
            return false;
        }
        self.should_decay_bytes(bytes_read_total, decay_interval_gb.saturating_mul(1024 * 1024 * 1024))
    }

    pub fn should_decay_bytes(&self, bytes_read_total: u64, interval_bytes: u64) -> bool {
        let last = self.last_decay_bytes.load(Ordering::Relaxed);
        if bytes_read_total.saturating_sub(last) >= interval_bytes
            && self
                .last_decay_bytes
                .compare_exchange(last, bytes_read_total, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            return true;
        }
        false
    }

    /// Serialized form: magic | rows u32 | width u32 | counters | crc32c.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_size() + 24);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(ROWS as u32).to_le_bytes());
        out.extend_from_slice(&(self.width as u32).to_le_bytes());
        for row in &self.rows {
            out.extend(row.iter().map(|c| c.load(Ordering::Relaxed)));
        }
        let crc = crc32c::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    pub fn serialized_len(width: usize) -> usize {
        16 + ROWS * width / 2 + 4
    }

    /// Returns `None` if the data is corrupt or has a different geometry than `expect_width`.
    pub fn from_bytes(b: &[u8], expect_width: usize) -> Option<Self> {
        // `new` rounds widths up to a power of two; anything else could never round-trip.
        if expect_width < 64 || !expect_width.is_power_of_two() {
            return None;
        }
        let need = Self::serialized_len(expect_width);
        if b.len() < need || &b[0..8] != MAGIC {
            return None;
        }
        let b = &b[..need];
        let rows = u32::from_le_bytes(b[8..12].try_into().ok()?) as usize;
        let width = u32::from_le_bytes(b[12..16].try_into().ok()?) as usize;
        if rows != ROWS || width != expect_width {
            return None;
        }
        let crc = u32::from_le_bytes(b[need - 4..].try_into().ok()?);
        if crc32c::crc32c(&b[..need - 4]) != crc {
            return None;
        }
        let s = FrequencySketch::new(width);
        let mut p = 16;
        for r in 0..ROWS {
            for c in 0..width / 2 {
                s.rows[r][c].store(b[p], Ordering::Relaxed);
                p += 1;
            }
        }
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn increments_saturate_and_halve() {
        let s = FrequencySketch::new(1024);
        for i in 1..=20 {
            let e = s.increment(42);
            assert_eq!(e, i.min(15) as u8);
        }
        assert_eq!(s.estimate(42), 15);
        s.halve();
        assert_eq!(s.estimate(42), 7);
        assert_eq!(s.estimate(7), 0);
    }

    #[test]
    fn roundtrip_and_corruption_detected() {
        let s = FrequencySketch::new(256);
        for b in 0..50 {
            for _ in 0..(b % 5) {
                s.increment(b);
            }
        }
        let mut bytes = s.to_bytes();
        assert_eq!(bytes.len(), FrequencySketch::serialized_len(256));
        let t = FrequencySketch::from_bytes(&bytes, 256).unwrap();
        for b in 0..50 {
            assert_eq!(s.estimate(b), t.estimate(b));
        }
        assert!(FrequencySketch::from_bytes(&bytes, 512).is_none());
        bytes[40] ^= 0xFF;
        assert!(FrequencySketch::from_bytes(&bytes, 256).is_none());
    }

    #[test]
    fn decay_trigger() {
        let s = FrequencySketch::new(64);
        assert!(!s.should_decay_bytes(100, 1000));
        assert!(s.should_decay_bytes(1000, 1000));
        assert!(!s.should_decay_bytes(1500, 1000));
        assert!(s.should_decay_bytes(2000, 1000));
        assert!(!s.should_decay(u64::MAX, 0));
    }
}

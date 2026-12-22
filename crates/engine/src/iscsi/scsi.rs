//! SCSI SBC-3 / SPC-4 command execution on top of `CacheEngine`.

use crate::engine::CacheEngine;
use openwincache_protocol::CacheMode;

pub const STATUS_GOOD: u8 = 0x00;
pub const STATUS_CHECK_CONDITION: u8 = 0x02;

/// Largest READ/WRITE transfer accepted from a CDB. Matches the 1 MiB maximum transfer length
/// advertised in VPD 0xB0 and the negotiated MaxBurstLength ceiling, so no single command can
/// force an unbounded allocation before any data has been transferred.
pub const MAX_TRANSFER: usize = 1024 * 1024;

pub enum ScsiAction {
    None,
    Read { offset: u64, len: usize },
    Write { offset: u64, len: usize, fua: bool },
    Unmap { param_len: usize },
}

pub struct ScsiResult {
    pub status: u8,
    pub data_in: Vec<u8>,
    pub sense: Vec<u8>,
}

impl ScsiResult {
    fn good(data_in: Vec<u8>) -> Self {
        ScsiResult { status: STATUS_GOOD, data_in, sense: Vec::new() }
    }
    pub fn check(key: u8, asc: u8, ascq: u8) -> Self {
        let mut s = vec![0u8; 18];
        s[0] = 0x70; // fixed format, current error
        s[2] = key;
        s[7] = 10; // additional sense length
        s[12] = asc;
        s[13] = ascq;
        ScsiResult { status: STATUS_CHECK_CONDITION, data_in: Vec::new(), sense: s }
    }
}

fn u16_be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn u32_be(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn u64_be(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[0..8].try_into().unwrap())
}

/// Inspects a CDB to determine if a SCSI READ or WRITE data transfer is required before completion.
pub fn parse_transfer(cdb: &[u8; 16], sector_size: u64) -> ScsiAction {
    // Checked arithmetic: an out-of-range LBA or block count saturates instead of wrapping, so
    // the capacity check below can never be bypassed by a wraparound.
    let offset_of = |lba: u64| lba.checked_mul(sector_size).unwrap_or(u64::MAX);
    let len_of = |blocks: usize| blocks.checked_mul(sector_size as usize).unwrap_or(usize::MAX);
    match cdb[0] {
        0x08 => {
            // READ(6)
            let lba = (((cdb[1] & 0x1F) as u64) << 16) | ((cdb[2] as u64) << 8) | cdb[3] as u64;
            let blocks = if cdb[4] == 0 { 256 } else { cdb[4] as usize };
            ScsiAction::Read { offset: offset_of(lba), len: len_of(blocks) }
        }
        0x28 => {
            // READ(10)
            let lba = u32_be(&cdb[2..6]) as u64;
            let blocks = u16_be(&cdb[7..9]) as usize;
            ScsiAction::Read { offset: offset_of(lba), len: len_of(blocks) }
        }
        0x88 => {
            // READ(16)
            let lba = u64_be(&cdb[2..10]);
            let blocks = u32_be(&cdb[10..14]) as usize;
            ScsiAction::Read { offset: offset_of(lba), len: len_of(blocks) }
        }
        0x0A => {
            // WRITE(6)
            let lba = (((cdb[1] & 0x1F) as u64) << 16) | ((cdb[2] as u64) << 8) | cdb[3] as u64;
            let blocks = if cdb[4] == 0 { 256 } else { cdb[4] as usize };
            ScsiAction::Write { offset: offset_of(lba), len: len_of(blocks), fua: false }
        }
        0x2A => {
            // WRITE(10)
            let lba = u32_be(&cdb[2..6]) as u64;
            let blocks = u16_be(&cdb[7..9]) as usize;
            let fua = (cdb[1] & 0x08) != 0;
            ScsiAction::Write { offset: offset_of(lba), len: len_of(blocks), fua }
        }
        0x8A => {
            // WRITE(16)
            let lba = u64_be(&cdb[2..10]);
            let blocks = u32_be(&cdb[10..14]) as usize;
            let fua = (cdb[1] & 0x08) != 0;
            ScsiAction::Write { offset: offset_of(lba), len: len_of(blocks), fua }
        }
        0x42 => {
            // UNMAP (SBC-3): parameter list length is big-endian u16 in CDB bytes 7..9
            let param_len = u16_be(&cdb[7..9]) as usize;
            ScsiAction::Unmap { param_len }
        }
        _ => ScsiAction::None,
    }
}

pub fn execute(engine: &CacheEngine, lun: u64, cdb: &[u8; 16], write_data: &[u8]) -> ScsiResult {
    let lun_num = (lun >> 48) & 0x3FFF;
    let op = cdb[0];
    if lun_num != 0 && !matches!(op, 0x12 | 0xA0 | 0x03) {
        return ScsiResult::check(0x05, 0x25, 0x00); // LOGICAL UNIT NOT SUPPORTED
    }
    let sector = engine.sector_size().max(512) as u64;
    let total_blocks = engine.hdd_capacity() / sector;

    match op {
        0x00 | 0x1B | 0x2F => ScsiResult::good(Vec::new()), // TEST UNIT READY, START STOP UNIT, VERIFY(10)
        0x03 => {
            // REQUEST SENSE
            let alloc = cdb[4] as usize;
            let mut s = vec![0u8; 18];
            s[0] = 0x70;
            s[7] = 10;
            s.truncate(alloc.min(18));
            ScsiResult::good(s)
        }
        0x12 => {
            // INQUIRY
            let evpd = (cdb[1] & 0x01) != 0;
            let page = cdb[2];
            let alloc = u16_be(&cdb[3..5]) as usize;
            let mut out = if !evpd {
                let mut d = vec![0u8; 36];
                d[0] = if lun_num == 0 { 0x00 } else { 0x7F }; // direct access block device
                d[2] = 0x06; // SPC-4
                d[3] = 0x02; // response data format
                d[4] = 31;
                d[7] = 0x02; // CmdQue
                d[8..16].copy_from_slice(b"OWCACHE ");
                d[16..32].copy_from_slice(b"OpenWinCacheDisk");
                d[32..36].copy_from_slice(b"0001");
                d
            } else {
                match page {
                    0x00 => vec![0x00, 0x00, 0x00, 0x05, 0x00, 0x80, 0x83, 0xB0, 0xB2],
                    0x80 => {
                        let serial = b"OWC-VIRTUAL-0001";
                        let mut d = vec![0x00, 0x80, 0x00, serial.len() as u8];
                        d.extend_from_slice(serial);
                        d
                    }
                    0x83 => {
                        let id = b"OWC-NAA-OPENWINCACHE-DISK0";
                        let mut d = vec![0x00, 0x83, 0x00, (4 + id.len()) as u8];
                        d.extend_from_slice(&[0x02, 0x01, 0x00, id.len() as u8]);
                        d.extend_from_slice(id);
                        d
                    }
                    0xB0 => {
                        let mut d = vec![0u8; 64];
                        d[1] = 0xB0;
                        d[3] = 60;
                        let opt_gran = ((engine.block_size() / sector) as u16).max(1);
                        d[6..8].copy_from_slice(&opt_gran.to_be_bytes());
                        let max_xfer_blocks = ((1024 * 1024) / sector).max(1) as u32;
                        d[8..12].copy_from_slice(&max_xfer_blocks.to_be_bytes()); // max transfer length (1 MiB)
                        // Optimal transfer length = max transfer length. Windows disk.sys splits I/O at the
                        // reported optimal transfer length, so reporting the cache block size (64 KiB) here
                        // turned every 1 MiB read into 16 serial 64 KiB iSCSI commands.
                        d[12..16].copy_from_slice(&max_xfer_blocks.to_be_bytes());
                        // SBC-3 UNMAP limits so Windows NTFS sends TRIM/UNMAP on deleted/cancelled files:
                        d[20..24].copy_from_slice(&(0x0020_0000u32).to_be_bytes()); // max UNMAP LBA count (1 GiB @ 512B)
                        d[24..28].copy_from_slice(&(256u32).to_be_bytes()); // max UNMAP block descriptor count
                        d[28..32].copy_from_slice(&(opt_gran as u32).to_be_bytes()); // optimal UNMAP granularity
                        d
                    }
                    0xB2 => {
                        // Logical Block Provisioning VPD page:
                        // LBPU = 1 (UNMAP supported), LBPRZ = 0 (unmapped reads need not return zeroes),
                        // Provisioning Type = 0x02 (thin provisioned).
                        vec![0x00, 0xB2, 0x00, 0x04, 0x00, 0x80, 0x02, 0x00]
                    }
                    _ => return ScsiResult::check(0x05, 0x24, 0x00), // INVALID FIELD IN CDB
                }
            };
            if alloc > 0 && out.len() > alloc {
                out.truncate(alloc);
            }
            ScsiResult::good(out)
        }
        0xA0 => {
            // REPORT LUNS
            let alloc = u32_be(&cdb[6..10]) as usize;
            let mut d = vec![0u8; 16];
            d[0..4].copy_from_slice(&8u32.to_be_bytes()); // 1 LUN = 8 bytes
            if alloc > 0 && d.len() > alloc {
                d.truncate(alloc);
            }
            ScsiResult::good(d)
        }
        0x25 => {
            // READ CAPACITY (10)
            let mut d = vec![0u8; 8];
            let last_lba = total_blocks.saturating_sub(1).min(u32::MAX as u64) as u32;
            d[0..4].copy_from_slice(&last_lba.to_be_bytes());
            d[4..8].copy_from_slice(&(sector as u32).to_be_bytes());
            ScsiResult::good(d)
        }
        0x9E if (cdb[1] & 0x1F) == 0x10 => {
            // READ CAPACITY (16)
            let alloc = u32_be(&cdb[10..14]) as usize;
            let mut d = vec![0u8; 32];
            let last_lba = total_blocks.saturating_sub(1);
            d[0..8].copy_from_slice(&last_lba.to_be_bytes());
            d[8..12].copy_from_slice(&(sector as u32).to_be_bytes());
            // LBPME = 1 (bit 7), LBPRZ = 0 (bit 6): advertises SCSI UNMAP without promising zeroes.
            d[14] = 0x80;
            d.truncate(alloc);
            ScsiResult::good(d)
        }
        0x1A | 0x5A => {
            // MODE SENSE (6) / (10)
            let page = cdb[2] & 0x3F;
            let wce = if engine.cache_mode() == CacheMode::WriteBack { 0x04 } else { 0x00 };
            let caching_page = [0x08u8, 0x12, wce, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let pages: &[u8] = if page == 0x08 || page == 0x3F { &caching_page } else { &[] };
            let mut out = if op == 0x1A {
                let mut h = vec![(3 + pages.len()) as u8, 0, 0, 0];
                h.extend_from_slice(pages);
                h
            } else {
                let len = (6 + pages.len()) as u16;
                let mut h = Vec::with_capacity(8 + pages.len());
                h.extend_from_slice(&len.to_be_bytes());
                h.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
                h.extend_from_slice(pages);
                h
            };
            let alloc = if op == 0x1A { cdb[4] as usize } else { u16_be(&cdb[7..9]) as usize };
            if alloc > 0 && out.len() > alloc {
                out.truncate(alloc);
            }
            ScsiResult::good(out)
        }
        0x08 | 0x28 | 0x88 => match parse_transfer(cdb, sector) {
            ScsiAction::Read { offset, len } => {
                if len > MAX_TRANSFER {
                    return ScsiResult::check(0x05, 0x24, 0x00); // INVALID FIELD IN CDB
                }
                if offset.checked_add(len as u64).is_none_or(|end| end > engine.hdd_capacity()) {
                    return ScsiResult::check(0x05, 0x21, 0x00); // LBA OUT OF RANGE
                }
                let mut buf = vec![0u8; len];
                match engine.read(offset, &mut buf) {
                    Ok(()) => ScsiResult::good(buf),
                    Err(_) => ScsiResult::check(0x03, 0x11, 0x00), // UNRECOVERED READ ERROR
                }
            }
            _ => ScsiResult::check(0x05, 0x24, 0x00),
        },
        0x0A | 0x2A | 0x8A => match parse_transfer(cdb, sector) {
            ScsiAction::Write { offset, len, fua } => {
                if len > MAX_TRANSFER {
                    return ScsiResult::check(0x05, 0x24, 0x00);
                }
                if offset.checked_add(len as u64).is_none_or(|end| end > engine.hdd_capacity()) {
                    return ScsiResult::check(0x05, 0x21, 0x00);
                }
                if write_data.len() != len {
                    return ScsiResult::check(0x05, 0x24, 0x00);
                }
                match engine.write(offset, write_data, fua) {
                    Ok(()) => ScsiResult::good(Vec::new()),
                    Err(_) => ScsiResult::check(0x03, 0x0C, 0x00), // WRITE ERROR
                }
            }
            _ => ScsiResult::check(0x05, 0x24, 0x00),
        },
        0x42 => {
            // UNMAP (SBC-3): discard pending dirty write-back overlays & cached read blocks.
            if write_data.is_empty() {
                return ScsiResult::good(Vec::new());
            }
            if write_data.len() < 8 {
                return ScsiResult::check(0x05, 0x26, 0x00); // INVALID FIELD IN PARAMETER LIST
            }
            let desc_bytes = u16_be(&write_data[2..4]) as usize;
            if 8 + desc_bytes > write_data.len() {
                return ScsiResult::check(0x05, 0x26, 0x00);
            }
            let n_descs = desc_bytes / 16;
            let mut ranges = Vec::with_capacity(n_descs);
            for i in 0..n_descs {
                let off = 8 + i * 16;
                let lba = u64_be(&write_data[off..off + 8]);
                let blocks = u32_be(&write_data[off + 8..off + 12]) as u64;
                if lba.checked_add(blocks).map_or(true, |end| end > total_blocks) {
                    return ScsiResult::check(0x05, 0x21, 0x00); // LBA OUT OF RANGE
                }
                if blocks > 0 {
                    ranges.push((lba * sector, blocks * sector));
                }
            }
            match engine.unmap(&ranges) {
                Ok(_) => ScsiResult::good(Vec::new()),
                Err(_) => ScsiResult::check(0x05, 0x21, 0x00),
            }
        }
        0x35 | 0x91 => {
            // SYNCHRONIZE CACHE (10) / (16)
            match engine.sync_cache() {
                Ok(()) => ScsiResult::good(Vec::new()),
                Err(_) => ScsiResult::check(0x03, 0x0C, 0x00),
            }
        }
        _ => ScsiResult::check(0x05, 0x20, 0x00), // INVALID COMMAND OPERATION CODE
    }
}
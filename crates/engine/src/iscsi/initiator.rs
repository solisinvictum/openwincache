//! Built-in RFC 3720 iSCSI loopback client for zero-OS-touch automated tests and CLI tools.

use crate::iscsi::chap;
use crate::iscsi::pdu::*;
use crate::iscsi::scsi::STATUS_GOOD;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Read/write timeout for the loopback client: a stalled peer must not hang the CLI/test forever.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

fn bad_capacity() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "target reported an invalid capacity")
}

/// `(last LBA + 1, sector size)` from READ CAPACITY, rejecting a zero sector size or an overflow.
fn checked_capacity(last: u64, sector: u32) -> io::Result<(u64, u32)> {
    if sector == 0 {
        return Err(bad_capacity());
    }
    Ok((last.checked_add(1).ok_or_else(bad_capacity)?, sector))
}

pub struct IscsiInitiatorClient {
    stream: TcpStream,
    cmd_sn: u32,
    exp_stat_sn: u32,
    itt_gen: u32,
}

/// Residual overflow: the target had more data than the command asked for. Windows treats this as a
/// failed command, so the test client does too.
const FLAG_RESIDUAL_OVERFLOW: u8 = 0x02;

fn check_overflow(p: &Pdu) -> io::Result<()> {
    if p.flags() & FLAG_RESIDUAL_OVERFLOW != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("target returned {} bytes more than the command requested", p.u32_at(44)),
        ));
    }
    Ok(())
}

impl IscsiInitiatorClient {
    fn next_itt(&mut self) -> u32 {
        self.itt_gen += 1;
        self.itt_gen
    }
    fn next_cmd_sn(&mut self) -> u32 {
        let v = self.cmd_sn;
        self.cmd_sn += 1;
        v
    }

    /// Discovers targets on `addr` via `SendTargets=All`, then logs out. Returns `(iqn, portal)`.
    pub fn discover(addr: SocketAddr) -> io::Result<Vec<(String, String)>> {
        let mut c = Self::login(addr, "Discovery", None, None)?;
        let mut req = Pdu::new(OP_TEXT_REQ);
        req.set_final(true);
        let itt = c.next_itt();
        let csn = c.next_cmd_sn();
        req.set_itt(itt);
        req.set_u32_at(20, 0xFFFF_FFFF);
        req.set_u32_at(24, csn);
        req.set_u32_at(28, c.exp_stat_sn);
        req.data = encode_kv(&[("SendTargets", "All")]);
        req.write_to(&mut c.stream)?;
        let resp = Pdu::read_from(&mut c.stream)?;
        if resp.opcode() != OP_TEXT_RESP {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "expected TextResp"));
        }
        c.exp_stat_sn = resp.u32_at(24) + 1;
        let kvs = parse_kv(&resp.data);
        let _ = c.logout();
        let mut out = Vec::new();
        let mut cur_name = None;
        for (k, v) in kvs {
            if k == "TargetName" {
                cur_name = Some(v);
            } else if k == "TargetAddress" {
                if let Some(n) = cur_name.take() {
                    out.push((n, v));
                }
            }
        }
        Ok(out)
    }

    pub fn connect(addr: SocketAddr, target_iqn: &str) -> io::Result<Self> {
        Self::login(addr, "Normal", Some(target_iqn), None)
    }

    /// Like [`Self::connect`], but authenticates with CHAP (RFC 1994, MD5): the target issues a
    /// challenge and the client answers with CHAP_R = MD5(CHAP_I || secret || CHAP_C).
    pub fn connect_chap(addr: SocketAddr, target_iqn: &str, username: &str, secret: &[u8]) -> io::Result<Self> {
        Self::login(addr, "Normal", Some(target_iqn), Some((username, secret)))
    }

    fn login(addr: SocketAddr, session_type: &str, target: Option<&str>, chap: Option<(&str, &[u8])>) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        tune_loopback_socket(&stream);
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        let mut c = IscsiInitiatorClient { stream, cmd_sn: 1, exp_stat_sn: 0, itt_gen: 100 };

        let isid = [0x40, 0x00, 0x01, 0x37, 0x00, 0x01];
        let mut tsih = 0u16;
        // One login request/response; `flags` = T|CSG|NSG.
        let exchange = |c: &mut Self, flags: u8, pairs: &[(&str, &str)], tsih: u16| -> io::Result<Pdu> {
            let mut req = Pdu::new(OP_LOGIN_REQ);
            req.set_flags(flags);
            req.set_isid(&isid);
            req.set_u16_at(14, tsih);
            let itt = c.next_itt();
            req.set_itt(itt);
            // Login PDUs are immediate: they do not advance CmdSN.
            req.set_u32_at(24, c.cmd_sn);
            req.set_u32_at(28, c.exp_stat_sn);
            req.data = encode_kv(pairs);
            req.write_to(&mut c.stream)?;
            let resp = Pdu::read_from(&mut c.stream)?;
            if resp.opcode() != OP_LOGIN_RESP || resp.bhs[36] != 0 {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "iSCSI login failed"));
            }
            c.exp_stat_sn = resp.u32_at(24).wrapping_add(1);
            Ok(resp)
        };
        let mut ident = vec![
            ("InitiatorName", "iqn.2026-04.org.openwincache:test-initiator"),
            ("SessionType", session_type),
        ];
        if let Some(t) = target {
            ident.push(("TargetName", t));
        }
        let ident_in_op = if let Some((username, secret)) = chap {
            // Security stage (RFC 7143 12.1.3): AuthMethod, then CHAP_A, then CHAP_N/CHAP_R.
            let mut p = ident.clone();
            p.push(("AuthMethod", "CHAP"));
            let r = exchange(&mut c, 0x80 | 1, &p, 0)?; // T=1, CSG=0, NSG=1
            let agreed = parse_kv(&r.data).into_iter().any(|(k, v)| k == "AuthMethod" && v == "CHAP");
            if !agreed {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "target did not agree to CHAP"));
            }
            let r = exchange(&mut c, 0x80 | 1, &[("CHAP_A", chap::CHAP_ALG_MD5)], 0)?;
            let kv = parse_kv(&r.data);
            let get = |k: &str| kv.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone());
            let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad CHAP challenge");
            let id: u8 = get("CHAP_I").and_then(|v| v.parse().ok()).ok_or_else(bad)?;
            let challenge = get("CHAP_C").and_then(|v| chap::decode_hex(&v)).ok_or_else(bad)?;
            let resp = chap::encode_hex(&chap::response(id, secret, &challenge));
            let r = exchange(&mut c, 0x80 | 1, &[("CHAP_N", username), ("CHAP_R", &resp)], 0)?;
            if r.flags() & 0x80 == 0 {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "target did not leave the security stage"));
            }
            tsih = r.u16_at(14);
            false
        } else {
            true
        };
        let mut pairs: Vec<(&str, &str)> = if ident_in_op { ident } else { Vec::new() };
        pairs.extend_from_slice(&[
            ("HeaderDigest", "None"),
            ("DataDigest", "None"),
            ("MaxRecvDataSegmentLength", "262144"),
            ("InitialR2T", "Yes"),
            ("ImmediateData", "Yes"),
            ("DataPDUInOrder", "Yes"),
            ("DataSequenceInOrder", "Yes"),
        ]);
        // T=1, CSG=1 (Operational), NSG=3 (FullFeature).
        let r = exchange(&mut c, 0x80 | (1 << 2) | 3, &pairs, tsih)?;
        if r.flags() & 0x80 == 0 {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "target did not enter full-feature phase"));
        }
        Ok(c)
    }

    pub fn nop_ping(&mut self) -> io::Result<()> {
        let mut p = Pdu::new(OP_NOP_OUT);
        p.set_immediate(true);
        p.set_final(true);
        let itt = self.next_itt();
        p.set_itt(itt);
        p.set_u32_at(20, 0xFFFF_FFFF);
        p.set_u32_at(24, self.cmd_sn);
        p.set_u32_at(28, self.exp_stat_sn);
        p.data = b"ping".to_vec();
        p.write_to(&mut self.stream)?;
        let r = Pdu::read_from(&mut self.stream)?;
        if r.opcode() != OP_NOP_IN || r.data != b"ping" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad NOP-In"));
        }
        self.exp_stat_sn = r.u32_at(24) + 1;
        Ok(())
    }

    fn scsi(&mut self, cdb: [u8; 16], read_len: u64, write_data: &[u8]) -> io::Result<Vec<u8>> {
        let is_write = !write_data.is_empty();
        let mut cmd = Pdu::new(OP_SCSI_CMD);
        let mut flags = 0x80u8; // F=1
        if read_len > 0 {
            flags |= 0x40; // R
        }
        if is_write {
            flags |= 0x20; // W
        }
        cmd.set_flags(flags);
        let itt = self.next_itt();
        let csn = self.next_cmd_sn();
        cmd.set_itt(itt);
        let exp = if is_write { write_data.len() as u32 } else { read_len.min(u32::MAX as u64) as u32 };
        cmd.set_u32_at(20, exp);
        cmd.set_u32_at(24, csn);
        cmd.set_u32_at(28, self.exp_stat_sn);
        cmd.bhs[32..48].copy_from_slice(&cdb);
        let imm = write_data.len().min(65536);
        if imm > 0 {
            cmd.data = write_data[..imm].to_vec();
        }
        cmd.write_to(&mut self.stream)?;

        let mut received: Option<Vec<u8>> = None;
        loop {
            let p = Pdu::read_from(&mut self.stream)?;
            match p.opcode() {
                OP_R2T => {
                    let ttt = p.u32_at(20);
                    let off = p.u32_at(40) as usize;
                    let len = p.u32_at(44) as usize;
                    // Bounds-check the R2T window against the write buffer before slicing.
                    if off.checked_add(len).is_none_or(|end| end > write_data.len()) {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "R2T outside write buffer"));
                    }
                    let mut sent = 0usize;
                    let mut dsn = 0u32;
                    while sent < len {
                        let chunk = (len - sent).min(65536);
                        let mut dout = Pdu::new(OP_DATA_OUT);
                        dout.set_final(sent + chunk == len);
                        dout.set_itt(itt);
                        dout.set_u32_at(20, ttt);
                        dout.set_u32_at(28, self.exp_stat_sn);
                        dout.set_u32_at(36, dsn);
                        dout.set_u32_at(40, (off + sent) as u32);
                        dout.write_with_data_to(&write_data[off + sent..off + sent + chunk], &mut self.stream)?;
                        sent += chunk;
                        dsn += 1;
                    }
                }
                OP_DATA_IN => {
                    let is_final_status = (p.flags() & 0x01) != 0;
                    if is_final_status {
                        check_overflow(&p)?;
                    }
                    if received.is_none() && is_final_status {
                        self.exp_stat_sn = p.u32_at(24) + 1;
                        if p.bhs[3] != STATUS_GOOD {
                            return Err(io::Error::other(format!("SCSI status {}", p.bhs[3])));
                        }
                        return Ok(p.data);
                    }
                    let buf = received.get_or_insert_with(|| Vec::with_capacity(read_len.min(u32::MAX as u64) as usize));
                    buf.extend_from_slice(&p.data);
                    if is_final_status {
                        self.exp_stat_sn = p.u32_at(24) + 1;
                        if p.bhs[3] != STATUS_GOOD {
                            return Err(io::Error::other(format!("SCSI status {}", p.bhs[3])));
                        }
                        return Ok(received.unwrap_or_default());
                    }
                }
                OP_SCSI_RESP => {
                    self.exp_stat_sn = p.u32_at(24) + 1;
                    if p.bhs[3] != STATUS_GOOD {
                        return Err(io::Error::other(format!("SCSI check condition status={}", p.bhs[3])));
                    }
                    check_overflow(&p)?;
                    return Ok(received.unwrap_or_default());
                }
                op => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unexpected opcode {op:#x}"))),
            }
        }
    }

    pub fn test_unit_ready(&mut self) -> io::Result<()> {
        self.scsi([0; 16], 0, &[]).map(|_| ())
    }

    /// Sends a data-in control command (`INQUIRY`, `READ CAPACITY`, `MODE SENSE`, ...) whose allocation
    /// length is already encoded in `cdb`, expecting at most `alloc` bytes back.
    pub fn control_in(&mut self, cdb: [u8; 16], alloc: u32) -> io::Result<Vec<u8>> {
        self.scsi(cdb, alloc, &[])
    }

    pub fn inquiry(&mut self) -> io::Result<Vec<u8>> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x12;
        cdb[4] = 36;
        self.scsi(cdb, 36, &[])
    }

    pub fn inquiry_vpd(&mut self, page: u8) -> io::Result<Vec<u8>> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x12;
        cdb[1] = 0x01;
        cdb[2] = page;
        cdb[4] = 64;
        self.scsi(cdb, 64, &[])
    }

    pub fn report_luns(&mut self) -> io::Result<Vec<u8>> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0xA0;
        cdb[6..10].copy_from_slice(&64u32.to_be_bytes());
        self.scsi(cdb, 64, &[])
    }

    pub fn mode_sense_10(&mut self, page: u8) -> io::Result<Vec<u8>> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x5A;
        cdb[2] = page;
        cdb[7..9].copy_from_slice(&64u16.to_be_bytes());
        self.scsi(cdb, 64, &[])
    }

    /// Returns `(total_sectors, sector_size)`.
    pub fn read_capacity(&mut self) -> io::Result<(u64, u32)> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x9E;
        cdb[1] = 0x10;
        cdb[10..14].copy_from_slice(&32u32.to_be_bytes());
        let d = self.scsi(cdb, 32, &[])?;
        if d.len() < 12 {
            return Err(bad_capacity());
        }
        let last = u64::from_be_bytes(d[0..8].try_into().unwrap());
        let sector = u32::from_be_bytes(d[8..12].try_into().unwrap());
        checked_capacity(last, sector)
    }

    /// Returns `(total_sectors, sector_size)`. Disks with 2^32 or more sectors report a last LBA of
    /// `0xFFFF_FFFF` (use `read_capacity`), i.e. `total_sectors == 1 << 32`.
    pub fn read_capacity_10(&mut self) -> io::Result<(u64, u32)> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x25;
        let d = self.scsi(cdb, 8, &[])?;
        if d.len() < 8 {
            return Err(bad_capacity());
        }
        let last = u32::from_be_bytes(d[0..4].try_into().unwrap());
        let sector = u32::from_be_bytes(d[4..8].try_into().unwrap());
        let (n, s) = checked_capacity(last as u64, sector)?;
        Ok((u32::try_from(n).map_err(|_| bad_capacity())?, s))
    }

    pub fn read_blocks(&mut self, lba: u64, blocks: u32, sector_size: u32) -> io::Result<Vec<u8>> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x88; // READ(16)
        cdb[2..10].copy_from_slice(&lba.to_be_bytes());
        cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
        self.scsi(cdb, (blocks as u64) * (sector_size as u64), &[])
    }

    /// Queues every `(lba, blocks)` read at once, like Windows does for sequential I/O, and returns
    /// the data in request order.
    pub fn read_blocks_queued(&mut self, reads: &[(u64, u32)], sector_size: u32) -> io::Result<Vec<Vec<u8>>> {
        let mut out: Vec<Vec<u8>> = reads.iter().map(|r| vec![0u8; (r.1 * sector_size) as usize]).collect();
        let mut by_itt = HashMap::new();
        for (i, &(lba, blocks)) in reads.iter().enumerate() {
            let mut cmd = Pdu::new(OP_SCSI_CMD);
            cmd.set_flags(0xC0); // F + R
            let itt = self.next_itt();
            let csn = self.next_cmd_sn();
            cmd.set_itt(itt);
            cmd.set_u32_at(20, blocks * sector_size);
            cmd.set_u32_at(24, csn);
            cmd.set_u32_at(28, self.exp_stat_sn);
            cmd.bhs[32] = 0x88; // READ(16)
            cmd.bhs[34..42].copy_from_slice(&lba.to_be_bytes());
            cmd.bhs[42..46].copy_from_slice(&blocks.to_be_bytes());
            cmd.write_to(&mut self.stream)?;
            by_itt.insert(itt, i);
        }
        while !by_itt.is_empty() {
            let p = Pdu::read_from(&mut self.stream)?;
            let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, format!("queued read: {what}"));
            let &i = by_itt.get(&p.itt()).ok_or_else(|| bad("unknown task tag"))?;
            let done = match p.opcode() {
                OP_DATA_IN => {
                    let off = p.u32_at(40) as usize;
                    let dst = out[i].get_mut(off..off + p.data.len()).ok_or_else(|| bad("data beyond request"))?;
                    dst.copy_from_slice(&p.data);
                    p.flags() & 0x01 != 0
                }
                OP_SCSI_RESP => true,
                _ => return Err(bad("unexpected opcode")),
            };
            if done {
                self.exp_stat_sn = p.u32_at(24) + 1;
                if p.bhs[3] != STATUS_GOOD {
                    return Err(io::Error::other(format!("SCSI status {}", p.bhs[3])));
                }
                check_overflow(&p)?;
                by_itt.remove(&p.itt());
            }
        }
        Ok(out)
    }

    pub fn write_blocks(&mut self, lba: u64, data: &[u8], sector_size: u32, fua: bool) -> io::Result<()> {
        let blocks = (data.len() / sector_size as usize) as u32;
        let mut cdb = [0u8; 16];
        cdb[0] = 0x8A; // WRITE(16)
        if fua {
            cdb[1] = 0x08;
        }
        cdb[2..10].copy_from_slice(&lba.to_be_bytes());
        cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
        self.scsi(cdb, 0, data).map(|_| ())
    }

    pub fn synchronize_cache(&mut self) -> io::Result<()> {
        let mut cdb = [0u8; 16];
        cdb[0] = 0x35;
        self.scsi(cdb, 0, &[]).map(|_| ())
    }

    /// Sends a SCSI `UNMAP (0x42)` command with `(start_lba, block_count)` descriptors.
    pub fn unmap(&mut self, descriptors: &[(u64, u32)]) -> io::Result<()> {
        let desc_bytes = (descriptors.len() * 16) as u16;
        let param_len = 8u16 + desc_bytes;
        let mut payload = Vec::with_capacity(param_len as usize);
        payload.extend_from_slice(&(param_len - 2).to_be_bytes()); // UNMAP DATA LENGTH
        payload.extend_from_slice(&desc_bytes.to_be_bytes()); // UNMAP BLOCK DESCRIPTOR DATA LENGTH
        payload.extend_from_slice(&[0u8; 4]);
        for &(lba, blocks) in descriptors {
            payload.extend_from_slice(&lba.to_be_bytes());
            payload.extend_from_slice(&blocks.to_be_bytes());
            payload.extend_from_slice(&[0u8; 4]);
        }
        let mut cdb = [0u8; 16];
        cdb[0] = 0x42; // UNMAP
        cdb[7..9].copy_from_slice(&param_len.to_be_bytes());
        self.scsi(cdb, 0, &payload).map(|_| ())
    }

    pub fn logout(mut self) -> io::Result<()> {
        let mut p = Pdu::new(OP_LOGOUT_REQ);
        p.set_final(true);
        let itt = self.next_itt();
        let csn = self.next_cmd_sn();
        p.set_itt(itt);
        p.set_u32_at(24, csn);
        p.set_u32_at(28, self.exp_stat_sn);
        p.write_to(&mut self.stream)?;
        let _ = Pdu::read_from(&mut self.stream)?;
        Ok(())
    }
}

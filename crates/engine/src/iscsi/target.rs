//! Loopback RFC 3720 iSCSI target server bound to `127.0.0.1:<port>`.

use crate::engine::CacheEngine;
use crate::iscsi::pdu::*;
use crate::iscsi::scsi::{self, ScsiAction, STATUS_GOOD};
use crate::iscsi::timing;
use crate::iscsi::DEFAULT_TARGET_IQN;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const CMD_WINDOW: u32 = 32;

pub struct IscsiTargetServer {
    addr: SocketAddr,
    target_iqn: String,
    stop: Arc<AtomicBool>,
    active_streams: Arc<Mutex<Vec<(u64, TcpStream)>>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl IscsiTargetServer {
    pub fn start(
        bind_addr: SocketAddr,
        target_iqn: impl Into<String>,
        engine: Arc<CacheEngine>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let target_iqn = target_iqn.into();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        let iqn_c = target_iqn.clone();
        let active_streams: Arc<Mutex<Vec<(u64, TcpStream)>>> = Arc::new(Mutex::new(Vec::new()));
        let active_c = active_streams.clone();

        let accept_thread = std::thread::Builder::new()
            .name("owc-iscsi-accept".into())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                let mut next_conn_id = 1u64;
                while !stop_c.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            tune_loopback_socket(&stream);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let conn_id = next_conn_id;
                            next_conn_id += 1;
                            if let Ok(dup) = stream.try_clone() {
                                active_c.lock().push((conn_id, dup));
                            }
                            let eng = engine.clone();
                            let st = stop_c.clone();
                            let iqn = iqn_c.clone();
                            let addr_s = addr.to_string();
                            let active_rm = active_c.clone();
                            workers.retain(|w| !w.is_finished());
                            if let Ok(j) = std::thread::Builder::new()
                                .name("owc-iscsi-conn".into())
                                .spawn(move || {
                                    serve_connection(stream, eng, st, iqn, addr_s);
                                    active_rm.lock().retain(|(id, _)| *id != conn_id);
                                })
                            {
                                workers.push(j);
                            } else {
                                active_c.lock().retain(|(id, _)| *id != conn_id);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => break,
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            })?;

        Ok(IscsiTargetServer {
            addr,
            target_iqn,
            stop,
            active_streams,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    pub fn target_iqn(&self) -> &str {
        &self.target_iqn
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Shut down all active client sockets immediately so worker threads exit without waiting
        // for the 500 ms socket read timeout.
        for (_, s) in self.active_streams.lock().drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(t) = self.accept_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for IscsiTargetServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

struct ConnState {
    stat_sn: u32,
    exp_cmd_sn: u32,
    max_recv_seg: usize,
    max_burst_len: usize,
    discovery: bool,
    full_feature: bool,
    target_iqn: String,
    listen_addr: String,
    ttt_gen: AtomicU32,
}

impl ConnState {
    fn next_stat_sn(&mut self) -> u32 {
        let v = self.stat_sn;
        self.stat_sn = self.stat_sn.wrapping_add(1);
        v
    }
    fn max_cmd_sn(&self) -> u32 {
        self.exp_cmd_sn.wrapping_add(CMD_WINDOW)
    }
    fn set_sns(&self, p: &mut Pdu) {
        p.set_u32_at(24, self.stat_sn);
        p.set_u32_at(28, self.exp_cmd_sn);
        p.set_u32_at(32, self.max_cmd_sn());
    }
    fn advance_cmd_sn(&mut self, pdu: &Pdu) {
        let cmd_sn = pdu.u32_at(24);
        if !pdu.immediate() || !self.full_feature {
            let next = cmd_sn.wrapping_add(1);
            // Advance ExpCmdSN monotonically in serial-number arithmetic.
            if !self.full_feature || (next.wrapping_sub(self.exp_cmd_sn) as i32) > 0 {
                self.exp_cmd_sn = next;
            }
        }
    }
}

fn send_nop_in(stream: &mut TcpStream, cs: &mut ConnState, pdu: &Pdu) -> io::Result<()> {
    let mut resp = Pdu::new(OP_NOP_IN);
    resp.set_final(true);
    resp.set_lun(pdu.lun());
    resp.set_itt(pdu.itt());
    resp.set_u32_at(20, 0xFFFF_FFFF);
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    resp.set_u32_at(28, cs.exp_cmd_sn);
    resp.set_u32_at(32, cs.max_cmd_sn());
    resp.data = pdu.data.clone();
    resp.write_to(stream)
}

fn send_tmf_resp(stream: &mut TcpStream, cs: &mut ConnState, pdu: &Pdu, response_code: u8) -> io::Result<()> {
    let mut resp = Pdu::new(OP_TMF_RESP);
    resp.set_final(true);
    resp.bhs[2] = response_code; // 0x00 = Function Complete
    resp.set_itt(pdu.itt());
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    resp.set_u32_at(28, cs.exp_cmd_sn);
    resp.set_u32_at(32, cs.max_cmd_sn());
    resp.write_to(stream)
}

fn serve_connection(
    mut stream: TcpStream,
    engine: Arc<CacheEngine>,
    stop: Arc<AtomicBool>,
    target_iqn: String,
    listen_addr: String,
) {
    engine.iscsi_sessions.fetch_add(1, Ordering::Relaxed);
    let mut cs = ConnState {
        stat_sn: 1,
        exp_cmd_sn: 1,
        max_recv_seg: 262_144,
        max_burst_len: 1_048_576,
        discovery: false,
        full_feature: false,
        target_iqn: if target_iqn.is_empty() { DEFAULT_TARGET_IQN.into() } else { target_iqn },
        listen_addr,
        ttt_gen: AtomicU32::new(1),
    };
    let mut pending: VecDeque<Pdu> = VecDeque::new();
    let mut read_buf: Vec<u8> = Vec::new();
    let mut write_buf: Vec<u8> = Vec::new();

    while !stop.load(Ordering::SeqCst) {
        let wait_start = timing::Stamp::now();
        let (pdu, wait_ns) = if let Some(p) = pending.pop_front() {
            (p, 0)
        } else {
            match Pdu::read_from(&mut stream) {
                Ok(p) => (p, wait_start.elapsed_ns()),
                Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => {
                    continue;
                }
                Err(_) => break,
            }
        };
        cs.advance_cmd_sn(&pdu);

        match pdu.opcode() {
            OP_LOGIN_REQ => {
                if handle_login(&mut stream, &mut cs, &pdu).is_err() {
                    break;
                }
            }
            OP_TEXT_REQ => {
                if handle_text(&mut stream, &mut cs, &pdu).is_err() {
                    break;
                }
            }
            OP_NOP_OUT => {
                if send_nop_in(&mut stream, &mut cs, &pdu).is_err() {
                    break;
                }
            }
            OP_TMF_REQ => {
                if send_tmf_resp(&mut stream, &mut cs, &pdu, 0x00).is_err() {
                    break;
                }
            }
            OP_SCSI_CMD => {
                let cmd_start = timing::Stamp::now();
                let mut fast_read = false;
                let res = handle_scsi(
                    &mut stream,
                    &mut cs,
                    &engine,
                    &pdu,
                    &stop,
                    &mut pending,
                    &mut read_buf,
                    &mut write_buf,
                    wait_ns,
                    &mut fast_read,
                );
                if !fast_read {
                    timing::record_other(wait_ns, cmd_start.elapsed_ns());
                }
                if res.is_err() {
                    break;
                }
            }
            OP_LOGOUT_REQ => {
                let mut resp = Pdu::new(OP_LOGOUT_RESP);
                resp.set_final(true);
                resp.set_itt(pdu.itt());
                let sn = cs.next_stat_sn();
                resp.set_u32_at(24, sn);
                resp.set_u32_at(28, cs.exp_cmd_sn);
                resp.set_u32_at(32, cs.max_cmd_sn());
                let _ = resp.write_to(&mut stream);
                break;
            }
            OP_DATA_OUT => {
                // Orphaned Data-Out (e.g. after an aborted task); ignore rather than dropping the session.
                continue;
            }
            _ => break,
        }
    }
    engine.iscsi_sessions.fetch_sub(1, Ordering::Relaxed);
}

fn handle_login(stream: &mut TcpStream, cs: &mut ConnState, req: &Pdu) -> io::Result<()> {
    let flags = req.flags();
    let transit = (flags & 0x80) != 0;
    let csg = (flags >> 2) & 0x03;
    let nsg = flags & 0x03;
    let kvs = parse_kv(&req.data);

    let mut out_kv: Vec<(&str, String)> = Vec::new();
    let mut offered_first_burst: Option<usize> = None;
    let mut offered_max_burst: Option<usize> = None;
    for (k, v) in &kvs {
        match k.as_str() {
            "SessionType" => {
                cs.discovery = v.eq_ignore_ascii_case("Discovery");
            }
            "AuthMethod" => {
                out_kv.push(("AuthMethod", "None".into()));
            }
            "MaxRecvDataSegmentLength" => {
                if let Ok(n) = v.parse::<usize>() {
                    cs.max_recv_seg = n.clamp(4096, 1024 * 1024);
                }
            }
            "HeaderDigest" => out_kv.push(("HeaderDigest", "None".into())),
            "DataDigest" => out_kv.push(("DataDigest", "None".into())),
            "InitialR2T" => out_kv.push(("InitialR2T", "Yes".into())),
            "ImmediateData" => out_kv.push(("ImmediateData", "Yes".into())),
            "DataPDUInOrder" => out_kv.push(("DataPDUInOrder", "Yes".into())),
            "DataSequenceInOrder" => out_kv.push(("DataSequenceInOrder", "Yes".into())),
            "DefaultTime2Wait" => out_kv.push(("DefaultTime2Wait", "2".into())),
            "DefaultTime2Retain" => out_kv.push(("DefaultTime2Retain", "0".into())),
            "ErrorRecoveryLevel" => out_kv.push(("ErrorRecoveryLevel", "0".into())),
            "MaxConnections" => out_kv.push(("MaxConnections", "1".into())),
            "MaxOutstandingR2T" => out_kv.push(("MaxOutstandingR2T", "1".into())),
            "FirstBurstLength" => {
                offered_first_burst = v.parse::<usize>().ok();
            }
            "MaxBurstLength" => {
                offered_max_burst = v.parse::<usize>().ok();
            }
            _ => {}
        }
    }
    if offered_max_burst.is_some() || offered_first_burst.is_some() {
        let max_b = offered_max_burst.map_or(1_048_576, |n| n.clamp(4096, 1_048_576));
        cs.max_burst_len = max_b;
        if offered_max_burst.is_some() {
            out_kv.push(("MaxBurstLength", max_b.to_string()));
        }
        if let Some(fb) = offered_first_burst {
            let negotiated_fb = fb.clamp(4096, 262_144).min(max_b);
            out_kv.push(("FirstBurstLength", negotiated_fb.to_string()));
        }
    }
    if csg == 1 && transit {
        out_kv.push(("TargetPortalGroupTag", "1".into()));
        if !out_kv.iter().any(|(k, _)| *k == "MaxRecvDataSegmentLength") {
            out_kv.push(("MaxRecvDataSegmentLength", "1048576".into()));
        }
    }

    let mut resp = Pdu::new(OP_LOGIN_RESP);
    resp.set_flags((if transit { 0x80 } else { 0 }) | (csg << 2) | nsg);
    resp.set_isid(&req.isid());
    resp.set_u16_at(14, 1); // TSIH
    resp.set_itt(req.itt());
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    resp.set_u32_at(28, cs.exp_cmd_sn);
    resp.set_u32_at(32, cs.max_cmd_sn());

    let refs: Vec<(&str, &str)> = out_kv.iter().map(|(k, v)| (*k, v.as_str())).collect();
    resp.data = encode_kv(&refs);
    resp.write_to(stream)?;

    if transit && nsg == 3 {
        cs.full_feature = true;
    }
    Ok(())
}

fn handle_text(stream: &mut TcpStream, cs: &mut ConnState, req: &Pdu) -> io::Result<()> {
    let kvs = parse_kv(&req.data);
    let mut data = Vec::new();
    for (k, v) in kvs {
        if k == "SendTargets" && (v == "All" || v == cs.target_iqn) {
            let portal = format!("{},1", cs.listen_addr);
            data.extend_from_slice(&encode_kv(&[
                ("TargetName", &cs.target_iqn),
                ("TargetAddress", &portal),
            ]));
        }
    }
    let mut resp = Pdu::new(OP_TEXT_RESP);
    resp.set_final(true);
    resp.set_itt(req.itt());
    resp.set_u32_at(20, 0xFFFF_FFFF);
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    resp.set_u32_at(28, cs.exp_cmd_sn);
    resp.set_u32_at(32, cs.max_cmd_sn());
    resp.data = data;
    resp.write_to(stream)
}

fn handle_scsi(
    stream: &mut TcpStream,
    cs: &mut ConnState,
    engine: &CacheEngine,
    req: &Pdu,
    stop: &AtomicBool,
    pending: &mut VecDeque<Pdu>,
    read_buf: &mut Vec<u8>,
    write_buf: &mut Vec<u8>,
    wait_ns: u64,
    fast_read: &mut bool,
) -> io::Result<()> {
    let lun = req.lun();
    let itt = req.itt();
    let expected_len = req.u32_at(20) as usize;
    let cdb: [u8; 16] = req.bhs[32..48].try_into().unwrap();
    let sector = engine.sector_size().max(512) as u64;
    let action = scsi::parse_transfer(&cdb, sector);

    // Zero-alloc / single-syscall hot path for standard LUN-0 SCSI READ commands.
    if let ScsiAction::Read { offset, len } = action {
        let lun_num = (lun >> 48) & 0x3FFF;
        if lun_num == 0
            && len > 0
            && offset.checked_add(len as u64).is_some_and(|e| e <= engine.hdd_capacity())
        {
            let max_seg = cs.max_recv_seg.max(4096);
            let send_len = len.min(expected_len);
            let pad_len = (4 - (send_len % 4)) % 4;
            // When the entire response fits in one Data-In PDU (all reads <= 256 KiB), reserve
            // BHS_LEN bytes at the front of `read_buf` so we read directly into the payload slice
            // and transmit [BHS | payload | pad] in ONE zero-copy `write_all` syscall!
            if send_len <= max_seg {
                let total_wire = BHS_LEN + send_len + pad_len;
                let need = BHS_LEN + len.max(send_len + pad_len);
                if read_buf.len() < need {
                    read_buf.resize(need, 0);
                }
                let engine_start = timing::Stamp::now();
                if engine.read(offset, &mut read_buf[BHS_LEN..BHS_LEN + len]).is_ok() {
                    let engine_ns = engine_start.elapsed_ns();
                    let send_start = timing::Stamp::now();
                    let sn = cs.next_stat_sn();
                    let mut p = Pdu::new(OP_DATA_IN);
                    p.set_flags(0x81); // F + S
                    p.set_lun(lun);
                    p.set_itt(itt);
                    p.set_u32_at(20, 0xFFFF_FFFF);
                    p.set_u32_at(24, sn);
                    p.set_u32_at(28, cs.exp_cmd_sn);
                    p.set_u32_at(32, cs.max_cmd_sn());
                    p.set_u32_at(36, 0);
                    p.set_u32_at(40, 0);
                    if expected_len > send_len {
                        p.bhs[1] |= 0x04; // underflow
                        p.set_u32_at(44, (expected_len - send_len) as u32);
                    }
                    p.bhs[4] = 0;
                    p.bhs[5] = ((send_len >> 16) & 0xFF) as u8;
                    p.bhs[6] = ((send_len >> 8) & 0xFF) as u8;
                    p.bhs[7] = (send_len & 0xFF) as u8;
                    read_buf[..BHS_LEN].copy_from_slice(&p.bhs);
                    if pad_len > 0 {
                        read_buf[BHS_LEN + send_len..total_wire].fill(0);
                    }
                    use std::io::Write;
                    stream.write_all(&read_buf[..total_wire])?;
                    *fast_read = true;
                    timing::record_read(len, wait_ns, engine_ns, send_start.elapsed_ns());
                    return Ok(());
                }
            } else {
                if read_buf.len() < len {
                    read_buf.resize(len, 0);
                }
                let engine_start = timing::Stamp::now();
                if engine.read(offset, &mut read_buf[..len]).is_ok() {
                    let engine_ns = engine_start.elapsed_ns();
                    let send_start = timing::Stamp::now();
                    let data = &read_buf[..send_len];
                    let mut off = 0usize;
                    let mut dsn = 0u32;
                    let sn = cs.next_stat_sn();
                    while off < send_len {
                        let chunk = (send_len - off).min(max_seg);
                        let is_last = off + chunk == send_len;
                        let mut p = Pdu::new(OP_DATA_IN);
                        p.set_flags(if is_last { 0x81 } else { 0x00 }); // F + S on final PDU
                        p.set_lun(lun);
                        p.set_itt(itt);
                        p.set_u32_at(20, 0xFFFF_FFFF);
                        p.set_u32_at(24, sn);
                        p.set_u32_at(28, cs.exp_cmd_sn);
                        p.set_u32_at(32, cs.max_cmd_sn());
                        p.set_u32_at(36, dsn);
                        p.set_u32_at(40, off as u32);
                        if is_last && expected_len > send_len {
                            p.bhs[1] |= 0x04; // underflow
                            p.set_u32_at(44, (expected_len - send_len) as u32);
                        }
                        p.write_with_data_to(&data[off..off + chunk], stream)?;
                        off += chunk;
                        dsn += 1;
                    }
                    *fast_read = true;
                    timing::record_read(len, wait_ns, engine_ns, send_start.elapsed_ns());
                    return Ok(());
                }
            }
        }
    }

    write_buf.clear();
    let data_out_len = match action {
        ScsiAction::Write { len, .. } | ScsiAction::Unmap { param_len: len } => Some(len),
        _ => None,
    };
    if let Some(len) = data_out_len {
        if len > 0 {
            if write_buf.capacity() < len {
                write_buf.reserve(len - write_buf.len());
            }
            write_buf.extend_from_slice(&req.data);
            if write_buf.len() < len {
                let mut r2t_sn = 0u32;
                let ttt = cs.ttt_gen.fetch_add(1, Ordering::Relaxed);
                let burst_max = cs.max_burst_len.max(65_536);
                while write_buf.len() < len {
                    let remaining = (len - write_buf.len()).min(burst_max);
                    let mut r2t = Pdu::new(OP_R2T);
                    r2t.set_final(true);
                    r2t.set_lun(lun);
                    r2t.set_itt(itt);
                    r2t.set_u32_at(20, ttt);
                    cs.set_sns(&mut r2t);
                    r2t.set_u32_at(36, r2t_sn);
                    r2t.set_u32_at(40, write_buf.len() as u32);
                    r2t.set_u32_at(44, remaining as u32);
                    r2t.write_to(stream)?;
                    r2t_sn += 1;

                    let mut seq_received = 0usize;
                    while seq_received < remaining {
                        let pdu = loop {
                            if stop.load(Ordering::SeqCst) {
                                return Err(io::ErrorKind::Interrupted.into());
                            }
                            match Pdu::read_from(stream) {
                                Ok(p) => break p,
                                Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock => continue,
                                Err(e) => return Err(e),
                            }
                        };
                        match pdu.opcode() {
                            OP_DATA_OUT => {
                                if pdu.itt() != itt {
                                    continue;
                                }
                                write_buf.extend_from_slice(&pdu.data);
                                seq_received += pdu.data.len();
                                if pdu.final_bit() {
                                    break;
                                }
                            }
                            OP_NOP_OUT => {
                                cs.advance_cmd_sn(&pdu);
                                send_nop_in(stream, cs, &pdu)?;
                            }
                            OP_TMF_REQ => {
                                cs.advance_cmd_sn(&pdu);
                                let func = pdu.flags() & 0x7F;
                                let ref_itt = pdu.u32_at(20);
                                send_tmf_resp(stream, cs, &pdu, 0x00)?;
                                if (func == 1 && ref_itt == itt) || matches!(func, 2 | 5) {
                                    return Ok(());
                                }
                            }
                            OP_SCSI_CMD | OP_TEXT_REQ | OP_LOGOUT_REQ => {
                                // Windows msiscsi.sys may pipeline commands within MaxCmdSN while R2T is active.
                                pending.push_back(pdu);
                            }
                            _ => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("unexpected iSCSI opcode {:#x} during R2T", pdu.opcode()),
                                ));
                            }
                        }
                    }
                }
            }
            write_buf.truncate(len);
        }
    }

    let res = scsi::execute(engine, lun, &cdb, &write_buf);

    if res.status == STATUS_GOOD && !res.data_in.is_empty() && matches!(scsi::parse_transfer(&cdb, sector), ScsiAction::Read { .. }) {
        let send_len = res.data_in.len().min(expected_len);
        let data = &res.data_in[..send_len];
        let max_seg = cs.max_recv_seg.max(4096);
        let mut off = 0usize;
        let mut dsn = 0u32;
        let sn = cs.next_stat_sn();
        while off < send_len {
            let chunk = (send_len - off).min(max_seg);
            let is_last = off + chunk == send_len;
            let mut p = Pdu::new(OP_DATA_IN);
            p.set_flags(if is_last { 0x81 } else { 0x00 }); // F + S on final PDU
            p.set_lun(lun);
            p.set_itt(itt);
            p.set_u32_at(20, 0xFFFF_FFFF);
            p.set_u32_at(24, sn);
            p.set_u32_at(28, cs.exp_cmd_sn);
            p.set_u32_at(32, cs.max_cmd_sn());
            p.set_u32_at(36, dsn);
            p.set_u32_at(40, off as u32);
            if is_last && expected_len > send_len {
                p.bhs[1] |= 0x04; // underflow
                p.set_u32_at(44, (expected_len - send_len) as u32);
            }
            p.write_with_data_to(&data[off..off + chunk], stream)?;
            off += chunk;
            dsn += 1;
        }
        return Ok(());
    }

    // Send ScsiResp (with optional small non-read Data-In payload like INQUIRY/READ CAPACITY, or Sense)
    let mut resp = Pdu::new(OP_SCSI_RESP);
    resp.set_final(true);
    resp.bhs[3] = res.status;
    resp.set_itt(itt);
    let sn = cs.next_stat_sn();
    resp.set_u32_at(24, sn);
    resp.set_u32_at(28, cs.exp_cmd_sn);
    resp.set_u32_at(32, cs.max_cmd_sn());

    if res.status == STATUS_GOOD && !res.data_in.is_empty() {
        // Return small SCSI control responses (INQUIRY, READ CAPACITY, MODE SENSE, REPORT LUNS) via Data-In + status
        let send_len = if expected_len > 0 {
            res.data_in.len().min(expected_len)
        } else {
            res.data_in.len()
        };
        let mut din = Pdu::new(OP_DATA_IN);
        let mut flags = 0x81u8; // F + S
        if expected_len > send_len {
            flags |= 0x04; // underflow
            din.set_u32_at(44, (expected_len - send_len) as u32);
        } else if expected_len > 0 && res.data_in.len() > expected_len {
            flags |= 0x02; // overflow
            din.set_u32_at(44, (res.data_in.len() - expected_len) as u32);
        }
        din.set_flags(flags);
        din.set_lun(lun);
        din.set_itt(itt);
        din.set_u32_at(20, 0xFFFF_FFFF);
        din.set_u32_at(24, sn);
        din.set_u32_at(28, cs.exp_cmd_sn);
        din.set_u32_at(32, cs.max_cmd_sn());
        return din.write_with_data_to(&res.data_in[..send_len], stream);
    }

    if !res.sense.is_empty() {
        let slen = res.sense.len() as u16;
        resp.data.extend_from_slice(&slen.to_be_bytes());
        resp.data.extend_from_slice(&res.sense);
    }
    resp.write_to(stream)
}

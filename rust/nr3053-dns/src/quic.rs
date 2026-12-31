use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{
    ClientConfig as QuicClientCfg, Connection, ConnectionHandle, Endpoint, EndpointConfig, Event,
    StreamId, TransportConfig,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig as TlsClientConfig, RootCertStore};

const QUIC_IDLE_TTL: Duration = Duration::from_secs(15);
const QUIC_TIMEOUT: Duration = Duration::from_millis(1800);
const QUIC_MAX_PER_KEY: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicUpstream {
    pub addr: SocketAddr,
    pub sni: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    is_h3: bool,
    addr: SocketAddr,
    sni: String,
}

struct IdleQuicConn {
    sock: UdpSocket,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
    h3_ctrl_opened: bool,
    last_used: Instant,
}

pub struct QuicPool {
    doq_cfg: QuicClientCfg,
    h3_cfg: QuicClientCfg,
    idle: Mutex<HashMap<PoolKey, Vec<IdleQuicConn>>>,
}

impl Default for QuicPool {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(deprecated)]
fn build_quic_config(alpn: &[u8]) -> QuicClientCfg {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut tls =
        TlsClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let qc = QuicClientConfig::try_from(tls).expect("quic tls config");
    let mut cfg = QuicClientCfg::new(Arc::new(qc));
    let mut transport = TransportConfig::default();
    let _ = transport.max_idle_timeout(Some(Duration::from_secs(15).try_into().unwrap()));
    transport.keep_alive_interval(None);
    cfg.transport_config(Arc::new(transport));
    cfg
}

impl QuicPool {
    pub fn new() -> Self {
        Self {
            doq_cfg: build_quic_config(b"doq"),
            h3_cfg: build_quic_config(b"h3"),
            idle: Mutex::new(HashMap::new()),
        }
    }

    pub fn prune_idle(&self) {
        let now = Instant::now();
        let mut map = self.idle.lock().unwrap();
        for list in map.values_mut() {
            list.retain(|c| now.saturating_duration_since(c.last_used) < QUIC_IDLE_TTL);
        }
        map.retain(|_, v| !v.is_empty());
    }

    fn take_idle(&self, key: &PoolKey) -> Option<IdleQuicConn> {
        let now = Instant::now();
        let mut map = self.idle.lock().unwrap();
        let list = map.get_mut(key)?;
        while let Some(c) = list.pop() {
            if now.saturating_duration_since(c.last_used) < QUIC_IDLE_TTL && !c.conn.is_drained() {
                return Some(c);
            }
        }
        None
    }

    fn put_idle(&self, key: PoolKey, mut conn: IdleQuicConn) {
        if conn.conn.is_drained() {
            return;
        }
        conn.last_used = Instant::now();
        let mut map = self.idle.lock().unwrap();
        let list = map.entry(key).or_default();
        if list.len() < QUIC_MAX_PER_KEY {
            list.push(conn);
        }
    }

    fn connect(&self, up: &QuicUpstream, is_h3: bool) -> Option<IdleQuicConn> {
        let bind_addr: SocketAddr = if up.addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind_addr).ok()?;
        let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));
        let _ = ServerName::try_from(up.sni.clone()).ok()?;

        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let cfg = if is_h3 {
            self.h3_cfg.clone()
        } else {
            self.doq_cfg.clone()
        };
        let (handle, conn) = endpoint
            .connect(Instant::now(), cfg, up.addr, &up.sni)
            .ok()?;
        let mut ic = IdleQuicConn {
            sock,
            endpoint,
            handle,
            conn,
            h3_ctrl_opened: false,
            last_used: Instant::now(),
        };
        let mut tx_buf = Vec::with_capacity(1500);
        pump_transmit(&mut ic, Instant::now(), &mut tx_buf);
        Some(ic)
    }

    pub fn query_doq(&self, up: &QuicUpstream, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 12 || req.len() > 4096 {
            return None;
        }
        let key = PoolKey {
            is_h3: false,
            addr: up.addr,
            sni: up.sni.clone(),
        };
        let reused = self.take_idle(&key);
        let is_reused = reused.is_some();
        let mut ic = reused.or_else(|| self.connect(up, false))?;
        match execute_doq(&mut ic, req) {
            Some(resp) => {
                self.put_idle(key, ic);
                Some(resp)
            }
            None if is_reused => {
                // Retry once on a fresh QUIC connection
                let mut fresh = self.connect(up, false)?;
                let resp = execute_doq(&mut fresh, req)?;
                self.put_idle(key, fresh);
                Some(resp)
            }
            None => None,
        }
    }

    pub fn query_doh3(&self, up: &QuicUpstream, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 12 || req.len() > 4096 {
            return None;
        }
        let key = PoolKey {
            is_h3: true,
            addr: up.addr,
            sni: up.sni.clone(),
        };
        let reused = self.take_idle(&key);
        let is_reused = reused.is_some();
        let mut ic = reused.or_else(|| self.connect(up, true))?;
        match execute_doh3(&mut ic, up, req) {
            Some(resp) => {
                self.put_idle(key, ic);
                Some(resp)
            }
            None if is_reused => {
                let mut fresh = self.connect(up, true)?;
                let resp = execute_doh3(&mut fresh, up, req)?;
                self.put_idle(key, fresh);
                Some(resp)
            }
            None => None,
        }
    }
}

fn pump_transmit(ic: &mut IdleQuicConn, now: Instant, tx_buf: &mut Vec<u8>) {
    loop {
        tx_buf.clear();
        let Some(transmit) = ic.conn.poll_transmit(now, 1, tx_buf) else {
            break;
        };
        let end = transmit.size.min(tx_buf.len());
        let _ = ic.sock.send_to(&tx_buf[..end], transmit.destination);
    }
}

fn drain_endpoint_events(ic: &mut IdleQuicConn) {
    while let Some(ev) = ic.conn.poll_endpoint_events() {
        if let Some(conn_ev) = ic.endpoint.handle_event(ic.handle, ev) {
            ic.conn.handle_event(conn_ev);
        }
    }
}

fn recv_and_process(
    ic: &mut IdleQuicConn,
    deadline: Instant,
    rx_buf: &mut [u8],
    tx_buf: &mut Vec<u8>,
) -> bool {
    let now = Instant::now();
    if now >= deadline {
        return false;
    }
    let rem = deadline.saturating_duration_since(now);
    let wait = match ic.conn.poll_timeout() {
        Some(t) if t <= now => {
            ic.conn.handle_timeout(now);
            drain_endpoint_events(ic);
            pump_transmit(ic, now, tx_buf);
            return true;
        }
        Some(t) => t
            .saturating_duration_since(now)
            .min(rem)
            .min(Duration::from_millis(50)),
        None => rem.min(Duration::from_millis(50)),
    };
    let wait = wait.max(Duration::from_millis(1));
    let _ = ic.sock.set_read_timeout(Some(wait));
    match ic.sock.recv_from(rx_buf) {
        Ok((n, remote)) => {
            let bm = BytesMut::from(&rx_buf[..n]);
            let now2 = Instant::now();
            if let Some(ev) = ic.endpoint.handle(now2, remote, None, None, bm, tx_buf) {
                match ev {
                    quinn_proto::DatagramEvent::ConnectionEvent(_h, ce) => {
                        ic.conn.handle_event(ce);
                    }
                    quinn_proto::DatagramEvent::Response(t) => {
                        let _ = ic
                            .sock
                            .send_to(&tx_buf[..t.size.min(tx_buf.len())], t.destination);
                    }
                    quinn_proto::DatagramEvent::NewConnection(_) => {}
                }
            }
            drain_endpoint_events(ic);
            pump_transmit(ic, now2, tx_buf);
            true
        }
        Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            let now2 = Instant::now();
            if let Some(t) = ic.conn.poll_timeout() {
                if now2 >= t {
                    ic.conn.handle_timeout(now2);
                    drain_endpoint_events(ic);
                    pump_transmit(ic, now2, tx_buf);
                }
            }
            true
        }
        Err(_) => false,
    }
}

fn wait_connected(
    ic: &mut IdleQuicConn,
    deadline: Instant,
    rx_buf: &mut [u8],
    tx_buf: &mut Vec<u8>,
) -> bool {
    loop {
        if ic.conn.is_drained() {
            return false;
        }
        while let Some(ev) = ic.conn.poll() {
            match ev {
                Event::Connected => return true,
                Event::ConnectionLost { .. } => return false,
                _ => {}
            }
        }
        if !recv_and_process(ic, deadline, rx_buf, tx_buf) {
            return false;
        }
    }
}

fn drain_nonblocking(ic: &mut IdleQuicConn, rx_buf: &mut [u8], tx_buf: &mut Vec<u8>) {
    let _ = ic.sock.set_nonblocking(true);
    while let Ok((n, remote)) = ic.sock.recv_from(rx_buf) {
        let bm = BytesMut::from(&rx_buf[..n]);
        let now = Instant::now();
        if let Some(ev) = ic.endpoint.handle(now, remote, None, None, bm, tx_buf) {
            match ev {
                quinn_proto::DatagramEvent::ConnectionEvent(_h, ce) => {
                    ic.conn.handle_event(ce);
                }
                quinn_proto::DatagramEvent::Response(t) => {
                    let _ = ic
                        .sock
                        .send_to(&tx_buf[..t.size.min(tx_buf.len())], t.destination);
                }
                quinn_proto::DatagramEvent::NewConnection(_) => {}
            }
        }
    }
    let _ = ic.sock.set_nonblocking(false);
    let now = Instant::now();
    if let Some(t) = ic.conn.poll_timeout() {
        if now >= t {
            ic.conn.handle_timeout(now);
        }
    }
    drain_endpoint_events(ic);
    pump_transmit(ic, now, tx_buf);
}

fn read_stream_to_fin(
    ic: &mut IdleQuicConn,
    sid: StreamId,
    deadline: Instant,
    rx_buf: &mut [u8],
    tx_buf: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(512);
    let mut fin_seen = false;
    loop {
        while let Some(ev) = ic.conn.poll() {
            if matches!(ev, Event::ConnectionLost { .. }) {
                return None;
            }
        }
        if let Ok(mut s) = ic.conn.recv_stream(sid).read(true) {
            loop {
                match s.next(usize::MAX) {
                    Ok(Some(chunk)) => {
                        out.extend_from_slice(&chunk.bytes);
                        if out.len() > 65536 {
                            return None;
                        }
                    }
                    Ok(None) => {
                        fin_seen = true;
                        break;
                    }
                    Err(quinn_proto::ReadError::Blocked) => break,
                    Err(_) => return None,
                }
            }
            let _ = s.finalize();
        }
        drain_endpoint_events(ic);
        pump_transmit(ic, Instant::now(), tx_buf);
        if fin_seen {
            return Some(out);
        }
        if ic.conn.is_drained() || !recv_and_process(ic, deadline, rx_buf, tx_buf) {
            return None;
        }
    }
}

pub fn encode_doq_message(req: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(2 + req.len());
    framed.extend_from_slice(&(req.len() as u16).to_be_bytes());
    framed.extend_from_slice(req);
    if framed.len() >= 4 {
        // RFC 9250 §4.2.1: message ID MUST be set to 0
        framed[2] = 0;
        framed[3] = 0;
    }
    framed
}

pub fn decode_doq_message(raw: &[u8], req_id: [u8; 2]) -> Option<Vec<u8>> {
    if raw.len() < 14 {
        return None;
    }
    let mlen = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if mlen < 12 || raw.len() < 2 + mlen {
        return None;
    }
    let mut dns = raw[2..2 + mlen].to_vec();
    dns[0] = req_id[0];
    dns[1] = req_id[1];
    Some(dns)
}

fn execute_doq(ic: &mut IdleQuicConn, req: &[u8]) -> Option<Vec<u8>> {
    let deadline = Instant::now() + QUIC_TIMEOUT;
    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = Vec::with_capacity(1500);
    if !ic.h3_ctrl_opened {
        if !wait_connected(ic, deadline, &mut rx_buf, &mut tx_buf) {
            return None;
        }
        ic.h3_ctrl_opened = true; // marks handshake complete
    } else {
        drain_nonblocking(ic, &mut rx_buf, &mut tx_buf);
    }
    let req_id = [req[0], req[1]];
    let sid = ic.conn.streams().open(quinn_proto::Dir::Bi)?;
    let framed = encode_doq_message(req);
    let _ = ic.conn.send_stream(sid).write(&framed).ok()?;
    let _ = ic.conn.send_stream(sid).finish();
    pump_transmit(ic, Instant::now(), &mut tx_buf);
    let raw = read_stream_to_fin(ic, sid, deadline, &mut rx_buf, &mut tx_buf)?;
    decode_doq_message(&raw, req_id)
}

pub fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

pub fn decode_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    if *pos >= buf.len() {
        return None;
    }
    let first = buf[*pos];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if *pos + len > buf.len() {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for b in &buf[*pos + 1..*pos + len] {
        val = (val << 8) | (*b as u64);
    }
    *pos += len;
    Some(val)
}

fn push_qpack_literal_nameref(static_idx: u8, val: &[u8], out: &mut Vec<u8>) {
    // Literal Field Line With Name Reference (RFC 9204 §4.5.4): 01NTxxxx (T=1 static)
    if static_idx < 15 {
        out.push(0x50 | static_idx);
    } else {
        out.push(0x5f);
        out.push(static_idx - 15);
    }
    // Value length without Huffman (H=0, 7-bit prefix)
    if val.len() < 127 {
        out.push(val.len() as u8);
    } else {
        out.push(0x7f);
        let mut rem = val.len() - 127;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(val);
}

pub fn encode_doh3_request(sni: &str, path: &str, dns_req: &[u8]) -> Vec<u8> {
    // QPACK Header Block (RFC 9204 static table, zero dynamic table)
    let mut qpack = Vec::with_capacity(96);
    qpack.push(0x00); // Required Insert Count = 0
    qpack.push(0x00); // S=0, Delta Base = 0
    qpack.push(0xc0 | 20); // :method POST (static 20)
    qpack.push(0xc0 | 23); // :scheme https (static 23)
    push_qpack_literal_nameref(0, sni.as_bytes(), &mut qpack); // :authority (static 0)
    if path == "/" {
        qpack.push(0xc0 | 1); // :path / (static 1)
    } else {
        push_qpack_literal_nameref(1, path.as_bytes(), &mut qpack); // :path (static 1)
    }
    qpack.push(0xc0 | 44); // content-type: application/dns-message (static 44)
    qpack.push(0xc0 | 30); // accept: application/dns-message (static 30)
    let cl = dns_req.len().to_string();
    push_qpack_literal_nameref(4, cl.as_bytes(), &mut qpack); // content-length (static 4)

    let mut out = Vec::with_capacity(qpack.len() + dns_req.len() + 16);
    // HTTP/3 HEADERS frame (type 0x01)
    encode_varint(0x01, &mut out);
    encode_varint(qpack.len() as u64, &mut out);
    out.extend_from_slice(&qpack);
    // HTTP/3 DATA frame (type 0x00)
    encode_varint(0x00, &mut out);
    encode_varint(dns_req.len() as u64, &mut out);
    out.extend_from_slice(dns_req);
    out
}

fn qpack_status_is_200(hdrs: &[u8]) -> bool {
    if hdrs.len() < 3 {
        return false;
    }
    // Skip 2-byte prefix (RIC=0, Delta Base=0)
    let b = hdrs[2];
    if b == (0xc0 | 25) {
        // Static index 25 = ":status 200"
        return true;
    }
    // Fallback check: literal ":status" with ASCII "200"
    hdrs.windows(4)
        .any(|w| w[0] == 0x03 && &w[1..4] == b"200")
        // Huffman "200" (RFC 7541: '2'=00010, '0'=00000, '0'=00000, pad=1 -> 00010000 00000001 = 0x10 0x01)
        || hdrs.windows(3).any(|w| w[0] == 0x82 && w[1] == 0x10 && w[2] == 0x01)
}

pub fn decode_doh3_response(raw: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut status_ok = false;
    let mut dns_body = Vec::new();
    while pos < raw.len() {
        let ftype = decode_varint(raw, &mut pos)?;
        let flen = decode_varint(raw, &mut pos)? as usize;
        if pos + flen > raw.len() {
            return None;
        }
        let payload = &raw[pos..pos + flen];
        pos += flen;
        match ftype {
            0x01 => {
                // HEADERS frame
                if qpack_status_is_200(payload) {
                    status_ok = true;
                } else {
                    return None;
                }
            }
            0x00 => {
                // DATA frame
                dns_body.extend_from_slice(payload);
            }
            _ => {}
        }
    }
    if status_ok && dns_body.len() >= 12 {
        Some(dns_body)
    } else {
        None
    }
}

fn execute_doh3(ic: &mut IdleQuicConn, up: &QuicUpstream, req: &[u8]) -> Option<Vec<u8>> {
    let deadline = Instant::now() + QUIC_TIMEOUT;
    let mut rx_buf = [0u8; 2048];
    let mut tx_buf = Vec::with_capacity(1500);
    if !ic.h3_ctrl_opened {
        if !wait_connected(ic, deadline, &mut rx_buf, &mut tx_buf) {
            return None;
        }
        if let Some(ctrl_sid) = ic.conn.streams().open(quinn_proto::Dir::Uni) {
            // HTTP/3 Control stream (0x00) + empty SETTINGS frame (0x04, len 0x00)
            let _ = ic.conn.send_stream(ctrl_sid).write(&[0x00, 0x04, 0x00]);
        }
        ic.h3_ctrl_opened = true;
    } else {
        drain_nonblocking(ic, &mut rx_buf, &mut tx_buf);
    }
    let sid = ic.conn.streams().open(quinn_proto::Dir::Bi)?;
    let wire = encode_doh3_request(&up.sni, &up.path, req);
    let _ = ic.conn.send_stream(sid).write(&wire).ok()?;
    let _ = ic.conn.send_stream(sid).finish();
    pump_transmit(ic, Instant::now(), &mut tx_buf);
    let raw = read_stream_to_fin(ic, sid, deadline, &mut rx_buf, &mut tx_buf)?;
    decode_doh3_response(&raw)
}

#[allow(dead_code)]
fn _unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query(id: [u8; 2], domain: &str) -> Vec<u8> {
        let mut q = vec![
            id[0], id[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        q
    }

    #[test]
    fn doq_framing_zeroes_and_restores_id() {
        let q = sample_query([0xAB, 0xCD], "example.com");
        let framed = encode_doq_message(&q);
        assert_eq!(u16::from_be_bytes([framed[0], framed[1]]) as usize, q.len());
        assert_eq!(&framed[2..4], &[0x00, 0x00]);
        let decoded = decode_doq_message(&framed, [0xAB, 0xCD]).unwrap();
        assert_eq!(&decoded[0..2], &[0xAB, 0xCD]);
        assert_eq!(&decoded[2..], &q[2..]);
    }

    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 5, 63, 64, 16383, 16384, 1_000_000] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let mut pos = 0;
            assert_eq!(decode_varint(&buf, &mut pos), Some(v));
            assert_eq!(pos, buf.len());
        }
    }

    #[test]
    fn doh3_encode_decode_roundtrip() {
        let q = sample_query([0x12, 0x34], "cloudflare.com");
        let req_wire = encode_doh3_request("cloudflare-dns.com", "/dns-query", &q);
        assert_eq!(req_wire[0], 0x01); // HEADERS frame
        let mut resp_wire = Vec::new();
        let hdrs = [0x00u8, 0x00, 0xc0 | 25]; // :status 200 static index 25
        encode_varint(0x01, &mut resp_wire);
        encode_varint(hdrs.len() as u64, &mut resp_wire);
        resp_wire.extend_from_slice(&hdrs);
        encode_varint(0x00, &mut resp_wire);
        encode_varint(q.len() as u64, &mut resp_wire);
        resp_wire.extend_from_slice(&q);
        assert_eq!(decode_doh3_response(&resp_wire), Some(q));
    }

    #[test]
    fn live_quic_dns_probe() {
        if std::env::var("NR3053_LIVE_QUIC_TEST").as_deref() != Ok("1") {
            return;
        }
        let pool = QuicPool::new();
        let q = sample_query([0x44, 0x55], "example.com");

        let cf = QuicUpstream {
            addr: "1.1.1.1:443".parse().unwrap(),
            sni: "cloudflare-dns.com".to_string(),
            path: "/dns-query".to_string(),
        };
        let r_cf = pool.query_doh3(&cf, &q).expect("DoH3 1.1.1.1 failed");
        assert!(r_cf.len() >= 12 && (r_cf[2] & 0x80) != 0);
        println!("DoH3 1.1.1.1:443 #1 OK ({} bytes)", r_cf.len());

        let q2 = sample_query([0x44, 0x56], "cloudflare.com");
        let r_cf2 = pool
            .query_doh3(&cf, &q2)
            .expect("DoH3 1.1.1.1 pooled reuse failed");
        assert!(r_cf2.len() >= 12 && (r_cf2[2] & 0x80) != 0);
        println!("DoH3 1.1.1.1:443 #2 (reused) OK ({} bytes)", r_cf2.len());

        let gg = QuicUpstream {
            addr: "8.8.8.8:443".parse().unwrap(),
            sni: "dns.google".to_string(),
            path: "/dns-query".to_string(),
        };
        let r_gg = pool.query_doh3(&gg, &q).expect("DoH3 8.8.8.8 failed");
        assert!(r_gg.len() >= 12 && (r_gg[2] & 0x80) != 0);
        println!("DoH3 8.8.8.8:443 OK ({} bytes)", r_gg.len());

        let q9 = QuicUpstream {
            addr: "9.9.9.9:853".parse().unwrap(),
            sni: "dns.quad9.net".to_string(),
            path: String::new(),
        };
        let r_q9 = pool.query_doq(&q9, &q).expect("DoQ 9.9.9.9:853 failed");
        assert!(r_q9.len() >= 12 && r_q9[0..2] == [0x44, 0x55] && (r_q9[2] & 0x80) != 0);
        println!("DoQ 9.9.9.9:853 #1 OK ({} bytes)", r_q9.len());

        let r_q92 = pool
            .query_doq(&q9, &q2)
            .expect("DoQ 9.9.9.9:853 pooled reuse failed");
        assert!(r_q92.len() >= 12 && r_q92[0..2] == [0x44, 0x56] && (r_q92[2] & 0x80) != 0);
        println!("DoQ 9.9.9.9:853 #2 (reused) OK ({} bytes)", r_q92.len());
    }
}

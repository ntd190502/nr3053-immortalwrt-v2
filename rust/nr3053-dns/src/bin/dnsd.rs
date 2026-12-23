use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use nr3053_dns::fdb::{FilterDecision, MmapFilterDb};
use nr3053_dns::tz::{format_hms_at, read_system_tz_offset_secs, unix_now_secs};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const UI_HTML: &str = include_str!("ui.html");

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD_FILTER: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigterm(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

extern "C" fn handle_sighup(_sig: libc::c_int) {
    RELOAD_FILTER.store(true, Ordering::Relaxed);
}

fn install_signals() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_sigterm as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_sigterm as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            handle_sighup as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

#[derive(Clone)]
struct DotUpstream {
    addr: SocketAddr,
    sni: String,
}

#[derive(Clone)]
struct Config {
    listen_dns_v4: String,
    listen_dns_v6: String,
    listen_http: String,
    filter_bin: PathBuf,
    local_dns: SocketAddr,
    dot_upstreams: Vec<DotUpstream>,
    udp_fallbacks: Vec<SocketAddr>,
    cache_capacity: usize,
    cache_min_ttl: u32,
    cache_max_ttl: u32,
    blocked_ttl: u32,
    refuse_any: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_dns_v4: "0.0.0.0:53".to_string(),
            listen_dns_v6: "[::]:53".to_string(),
            listen_http: "0.0.0.0:3000".to_string(),
            filter_bin: PathBuf::from("/etc/nr3053-dns/filter.bin"),
            local_dns: "127.0.0.1:5353".parse().unwrap(),
            dot_upstreams: vec![
                DotUpstream {
                    addr: "1.1.1.1:853".parse().unwrap(),
                    sni: "cloudflare-dns.com".to_string(),
                },
                DotUpstream {
                    addr: "8.8.8.8:853".parse().unwrap(),
                    sni: "dns.google".to_string(),
                },
                DotUpstream {
                    addr: "9.9.9.9:853".parse().unwrap(),
                    sni: "dns.quad9.net".to_string(),
                },
            ],
            udp_fallbacks: vec!["1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()],
            cache_capacity: 4096,
            cache_min_ttl: 60,
            cache_max_ttl: 86400,
            blocked_ttl: 300,
            refuse_any: true,
        }
    }
}

fn load_config(path: &Path) -> Config {
    let mut cfg = Config::default();
    let Ok(txt) = fs::read_to_string(path) else {
        return cfg;
    };
    for raw in txt.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "listen_dns_v4" => cfg.listen_dns_v4 = val.to_string(),
            "listen_dns_v6" => cfg.listen_dns_v6 = val.to_string(),
            "listen_http" => cfg.listen_http = val.to_string(),
            "filter_bin" => cfg.filter_bin = PathBuf::from(val),
            "local_dns" => {
                if let Ok(a) = val.parse() {
                    cfg.local_dns = a;
                }
            }
            "dot_upstreams" => {
                let mut list = Vec::new();
                for item in val.split(',') {
                    if let Some((ip_port, sni)) = item.trim().split_once('@') {
                        if let Ok(addr) = ip_port.trim().parse() {
                            list.push(DotUpstream {
                                addr,
                                sni: sni.trim().to_string(),
                            });
                        }
                    }
                }
                if !list.is_empty() {
                    cfg.dot_upstreams = list;
                }
            }
            "udp_fallbacks" => {
                let list: Vec<SocketAddr> = val
                    .split(',')
                    .filter_map(|s| s.trim().parse().ok())
                    .collect();
                if !list.is_empty() {
                    cfg.udp_fallbacks = list;
                }
            }
            "cache_capacity" => {
                if let Ok(n) = val.parse() {
                    cfg.cache_capacity = n;
                }
            }
            "cache_min_ttl" => {
                if let Ok(n) = val.parse() {
                    cfg.cache_min_ttl = n;
                }
            }
            "cache_max_ttl" => {
                if let Ok(n) = val.parse() {
                    cfg.cache_max_ttl = n;
                }
            }
            "blocked_ttl" => {
                if let Ok(n) = val.parse() {
                    cfg.blocked_ttl = n;
                }
            }
            "refuse_any" => cfg.refuse_any = val != "0",
            _ => {}
        }
    }
    cfg
}

#[derive(Clone)]
struct CacheEntry {
    packet: Vec<u8>,
    inserted_at: Instant,
    ttl_secs: u32,
}

struct DnsCache {
    capacity: usize,
    map: HashMap<(String, u16, u16), CacheEntry>,
    order: VecDeque<(String, u16, u16)>,
}

impl DnsCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(64),
            map: HashMap::with_capacity(capacity.min(4096)),
            order: VecDeque::with_capacity(capacity.min(4096)),
        }
    }

    fn get(
        &mut self,
        key: &(String, u16, u16),
        now: Instant,
        req_id: [u8; 2],
    ) -> Option<(Vec<u8>, bool)> {
        let entry = self.map.get(key)?;
        let elapsed = now.saturating_duration_since(entry.inserted_at).as_secs() as u32;
        let stale = elapsed >= entry.ttl_secs;
        let rem_ttl = if stale {
            30
        } else {
            entry.ttl_secs.saturating_sub(elapsed).max(1)
        };

        // Drop overly stale entries (> 24h)
        if elapsed > 86_400 {
            return None;
        }

        let mut pkt = entry.packet.clone();
        if pkt.len() >= 12 {
            pkt[0] = req_id[0];
            pkt[1] = req_id[1];
            rewrite_answer_ttls(&mut pkt, rem_ttl);
        }
        Some((pkt, stale))
    }

    fn insert(&mut self, key: (String, u16, u16), packet: Vec<u8>, ttl_secs: u32, now: Instant) {
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = CacheEntry {
                packet,
                inserted_at: now,
                ttl_secs,
            };
            return;
        }
        while self.map.len() >= self.capacity {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(
            key,
            CacheEntry {
                packet,
                inserted_at: now,
                ttl_secs,
            },
        );
    }
}

#[derive(Clone)]
struct QueryLogItem {
    ts: u64,
    time: String,
    client: String,
    domain: String,
    qtype: String,
    status: String,
    ms: u64,
}

struct StatsState {
    started_at: Instant,
    tz_offset_secs: AtomicI64,
    total_queries: AtomicU64,
    blocked_queries: AtomicU64,
    cache_hits: AtomicU64,
    last_dot_ms: AtomicU64,
    paused_until_unix: AtomicU64,
    last_upstream: Mutex<String>,
    top_blocked: Mutex<HashMap<String, u64>>,
    recent: Mutex<VecDeque<QueryLogItem>>,
}

impl StatsState {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            tz_offset_secs: AtomicI64::new(read_system_tz_offset_secs()),
            total_queries: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            last_dot_ms: AtomicU64::new(0),
            paused_until_unix: AtomicU64::new(0),
            last_upstream: Mutex::new(String::new()),
            top_blocked: Mutex::new(HashMap::with_capacity(512)),
            recent: Mutex::new(VecDeque::with_capacity(50)),
        }
    }

    fn record(&self, client: &str, domain: &str, qtype: u16, status: &str, ms: u64) {
        let ts = unix_now_secs();
        let now_str = format_hms_at(ts, self.tz_offset_secs.load(Ordering::Relaxed));
        if status == "BLOCKED" {
            let mut top = self.top_blocked.lock().unwrap();
            if top.len() > 2048 && !top.contains_key(domain) {
                top.clear();
            }
            *top.entry(domain.to_string()).or_insert(0) += 1;
        }
        let mut rec = self.recent.lock().unwrap();
        if rec.len() >= 50 {
            rec.pop_back();
        }
        rec.push_front(QueryLogItem {
            ts,
            time: now_str,
            client: client.to_string(),
            domain: domain.to_string(),
            qtype: qtype_name(qtype).to_string(),
            status: status.to_string(),
            ms,
        });
    }
}

type PooledTls = StreamOwned<ClientConnection, TcpStream>;

struct DotPool {
    tls_cfg: Arc<ClientConfig>,
    conns: Mutex<HashMap<SocketAddr, Vec<PooledTls>>>,
}

impl DotPool {
    #[allow(deprecated)]
    fn new() -> Self {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("rustls default versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
        Self {
            tls_cfg: Arc::new(tls_cfg),
            conns: Mutex::new(HashMap::new()),
        }
    }

    fn take(&self, up: &DotUpstream) -> Option<PooledTls> {
        let mut lock = self.conns.lock().unwrap();
        lock.get_mut(&up.addr).and_then(|v| v.pop())
    }

    fn put(&self, addr: SocketAddr, conn: PooledTls) {
        let mut lock = self.conns.lock().unwrap();
        let vec = lock.entry(addr).or_default();
        if vec.len() < 4 {
            vec.push(conn);
        }
    }

    fn query(&self, up: &DotUpstream, dns_req: &[u8]) -> Option<Vec<u8>> {
        let mut frame = Vec::with_capacity(2 + dns_req.len());
        frame.extend_from_slice(&(dns_req.len() as u16).to_be_bytes());
        frame.extend_from_slice(dns_req);

        // Try pooled TLS connection first, then fresh connection once
        for attempt in 0..2 {
            let mut stream = if attempt == 0 {
                match self.take(up) {
                    Some(c) => c,
                    None => self.connect(up)?,
                }
            } else {
                self.connect(up)?
            };

            if stream.write_all(&frame).is_err() || stream.flush().is_err() {
                continue;
            }
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).is_err() {
                continue;
            }
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            if !(12..=4096).contains(&resp_len) {
                continue;
            }
            let mut resp = vec![0u8; resp_len];
            if stream.read_exact(&mut resp).is_err() {
                continue;
            }
            self.put(up.addr, stream);
            return Some(resp);
        }
        None
    }

    fn connect(&self, up: &DotUpstream) -> Option<PooledTls> {
        let tcp = TcpStream::connect_timeout(&up.addr, Duration::from_millis(1200)).ok()?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(1500)));
        let _ = tcp.set_write_timeout(Some(Duration::from_millis(1500)));
        let sni = ServerName::try_from(up.sni.clone()).ok()?;
        let client = ClientConnection::new(Arc::clone(&self.tls_cfg), sni).ok()?;
        Some(StreamOwned::new(client, tcp))
    }
}

struct SharedState {
    cfg: Config,
    db: RwLock<Option<Arc<MmapFilterDb>>>,
    cache: Mutex<DnsCache>,
    stats: StatsState,
    dot: DotPool,
}

const MAX_TCP_CLIENTS: usize = 32;
static ACTIVE_TCP_CLIENTS: AtomicUsize = AtomicUsize::new(0);

struct TcpClientGuard;

impl Drop for TcpClientGuard {
    fn drop(&mut self) {
        ACTIVE_TCP_CLIENTS.fetch_sub(1, Ordering::Relaxed);
    }
}

fn poll_readable(fd: RawFd, timeout_ms: libc::c_int) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout_ms) };
    rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
}

fn qtype_name(qt: u16) -> &'static str {
    match qt {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => "OTHER",
    }
}

struct ParsedQuestion {
    qname_lower: String,
    qtype: u16,
    qclass: u16,
    qend: usize,
}

fn parse_question(pkt: &[u8]) -> Option<ParsedQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut name = String::with_capacity(64);
    let mut hops = 0usize;

    loop {
        if pos >= pkt.len() || hops > 64 {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            return None;
        }
        if len > 63 {
            return None;
        }
        pos += 1;
        let end = pos + len as usize;
        if end > pkt.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for &b in &pkt[pos..end] {
            name.push((b as char).to_ascii_lowercase());
        }
        pos = end;
        hops += 1;
    }

    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    Some(ParsedQuestion {
        qname_lower: name,
        qtype,
        qclass,
        qend: pos + 4,
    })
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut hops = 0usize;
    while pos < pkt.len() && hops < 128 {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 2 <= pkt.len()).then_some(pos + 2);
        }
        pos += 1 + len as usize;
        hops += 1;
    }
    None
}

fn extract_min_ttl(pkt: &[u8], default_min: u32, default_max: u32) -> u32 {
    if pkt.len() < 12 {
        return default_min;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return default_min;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 4 <= pkt.len() => p + 4,
            _ => return default_min,
        };
    }
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > pkt.len() {
            break;
        }
        let ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        min_ttl = min_ttl.min(ttl);
        pos += 10 + rdlen;
    }
    if min_ttl == u32::MAX {
        default_min
    } else {
        min_ttl.clamp(default_min, default_max)
    }
}

fn rewrite_answer_ttls(pkt: &mut [u8], new_ttl: u32) {
    if pkt.len() < 12 {
        return;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 4 <= pkt.len() => p + 4,
            _ => return,
        };
    }
    let ttl_bytes = new_ttl.to_be_bytes();
    for _ in 0..ancount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) => p,
            None => return,
        };
        if pos + 10 > pkt.len() {
            return;
        }
        pkt[pos + 4..pos + 8].copy_from_slice(&ttl_bytes);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10 + rdlen;
    }
}

fn build_error_reply(req: &[u8], rcode: u8) -> Vec<u8> {
    let mut resp = if req.len() >= 12 {
        req[..12].to_vec()
    } else {
        vec![0u8; 12]
    };
    resp[2] = 0x80 | (req.get(2).copied().unwrap_or(0) & 0x01);
    resp[3] = 0x80 | (rcode & 0x0F);
    resp[6..12].fill(0);
    if req.len() > 12 {
        if let Some(q) = parse_question(req) {
            resp.extend_from_slice(&req[12..q.qend]);
        } else {
            resp[4..6].fill(0);
        }
    }
    resp
}

fn build_ip_reply(
    req: &[u8],
    q: &ParsedQuestion,
    ttl: u32,
    v4: Option<[u8; 4]>,
    v6: Option<[u8; 16]>,
) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.qend + 32);
    resp.extend_from_slice(&req[..q.qend]);
    resp[2] = 0x81; // QR=1, RD=req
    resp[3] = 0x80; // RA=1, NOERROR
    resp[4..6].copy_from_slice(&1u16.to_be_bytes());
    resp[6..8].copy_from_slice(&0u16.to_be_bytes());
    resp[8..12].fill(0);

    let rdata: Option<&[u8]> = if q.qtype == 1 {
        v4.as_ref().map(|a| a.as_slice())
    } else if q.qtype == 28 {
        v6.as_ref().map(|a| a.as_slice())
    } else {
        None
    };

    if let Some(ip) = rdata {
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0xC00Cu16.to_be_bytes()); // Name pointer to offset 12
        resp.extend_from_slice(&q.qtype.to_be_bytes());
        resp.extend_from_slice(&q.qclass.to_be_bytes());
        resp.extend_from_slice(&ttl.to_be_bytes());
        resp.extend_from_slice(&(ip.len() as u16).to_be_bytes());
        resp.extend_from_slice(ip);
    }
    resp
}

fn is_local_domain(qname: &str) -> bool {
    if qname.is_empty() || !qname.contains('.') {
        return true;
    }
    qname == "lan"
        || qname.ends_with(".lan")
        || qname == "local"
        || qname.ends_with(".local")
        || qname.ends_with(".168.192.in-addr.arpa")
        || qname.ends_with(".10.in-addr.arpa")
        || qname.ends_with(".127.in-addr.arpa")
        || qname.ends_with(".a.c.a.0.2.6.d.c.c.d.d.f.ip6.arpa")
        || qname.ends_with(".8.e.f.ip6.arpa")
}

fn forward_udp(addr: SocketAddr, req: &[u8], timeout_ms: u64) -> Option<Vec<u8>> {
    let bind_addr: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    sock.send_to(req, addr).ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    (n >= 12).then(|| buf[..n].to_vec())
}

fn resolve_upstream(state: &SharedState, req: &[u8]) -> Option<(Vec<u8>, &'static str)> {
    for up in &state.cfg.dot_upstreams {
        if let Some(resp) = state.dot.query(up, req) {
            *state.stats.last_upstream.lock().unwrap() = format!("DoT {}", up.addr.ip());
            return Some((resp, "DOT"));
        }
    }
    for &udp_addr in &state.cfg.udp_fallbacks {
        if let Some(resp) = forward_udp(udp_addr, req, 1000) {
            *state.stats.last_upstream.lock().unwrap() = format!("UDP {}", udp_addr.ip());
            return Some((resp, "UDP"));
        }
    }
    None
}

fn handle_dns_packet(state: &Arc<SharedState>, req: &[u8], client_ip: &str) -> Vec<u8> {
    let start = Instant::now();
    state.stats.total_queries.fetch_add(1, Ordering::Relaxed);

    let Some(q) = parse_question(req) else {
        return build_error_reply(req, 1); // FORMERR
    };

    if q.qclass == 3
        || q.qname_lower == "version.bind"
        || q.qname_lower == "id.server"
        || q.qname_lower == "hostname.bind"
        || (state.cfg.refuse_any && q.qtype == 255)
    {
        state
            .stats
            .record(client_ip, &q.qname_lower, q.qtype, "REFUSED", 0);
        return build_error_reply(req, 5);
    }

    if q.qname_lower == "localhost" || q.qname_lower == "localhost.lan" {
        state
            .stats
            .record(client_ip, &q.qname_lower, q.qtype, "LOCAL", 0);
        return build_ip_reply(
            req,
            &q,
            60,
            Some([127, 0, 0, 1]),
            Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        );
    }

    if is_local_domain(&q.qname_lower) {
        let resp =
            forward_udp(state.cfg.local_dns, req, 800).unwrap_or_else(|| build_error_reply(req, 2));
        let ms = start.elapsed().as_millis() as u64;
        state
            .stats
            .record(client_ip, &q.qname_lower, q.qtype, "LOCAL", ms);
        return resp;
    }

    let paused = state.stats.paused_until_unix.load(Ordering::Relaxed) > unix_now_secs();
    if !paused {
        let db_opt = state.db.read().unwrap().clone();
        if let Some(db) = db_opt {
            if db.lookup(q.qname_lower.as_bytes()) == FilterDecision::Blocked {
                state.stats.blocked_queries.fetch_add(1, Ordering::Relaxed);
                state
                    .stats
                    .record(client_ip, &q.qname_lower, q.qtype, "BLOCKED", 0);
                return build_ip_reply(
                    req,
                    &q,
                    state.cfg.blocked_ttl,
                    Some([0, 0, 0, 0]),
                    Some([0; 16]),
                );
            }
        }
    }

    let cache_key = (q.qname_lower.clone(), q.qtype, q.qclass);
    let req_id = [req[0], req[1]];
    let cached = {
        let mut cache = state.cache.lock().unwrap();
        cache.get(&cache_key, Instant::now(), req_id)
    };
    if let Some((resp, is_stale)) = cached {
        state.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
        state
            .stats
            .record(client_ip, &q.qname_lower, q.qtype, "CACHE", 0);
        if is_stale {
            let st = Arc::clone(state);
            let req_copy = req.to_vec();
            thread::spawn(move || {
                if let Some((fresh, _)) = resolve_upstream(&st, &req_copy) {
                    let ttl = extract_min_ttl(&fresh, st.cfg.cache_min_ttl, st.cfg.cache_max_ttl);
                    st.cache
                        .lock()
                        .unwrap()
                        .insert(cache_key, fresh, ttl, Instant::now());
                }
            });
        }
        return resp;
    }

    match resolve_upstream(state, req) {
        Some((mut resp, via)) => {
            let ms = start.elapsed().as_millis() as u64;
            if via == "DOT" {
                state.stats.last_dot_ms.store(ms, Ordering::Relaxed);
            }
            if resp.len() >= 12 {
                let rcode = resp[3] & 0x0F;
                if rcode == 0 || rcode == 3 {
                    let ttl =
                        extract_min_ttl(&resp, state.cfg.cache_min_ttl, state.cfg.cache_max_ttl);
                    state.cache.lock().unwrap().insert(
                        cache_key,
                        resp.clone(),
                        ttl,
                        Instant::now(),
                    );
                }
                resp[0] = req_id[0];
                resp[1] = req_id[1];
            }
            state
                .stats
                .record(client_ip, &q.qname_lower, q.qtype, via, ms);
            resp
        }
        None => {
            let ms = start.elapsed().as_millis() as u64;
            state
                .stats
                .record(client_ip, &q.qname_lower, q.qtype, "SERVFAIL", ms);
            build_error_reply(req, 2)
        }
    }
}

fn create_udp_v4_pktinfo(addr_str: &str) -> Result<RawFd, String> {
    let addr: SocketAddr = addr_str.parse().map_err(|e| format!("bad v4 addr: {e}"))?;
    let SocketAddr::V4(v4) = addr else {
        return Err("not ipv4".to_string());
    };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err("socket v4 failed".to_string());
        }
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        let sa = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: v4.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            },
            sin_zero: [0; 8],
        };
        if libc::bind(
            fd,
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) < 0
        {
            libc::close(fd);
            return Err(format!("bind {addr_str} failed"));
        }
        let tv = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        Ok(fd)
    }
}

fn create_udp_v6_pktinfo(addr_str: &str) -> Result<RawFd, String> {
    let addr: SocketAddr = addr_str.parse().map_err(|e| format!("bad v6 addr: {e}"))?;
    let SocketAddr::V6(v6) = addr else {
        return Err("not ipv6".to_string());
    };
    unsafe {
        let fd = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err("socket v6 failed".to_string());
        }
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVPKTINFO,
            &one as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        );
        let sa = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: v6.ip().octets(),
            },
            sin6_scope_id: 0,
        };
        if libc::bind(
            fd,
            &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
            size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        ) < 0
        {
            libc::close(fd);
            return Err(format!("bind {addr_str} failed"));
        }
        let tv = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        Ok(fd)
    }
}

fn serve_udp_v4(fd: RawFd, state: Arc<SharedState>) {
    let mut buf = [0u8; 4096];
    let mut cbuf = [0u8; 128];
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let mut src: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut src as *mut libc::sockaddr_in as *mut libc::c_void;
        msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cbuf.len() as _;

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n <= 0 {
            continue;
        }
        let client_ip = Ipv4Addr::from(u32::from_be(src.sin_addr.s_addr)).to_string();
        let mut reply = handle_dns_packet(&state, &buf[..n as usize], &client_ip);

        let mut iov_out = libc::iovec {
            iov_base: reply.as_mut_ptr() as *mut libc::c_void,
            iov_len: reply.len(),
        };
        let mut out_msg: libc::msghdr = unsafe { std::mem::zeroed() };
        out_msg.msg_name = &mut src as *mut libc::sockaddr_in as *mut libc::c_void;
        out_msg.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        out_msg.msg_iov = &mut iov_out;
        out_msg.msg_iovlen = 1;
        out_msg.msg_control = msg.msg_control;
        out_msg.msg_controllen = msg.msg_controllen;
        unsafe {
            let _ = libc::sendmsg(fd, &out_msg, 0);
        }
    }
}

fn serve_udp_v6(fd: RawFd, state: Arc<SharedState>) {
    let mut buf = [0u8; 4096];
    let mut cbuf = [0u8; 128];
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let mut src: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut src as *mut libc::sockaddr_in6 as *mut libc::c_void;
        msg.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cbuf.len() as _;

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n <= 0 {
            continue;
        }
        let ip6 = Ipv6Addr::from(src.sin6_addr.s6_addr);
        let client_ip = match ip6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => ip6.to_string(),
        };
        let mut reply = handle_dns_packet(&state, &buf[..n as usize], &client_ip);

        let mut iov_out = libc::iovec {
            iov_base: reply.as_mut_ptr() as *mut libc::c_void,
            iov_len: reply.len(),
        };
        let mut out_msg: libc::msghdr = unsafe { std::mem::zeroed() };
        out_msg.msg_name = &mut src as *mut libc::sockaddr_in6 as *mut libc::c_void;
        out_msg.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        out_msg.msg_iov = &mut iov_out;
        out_msg.msg_iovlen = 1;
        out_msg.msg_control = msg.msg_control;
        out_msg.msg_controllen = msg.msg_controllen;
        unsafe {
            let _ = libc::sendmsg(fd, &out_msg, 0);
        }
    }
}

fn serve_tcp_dns(listener: TcpListener, state: Arc<SharedState>) {
    let _ = listener.set_nonblocking(true);
    let lfd = listener.as_raw_fd();
    while !SHUTDOWN.load(Ordering::Relaxed) {
        if !poll_readable(lfd, 1000) {
            continue;
        }
        loop {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    let prev = ACTIVE_TCP_CLIENTS.fetch_add(1, Ordering::Relaxed);
                    if prev >= MAX_TCP_CLIENTS {
                        ACTIVE_TCP_CLIENTS.fetch_sub(1, Ordering::Relaxed);
                        continue;
                    }
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        let _guard = TcpClientGuard;
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        let client_ip = peer.ip().to_string();
                        let mut len_buf = [0u8; 2];
                        while stream.read_exact(&mut len_buf).is_ok() {
                            let qlen = u16::from_be_bytes(len_buf) as usize;
                            if !(12..=4096).contains(&qlen) {
                                break;
                            }
                            let mut qbuf = vec![0u8; qlen];
                            if stream.read_exact(&mut qbuf).is_err() {
                                break;
                            }
                            let reply = handle_dns_packet(&st, &qbuf, &client_ip);
                            let mut out = Vec::with_capacity(2 + reply.len());
                            out.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                            out.extend_from_slice(&reply);
                            if stream.write_all(&out).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                    break;
                }
            }
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn build_stats_json(state: &SharedState) -> String {
    let uptime = state.stats.started_at.elapsed().as_secs();
    let total = state.stats.total_queries.load(Ordering::Relaxed);
    let blocked = state.stats.blocked_queries.load(Ordering::Relaxed);
    let hits = state.stats.cache_hits.load(Ordering::Relaxed);
    let dot_ms = state.stats.last_dot_ms.load(Ordering::Relaxed);
    let paused_until = state.stats.paused_until_unix.load(Ordering::Relaxed);
    let paused_secs = paused_until.saturating_sub(unix_now_secs());
    let last_up = state.stats.last_upstream.lock().unwrap().clone();

    let (compiled_ts, allow_cnt, block_cnt, sha_prefix) = {
        let db_opt = state.db.read().unwrap().clone();
        match db_opt {
            Some(db) => {
                let m = db.meta();
                (m.compiled_ts, m.allow_count, m.block_count, m.sha256_prefix)
            }
            None => (0, 0, 0, String::new()),
        }
    };

    let mut top_vec: Vec<(String, u64)> = {
        let top = state.stats.top_blocked.lock().unwrap();
        top.iter().map(|(k, &v)| (k.clone(), v)).collect()
    };
    top_vec.sort_by_key(|a| std::cmp::Reverse(a.1));
    top_vec.truncate(20);
    let top_json: String = top_vec
        .iter()
        .map(|(d, h)| format!("{{\"domain\":\"{}\",\"hits\":{h}}}", json_escape(d)))
        .collect::<Vec<_>>()
        .join(",");

    let rec_json: String = {
        let rec = state.stats.recent.lock().unwrap();
        rec.iter()
            .map(|r| {
                format!(
                    "{{\"ts\":{},\"time\":\"{}\",\"client\":\"{}\",\"domain\":\"{}\",\"qtype\":\"{}\",\"status\":\"{}\",\"ms\":{}}}",
                    r.ts,
                    json_escape(&r.time),
                    json_escape(&r.client),
                    json_escape(&r.domain),
                    json_escape(&r.qtype),
                    json_escape(&r.status),
                    r.ms
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };

    format!(
        "{{\"uptime_secs\":{uptime},\"total_queries\":{total},\"blocked_queries\":{blocked},\"cache_hits\":{hits},\"last_dot_ms\":{dot_ms},\"paused_secs\":{paused_secs},\"last_upstream\":\"{}\",\"compiled_ts\":{compiled_ts},\"allow_count\":{allow_cnt},\"block_count\":{block_cnt},\"sha256_prefix\":\"{}\",\"top_blocked\":[{top_json}],\"recent\":[{rec_json}]}}",
        json_escape(&last_up),
        json_escape(&sha_prefix)
    )
}

fn is_private_client(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private()
            } else {
                v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || v6.is_unicast_link_local()
            }
        }
    }
}

fn serve_http(listener: TcpListener, state: Arc<SharedState>) {
    let _ = listener.set_nonblocking(true);
    let lfd = listener.as_raw_fd();
    while !SHUTDOWN.load(Ordering::Relaxed) {
        if !poll_readable(lfd, 1000) {
            continue;
        }
        loop {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    if !is_private_client(peer.ip()) {
                        continue;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 2048];
                    let Ok(n) = stream.read(&mut buf) else {
                        continue;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("/");

                    let (status, ctype, body): (&str, &str, Vec<u8>) = match (method, path) {
                        ("GET", "/") | ("GET", "/index.html") => (
                            "200 OK",
                            "text/html; charset=utf-8",
                            UI_HTML.as_bytes().to_vec(),
                        ),
                        ("GET", "/api/stats") => (
                            "200 OK",
                            "application/json",
                            build_stats_json(&state).into_bytes(),
                        ),
                        ("POST", "/api/pause") => {
                            if req
                                .lines()
                                .any(|l| l.eq_ignore_ascii_case("x-nr3053-ui: 1"))
                            {
                                let body_part = req.split("\r\n\r\n").nth(1).unwrap_or("");
                                let secs: u64 = if body_part.contains(":0") { 0 } else { 300 };
                                let until = if secs == 0 { 0 } else { unix_now_secs() + secs };
                                state
                                    .stats
                                    .paused_until_unix
                                    .store(until, Ordering::Relaxed);
                                ("200 OK", "application/json", b"{\"ok\":true}".to_vec())
                            } else {
                                (
                                    "403 Forbidden",
                                    "application/json",
                                    b"{\"ok\":false}".to_vec(),
                                )
                            }
                        }
                        _ => ("404 Not Found", "text/plain", b"Not Found".to_vec()),
                    };

                    let hdr = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&body);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                    break;
                }
            }
        }
    }
}

fn load_db_into(state: &SharedState) {
    state
        .stats
        .tz_offset_secs
        .store(read_system_tz_offset_secs(), Ordering::Relaxed);
    match MmapFilterDb::open(&state.cfg.filter_bin) {
        Ok(db) => {
            let meta = db.meta();
            *state.db.write().unwrap() = Some(Arc::new(db));
            eprintln!(
                "nr3053-dnsd: loaded {} ({} block, {} allow, sha256={}...)",
                state.cfg.filter_bin.display(),
                meta.block_count,
                meta.allow_count,
                meta.sha256_prefix
            );
        }
        Err(e) => {
            eprintln!(
                "nr3053-dnsd: filter.bin {} unavailable ({e}), running pass-through DoT",
                state.cfg.filter_bin.display()
            );
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if matches!(
        args.get(1).map(String::as_str),
        Some("--version" | "-V" | "version")
    ) {
        println!("nr3053-dnsd {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.get(1).map(String::as_str) == Some("verify") {
        let path = args
            .get(2)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/nr3053-dns/filter.bin"));
        match MmapFilterDb::open(&path) {
            Ok(db) => {
                let m = db.meta();
                println!(
                    "OK: {} (allow={}, block={}, bytes={}, sha256={}...)",
                    path.display(),
                    m.allow_count,
                    m.block_count,
                    m.file_bytes,
                    m.sha256_prefix
                );
                return;
            }
            Err(e) => {
                eprintln!("VERIFY FAILED: {}: {e}", path.display());
                std::process::exit(1);
            }
        }
    }

    let mut cfg_path = PathBuf::from("/etc/nr3053-dns/config.conf");
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--config" {
            i += 1;
            if let Some(p) = args.get(i) {
                cfg_path = PathBuf::from(p);
            }
        }
        i += 1;
    }

    install_signals();
    let cfg = load_config(&cfg_path);
    let state = Arc::new(SharedState {
        cache: Mutex::new(DnsCache::new(cfg.cache_capacity)),
        cfg,
        db: RwLock::new(None),
        stats: StatsState::new(),
        dot: DotPool::new(),
    });
    load_db_into(&state);

    let mut handles = Vec::new();

    match create_udp_v4_pktinfo(&state.cfg.listen_dns_v4) {
        Ok(fd) => {
            for idx in 0..4 {
                let wfd = if idx == 0 {
                    fd
                } else {
                    unsafe { libc::dup(fd) }
                };
                if wfd >= 0 {
                    let st = Arc::clone(&state);
                    handles.push(thread::spawn(move || {
                        serve_udp_v4(wfd, st);
                        unsafe {
                            libc::close(wfd);
                        }
                    }));
                }
            }
        }
        Err(e) => {
            eprintln!("nr3053-dnsd: fatal IPv4 UDP bind: {e}");
            std::process::exit(1);
        }
    }

    if let Ok(fd6) = create_udp_v6_pktinfo(&state.cfg.listen_dns_v6) {
        for idx in 0..2 {
            let wfd = if idx == 0 {
                fd6
            } else {
                unsafe { libc::dup(fd6) }
            };
            if wfd >= 0 {
                let st = Arc::clone(&state);
                handles.push(thread::spawn(move || {
                    serve_udp_v6(wfd, st);
                    unsafe {
                        libc::close(wfd);
                    }
                }));
            }
        }
    }

    if let Ok(tcp4) = TcpListener::bind(&state.cfg.listen_dns_v4) {
        let st = Arc::clone(&state);
        handles.push(thread::spawn(move || serve_tcp_dns(tcp4, st)));
    }
    if let Ok(tcp6) = TcpListener::bind(&state.cfg.listen_dns_v6) {
        let st = Arc::clone(&state);
        handles.push(thread::spawn(move || serve_tcp_dns(tcp6, st)));
    }
    if let Ok(http_l) = TcpListener::bind(&state.cfg.listen_http) {
        let st = Arc::clone(&state);
        handles.push(thread::spawn(move || serve_http(http_l, st)));
    }

    while !SHUTDOWN.load(Ordering::Relaxed) {
        if RELOAD_FILTER.swap(false, Ordering::Relaxed) {
            load_db_into(&state);
        }
        thread::sleep(Duration::from_millis(500));
    }

    for h in handles {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_question_parser_and_block_reply() {
        let req = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'a', b'd',
            b's', 2, b'v', b'n', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let q = parse_question(&req).unwrap();
        assert_eq!(q.qname_lower, "ads.vn");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);

        let reply = build_ip_reply(&req, &q, 300, Some([0, 0, 0, 0]), Some([0; 16]));
        assert_eq!(&reply[0..2], &[0x12, 0x34]);
        assert_eq!(reply[6..8], [0x00, 0x01]); // ANCOUNT=1
        assert_eq!(&reply[reply.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn local_domain_router_identifies_lan_and_ptr() {
        assert!(is_local_domain("nr3053"));
        assert!(is_local_domain("nr3053.lan"));
        assert!(is_local_domain("1.88.168.192.in-addr.arpa"));
        assert!(is_local_domain(
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.c.a.0.2.6.d.c.c.d.d.f.ip6.arpa"
        ));
        assert!(!is_local_domain("google.com"));
    }
}

use std::collections::{HashMap, VecDeque};
use std::env;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use nr3053_dns::fdb::{FilterDecision, MmapFilterDb};
use nr3053_dns::quic::{QuicPool, QuicUpstream};
use nr3053_dns::tz::{format_hms_at, read_system_tz_offset_secs, unix_now_secs};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const UI_HTML: &str = include_str!("ui.html");
const TLS_IDLE_TTL: Duration = Duration::from_secs(15);
const TLS_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
const TLS_READ_TIMEOUT: Duration = Duration::from_millis(1200);
const TLS_WRITE_TIMEOUT: Duration = Duration::from_millis(1000);
const CB_FAIL_THRESHOLD: u32 = 2;
const CB_COOLDOWN: Duration = Duration::from_secs(30);
const HIJACK_LOCK_SECS: u64 = 300;
const CANARY_INTERVAL_SECS: u32 = 120;
const MAX_TCP_CLIENTS: usize = 32;
const MAX_STALE_REFRESHES: usize = 8;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD_FILTER: AtomicBool = AtomicBool::new(false);
static ACTIVE_TCP_CLIENTS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_STALE_REFRESHES: AtomicUsize = AtomicUsize::new(0);
static LAST_ALERT_UNIX: AtomicU64 = AtomicU64::new(0);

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

fn init_syslog() {
    static IDENT: &[u8] = b"nr3053-dnsd\0";
    unsafe {
        libc::openlog(
            IDENT.as_ptr() as *const libc::c_char,
            libc::LOG_PID,
            libc::LOG_DAEMON,
        );
    }
}

fn syslog_msg(priority: libc::c_int, msg: &str) {
    if let Ok(cmsg) = CString::new(msg.replace('\0', " ")) {
        let fmt = c"%s";
        unsafe {
            libc::syslog(priority, fmt.as_ptr(), cmsg.as_ptr());
        }
    }
    eprintln!("nr3053-dnsd: {msg}");
}

fn syslog_alert_ratelimited(priority: libc::c_int, msg: &str) {
    let now = unix_now_secs();
    let last = LAST_ALERT_UNIX.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 30
        && LAST_ALERT_UNIX
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        syslog_msg(priority, msg);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DotUpstream {
    addr: SocketAddr,
    sni: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DohUpstream {
    addr: SocketAddr,
    sni: String,
    path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WgUpstream {
    Doh3(QuicUpstream),
    Doq(QuicUpstream),
    Dot(DotUpstream),
    Doh(DohUpstream),
    Udp(SocketAddr),
}

#[derive(Clone)]
struct Config {
    listen_dns_v4: String,
    listen_dns_v6: String,
    listen_http: String,
    filter_bin: PathBuf,
    local_dns: SocketAddr,
    doh3_upstreams: Vec<QuicUpstream>,
    doq_upstreams: Vec<QuicUpstream>,
    dot_upstreams: Vec<DotUpstream>,
    doh_upstreams: Vec<DohUpstream>,
    wg_upstreams: Vec<WgUpstream>,
    udp_fallbacks: Vec<SocketAddr>,
    anti_poison: bool,
    canary_ip: Option<SocketAddr>,
    rebind_allow: Vec<String>,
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
            doh3_upstreams: vec![
                QuicUpstream {
                    addr: "1.1.1.1:443".parse().unwrap(),
                    sni: "cloudflare-dns.com".to_string(),
                    path: "/dns-query".to_string(),
                },
                QuicUpstream {
                    addr: "1.0.0.1:443".parse().unwrap(),
                    sni: "cloudflare-dns.com".to_string(),
                    path: "/dns-query".to_string(),
                },
                QuicUpstream {
                    addr: "8.8.8.8:443".parse().unwrap(),
                    sni: "dns.google".to_string(),
                    path: "/dns-query".to_string(),
                },
                QuicUpstream {
                    addr: "9.9.9.9:443".parse().unwrap(),
                    sni: "dns.quad9.net".to_string(),
                    path: "/dns-query".to_string(),
                },
            ],
            doq_upstreams: vec![
                QuicUpstream {
                    addr: "9.9.9.9:853".parse().unwrap(),
                    sni: "dns.quad9.net".to_string(),
                    path: String::new(),
                },
                QuicUpstream {
                    addr: "149.112.112.112:853".parse().unwrap(),
                    sni: "dns.quad9.net".to_string(),
                    path: String::new(),
                },
            ],
            dot_upstreams: vec![
                DotUpstream {
                    addr: "1.1.1.1:853".parse().unwrap(),
                    sni: "cloudflare-dns.com".to_string(),
                },
                DotUpstream {
                    addr: "1.0.0.1:853".parse().unwrap(),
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
            doh_upstreams: vec![
                DohUpstream {
                    addr: "1.1.1.1:443".parse().unwrap(),
                    sni: "cloudflare-dns.com".to_string(),
                    path: "/dns-query".to_string(),
                },
                DohUpstream {
                    addr: "1.0.0.1:443".parse().unwrap(),
                    sni: "cloudflare-dns.com".to_string(),
                    path: "/dns-query".to_string(),
                },
                DohUpstream {
                    addr: "8.8.8.8:443".parse().unwrap(),
                    sni: "dns.google".to_string(),
                    path: "/dns-query".to_string(),
                },
                DohUpstream {
                    addr: "9.9.9.9:443".parse().unwrap(),
                    sni: "dns.quad9.net".to_string(),
                    path: "/dns-query".to_string(),
                },
            ],
            wg_upstreams: Vec::new(),
            udp_fallbacks: vec![
                "1.1.1.1:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
                "9.9.9.9:53".parse().unwrap(),
            ],
            anti_poison: true,
            canary_ip: Some("198.51.100.1:53".parse().unwrap()),
            rebind_allow: vec!["msftncsi.com".to_string()],
            cache_capacity: 4096,
            cache_min_ttl: 60,
            cache_max_ttl: 86400,
            blocked_ttl: 300,
            refuse_any: true,
        }
    }
}

fn parse_dot_upstream(raw: &str) -> Option<DotUpstream> {
    let (ip_port, sni) = raw.trim().split_once('@')?;
    let addr = ip_port.trim().parse().ok()?;
    let sni = sni.trim();
    if sni.is_empty() {
        return None;
    }
    Some(DotUpstream {
        addr,
        sni: sni.to_string(),
    })
}

fn parse_doh_upstream(raw: &str) -> Option<DohUpstream> {
    let (ip_port, sni_path) = raw.trim().split_once('@')?;
    let addr = ip_port.trim().parse().ok()?;
    let sni_path = sni_path.trim();
    let (sni, path) = match sni_path.split_once('/') {
        Some((s, p)) => (s.trim(), format!("/{}", p.trim())),
        None => (sni_path, "/dns-query".to_string()),
    };
    if sni.is_empty() {
        return None;
    }
    Some(DohUpstream {
        addr,
        sni: sni.to_string(),
        path,
    })
}

fn parse_quic_upstream(raw: &str, default_path: &str) -> Option<QuicUpstream> {
    let (ip_port, sni_path) = raw.trim().split_once('@')?;
    let addr = ip_port.trim().parse().ok()?;
    let sni_path = sni_path.trim();
    let (sni, path) = match sni_path.split_once('/') {
        Some((s, p)) => (s.trim(), format!("/{}", p.trim())),
        None => (sni_path, default_path.to_string()),
    };
    if sni.is_empty() {
        return None;
    }
    Some(QuicUpstream {
        addr,
        sni: sni.to_string(),
        path,
    })
}

fn parse_wg_upstream(raw: &str) -> Option<WgUpstream> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("doh3://") {
        return parse_quic_upstream(rest, "/dns-query").map(WgUpstream::Doh3);
    }
    if let Some(rest) = s.strip_prefix("doq://") {
        return parse_quic_upstream(rest, "").map(WgUpstream::Doq);
    }
    if let Some(rest) = s.strip_prefix("dot://") {
        return parse_dot_upstream(rest).map(WgUpstream::Dot);
    }
    if let Some(rest) = s.strip_prefix("doh://") {
        return parse_doh_upstream(rest).map(WgUpstream::Doh);
    }
    if let Some(rest) = s.strip_prefix("udp://") {
        return rest.trim().parse().ok().map(WgUpstream::Udp);
    }
    if s.contains('@') {
        if s.contains('/') {
            parse_doh_upstream(s).map(WgUpstream::Doh)
        } else {
            parse_dot_upstream(s).map(WgUpstream::Dot)
        }
    } else {
        s.parse().ok().map(WgUpstream::Udp)
    }
}

fn parse_config_str(txt: &str) -> Config {
    let mut cfg = Config::default();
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
            "doh3_upstreams" => {
                if val.is_empty()
                    || val.eq_ignore_ascii_case("off")
                    || val.eq_ignore_ascii_case("none")
                {
                    cfg.doh3_upstreams.clear();
                } else {
                    let list: Vec<QuicUpstream> = val
                        .split(',')
                        .filter_map(|s| parse_quic_upstream(s, "/dns-query"))
                        .collect();
                    if !list.is_empty() {
                        cfg.doh3_upstreams = list;
                    }
                }
            }
            "doq_upstreams" => {
                if val.is_empty()
                    || val.eq_ignore_ascii_case("off")
                    || val.eq_ignore_ascii_case("none")
                {
                    cfg.doq_upstreams.clear();
                } else {
                    let list: Vec<QuicUpstream> = val
                        .split(',')
                        .filter_map(|s| parse_quic_upstream(s, ""))
                        .collect();
                    if !list.is_empty() {
                        cfg.doq_upstreams = list;
                    }
                }
            }
            "dot_upstreams" => {
                let list: Vec<DotUpstream> =
                    val.split(',').filter_map(parse_dot_upstream).collect();
                if !list.is_empty() {
                    cfg.dot_upstreams = list;
                }
            }
            "doh_upstreams" => {
                if val.is_empty()
                    || val.eq_ignore_ascii_case("off")
                    || val.eq_ignore_ascii_case("none")
                {
                    cfg.doh_upstreams.clear();
                } else {
                    let list: Vec<DohUpstream> =
                        val.split(',').filter_map(parse_doh_upstream).collect();
                    if !list.is_empty() {
                        cfg.doh_upstreams = list;
                    }
                }
            }
            "wg_upstreams" => {
                if val.is_empty()
                    || val.eq_ignore_ascii_case("off")
                    || val.eq_ignore_ascii_case("none")
                {
                    cfg.wg_upstreams.clear();
                } else {
                    cfg.wg_upstreams = val.split(',').filter_map(parse_wg_upstream).collect();
                }
            }
            "udp_fallbacks" => {
                if val.is_empty()
                    || val.eq_ignore_ascii_case("off")
                    || val.eq_ignore_ascii_case("none")
                {
                    cfg.udp_fallbacks.clear();
                } else {
                    let list: Vec<SocketAddr> = val
                        .split(',')
                        .filter_map(|s| s.trim().parse().ok())
                        .collect();
                    if !list.is_empty() {
                        cfg.udp_fallbacks = list;
                    }
                }
            }
            "anti_poison" => cfg.anti_poison = val != "0",
            "canary_ip" => {
                if val.is_empty()
                    || val.eq_ignore_ascii_case("off")
                    || val.eq_ignore_ascii_case("none")
                {
                    cfg.canary_ip = None;
                } else if let Ok(addr) = val.parse() {
                    cfg.canary_ip = Some(addr);
                }
            }
            "rebind_allow" => {
                cfg.rebind_allow = val
                    .split(',')
                    .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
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

fn load_config(path: &Path) -> Config {
    match fs::read_to_string(path) {
        Ok(txt) => parse_config_str(&txt),
        Err(_) => Config::default(),
    }
}

fn detect_wan_gateway() -> Option<Ipv4Addr> {
    let txt = fs::read_to_string("/proc/net/route").ok()?;
    for line in txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        if iface == "lo" || iface.starts_with("wg") {
            continue;
        }
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_GATEWAY = 0x2
        if dest == "00000000" && (flags & 0x2) != 0 {
            if let Ok(raw) = u32::from_str_radix(gw_hex, 16) {
                let ip = Ipv4Addr::from(raw.to_le_bytes());
                if !ip.is_unspecified() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

fn is_rebind_allowed(qname_lower: &str, allow_list: &[String]) -> bool {
    allow_list.iter().any(|suffix| {
        qname_lower == suffix
            || qname_lower
                .strip_suffix(suffix.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

fn is_poisoned_ipv4(
    ip: Ipv4Addr,
    wan_gw: Option<Ipv4Addr>,
    allow_private: bool,
    strict_udp: bool,
) -> Option<&'static str> {
    if Some(ip) == wan_gw {
        return Some("wan_gateway");
    }
    if allow_private {
        return None;
    }
    let o = ip.octets();
    if strict_udp && o[0] == 0 {
        return Some("unspecified_sinkhole");
    }
    if ip.is_private() {
        return Some("rfc1918");
    }
    if ip.is_loopback() {
        return Some("loopback");
    }
    if ip.is_link_local() {
        return Some("link_local");
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return Some("cgnat");
    }
    if ip.is_broadcast() || ip.is_multicast() {
        return Some("special_range");
    }
    if (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
    {
        return Some("documentation_range");
    }
    None
}

fn is_poisoned_ipv6(
    ip: Ipv6Addr,
    wan_gw: Option<Ipv4Addr>,
    allow_private: bool,
    strict_udp: bool,
) -> Option<&'static str> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_poisoned_ipv4(v4, wan_gw, allow_private, strict_udp);
    }
    if allow_private {
        return None;
    }
    if strict_udp && ip.is_unspecified() {
        return Some("unspecified_v6");
    }
    if ip.is_loopback() {
        return Some("loopback_v6");
    }
    let seg0 = ip.segments()[0];
    if (seg0 & 0xffc0) == 0xfe80 {
        return Some("link_local_v6");
    }
    if (seg0 & 0xfe00) == 0xfc00 {
        return Some("ula_v6");
    }
    None
}

fn check_response_poison(
    pkt: &[u8],
    qname_lower: &str,
    wan_gw: Option<Ipv4Addr>,
    allow_list: &[String],
    strict_udp: bool,
) -> Option<(String, &'static str)> {
    if pkt.len() < 12 {
        return None;
    }
    let allow_private = is_rebind_allowed(qname_lower, allow_list);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = match skip_dns_name(pkt, pos) {
            Some(p) if p + 4 <= pkt.len() => p + 4,
            _ => return None,
        };
    }
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        let rstart = pos + 10;
        let rend = rstart + rdlen;
        if rend > pkt.len() {
            return None;
        }
        if rclass == 1 && rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                pkt[rstart],
                pkt[rstart + 1],
                pkt[rstart + 2],
                pkt[rstart + 3],
            );
            if let Some(reason) = is_poisoned_ipv4(ip, wan_gw, allow_private, strict_udp) {
                return Some((ip.to_string(), reason));
            }
        } else if rclass == 1 && rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[rstart..rend]);
            let ip6 = Ipv6Addr::from(octets);
            if let Some(reason) = is_poisoned_ipv6(ip6, wan_gw, allow_private, strict_udp) {
                return Some((ip6.to_string(), reason));
            }
        }
        pos = rend;
    }
    None
}

fn is_valid_dns_response(req: &[u8], resp: &[u8], reject_tc: bool) -> bool {
    if req.len() < 2 || resp.len() < 12 {
        return false;
    }
    if resp[0] != req[0] || resp[1] != req[1] {
        return false;
    }
    let qr = (resp[2] & 0x80) != 0;
    let tc = (resp[2] & 0x02) != 0;
    qr && (!reject_tc || !tc)
}

fn probe_udp_hijack_canary(canary: SocketAddr) -> bool {
    let tx_id: [u8; 2] = [0x4E, 0x53];
    let query: [u8; 28] = [
        tx_id[0], tx_id[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 6, b'g',
        b'o', b'o', b'g', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
    ];
    let bind_addr: SocketAddr = if canary.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(600)));
    if sock.send_to(&query, canary).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) => is_valid_dns_response(&query, &buf[..n], false),
        Err(_) => false,
    }
}

struct CircuitEntry {
    fails: u32,
    dead_until: Option<Instant>,
}

struct HealthTracker {
    entries: Mutex<HashMap<String, CircuitEntry>>,
}

impl HealthTracker {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn is_available(&self, key: &str, now: Instant) -> bool {
        let lock = self.entries.lock().unwrap();
        match lock.get(key) {
            None => true,
            Some(e) => match e.dead_until {
                None => true,
                Some(until) => now >= until,
            },
        }
    }

    fn record_success(&self, key: &str) {
        let mut lock = self.entries.lock().unwrap();
        lock.remove(key);
    }

    fn record_failure(&self, key: &str, now: Instant) {
        let mut lock = self.entries.lock().unwrap();
        let entry = lock.entry(key.to_string()).or_insert(CircuitEntry {
            fails: 0,
            dead_until: None,
        });
        entry.fails = entry.fails.saturating_add(1);
        if entry.fails >= CB_FAIL_THRESHOLD {
            entry.dead_until = Some(now + CB_COOLDOWN);
        }
    }
}

#[derive(Clone)]
struct CacheEntry {
    packet: Vec<u8>,
    inserted_at: Instant,
    ttl_secs: u32,
    seq: u64,
}

struct DnsCache {
    capacity: usize,
    next_seq: u64,
    map: HashMap<(String, u16, u16), CacheEntry>,
    order: VecDeque<((String, u16, u16), u64)>,
}

impl DnsCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(64),
            next_seq: 0,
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
        if elapsed > 86_400 {
            return None;
        }
        let stale = elapsed >= entry.ttl_secs;
        let rem_ttl = if stale {
            30
        } else {
            entry.ttl_secs.saturating_sub(elapsed).max(1)
        };
        let mut pkt = entry.packet.clone();
        if pkt.len() >= 12 {
            pkt[0] = req_id[0];
            pkt[1] = req_id[1];
            rewrite_answer_ttls(&mut pkt, rem_ttl);
        }
        Some((pkt, stale))
    }

    fn insert(&mut self, key: (String, u16, u16), packet: Vec<u8>, ttl_secs: u32, now: Instant) {
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = CacheEntry {
                packet,
                inserted_at: now,
                ttl_secs,
                seq,
            };
            self.order.push_back((key, seq));
            if self.order.len() > self.capacity.saturating_mul(2) {
                self.order
                    .retain(|(k, s)| self.map.get(k).is_some_and(|e| e.seq == *s));
            }
            return;
        }
        while self.map.len() >= self.capacity {
            if let Some((old_key, old_seq)) = self.order.pop_front() {
                if self.map.get(&old_key).is_some_and(|e| e.seq == old_seq) {
                    self.map.remove(&old_key);
                }
            } else {
                break;
            }
        }
        self.order.push_back((key.clone(), seq));
        self.map.insert(
            key,
            CacheEntry {
                packet,
                inserted_at: now,
                ttl_secs,
                seq,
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
    doh3_queries: AtomicU64,
    doq_queries: AtomicU64,
    doh_queries: AtomicU64,
    wg_queries: AtomicU64,
    poison_blocked: AtomicU64,
    udp_hijacked_until: AtomicU64,
    canary_hijacked: AtomicBool,
    last_dot_ms: AtomicU64,
    paused_until_unix: AtomicU64,
    wan_gateway: RwLock<Option<Ipv4Addr>>,
    last_upstream: Mutex<String>,
    top_blocked: Mutex<HashMap<String, u64>>,
    recent: Mutex<VecDeque<QueryLogItem>>,
}

impl StatsState {
    fn new(wan_gw: Option<Ipv4Addr>) -> Self {
        Self {
            started_at: Instant::now(),
            tz_offset_secs: AtomicI64::new(read_system_tz_offset_secs()),
            total_queries: AtomicU64::new(0),
            blocked_queries: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            doh3_queries: AtomicU64::new(0),
            doq_queries: AtomicU64::new(0),
            doh_queries: AtomicU64::new(0),
            wg_queries: AtomicU64::new(0),
            poison_blocked: AtomicU64::new(0),
            udp_hijacked_until: AtomicU64::new(0),
            canary_hijacked: AtomicBool::new(false),
            last_dot_ms: AtomicU64::new(0),
            paused_until_unix: AtomicU64::new(0),
            wan_gateway: RwLock::new(wan_gw),
            last_upstream: Mutex::new(String::new()),
            top_blocked: Mutex::new(HashMap::with_capacity(512)),
            recent: Mutex::new(VecDeque::with_capacity(50)),
        }
    }

    fn is_udp_hijacked(&self) -> bool {
        self.canary_hijacked.load(Ordering::Relaxed)
            || self.udp_hijacked_until.load(Ordering::Relaxed) > unix_now_secs()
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

struct IdleConn {
    stream: PooledTls,
    last_used: Instant,
}

struct TlsPool {
    tls_cfg: Arc<ClientConfig>,
    conns: Mutex<HashMap<SocketAddr, Vec<IdleConn>>>,
}

impl TlsPool {
    fn new(tls_cfg: Arc<ClientConfig>) -> Self {
        Self {
            tls_cfg,
            conns: Mutex::new(HashMap::new()),
        }
    }

    fn take(&self, addr: SocketAddr) -> Option<PooledTls> {
        let now = Instant::now();
        let mut lock = self.conns.lock().unwrap();
        let vec = lock.get_mut(&addr)?;
        while let Some(item) = vec.pop() {
            if now.saturating_duration_since(item.last_used) < TLS_IDLE_TTL {
                return Some(item.stream);
            }
            drop(item.stream);
        }
        None
    }

    fn put(&self, addr: SocketAddr, conn: PooledTls) {
        let mut lock = self.conns.lock().unwrap();
        let vec = lock.entry(addr).or_default();
        if vec.len() < 4 {
            vec.push(IdleConn {
                stream: conn,
                last_used: Instant::now(),
            });
        }
    }

    fn prune_idle(&self) {
        let now = Instant::now();
        let mut lock = self.conns.lock().unwrap();
        for vec in lock.values_mut() {
            vec.retain(|c| now.saturating_duration_since(c.last_used) < TLS_IDLE_TTL);
        }
        lock.retain(|_, v| !v.is_empty());
    }

    fn connect(&self, addr: SocketAddr, sni_str: &str) -> Option<PooledTls> {
        let tcp = TcpStream::connect_timeout(&addr, TLS_CONNECT_TIMEOUT).ok()?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(TLS_READ_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(TLS_WRITE_TIMEOUT));
        let sni = ServerName::try_from(sni_str.to_string()).ok()?;
        let client = ClientConnection::new(Arc::clone(&self.tls_cfg), sni).ok()?;
        Some(StreamOwned::new(client, tcp))
    }

    fn query_dot(&self, up: &DotUpstream, dns_req: &[u8]) -> Option<Vec<u8>> {
        let mut frame = Vec::with_capacity(2 + dns_req.len());
        frame.extend_from_slice(&(dns_req.len() as u16).to_be_bytes());
        frame.extend_from_slice(dns_req);

        let pooled = self.take(up.addr);
        let max_attempts = if pooled.is_some() { 2 } else { 1 };
        let mut first_conn = pooled;

        for attempt in 0..max_attempts {
            let mut stream = if attempt == 0 {
                match first_conn.take() {
                    Some(c) => c,
                    None => self.connect(up.addr, &up.sni)?,
                }
            } else {
                self.connect(up.addr, &up.sni)?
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
            if !is_valid_dns_response(dns_req, &resp, false) {
                continue;
            }
            self.put(up.addr, stream);
            return Some(resp);
        }
        None
    }

    fn query_doh(&self, up: &DohUpstream, dns_req: &[u8]) -> Option<Vec<u8>> {
        let header = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            up.path,
            up.sni,
            dns_req.len()
        );

        let pooled = self.take(up.addr);
        let max_attempts = if pooled.is_some() { 2 } else { 1 };
        let mut first_conn = pooled;

        for attempt in 0..max_attempts {
            let mut stream = if attempt == 0 {
                match first_conn.take() {
                    Some(c) => c,
                    None => self.connect(up.addr, &up.sni)?,
                }
            } else {
                self.connect(up.addr, &up.sni)?
            };

            if stream.write_all(header.as_bytes()).is_err()
                || stream.write_all(dns_req).is_err()
                || stream.flush().is_err()
            {
                continue;
            }
            let Some((resp, keep_alive)) = read_http_dns_response(&mut stream) else {
                continue;
            };
            if !is_valid_dns_response(dns_req, &resp, false) {
                continue;
            }
            if keep_alive {
                self.put(up.addr, stream);
            }
            return Some(resp);
        }
        None
    }
}

fn read_http_dns_response<R: Read>(r: &mut R) -> Option<(Vec<u8>, bool)> {
    let mut reader = BufReader::new(r);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).ok()?;
    if n == 0 || !status_line.contains(" 200") {
        return None;
    }

    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut keep_alive = true;
    let mut header_count = 0usize;

    loop {
        header_count += 1;
        if header_count > 64 {
            return None;
        }
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "content-length" => {
                    content_len = val.parse().ok();
                }
                "transfer-encoding" => {
                    if val.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                }
                "connection" if val.eq_ignore_ascii_case("close") => {
                    keep_alive = false;
                }
                _ => {}
            }
        }
    }

    let body = if chunked {
        let mut out = Vec::with_capacity(512);
        loop {
            let mut size_line = String::new();
            let n = reader.read_line(&mut size_line).ok()?;
            if n == 0 {
                return None;
            }
            let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
            let chunk_size = usize::from_str_radix(size_hex, 16).ok()?;
            if chunk_size == 0 {
                // Consume trailing CRLF after final chunk
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer);
                break;
            }
            if out.len().saturating_add(chunk_size) > 4096 {
                return None;
            }
            let start = out.len();
            out.resize(start + chunk_size, 0);
            reader.read_exact(&mut out[start..]).ok()?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).ok()?;
        }
        out
    } else {
        let len = content_len?;
        if !(12..=4096).contains(&len) {
            return None;
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).ok()?;
        buf
    };

    if !(12..=4096).contains(&body.len()) {
        return None;
    }
    Some((body, keep_alive))
}

#[allow(deprecated)]
fn build_tls_config() -> Arc<ClientConfig> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls default versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    Arc::new(cfg)
}

struct SharedState {
    cfg: Config,
    db: RwLock<Option<Arc<MmapFilterDb>>>,
    cache: Mutex<DnsCache>,
    stats: StatsState,
    quic: QuicPool,
    dot: TlsPool,
    doh: TlsPool,
    health: HealthTracker,
}

struct TcpClientGuard;

impl Drop for TcpClientGuard {
    fn drop(&mut self) {
        ACTIVE_TCP_CLIENTS.fetch_sub(1, Ordering::Relaxed);
    }
}

struct StaleRefreshGuard;

impl Drop for StaleRefreshGuard {
    fn drop(&mut self) {
        ACTIVE_STALE_REFRESHES.fetch_sub(1, Ordering::Relaxed);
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
        if (len & 0xC0) == 0xC0 || len > 63 {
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
        resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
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
    if n >= 12 && is_valid_dns_response(req, &buf[..n], true) {
        Some(buf[..n].to_vec())
    } else {
        None
    }
}

fn check_and_record_poison(
    state: &SharedState,
    resp: &[u8],
    qname_lower: &str,
    upstream_label: &str,
    strict_udp: bool,
) -> bool {
    if !state.cfg.anti_poison {
        return false;
    }
    let wan_gw = *state.stats.wan_gateway.read().unwrap();
    if let Some((ip_str, reason)) = check_response_poison(
        resp,
        qname_lower,
        wan_gw,
        &state.cfg.rebind_allow,
        strict_udp,
    ) {
        state.stats.poison_blocked.fetch_add(1, Ordering::Relaxed);
        if strict_udp {
            state
                .stats
                .udp_hijacked_until
                .store(unix_now_secs() + HIJACK_LOCK_SECS, Ordering::Relaxed);
        }
        syslog_alert_ratelimited(
            libc::LOG_WARNING,
            &format!(
                "POISON BLOCKED [{upstream_label}] {qname_lower} -> {ip_str} ({reason}); forcing encrypted bypass"
            ),
        );
        return true;
    }
    false
}

fn try_encrypted_tiers(
    state: &SharedState,
    req: &[u8],
    qname_lower: &str,
    ignore_cb: bool,
) -> (Option<(Vec<u8>, &'static str)>, bool) {
    let mut skipped_by_cb = false;

    // Tier 1A: DoH3 (HTTP/3 over QUIC UDP :443)
    for up in &state.cfg.doh3_upstreams {
        let key = format!("doh3:{}", up.addr);
        if !ignore_cb && !state.health.is_available(&key, Instant::now()) {
            skipped_by_cb = true;
            continue;
        }
        let label = format!("DoH3 {}", up.addr.ip());
        match state.quic.query_doh3(up, req) {
            Some(resp) => {
                if check_and_record_poison(state, &resp, qname_lower, &label, false) {
                    continue;
                }
                state.health.record_success(&key);
                state.stats.doh3_queries.fetch_add(1, Ordering::Relaxed);
                *state.stats.last_upstream.lock().unwrap() = label;
                return (Some((resp, "DOH3")), skipped_by_cb);
            }
            None => state.health.record_failure(&key, Instant::now()),
        }
    }

    // Tier 1B: DoQ (RFC 9250 over QUIC UDP :853)
    for up in &state.cfg.doq_upstreams {
        let key = format!("doq:{}", up.addr);
        if !ignore_cb && !state.health.is_available(&key, Instant::now()) {
            skipped_by_cb = true;
            continue;
        }
        let label = format!("DoQ {}", up.addr.ip());
        match state.quic.query_doq(up, req) {
            Some(resp) => {
                if check_and_record_poison(state, &resp, qname_lower, &label, false) {
                    continue;
                }
                state.health.record_success(&key);
                state.stats.doq_queries.fetch_add(1, Ordering::Relaxed);
                *state.stats.last_upstream.lock().unwrap() = label;
                return (Some((resp, "DOQ")), skipped_by_cb);
            }
            None => state.health.record_failure(&key, Instant::now()),
        }
    }

    // Tier 2: DoT (:853)
    for up in &state.cfg.dot_upstreams {
        let key = format!("dot:{}", up.addr);
        if !ignore_cb && !state.health.is_available(&key, Instant::now()) {
            skipped_by_cb = true;
            continue;
        }
        let label = format!("DoT {}", up.addr.ip());
        match state.dot.query_dot(up, req) {
            Some(resp) => {
                if check_and_record_poison(state, &resp, qname_lower, &label, false) {
                    continue;
                }
                state.health.record_success(&key);
                *state.stats.last_upstream.lock().unwrap() = label;
                return (Some((resp, "DOT")), skipped_by_cb);
            }
            None => state.health.record_failure(&key, Instant::now()),
        }
    }

    // Tier 2: DoH (:443, RFC 8484 over IP-literal TLS)
    for up in &state.cfg.doh_upstreams {
        let key = format!("doh:{}", up.addr);
        if !ignore_cb && !state.health.is_available(&key, Instant::now()) {
            skipped_by_cb = true;
            continue;
        }
        let label = format!("DoH {}", up.addr.ip());
        match state.doh.query_doh(up, req) {
            Some(resp) => {
                if check_and_record_poison(state, &resp, qname_lower, &label, false) {
                    continue;
                }
                state.health.record_success(&key);
                state.stats.doh_queries.fetch_add(1, Ordering::Relaxed);
                *state.stats.last_upstream.lock().unwrap() = label;
                return (Some((resp, "DOH")), skipped_by_cb);
            }
            None => state.health.record_failure(&key, Instant::now()),
        }
    }

    // Tier 3: WireGuard Escape Hatch (wg0)
    for up in &state.cfg.wg_upstreams {
        let (key, addr, res) = match up {
            WgUpstream::Doh3(q) => (
                format!("wg:doh3:{}", q.addr),
                q.addr,
                state.quic.query_doh3(q, req),
            ),
            WgUpstream::Doq(q) => (
                format!("wg:doq:{}", q.addr),
                q.addr,
                state.quic.query_doq(q, req),
            ),
            WgUpstream::Dot(d) => (
                format!("wg:dot:{}", d.addr),
                d.addr,
                state.dot.query_dot(d, req),
            ),
            WgUpstream::Doh(h) => (
                format!("wg:doh:{}", h.addr),
                h.addr,
                state.doh.query_doh(h, req),
            ),
            WgUpstream::Udp(u) => (format!("wg:udp:{u}"), *u, forward_udp(*u, req, 1000)),
        };
        if !ignore_cb && !state.health.is_available(&key, Instant::now()) {
            skipped_by_cb = true;
            continue;
        }
        let label = format!("WG {}", addr.ip());
        match res {
            Some(resp) => {
                if check_and_record_poison(state, &resp, qname_lower, &label, false) {
                    continue;
                }
                state.health.record_success(&key);
                state.stats.wg_queries.fetch_add(1, Ordering::Relaxed);
                *state.stats.last_upstream.lock().unwrap() = label;
                return (Some((resp, "WG")), skipped_by_cb);
            }
            None => state.health.record_failure(&key, Instant::now()),
        }
    }

    (None, skipped_by_cb)
}

fn resolve_upstream(
    state: &SharedState,
    req: &[u8],
    qname_lower: &str,
) -> Option<(Vec<u8>, &'static str)> {
    let (enc_res, skipped_by_cb) = try_encrypted_tiers(state, req, qname_lower, false);
    if enc_res.is_some() {
        return enc_res;
    }

    // Tier 4: WAN UDP fallback (ONLY if hijack canary / poison lock is inactive)
    if !state.stats.is_udp_hijacked() {
        for &udp_addr in &state.cfg.udp_fallbacks {
            let key = format!("udp:{udp_addr}");
            if !state.health.is_available(&key, Instant::now()) {
                continue;
            }
            let label = format!("UDP {}", udp_addr.ip());
            match forward_udp(udp_addr, req, 800) {
                Some(resp) => {
                    if check_and_record_poison(state, &resp, qname_lower, &label, true) {
                        break;
                    }
                    state.health.record_success(&key);
                    *state.stats.last_upstream.lock().unwrap() = label;
                    return Some((resp, "UDP"));
                }
                None => state.health.record_failure(&key, Instant::now()),
            }
        }
    }

    // Forced bypass sweep ONLY when an encrypted upstream was skipped by circuit breaker cooldown
    if skipped_by_cb {
        return try_encrypted_tiers(state, req, qname_lower, true).0;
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
            let prev = ACTIVE_STALE_REFRESHES.fetch_add(1, Ordering::Relaxed);
            if prev < MAX_STALE_REFRESHES {
                let st = Arc::clone(state);
                let req_copy = req.to_vec();
                let qname_copy = q.qname_lower.clone();
                thread::spawn(move || {
                    let _guard = StaleRefreshGuard;
                    if let Some((fresh, _)) = resolve_upstream(&st, &req_copy, &qname_copy) {
                        let ttl =
                            extract_min_ttl(&fresh, st.cfg.cache_min_ttl, st.cfg.cache_max_ttl);
                        st.cache
                            .lock()
                            .unwrap()
                            .insert(cache_key, fresh, ttl, Instant::now());
                    }
                });
            } else {
                ACTIVE_STALE_REFRESHES.fetch_sub(1, Ordering::Relaxed);
            }
        }
        return resp;
    }

    match resolve_upstream(state, req, &q.qname_lower) {
        Some((mut resp, via)) => {
            let ms = start.elapsed().as_millis() as u64;
            if matches!(via, "DOH3" | "DOQ" | "DOT" | "DOH" | "WG") {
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
        if !poll_readable(lfd, 500) {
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

fn sleep_interruptible(secs: u32) -> bool {
    for _ in 0..secs {
        if SHUTDOWN.load(Ordering::Relaxed) {
            return false;
        }
        thread::sleep(Duration::from_secs(1));
    }
    true
}

fn run_canary_loop(state: Arc<SharedState>) {
    let Some(canary) = state.cfg.canary_ip else {
        return;
    };
    if !sleep_interruptible(3) {
        return;
    }
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let hijacked = probe_udp_hijack_canary(canary);
        let prev = state
            .stats
            .canary_hijacked
            .swap(hijacked, Ordering::Relaxed);
        if hijacked {
            state
                .stats
                .udp_hijacked_until
                .store(unix_now_secs() + HIJACK_LOCK_SECS, Ordering::Relaxed);
            if !prev {
                syslog_msg(
                    libc::LOG_WARNING,
                    &format!(
                        "HIJACK CANARY TRIGGERED: {canary} replied to unroutable IP! Locking out WAN UDP :53"
                    ),
                );
            }
        } else if prev {
            syslog_msg(
                libc::LOG_NOTICE,
                "HIJACK CANARY CLEARED: WAN transparent UDP :53 intercept no longer detected",
            );
        }
        if !sleep_interruptible(CANARY_INTERVAL_SECS) {
            return;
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
    let doh3 = state.stats.doh3_queries.load(Ordering::Relaxed);
    let doq = state.stats.doq_queries.load(Ordering::Relaxed);
    let doh = state.stats.doh_queries.load(Ordering::Relaxed);
    let wg = state.stats.wg_queries.load(Ordering::Relaxed);
    let poison = state.stats.poison_blocked.load(Ordering::Relaxed);
    let hijack = state.stats.is_udp_hijacked();
    let wan_gw = state
        .stats
        .wan_gateway
        .read()
        .unwrap()
        .map(|ip| ip.to_string())
        .unwrap_or_default();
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
        "{{\"uptime_secs\":{uptime},\"total_queries\":{total},\"blocked_queries\":{blocked},\"cache_hits\":{hits},\"doh3_queries\":{doh3},\"doq_queries\":{doq},\"doh_queries\":{doh},\"wg_queries\":{wg},\"poison_blocked\":{poison},\"hijack_detected\":{hijack},\"wan_gateway\":\"{}\",\"last_dot_ms\":{dot_ms},\"paused_secs\":{paused_secs},\"last_upstream\":\"{}\",\"compiled_ts\":{compiled_ts},\"allow_count\":{allow_cnt},\"block_count\":{block_cnt},\"sha256_prefix\":\"{}\",\"top_blocked\":[{top_json}],\"recent\":[{rec_json}]}}",
        json_escape(&wan_gw),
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
        if !poll_readable(lfd, 500) {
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
            syslog_msg(
                libc::LOG_INFO,
                &format!(
                    "loaded {} ({} block, {} allow, sha256={}...)",
                    state.cfg.filter_bin.display(),
                    meta.block_count,
                    meta.allow_count,
                    meta.sha256_prefix
                ),
            );
        }
        Err(e) => {
            syslog_msg(
                libc::LOG_WARNING,
                &format!(
                    "filter.bin {} unavailable ({e}), running pass-through",
                    state.cfg.filter_bin.display()
                ),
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
    init_syslog();
    let cfg = load_config(&cfg_path);
    let tls_cfg = build_tls_config();
    let wan_gw = detect_wan_gateway();
    let state = Arc::new(SharedState {
        cache: Mutex::new(DnsCache::new(cfg.cache_capacity)),
        stats: StatsState::new(wan_gw),
        quic: QuicPool::new(),
        dot: TlsPool::new(Arc::clone(&tls_cfg)),
        doh: TlsPool::new(tls_cfg),
        health: HealthTracker::new(),
        cfg,
        db: RwLock::new(None),
    });
    load_db_into(&state);

    match create_udp_v4_pktinfo(&state.cfg.listen_dns_v4) {
        Ok(fd) => {
            for idx in 0..8 {
                let wfd = if idx == 0 {
                    fd
                } else {
                    unsafe { libc::dup(fd) }
                };
                if wfd >= 0 {
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        serve_udp_v4(wfd, st);
                        unsafe {
                            libc::close(wfd);
                        }
                    });
                }
            }
        }
        Err(e) => {
            syslog_msg(libc::LOG_ERR, &format!("fatal IPv4 UDP bind: {e}"));
            std::process::exit(1);
        }
    }

    if let Ok(fd6) = create_udp_v6_pktinfo(&state.cfg.listen_dns_v6) {
        for idx in 0..4 {
            let wfd = if idx == 0 {
                fd6
            } else {
                unsafe { libc::dup(fd6) }
            };
            if wfd >= 0 {
                let st = Arc::clone(&state);
                thread::spawn(move || {
                    serve_udp_v6(wfd, st);
                    unsafe {
                        libc::close(wfd);
                    }
                });
            }
        }
    }

    if let Ok(tcp4) = TcpListener::bind(&state.cfg.listen_dns_v4) {
        let st = Arc::clone(&state);
        thread::spawn(move || serve_tcp_dns(tcp4, st));
    }
    if let Ok(tcp6) = TcpListener::bind(&state.cfg.listen_dns_v6) {
        let st = Arc::clone(&state);
        thread::spawn(move || serve_tcp_dns(tcp6, st));
    }
    if let Ok(http_l) = TcpListener::bind(&state.cfg.listen_http) {
        let st = Arc::clone(&state);
        thread::spawn(move || serve_http(http_l, st));
    }

    {
        let st = Arc::clone(&state);
        thread::spawn(move || run_canary_loop(st));
    }

    let mut last_prune = Instant::now();
    let mut last_gw_refresh = Instant::now();
    while !SHUTDOWN.load(Ordering::Relaxed) {
        if RELOAD_FILTER.swap(false, Ordering::Relaxed) {
            load_db_into(&state);
        }
        let now = Instant::now();
        if now.saturating_duration_since(last_prune) >= Duration::from_secs(5) {
            state.quic.prune_idle();
            state.dot.prune_idle();
            state.doh.prune_idle();
            last_prune = now;
        }
        if now.saturating_duration_since(last_gw_refresh) >= Duration::from_secs(60) {
            let gw = detect_wan_gateway();
            *state.stats.wan_gateway.write().unwrap() = gw;
            last_gw_refresh = now;
        }
        thread::sleep(Duration::from_millis(250));
    }

    // Brief grace window so procd receives clean exit before SIGKILL timeout
    thread::sleep(Duration::from_millis(150));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn make_a_reply(domain: &str, ip: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]); // PTR, A, IN
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip);
        pkt
    }

    fn make_aaaa_reply(domain: &str, ip: [u8; 16]) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x1C, 0x00, 0x01]); // QTYPE=AAAA, QCLASS=IN
        pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01]); // PTR, AAAA, IN
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&ip);
        pkt
    }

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
        assert_eq!(reply[6..8], [0x00, 0x01]);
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

    #[test]
    fn poison_guard_blocks_wan_gw_and_rfc1918_and_allows_msftncsi() {
        let gw = Some(Ipv4Addr::new(192, 168, 1, 1));
        let allow = vec!["msftncsi.com".to_string()];

        let spoof_gw = make_a_reply("google.com", [192, 168, 1, 1]);
        assert_eq!(
            check_response_poison(&spoof_gw, "google.com", gw, &allow, true),
            Some(("192.168.1.1".to_string(), "wan_gateway"))
        );

        let spoof_rfc1918 = make_a_reply("google.com", [10, 0, 0, 1]);
        assert_eq!(
            check_response_poison(&spoof_rfc1918, "google.com", gw, &allow, true),
            Some(("10.0.0.1".to_string(), "rfc1918"))
        );

        let spoof_zero = make_a_reply("google.com", [0, 0, 0, 0]);
        assert!(check_response_poison(&spoof_zero, "google.com", gw, &allow, true).is_some());
        assert!(check_response_poison(&spoof_zero, "google.com", gw, &allow, false).is_none());

        let clean = make_a_reply("google.com", [142, 250, 198, 46]);
        assert!(check_response_poison(&clean, "google.com", gw, &allow, true).is_none());

        let ncsi_v6 = make_aaaa_reply(
            "dns.msftncsi.com",
            "fd3e:4f5a:5b81::1".parse::<Ipv6Addr>().unwrap().octets(),
        );
        assert!(check_response_poison(&ncsi_v6, "dns.msftncsi.com", gw, &allow, true).is_none());

        // Even allow-listed domains must NEVER resolve to WAN gateway
        let ncsi_gw = make_a_reply("dns.msftncsi.com", [192, 168, 1, 1]);
        assert_eq!(
            check_response_poison(&ncsi_gw, "dns.msftncsi.com", gw, &allow, true),
            Some(("192.168.1.1".to_string(), "wan_gateway"))
        );
    }

    #[test]
    fn http_doh_response_parser_content_length_and_chunked() {
        let dns = make_a_reply("cloudflare.com", [104, 16, 132, 229]);

        let mut raw_cl = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            dns.len()
        )
        .into_bytes();
        raw_cl.extend_from_slice(&dns);
        let (parsed, keep_alive) = read_http_dns_response(&mut Cursor::new(raw_cl)).unwrap();
        assert_eq!(parsed, dns);
        assert!(keep_alive);

        let mut raw_chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
            dns.len()
        )
        .into_bytes();
        raw_chunked.extend_from_slice(&dns);
        raw_chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let (parsed2, keep_alive2) = read_http_dns_response(&mut Cursor::new(raw_chunked)).unwrap();
        assert_eq!(parsed2, dns);
        assert!(!keep_alive2);
    }

    #[test]
    fn circuit_breaker_trips_and_recovers() {
        let h = HealthTracker::new();
        let t0 = Instant::now();
        assert!(h.is_available("dot:1.1.1.1:853", t0));
        h.record_failure("dot:1.1.1.1:853", t0);
        assert!(h.is_available("dot:1.1.1.1:853", t0));
        h.record_failure("dot:1.1.1.1:853", t0);
        assert!(!h.is_available("dot:1.1.1.1:853", t0 + Duration::from_secs(5)));
        assert!(h.is_available("dot:1.1.1.1:853", t0 + CB_COOLDOWN + Duration::from_secs(1)));
        h.record_success("dot:1.1.1.1:853");
        assert!(h.is_available("dot:1.1.1.1:853", t0));
    }

    #[test]
    fn config_parser_handles_doh_wg_and_anti_poison() {
        let txt = "\
doh_upstreams=1.1.1.1:443@cloudflare-dns.com/dns-query,8.8.8.8:443@dns.google
wg_upstreams=dot://8.8.4.4:853@dns.google,doh://8.8.4.4:443@dns.google/dns-query,udp://8.8.4.4:53
anti_poison=1
canary_ip=198.51.100.9:53
rebind_allow=msftncsi.com,example.local
";
        let cfg = parse_config_str(txt);
        assert_eq!(cfg.doh_upstreams.len(), 2);
        assert_eq!(cfg.doh_upstreams[1].path, "/dns-query");
        assert_eq!(cfg.wg_upstreams.len(), 3);
        assert!(cfg.anti_poison);
        assert_eq!(cfg.canary_ip, Some("198.51.100.9:53".parse().unwrap()));
        assert_eq!(cfg.rebind_allow, vec!["msftncsi.com", "example.local"]);
    }

    #[test]
    fn dns_cache_refresh_preserves_hot_entry_from_stale_fifo_eviction() {
        let mut cache = DnsCache::new(64);
        let t0 = Instant::now();
        let pkt = make_a_reply("a.com", [1, 1, 1, 1]);
        let hot_key = ("a.com".to_string(), 1u16, 1u16);
        cache.insert(hot_key.clone(), pkt.clone(), 60, t0);
        for i in 1..64 {
            cache.insert((format!("d{i}.com"), 1u16, 1u16), pkt.clone(), 60, t0);
        }
        // Refresh hot entry before inserting the 64th new domain
        cache.insert(
            hot_key.clone(),
            pkt.clone(),
            120,
            t0 + Duration::from_secs(10),
        );
        cache.insert(
            ("new64.com".to_string(), 1u16, 1u16),
            pkt,
            60,
            t0 + Duration::from_secs(10),
        );
        assert!(cache
            .get(&hot_key, t0 + Duration::from_secs(11), [0x12, 0x34])
            .is_some());
        assert!(cache
            .get(
                &("d1.com".to_string(), 1u16, 1u16),
                t0 + Duration::from_secs(11),
                [0x12, 0x34]
            )
            .is_none());
    }
}

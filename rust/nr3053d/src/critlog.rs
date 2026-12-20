use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::syslog;

const CRIT_DIR: &str = "/etc/critical_logs";
const CRIT_FILE: &str = "/etc/critical_logs/critical.log";
const CRIT_BAK: &str = "/etc/critical_logs/critical.log.1";
const MAX_BYTES: u64 = 524_288;

const BUCKET_BURST: u32 = 20;
const REFILL_INTERVAL: Duration = Duration::from_secs(2);
const WATCHDOG_GUARD_FILE: &str = "/etc/critical_logs/.watchdog_rebooted";
const WATCHDOG_WINDOW: Duration = Duration::from_secs(60);
const WATCHDOG_STAGE1_HITS: usize = 3;
const WATCHDOG_STAGE2_COOLDOWN: Duration = Duration::from_secs(90);
const WATCHDOG_MIN_UPTIME_SECS: f64 = 120.0;
const WATCHDOG_HEALTHY_CLEAR_SECS: f64 = 600.0;

struct RateLimiter {
    tokens: u32,
    last_refill: Instant,
    suppressed: u64,
}

impl RateLimiter {
    fn new(now: Instant) -> Self {
        Self {
            tokens: BUCKET_BURST,
            last_refill: now,
            suppressed: 0,
        }
    }

    fn allow(&mut self, now: Instant) -> (bool, u64) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        let added = (elapsed.as_secs() / REFILL_INTERVAL.as_secs()) as u32;
        if added > 0 {
            self.tokens = (self.tokens + added).min(BUCKET_BURST);
            self.last_refill += REFILL_INTERVAL * added;
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            let dropped = self.suppressed;
            self.suppressed = 0;
            (true, dropped)
        } else {
            self.suppressed += 1;
            (false, 0)
        }
    }
}

/// Parse `/dev/kmsg` record `<pri>,<seq>,<ts_usec>,<flags>;<msg>` -> `(pri, ts_usec, msg)`.
pub fn parse_kmsg_record(raw: &str) -> Option<(u8, u64, &str)> {
    if raw.starts_with(' ') {
        return None;
    }
    let (hdr, msg_part) = raw.split_once(';')?;
    let mut fields = hdr.split(',');
    let pri: u8 = fields.next()?.trim().parse().ok()?;
    let _seq: u64 = fields.next()?.trim().parse().ok()?;
    let ts_usec: u64 = fields.next()?.trim().parse().ok()?;
    let msg = msg_part.trim_end_matches(['\r', '\n']);
    Some((pri, ts_usec, msg))
}

pub fn is_critical_message(pri: u8, msg: &str) -> bool {
    if msg.contains("critlogd:") || msg.contains("nr3053d:") || msg.contains("manual-snapshot") {
        return false;
    }
    if (pri & 7) <= 2 {
        return true;
    }
    is_critical_line(msg)
}

pub fn is_critical_line(line: &str) -> bool {
    if line.contains("critlogd:") || line.contains("nr3053d:") || line.contains("manual-snapshot") {
        return false;
    }

    line.contains(".emerg ")
        || line.contains(".alert ")
        || line.contains(".crit ")
        || line.contains("Out of memory")
        || line.contains("oom-killer")
        || line.contains("Kernel panic")
        || line.contains("Oops:")
        || line.contains("BUG:")
        || line.contains("Call trace:")
        || line.contains("UBI error")
        || line.contains("ubi_io_")
        || line.contains("ECC error")
        || line.contains("SQUASHFS error")
        || (line.contains("overlayfs:") && line.contains("error"))
        || (line.contains("thermal") && (line.contains("critical") || line.contains("hot")))
        || line.contains("in a crash loop")
        || line.contains("NETDEV WATCHDOG")
        || (line.contains("watchdog") && (line.contains("reset") || line.contains("timeout")))
}

fn rotate_if_needed() {
    if let Ok(meta) = fs::metadata(CRIT_FILE) {
        if meta.len() >= MAX_BYTES {
            let _ = fs::rename(CRIT_FILE, CRIT_BAK);
        }
    }
}

pub fn is_eth_watchdog_line(line: &str) -> bool {
    line.contains("NETDEV WATCHDOG") && (line.contains("eth0") || line.contains("mtk_soc_eth"))
}

#[derive(Debug, PartialEq, Eq)]
enum WatchdogAction {
    None,
    Stage1LinkReset,
    Stage2Reboot,
}

struct WatchdogTracker {
    hits: Vec<Instant>,
    stage1_at: Option<Instant>,
}

impl WatchdogTracker {
    fn new() -> Self {
        Self {
            hits: Vec::new(),
            stage1_at: None,
        }
    }

    fn record(&mut self, now: Instant) -> WatchdogAction {
        self.hits
            .retain(|t| now.saturating_duration_since(*t) <= WATCHDOG_WINDOW);
        self.hits.push(now);
        if self.hits.len() < WATCHDOG_STAGE1_HITS {
            return WatchdogAction::None;
        }
        self.hits.clear();

        if self
            .stage1_at
            .is_some_and(|s1| now.saturating_duration_since(s1) <= WATCHDOG_STAGE2_COOLDOWN)
        {
            self.stage1_at = None;
            return WatchdogAction::Stage2Reboot;
        }
        self.stage1_at = Some(now);
        WatchdogAction::Stage1LinkReset
    }
}

fn read_uptime_secs() -> f64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .unwrap_or(0.0)
}

pub fn clear_watchdog_guard_if_healthy() {
    if Path::new(WATCHDOG_GUARD_FILE).exists() && read_uptime_secs() >= WATCHDOG_HEALTHY_CLEAR_SECS
    {
        let _ = fs::remove_file(WATCHDOG_GUARD_FILE);
    }
}

fn append_crit_note(msg: &str) {
    let _ = fs::create_dir_all(CRIT_DIR);
    rotate_if_needed();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(CRIT_FILE) {
        let _ = writeln!(f, "nr3053d: {msg}");
    }
    syslog::log(syslog::LOG_KERN, syslog::LOG_CRIT, msg);
}

fn execute_watchdog_action(action: WatchdogAction) {
    match action {
        WatchdogAction::None => {}
        WatchdogAction::Stage1LinkReset => {
            append_crit_note("ETH0 WATCHDOG (stage 1): resetting eth0 & reloading network");
            let _ = Command::new("ip")
                .args(["link", "set", "eth0", "down"])
                .status();
            thread::sleep(Duration::from_secs(1));
            let _ = Command::new("ip")
                .args(["link", "set", "eth0", "up"])
                .status();
            thread::sleep(Duration::from_secs(1));
            let _ = Command::new("/etc/init.d/network").arg("reload").status();
        }
        WatchdogAction::Stage2Reboot => {
            if read_uptime_secs() < WATCHDOG_MIN_UPTIME_SECS {
                append_crit_note("ETH0 WATCHDOG (stage 2 skipped): uptime < 120s guard");
                return;
            }
            if Path::new(WATCHDOG_GUARD_FILE).exists() {
                append_crit_note("ETH0 WATCHDOG (stage 2 halted): reboot guard active");
                return;
            }
            let _ = fs::create_dir_all(CRIT_DIR);
            let _ = fs::write(WATCHDOG_GUARD_FILE, "1\n");
            append_crit_note("ETH0 WATCHDOG (stage 2): link reset failed -> rebooting");
            unsafe {
                libc::sync();
            }
            let _ = Command::new("reboot").status();
        }
    }
}

/// Read last `max_lines` kernel messages directly from `/dev/kmsg` without spawning `dmesg`.
pub fn read_kmsg_tail(max_lines: usize) -> String {
    let fd = unsafe {
        libc::open(
            b"/dev/kmsg\0".as_ptr() as *const libc::c_char,
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return String::new();
    }

    let mut lines = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EPIPE {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        let s = String::from_utf8_lossy(&buf[..n as usize]);
        if let Some((_, ts_usec, msg)) = parse_kmsg_record(&s) {
            let secs = ts_usec / 1_000_000;
            let rem = ts_usec % 1_000_000;
            lines.push(format!("[{secs}.{rem:06}] {msg}"));
        }
    }
    unsafe {
        libc::close(fd);
    }

    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

pub fn run_critlog(shutdown: &AtomicBool) {
    let _ = fs::create_dir_all(CRIT_DIR);
    let mut last_body = String::new();
    let mut limiter = RateLimiter::new(Instant::now());
    let mut wd = WatchdogTracker::new();

    while !shutdown.load(Ordering::Relaxed) {
        let fd = unsafe {
            libc::open(
                b"/dev/kmsg\0".as_ptr() as *const libc::c_char,
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            thread::sleep(Duration::from_secs(2));
            continue;
        }

        unsafe {
            libc::lseek(fd, 0, libc::SEEK_END);
        }

        let mut buf = [0u8; 4096];
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };

        while !shutdown.load(Ordering::Relaxed) {
            let prc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, 1000) };
            if prc <= 0 {
                continue;
            }

            loop {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if err == libc::EPIPE {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }

                let raw = String::from_utf8_lossy(&buf[..n as usize]);
                let Some((pri, ts_usec, msg)) = parse_kmsg_record(&raw) else {
                    continue;
                };
                if !is_critical_message(pri, msg) {
                    continue;
                }

                let now = Instant::now();
                let wd_action = if is_eth_watchdog_line(msg) {
                    wd.record(now)
                } else {
                    WatchdogAction::None
                };

                if msg != last_body {
                    let (allowed, suppressed) = limiter.allow(now);
                    if allowed {
                        last_body.clear();
                        last_body.push_str(msg);

                        rotate_if_needed();
                        if let Ok(mut f) =
                            OpenOptions::new().create(true).append(true).open(CRIT_FILE)
                        {
                            if suppressed > 0 {
                                let _ = writeln!(
                                    f,
                                    "nr3053d: suppressed {suppressed} critical log lines (rate-limit)"
                                );
                            }
                            let secs = ts_usec / 1_000_000;
                            let rem = ts_usec % 1_000_000;
                            let _ = writeln!(f, "[{secs}.{rem:06}] <{pri}> {msg}");
                        }
                    }
                }
                execute_watchdog_action(wd_action);
            }
        }

        unsafe {
            libc::close(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kmsg_parser_extracts_priority_timestamp_and_message() {
        let raw =
            "2,105,8228317291,-;mtk_soc_eth eth0: NETDEV WATCHDOG: transmit queue 3 timed out\n";
        let (pri, ts, msg) = parse_kmsg_record(raw).unwrap();
        assert_eq!(pri, 2);
        assert_eq!(ts, 8228317291);
        assert!(is_critical_message(pri, msg));
        assert!(is_eth_watchdog_line(msg));
        assert_eq!(parse_kmsg_record(" SUBSYSTEM=net\n"), None);
    }

    #[test]
    fn critical_matcher_filters_expected_events() {
        assert!(is_critical_message(2, "any crit message"));
        assert!(is_critical_message(3, "UBI error: bad PEB"));
        assert!(!is_critical_message(6, "hostapd: STA connected"));
        assert!(!is_critical_message(2, "nr3053d: UBI error test"));
    }

    #[test]
    fn rate_limiter_throttles_burst_and_reports_suppressed() {
        let start = Instant::now();
        let mut lim = RateLimiter::new(start);
        for _ in 0..BUCKET_BURST {
            assert_eq!(lim.allow(start), (true, 0));
        }
        assert_eq!(lim.allow(start), (false, 0));
        assert_eq!(lim.allow(start), (false, 0));
        let later = start + REFILL_INTERVAL;
        assert_eq!(lim.allow(later), (true, 2));
    }

    #[test]
    fn watchdog_tracker_escalates_stage1_to_stage2() {
        let t0 = Instant::now();
        let mut wd = WatchdogTracker::new();
        assert_eq!(wd.record(t0), WatchdogAction::None);
        assert_eq!(wd.record(t0 + Duration::from_secs(5)), WatchdogAction::None);
        assert_eq!(
            wd.record(t0 + Duration::from_secs(10)),
            WatchdogAction::Stage1LinkReset
        );
        assert_eq!(
            wd.record(t0 + Duration::from_secs(20)),
            WatchdogAction::None
        );
        assert_eq!(
            wd.record(t0 + Duration::from_secs(25)),
            WatchdogAction::None
        );
        assert_eq!(
            wd.record(t0 + Duration::from_secs(30)),
            WatchdogAction::Stage2Reboot
        );
    }
}

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const CRIT_DIR: &str = "/etc/critical_logs";
const CRIT_FILE: &str = "/etc/critical_logs/critical.log";
const CRIT_BAK: &str = "/etc/critical_logs/critical.log.1";
const MAX_BYTES: u64 = 524_288;

const BUCKET_BURST: u32 = 20;
const REFILL_INTERVAL: Duration = Duration::from_secs(2);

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

/// Strip leading OpenWrt logread timestamp (e.g. "Wed Dec 16 00:10:01 2026 ")
/// so repeated errors occurring on different seconds deduplicate cleanly.
pub fn strip_syslog_timestamp(line: &str) -> &str {
    let mut rest = line;
    // Standard logread format: 5 whitespace-separated fields: Www Mmm DD HH:MM:SS YYYY
    let bytes = line.as_bytes();
    if bytes.len() > 25
        && bytes[3] == b' '
        && bytes[7] == b' '
        && bytes[10] == b' '
        && bytes[19] == b' '
    {
        if let Some(after) = line.get(25..) {
            rest = after.trim_start();
        }
    }
    rest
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
        || (line.contains("watchdog") && (line.contains("reset") || line.contains("timeout")))
}

fn rotate_if_needed() {
    if let Ok(meta) = fs::metadata(CRIT_FILE) {
        if meta.len() >= MAX_BYTES {
            let _ = fs::rename(CRIT_FILE, CRIT_BAK);
        }
    }
}

pub fn run_critlog(shutdown: &AtomicBool) {
    let _ = fs::create_dir_all(CRIT_DIR);
    let mut last_body = String::new();
    let mut limiter = RateLimiter::new(Instant::now());

    while !shutdown.load(Ordering::Relaxed) {
        let mut child = match Command::new("logread")
            .arg("-f")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                thread::sleep(Duration::from_secs(2));
                continue;
            }
        };

        if let Some(stdout) = child.stdout.take() {
            let reader = BufReader::new(stdout);
            for line_res in reader.lines() {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(line) = line_res else {
                    break;
                };
                if !is_critical_line(&line) {
                    continue;
                }
                let body = strip_syslog_timestamp(&line);
                if body == last_body {
                    continue;
                }
                let (allowed, suppressed) = limiter.allow(Instant::now());
                if !allowed {
                    continue;
                }
                last_body.clear();
                last_body.push_str(body);

                rotate_if_needed();
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(CRIT_FILE) {
                    if suppressed > 0 {
                        let _ = writeln!(
                            f,
                            "nr3053d: suppressed {suppressed} critical log lines (rate-limit)"
                        );
                    }
                    let _ = writeln!(f, "{line}");
                }
            }
        }

        let _ = child.kill();
        let _ = child.wait();

        if !shutdown.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_timestamp_deduplicates_across_seconds() {
        let a = "Wed Dec 16 00:10:01 2026 kern.crit kernel: UBI error: read failed";
        let b = "Wed Dec 16 00:10:02 2026 kern.crit kernel: UBI error: read failed";
        assert_eq!(strip_syslog_timestamp(a), strip_syslog_timestamp(b));
        assert_eq!(
            strip_syslog_timestamp(a),
            "kern.crit kernel: UBI error: read failed"
        );
    }

    #[test]
    fn critical_matcher_filters_expected_events() {
        assert!(is_critical_line(
            "Wed Dec 16 00:10:01 2026 kern.crit kernel: OOM"
        ));
        assert!(is_critical_line(
            "Wed Dec 16 00:10:01 2026 kern.err kernel: UBI error: bad PEB"
        ));
        assert!(!is_critical_line(
            "Wed Dec 16 00:10:01 2026 daemon.info hostapd: STA connected"
        ));
        assert!(!is_critical_line(
            "Wed Dec 16 00:10:01 2026 user.info nr3053d: UBI error test"
        ));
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
}

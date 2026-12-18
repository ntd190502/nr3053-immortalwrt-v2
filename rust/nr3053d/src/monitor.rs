use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::{critlog, gpio, tune};

const ENV_PATH: &str = "/etc/temp_alert.env";
const HEALTH_JSON_PATH: &str = "/tmp/nr3053_health.json";
const HEALTH_JSON_TMP: &str = "/tmp/.nr3053_health.json.tmp";
const INTERVAL_SECS: u64 = 29;

#[derive(Clone, Debug, PartialEq)]
pub struct AlertConfig {
    pub bot_token: String,
    pub chat_id: String,
    pub temp_limit: i32,
    pub cpu_limit: f64,
    pub cooldown_secs: u64,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            bot_token: String::new(),
            chat_id: String::new(),
            temp_limit: 60,
            cpu_limit: 50.0,
            cooldown_secs: 600,
        }
    }
}

pub fn parse_env_config(content: &str) -> AlertConfig {
    let mut cfg = AlertConfig::default();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        match key {
            "BOT_TOKEN" => cfg.bot_token = val,
            "CHAT_ID" => cfg.chat_id = val,
            "TEMP_LIMIT" => {
                if let Ok(n) = val.parse::<i32>() {
                    cfg.temp_limit = n;
                }
            }
            "CPU_LIMIT" => {
                if let Ok(n) = val.parse::<f64>() {
                    cfg.cpu_limit = n;
                }
            }
            "COOLDOWN_SECONDS" => {
                if let Ok(n) = val.parse::<u64>() {
                    cfg.cooldown_secs = n;
                }
            }
            _ => {}
        }
    }
    cfg
}

fn load_env_config() -> AlertConfig {
    fs::read_to_string(ENV_PATH)
        .map(|s| parse_env_config(&s))
        .unwrap_or_default()
}

#[derive(Clone, Copy)]
pub struct CpuSample {
    pub total: u64,
    pub idle: u64,
}

pub fn parse_proc_stat_cpu(content: &str) -> Option<CpuSample> {
    let first = content.lines().next()?;
    let mut nums = first.split_whitespace().skip(1);
    let mut vals = [0u64; 8];
    for slot in &mut vals {
        *slot = nums.next()?.parse().ok()?;
    }
    let total: u64 = vals.iter().sum();
    let idle = vals[3] + vals[4];
    Some(CpuSample { total, idle })
}

pub fn calc_cpu_pct(prev: CpuSample, curr: CpuSample) -> f64 {
    let dt = curr.total.saturating_sub(prev.total);
    let di = curr.idle.saturating_sub(prev.idle);
    if dt == 0 {
        return 0.0;
    }
    ((dt.saturating_sub(di)) as f64 * 100.0) / dt as f64
}

fn read_cpu_pct() -> f64 {
    let Some(s1) = fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| parse_proc_stat_cpu(&s))
    else {
        return 0.0;
    };
    thread::sleep(Duration::from_secs(1));
    let Some(s2) = fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| parse_proc_stat_cpu(&s))
    else {
        return 0.0;
    };
    calc_cpu_pct(s1, s2)
}

fn read_mem_mb() -> (u64, u64) {
    let Ok(meminfo) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    (avail_kb / 1024, total_kb / 1024)
}

fn read_u64_file(path: &str) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn read_hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "NR3053".to_string())
}

fn format_health_json(
    temp_c: f64,
    cpu_pct: f64,
    mem_free_mb: u64,
    mem_total_mb: u64,
    ppe0_bound: u64,
    max_ec: u64,
    bad_peb: u64,
) -> String {
    format!(
        "{{\"temp_c\":{temp_c:.1},\"cpu_pct\":{cpu_pct:.1},\"mem_free_mb\":{mem_free_mb},\"mem_total_mb\":{mem_total_mb},\"ppe0_bound\":{ppe0_bound},\"nand_max_ec\":{max_ec},\"nand_bad_peb\":{bad_peb}}}\n"
    )
}

fn send_telegram_text(cfg: &AlertConfig, text: &str) -> bool {
    if cfg.bot_token.is_empty() || cfg.chat_id.is_empty() {
        return false;
    }
    let url = format!("https://api.telegram.org/bot{}/sendMessage", cfg.bot_token);
    Command::new("curl")
        .args([
            "-sS",
            "-m",
            "10",
            "--data-urlencode",
            &format!("chat_id={}", cfg.chat_id),
            "--data-urlencode",
            &format!("text={text}"),
            &url,
        ])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn send_emergency_alert(msg: &str) {
    let cfg = load_env_config();
    if cfg.bot_token.is_empty() || cfg.chat_id.is_empty() {
        return;
    }
    let host = read_hostname();
    let body = format!("[{host}] {msg}");
    let _ = send_telegram_text(&cfg, &body);
}

fn send_metric_alert(cfg: &AlertConfig, temp_c: f64, cpu_pct: f64, status: &str) -> bool {
    let host = read_hostname();
    let (mem_free, mem_total) = read_mem_mb();
    let loadavg = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let loads: Vec<&str> = loadavg.split_whitespace().take(3).collect();
    let load = if loads.len() == 3 {
        format!("{}, {}, {}", loads[0], loads[1], loads[2])
    } else {
        "0.00, 0.00, 0.00".to_string()
    };

    let text = format!(
        "━━━━━━━━━━━━━━━━━━━━\n• Host: {host}\n• CPU Temp: {temp_c:.1}°C (Threshold: {}.0°C)\n• CPU Usage: {cpu_pct:.1}% (Threshold: {:.0}%)\n• Status: {status}\n• Memory Free: {mem_free} MB / {mem_total} MB\n• System Load: {load}\n━━━━━━━━━━━━━━━━━━━━",
        cfg.temp_limit, cfg.cpu_limit
    );
    let _ = Command::new("logger")
        .args([
            "-t",
            "nr3053d",
            "-p",
            "user.warn",
            &format!("{host}: {status} temp={temp_c:.1}C cpu={cpu_pct:.1}% mem_free={mem_free}MB"),
        ])
        .status();
    send_telegram_text(cfg, &text)
}

pub fn print_health() {
    match fs::read_to_string(HEALTH_JSON_PATH) {
        Ok(s) => print!("{s}"),
        Err(_) => {
            let temp_c = gpio::read_temp_mc() as f64 / 1000.0;
            let (mem_free, mem_total) = read_mem_mb();
            let ppe0 = tune::read_ppe0_bound();
            let max_ec = read_u64_file("/sys/class/ubi/ubi0/max_ec");
            let bad_peb = read_u64_file("/sys/class/ubi/ubi0/bad_peb_count");
            print!(
                "{}",
                format_health_json(temp_c, 0.0, mem_free, mem_total, ppe0, max_ec, bad_peb)
            );
        }
    }
}

pub fn alert_test() {
    let cfg = load_env_config();
    if cfg.bot_token.is_empty() || cfg.chat_id.is_empty() {
        eprintln!("nr3053d: missing BOT_TOKEN or CHAT_ID in {ENV_PATH}");
        std::process::exit(1);
    }
    let temp_c = gpio::read_temp_mc() as f64 / 1000.0;
    let cpu_pct = read_cpu_pct();
    if !send_metric_alert(&cfg, temp_c, cpu_pct, "Test OK (nr3053d v3)") {
        std::process::exit(1);
    }
    println!("Telegram test alert sent.");
}

pub fn run_monitor(shutdown: &AtomicBool) {
    let mut cpu_high_streak: u32 = 0;
    let mut last_temp_alert: Option<Instant> = None;
    let mut last_cpu_alert: Option<Instant> = None;
    let mut last_bad_peb: u64 = read_u64_file("/sys/class/ubi/ubi0/bad_peb_count");

    while !shutdown.load(Ordering::Relaxed) {
        let cpu_pct = read_cpu_pct();
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        critlog::clear_watchdog_guard_if_healthy();
        let temp_c = gpio::read_temp_mc() as f64 / 1000.0;
        let (mem_free, mem_total) = read_mem_mb();
        let ppe0 = tune::read_ppe0_bound();
        let max_ec = read_u64_file("/sys/class/ubi/ubi0/max_ec");
        let bad_peb = read_u64_file("/sys/class/ubi/ubi0/bad_peb_count");

        let json = format_health_json(temp_c, cpu_pct, mem_free, mem_total, ppe0, max_ec, bad_peb);
        if fs::write(HEALTH_JSON_TMP, &json).is_ok() {
            let _ = fs::rename(HEALTH_JSON_TMP, HEALTH_JSON_PATH);
        }

        let cfg = load_env_config();
        if !cfg.bot_token.is_empty() && !cfg.chat_id.is_empty() {
            if cpu_pct > cfg.cpu_limit {
                cpu_high_streak += 1;
            } else {
                cpu_high_streak = 0;
            }

            let cooldown = Duration::from_secs(cfg.cooldown_secs);
            let need_temp = (temp_c as i32) >= cfg.temp_limit
                && last_temp_alert
                    .map(|t| t.elapsed() >= cooldown)
                    .unwrap_or(true);
            let need_cpu = cpu_high_streak >= 2
                && last_cpu_alert
                    .map(|t| t.elapsed() >= cooldown)
                    .unwrap_or(true);

            if need_temp || need_cpu {
                let status = match (need_temp, need_cpu) {
                    (true, true) => "Warning (High Temp & High CPU)",
                    (true, false) => "Warning (High Temp)",
                    _ => "Warning (High CPU)",
                };
                if send_metric_alert(&cfg, temp_c, cpu_pct, status) {
                    let now = Instant::now();
                    if need_temp {
                        last_temp_alert = Some(now);
                    }
                    if need_cpu {
                        last_cpu_alert = Some(now);
                    }
                }
            }

            if bad_peb > last_bad_peb {
                last_bad_peb = bad_peb;
                send_emergency_alert(&format!(
                    "SPI-NAND WARNING: bad_peb_count increased to {bad_peb} (max_ec={max_ec})"
                ));
            }
        }

        for _ in 0..INTERVAL_SECS {
            if shutdown.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_parser_handles_quotes_and_defaults() {
        let sample = "BOT_TOKEN='123:abc'\nCHAT_ID=\"999\"\nTEMP_LIMIT=65\nCPU_LIMIT=70\n";
        let cfg = parse_env_config(sample);
        assert_eq!(cfg.bot_token, "123:abc");
        assert_eq!(cfg.chat_id, "999");
        assert_eq!(cfg.temp_limit, 65);
        assert_eq!(cfg.cpu_limit, 70.0);
        assert_eq!(cfg.cooldown_secs, 600);
    }

    #[test]
    fn cpu_delta_computes_accurate_percentage() {
        let s1 = parse_proc_stat_cpu("cpu  100 0 100 800 0 0 0 0 0 0\n").unwrap();
        let s2 = parse_proc_stat_cpu("cpu  150 0 150 900 0 0 0 0 0 0\n").unwrap();
        let pct = calc_cpu_pct(s1, s2);
        assert!((pct - 50.0).abs() < 0.01);
    }

    #[test]
    fn health_json_format_is_valid() {
        let j = format_health_json(45.2, 3.5, 180, 484, 59, 6, 0);
        assert!(j.contains("\"temp_c\":45.2"));
        assert!(j.contains("\"ppe0_bound\":59"));
        assert!(j.contains("\"nand_bad_peb\":0"));
    }
}

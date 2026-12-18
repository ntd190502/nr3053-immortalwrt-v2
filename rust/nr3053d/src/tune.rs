use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::{gpio, uci};

const HNAT_DIR: &str = "/sys/kernel/debug/hnat";
const WARP_CONF: &str = "/proc/warp_ctrl/conf";
const WARP_STAT: &str = "/proc/warp_ctrl/warp0/stat";
const SNAPSHOT_DIR: &str = "/etc/critical_logs";
const SNAPSHOT_FILE: &str = "/etc/critical_logs/manual-snapshot.log";
const SNAPSHOT_BAK: &str = "/etc/critical_logs/manual-snapshot.log.1";
const SNAPSHOT_MAX_BYTES: u64 = 262_144;

fn write_if_exists(path: &str, value: &str) {
    if Path::new(path).exists() {
        let _ = fs::write(path, value);
    }
}

fn first_line_trimmed(content: &str) -> &str {
    content.lines().next().unwrap_or("").trim()
}

fn read_first_line(path: &str) -> String {
    fs::read_to_string(path)
        .map(|s| first_line_trimmed(&s).to_string())
        .unwrap_or_default()
}

fn is_tunable_netdev(name: &str) -> bool {
    if name == "eth0" || name == "wan" || name == "br-home" {
        return true;
    }
    name.starts_with("lan")
        || name.starts_with("rax")
        || name.starts_with("ra")
        || name.starts_with("wg")
        || name.starts_with("usb")
}

fn is_rps_target(name: &str) -> bool {
    if name == "eth0" || name == "br-home" {
        return true;
    }
    name.starts_with("rax")
        || name.starts_with("ra")
        || name.starts_with("wg")
        || name.starts_with("usb")
}

pub fn apply_leds(stealth: bool) {
    if stealth {
        for led in ["green:status", "red:status"] {
            let base = format!("/sys/class/leds/{led}");
            if Path::new(&base).is_dir() {
                write_if_exists(&format!("{base}/trigger"), "none\n");
                write_if_exists(&format!("{base}/brightness"), "0\n");
            }
        }
        return;
    }

    let green = "/sys/class/leds/green:status";
    if Path::new(green).is_dir() {
        write_if_exists(&format!("{green}/trigger"), "netdev\n");
        write_if_exists(&format!("{green}/device_name"), "eth0\n");
        write_if_exists(&format!("{green}/link"), "0\n");
        write_if_exists(&format!("{green}/tx"), "0\n");
        write_if_exists(&format!("{green}/rx"), "1\n");
        write_if_exists(&format!("{green}/interval"), "50\n");
    }

    let red = "/sys/class/leds/red:status";
    if Path::new(red).is_dir() {
        write_if_exists(&format!("{red}/trigger"), "netdev\n");
        write_if_exists(&format!("{red}/device_name"), "eth0\n");
        write_if_exists(&format!("{red}/link"), "0\n");
        write_if_exists(&format!("{red}/tx"), "1\n");
        write_if_exists(&format!("{red}/rx"), "0\n");
        write_if_exists(&format!("{red}/interval"), "50\n");
    }
}

fn apply_ethtool_and_cake() {
    let entries = match fs::read_dir("/sys/class/net") {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_tunable_netdev(&name) {
            continue;
        }
        let _ = Command::new("ethtool")
            .args([
                "-K",
                &name,
                "rx-udp-gro-forwarding",
                "on",
                "rx-gro-list",
                "off",
            ])
            .output();

        // Hybrid QoS: WireGuard runs on CPU (outside HNAT), so attach CAKE directly on wg*
        if name.starts_with("wg") {
            let has_cake = Command::new("tc")
                .args(["qdisc", "show", "dev", &name])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains("qdisc cake"))
                .unwrap_or(false);
            if !has_cake {
                let _ = Command::new("tc")
                    .args([
                        "qdisc",
                        "replace",
                        "dev",
                        &name,
                        "root",
                        "cake",
                        "diffserv4",
                        "ack-filter",
                    ])
                    .output();
            }
        }
    }

    for swp in ["wan", "lan1", "lan2", "lan3"] {
        if !Path::new(&format!("/sys/class/net/{swp}")).is_dir() {
            continue;
        }
        if let Ok(out) = Command::new("ethtool").args(["--show-eee", swp]).output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if txt.contains("EEE status: enabled") {
                let _ = Command::new("ethtool")
                    .args(["--set-eee", swp, "eee", "off"])
                    .output();
            }
        }
    }
}

fn pause_enabled(output: &str) -> bool {
    output.lines().any(|line| {
        let t = line.trim();
        t.ends_with("on")
            && (t.starts_with("Autonegotiate:")
                || t.starts_with("RX:")
                || t.starts_with("TX:")
                || t.starts_with("RX negotiated:")
                || t.starts_with("TX negotiated:"))
    })
}

fn apply_switch_pause_off() {
    for swp in ["wan", "lan1", "lan2", "lan3"] {
        if !Path::new(&format!("/sys/class/net/{swp}")).is_dir() {
            continue;
        }
        if let Ok(out) = Command::new("ethtool").args(["-a", swp]).output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if pause_enabled(&txt) {
                let _ = Command::new("ethtool")
                    .args(["-A", swp, "autoneg", "off", "rx", "off", "tx", "off"])
                    .output();
            }
        }
    }
}

fn warp0_section(conf: &str) -> &str {
    let start = conf.find("[ S/W settings for warp0 ]").unwrap_or(0);
    let tail = &conf[start..];
    match tail.find("[ S/W settings for warp1 ]") {
        Some(end) => &tail[..end],
        None => tail,
    }
}

fn apply_warp_dynamic_bm() {
    let Ok(conf) = fs::read_to_string(WARP_CONF) else {
        return;
    };
    let w0 = warp0_section(&conf);
    if w0.contains("Dynamic TXBM enabled: False") {
        write_if_exists(WARP_CONF, "0:0:0=1\n");
    }
    if w0.contains("Dynamic RXBM enabled: False") {
        write_if_exists(WARP_CONF, "0:1:0=1\n");
    }
}

fn apply_bridge_snooping() {
    for br in ["br-lan", "br-home"] {
        let path = format!("/sys/class/net/{br}/bridge/multicast_snooping");
        if Path::new(&path).exists() && read_first_line(&path) != "1" {
            let _ = fs::write(&path, "1\n");
        }
    }
}

fn sync_turboacc_uci(role: &str) {
    if uci::get("turboacc.config").is_none() {
        return;
    }
    let desired_fastpath = if role == "ap" {
        "none"
    } else {
        "mediatek_hnat"
    };
    let mut dirty = false;

    if uci::get("turboacc.config.fastpath").as_deref() != Some(desired_fastpath) {
        dirty |= uci::set("turboacc.config.fastpath", desired_fastpath);
    }
    if role == "router" && uci::get("turboacc.config.tcpcca").as_deref() != Some("bbr") {
        dirty |= uci::set("turboacc.config.tcpcca", "bbr");
    }
    if dirty {
        let _ = uci::commit("turboacc");
    }
}

fn hqos_uci_enabled() -> bool {
    let val = uci::get("mtkhqos.global.hqos").or_else(|| uci::get("mtkhqos.@global[0].hqos"));
    val.as_deref() == Some("1")
}

fn apply_hnat(role: &str, force_settings: bool) {
    if !Path::new(HNAT_DIR).is_dir() {
        return;
    }
    let cur_hook = read_first_line(&format!("{HNAT_DIR}/hook_toggle"));
    if role == "ap" {
        if cur_hook != "disabled" && cur_hook != "0" {
            write_if_exists(&format!("{HNAT_DIR}/hook_toggle"), "0\n");
        }
        write_if_exists(&format!("{HNAT_DIR}/qos_toggle"), "0\n");
        return;
    }

    let cur_wan = read_first_line(&format!("{HNAT_DIR}/hnat_wan_if"));
    let cur_lan = read_first_line(&format!("{HNAT_DIR}/hnat_lan_if"));
    let cur_ppd = read_first_line(&format!("{HNAT_DIR}/hnat_ppd_if"));

    let mut reapplied = false;
    if cur_wan != "wan" || cur_lan != "lan" || cur_ppd != "eth0" {
        write_if_exists(&format!("{HNAT_DIR}/hook_toggle"), "0\n");
        write_if_exists(&format!("{HNAT_DIR}/hnat_ppd_if"), "eth0\n");
        write_if_exists(&format!("{HNAT_DIR}/hnat_wan_if"), "wan\n");
        write_if_exists(&format!("{HNAT_DIR}/hnat_lan_if"), "lan\n");
        write_if_exists(&format!("{HNAT_DIR}/hnat_lan2_if"), "/\n");
        reapplied = true;
    }
    if reapplied || (cur_hook != "enabled" && cur_hook != "1") {
        write_if_exists(&format!("{HNAT_DIR}/hook_toggle"), "1\n");
        reapplied = true;
    }
    if force_settings || reapplied {
        write_if_exists(&format!("{HNAT_DIR}/hnat_setting"), "1 5\n");
        write_if_exists(&format!("{HNAT_DIR}/hnat_setting"), "7 0\n");
    }
}

fn parse_interrupts_affinity(content: &str, role: &str) -> Vec<(String, &'static str)> {
    let wifi_active = content.contains("0000:00:00.0")
        || content.contains("ccif_wo_isr")
        || content.contains("15010000.wed");

    let mut pairs = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        let Some(irq) = first.strip_suffix(':') else {
            continue;
        };
        if !irq.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }

        let is_spi = line.contains("1100a000.spi");
        let is_wifi = line.contains("0000:00:00.0")
            || line.contains("ccif_wo_isr")
            || line.contains("15010000.wed");
        let is_eth = line.contains("15100000.ethernet");

        if role == "ap" {
            if is_spi || is_eth {
                pairs.push((irq.to_string(), "1"));
            } else if is_wifi {
                pairs.push((irq.to_string(), "2"));
            }
        } else if is_spi || is_wifi {
            pairs.push((irq.to_string(), "2"));
        } else if is_eth {
            if wifi_active {
                pairs.push((irq.to_string(), "1"));
            } else {
                let hwirq: u32 = line
                    .split_whitespace()
                    .nth(4)
                    .and_then(|tok| tok.parse().ok())
                    .unwrap_or(0);
                pairs.push((irq.to_string(), if hwirq >= 229 { "2" } else { "1" }));
            }
        }
    }
    pairs
}

fn apply_irq_affinity(role: &str) {
    let Ok(content) = fs::read_to_string("/proc/interrupts") else {
        return;
    };
    for (irq, mask) in parse_interrupts_affinity(&content, role) {
        write_if_exists(
            &format!("/proc/irq/{irq}/smp_affinity"),
            &format!("{mask}\n"),
        );
    }
}

fn apply_rps_xps() {
    write_if_exists("/proc/sys/net/core/rps_sock_flow_entries", "32768\n");

    let entries = match fs::read_dir("/sys/class/net") {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !is_rps_target(&name) {
            continue;
        }
        let qdir = format!("/sys/class/net/{name}/queues");
        if let Ok(queues) = fs::read_dir(&qdir) {
            for q in queues.flatten() {
                let qname = q.file_name().to_string_lossy().to_string();
                if qname.starts_with("rx-") {
                    let base = q.path();
                    write_if_exists(&base.join("rps_cpus").to_string_lossy(), "3\n");
                    write_if_exists(&base.join("rps_flow_cnt").to_string_lossy(), "4096\n");
                }
            }
        }
        if name != "eth0" {
            write_if_exists(&format!("{qdir}/tx-0/xps_cpus"), "3\n");
        }
    }

    let eth0_q = Path::new("/sys/class/net/eth0/queues");
    if eth0_q.is_dir() {
        for q in 0..64u32 {
            let xps = eth0_q.join(format!("tx-{q}/xps_cpus"));
            if xps.exists() {
                let mask = if q < 32 { "1\n" } else { "2\n" };
                let _ = fs::write(xps, mask);
            }
        }
    }
}

pub fn apply_all(sync_uci: bool) {
    let role = uci::get_role();
    let stealth = uci::get_stealth_led();

    write_if_exists(WARP_STAT, "0\n");
    apply_warp_dynamic_bm();
    apply_bridge_snooping();
    apply_leds(stealth);
    if sync_uci {
        sync_turboacc_uci(&role);
    }
    apply_hnat(&role, true);
    apply_ethtool_and_cake();
    apply_switch_pause_off();
    apply_irq_affinity(&role);
    apply_rps_xps();
}

pub fn apply_dynamic_netdev_tuning() {
    let role = uci::get_role();
    apply_warp_dynamic_bm();
    apply_bridge_snooping();
    apply_hnat(&role, false);
    apply_ethtool_and_cake();
    apply_irq_affinity(&role);
    apply_rps_xps();
}

pub fn set_role(role: &str) -> Result<(), &'static str> {
    if role != "router" && role != "ap" {
        return Err("Usage: nr3053-role [router|ap|status]");
    }
    let _ = uci::set("system.@system[0].nr3053_role", role);
    let _ = uci::commit("system");
    sync_turboacc_uci(role);
    apply_all(false);
    print_status();
    Ok(())
}

pub fn toggle_stealth_led() {
    let next = !uci::get_stealth_led();
    let _ = uci::set(
        "system.@system[0].stealth_led",
        if next { "1" } else { "0" },
    );
    let _ = uci::commit("system");
    apply_leds(next);
}

pub fn write_manual_snapshot() {
    let _ = fs::create_dir_all(SNAPSHOT_DIR);
    if let Ok(meta) = fs::metadata(SNAPSHOT_FILE) {
        if meta.len() >= SNAPSHOT_MAX_BYTES {
            let _ = fs::rename(SNAPSHOT_FILE, SNAPSHOT_BAK);
        }
    }

    let now = Command::new("date")
        .arg("+%Y-%m-%d %H:%M:%S")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let uptime = read_first_line("/proc/uptime");
    let temp_mc = gpio::read_temp_mc();
    let hnat = read_first_line(&format!("{HNAT_DIR}/hook_toggle"));
    let mem_avail = read_mem_available_mb();
    let dmesg_tail = Command::new("dmesg")
        .output()
        .ok()
        .map(|o| {
            let txt = String::from_utf8_lossy(&o.stdout);
            let lines: Vec<&str> = txt.lines().collect();
            let start = lines.len().saturating_sub(50);
            lines[start..].join("\n")
        })
        .unwrap_or_default();

    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(SNAPSHOT_FILE)
    {
        let _ = writeln!(f, "=== MANUAL SNAPSHOT ({now}) ===");
        let _ = writeln!(f, "Uptime: {uptime}");
        let _ = writeln!(f, "SoC Temp: {temp_mc} mC");
        let _ = writeln!(f, "RAM Available: {mem_avail}");
        if !hnat.is_empty() {
            let _ = writeln!(f, "HNAT hook_toggle: {hnat}");
        }
        let _ = writeln!(f, "{dmesg_tail}\n");
    }

    let green = "/sys/class/leds/green:status";
    if Path::new(green).is_dir() {
        write_if_exists(&format!("{green}/trigger"), "none\n");
        for _ in 0..3 {
            write_if_exists(&format!("{green}/brightness"), "1\n");
            thread::sleep(Duration::from_millis(300));
            write_if_exists(&format!("{green}/brightness"), "0\n");
            thread::sleep(Duration::from_millis(300));
        }
    }
    apply_leds(uci::get_stealth_led());
}

pub fn read_mem_available_mb() -> String {
    let Ok(meminfo) = fs::read_to_string("/proc/meminfo") else {
        return "unknown".to_string();
    };
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if let Some(kb_str) = rest.split_whitespace().next() {
                if let Ok(kb) = kb_str.parse::<f64>() {
                    return format!("{:.1} MB", kb / 1024.0);
                }
            }
        }
    }
    "unknown".to_string()
}

pub fn read_ppe0_bound() -> u64 {
    let Ok(stats) = fs::read_to_string(format!("{HNAT_DIR}/hnat_stats")) else {
        return 0;
    };
    for line in stats.lines() {
        if line.starts_with("PPE0:") {
            if let Some(idx) = line.find("BIND state num=") {
                let tail = &line[idx + "BIND state num=".len()..];
                if let Ok(val) = tail.trim().parse::<u64>() {
                    return val;
                }
            }
        }
    }
    0
}

pub fn print_status() {
    let role = uci::get_role();
    let stealth = if uci::get_stealth_led() { "1" } else { "0" };
    let gpio14 = uci::get_gpio14_mode();
    let turboacc_fp = uci::get_or_default("turboacc.config.fastpath", "none");
    let hqos = {
        let live = read_first_line(&format!("{HNAT_DIR}/qos_toggle"));
        if !live.is_empty() {
            live
        } else if hqos_uci_enabled() {
            "1".to_string()
        } else {
            "0".to_string()
        }
    };
    let hnat = {
        let v = read_first_line(&format!("{HNAT_DIR}/hook_toggle"));
        if v.is_empty() {
            "unavailable".to_string()
        } else {
            v
        }
    };
    let ppe0 = read_ppe0_bound();
    let warp_dyn = fs::read_to_string(WARP_CONF)
        .map(|s| warp0_section(&s).contains("Dynamic TXBM enabled: True"))
        .unwrap_or(false);
    let max_ec = read_first_line("/sys/class/ubi/ubi0/max_ec");
    let bad_peb = read_first_line("/sys/class/ubi/ubi0/bad_peb_count");
    let temp_c = gpio::read_temp_mc() / 1000;
    let mem_avail = read_mem_available_mb();
    let zram = fs::read_to_string("/proc/swaps")
        .ok()
        .and_then(|s| {
            s.lines().find(|l| l.contains("zram")).map(|l| {
                let cols: Vec<&str> = l.split_whitespace().collect();
                if cols.len() >= 4 {
                    format!("{} / {} KB", cols[3], cols[2])
                } else {
                    "active".to_string()
                }
            })
        })
        .unwrap_or_else(|| "off".to_string());

    println!("NR3053 Role     : {role}");
    println!("HNAT hook_toggle: {hnat} (PPE0 BIND={ppe0}, HQoS={hqos})");
    println!(
        "WARP DynBM      : {}",
        if warp_dyn { "enabled" } else { "disabled" }
    );
    println!("TurboACC path   : {turboacc_fp}");
    println!("Stealth LED     : {stealth}");
    println!("GPIO14/Fan mode : {gpio14}");
    println!("SoC Temp        : {temp_c} C");
    println!("NAND Wear       : max_ec={max_ec} bad_peb={bad_peb}");
    println!("ZRAM Swap       : {zram}");
    println!("RAM Available   : {mem_avail}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netdev_filters_skip_br_lan() {
        assert!(!is_rps_target("br-lan"));
        assert!(is_rps_target("br-home"));
        assert!(is_rps_target("wg0"));
        assert!(is_rps_target("eth0"));
        assert!(is_rps_target("rax0"));
    }

    #[test]
    fn interrupt_parser_separates_eth_and_wifi() {
        let sample = "\
 32:  100  0 GICv3 229 Level 15100000.ethernet
 33:  200  0 GICv3 205 Level 15010000.wed
 34:   50  0 GICv3 140 Level 1100a000.spi
";
        let router_map = parse_interrupts_affinity(sample, "router");
        assert_eq!(
            router_map,
            vec![
                ("32".to_string(), "1"),
                ("33".to_string(), "2"),
                ("34".to_string(), "2"),
            ]
        );
        let ap_map = parse_interrupts_affinity(sample, "ap");
        assert_eq!(
            ap_map,
            vec![
                ("32".to_string(), "1"),
                ("33".to_string(), "2"),
                ("34".to_string(), "1"),
            ]
        );
    }

    #[test]
    fn hnat_first_line_parses_multiline_debugfs() {
        assert_eq!(first_line_trimmed("wan\ng_wandev=wan\n"), "wan");
        assert_eq!(first_line_trimmed("eth0\ng_ppdev=eth0\n"), "eth0");
        assert_eq!(first_line_trimmed("enabled\n"), "enabled");
        assert_eq!(first_line_trimmed(""), "");
    }

    #[test]
    fn warp0_section_ignores_virtual_warp1() {
        let sample = "\
[ S/W settings for warp0 ]
\tDynamic TXBM enabled: True
\tDynamic RXBM enabled: True
[ S/W settings for warp1 ]
\tDynamic TXBM enabled: False
\tDynamic RXBM enabled: False
";
        let w0 = warp0_section(sample);
        assert!(w0.contains("Dynamic TXBM enabled: True"));
        assert!(!w0.contains("Dynamic TXBM enabled: False"));
        assert!(!w0.contains("Dynamic RXBM enabled: False"));
    }

    #[test]
    fn pause_parser_detects_autoneg_and_negotiated() {
        let on_sample = "\
Pause parameters for wan:
Autonegotiate:\ton
RX:\t\toff
TX:\t\toff
RX negotiated:\ton
TX negotiated:\ton
";
        assert!(pause_enabled(on_sample));
        let off_sample = "\
Pause parameters for wan:
Autonegotiate:\toff
RX:\t\toff
TX:\t\toff
";
        assert!(!pause_enabled(off_sample));
    }
}

use std::fs;
use std::io::Write;
use std::net::UdpSocket;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::{monitor, syslog, uci};

const PROBE_INTERVAL_SECS: u32 = 15;
const FAILSAFE_REPROBE_SECS: u32 = 60;
const DNSD_INIT: &str = "/etc/init.d/nr3053-dnsd";
const ADGH_INIT: &str = "/etc/init.d/adguardhome";

/// Minimal RFC 1035 DNS A query for `localhost.` (27 bytes).
pub fn build_dns_query(tx_id: u16) -> [u8; 27] {
    let [hi, lo] = tx_id.to_be_bytes();
    [
        hi, lo, // Transaction ID
        0x01, 0x00, // Standard query, RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
        9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0, // QNAME
        0x00, 0x01, // QTYPE=A
        0x00, 0x01, // QCLASS=IN
    ]
}

pub fn is_valid_dns_reply(buf: &[u8], expected_tx: u16) -> bool {
    if buf.len() < 12 {
        return false;
    }
    let rx_tx = u16::from_be_bytes([buf[0], buf[1]]);
    let qr_bit = (buf[2] & 0x80) != 0;
    rx_tx == expected_tx && qr_bit
}

fn probe_dns_local(tx_id: u16) -> bool {
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0") else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
    let query = build_dns_query(tx_id);
    if sock.send_to(&query, "127.0.0.1:53").is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) => is_valid_dns_reply(&buf[..n], tx_id),
        Err(_) => false,
    }
}

fn active_dns_service_script() -> Option<&'static str> {
    if Path::new(DNSD_INIT).exists() {
        if uci::get("nr3053_dns.config.enabled").as_deref() == Some("0") {
            return None;
        }
        let dnsmasq_port = uci::get("dhcp.@dnsmasq[0].port");
        if matches!(dnsmasq_port.as_deref(), None | Some("53")) {
            return None;
        }
        return Some(DNSD_INIT);
    }
    if Path::new(ADGH_INIT).exists()
        && uci::get("adguardhome.config.enabled").as_deref() == Some("1")
    {
        return Some(ADGH_INIT);
    }
    None
}

/// Extract existing `return` bypass rules from `dns_hijack` chain output or config file.
pub fn extract_bypass_rules(nft_text: &str) -> Vec<String> {
    let mut rules = Vec::new();
    for raw in nft_text.lines() {
        let line = raw.trim().trim_end_matches(';');
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("table ")
            || line.starts_with("chain ")
            || line.starts_with("type ")
            || line == "{"
            || line == "}"
            || line.contains("redirect")
        {
            continue;
        }
        if line.contains(" return") || line.ends_with("return") {
            rules.push(line.to_string());
        }
    }
    rules
}

pub fn build_failsafe_nft_batch(bypass_rules: &[String]) -> String {
    let mut out = String::from("flush chain inet fw4 dns_hijack\n");
    for rule in bypass_rules {
        out.push_str("add rule inet fw4 dns_hijack ");
        out.push_str(rule);
        out.push('\n');
    }
    out.push_str(
        "add rule inet fw4 dns_hijack iifname { \"br-lan\", \"br-home\" } \
meta nfproto { ipv4, ipv6 } meta l4proto { tcp, udp } th dport 53 \
redirect to :5353 comment \"nr3053d DNS failsafe to dnsmasq\"\n",
    );
    out
}

fn activate_failsafe_dns() {
    let live = Command::new("nft")
        .args(["list", "chain", "inet", "fw4", "dns_hijack"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut bypass = extract_bypass_rules(&live);
    if bypass.is_empty() {
        if let Ok(cfg) = fs::read_to_string("/etc/nftables.d/20-dns-hijack.nft") {
            bypass = extract_bypass_rules(&cfg);
        }
    }
    let batch = build_failsafe_nft_batch(&bypass);
    if let Ok(mut child) = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(batch.as_bytes());
        }
        let _ = child.wait();
    }
    syslog::log(
        syslog::LOG_KERN,
        syslog::LOG_CRIT,
        "DNS FAILSAFE ACTIVE: :53 down, bypassed to dnsmasq :5353",
    );
    monitor::send_emergency_alert(
        "DNS FAILSAFE ACTIVE: :53 down -> redirected LAN/Home DNS to dnsmasq :5353",
    );
}

fn restore_normal_dns() {
    let _ = Command::new("/etc/init.d/firewall").arg("reload").status();
    syslog::log(
        syslog::LOG_KERN,
        syslog::LOG_NOTICE,
        "DNS FAILSAFE RECOVERED: :53 healthy, restored normal dns_hijack",
    );
    monitor::send_emergency_alert(
        "DNS FAILSAFE RECOVERED: :53 is back online, normal DNS restored",
    );
}

fn sleep_interruptible(secs: u32, shutdown: &AtomicBool) -> bool {
    for _ in 0..secs {
        if shutdown.load(Ordering::Relaxed) {
            return false;
        }
        thread::sleep(Duration::from_secs(1));
    }
    true
}

pub fn run_watchdog(shutdown: &AtomicBool) {
    if !sleep_interruptible(10, shutdown) {
        return;
    }

    let mut tx_id: u16 = 0x4E52;
    let mut miss_streak: u32 = 0;
    let mut restart_attempts: u32 = 0;
    let mut failsafe_active = false;

    while !shutdown.load(Ordering::Relaxed) {
        let is_router = uci::get_role() == "router";
        let svc_opt = if is_router {
            active_dns_service_script()
        } else {
            None
        };

        let Some(svc_script) = svc_opt else {
            if failsafe_active {
                restore_normal_dns();
                failsafe_active = false;
            }
            miss_streak = 0;
            restart_attempts = 0;
            if !sleep_interruptible(30, shutdown) {
                return;
            }
            continue;
        };

        tx_id = tx_id.wrapping_add(1);
        if probe_dns_local(tx_id) {
            miss_streak = 0;
            restart_attempts = 0;
            if failsafe_active {
                restore_normal_dns();
                failsafe_active = false;
            }
        } else {
            miss_streak += 1;
            if !failsafe_active && miss_streak >= 3 {
                if restart_attempts < 2 {
                    restart_attempts += 1;
                    miss_streak = 0;
                    syslog::log(
                        syslog::LOG_KERN,
                        syslog::LOG_WARNING,
                        &format!(
                            "DNS :53 unresponsive, restarting {svc_script} (attempt {restart_attempts}/2)"
                        ),
                    );
                    let _ = Command::new(svc_script).arg("restart").status();
                    if !sleep_interruptible(15, shutdown) {
                        return;
                    }
                    continue;
                } else {
                    activate_failsafe_dns();
                    failsafe_active = true;
                }
            }
        }

        let wait = if failsafe_active {
            FAILSAFE_REPROBE_SECS
        } else {
            PROBE_INTERVAL_SECS
        };
        if !sleep_interruptible(wait, shutdown) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_packet_is_valid_rfc1035() {
        let q = build_dns_query(0x1234);
        assert_eq!(q.len(), 27);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        assert_eq!(q[12], 9);
        assert_eq!(&q[13..22], b"localhost");
        assert_eq!(q[22], 0);
    }

    #[test]
    fn dns_reply_validator_checks_tx_and_qr() {
        let mut resp = [0u8; 12];
        resp[0] = 0xAB;
        resp[1] = 0xCD;
        resp[2] = 0x81;
        assert!(is_valid_dns_reply(&resp, 0xABCD));
        assert!(!is_valid_dns_reply(&resp, 0x1234));
        resp[2] = 0x01;
        assert!(!is_valid_dns_reply(&resp, 0xABCD));
    }

    #[test]
    fn failsafe_batch_preserves_mac_and_ipv4_bypass_rules() {
        let sample = "\
table inet fw4 {
\tchain dns_hijack {
\t\ttype nat hook prerouting priority dstnat - 1; policy accept;
\t\tether saddr 7e:8f:7e:35:23:7b return comment \"Bypass MAC\"
\t\tip saddr 192.168.88.3 return comment \"Bypass IPv4\"
\t\tiifname { \"br-lan\", \"br-home\" } th dport 53 redirect to :53
\t}
}";
        let bypass = extract_bypass_rules(sample);
        assert_eq!(bypass.len(), 2);
        let batch = build_failsafe_nft_batch(&bypass);
        assert!(batch.contains("ether saddr 7e:8f:7e:35:23:7b return"));
        assert!(batch.contains("ip saddr 192.168.88.3 return"));
        assert!(batch.contains("redirect to :5353"));
    }
}

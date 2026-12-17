use std::net::UdpSocket;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::{monitor, uci};

const PROBE_INTERVAL_SECS: u32 = 15;
const FAILSAFE_REPROBE_SECS: u32 = 60;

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

fn probe_adguard(tx_id: u16) -> bool {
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

fn activate_failsafe_dns() {
    let _ = Command::new("nft")
        .args(["flush", "chain", "inet", "fw4", "dns_hijack"])
        .status();
    let _ = Command::new("nft")
        .args([
            "add",
            "rule",
            "inet",
            "fw4",
            "dns_hijack",
            "iifname",
            "{",
            "\"br-lan\",",
            "\"br-home\"",
            "}",
            "meta",
            "nfproto",
            "{",
            "ipv4,",
            "ipv6",
            "}",
            "meta",
            "l4proto",
            "{",
            "tcp,",
            "udp",
            "}",
            "th",
            "dport",
            "53",
            "redirect",
            "to",
            ":5353",
            "comment",
            "\"nr3053d DNS failsafe to dnsmasq\"",
        ])
        .status();
    let _ = Command::new("logger")
        .args([
            "-p",
            "kern.crit",
            "-t",
            "nr3053d",
            "DNS FAILSAFE ACTIVE: AdGuardHome :53 down, bypassed to dnsmasq :5353",
        ])
        .status();
    monitor::send_emergency_alert(
        "DNS FAILSAFE ACTIVE: AdGuardHome :53 down -> redirected LAN/Home DNS to dnsmasq :5353",
    );
}

fn restore_normal_dns() {
    let _ = Command::new("/etc/init.d/firewall").arg("reload").status();
    let _ = Command::new("logger")
        .args([
            "-p",
            "kern.notice",
            "-t",
            "nr3053d",
            "DNS FAILSAFE RECOVERED: AdGuardHome :53 healthy, restored normal dns_hijack",
        ])
        .status();
    monitor::send_emergency_alert(
        "DNS FAILSAFE RECOVERED: AdGuardHome :53 is back online, normal DNS restored",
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
    // Allow AdGuardHome initial boot blocklist load (~25s) before probing
    if !sleep_interruptible(25, shutdown) {
        return;
    }

    let mut tx_id: u16 = 0x4E52;
    let mut miss_streak: u32 = 0;
    let mut restart_attempts: u32 = 0;
    let mut failsafe_active = false;

    while !shutdown.load(Ordering::Relaxed) {
        let enabled = uci::get("adguardhome.config.enabled").as_deref() == Some("1");
        if !enabled {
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
        }

        tx_id = tx_id.wrapping_add(1);
        if probe_adguard(tx_id) {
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
                    let _ = Command::new("logger")
                        .args([
                            "-p",
                            "kern.warn",
                            "-t",
                            "nr3053d",
                            &format!(
                                "AdGuardHome :53 unresponsive, restarting (attempt {restart_attempts}/2)"
                            ),
                        ])
                        .status();
                    let _ = Command::new("/etc/init.d/adguardhome")
                        .arg("restart")
                        .status();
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
        assert_eq!(&q[4..6], &[0x00, 0x01]); // QDCOUNT=1
        assert_eq!(q[12], 9); // "localhost" length
        assert_eq!(&q[13..22], b"localhost");
        assert_eq!(q[22], 0);
    }

    #[test]
    fn dns_reply_validator_checks_tx_and_qr() {
        let mut resp = [0u8; 12];
        resp[0] = 0xAB;
        resp[1] = 0xCD;
        resp[2] = 0x81; // QR=1
        assert!(is_valid_dns_reply(&resp, 0xABCD));
        assert!(!is_valid_dns_reply(&resp, 0x1234));
        resp[2] = 0x01; // QR=0
        assert!(!is_valid_dns_reply(&resp, 0xABCD));
    }
}

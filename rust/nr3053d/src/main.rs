mod critlog;
mod dnswatch;
mod gpio;
mod logguard;
mod monitor;
mod netlink;
mod syslog;
mod tune;
mod uci;

use std::env;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

fn run_daemon() {
    install_signal_handlers();

    // Apply initial silicon, HNAT/HQoS/WARP/CAKE, LED, IRQ, RPS/XPS tuning
    tune::apply_all(true);

    let crit_thread = thread::spawn(|| critlog::run_critlog(&SHUTDOWN));
    let guard_thread = thread::spawn(|| logguard::run_logguard(&SHUTDOWN));
    let nl_thread = thread::spawn(|| netlink::run_listener(&SHUTDOWN));
    let dns_thread = thread::spawn(|| dnswatch::run_watchdog(&SHUTDOWN));
    let mon_thread = thread::spawn(|| monitor::run_monitor(&SHUTDOWN));

    // Main thread owns GPIO14/PWM fan + Thermal Guardian lifecycle
    let gpio_mode = uci::get_gpio14_mode();
    gpio::run_mode(&gpio_mode, &SHUTDOWN, true);

    let _ = mon_thread.join();
    let _ = dns_thread.join();
    let _ = nl_thread.join();
    let _ = guard_thread.join();
    let _ = crit_thread.join();
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let prog = args
        .first()
        .and_then(|p| Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("nr3053d");

    if matches!(
        args.get(1).map(String::as_str),
        Some("--version" | "-V" | "version")
    ) {
        println!("{prog} {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    // Multi-call symlink dispatch for backwards compatibility with v1/v2 CLI paths
    match prog {
        "nr3053-role" => {
            let cmd = args.get(1).map(String::as_str).unwrap_or("status");
            match cmd {
                "status" => tune::print_status(),
                "router" | "ap" => {
                    if let Err(msg) = tune::set_role(cmd) {
                        eprintln!("{msg}");
                        std::process::exit(1);
                    }
                }
                _ => {
                    eprintln!("Usage: nr3053-role [router|ap|status]");
                    std::process::exit(1);
                }
            }
            return;
        }
        "nr3053-tune" => {
            tune::apply_all(true);
            return;
        }
        "gpio14-ctl" => {
            install_signal_handlers();
            let mode = args.get(1).cloned().unwrap_or_else(uci::get_gpio14_mode);
            gpio::run_mode(&mode, &SHUTDOWN, false);
            return;
        }
        _ => {}
    }

    let sub = args.get(1).map(String::as_str).unwrap_or("status");
    match sub {
        "daemon" => run_daemon(),
        "tune" => tune::apply_all(true),
        "role" => {
            let cmd = args.get(2).map(String::as_str).unwrap_or("status");
            match cmd {
                "status" => tune::print_status(),
                "router" | "ap" => {
                    if let Err(msg) = tune::set_role(cmd) {
                        eprintln!("{msg}");
                        std::process::exit(1);
                    }
                }
                _ => {
                    eprintln!("Usage: nr3053d role [router|ap|status]");
                    std::process::exit(1);
                }
            }
        }
        "status" => tune::print_status(),
        "health" => monitor::print_health(),
        "alert-test" => monitor::alert_test(),
        "gpio" => {
            install_signal_handlers();
            let mode = args.get(2).cloned().unwrap_or_else(uci::get_gpio14_mode);
            gpio::run_mode(&mode, &SHUTDOWN, false);
        }
        "stealth-toggle" => tune::toggle_stealth_led(),
        "snapshot" => tune::write_manual_snapshot(),
        _ => {
            eprintln!(
                "Usage: nr3053d [daemon|tune|role <router|ap|status>|status|health|alert-test|gpio <off|usb_5v|fan_auto>|stealth-toggle|snapshot]"
            );
            std::process::exit(1);
        }
    }
}

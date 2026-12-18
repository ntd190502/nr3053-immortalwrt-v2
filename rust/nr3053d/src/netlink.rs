use std::mem::size_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::tune;

const RTMGRP_LINK: u32 = 1;
const DEBOUNCE: Duration = Duration::from_millis(1500);

fn drain_netlink(fd: libc::c_int, buf: &mut [u8]) {
    loop {
        let n = unsafe {
            libc::recv(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            break;
        }
    }
}

pub fn run_listener(shutdown: &AtomicBool) {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        eprintln!("nr3053d: failed to open NETLINK_ROUTE socket");
        return;
    }

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0; // kernel assigns unique port ID
    addr.nl_groups = RTMGRP_LINK;

    let bind_rc = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        eprintln!("nr3053d: failed to bind NETLINK_ROUTE RTMGRP_LINK");
        unsafe { libc::close(fd) };
        return;
    }

    // Short receive timeout so SIGTERM stops thread promptly
    let tv = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut buf = [0u8; 4096];
    let mut pending_since: Option<Instant> = None;

    while !shutdown.load(Ordering::Relaxed) {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n > 0 {
            if pending_since.is_none() {
                pending_since = Some(Instant::now());
            }
        } else if let Some(since) = pending_since {
            if since.elapsed() >= DEBOUNCE {
                pending_since = None;
                tune::apply_dynamic_netdev_tuning();
                drain_netlink(fd, &mut buf);
            }
        } else {
            // Brief yield only when idle timeout hit
            thread::sleep(Duration::from_millis(10));
        }

        if let Some(since) = pending_since {
            if since.elapsed() >= DEBOUNCE {
                pending_since = None;
                tune::apply_dynamic_netdev_tuning();
                drain_netlink(fd, &mut buf);
            }
        }
    }

    unsafe {
        libc::close(fd);
    }
}

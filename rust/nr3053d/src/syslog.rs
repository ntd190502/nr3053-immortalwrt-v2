use std::mem::size_of;

pub const LOG_KERN: libc::c_int = 0;
pub const LOG_USER: libc::c_int = 1 << 3;
pub const LOG_CRIT: libc::c_int = 2;
pub const LOG_WARNING: libc::c_int = 4;
pub const LOG_NOTICE: libc::c_int = 5;

/// Send a syslog datagram directly to `/dev/log` without spawning `logger`.
pub fn log(facility: libc::c_int, level: libc::c_int, msg: &str) {
    let pri = facility | (level & 7);
    let payload = format!("<{pri}>nr3053d: {msg}");
    let bytes = payload.as_bytes();

    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return;
        }
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let path = b"/dev/log\0";
        for (i, &b) in path.iter().enumerate() {
            addr.sun_path[i] = b as libc::c_char;
        }
        let addr_len = (size_of::<libc::sa_family_t>() + path.len()) as libc::socklen_t;
        let _ = libc::sendto(
            fd,
            bytes.as_ptr() as *const libc::c_void,
            bytes.len().min(1024),
            libc::MSG_DONTWAIT,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            addr_len,
        );
        libc::close(fd);
    }
}

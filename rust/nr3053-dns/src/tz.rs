use std::env;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parse a POSIX TZ string (e.g. `ICT-7`, `<+07>-7`, `EST5EDT`) into UTC offset seconds.
pub fn parse_posix_tz_offset_secs(raw: &str) -> i64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0;
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    if bytes[0] == b'<' {
        match s.find('>') {
            Some(end) => idx = end + 1,
            None => return 0,
        }
    } else {
        while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
            idx += 1;
        }
    }
    if idx >= bytes.len() {
        return 0;
    }

    let mut sign: i64 = -1; // POSIX sign is inverted: west of UTC is positive, east is negative
    if bytes[idx] == b'-' {
        sign = 1;
        idx += 1;
    } else if bytes[idx] == b'+' {
        sign = -1;
        idx += 1;
    }

    let rest = &s[idx..];
    let num_end = rest
        .find(|c: char| !c.is_ascii_digit() && c != ':')
        .unwrap_or(rest.len());
    let num_str = &rest[..num_end];
    if num_str.is_empty() {
        return 0;
    }

    let mut parts = num_str.split(':');
    let hours: i64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let mins: i64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let secs: i64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    sign * (hours * 3600 + mins * 60 + secs)
}

/// Resolve local UTC offset seconds from `TZ` env var or OpenWrt `/etc/TZ`.
pub fn read_system_tz_offset_secs() -> i64 {
    if let Ok(tz) = env::var("TZ") {
        if !tz.trim().is_empty() {
            return parse_posix_tz_offset_secs(&tz);
        }
    }
    for path in ["/etc/TZ", "/tmp/TZ"] {
        if let Ok(tz) = fs::read_to_string(path) {
            if !tz.trim().is_empty() {
                return parse_posix_tz_offset_secs(&tz);
            }
        }
    }
    0
}

pub fn format_hms_at(unix_secs: u64, offset_secs: i64) -> String {
    let local = (unix_secs as i64).saturating_add(offset_secs);
    let sod = local.rem_euclid(86_400);
    let h = sod / 3600;
    let m = (sod % 3600) / 60;
    let s = sod % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_tz_parses_openwrt_and_standard_formats() {
        assert_eq!(parse_posix_tz_offset_secs("ICT-7"), 25_200);
        assert_eq!(parse_posix_tz_offset_secs("<+07>-7\n"), 25_200);
        assert_eq!(parse_posix_tz_offset_secs("<+0530>-5:30"), 19_800);
        assert_eq!(parse_posix_tz_offset_secs("EST5EDT"), -18_000);
        assert_eq!(parse_posix_tz_offset_secs("UTC0"), 0);
        assert_eq!(parse_posix_tz_offset_secs(""), 0);
    }

    #[test]
    fn format_hms_applies_ict7_offset() {
        // 2026-12-21T07:54:19Z -> 14:54:19 +07:00
        assert_eq!(format_hms_at(1_797_839_659, 25_200), "14:54:19");
        assert_eq!(format_hms_at(1_797_839_659, 0), "07:54:19");
    }
}

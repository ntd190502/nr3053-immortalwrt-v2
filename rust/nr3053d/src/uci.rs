use std::fs;
use std::process::Command;

fn unquote(val: &str) -> &str {
    let t = val.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\'')) || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Pure-Rust UCI config reader for `/etc/config/<pkg>` (`pkg.section.option` or `pkg.@type[0].option`).
pub fn parse_uci_value(content: &str, section: &str, option: Option<&str>) -> Option<String> {
    let (want_anon_type, want_idx) = if let Some(rest) = section.strip_prefix('@') {
        let lb = rest.find('[')?;
        let rb = rest.find(']')?;
        let stype = &rest[..lb];
        let idx: usize = rest[lb + 1..rb].parse().ok()?;
        (Some(stype), idx)
    } else {
        (None, 0)
    };

    let mut cur_matches = false;
    let mut anon_seen = 0usize;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            let mut parts = rest.split_whitespace();
            let stype = parts.next().unwrap_or("");
            let sname = parts.next().map(unquote);

            if let Some(want_t) = want_anon_type {
                if stype == want_t {
                    cur_matches = anon_seen == want_idx;
                    anon_seen += 1;
                } else {
                    cur_matches = false;
                }
            } else {
                cur_matches = sname == Some(section);
            }

            if cur_matches && option.is_none() {
                return Some(stype.to_string());
            }
            continue;
        }

        if cur_matches {
            if let Some(want_opt) = option {
                if let Some(rest) = line.strip_prefix("option ") {
                    let mut parts = rest.splitn(2, char::is_whitespace);
                    let k = parts.next().unwrap_or("").trim();
                    let v = parts.next().map(unquote).unwrap_or("");
                    if k == want_opt {
                        return if v.is_empty() {
                            None
                        } else {
                            Some(v.to_string())
                        };
                    }
                }
            }
        }
    }
    None
}

pub fn get(key: &str) -> Option<String> {
    let mut parts = key.split('.');
    let pkg = parts.next()?;
    let sec = parts.next()?;
    let opt = parts.next();

    if parts.next().is_none() {
        let path = format!("/etc/config/{pkg}");
        if let Ok(content) = fs::read_to_string(&path) {
            return parse_uci_value(&content, sec, opt);
        }
    }

    let out = Command::new("uci").args(["-q", "get", key]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

pub fn get_or_default(key: &str, default: &str) -> String {
    get(key).unwrap_or_else(|| default.to_string())
}

pub fn set(key: &str, value: &str) -> bool {
    let kv = format!("{key}={value}");
    Command::new("uci")
        .args(["set", &kv])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn commit(config: &str) -> bool {
    Command::new("uci")
        .args(["commit", config])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn get_role() -> String {
    match get("system.@system[0].nr3053_role").as_deref() {
        Some("ap") => "ap".to_string(),
        _ => "router".to_string(),
    }
}

pub fn get_stealth_led() -> bool {
    matches!(get("system.@system[0].stealth_led").as_deref(), Some("1"))
}

pub fn get_gpio14_mode() -> String {
    match get("system.@system[0].gpio14_mode").as_deref() {
        Some("usb_5v") => "usb_5v".to_string(),
        Some("fan_auto") => "fan_auto".to_string(),
        _ => "off".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uci_parser_reads_named_and_anonymous_sections() {
        let cfg = "\
config system
\toption hostname 'NR3053'
\toption nr3053_role 'router'
\toption gpio14_mode \"fan_auto\"

config global 'global'
\toption hnat '1'
\toption hqos '0'
";
        assert_eq!(
            parse_uci_value(cfg, "@system[0]", Some("hostname")).as_deref(),
            Some("NR3053")
        );
        assert_eq!(
            parse_uci_value(cfg, "@system[0]", Some("gpio14_mode")).as_deref(),
            Some("fan_auto")
        );
        assert_eq!(
            parse_uci_value(cfg, "global", None).as_deref(),
            Some("global")
        );
        assert_eq!(
            parse_uci_value(cfg, "global", Some("hqos")).as_deref(),
            Some("0")
        );
        assert_eq!(parse_uci_value(cfg, "missing", Some("hqos")), None);
    }
}

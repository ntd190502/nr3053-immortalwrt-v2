use std::process::Command;

pub fn get(key: &str) -> Option<String> {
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
        Some("pwm_auto") => "pwm_auto".to_string(),
        _ => "off".to_string(),
    }
}

use std::fs::{self, File};
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::monitor;

const GPIOCHIP_PATH: &str = "/dev/gpiochip0";
const GPIO14_LINE: u32 = 14;
const SYSFS_GPIO_LEGACY: u32 = 526;
const SENSOR_PATH: &str = "/sys/class/thermal/thermal_zone0/temp";

const PWM_CHIP: &str = "/sys/class/pwm/pwmchip0";
const PWM_CH: &str = "/sys/class/pwm/pwmchip0/pwm0";
const PWM_PERIOD_NS: u32 = 40_000; // 25 kHz quiet fan frequency

const TEMP_ON_MC: i32 = 50_000;
const TEMP_OFF_MC: i32 = 40_000;
const TEMP_GUARD_HIGH_MC: i32 = 85_000;
const TEMP_GUARD_RECOVER_MC: i32 = 70_000;

const POLL_STEP_MS: u64 = 250;
const POLL_TICKS_PER_CHECK: u32 = 20; // 5s thermal interval, fast shutdown response

// Linux GPIO cdev v2 ABI constants
const GPIO_V2_LINES_MAX: usize = 64;
const GPIO_V2_LINE_NUM_ATTRS_MAX: usize = 10;
const GPIO_V2_LINE_FLAG_OUTPUT: u64 = 1 << 3;
const GPIO_V2_LINE_ATTR_ID_OUTPUT_VALUES: u32 = 2;
const GPIO_V2_GET_LINE_IOCTL: u32 = 0xC250_B407;
const GPIO_V2_LINE_SET_VALUES_IOCTL: u32 = 0xC010_B40F;

#[repr(C)]
#[derive(Clone, Copy)]
struct GpioV2LineValues {
    bits: u64,
    mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GpioV2LineAttribute {
    id: u32,
    padding: u32,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GpioV2LineConfigAttribute {
    attr: GpioV2LineAttribute,
    mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GpioV2LineConfig {
    flags: u64,
    num_attrs: u32,
    padding: [u32; 5],
    attrs: [GpioV2LineConfigAttribute; GPIO_V2_LINE_NUM_ATTRS_MAX],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GpioV2LineRequest {
    offsets: [u32; GPIO_V2_LINES_MAX],
    consumer: [u8; 32],
    config: GpioV2LineConfig,
    num_lines: u32,
    event_buffer_size: u32,
    padding: [u32; 5],
    fd: i32,
}

impl Default for GpioV2LineRequest {
    fn default() -> Self {
        Self {
            offsets: [0; GPIO_V2_LINES_MAX],
            consumer: [0; 32],
            config: GpioV2LineConfig {
                flags: 0,
                num_attrs: 0,
                padding: [0; 5],
                attrs: [GpioV2LineConfigAttribute {
                    attr: GpioV2LineAttribute {
                        id: 0,
                        padding: 0,
                        value: 0,
                    },
                    mask: 0,
                }; GPIO_V2_LINE_NUM_ATTRS_MAX],
            },
            num_lines: 0,
            event_buffer_size: 0,
            padding: [0; 5],
            fd: -1,
        }
    }
}

enum GpioBackend {
    CdevV2 { line_fd: i32 },
    SysfsLegacy { value_path: String },
}

impl GpioBackend {
    fn open(line: u32, initial_high: bool) -> io::Result<Self> {
        match Self::open_cdev_v2(line, initial_high) {
            Ok(dev) => Ok(dev),
            Err(cdev_err) => {
                eprintln!("nr3053d: gpio cdev v2 unavailable ({cdev_err}), trying legacy sysfs");
                Self::open_sysfs_legacy(initial_high)
            }
        }
    }

    fn open_cdev_v2(line: u32, initial_high: bool) -> io::Result<Self> {
        let chip = File::open(GPIOCHIP_PATH)?;
        let mut req = GpioV2LineRequest::default();
        req.offsets[0] = line;
        req.num_lines = 1;
        let label = b"nr3053d";
        req.consumer[..label.len()].copy_from_slice(label);
        req.config.flags = GPIO_V2_LINE_FLAG_OUTPUT;
        req.config.num_attrs = 1;
        req.config.attrs[0] = GpioV2LineConfigAttribute {
            attr: GpioV2LineAttribute {
                id: GPIO_V2_LINE_ATTR_ID_OUTPUT_VALUES,
                padding: 0,
                value: u64::from(initial_high),
            },
            mask: 1,
        };

        let rc = unsafe {
            libc::ioctl(
                chip.as_raw_fd(),
                GPIO_V2_GET_LINE_IOCTL as _,
                &mut req as *mut GpioV2LineRequest,
            )
        };
        if rc < 0 || req.fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::CdevV2 { line_fd: req.fd })
    }

    fn open_sysfs_legacy(initial_high: bool) -> io::Result<Self> {
        let gpio_dir = format!("/sys/class/gpio/gpio{SYSFS_GPIO_LEGACY}");
        if !Path::new(&gpio_dir).exists() {
            fs::write("/sys/class/gpio/export", format!("{SYSFS_GPIO_LEGACY}\n"))?;
        }
        let dir_path = format!("{gpio_dir}/direction");
        fs::write(dir_path, if initial_high { "high\n" } else { "low\n" })?;
        Ok(Self::SysfsLegacy {
            value_path: format!("{gpio_dir}/value"),
        })
    }

    fn set(&self, high: bool) -> io::Result<()> {
        match self {
            Self::CdevV2 { line_fd } => {
                let mut vals = GpioV2LineValues {
                    bits: u64::from(high),
                    mask: 1,
                };
                let rc = unsafe {
                    libc::ioctl(
                        *line_fd,
                        GPIO_V2_LINE_SET_VALUES_IOCTL as _,
                        &mut vals as *mut GpioV2LineValues,
                    )
                };
                if rc < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            }
            Self::SysfsLegacy { value_path } => {
                fs::write(value_path, if high { "1\n" } else { "0\n" })
            }
        }
    }
}

impl Drop for GpioBackend {
    fn drop(&mut self) {
        let _ = self.set(false);
        if let Self::CdevV2 { line_fd } = self {
            if *line_fd >= 0 {
                unsafe {
                    libc::close(*line_fd);
                }
                *line_fd = -1;
            }
        }
    }
}

struct PwmFan {
    active: bool,
    last_duty_pct: u32,
}

impl PwmFan {
    fn open() -> Self {
        if !Path::new(PWM_CH).is_dir() && Path::new(PWM_CHIP).is_dir() {
            let _ = fs::write(format!("{PWM_CHIP}/export"), "0\n");
        }
        if !Path::new(PWM_CH).is_dir() {
            return Self {
                active: false,
                last_duty_pct: 0,
            };
        }
        let _ = fs::write(format!("{PWM_CH}/period"), format!("{PWM_PERIOD_NS}\n"));
        let _ = fs::write(format!("{PWM_CH}/duty_cycle"), "0\n");
        let _ = fs::write(format!("{PWM_CH}/enable"), "1\n");
        Self {
            active: true,
            last_duty_pct: 0,
        }
    }

    fn set_temp(&mut self, temp_mc: i32) {
        if !self.active {
            return;
        }
        let pct = pwm_duty_percent(temp_mc);
        if pct == self.last_duty_pct {
            return;
        }
        let duty_ns = (PWM_PERIOD_NS * pct) / 100;
        if fs::write(format!("{PWM_CH}/duty_cycle"), format!("{duty_ns}\n")).is_ok() {
            self.last_duty_pct = pct;
        }
    }
}

impl Drop for PwmFan {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::write(format!("{PWM_CH}/duty_cycle"), "0\n");
            let _ = fs::write(format!("{PWM_CH}/enable"), "0\n");
        }
    }
}

pub fn pwm_duty_percent(temp_mc: i32) -> u32 {
    if temp_mc >= 60_000 {
        100
    } else if temp_mc >= 50_000 {
        65
    } else if temp_mc >= 40_000 {
        35
    } else {
        0
    }
}

pub fn read_temp_mc() -> i32 {
    fs::read_to_string(SENSOR_PATH)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(0)
}

pub fn force_off() {
    match GpioBackend::open_cdev_v2(GPIO14_LINE, false) {
        Ok(dev) => {
            let _ = dev.set(false);
        }
        Err(_) => {
            let legacy_val = format!("/sys/class/gpio/gpio{SYSFS_GPIO_LEGACY}/value");
            if Path::new(&legacy_val).exists() {
                let _ = fs::write(legacy_val, "0\n");
            }
        }
    }
}

fn check_thermal_guardian(temp_mc: i32, throttled: &mut bool) {
    if !*throttled && temp_mc >= TEMP_GUARD_HIGH_MC {
        *throttled = true;
        let _ = Command::new("logger")
            .args([
                "-p",
                "kern.crit",
                "-t",
                "nr3053d",
                &format!(
                    "Thermal Guardian: SoC {} C >= 85 C, throttling Wi-Fi TX power to 50%",
                    temp_mc / 1000
                ),
            ])
            .status();
        for iface in ["ra0", "rax0"] {
            if Path::new(&format!("/sys/class/net/{iface}")).is_dir() {
                let _ = Command::new("iwpriv")
                    .args([iface, "set", "TxPower=50"])
                    .status();
            }
        }
        monitor::send_emergency_alert(&format!(
            "Thermal Guardian TRIGGERED: SoC {} C >= 85 C (Wi-Fi TX throttled 50%)",
            temp_mc / 1000
        ));
    } else if *throttled && temp_mc > 0 && temp_mc <= TEMP_GUARD_RECOVER_MC {
        *throttled = false;
        let _ = Command::new("logger")
            .args([
                "-p",
                "kern.notice",
                "-t",
                "nr3053d",
                &format!(
                    "Thermal Guardian: SoC cooled to {} C <= 70 C, restoring Wi-Fi TX power to 100%",
                    temp_mc / 1000
                ),
            ])
            .status();
        for iface in ["ra0", "rax0"] {
            if Path::new(&format!("/sys/class/net/{iface}")).is_dir() {
                let _ = Command::new("iwpriv")
                    .args([iface, "set", "TxPower=100"])
                    .status();
            }
        }
    }
}

pub fn run_mode(mode: &str, shutdown: &AtomicBool, is_daemon: bool) {
    let mut gpio_dev: Option<GpioBackend> = None;
    let mut pwm_fan: Option<PwmFan> = None;
    let mut fan_on = false;

    match mode {
        "usb_5v" => match GpioBackend::open(GPIO14_LINE, true) {
            Ok(d) => {
                let _ = d.set(true);
                gpio_dev = Some(d);
            }
            Err(e) => eprintln!("nr3053d: failed to hold GPIO14 HIGH: {e}"),
        },
        "fan_auto" => match GpioBackend::open(GPIO14_LINE, false) {
            Ok(d) => gpio_dev = Some(d),
            Err(e) => eprintln!("nr3053d: failed to initialize GPIO14 fan control: {e}"),
        },
        "pwm_auto" => {
            force_off();
            pwm_fan = Some(PwmFan::open());
        }
        _ => {
            force_off();
            if !is_daemon {
                return;
            }
        }
    }

    if !is_daemon && mode == "off" {
        return;
    }

    let mut throttled = false;
    let mut ticks: u32 = POLL_TICKS_PER_CHECK;
    while !shutdown.load(Ordering::Relaxed) {
        if ticks >= POLL_TICKS_PER_CHECK {
            ticks = 0;
            let temp = read_temp_mc();
            if is_daemon {
                check_thermal_guardian(temp, &mut throttled);
            }
            if mode == "fan_auto" {
                if let Some(ref dev) = gpio_dev {
                    if !fan_on && temp >= TEMP_ON_MC {
                        if dev.set(true).is_ok() {
                            fan_on = true;
                        }
                    } else if fan_on && temp <= TEMP_OFF_MC && dev.set(false).is_ok() {
                        fan_on = false;
                    }
                }
            } else if mode == "pwm_auto" {
                if let Some(ref mut pwm) = pwm_fan {
                    pwm.set_temp(temp);
                }
            }
        }
        thread::sleep(Duration::from_millis(POLL_STEP_MS));
        ticks += 1;
    }
    // Drop drives GPIO14 LOW / disables PWM cleanly
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn gpio_cdev_v2_abi_sizes_match_kernel() {
        assert_eq!(size_of::<GpioV2LineValues>(), 16);
        assert_eq!(size_of::<GpioV2LineAttribute>(), 16);
        assert_eq!(size_of::<GpioV2LineConfigAttribute>(), 24);
        assert_eq!(size_of::<GpioV2LineConfig>(), 272);
        assert_eq!(size_of::<GpioV2LineRequest>(), 592);
    }

    #[test]
    fn pwm_curve_steps_correctly() {
        assert_eq!(pwm_duty_percent(35_000), 0);
        assert_eq!(pwm_duty_percent(40_000), 35);
        assert_eq!(pwm_duty_percent(50_000), 65);
        assert_eq!(pwm_duty_percent(60_000), 100);
    }
}

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const LOG_DIR: &str = "/tmp/log";
const MAX_FILE_BYTES: u64 = 2_097_152; // 2 MiB
const KEEP_BYTES: u64 = 1_048_576; // 1 MiB
const CHECK_INTERVAL_SECS: u64 = 300; // 5 minutes

fn trim_file_in_place(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_file() || meta.len() <= MAX_FILE_BYTES {
        return;
    }

    let start = meta.len().saturating_sub(KEEP_BYTES);
    let mut tail = Vec::with_capacity(KEEP_BYTES as usize);
    {
        let Ok(mut f) = File::open(path) else {
            return;
        };
        if f.seek(SeekFrom::Start(start)).is_err() {
            return;
        }
        if f.read_to_end(&mut tail).is_err() {
            return;
        }
    }

    if let Ok(mut f) = OpenOptions::new().write(true).truncate(true).open(path) {
        let _ = f.write_all(&tail);
    }
}

fn scan_dir(dir: &Path, depth: u8) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() {
            trim_file_in_place(&path);
        } else if ft.is_dir() && depth < 1 {
            scan_dir(&path, depth + 1);
        }
    }
}

pub fn run_logguard(shutdown: &AtomicBool) {
    let log_path = Path::new(LOG_DIR);
    while !shutdown.load(Ordering::Relaxed) {
        if log_path.is_dir() {
            scan_dir(log_path, 0);
        }
        for _ in 0..CHECK_INTERVAL_SECS {
            if shutdown.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
    }
}

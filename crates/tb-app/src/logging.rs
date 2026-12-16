//! Minimal file logger for the UI: `%LOCALAPPDATA%\Trackbane\logs\trackbane.log`
//! (rotated to `trackbane.log.1` when it exceeds 2 MB).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static LOG_FILE: OnceLock<Mutex<Option<fs::File>>> = OnceLock::new();

pub fn log_dir() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_STATE_HOME").map(PathBuf::from))
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("state"))
        })
        .unwrap_or_else(std::env::temp_dir);
    Some(base.join("Trackbane").join("logs"))
}

pub fn log_file_path() -> Option<PathBuf> {
    log_dir().map(|dir| dir.join("trackbane.log"))
}

fn open_log() -> Option<fs::File> {
    let dir = log_dir()?;
    fs::create_dir_all(&dir).ok()?;
    let path = dir.join("trackbane.log");
    if let Ok(metadata) = fs::metadata(&path) {
        if metadata.len() > 2 * 1024 * 1024 {
            let old = dir.join("trackbane.log.1");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(&path, &old);
        }
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()
}

pub fn log(level: &str, message: &str) {
    let file = LOG_FILE.get_or_init(|| Mutex::new(open_log()));
    let line = format!("[{}] [{level}] {message}\n", timestamp_utc());
    if let Ok(mut guard) = file.lock() {
        if let Some(file) = guard.as_mut() {
            let _ = file.write_all(line.as_bytes());
            let _ = file.flush();
        }
    }
}

pub fn info(message: impl AsRef<str>) {
    log("INFO", message.as_ref());
}

pub fn warn(message: impl AsRef<str>) {
    log("WARN", message.as_ref());
}

pub fn error(message: impl AsRef<str>) {
    log("ERROR", message.as_ref());
}

/// UTC timestamp `YYYY-MM-DDTHH:MM:SSZ`.
fn timestamp_utc() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = (seconds / 86_400) as i64;
    let time_of_day = seconds % 86_400;
    let hours = time_of_day / 3_600;
    let minutes = (time_of_day % 3_600) / 60;
    let secs = time_of_day % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{secs:02}Z")
}

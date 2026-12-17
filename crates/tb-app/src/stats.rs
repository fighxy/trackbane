//! Local blocked-tracker statistics (daily buckets), persistence and export/import.
//!
//! Data is stored on the computer only: `%LOCALAPPDATA%\Trackbane\stats.json` (aggregated by
//! local day + host) and `%LOCALAPPDATA%\Trackbane\exports\*.json` for export files. Nothing is
//! uploaded anywhere. Uninstalling/reinstalling Trackbane does not remove `%LOCALAPPDATA%\
//! Trackbane`, so the profile, rules and statistics survive.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tb_engine::TrackerInfo;

use crate::profile::HardwareProfile;

pub const STATS_EXPORT_FORMAT: &str = "trackbane-stats-export";
pub const STATS_EXPORT_VERSION: u32 = 1;
/// Keep roughly 13 months of daily buckets.
pub const MAX_STORED_DAYS: usize = 400;

fn default_version() -> u32 {
    1
}

pub fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStat {
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub tracker: Option<TrackerInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayStats {
    #[serde(default)]
    pub blocked: u64,
    #[serde(default)]
    pub hosts: BTreeMap<String, HostStat>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerStats {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub total_blocked: u64,
    /// Keyed by local date `YYYY-MM-DD`.
    #[serde(default)]
    pub days: BTreeMap<String, DayStats>,
}

impl Default for TrackerStats {
    fn default() -> Self {
        Self {
            version: 1,
            created_at_ms: 0,
            updated_at_ms: 0,
            total_blocked: 0,
            days: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsPeriod {
    Day,
    Week,
    Month,
}

impl StatsPeriod {
    pub fn label(self) -> &'static str {
        match self {
            StatsPeriod::Day => "День",
            StatsPeriod::Week => "Неделя",
            StatsPeriod::Month => "Месяц",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            StatsPeriod::Day => "сегодня",
            StatsPeriod::Week => "последние 7 дней",
            StatsPeriod::Month => "последние 30 дней",
        }
    }

    pub fn days_back(self) -> i64 {
        match self {
            StatsPeriod::Day => 0,
            StatsPeriod::Week => 6,
            StatsPeriod::Month => 29,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAggregate {
    pub host: String,
    pub count: u64,
    pub tracker: Option<TrackerInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsSummary {
    pub total_blocked: u64,
    pub active_days: usize,
    pub unique_hosts: usize,
    pub hosts: Vec<HostAggregate>,
}

impl TrackerStats {
    /// Record one blocked request on local day `day` (`YYYY-MM-DD`).
    pub fn record_blocked(
        &mut self,
        day: &str,
        timestamp_ms: u64,
        host: &str,
        tracker: Option<&TrackerInfo>,
    ) {
        if self.created_at_ms == 0 {
            self.created_at_ms = timestamp_ms;
        }
        self.updated_at_ms = self.updated_at_ms.max(timestamp_ms);
        self.total_blocked = self.total_blocked.saturating_add(1);
        let day_entry = self.days.entry(day.to_owned()).or_default();
        day_entry.blocked = day_entry.blocked.saturating_add(1);
        let host_key = if host.is_empty() { "(unknown)" } else { host };
        let host_entry = day_entry
            .hosts
            .entry(host_key.to_owned())
            .or_insert_with(|| HostStat {
                count: 0,
                tracker: None,
            });
        host_entry.count = host_entry.count.saturating_add(1);
        if let Some(tracker) = tracker {
            host_entry.tracker = Some(tracker.clone());
        }
        self.prune();
    }

    fn prune(&mut self) {
        while self.days.len() > MAX_STORED_DAYS {
            self.days.pop_first();
        }
    }

    pub fn normalize(mut self) -> Self {
        if self.version == 0 {
            self.version = 1;
        }
        self.days
            .retain(|_, day| day.blocked > 0 || !day.hosts.is_empty());
        self.prune();
        self
    }

    /// Aggregate blocked counts for `period` (relative to local `today_days`).
    pub fn summary(&self, period: StatsPeriod, today_days: i64) -> StatsSummary {
        let start_key = date_key(today_days - period.days_back());
        let end_key = date_key(today_days);
        let mut total_blocked = 0u64;
        let mut active_days = 0usize;
        let mut hosts: BTreeMap<String, HostAggregate> = BTreeMap::new();
        for (_, day) in self.days.range(start_key..=end_key) {
            active_days += 1;
            total_blocked = total_blocked.saturating_add(day.blocked);
            for (host, stat) in &day.hosts {
                let entry = hosts.entry(host.clone()).or_insert_with(|| HostAggregate {
                    host: host.clone(),
                    count: 0,
                    tracker: None,
                });
                entry.count = entry.count.saturating_add(stat.count);
                if stat.tracker.is_some() {
                    entry.tracker = stat.tracker.clone();
                }
            }
        }
        let mut hosts: Vec<HostAggregate> = hosts.into_values().collect();
        hosts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.host.cmp(&b.host)));
        StatsSummary {
            total_blocked,
            active_days,
            unique_hosts: hosts.len(),
            hosts,
        }
    }

    /// Blocked counts for the last `days` local days, oldest first, including zero days.
    pub fn daily_counts(&self, today_days: i64, days: usize) -> Vec<(String, u64)> {
        let days = days.max(1);
        (0..days)
            .map(|offset| {
                let key = date_key(today_days - (days as i64 - 1 - offset as i64));
                let count = self.days.get(&key).map(|day| day.blocked).unwrap_or(0);
                (key, count)
            })
            .collect()
    }

    /// Merge another stats set into this one (counts are summed per day and host).
    pub fn merge_from(&mut self, other: &TrackerStats) {
        for (day, other_day) in &other.days {
            let target = self.days.entry(day.clone()).or_default();
            target.blocked = target.blocked.saturating_add(other_day.blocked);
            for (host, other_host) in &other_day.hosts {
                let entry = target
                    .hosts
                    .entry(host.clone())
                    .or_insert_with(|| HostStat {
                        count: 0,
                        tracker: None,
                    });
                entry.count = entry.count.saturating_add(other_host.count);
                if other_host.tracker.is_some() {
                    entry.tracker = other_host.tracker.clone();
                }
            }
        }
        if other.created_at_ms > 0 {
            self.created_at_ms = match self.created_at_ms {
                0 => other.created_at_ms,
                current => current.min(other.created_at_ms),
            };
        }
        self.updated_at_ms = self.updated_at_ms.max(other.updated_at_ms);
        self.total_blocked = self
            .days
            .values()
            .fold(0u64, |acc, day| acc.saturating_add(day.blocked));
        self.version = self.version.max(other.version).max(1);
        self.prune();
    }
}

/// Export payload: local profile snapshot + all accumulated statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsExport {
    pub format: String,
    pub version: u32,
    pub exported_at_ms: u64,
    pub profile: HardwareProfile,
    pub stats: TrackerStats,
}

pub fn encode_export(
    profile: &HardwareProfile,
    stats: &TrackerStats,
    exported_at_ms: u64,
) -> Result<String, String> {
    let export = StatsExport {
        format: STATS_EXPORT_FORMAT.to_owned(),
        version: STATS_EXPORT_VERSION,
        exported_at_ms,
        profile: profile.clone(),
        stats: stats.clone(),
    };
    serde_json::to_string_pretty(&export).map_err(|err| err.to_string())
}

pub fn decode_export(text: &str) -> Result<StatsExport, String> {
    let export: StatsExport = serde_json::from_str(text).map_err(|err| err.to_string())?;
    if export.format != STATS_EXPORT_FORMAT {
        return Err(format!(
            "неизвестный формат файла: {} (ожидается {})",
            export.format, STATS_EXPORT_FORMAT
        ));
    }
    if export.version != STATS_EXPORT_VERSION {
        return Err(format!(
            "неподдерживаемая версия экспорта: {}",
            export.version
        ));
    }
    Ok(StatsExport {
        format: export.format,
        version: export.version,
        exported_at_ms: export.exported_at_ms,
        profile: export.profile,
        stats: export.stats.normalize(),
    })
}

pub fn data_dir() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_DATA_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .unwrap_or_else(std::env::temp_dir);
    Some(base.join("Trackbane"))
}

pub fn stats_file_path() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("stats.json"))
}

pub fn exports_dir() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("exports"))
}

pub fn load_stats() -> (TrackerStats, Option<String>) {
    let Some(path) = stats_file_path() else {
        return (TrackerStats::default(), None);
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<TrackerStats>(&text) {
            Ok(stats) => (stats.normalize(), None),
            Err(err) => (
                TrackerStats::default(),
                Some(format!(
                    "Файл статистики повреждён ({}): {err}. Начата новая статистика.",
                    path.display()
                )),
            ),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (TrackerStats::default(), None),
        Err(err) => (
            TrackerStats::default(),
            Some(format!("Не удалось прочитать статистику: {err}")),
        ),
    }
}

pub fn save_stats(stats: &TrackerStats) -> Result<(), String> {
    let path =
        stats_file_path().ok_or_else(|| "Не удалось определить путь для stats.json".to_owned())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Не удалось создать {}: {err}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(stats).map_err(|err| err.to_string())?;
    std::fs::write(&path, text)
        .map_err(|err| format!("Не удалось сохранить {}: {err}", path.display()))
}

/// Write an export file into `%LOCALAPPDATA%\Trackbane\exports\` and return its path.
pub fn write_export(
    profile: &HardwareProfile,
    stats: &TrackerStats,
    now_ms: u64,
) -> Result<PathBuf, String> {
    let dir = exports_dir().ok_or_else(|| "Не удалось определить папку экспорта".to_owned())?;
    std::fs::create_dir_all(&dir)
        .map_err(|err| format!("Не удалось создать {}: {err}", dir.display()))?;
    let text = encode_export(profile, stats, now_ms)?;
    let stamp = compact_local_timestamp();
    let mut path = dir.join(format!("trackbane-stats-{stamp}.json"));
    if path.exists() {
        for suffix in 1..1000 {
            let candidate = dir.join(format!("trackbane-stats-{stamp}-{suffix}.json"));
            if !candidate.exists() {
                path = candidate;
                break;
            }
        }
    }
    std::fs::write(&path, text)
        .map_err(|err| format!("Не удалось записать {}: {err}", path.display()))?;
    Ok(path)
}

/// Newest `.json` file in the exports folder (used when the import path is left empty).
pub fn latest_export_path() -> Option<PathBuf> {
    let dir = exports_dir()?;
    let entries = std::fs::read_dir(dir).ok()?;
    entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .max_by(|a, b| a.file_name().cmp(&b.file_name()))
}

// ---------------------------------------------------------------------- Date/time helpers

/// Days since 1970-01-01 from a civil date (Howard Hinnant's algorithm).
pub fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = i64::from(year) - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month = i64::from(month);
    let day = i64::from(day);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date `(year, month, day)` from days since 1970-01-01.
pub fn civil_from_days(days: i64) -> (i32, u32, u32) {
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
    (year as i32, month as u32, day as u32)
}

pub fn date_key(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(windows)]
fn local_now_parts() -> (i32, u32, u32, u32, u32, u32) {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    unsafe { GetLocalTime(&mut st) };
    (
        i32::from(st.wYear),
        u32::from(st.wMonth),
        u32::from(st.wDay),
        u32::from(st.wHour),
        u32::from(st.wMinute),
        u32::from(st.wSecond),
    )
}

#[cfg(not(windows))]
fn local_now_parts() -> (i32, u32, u32, u32, u32, u32) {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = (seconds / 86_400) as i64;
    let time_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    (
        year,
        month,
        day,
        (time_of_day / 3_600) as u32,
        ((time_of_day % 3_600) / 60) as u32,
        (time_of_day % 60) as u32,
    )
}

pub fn local_today_days() -> i64 {
    let (year, month, day, _, _, _) = local_now_parts();
    days_from_civil(year, month, day)
}

pub fn today_key() -> String {
    date_key(local_today_days())
}

pub fn compact_local_timestamp() -> String {
    let (year, month, day, hour, minute, second) = local_now_parts();
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tb_engine::TrackerInfo;

    fn tracker() -> TrackerInfo {
        TrackerInfo {
            pattern_key: "yandex_metrika".to_owned(),
            pattern_name: "Yandex Metrika".to_owned(),
            category_key: "site_analytics".to_owned(),
            category_name: "Analytics".to_owned(),
            organization: Some("Yandex".to_owned()),
        }
    }

    fn sample_stats() -> TrackerStats {
        let mut stats = TrackerStats::default();
        stats.record_blocked("2026-12-15", 1_000, "mc.yandex.ru", Some(&tracker()));
        stats.record_blocked("2026-12-15", 2_000, "mc.yandex.ru", Some(&tracker()));
        stats.record_blocked("2026-12-16", 3_000, "top.mail.ru", None);
        stats
    }

    #[test]
    fn date_conversions_roundtrip() {
        for (y, m, d) in [
            (1970, 1, 1),
            (2000, 2, 29),
            (2026, 12, 17),
            (2024, 3, 1),
            (1999, 12, 31),
        ] {
            let days = days_from_civil(y, m, d);
            assert_eq!(civil_from_days(days), (y, m, d));
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(date_key(0), "1970-01-01");
    }

    #[test]
    fn records_and_summarizes_by_period() {
        let stats = sample_stats();
        assert_eq!(stats.total_blocked, 3);
        assert_eq!(stats.days["2026-12-15"].blocked, 2);

        let today = days_from_civil(2026, 12, 16);
        let day = stats.summary(StatsPeriod::Day, today);
        assert_eq!(day.total_blocked, 1);
        assert_eq!(day.hosts.len(), 1);
        assert_eq!(day.hosts[0].host, "top.mail.ru");

        let week = stats.summary(StatsPeriod::Week, today);
        assert_eq!(week.total_blocked, 3);
        assert_eq!(week.unique_hosts, 2);
        assert_eq!(week.active_days, 2);
        assert_eq!(week.hosts[0].host, "mc.yandex.ru");
        assert_eq!(week.hosts[0].count, 2);
        assert_eq!(
            week.hosts[0]
                .tracker
                .as_ref()
                .map(|t| t.pattern_key.as_str()),
            Some("yandex_metrika")
        );

        // 30 days back: 2026-12-16 minus 29 days is 2026-11-17, both days included.
        let month = stats.summary(StatsPeriod::Month, today);
        assert_eq!(month.total_blocked, 3);

        // A day earlier than the Month window excludes December data.
        let old_today = days_from_civil(2027, 2, 1);
        assert_eq!(stats.summary(StatsPeriod::Day, old_today).total_blocked, 0);

        let daily = stats.daily_counts(today, 3);
        assert_eq!(daily.len(), 3);
        assert_eq!(daily[1], ("2026-12-15".to_owned(), 2));
        assert_eq!(daily[2], ("2026-12-16".to_owned(), 1));
    }

    #[test]
    fn merge_sums_counts_and_recomputes_total() {
        let mut target = sample_stats();
        let mut other = TrackerStats::default();
        other.record_blocked("2026-12-15", 5_000, "mc.yandex.ru", Some(&tracker()));
        other.record_blocked("2026-12-16", 6_000, "ads.vk.com", None);
        target.merge_from(&other);
        assert_eq!(target.total_blocked, 5);
        assert_eq!(target.days["2026-12-15"].hosts["mc.yandex.ru"].count, 3);
        assert_eq!(target.days["2026-12-16"].hosts["ads.vk.com"].count, 1);

        // Merging the same export twice doubles the imported bucket (plain additive merge).
        let mut again = sample_stats();
        again.merge_from(&sample_stats());
        assert_eq!(again.days["2026-12-15"].blocked, 4);
    }

    #[test]
    fn export_roundtrip_and_validation() {
        let profile = HardwareProfile {
            profile_id: "0123456789abcdef0123456789abcdef".to_owned(),
            computer_name: "TEST-PC".to_owned(),
            os_name: "Windows Test".to_owned(),
            architecture: "x86_64".to_owned(),
            cpu: "Test CPU".to_owned(),
            cpu_logical_cores: 4,
            ram_total_mb: 8192,
            first_seen_ms: 1000,
            last_seen_ms: 2000,
        };
        let stats = sample_stats();
        let text = encode_export(&profile, &stats, 42).expect("encode");
        let decoded = decode_export(&text).expect("decode");
        assert_eq!(decoded.format, STATS_EXPORT_FORMAT);
        assert_eq!(decoded.profile, profile);
        assert_eq!(decoded.stats, stats);

        let bad_format = text.replace(STATS_EXPORT_FORMAT, "something-else");
        assert!(decode_export(&bad_format).is_err());
        assert!(decode_export("not json").is_err());
    }

    #[test]
    fn pruning_keeps_bounded_days() {
        let mut stats = TrackerStats::default();
        for offset in 0..(MAX_STORED_DAYS as i64 + 10) {
            let day = date_key(offset);
            stats.record_blocked(&day, offset as u64, "example.com", None);
        }
        assert_eq!(stats.days.len(), MAX_STORED_DAYS);
    }
}

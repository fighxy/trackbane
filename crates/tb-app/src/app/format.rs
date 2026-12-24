//! Formatting and text-matching helpers shared by the screens.

use std::path::Path;

use tb_activity::RequestRecord;
use tb_engine::{Action, MatchReason, Policy, SkipReason, TrackerInfo};

pub(super) fn open_in_explorer(path: &Path) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
}

pub(super) fn category_title_ru(key: &str, fallback: &str) -> String {
    match key {
        "advertising" => "Реклама".to_owned(),
        "audio_video_player" => "Аудио и видео".to_owned(),
        "consent" => "Cookie-согласия".to_owned(),
        "customer_interaction" => "Виджеты и поддержка".to_owned(),
        "extensions" => "Расширения".to_owned(),
        "hosting" => "Хостинг и CDN".to_owned(),
        "misc" => "Прочее".to_owned(),
        "pornvertising" => "Adult-реклама".to_owned(),
        "site_analytics" => "Аналитика сайтов".to_owned(),
        "social_media" => "Соцсети".to_owned(),
        "utilities" => "Утилиты".to_owned(),
        "windows_telemetry" => "Телеметрия Windows".to_owned(),
        "ru_trackers" => "Российские трекеры".to_owned(),
        "user_rules" => "Пользовательские правила".to_owned(),
        _ => fallback.to_owned(),
    }
}

pub(super) fn category_description_ru(key: &str, fallback: &str) -> String {
    let text = match key {
        "advertising" => "Рекламные сети, ретаргетинг и рекламные идентификаторы",
        "audio_video_player" => "Медиаплееры и аналитика воспроизведения",
        "consent" => "Скрипты окон согласия и управления cookies",
        "customer_interaction" => "Онлайн-чаты, колл-трекинг и виджеты поддержки",
        "extensions" => "Сервисы и аналитика браузерных расширений",
        "hosting" => "Хостинг и серверная инфраструктура",
        "misc" => "Прочие нераспределённые трекеры",
        "pornvertising" => "Рекламные сети для сайтов категории 18+",
        "site_analytics" => "Счётчики посещаемости и веб-аналитика",
        "social_media" => "Кнопки соцсетей, пиксели и сбор аудиторий",
        "utilities" => "Вспомогательные веб-скрипты и сервисы",
        _ => return fallback.to_owned(),
    };
    text.to_owned()
}

pub(super) fn describe_tracker(tracker: Option<&TrackerInfo>) -> String {
    match tracker {
        None => "Трекер не определён".to_owned(),
        Some(tracker) => match &tracker.organization {
            Some(organization) => {
                format!("{} · {}", tracker.pattern_name, organization)
            }
            None => tracker.pattern_name.clone(),
        },
    }
}

pub(super) fn describe_skip(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::CategoryNotBlocked => "Категория разрешена",
        SkipReason::DomainExcluded => "Домен исключён профилем",
        SkipReason::UserAllowed => "Пользовательское правило",
    }
}

pub(super) fn format_time_ms(timestamp_ms: u64) -> String {
    let ms = timestamp_ms % 86_400_000;
    let hours = ms / 3_600_000;
    let minutes = (ms / 60_000) % 60;
    let seconds = (ms / 1_000) % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

pub(super) fn format_datetime_utc_ms(timestamp_ms: u64) -> String {
    let total_seconds = timestamp_ms / 1_000;
    let days = (total_seconds / 86_400) as i64;
    let time_of_day = total_seconds % 86_400;
    let (year, month, day) = crate::stats::civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        time_of_day / 3_600,
        (time_of_day % 3_600) / 60,
    )
}

pub(super) fn format_ram(mb: u64) -> String {
    if mb == 0 {
        return "—".to_owned();
    }
    if mb >= 1024 {
        let tenths = (mb * 10 + 512) / 1024;
        if tenths % 10 == 0 {
            format!("{} ГБ", tenths / 10)
        } else {
            format!("{}.{} ГБ", tenths / 10, tenths % 10)
        }
    } else {
        format!("{mb} МБ")
    }
}

pub(super) fn block_rate(blocked: u64, allowed: u64) -> String {
    let total = blocked + allowed;
    if total == 0 {
        return "—".to_owned();
    }
    format!("{:.1}%", (blocked as f64 / total as f64) * 100.0)
}

pub(super) fn policy_profile_name(policy: &Policy) -> &'static str {
    if policy == &Policy::balanced() {
        "Баланс"
    } else if policy == &Policy::strict() {
        "Строгий"
    } else {
        "Свой профиль"
    }
}

pub(super) fn query_matches(query: &str, fields: &[&str]) -> bool {
    let query = query.trim().to_lowercase();
    query.is_empty()
        || fields
            .iter()
            .any(|field| field.to_lowercase().contains(&query))
}

pub(super) fn event_details(record: &RequestRecord) -> String {
    let event = &record.event;
    let mut parts = Vec::new();
    if let Some(tracker) = &event.tracker {
        parts.push(tracker.pattern_name.clone());
    }
    if let Some(matched) = &event.matched {
        let label = match event.match_reason {
            Some(MatchReason::Domain) => "домен",
            Some(MatchReason::UrlFilter) => "фильтр",
            None => "совпадение",
        };
        parts.push(format!("{label}: {matched}"));
    }
    if let Some(skip) = event.skip_reason {
        parts.push(describe_skip(skip).to_owned());
    }
    if let Some(url) = &event.url {
        parts.push(url.clone());
    } else if let Some(port) = event.port {
        if port != 443 && port != 53 {
            parts.push(format!("порт {port}"));
        }
    }
    if parts.is_empty() {
        match event.action {
            Action::Block => "Совпадение с правилом фильтрации".to_owned(),
            Action::Allow => "Разрешено политикой".to_owned(),
        }
    } else {
        parts.join(" · ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_rate_handles_empty_and_mixed_totals() {
        assert_eq!(block_rate(0, 0), "—");
        assert_eq!(block_rate(1, 3), "25.0%");
        assert_eq!(block_rate(5, 0), "100.0%");
    }

    #[test]
    fn profile_and_ram_labels_are_human_readable() {
        assert_eq!(policy_profile_name(&Policy::balanced()), "Баланс");
        assert_eq!(policy_profile_name(&Policy::strict()), "Строгий");
        let mut custom = Policy::balanced();
        custom.allow_category("advertising");
        assert_eq!(policy_profile_name(&custom), "Свой профиль");
        assert_eq!(format_ram(16384), "16 ГБ");
        assert_eq!(format_ram(12288), "12 ГБ");
        assert_eq!(format_ram(512), "512 МБ");
        assert!(category_description_ru("advertising", "fallback").contains("Рекламные"));
        assert_eq!(category_description_ru("unknown", "fallback"), "fallback");
    }

    #[test]
    fn query_matching_is_case_insensitive_and_trims_input() {
        assert!(query_matches("  CHROME ", &["chrome.exe", "10.0.0.1"]));
        assert!(query_matches("104", &["chrome.exe", "PID 4104"]));
        assert!(!query_matches("firefox", &["chrome.exe", "PID 4104"]));
    }
}

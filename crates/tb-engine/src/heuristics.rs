//! Hostname/URL heuristics for spotting analytics and tracking endpoints that are not (yet)
//! present in the trackerdb or user rules.
//!
//! The heuristics are intentionally simple and explainable: they look at hostname labels for
//! common analytics/telemetry vocabulary (`analytics`, `telemetry`, `tracking`, `pixel`,
//! `collect`, `metrics`, `stats`, vendor names, ...) and add extra weight for tracking-style URL
//! paths/query parameters when a URL is available. Only unknown, allowed hosts are scored by the
//! UI, so the result is a review queue of candidates the user can block (adding a persistent user
//! rule) or allow.

use serde::{Deserialize, Serialize};
use tb_data::normalize_host;

/// Minimum score for a host/request to be reported as suspicious candidate.
pub const SUSPICION_THRESHOLD: u8 = 35;

/// Assessment of a host or request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspicionAssessment {
    /// 0..=100, always `>= SUSPICION_THRESHOLD` when returned by the public helpers.
    pub score: u8,
    /// Human-readable signals that contributed to the score.
    pub signals: Vec<String>,
}

/// Substrings inside a hostname label that strongly indicate tracking/analytics. Weight 45.
const STRONG_MARKERS: &[(&str, &str)] = &[
    ("analytic", "analytics"),
    ("telemetry", "telemetry"),
    ("metrika", "metrika"),
    ("metrica", "metrika"),
    ("mytracker", "mytracker"),
    ("apptracer", "apptracer"),
    ("mytarget", "mytarget"),
    ("mediascope", "mediascope"),
    ("adfox", "adfox"),
    ("adriver", "adriver"),
    ("soloway", "soloway"),
    ("rutarget", "rutarget"),
    ("relap", "relap"),
    ("smi2", "smi2"),
    ("calltouch", "calltouch"),
    ("roistat", "roistat"),
    ("carrotquest", "carrotquest"),
    ("retailrocket", "retailrocket"),
    ("track", "tracking"),
    ("adserver", "adserver"),
    ("adservice", "adservice"),
    ("adsystem", "adsystem"),
    ("adtech", "adtech"),
    ("advert", "advertising"),
    ("remarketing", "remarketing"),
    ("retarget", "retargeting"),
    ("attribution", "attribution"),
    ("pixel", "pixel"),
    ("beacon", "beacon"),
    ("tagmanager", "tag manager"),
    ("gtag", "gtag"),
    ("mixpanel", "mixpanel"),
    ("amplitude", "amplitude"),
    ("hotjar", "hotjar"),
    ("fullstory", "fullstory"),
    ("mouseflow", "mouseflow"),
    ("smartlook", "smartlook"),
    ("logrocket", "logrocket"),
    ("sessioncam", "sessioncam"),
    ("inspectlet", "inspectlet"),
    ("luckyorange", "luckyorange"),
    ("clicktale", "clicktale"),
    ("webtrends", "webtrends"),
    ("omniture", "omniture"),
    ("sitecatalyst", "sitecatalyst"),
    ("appsflyer", "appsflyer"),
    ("kochava", "kochava"),
    ("posthog", "posthog"),
    ("matomo", "matomo"),
    ("piwik", "piwik"),
    ("countly", "countly"),
    ("clarity", "clarity"),
    ("adform", "adform"),
    ("criteo", "criteo"),
];

/// Hostname label tokens (exact match after splitting on `-`, `_` and digits) with weight 35.
const HIGH_TOKENS: &[&str] = &[
    "stat",
    "stats",
    "statistic",
    "statistics",
    "metric",
    "metrics",
    "counter",
    "counters",
    "collect",
    "collector",
    "collection",
    "collecting",
    "measure",
    "measurement",
    "measurements",
    "conversion",
    "conversions",
    "impression",
    "impressions",
    "audience",
    "audiences",
    "ads",
    "ad",
    "advert",
    "adverts",
    "advertising",
    "promo",
    "promos",
    "gtm",
    "tagmanager",
];

/// Weaker label tokens with weight 20; two of them are enough to cross the threshold.
const MEDIUM_TOKENS: &[&str] = &[
    "event",
    "events",
    "log",
    "logs",
    "logging",
    "monitor",
    "monitoring",
    "tag",
    "tags",
    "click",
    "clicks",
    "report",
    "reports",
    "insight",
    "insights",
    "session",
    "sessions",
    "data",
];

/// URL path/query markers adding 20 points each when a URL is known.
const URL_MARKERS: &[(&str, &str)] = &[
    ("/collect", "/collect"),
    ("/track", "/track"),
    ("/pixel", "/pixel"),
    ("/beacon", "/beacon"),
    ("/analytics", "/analytics"),
    ("/telemetry", "/telemetry"),
    ("/metrics", "/metrics"),
    ("/gtag", "/gtag"),
    ("/gtm", "/gtm"),
    ("/pageview", "/pageview"),
    ("/impression", "/impression"),
    ("utm_", "utm_"),
    ("gclid=", "gclid"),
    ("fbclid=", "fbclid"),
    ("yclid=", "yclid"),
    ("msclkid=", "msclkid"),
    ("mc_eid=", "mc_eid"),
    ("_ga=", "_ga"),
];

/// Score a bare hostname. Returns `Some` only when the score reaches [`SUSPICION_THRESHOLD`].
pub fn assess_host(host: &str) -> Option<SuspicionAssessment> {
    let (score, signals) = evaluate(host, None)?;
    (score >= SUSPICION_THRESHOLD).then_some(SuspicionAssessment { score, signals })
}

/// Score a hostname together with an optional URL (path/query heuristics).
pub fn assess_request(host: &str, url: Option<&str>) -> Option<SuspicionAssessment> {
    let (score, signals) = evaluate(host, url)?;
    (score >= SUSPICION_THRESHOLD).then_some(SuspicionAssessment { score, signals })
}

/// Returns `(score, signals)` where `None` means the input is not a valid hostname.
fn evaluate(host: &str, url: Option<&str>) -> Option<(u8, Vec<String>)> {
    let host = normalize_host(host)?;
    if !host.contains('.') {
        return None;
    }
    let mut score: u16 = 0;
    let mut signals: Vec<String> = Vec::new();

    for label in host.split('.') {
        // Strong substring markers inside the label (covers compounds like `google-analytics`).
        for (needle, name) in STRONG_MARKERS {
            if label.contains(needle) {
                add_signal(&mut score, &mut signals, name, 45);
            }
        }
        // Exact tokens inside the label (split on separators and digit boundaries).
        for token in label_tokens(label) {
            if HIGH_TOKENS.contains(&token.as_str()) {
                add_signal(&mut score, &mut signals, &token, 35);
            } else if MEDIUM_TOKENS.contains(&token.as_str()) {
                add_signal(&mut score, &mut signals, &token, 20);
            }
        }
    }

    if let Some(url) = url {
        let lower = url.to_ascii_lowercase();
        for (needle, name) in URL_MARKERS {
            if lower.contains(needle) {
                add_signal(&mut score, &mut signals, name, 20);
            }
        }
    }

    Some((score.min(100) as u8, signals))
}

fn add_signal(score: &mut u16, signals: &mut Vec<String>, label: &str, weight: u16) {
    if !signals.iter().any(|existing| existing == label) {
        signals.push(label.to_owned());
        *score = score.saturating_add(weight);
    }
}

fn label_tokens(label: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in label.chars() {
        if ch.is_ascii_alphabetic() {
            current.push(ch.to_ascii_lowercase());
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_analytics_style_hosts() {
        let analytics = assess_host("analytics.example.com").expect("analytics must be flagged");
        assert!(analytics.score >= 45);
        assert!(analytics.signals.iter().any(|s| s == "analytics"));

        let compound =
            assess_host("google-analytics.example.com").expect("compound must be flagged");
        assert!(compound.signals.iter().any(|s| s == "analytics"));

        let metric_collector =
            assess_host("metrics.collect.example.org").expect("metrics+collect must be flagged");
        assert!(metric_collector.score >= 70);
        assert!(metric_collector.signals.iter().any(|s| s == "metrics"));
        assert!(metric_collector.signals.iter().any(|s| s == "collect"));

        let events_log = assess_host("events.log.example.net").expect("events+log must be flagged");
        assert!(events_log.score >= 40);

        let telemetry =
            assess_host("v10.events.data.microsoft.com").expect("events+data must be flagged");
        assert!(telemetry.score >= 40);
        assert!(telemetry.signals.iter().any(|s| s == "events"));
        assert!(telemetry.signals.iter().any(|s| s == "data"));

        let stats = assess_host("stats.example.com").expect("stats must be flagged");
        assert!(stats.signals.iter().any(|s| s == "stats"));

        let tracking = assess_host("track.example.com").expect("track must be flagged");
        assert!(tracking.signals.iter().any(|s| s == "tracking"));

        let vendor = assess_host("api.hotjar.com").expect("vendor name must be flagged");
        assert!(vendor.signals.iter().any(|s| s == "hotjar"));

        let apptracer = assess_host("sdk-api.apptracer.ru").expect("apptracer SDK must be flagged");
        assert!(apptracer.signals.iter().any(|s| s == "apptracer"));
    }

    #[test]
    fn ignores_benign_hosts() {
        for host in [
            "example.com",
            "www.example.com",
            "api.github.com",
            "www.google.com",
            "mail.yandex.ru",
            "static.example.com",
            "status.example.com",
            "download.example.com",
            "support.microsoft.com",
            "login.microsoftonline.com",
            "windowsupdate.microsoft.com",
            "www.microsoft.com",
            "cdn.example.net",
        ] {
            assert_eq!(assess_host(host), None, "{host} must not be flagged");
        }
    }

    #[test]
    fn url_markers_add_weight() {
        assert_eq!(assess_host("api.example.com"), None);
        let with_url = assess_request(
            "api.example.com",
            Some("https://api.example.com/collect?utm_source=app&gclid=1"),
        )
        .expect("tracking URL must be flagged");
        assert!(with_url.signals.iter().any(|s| s == "/collect"));
        assert!(with_url.signals.iter().any(|s| s == "utm_"));
        assert!(with_url.signals.iter().any(|s| s == "gclid"));

        let clean = assess_request("api.example.com", Some("https://api.example.com/v1/items"));
        assert_eq!(clean, None);
    }
}

//! Built-in Windows / Office telemetry host list.
//!
//! Ghostery's trackerdb targets web trackers and does not cover Microsoft's operating-system
//! telemetry pipeline (`*.events.data.microsoft.com`, `settings-win.data.microsoft.com`,
//! Watson/CEIP, OneCollect/ARIA, Application Insights ingestion, Office telemetry endpoints).
//! This curated list fills that gap and is controlled by [`crate::Policy`] independently of the
//! trackerdb categories.
//!
//! Rules are label-aware suffixes (`events.data.microsoft.com` also matches
//! `v10.events.data.microsoft.com`) or simple `*` patterns within a hostname. The list
//! deliberately avoids Windows Update, activation, Store, Defender/SmartScreen and account
//! sign-in endpoints.
//!
//! Sources: well-known Microsoft telemetry hostnames, cross-checked with WindowsSpyBlocker
//! (MIT, https://github.com/crazy-max/WindowsSpyBlocker) and HaGeZi's native Windows/Office
//! list (informational only; no list data is copied verbatim).

use tb_data::normalize_host;

/// Curated telemetry suffixes/patterns blocked when `Policy::blocks_windows_telemetry()` is on.
pub const WINDOWS_TELEMETRY_RULES: &[&str] = &[
    // Windows Data Collection / OneSettings / Vortex telemetry pipeline.
    "events.data.microsoft.com",
    "events-sandbox.data.microsoft.com",
    "events.data.msn.com",
    "events-sandbox.data.msn.com",
    "vortex.data.microsoft.com",
    "vortex-win.data.microsoft.com",
    "vortex-sandbox.data.microsoft.com",
    "vortex-win-sandbox.data.microsoft.com",
    "settings.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "settings-sandbox.data.microsoft.com",
    "settings-win-ppe.data.microsoft.com",
    "telemetry.microsoft.com",
    "telemetry.microsoft.us",
    "telemetrycollector.microsoft.com",
    "telecommandsvc.microsoft.com",
    "telemetry.visualstudio.microsoft.com",
    "telemetry.appex.bing.net",
    "telemetry.remoteapp.windowsazure.com",
    // Windows Error Reporting, CEIP, compatibility and feedback.
    "watson.microsoft.com",
    "watson.live.com",
    "watson.officeint.microsoft.com",
    "modern.watson.data.microsoft.com",
    "oca.microsoft.com",
    "feedback.windows.com",
    "feedback.microsoft-hohm.com",
    "feedback.search.microsoft.com",
    "choice.microsoft.com",
    "compat.telemetry.microsoft.com",
    // Microsoft OneCollect / ARIA (Edge, Office, Windows apps).
    "pipe.aria.microsoft.com",
    "browser.pipe.aria.microsoft.com",
    "mobile.pipe.aria.microsoft.com",
    "collector.azure.microsoft.cloud",
    "logs.appsource.microsoft.com",
    // Application Insights ingestion endpoints used by Windows/Office telemetry.
    "dc.services.visualstudio.com",
    "dc.applicationinsights.microsoft.com",
    "dc.applicationinsights.azure.com",
    "in.applicationinsights.microsoft.com",
    "in.applicationinsights.azure.com",
    // Office telemetry endpoints.
    "nexus.officeapps.live.com",
    "nexusrules.officeapps.live.com",
    "telemetry.officeapps.live.com",
    "*-telemetry.officeapps.live.com",
    "*-telemetry-vip.officeapps.live.com",
];

/// Returns the matching telemetry rule when `host` belongs to the built-in Windows/Office
/// telemetry list.
pub fn windows_telemetry_match(host: &str) -> Option<&'static str> {
    let host = normalize_host(host)?;
    WINDOWS_TELEMETRY_RULES
        .iter()
        .copied()
        .find(|rule| builtin_rule_matches(&host, rule))
}

/// True when `host` matches the built-in Windows/Office telemetry list.
pub fn is_windows_telemetry_host(host: &str) -> bool {
    windows_telemetry_match(host).is_some()
}

/// Label-aware suffix match, or simple `*` wildcard match when the rule contains `*`.
pub(crate) fn builtin_rule_matches(host: &str, rule: &str) -> bool {
    if rule.contains('*') {
        wildcard_match(rule, host)
    } else {
        host == rule
            || host
                .strip_suffix(rule)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
}

/// Simple `*` wildcard matcher (only `*` is special; matches any byte sequence including dots).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut star_text) = (None, 0usize);
    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            star_text = ti;
            pi += 1;
        } else if let Some(star_pos) = star {
            pi = star_pos + 1;
            star_text += 1;
            ti = star_text;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_core_windows_telemetry_suffixes() {
        assert_eq!(
            windows_telemetry_match("v10.events.data.microsoft.com"),
            Some("events.data.microsoft.com")
        );
        assert_eq!(
            windows_telemetry_match("browser.events.data.microsoft.com"),
            Some("events.data.microsoft.com")
        );
        assert_eq!(
            windows_telemetry_match("v10.vortex-win.data.microsoft.com"),
            Some("vortex-win.data.microsoft.com")
        );
        assert_eq!(
            windows_telemetry_match("settings-win.data.microsoft.com"),
            Some("settings-win.data.microsoft.com")
        );
        assert_eq!(
            windows_telemetry_match("watson.telemetry.microsoft.com"),
            Some("telemetry.microsoft.com")
        );
        assert_eq!(
            windows_telemetry_match("browser.pipe.aria.microsoft.com"),
            Some("pipe.aria.microsoft.com")
        );
        assert_eq!(
            windows_telemetry_match("euc-word-telemetry.officeapps.live.com"),
            Some("*-telemetry.officeapps.live.com")
        );
        assert_eq!(
            windows_telemetry_match("pgtbr1-excel-telemetry-vip.officeapps.live.com"),
            Some("*-telemetry-vip.officeapps.live.com")
        );
    }

    #[test]
    fn does_not_match_unrelated_or_critical_hosts() {
        for host in [
            "www.microsoft.com",
            "support.microsoft.com",
            "login.live.com",
            "login.microsoftonline.com",
            "windowsupdate.microsoft.com",
            "update.microsoft.com",
            "www.msftconnecttest.com",
            "dns.msftncsi.com",
            "example.com",
            "notevents.data.microsoft.com",
            "not-events.data.microsoft.com",
            "word-telemetry.officeapps.live.com.example.com",
        ] {
            assert_eq!(
                windows_telemetry_match(host),
                None,
                "{host} must be allowed"
            );
        }
        assert!(is_windows_telemetry_host("V10.Events.Data.Microsoft.com."));
    }

    #[test]
    fn wildcard_matcher_handles_stars() {
        assert!(wildcard_match(
            "*-telemetry.officeapps.live.com",
            "euc-word-telemetry.officeapps.live.com"
        ));
        assert!(!wildcard_match(
            "*-telemetry.officeapps.live.com",
            "telemetry.officeapps.live.com"
        ));
        assert!(wildcard_match("a*b*c", "aXXbYYc"));
        assert!(!wildcard_match("a*b*c", "aXXbYY"));
        assert!(wildcard_match("*", "anything"));
    }
}

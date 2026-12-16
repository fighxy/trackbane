//! Built-in list of popular Russian tracking, analytics and adtech endpoints.
//!
//! Ghostery's trackerdb covers some Russian trackers (`mc.yandex.ru`, `adfox.ru`,
//! `adriver.ru`, ...), but many popular counters and analytics SDKs are either absent from its
//! domain index or present only as `$3p` URL filters (`top.mail.ru`, `top-fwz1.mail.ru`,
//! `appmetrica.yandex.ru`, `mytracker.*`, `mediascope.net`, `ads.vk.com`, ...). DNS/SNI
//! filtering works on hostnames only, so those rules never fire in real protection. This curated
//! list fills the gap for both DNS and TUN/SNI modes.
//!
//! Only tracker/counter/adtech hostnames are listed; consumer portals and CDNs (`yandex.ru`,
//! `vk.com`, `mail.ru`, `ok.ru`, `yastatic.net`, `userapi.com`, `imgsmail.ru`, ...) are never
//! included. Path-based pixels on shared portals (`vk.com/rtrg`, `yandex.ru/clck/...`,
//! `mail.ru/pixel/...`) cannot be blocked at DNS/SNI level without breaking those sites.
//!
//! Sources: vendor documentation, Ghostery trackerdb URL-filter entries and public community
//! lists (RU AdList `easylist/ruadlist`, `ElkyBoy/ruadlist-pihole`,
//! `katermuke/russian-ads-aggressive`) used for cross-checking; the list itself is curated.

use tb_data::normalize_host;

/// Curated Russian tracker/counter/adtech suffixes blocked when
/// `Policy::blocks_russian_trackers()` is on.
pub const RU_TRACKER_RULES: &[&str] = &[
    // Yandex: Metrika, AppMetrica, Direct/AdExchange, AdFox, click tracking.
    "mc.yandex.ru",
    "mc.yandex.com",
    "metrika.yandex.ru",
    "metrika.yandex.com",
    "metrika.yandex.net",
    "yandexmetrica.com",
    "yandexmetrica.ru",
    "appmetrica.yandex.ru",
    "appmetrica.yandex.com",
    "appmetrica.yandex.net",
    "an.yandex.ru",
    "bs.yandex.ru",
    "yabs.yandex.ru",
    "yabs.yandex.com",
    "adfstat.yandex.ru",
    "awaps.yandex.ru",
    "strm.yandex.ru",
    "strm.yandex.net",
    "yandexadexchange.net",
    "yandexadexchange.com",
    "mobile.yandexadexchange.net",
    "adfox.ru",
    "adfox.yandex.ru",
    "matchid.adfox.yandex.ru",
    "clck.yandex.ru",
    "clck.yandex.com",
    "sovetnik.yandex.net",
    // VK / Mail.ru counters, ads, MyTarget and MyTracker.
    "top.mail.ru",
    "top-fwz1.mail.ru",
    "counter.mail.ru",
    "rating.mail.ru",
    "analytics.mail.ru",
    "tracker.mail.ru",
    "trk.mail.ru",
    "ad.mail.ru",
    "ads.mail.ru",
    "reklama.mail.ru",
    "mrads.mail.ru",
    "target.my.com",
    "targeting.my.com",
    "ad.my.com",
    "mytarget.ru",
    "mytracker.ru",
    "mytracker.com",
    "mytracker.my.com",
    "ads.vk.com",
    "ads.vk.ru",
    "pixel.vk.com",
    "adapi.vk.com",
    "ads-api.vk.com",
    "vk-analytics.com",
    // Tracer (VK) — SDK сбора ошибок, профилирования и телеметрии мобильных приложений.
    "apptracer.ru",
    // Russian web counters and ratings.
    "counter.yadro.ru",
    "hotlog.ru",
    "hotlog.com",
    "openstat.ru",
    "openstat.net",
    "spylog.ru",
    "spylog.com",
    "top100.ru",
    "counter.rambler.ru",
    "top100.rambler.ru",
    "analytics.rambler.ru",
    "ad.rambler.ru",
    "ad2.rambler.ru",
    "ssp.rambler.ru",
    "kraken.rambler.ru",
    "begun.ru",
    "dsp-rambler.ru",
    "mediascope.net",
    "mediascope.ru",
    "tns-counter.ru",
    // Ad networks, native ads and adtech.
    "adriver.ru",
    "adriver.org",
    "smi2.ru",
    "smi2.net",
    "smi2.tv",
    "relap.io",
    "relap.ru",
    "api.relappro.com",
    "rutarget.ru",
    "rutarget.com",
    "soloway.ru",
    "soloway.com",
    "ssp.soloway.ru",
    "rtb.soloway.ru",
    "getintent.com",
    "hybrid.ai",
    "hybrid.ru",
    "weborama.ru",
    "directadvert.ru",
    "directadvert.net",
    "teasernet.com",
    "marketgid.com",
    "marketgid.com.ua",
    "lentainform.com",
    "kadam.net",
    "kadamb.ru",
    // Call tracking, marketing automation and personalization.
    "calltouch.ru",
    "calltouch.net",
    "roistat.com",
    "roistat.ru",
    "calltracking.ru",
    "carrotquest.io",
    "carrotquest.ru",
    "retailrocket.ru",
    "retailrocket.net",
    "mindbox.ru",
    "flocktory.com",
];

/// Returns the matching rule when `host` belongs to the built-in Russian tracker list.
pub fn ru_tracker_match(host: &str) -> Option<&'static str> {
    let host = normalize_host(host)?;
    RU_TRACKER_RULES
        .iter()
        .copied()
        .find(|rule| crate::telemetry::builtin_rule_matches(&host, rule))
}

/// True when `host` matches the built-in Russian tracker list.
pub fn is_ru_tracker_host(host: &str) -> bool {
    ru_tracker_match(host).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_popular_russian_trackers() {
        assert_eq!(ru_tracker_match("mc.yandex.ru"), Some("mc.yandex.ru"));
        assert_eq!(
            ru_tracker_match("appmetrica.yandex.ru"),
            Some("appmetrica.yandex.ru")
        );
        assert_eq!(
            ru_tracker_match("top-fwz1.mail.ru"),
            Some("top-fwz1.mail.ru")
        );
        assert_eq!(ru_tracker_match("sub.top.mail.ru"), Some("top.mail.ru"));
        assert_eq!(ru_tracker_match("ads.vk.com"), Some("ads.vk.com"));
        assert_eq!(
            ru_tracker_match("sdk-api.apptracer.ru"),
            Some("apptracer.ru")
        );
        assert_eq!(ru_tracker_match("target.my.com"), Some("target.my.com"));
        assert_eq!(
            ru_tracker_match("counter.yadro.ru"),
            Some("counter.yadro.ru")
        );
        assert_eq!(ru_tracker_match("mediascope.net"), Some("mediascope.net"));
        assert!(is_ru_tracker_host("Mytracker.RU."));
    }

    #[test]
    fn keeps_consumer_portals_and_cdns_allowed() {
        for host in [
            "yandex.ru",
            "www.yandex.ru",
            "ya.ru",
            "yastatic.net",
            "mail.ru",
            "e.mail.ru",
            "imgsmail.ru",
            "mradx.net",
            "vk.com",
            "vk.ru",
            "userapi.com",
            "vk-cdn.net",
            "ok.ru",
            "avito.ru",
            "ozon.ru",
            "wildberries.ru",
            "sberbank.ru",
            "notyandexmetrica.com",
            "example.com",
        ] {
            assert_eq!(ru_tracker_match(host), None, "{host} must stay allowed");
        }
    }
}

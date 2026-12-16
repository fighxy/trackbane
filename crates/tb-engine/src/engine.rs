//! Stateless decision engine: hostname index + adblock-style URL filters + policy.

use std::collections::HashMap;
use std::sync::Arc;

use adblock::Engine as AdblockEngine;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request as AdblockRequest;
use tb_data::{Database, normalize_host};

use crate::policy::Policy;
use crate::ru_trackers::ru_tracker_match;
use crate::rules::CustomRules;
use crate::telemetry::windows_telemetry_match;
use crate::verdict::{Action, MatchDetails, MatchReason, SkipReason, TrackerInfo, Verdict};

pub struct Engine {
    db: Arc<Database>,
    policy: Policy,
    rules: CustomRules,
    adblock: AdblockEngine,
    filter_to_pattern: HashMap<String, u32>,
}

impl Engine {
    pub fn new(db: Arc<Database>, policy: Policy) -> Self {
        Self::with_rules(db, policy, CustomRules::default())
    }

    pub fn with_rules(db: Arc<Database>, policy: Policy, rules: CustomRules) -> Self {
        // `debug = true` keeps the original filter text in match results so URL-filter hits
        // can be attributed back to their trackerdb pattern.
        let mut filter_set = FilterSet::new(true);
        if !db.filters.is_empty() {
            let list_text = db
                .filters
                .iter()
                .map(|entry| entry.rule.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let _ = filter_set.add_filter_list(list_text, ParseOptions::default());
        }
        let adblock = AdblockEngine::new_with_filter_set(filter_set);
        let filter_to_pattern = db
            .filters
            .iter()
            .map(|entry| (entry.rule.clone(), entry.pattern_idx))
            .collect();

        Self {
            db,
            policy,
            rules: rules.normalized(),
            adblock,
            filter_to_pattern,
        }
    }

    pub fn database(&self) -> &Database {
        &self.db
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// User-defined block/allow rules applied by this engine.
    pub fn custom_rules(&self) -> &CustomRules {
        &self.rules
    }

    pub fn tracker_info(&self, pattern_idx: usize) -> Option<TrackerInfo> {
        let pattern = self.db.patterns.get(pattern_idx)?;
        let category = self.db.category(pattern.category_idx)?;
        let organization = pattern
            .organization_idx
            .and_then(|idx| self.db.organization(idx))
            .map(|org| org.name.clone());
        Some(TrackerInfo {
            pattern_key: pattern.key.clone(),
            pattern_name: pattern.name.clone(),
            category_key: category.key.clone(),
            category_name: category.name.clone(),
            organization,
        })
    }

    /// Check a bare hostname (DNS/SNI-level decision, no URL filter matching).
    pub fn check_host(&self, query: &str) -> Verdict {
        let Some(host) = normalize_host(query) else {
            return Verdict {
                query: query.to_owned(),
                host: None,
                action: Action::Allow,
                primary: None,
                other_matches: Vec::new(),
            };
        };
        let (blocked, allowed) = self.domain_matches(&host);
        self.finish_domain_verdict(query, host, blocked, allowed)
    }

    /// Check a URL: hostname index first, then trackerdb URL filters.
    ///
    /// `source_url` is the first-party context (page URL) for `$3p`/`$1p` modifiers. When it is
    /// `None`, adblock-rust treats the request as third-party, which is the right default for
    /// OS-level traffic where no page context exists.
    pub fn check_url(&self, url: &str, source_url: Option<&str>, request_type: &str) -> Verdict {
        let Some(host) = host_from_url(url) else {
            return Verdict {
                query: url.to_owned(),
                host: None,
                action: Action::Allow,
                primary: None,
                other_matches: Vec::new(),
            };
        };
        let (blocked, mut allowed) = self.domain_matches(&host);
        if let Some(primary) = blocked {
            return Verdict {
                query: url.to_owned(),
                host: Some(host),
                action: Action::Block,
                primary: Some(primary),
                other_matches: allowed,
            };
        }
        // An explicit user allow rule also overrides trackerdb URL filters.
        if allowed
            .first()
            .is_some_and(|details| details.skip_reason == Some(SkipReason::UserAllowed))
        {
            let primary = allowed.remove(0);
            return Verdict {
                query: url.to_owned(),
                host: Some(host),
                action: Action::Allow,
                primary: Some(primary),
                other_matches: allowed,
            };
        }

        let mut other_matches = allowed;
        let mut filter_blocked: Option<MatchDetails> = None;
        if let Ok(request) = AdblockRequest::new(url, source_url.unwrap_or(""), request_type, "GET")
        {
            let result = self.adblock.check_network_request(&request);
            if result.should_block() {
                let raw_line = result
                    .filter
                    .as_ref()
                    .and_then(|info| info.raw_line.as_deref())
                    .map(|line| line.trim().to_owned());
                let pattern_idx = raw_line
                    .as_deref()
                    .and_then(|line| self.filter_to_pattern.get(line).copied());
                let tracker = pattern_idx.and_then(|idx| self.tracker_info(idx as usize));
                let skip_reason = tracker.as_ref().and_then(|info| {
                    if self.policy.is_category_blocked(&info.category_key) {
                        None
                    } else {
                        Some(SkipReason::CategoryNotBlocked)
                    }
                });
                let details = MatchDetails {
                    reason: MatchReason::UrlFilter,
                    matched: raw_line.unwrap_or_else(|| "<unknown filter>".to_owned()),
                    tracker,
                    blocked: skip_reason.is_none(),
                    skip_reason,
                };
                if details.blocked {
                    filter_blocked = Some(details);
                } else {
                    other_matches.push(details);
                }
            }
        }

        match filter_blocked {
            Some(primary) => Verdict {
                query: url.to_owned(),
                host: Some(host),
                action: Action::Block,
                primary: Some(primary),
                other_matches,
            },
            None => {
                let primary = if other_matches.is_empty() {
                    None
                } else {
                    Some(other_matches.remove(0))
                };
                Verdict {
                    query: url.to_owned(),
                    host: Some(host),
                    action: Action::Allow,
                    primary,
                    other_matches,
                }
            }
        }
    }

    /// Check either a bare hostname or a URL (must include a scheme, e.g. `https://...`).
    pub fn check_input(
        &self,
        input: &str,
        source_url: Option<&str>,
        request_type: &str,
    ) -> Verdict {
        if input.contains("://") {
            self.check_url(input, source_url, request_type)
        } else {
            self.check_host(input)
        }
    }

    /// Returns `(most_specific_blocked_match, allowed_matches)`.
    ///
    /// Precedence: user rules (most specific suffix wins) → Ghostery trackerdb (when it blocks,
    /// keeping its detailed attribution) → built-in Windows/Office telemetry and Russian tracker
    /// lists as a fallback for hosts the trackerdb does not block under the active policy.
    fn domain_matches(&self, host: &str) -> (Option<MatchDetails>, Vec<MatchDetails>) {
        // 1. User-defined rules override all automatic blocking.
        if let Some(decision) = self.rules.decision(host) {
            let tracker = TrackerInfo {
                pattern_key: if decision.allowed {
                    "user_allow".to_owned()
                } else {
                    "user_block".to_owned()
                },
                pattern_name: if decision.allowed {
                    "Пользовательское разрешение".to_owned()
                } else {
                    "Пользовательское правило".to_owned()
                },
                category_key: "user_rules".to_owned(),
                category_name: "Пользовательские правила".to_owned(),
                organization: None,
            };
            let details = MatchDetails {
                reason: MatchReason::Domain,
                matched: decision.matched.to_owned(),
                tracker: Some(tracker),
                blocked: !decision.allowed,
                skip_reason: decision.allowed.then_some(SkipReason::UserAllowed),
            };
            return if decision.allowed {
                (None, vec![details])
            } else {
                (Some(details), Vec::new())
            };
        }

        let mut blocked: Option<MatchDetails> = None;
        let mut allowed = Vec::new();

        // 2. Ghostery trackerdb entries.
        for found in self.db.lookup_host(host) {
            let Some(tracker) = self.tracker_info(found.pattern_idx) else {
                continue;
            };
            let skip_reason = if self.policy.is_domain_excluded(found.domain) {
                Some(SkipReason::DomainExcluded)
            } else if !self.policy.is_category_blocked(&tracker.category_key) {
                Some(SkipReason::CategoryNotBlocked)
            } else {
                None
            };
            let details = MatchDetails {
                reason: MatchReason::Domain,
                matched: found.domain.to_owned(),
                tracker: Some(tracker),
                blocked: skip_reason.is_none(),
                skip_reason,
            };
            if details.blocked {
                if blocked.is_none() {
                    blocked = Some(details);
                }
            } else {
                allowed.push(details);
            }
        }

        // 3. Built-in Windows/Office telemetry list (fallback when the trackerdb does not block).
        if blocked.is_none() && self.policy.blocks_windows_telemetry() {
            if let Some(matched) = windows_telemetry_match(host) {
                blocked = Some(MatchDetails {
                    reason: MatchReason::Domain,
                    matched: matched.to_owned(),
                    tracker: Some(TrackerInfo {
                        pattern_key: "windows_telemetry".to_owned(),
                        pattern_name: "Телеметрия Windows / Office".to_owned(),
                        category_key: "windows_telemetry".to_owned(),
                        category_name: "Телеметрия Windows".to_owned(),
                        organization: Some("Microsoft".to_owned()),
                    }),
                    blocked: true,
                    skip_reason: None,
                });
            }
        }

        // 4. Built-in Russian tracker/counter/adtech list (fallback when the trackerdb does not
        //    block; hosts already blocked by Ghostery keep their detailed attribution).
        if blocked.is_none() && self.policy.blocks_russian_trackers() {
            if let Some(matched) = ru_tracker_match(host) {
                blocked = Some(MatchDetails {
                    reason: MatchReason::Domain,
                    matched: matched.to_owned(),
                    tracker: Some(TrackerInfo {
                        pattern_key: "ru_trackers".to_owned(),
                        pattern_name: "Российские трекеры и счётчики".to_owned(),
                        category_key: "ru_trackers".to_owned(),
                        category_name: "Российские трекеры".to_owned(),
                        organization: None,
                    }),
                    blocked: true,
                    skip_reason: None,
                });
            }
        }
        (blocked, allowed)
    }

    fn finish_domain_verdict(
        &self,
        query: &str,
        host: String,
        blocked: Option<MatchDetails>,
        allowed: Vec<MatchDetails>,
    ) -> Verdict {
        match blocked {
            Some(primary) => Verdict {
                query: query.to_owned(),
                host: Some(host),
                action: Action::Block,
                primary: Some(primary),
                other_matches: allowed,
            },
            None => {
                let mut allowed = allowed;
                let primary = if allowed.is_empty() {
                    None
                } else {
                    Some(allowed.remove(0))
                };
                Verdict {
                    query: query.to_owned(),
                    host: Some(host),
                    action: Action::Allow,
                    primary,
                    other_matches: allowed,
                }
            }
        }
    }
}

/// Extract the hostname from an absolute URL (`scheme://host[:port]/...`).
fn host_from_url(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    normalize_host(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_db() -> Arc<Database> {
        let json = r##"{
          "categories": {
            "advertising": {"name": "Advertising", "color": "#f00", "description": ""},
            "site_analytics": {"name": "Site Analytics", "color": "#0f0", "description": ""},
            "social_media": {"name": "Social Media", "color": "#00f", "description": ""}
          },
          "organizations": {
            "google": {"name": "Google"},
            "yandex": {"name": "Yandex"}
          },
          "patterns": {
            "google": {"name": "Google", "category": "advertising", "organization": "google"},
            "google_signals": {"name": "Google Signals", "category": "advertising", "organization": "google"},
            "yandex": {"name": "Yandex", "category": "advertising", "organization": "yandex"},
            "yandex_metrika": {"name": "Yandex Metrika", "category": "site_analytics", "organization": "yandex"},
            "vk": {"name": "VK", "category": "social_media", "organization": null},
            "pixel": {"name": "Pixel", "category": "advertising", "organization": null}
          },
          "domains": {
            "google.com": "google",
            "analytics.google.com": "google_signals",
            "yandex.ru": "yandex",
            "mc.yandex.ru": "yandex_metrika",
            "vk.com": "vk"
          },
          "filters": {
            "||pixel.example/p.js$3p,script": "pixel"
          }
        }"##;
        Arc::new(Database::from_json_str(json, "test").expect("sample db must compile"))
    }

    fn pattern_key(details: &MatchDetails) -> Option<&str> {
        details.tracker.as_ref().map(|t| t.pattern_key.as_str())
    }

    #[test]
    fn balanced_allows_navigational_roots_but_blocks_trackers() {
        let engine = Engine::new(sample_db(), Policy::balanced());

        let google = engine.check_host("www.google.com");
        assert_eq!(google.action, Action::Allow);
        let primary = google.primary.expect("allowed tracker match is reported");
        assert_eq!(primary.matched, "google.com");
        assert_eq!(primary.skip_reason, Some(SkipReason::DomainExcluded));
        assert_eq!(pattern_key(&primary), Some("google"));

        let signals = engine.check_host("analytics.google.com");
        assert_eq!(signals.action, Action::Block);
        let primary = signals.primary.expect("blocked match");
        assert_eq!(primary.matched, "analytics.google.com");
        assert_eq!(primary.skip_reason, None);
        assert_eq!(pattern_key(&primary), Some("google_signals"));
        assert_eq!(signals.other_matches.len(), 1);
        assert_eq!(signals.other_matches[0].matched, "google.com");
        assert_eq!(
            signals.other_matches[0].skip_reason,
            Some(SkipReason::DomainExcluded)
        );

        let metrika = engine.check_host("mc.yandex.ru");
        assert_eq!(metrika.action, Action::Block);
        let primary = metrika.primary.expect("blocked match");
        assert_eq!(primary.matched, "mc.yandex.ru");
        assert_eq!(pattern_key(&primary), Some("yandex_metrika"));
        assert_eq!(metrika.other_matches.len(), 1);
        assert_eq!(metrika.other_matches[0].matched, "yandex.ru");
        assert_eq!(
            metrika.other_matches[0].skip_reason,
            Some(SkipReason::DomainExcluded)
        );

        let yandex = engine.check_host("yandex.ru");
        assert_eq!(yandex.action, Action::Allow);
        assert_eq!(
            yandex.primary.expect("allowed match").skip_reason,
            Some(SkipReason::DomainExcluded)
        );
    }

    #[test]
    fn strict_blocks_root_domains_and_category_policy_is_respected() {
        let engine = Engine::new(sample_db(), Policy::strict());

        let google = engine.check_host("google.com");
        assert_eq!(google.action, Action::Block);
        assert_eq!(
            pattern_key(&google.primary.expect("blocked match")),
            Some("google")
        );

        let vk = engine.check_host("vk.com");
        assert_eq!(vk.action, Action::Allow);
        let primary = vk.primary.expect("allowed tracker match");
        assert_eq!(primary.skip_reason, Some(SkipReason::CategoryNotBlocked));
        assert_eq!(pattern_key(&primary), Some("vk"));

        let unknown = engine.check_host("example.org");
        assert_eq!(unknown.action, Action::Allow);
        assert!(unknown.primary.is_none());
    }

    #[test]
    fn policy_overrides_change_verdicts() {
        let mut policy = Policy::strict();
        policy.allow_category("advertising");
        let engine = Engine::new(sample_db(), policy.clone());
        let google = engine.check_host("google.com");
        assert_eq!(google.action, Action::Allow);
        assert_eq!(
            google.primary.expect("allowed match").skip_reason,
            Some(SkipReason::CategoryNotBlocked)
        );

        policy.block_category("social_media");
        let engine = Engine::new(sample_db(), policy);
        assert_eq!(engine.check_host("vk.com").action, Action::Block);
        assert!(
            engine
                .check_host("google.com")
                .primary
                .expect("allowed match")
                .skip_reason
                == Some(SkipReason::CategoryNotBlocked)
        );
    }

    #[test]
    fn url_filters_respect_type_third_party_and_policy() {
        let engine = Engine::new(sample_db(), Policy::balanced());

        let third_party = engine.check_url("https://pixel.example/p.js", None, "script");
        assert_eq!(third_party.action, Action::Block);
        let primary = third_party.primary.expect("filter match");
        assert_eq!(primary.reason, MatchReason::UrlFilter);
        assert_eq!(primary.matched, "||pixel.example/p.js$3p,script");
        assert_eq!(pattern_key(&primary), Some("pixel"));

        let first_party = engine.check_url(
            "https://pixel.example/p.js",
            Some("https://pixel.example/"),
            "script",
        );
        assert_eq!(first_party.action, Action::Allow);
        assert!(first_party.primary.is_none());

        let wrong_type = engine.check_url("https://pixel.example/p.js", None, "image");
        assert_eq!(wrong_type.action, Action::Allow);

        let domain = engine.check_url("https://mc.yandex.ru/collect", None, "xhr");
        assert_eq!(domain.action, Action::Block);
        let primary = domain.primary.expect("domain match");
        assert_eq!(primary.reason, MatchReason::Domain);
        assert_eq!(primary.matched, "mc.yandex.ru");

        let input_host = engine.check_input("mc.yandex.ru", None, "xhr");
        assert_eq!(input_host.action, Action::Block);
        let input_url = engine.check_input("https://mc.yandex.ru/collect", None, "xhr");
        assert_eq!(input_url.action, Action::Block);
        assert_eq!(input_url.host.as_deref(), Some("mc.yandex.ru"));
    }

    #[test]
    fn real_trackerdb_smoke() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../data/trackerdb.json");
        let Ok(json) = std::fs::read_to_string(path) else {
            return;
        };
        let db = Arc::new(
            Database::from_json_str(&json, "1.0.992").expect("real trackerdb must compile"),
        );
        assert_eq!(db.categories.len(), 11);
        assert!(db.patterns.len() > 3000);

        let engine = Engine::new(db, Policy::balanced());
        assert_eq!(engine.check_host("www.google.com").action, Action::Allow);
        assert_eq!(engine.check_host("yandex.ru").action, Action::Allow);
        assert_eq!(
            engine.check_host("analytics.google.com").action,
            Action::Block
        );
        assert_eq!(engine.check_host("mc.yandex.ru").action, Action::Block);
        assert_eq!(engine.check_host("doubleclick.net").action, Action::Block);
        assert_eq!(engine.check_host("example.com").action, Action::Allow);
        // Yandex CDN stays available in the balanced profile (excluded root/CDN domain).
        assert_eq!(engine.check_host("yastatic.net").action, Action::Allow);

        // URL filter on a protected root domain still blocks:
        let click = engine.check_url("https://yandex.ru/clck/click?x=1", None, "xhr");
        assert_eq!(click.action, Action::Block);

        // Built-in Windows/Office telemetry list is enabled by default.
        let telemetry = engine.check_host("v10.events.data.microsoft.com");
        assert_eq!(telemetry.action, Action::Block);
        assert_eq!(
            pattern_key(&telemetry.primary.expect("telemetry match")),
            Some("windows_telemetry")
        );
        assert_eq!(engine.check_host("www.microsoft.com").action, Action::Allow);
    }

    #[test]
    fn windows_telemetry_is_blocked_and_configurable() {
        let engine = Engine::new(sample_db(), Policy::balanced());
        for host in [
            "v10.events.data.microsoft.com",
            "settings-win.data.microsoft.com",
            "watson.telemetry.microsoft.com",
            "browser.pipe.aria.microsoft.com",
            "euc-word-telemetry.officeapps.live.com",
            "dc.services.visualstudio.com",
            "feedback.windows.com",
        ] {
            let verdict = engine.check_host(host);
            assert_eq!(verdict.action, Action::Block, "{host} must be blocked");
            let primary = verdict.primary.expect("telemetry match");
            assert_eq!(
                pattern_key(&primary),
                Some("windows_telemetry"),
                "{host} attribution"
            );
            assert_eq!(primary.skip_reason, None);
        }
        for host in [
            "www.microsoft.com",
            "windowsupdate.microsoft.com",
            "login.microsoftonline.com",
            "www.msftconnecttest.com",
            "example.com",
        ] {
            assert_eq!(
                engine.check_host(host).action,
                Action::Allow,
                "{host} must stay allowed"
            );
        }

        let mut policy = Policy::balanced();
        policy.set_windows_telemetry_blocking(false);
        let engine = Engine::new(sample_db(), policy);
        let allowed = engine.check_host("v10.events.data.microsoft.com");
        assert_eq!(allowed.action, Action::Allow);
        assert!(allowed.primary.is_none());

        // Strict blocks telemetry by default as well.
        let strict = Engine::new(sample_db(), Policy::strict());
        assert_eq!(
            strict.check_host("v10.events.data.microsoft.com").action,
            Action::Block
        );
    }

    #[test]
    fn russian_trackers_are_blocked_and_configurable() {
        let engine = Engine::new(sample_db(), Policy::balanced());
        // Already covered by the trackerdb: still blocked, with the trackerdb attribution.
        let metrika = engine.check_host("mc.yandex.ru");
        assert_eq!(metrika.action, Action::Block);
        assert_eq!(
            pattern_key(&metrika.primary.expect("blocked match")),
            Some("yandex_metrika")
        );
        for host in [
            "appmetrica.yandex.ru",
            "yandexmetrica.com",
            "top.mail.ru",
            "top-fwz1.mail.ru",
            "ads.vk.com",
            "vk-analytics.com",
            "sdk-api.apptracer.ru",
            "target.my.com",
            "mytracker.ru",
            "counter.yadro.ru",
            "counter.rambler.ru",
            "mediascope.net",
            "soloway.ru",
            "calltouch.ru",
            "smi2.tv",
            "lentainform.com",
        ] {
            let verdict = engine.check_host(host);
            assert_eq!(verdict.action, Action::Block, "{host} must be blocked");
            let primary = verdict.primary.expect("ru tracker match");
            assert_eq!(pattern_key(&primary), Some("ru_trackers"), "{host}");
            assert_eq!(primary.reason, MatchReason::Domain);
        }
        for host in [
            "yandex.ru",
            "mail.ru",
            "vk.com",
            "ok.ru",
            "yastatic.net",
            "userapi.com",
            "example.com",
        ] {
            assert_eq!(
                engine.check_host(host).action,
                Action::Allow,
                "{host} must stay allowed"
            );
        }

        let mut policy = Policy::balanced();
        policy.set_russian_trackers_blocking(false);
        let engine = Engine::new(sample_db(), policy);
        let allowed = engine.check_host("top.mail.ru");
        assert_eq!(allowed.action, Action::Allow);
        assert!(allowed.primary.is_none());
    }

    #[test]
    fn custom_user_rules_override_and_use_longest_suffix() {
        let mut rules = CustomRules::default();
        rules.add_blocked("tracker.example.com").expect("valid");
        rules.add_blocked("analytics.google.com").expect("valid");
        rules.add_allowed("google.com").expect("valid");
        let engine = Engine::with_rules(sample_db(), Policy::strict(), rules);

        let google = engine.check_host("google.com");
        assert_eq!(google.action, Action::Allow);
        assert_eq!(
            google.primary.expect("allowed match").skip_reason,
            Some(SkipReason::UserAllowed)
        );

        let analytics = engine.check_host("analytics.google.com");
        assert_eq!(analytics.action, Action::Block);
        assert_eq!(
            pattern_key(&analytics.primary.expect("blocked match")),
            Some("user_block")
        );

        let unknown_sub = engine.check_host("a.tracker.example.com");
        assert_eq!(unknown_sub.action, Action::Block);
        let primary = unknown_sub.primary.expect("blocked match");
        assert_eq!(primary.matched, "tracker.example.com");
        assert_eq!(primary.reason, MatchReason::Domain);

        let mut allow_rules = CustomRules::default();
        allow_rules.add_allowed("pixel.example").expect("valid");
        let engine = Engine::with_rules(sample_db(), Policy::balanced(), allow_rules);
        let url = engine.check_url("https://pixel.example/p.js", None, "script");
        assert_eq!(url.action, Action::Allow);
        assert_eq!(
            url.primary.expect("allowed match").skip_reason,
            Some(SkipReason::UserAllowed)
        );
    }
}

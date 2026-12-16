//! User-defined block/allow rules ("user database") persisted by the UI.
//!
//! Each rule is a label-aware domain suffix: `example.com` also covers
//! `sub.example.com`. When both lists match a host, the most specific (longest) suffix wins;
//! on an exact tie an allow rule wins.

use serde::{Deserialize, Serialize};
use tb_data::normalize_host;

/// Persistent user rules loaded from `%LOCALAPPDATA%\Trackbane\rules.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRules {
    #[serde(default)]
    pub blocked: Vec<String>,
    #[serde(default)]
    pub allowed: Vec<String>,
}

/// Result of matching a host against [`CustomRules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch<'a> {
    /// `true` for an allow rule, `false` for a block rule.
    pub allowed: bool,
    /// The rule suffix that matched.
    pub matched: &'a str,
}

impl CustomRules {
    /// Return a copy with invalid/duplicate entries removed and domains normalized.
    pub fn normalized(self) -> Self {
        let blocked = normalize_list(self.blocked);
        let allowed = normalize_list(self.allowed)
            .into_iter()
            .filter(|host| !blocked.contains(host))
            .collect();
        Self { blocked, allowed }
    }

    pub fn add_blocked(&mut self, input: &str) -> Result<String, String> {
        let host = normalize_rule_input(input)?;
        self.allowed.retain(|existing| existing != &host);
        if !self.blocked.contains(&host) {
            self.blocked.push(host.clone());
            self.blocked.sort();
        }
        Ok(host)
    }

    pub fn add_allowed(&mut self, input: &str) -> Result<String, String> {
        let host = normalize_rule_input(input)?;
        self.blocked.retain(|existing| existing != &host);
        if !self.allowed.contains(&host) {
            self.allowed.push(host.clone());
            self.allowed.sort();
        }
        Ok(host)
    }

    pub fn remove_blocked(&mut self, host: &str) -> bool {
        remove_host(&mut self.blocked, host)
    }

    pub fn remove_allowed(&mut self, host: &str) -> bool {
        remove_host(&mut self.allowed, host)
    }

    /// Most specific rule matching `host`; allow wins on an exact tie.
    pub fn decision(&self, host: &str) -> Option<RuleMatch<'_>> {
        let host = normalize_host(host)?;
        let blocked = self
            .blocked
            .iter()
            .filter(|rule| rule_matches_host(&host, rule))
            .max_by_key(|rule| rule.len());
        let allowed = self
            .allowed
            .iter()
            .filter(|rule| rule_matches_host(&host, rule))
            .max_by_key(|rule| rule.len());
        match (blocked, allowed) {
            (Some(block), Some(allow)) => {
                if allow.len() >= block.len() {
                    Some(RuleMatch {
                        allowed: true,
                        matched: allow.as_str(),
                    })
                } else {
                    Some(RuleMatch {
                        allowed: false,
                        matched: block.as_str(),
                    })
                }
            }
            (None, Some(allow)) => Some(RuleMatch {
                allowed: true,
                matched: allow.as_str(),
            }),
            (Some(block), None) => Some(RuleMatch {
                allowed: false,
                matched: block.as_str(),
            }),
            (None, None) => None,
        }
    }
}

/// Label-aware suffix match: `example.com` matches `example.com` and `a.example.com`, but not
/// `notexample.com`.
pub fn rule_matches_host(host: &str, rule: &str) -> bool {
    host == rule
        || host
            .strip_suffix(rule)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Normalize user input: accepts a domain, `domain:port` or a full URL and returns the host.
pub fn normalize_rule_input(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Укажите домен, например analytics.example.com".to_owned());
    }
    let candidate = if let Some((_, rest)) = trimmed.split_once("://") {
        rest.split(['/', '?', '#']).next().unwrap_or(rest)
    } else {
        trimmed
    };
    normalize_host(candidate).ok_or_else(|| {
        format!("Некорректный домен: {trimmed}. Укажите имя хоста, например analytics.example.com")
    })
}

fn normalize_list(entries: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = entries
        .into_iter()
        .filter_map(|entry| normalize_rule_input(&entry).ok())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn remove_host(list: &mut Vec<String>, host: &str) -> bool {
    let Some(normalized) = normalize_rule_input(host).ok() else {
        return false;
    };
    let before = list.len();
    list.retain(|existing| existing != &normalized);
    list.len() != before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_deduplicates_rules() {
        let rules = CustomRules {
            blocked: vec![
                "Analytics.Example.com".to_owned(),
                "analytics.example.com".to_owned(),
                "not a host".to_owned(),
                "https://tracker.example.org/path".to_owned(),
            ],
            allowed: vec![
                "safe.example.com".to_owned(),
                "analytics.example.com".to_owned(),
            ],
        }
        .normalized();
        assert_eq!(
            rules.blocked,
            vec!["analytics.example.com", "tracker.example.org"]
        );
        assert_eq!(rules.allowed, vec!["safe.example.com"]);
    }

    #[test]
    fn add_and_remove_keep_lists_disjoint() {
        let mut rules = CustomRules::default();
        assert_eq!(
            rules.add_blocked("Tracker.Example.com").expect("valid"),
            "tracker.example.com"
        );
        assert!(rules.blocked.contains(&"tracker.example.com".to_owned()));

        assert_eq!(
            rules.add_allowed("tracker.example.com").expect("valid"),
            "tracker.example.com"
        );
        assert!(rules.blocked.is_empty());
        assert_eq!(rules.allowed, vec!["tracker.example.com"]);

        assert_eq!(
            rules
                .add_blocked("https://tracker.example.com/x")
                .expect("valid"),
            "tracker.example.com"
        );
        assert!(rules.allowed.is_empty());

        assert!(rules.remove_blocked("tracker.example.com"));
        assert!(!rules.remove_blocked("tracker.example.com"));

        assert!(rules.add_blocked("").is_err());
        assert!(rules.add_blocked("https://").is_err());
        assert!(rules.add_allowed("bad host!").is_err());
    }

    #[test]
    fn decision_prefers_most_specific_rule() {
        let mut rules = CustomRules::default();
        rules.add_allowed("example.com").expect("valid");
        rules.add_blocked("track.example.com").expect("valid");

        let blocked = rules.decision("a.track.example.com").expect("rule");
        assert!(!blocked.allowed);
        assert_eq!(blocked.matched, "track.example.com");

        let allowed = rules.decision("www.example.com").expect("rule");
        assert!(allowed.allowed);
        assert_eq!(allowed.matched, "example.com");

        assert!(rules.decision("notexample.com").is_none());

        // Equal suffixes: allow wins.
        let tied = CustomRules {
            blocked: vec!["same.example.com".to_owned()],
            allowed: vec!["same.example.com".to_owned()],
        };
        let decision = tied.decision("x.same.example.com").expect("rule");
        assert!(decision.allowed);
    }
}

//! Verdict types shared by the CLI, the activity store and the GPUI app.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Block,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "ALLOW",
            Action::Block => "BLOCK",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchReason {
    /// Domain matched an entry in the trackerdb domain index (DNS/SNI level).
    Domain,
    /// URL matched an adblock-style trackerdb filter rule.
    UrlFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Tracker matched, but its category is not blocked by the active policy.
    CategoryNotBlocked,
    /// Tracker matched, but the exact domain is excluded by the active profile.
    DomainExcluded,
    /// The host is explicitly allowed by a user rule (overrides all automatic blocking).
    UserAllowed,
}

/// Attribution details for the UI: who owns the tracker and how it is classified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerInfo {
    pub pattern_key: String,
    pub pattern_name: String,
    pub category_key: String,
    pub category_name: String,
    pub organization: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchDetails {
    pub reason: MatchReason,
    /// Domain or filter rule text that matched.
    pub matched: String,
    pub tracker: Option<TrackerInfo>,
    /// Whether this particular match is blocked under the active policy.
    pub blocked: bool,
    /// Set when the match was found but not blocked.
    pub skip_reason: Option<SkipReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    /// Original query as passed to the engine.
    pub query: String,
    /// Normalized hostname, when it could be extracted.
    pub host: Option<String>,
    pub action: Action,
    /// The match that decided the verdict. For `Allow` this is the best allowed tracker
    /// match (if any) so the UI can explain why a known tracker was let through.
    pub primary: Option<MatchDetails>,
    /// Other matches seen while evaluating the request.
    pub other_matches: Vec<MatchDetails>,
}

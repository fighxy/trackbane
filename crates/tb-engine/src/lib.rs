//! Trackbane decision engine: turns trackerdb matches + policy + user rules into verdicts.

mod engine;
mod heuristics;
mod policy;
mod ru_trackers;
mod rules;
mod telemetry;
mod verdict;

pub use engine::Engine;
pub use heuristics::{SUSPICION_THRESHOLD, SuspicionAssessment, assess_host, assess_request};
pub use policy::{BALANCED_EXCLUDED_DOMAINS, DEFAULT_BLOCKED_CATEGORIES, Policy};
pub use ru_trackers::{RU_TRACKER_RULES, is_ru_tracker_host, ru_tracker_match};
pub use rules::{CustomRules, RuleMatch, normalize_rule_input, rule_matches_host};
pub use telemetry::{WINDOWS_TELEMETRY_RULES, is_windows_telemetry_host, windows_telemetry_match};
pub use verdict::{Action, MatchDetails, MatchReason, SkipReason, TrackerInfo, Verdict};

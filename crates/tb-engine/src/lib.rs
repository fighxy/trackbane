//! Trackbane decision engine: turns trackerdb matches + policy into verdicts.

mod engine;
mod policy;
mod verdict;

pub use engine::Engine;
pub use policy::{BALANCED_EXCLUDED_DOMAINS, DEFAULT_BLOCKED_CATEGORIES, Policy};
pub use verdict::{Action, MatchDetails, MatchReason, SkipReason, TrackerInfo, Verdict};

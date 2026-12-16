//! Compiled, serializable Trackbane tracker database and hostname lookup.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Magic header of the Trackbane binary artifact (TrackBaNe, format v1).
pub const ARTIFACT_MAGIC: [u8; 4] = *b"TBN1";

#[derive(Debug, Error)]
pub enum DataError {
    #[error("failed to parse trackerdb JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("pattern '{pattern}' references unknown category '{category}'")]
    UnknownCategory { pattern: String, category: String },
    #[error("entry '{entry}' references unknown pattern '{pattern}'")]
    UnknownPattern { entry: String, pattern: String },
    #[error("invalid domain '{0}' in trackerdb")]
    InvalidDomain(String),
    #[error("not a Trackbane artifact: unexpected magic header")]
    BadMagic,
    #[error("artifact codec error: {0}")]
    Codec(#[from] postcard::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Category {
    pub key: String,
    pub name: String,
    pub color: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub key: String,
    pub name: String,
    pub website_url: Option<String>,
    pub country: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pattern {
    pub key: String,
    pub name: String,
    pub category_idx: u32,
    pub organization_idx: Option<u32>,
    pub website_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainEntry {
    pub domain: String,
    pub pattern_idx: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterEntry {
    pub rule: String,
    pub pattern_idx: u32,
}

/// One domain from the database matched against a hostname suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMatch<'a> {
    pub domain: &'a str,
    pub pattern_idx: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Database {
    pub source_version: String,
    pub categories: Vec<Category>,
    pub organizations: Vec<Organization>,
    pub patterns: Vec<Pattern>,
    /// Sorted by `domain` (ASCII lowercase) for suffix binary search.
    pub domains: Vec<DomainEntry>,
    /// Sorted by `rule` text.
    pub filters: Vec<FilterEntry>,
}

impl Database {
    pub fn category(&self, idx: u32) -> Option<&Category> {
        self.categories.get(idx as usize)
    }

    pub fn organization(&self, idx: u32) -> Option<&Organization> {
        self.organizations.get(idx as usize)
    }

    pub fn pattern(&self, idx: usize) -> Option<&Pattern> {
        self.patterns.get(idx)
    }

    /// Return all trackerdb domains that are suffixes of `host`, most specific first.
    ///
    /// Matching is label-aware: `not-acme.example` never matches `acme.example`, while
    /// `sub.acme.example` matches both `sub.acme.example` and `acme.example` (if listed).
    pub fn lookup_host<'a>(&'a self, host: &str) -> Vec<HostMatch<'a>> {
        let Some(normalized) = normalize_host(host) else {
            return Vec::new();
        };
        let bytes = normalized.as_bytes();
        let mut matches = Vec::new();
        let mut start = 0usize;
        loop {
            let candidate = &normalized[start..];
            if let Ok(pos) = self
                .domains
                .binary_search_by(|entry| entry.domain.as_str().cmp(candidate))
            {
                let entry = &self.domains[pos];
                matches.push(HostMatch {
                    domain: entry.domain.as_str(),
                    pattern_idx: entry.pattern_idx as usize,
                });
            }
            match bytes[start..].iter().position(|&b| b == b'.') {
                Some(offset) => start += offset + 1,
                None => break,
            }
        }
        matches
    }

    /// Serialize the database into the Trackbane artifact (`TBN1` magic + postcard payload).
    pub fn to_bytes(&self) -> Result<Vec<u8>, DataError> {
        let payload = postcard::to_allocvec(self)?;
        let mut out = Vec::with_capacity(ARTIFACT_MAGIC.len() + payload.len());
        out.extend_from_slice(&ARTIFACT_MAGIC);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Deserialize a Trackbane artifact produced by [`Database::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DataError> {
        let payload = bytes
            .strip_prefix(&ARTIFACT_MAGIC[..])
            .ok_or(DataError::BadMagic)?;
        Ok(postcard::from_bytes(payload)?)
    }
}

/// Normalize a hostname (or `host:port` authority) to lowercase ASCII without a trailing dot.
///
/// Returns `None` for empty input, IPv4/IPv6 literals, non-ASCII (IDN) names and anything
/// containing characters that cannot appear in a hostname.
pub fn normalize_host(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    let without_port = match trimmed.rsplit_once(':') {
        Some((head, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => head,
        _ => trimmed,
    };
    let host = without_port.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.contains("..") {
        return None;
    }
    let valid = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    if !valid {
        return None;
    }
    // Bare IPv4 literal or a single label without a dot cannot match a trackerdb domain.
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    Some(host)
}

#[cfg(test)]
mod tests {
    use super::normalize_host;

    #[test]
    fn normalizes_hosts() {
        assert_eq!(
            normalize_host(" Example.COM. ").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_host("example.com:443").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_host("sub.example.com").as_deref(),
            Some("sub.example.com")
        );
    }

    #[test]
    fn rejects_non_hosts() {
        assert_eq!(normalize_host(""), None);
        assert_eq!(normalize_host("https://example.com"), None);
        assert_eq!(normalize_host("127.0.0.1"), None);
        assert_eq!(normalize_host("[::1]"), None);
        assert_eq!(normalize_host("2001:db8::1"), None);
        assert_eq!(normalize_host("a..b.example"), None);
        assert_eq!(normalize_host("exa mple.com"), None);
        assert_eq!(normalize_host("яндекс.рф"), None);
    }
}

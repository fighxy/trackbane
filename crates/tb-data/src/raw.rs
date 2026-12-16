//! Raw schema of Ghostery's `trackerdb.json` (only the fields Trackbane needs).

use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct RawDatabase {
    pub categories: BTreeMap<String, RawCategory>,
    pub organizations: BTreeMap<String, RawOrganization>,
    pub patterns: BTreeMap<String, RawPattern>,
    /// domain -> pattern key
    pub domains: BTreeMap<String, String>,
    /// adblock-style filter rule -> pattern key
    pub filters: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub struct RawCategory {
    pub name: String,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RawOrganization {
    pub name: String,
    #[serde(default)]
    pub website_url: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RawPattern {
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub website_url: Option<String>,
}

//! Compilation of the raw Ghostery `trackerdb.json` into a [`Database`].

use std::collections::HashMap;

use crate::db::{
    Category, DataError, Database, DomainEntry, FilterEntry, Organization, Pattern, normalize_host,
};
use crate::raw::RawDatabase;

impl Database {
    /// Build a compiled database from the raw Ghostery `trackerdb.json` text.
    pub fn from_json_str(json: &str, source_version: impl Into<String>) -> Result<Self, DataError> {
        let raw: RawDatabase = serde_json::from_str(json)?;

        let mut category_idx: HashMap<String, u32> = HashMap::new();
        let mut categories = Vec::with_capacity(raw.categories.len());
        for (key, category) in raw.categories {
            let idx = categories.len() as u32;
            category_idx.insert(key.clone(), idx);
            categories.push(Category {
                key,
                name: category.name,
                color: category.color.unwrap_or_else(|| "#808080".to_owned()),
                description: category.description.unwrap_or_default(),
            });
        }

        let mut organization_idx: HashMap<String, u32> = HashMap::new();
        let mut organizations = Vec::with_capacity(raw.organizations.len());
        for (key, organization) in raw.organizations {
            let idx = organizations.len() as u32;
            organization_idx.insert(key.clone(), idx);
            organizations.push(Organization {
                key,
                name: organization.name,
                website_url: organization.website_url,
                country: organization.country,
            });
        }

        let mut pattern_idx: HashMap<String, u32> = HashMap::new();
        let mut patterns = Vec::with_capacity(raw.patterns.len());
        for (key, pattern) in raw.patterns {
            let Some(&category) = category_idx.get(&pattern.category) else {
                return Err(DataError::UnknownCategory {
                    pattern: key,
                    category: pattern.category,
                });
            };
            let organization = pattern
                .organization
                .and_then(|org_key| organization_idx.get(&org_key).copied());
            let idx = patterns.len() as u32;
            pattern_idx.insert(key.clone(), idx);
            patterns.push(Pattern {
                key,
                name: pattern.name,
                category_idx: category,
                organization_idx: organization,
                website_url: pattern.website_url,
            });
        }

        let mut domains = Vec::with_capacity(raw.domains.len());
        for (domain, pattern_key) in raw.domains {
            let Some(normalized) = normalize_host(&domain) else {
                return Err(DataError::InvalidDomain(domain));
            };
            let Some(&pattern) = pattern_idx.get(&pattern_key) else {
                return Err(DataError::UnknownPattern {
                    entry: domain,
                    pattern: pattern_key,
                });
            };
            domains.push(DomainEntry {
                domain: normalized,
                pattern_idx: pattern,
            });
        }
        domains.sort_by(|a, b| a.domain.cmp(&b.domain));
        domains.dedup_by(|a, b| a.domain == b.domain);

        let mut filters = Vec::with_capacity(raw.filters.len());
        for (rule, pattern_key) in raw.filters {
            let Some(&pattern) = pattern_idx.get(&pattern_key) else {
                return Err(DataError::UnknownPattern {
                    entry: rule,
                    pattern: pattern_key,
                });
            };
            let rule = rule.trim().to_owned();
            if !rule.is_empty() {
                filters.push(FilterEntry {
                    rule,
                    pattern_idx: pattern,
                });
            }
        }
        filters.sort_by(|a, b| a.rule.cmp(&b.rule));
        filters.dedup_by(|a, b| a.rule == b.rule);

        Ok(Database {
            source_version: source_version.into(),
            categories,
            organizations,
            patterns,
            domains,
            filters,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::db::Database;

    const SAMPLE: &str = r##"{
      "categories": {
        "advertising": {"name": "Advertising", "color": "#ff0000", "description": "Ads"},
        "site_analytics": {"name": "Site Analytics", "color": "#00ff00", "description": "Analytics"},
        "social_media": {"name": "Social Media", "color": "#0000ff", "description": "Social"}
      },
      "organizations": {
        "acme": {"name": "Acme Corp", "description": null, "website_url": "https://acme.example", "country": "US", "privacy_policy_url": null, "privacy_contact": null, "ghostery_id": null, "tags": []}
      },
      "patterns": {
        "acme_ads": {"name": "Acme Ads", "category": "advertising", "organization": "acme", "alias": null, "website_url": null, "ghostery_id": null, "tags": [], "domains": ["acme-ads.example", "sub.acme-ads.example"], "filters": ["||acme-ads.example/p.js$3p"]},
        "acme_social": {"name": "Acme Social", "category": "social_media", "organization": null, "alias": null, "website_url": null, "ghostery_id": null, "tags": [], "domains": ["acme-social.example"], "filters": []}
      },
      "domains": {
        "sub.acme-ads.example": "acme_ads",
        "acme-ads.example": "acme_ads",
        "acme-social.example": "acme_social"
      },
      "filters": {
        "||acme-ads.example/p.js$3p": "acme_ads"
      }
    }"##;

    #[test]
    fn compiles_and_roundtrips() {
        let db = Database::from_json_str(SAMPLE, "test").expect("sample must compile");
        assert_eq!(db.source_version, "test");
        assert_eq!(db.categories.len(), 3);
        assert_eq!(db.organizations.len(), 1);
        assert_eq!(db.patterns.len(), 2);
        assert_eq!(db.domains.len(), 3);
        assert_eq!(db.filters.len(), 1);

        let bytes = db.to_bytes().expect("artifact must encode");
        let decoded = Database::from_bytes(&bytes).expect("artifact must decode");
        assert_eq!(decoded, db);
        assert_eq!(&bytes[..4], b"TBN1");
    }

    #[test]
    fn lookup_is_most_specific_first_and_label_aware() {
        let db = Database::from_json_str(SAMPLE, "test").expect("sample must compile");

        let matches = db.lookup_host("sub.acme-ads.example");
        let domains: Vec<&str> = matches.iter().map(|m| m.domain).collect();
        assert_eq!(domains, vec!["sub.acme-ads.example", "acme-ads.example"]);

        let matches = db.lookup_host("x.acme-social.example");
        let domains: Vec<&str> = matches.iter().map(|m| m.domain).collect();
        assert_eq!(domains, vec!["acme-social.example"]);

        let matches = db.lookup_host("not-acme-ads.example");
        assert!(matches.is_empty());

        assert!(db.lookup_host("example.org").is_empty());
    }

    #[test]
    fn rejects_unknown_category_and_pattern() {
        let bad_category = r##"{
          "categories": {},
          "organizations": {},
          "patterns": {"p": {"name": "P", "category": "missing"}},
          "domains": {},
          "filters": {}
        }"##;
        assert!(Database::from_json_str(bad_category, "test").is_err());

        let bad_pattern = r##"{
          "categories": {"advertising": {"name": "Advertising"}},
          "organizations": {},
          "patterns": {},
          "domains": {"example.com": "missing"},
          "filters": {}
        }"##;
        assert!(Database::from_json_str(bad_pattern, "test").is_err());
    }
}

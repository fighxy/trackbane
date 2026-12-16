//! Blocking policy: which tracker categories are blocked and which domains are protected.

use std::collections::{BTreeSet, HashSet};

use tb_data::normalize_host;

/// Categories blocked by default in both profiles.
pub const DEFAULT_BLOCKED_CATEGORIES: &[&str] = &["advertising", "site_analytics", "pornvertising"];

/// Exact domains that the balanced profile never blocks.
///
/// Trackerdb lists navigational root domains of large consumer services inside org-level
/// `advertising` / `site_analytics` patterns (for example `google.com`, `yahoo.com`,
/// `ebayimg.com`, `yandex.ru`). Blocking them at DNS/SNI level breaks everyday sites and apps,
/// while the actual tracker subdomains (`analytics.google.com`, `mc.yandex.ru`, `ads.yahoo.com`,
/// `adn.ebay.com`, ...) stay blocked through their own, more specific pattern entries.
///
/// Exclusions are exact-domain only: a subdomain listed in trackerdb as a tracker is still
/// blocked. URL filters (e.g. `||yandex.ru/clck/click`) are not affected by these exclusions.
pub const BALANCED_EXCLUDED_DOMAINS: &[&str] = &[
    // Google (pattern "google": regional portals, g.co, search.app)
    "google.at",
    "google.be",
    "google.ca",
    "google.ch",
    "google.co.id",
    "google.co.in",
    "google.co.jp",
    "google.co.ma",
    "google.co.th",
    "google.co.uk",
    "google.com",
    "google.com.ar",
    "google.com.au",
    "google.com.br",
    "google.com.mx",
    "google.com.tr",
    "google.com.tw",
    "google.com.ua",
    "google.cz",
    "google.de",
    "google.dk",
    "google.dz",
    "google.es",
    "google.fi",
    "google.fr",
    "google.gr",
    "google.hu",
    "google.ie",
    "google.it",
    "google.nl",
    "google.no",
    "google.pl",
    "google.pt",
    "google.ro",
    "google.rs",
    "google.ru",
    "google.se",
    "google.tn",
    "search.app",
    "g.co",
    // Meta (pattern "facebook")
    "facebook.com",
    "facebook.net",
    // Yahoo / AOL / Verizon Media
    "yahoo.com",
    "yahooapis.com",
    "yimg.com",
    "tumblr.com",
    "aol.com",
    "verizonmedia.com",
    // Yahoo Japan (pattern "yahoo_japan_retargeting")
    "yahoo.co.jp",
    "yahooapis.jp",
    "yimg.jp",
    // eBay (pattern "ebay")
    "ebay.com",
    "ebay.de",
    "ebay-us.com",
    "ebayimg.com",
    "ebaydesc.com",
    "ebayrtm.com",
    "ebaystatic.com",
    "ebayclassifiedsgroup.com",
    "ebaycommercenetwork.com",
    "classistatic.de",
    // Bing navigation (pattern "bing_ads" also lists ads.microsoft.com / bat.r.msn.com - keep blocked)
    "bing.com",
    "bing.net",
    "bing-int.com",
    // Yandex (pattern "yandex"): the search portal and the static CDN. `yastatic.net` serves
    // maps, captcha, share buttons and other non-ad scripts on many Russian sites, so blocking
    // it in the balanced profile breaks pages; tracker subdomains/domains stay blocked.
    "yandex.ru",
    "yandex.net",
    "yastatic.net",
    // Other consumer services that trackerdb files under blocked categories
    "apple.com",
    "snapchat.com",
    "shopify.com",
    "fiverr.com",
    "beeline.ru",
    "rambler.ru",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    blocked_categories: BTreeSet<String>,
    excluded_domains: HashSet<String>,
    block_windows_telemetry: bool,
    block_russian_trackers: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self::balanced()
    }
}

impl Policy {
    /// Balanced profile: default categories blocked, navigational root domains protected,
    /// built-in Windows/Office telemetry list enabled.
    pub fn balanced() -> Self {
        Self {
            blocked_categories: DEFAULT_BLOCKED_CATEGORIES
                .iter()
                .map(|category| (*category).to_owned())
                .collect(),
            excluded_domains: BALANCED_EXCLUDED_DOMAINS
                .iter()
                .map(|domain| (*domain).to_owned())
                .collect(),
            block_windows_telemetry: true,
            block_russian_trackers: true,
        }
    }

    /// Strict profile: default categories blocked, no domain exclusions, built-in Windows/Office
    /// telemetry and Russian tracker lists enabled.
    pub fn strict() -> Self {
        Self {
            blocked_categories: DEFAULT_BLOCKED_CATEGORIES
                .iter()
                .map(|category| (*category).to_owned())
                .collect(),
            excluded_domains: HashSet::new(),
            block_windows_telemetry: true,
            block_russian_trackers: true,
        }
    }

    /// Enable or disable the built-in Russian tracker/counter/adtech host list.
    pub fn set_russian_trackers_blocking(&mut self, block: bool) -> &mut Self {
        self.block_russian_trackers = block;
        self
    }

    /// Whether the built-in Russian tracker/counter/adtech host list is active.
    pub fn blocks_russian_trackers(&self) -> bool {
        self.block_russian_trackers
    }

    /// Enable or disable the built-in Windows/Office telemetry host list.
    pub fn set_windows_telemetry_blocking(&mut self, block: bool) -> &mut Self {
        self.block_windows_telemetry = block;
        self
    }

    /// Whether the built-in Windows/Office telemetry host list is active.
    pub fn blocks_windows_telemetry(&self) -> bool {
        self.block_windows_telemetry
    }

    pub fn block_category(&mut self, key: &str) -> &mut Self {
        let key = key.trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.blocked_categories.insert(key);
        }
        self
    }

    pub fn allow_category(&mut self, key: &str) -> &mut Self {
        self.blocked_categories
            .remove(&key.trim().to_ascii_lowercase());
        self
    }

    pub fn exclude_domain(&mut self, domain: &str) -> &mut Self {
        if let Some(host) = normalize_host(domain) {
            self.excluded_domains.insert(host);
        }
        self
    }

    pub fn is_category_blocked(&self, key: &str) -> bool {
        self.blocked_categories.contains(key)
    }

    /// `domain` must be an exact domain from the trackerdb domain index.
    pub fn is_domain_excluded(&self, domain: &str) -> bool {
        self.excluded_domains.contains(domain)
    }

    pub fn blocked_categories(&self) -> impl Iterator<Item = &str> {
        self.blocked_categories.iter().map(String::as_str)
    }

    pub fn excluded_domains(&self) -> impl Iterator<Item = &str> {
        self.excluded_domains.iter().map(String::as_str)
    }
}

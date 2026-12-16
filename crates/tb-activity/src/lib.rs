//! Activity store for the "which process contacted which address and what happened" UI.
//!
//! `tb-net` converts captured requests into [`RequestEvent`]s (with process attribution),
//! [`ActivityStore`] aggregates them per process and per host, and the GPUI app renders the
//! resulting summaries / snapshots.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use tb_engine::{Action, MatchReason, SkipReason, TrackerInfo, Verdict};

/// Maximum number of distinct remote IPs remembered per address.
const MAX_REMOTE_IPS: usize = 8;

/// Identity of the process that initiated a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Image name, e.g. `chrome.exe`.
    pub name: String,
    /// Full path to the executable when available.
    pub exe_path: Option<String>,
}

impl ProcessInfo {
    pub fn new(pid: u32, name: impl Into<String>) -> Self {
        Self {
            pid,
            name: name.into(),
            exe_path: None,
        }
    }

    pub fn with_exe_path(mut self, path: impl Into<String>) -> Self {
        self.exe_path = Some(path.into());
        self
    }
}

/// Where the request was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureSource {
    Dns,
    Sni,
    Http,
    HttpsMitm,
}

impl CaptureSource {
    pub fn as_str(self) -> &'static str {
        match self {
            CaptureSource::Dns => "dns",
            CaptureSource::Sni => "sni",
            CaptureSource::Http => "http",
            CaptureSource::HttpsMitm => "https_mitm",
        }
    }
}

/// A single captured request, ready to be recorded in the [`ActivityStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEvent {
    /// Unix timestamp in milliseconds.
    pub timestamp_ms: u64,
    pub process: ProcessInfo,
    /// Hostname the process connected to (normalized, punycode).
    pub host: String,
    /// Full URL when known (HTTP proxy / MITM mode); `None` for DNS/SNI-only captures.
    pub url: Option<String>,
    /// Destination port if known (443, 80, 53, ...).
    pub port: Option<u16>,
    /// Remote IP addresses observed for this request.
    #[serde(default)]
    pub remote_ips: Vec<String>,
    pub source: CaptureSource,
    pub action: Action,
    /// Tracker attribution cloned from the verdict (pattern, category, organization).
    pub tracker: Option<TrackerInfo>,
    /// Domain or filter rule that matched.
    pub matched: Option<String>,
    pub match_reason: Option<MatchReason>,
    pub skip_reason: Option<SkipReason>,
}

impl RequestEvent {
    /// Build an event from the engine verdict for `host`. URL, port and IPs can be added
    /// with the builder methods below.
    pub fn from_verdict(
        timestamp_ms: u64,
        process: ProcessInfo,
        host: impl Into<String>,
        verdict: &Verdict,
        source: CaptureSource,
    ) -> Self {
        let primary = verdict.primary.as_ref();
        Self {
            timestamp_ms,
            process,
            host: host.into(),
            url: None,
            port: None,
            remote_ips: Vec::new(),
            source,
            action: verdict.action,
            tracker: primary.and_then(|details| details.tracker.clone()),
            matched: primary.map(|details| details.matched.clone()),
            match_reason: primary.map(|details| details.reason),
            skip_reason: primary.and_then(|details| details.skip_reason),
        }
    }

    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn with_remote_ips<I, S>(mut self, ips: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.remote_ips = ips.into_iter().map(Into::into).collect();
        self
    }
}

/// A recorded event with a monotonically increasing id assigned by the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestRecord {
    pub id: u64,
    pub event: RequestEvent,
}

/// Per-process totals for the process list in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub blocked: u64,
    pub allowed: u64,
    pub last_seen_ms: u64,
    pub unique_hosts: usize,
}

/// Aggregated view of one address (host) for a single process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressSummary {
    pub host: String,
    pub blocked: u64,
    pub allowed: u64,
    pub last_seen_ms: u64,
    pub last_action: Option<Action>,
    /// Last full URL seen for this host (MITM/HTTP captures only).
    pub last_url: Option<String>,
    pub ports: Vec<u16>,
    pub remote_ips: Vec<String>,
    pub sources: Vec<CaptureSource>,
    /// Last seen tracker attribution for this host.
    pub tracker: Option<TrackerInfo>,
    pub matched: Option<String>,
    pub match_reason: Option<MatchReason>,
    /// Why the last occurrence was allowed (category off / domain excluded).
    pub skip_reason: Option<SkipReason>,
}

/// Everything the dashboard needs in one serializable value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivitySnapshot {
    pub total_blocked: u64,
    pub total_allowed: u64,
    pub processes: Vec<ProcessSummary>,
    /// Newest first, capped by the limit passed to [`ActivityStore::snapshot`].
    pub recent: Vec<RequestRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ProcessKey {
    name: String,
    pid: u32,
}

#[derive(Debug, Clone)]
struct ProcessRecord {
    info: ProcessInfo,
    blocked: u64,
    allowed: u64,
    last_seen_ms: u64,
    addresses: BTreeMap<String, AddressRecord>,
}

impl ProcessRecord {
    fn new(info: ProcessInfo) -> Self {
        Self {
            info,
            blocked: 0,
            allowed: 0,
            last_seen_ms: 0,
            addresses: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct AddressRecord {
    blocked: u64,
    allowed: u64,
    last_seen_ms: u64,
    last_action: Option<Action>,
    last_url: Option<String>,
    ports: BTreeSet<u16>,
    remote_ips: BTreeSet<String>,
    sources: BTreeSet<CaptureSource>,
    tracker: Option<TrackerInfo>,
    matched: Option<String>,
    match_reason: Option<MatchReason>,
    skip_reason: Option<SkipReason>,
}

impl AddressRecord {
    fn new() -> Self {
        Self {
            blocked: 0,
            allowed: 0,
            last_seen_ms: 0,
            last_action: None,
            last_url: None,
            ports: BTreeSet::new(),
            remote_ips: BTreeSet::new(),
            sources: BTreeSet::new(),
            tracker: None,
            matched: None,
            match_reason: None,
            skip_reason: None,
        }
    }

    fn apply(&mut self, event: &RequestEvent) {
        match event.action {
            Action::Block => self.blocked += 1,
            Action::Allow => self.allowed += 1,
        }
        self.last_seen_ms = event.timestamp_ms;
        self.last_action = Some(event.action);
        if let Some(url) = &event.url {
            self.last_url = Some(url.clone());
        }
        if let Some(port) = event.port {
            self.ports.insert(port);
        }
        for ip in &event.remote_ips {
            if !self.remote_ips.contains(ip) && self.remote_ips.len() < MAX_REMOTE_IPS {
                self.remote_ips.insert(ip.clone());
            }
        }
        self.sources.insert(event.source);
        self.tracker = event.tracker.clone();
        self.matched = event.matched.clone();
        self.match_reason = event.match_reason;
        self.skip_reason = event.skip_reason;
    }

    fn summary(&self, host: &str) -> AddressSummary {
        AddressSummary {
            host: host.to_owned(),
            blocked: self.blocked,
            allowed: self.allowed,
            last_seen_ms: self.last_seen_ms,
            last_action: self.last_action,
            last_url: self.last_url.clone(),
            ports: self.ports.iter().copied().collect(),
            remote_ips: self.remote_ips.iter().cloned().collect(),
            sources: self.sources.iter().copied().collect(),
            tracker: self.tracker.clone(),
            matched: self.matched.clone(),
            match_reason: self.match_reason,
            skip_reason: self.skip_reason,
        }
    }
}

/// In-memory activity aggregation: per-process totals, per-address breakdown and a bounded
/// ring buffer of the most recent events. Persistence (SQLite) is a later step.
#[derive(Debug, Clone)]
pub struct ActivityStore {
    capacity: usize,
    next_id: u64,
    total_blocked: u64,
    total_allowed: u64,
    processes: BTreeMap<ProcessKey, ProcessRecord>,
    records: VecDeque<RequestRecord>,
}

impl ActivityStore {
    /// `capacity` is the number of recent events kept in the ring buffer.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_id: 1,
            total_blocked: 0,
            total_allowed: 0,
            processes: BTreeMap::new(),
            records: VecDeque::new(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn total_blocked(&self) -> u64 {
        self.total_blocked
    }

    pub fn total_allowed(&self) -> u64 {
        self.total_allowed
    }

    /// Record an event and return its assigned id.
    pub fn record(&mut self, event: RequestEvent) -> u64 {
        let id = self.next_id;
        self.next_id += 1;

        match event.action {
            Action::Block => self.total_blocked += 1,
            Action::Allow => self.total_allowed += 1,
        }

        let key = ProcessKey {
            name: event.process.name.clone(),
            pid: event.process.pid,
        };
        let process = self
            .processes
            .entry(key)
            .or_insert_with(|| ProcessRecord::new(event.process.clone()));
        process.info = event.process.clone();
        match event.action {
            Action::Block => process.blocked += 1,
            Action::Allow => process.allowed += 1,
        }
        process.last_seen_ms = event.timestamp_ms;
        let address = process
            .addresses
            .entry(event.host.clone())
            .or_insert_with(AddressRecord::new);
        address.apply(&event);

        self.records.push_back(RequestRecord { id, event });
        while self.records.len() > self.capacity {
            self.records.pop_front();
        }
        id
    }

    /// Processes sorted by blocked count (desc), then name and pid.
    pub fn processes(&self) -> Vec<ProcessSummary> {
        let mut out: Vec<ProcessSummary> = self
            .processes
            .values()
            .map(|process| ProcessSummary {
                pid: process.info.pid,
                name: process.info.name.clone(),
                exe_path: process.info.exe_path.clone(),
                blocked: process.blocked,
                allowed: process.allowed,
                last_seen_ms: process.last_seen_ms,
                unique_hosts: process.addresses.len(),
            })
            .collect();
        out.sort_by(|a, b| {
            b.blocked
                .cmp(&a.blocked)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.pid.cmp(&b.pid))
        });
        out
    }

    /// Addresses contacted by a process, sorted by blocked count (desc), then last seen.
    pub fn addresses(&self, process_name: &str, pid: u32) -> Vec<AddressSummary> {
        let key = ProcessKey {
            name: process_name.to_owned(),
            pid,
        };
        let Some(process) = self.processes.get(&key) else {
            return Vec::new();
        };
        let mut out: Vec<AddressSummary> = process
            .addresses
            .iter()
            .map(|(host, record)| record.summary(host))
            .collect();
        out.sort_by(|a, b| {
            b.blocked
                .cmp(&a.blocked)
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| a.host.cmp(&b.host))
        });
        out
    }

    /// Most recent events, newest first.
    pub fn recent(&self, limit: usize) -> Vec<RequestRecord> {
        self.records.iter().rev().take(limit).cloned().collect()
    }

    pub fn snapshot(&self, recent_limit: usize) -> ActivitySnapshot {
        ActivitySnapshot {
            total_blocked: self.total_blocked,
            total_allowed: self.total_allowed,
            processes: self.processes(),
            recent: self.recent(recent_limit),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(ts: u64, pid: u32, name: &str, host: &str, action: Action) -> RequestEvent {
        RequestEvent {
            timestamp_ms: ts,
            process: ProcessInfo::new(pid, name),
            host: host.to_owned(),
            url: None,
            port: None,
            remote_ips: Vec::new(),
            source: CaptureSource::Sni,
            action,
            tracker: None,
            matched: None,
            match_reason: None,
            skip_reason: None,
        }
    }

    #[test]
    fn aggregates_per_process_and_address() {
        let mut store = ActivityStore::new(100);

        let first = event(1_000, 100, "chrome.exe", "mc.yandex.ru", Action::Block)
            .with_url("https://mc.yandex.ru/collect?t=1")
            .with_port(443)
            .with_remote_ips(["77.88.55.50"]);
        let id1 = store.record(first);
        let id2 = store.record(event(
            2_000,
            100,
            "chrome.exe",
            "mc.yandex.ru",
            Action::Block,
        ));
        store.record(event(
            3_000,
            100,
            "chrome.exe",
            "www.google.com",
            Action::Allow,
        ));
        store.record(event(
            4_000,
            4,
            "svchost.exe",
            "analytics.google.com",
            Action::Block,
        ));

        assert_eq!(id1, 1);
        assert_eq!(id2, 2);
        assert_eq!(store.total_blocked(), 3);
        assert_eq!(store.total_allowed(), 1);

        let processes = store.processes();
        assert_eq!(processes.len(), 2);
        assert_eq!(processes[0].name, "chrome.exe");
        assert_eq!(processes[0].blocked, 2);
        assert_eq!(processes[0].allowed, 1);
        assert_eq!(processes[0].unique_hosts, 2);
        assert_eq!(processes[1].name, "svchost.exe");
        assert_eq!(processes[1].blocked, 1);

        let addresses = store.addresses("chrome.exe", 100);
        assert_eq!(addresses.len(), 2);
        let yandex = &addresses[0];
        assert_eq!(yandex.host, "mc.yandex.ru");
        assert_eq!(yandex.blocked, 2);
        assert_eq!(yandex.allowed, 0);
        assert_eq!(yandex.last_action, Some(Action::Block));
        assert_eq!(
            yandex.last_url.as_deref(),
            Some("https://mc.yandex.ru/collect?t=1")
        );
        assert_eq!(yandex.ports, vec![443]);
        assert_eq!(yandex.remote_ips, vec!["77.88.55.50"]);
        assert_eq!(yandex.sources, vec![CaptureSource::Sni]);
        assert_eq!(addresses[1].host, "www.google.com");
        assert_eq!(addresses[1].blocked, 0);
        assert_eq!(addresses[1].allowed, 1);

        let google = &addresses[1];
        assert_eq!(google.last_seen_ms, 3_000);
    }

    #[test]
    fn keeps_bounded_recent_events_newest_first() {
        let mut store = ActivityStore::new(2);
        store.record(event(1, 10, "a.exe", "one.example", Action::Allow));
        store.record(event(2, 10, "a.exe", "two.example", Action::Block));
        store.record(event(3, 20, "b.exe", "three.example", Action::Block));

        let recent = store.recent(10);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].id, 3);
        assert_eq!(recent[0].event.process.name, "b.exe");
        assert_eq!(recent[1].id, 2);

        let snapshot = store.snapshot(1);
        assert_eq!(snapshot.total_blocked, 2);
        assert_eq!(snapshot.total_allowed, 1);
        assert_eq!(snapshot.processes.len(), 2);
        assert_eq!(snapshot.recent.len(), 1);
        assert_eq!(snapshot.recent[0].id, 3);
    }
}

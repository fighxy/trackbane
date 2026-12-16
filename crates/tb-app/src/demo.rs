//! Database loading and synthetic demo events for the UI (before live TUN/DNS wiring).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tb_activity::{ActivityStore, CaptureSource, ProcessInfo, RequestEvent};
use tb_data::Database;
use tb_engine::Engine;

pub fn load_database(explicit: Option<&Path>) -> (Arc<Database>, String) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(path) = explicit {
        candidates.push(path.to_path_buf());
    }
    candidates.push(PathBuf::from("data/trackerdb.bin"));
    candidates.push(PathBuf::from("data/trackerdb.json"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("data").join("trackerdb.bin"));
            candidates.push(dir.join("data").join("trackerdb.json"));
            // `cargo run` puts the exe into target/debug or target/release: ../../data
            if let Some(workspace) = dir.parent().and_then(|target| target.parent()) {
                candidates.push(workspace.join("data").join("trackerdb.bin"));
                candidates.push(workspace.join("data").join("trackerdb.json"));
            }
        }
    }

    for path in candidates {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let database = if bytes.starts_with(&tb_data::ARTIFACT_MAGIC[..]) {
            Database::from_bytes(&bytes).ok()
        } else {
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| Database::from_json_str(text, "local").ok())
        };
        if let Some(database) = database {
            let status = format!(
                "База: {} паттернов, {} доменов · {}",
                database.patterns.len(),
                database.domains.len(),
                path.display()
            );
            return (Arc::new(database), status);
        }
    }

    let empty = Database {
        source_version: "none".to_owned(),
        categories: Vec::new(),
        organizations: Vec::new(),
        patterns: Vec::new(),
        domains: Vec::new(),
        filters: Vec::new(),
    };
    (
        Arc::new(empty),
        "База не найдена: выполните `trackbane convert data/trackerdb.json -o data/trackerdb.bin`"
            .to_owned(),
    )
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Synthetic capture passed through the real engine, so the UI has realistic data before live
/// TUN/DNS streams are connected.
pub fn seed_demo(engine: &Engine) -> ActivityStore {
    let mut store = ActivityStore::new(500);

    let chrome = ProcessInfo::new(4321, "chrome.exe")
        .with_exe_path(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
    let telegram = ProcessInfo::new(8888, "telegram.exe")
        .with_exe_path(r"C:\Program Files\Telegram Desktop\Telegram.exe");
    let svchost = ProcessInfo::new(1024, "svchost.exe");

    let base = unix_ms().saturating_sub(6_000);

    let record = |store: &mut ActivityStore,
                  ts: u64,
                  process: &ProcessInfo,
                  query: &str,
                  request_type: &str,
                  url: Option<&str>,
                  port: Option<u16>,
                  ips: &[&str],
                  source: CaptureSource| {
        let verdict = engine.check_input(query, None, request_type);
        let host = verdict.host.clone().unwrap_or_else(|| query.to_owned());
        let mut event = RequestEvent::from_verdict(ts, process.clone(), host, &verdict, source);
        if let Some(url) = url {
            event = event.with_url(url);
        }
        if let Some(port) = port {
            event = event.with_port(port);
        }
        if !ips.is_empty() {
            event = event.with_remote_ips(ips.iter().copied());
        }
        store.record(event);
    };

    // chrome.exe: HTTPS MITM-style events (full URL + SNI attribution)
    record(
        &mut store,
        base + 120,
        &chrome,
        "https://mc.yandex.ru/collect?t=1",
        "xhr",
        Some("https://mc.yandex.ru/collect?t=1"),
        Some(443),
        &["77.88.55.50"],
        CaptureSource::HttpsMitm,
    );
    record(
        &mut store,
        base + 340,
        &chrome,
        "https://mc.yandex.ru/collect?t=2",
        "xhr",
        Some("https://mc.yandex.ru/collect?t=2"),
        Some(443),
        &["77.88.55.50"],
        CaptureSource::HttpsMitm,
    );
    record(
        &mut store,
        base + 610,
        &chrome,
        "https://analytics.google.com/g/collect?v=2",
        "xhr",
        Some("https://analytics.google.com/g/collect?v=2"),
        Some(443),
        &["142.250.74.14"],
        CaptureSource::HttpsMitm,
    );
    record(
        &mut store,
        base + 900,
        &chrome,
        "https://www.google.com/search?q=trackbane",
        "document",
        Some("https://www.google.com/search?q=trackbane"),
        Some(443),
        &["142.250.74.14"],
        CaptureSource::HttpsMitm,
    );
    record(
        &mut store,
        base + 1_250,
        &chrome,
        "https://doubleclick.net/pagead/id",
        "script",
        Some("https://doubleclick.net/pagead/id"),
        Some(443),
        &["142.250.74.14"],
        CaptureSource::HttpsMitm,
    );
    record(
        &mut store,
        base + 1_500,
        &chrome,
        "https://yandex.ru/clck/click?x=1",
        "xhr",
        Some("https://yandex.ru/clck/click?x=1"),
        Some(443),
        &["77.88.55.100"],
        CaptureSource::HttpsMitm,
    );
    // telegram.exe: SNI-only capture (no URL/path)
    record(
        &mut store,
        base + 2_000,
        &telegram,
        "google-analytics.com",
        "xhr",
        None,
        Some(443),
        &["142.250.74.14"],
        CaptureSource::Sni,
    );
    record(
        &mut store,
        base + 2_600,
        &telegram,
        "example.com",
        "xhr",
        None,
        Some(443),
        &["93.184.216.34"],
        CaptureSource::Sni,
    );
    // svchost.exe: background / OS-level traffic
    record(
        &mut store,
        base + 3_000,
        &svchost,
        "analytics.tiktok.com",
        "xhr",
        None,
        Some(443),
        &["23.63.0.1"],
        CaptureSource::Sni,
    );

    store
}

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand, ValueEnum};
use tb_activity::{
    ActivityStore, AddressSummary, CaptureSource, ProcessInfo, ProcessSummary, RequestEvent,
    RequestRecord,
};
use tb_data::Database;
use tb_engine::{Engine, MatchDetails, MatchReason, Policy, SkipReason, TrackerInfo, Verdict};
use tb_net::tun::{TunProxy, TunProxyConfig};
use tb_net::tun_win::{self, WintunConfig, WintunDevice};
use tb_net::upstreams::{ResolverCatalog, probe_catalog};
use tokio::sync::mpsc;

const DEFAULT_DB_PATH: &str = "data/trackerdb.bin";

#[derive(Debug, Parser)]
#[command(
    name = "trackbane",
    version,
    about = "Trackbane — tracker & telemetry blocking engine (MVP tooling)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compile Ghostery trackerdb.json into a compact Trackbane artifact
    Convert {
        /// Path to the raw trackerdb.json
        input: PathBuf,
        /// Output artifact path
        #[arg(short, long, default_value = DEFAULT_DB_PATH)]
        output: PathBuf,
        /// Source version label stored in the artifact (e.g. 1.0.992)
        #[arg(long, default_value = "unknown")]
        source_version: String,
    },
    /// Show summary statistics of an artifact
    Stats {
        #[arg(long, default_value = DEFAULT_DB_PATH)]
        db: PathBuf,
    },
    /// Check hostnames or URLs against the trackerdb
    Check {
        #[arg(long, default_value = DEFAULT_DB_PATH)]
        db: PathBuf,
        /// Policy profile: balanced protects navigational root domains, strict blocks all trackerdb domains
        #[arg(long, value_enum, default_value_t = Profile::Balanced)]
        profile: Profile,
        /// Extra category to block (repeatable), e.g. social_media
        #[arg(long = "block-category")]
        block_categories: Vec<String>,
        /// Category to unblock (repeatable), e.g. site_analytics
        #[arg(long = "allow-category")]
        allow_categories: Vec<String>,
        /// Request type for URL filter matching: xhr, script, image, document, ...
        #[arg(long, default_value = "xhr")]
        request_type: String,
        /// First-party source URL for $3p/$1p filters; omit to treat requests as third-party
        #[arg(long)]
        source_url: Option<String>,
        /// Print machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Hostnames or URLs (URLs must include a scheme, e.g. https://example.com/ads.js)
        #[arg(required = true, value_name = "HOST_OR_URL")]
        queries: Vec<String>,
    },
    /// Run a built-in sample capture and print the per-process report the GPUI app will show
    Demo {
        #[arg(long, default_value = DEFAULT_DB_PATH)]
        db: PathBuf,
        /// Print the full report as JSON (process summaries + addresses + recent events)
        #[arg(long)]
        json: bool,
    },
    /// Probe system and built-in public DNS resolvers over plain UDP/53
    DnsProbe {
        /// Domain to resolve during probing
        #[arg(long, default_value = "example.com")]
        domain: String,
        /// Per-resolver timeout in milliseconds
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
    /// Run TUN/SNI mode on Windows (Administrator + wintun.dll are required)
    Tun {
        #[arg(long, default_value = DEFAULT_DB_PATH)]
        db: PathBuf,
        /// Path to the signed wintun.dll (https://www.wintun.net/); default: system library search
        #[arg(long)]
        wintun_dll: Option<PathBuf>,
        /// Wintun adapter name
        #[arg(long, default_value = "Trackbane")]
        adapter_name: String,
        /// Do not install routes (only start the adapter and the SNI proxy)
        #[arg(long)]
        no_routes: bool,
        /// Do not drop QUIC (UDP/443); note that HTTPS over QUIC cannot be SNI-filtered
        #[arg(long)]
        allow_quic: bool,
        /// Print only blocked connections
        #[arg(long)]
        blocked_only: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Profile {
    Balanced,
    Strict,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Convert {
            input,
            output,
            source_version,
        } => {
            let json = fs::read_to_string(&input)
                .with_context(|| format!("failed to read {}", input.display()))?;
            let db = Database::from_json_str(&json, source_version)
                .with_context(|| format!("failed to compile {}", input.display()))?;
            let bytes = db.to_bytes().context("failed to encode artifact")?;
            if let Some(parent) = output.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .with_context(|| format!("failed to create {}", parent.display()))?;
                }
            }
            fs::write(&output, &bytes)
                .with_context(|| format!("failed to write {}", output.display()))?;
            println!(
                "compiled {} -> {} ({} bytes)",
                input.display(),
                output.display(),
                bytes.len()
            );
            println!("source version: {}", db.source_version);
            println!(
                "categories: {}, organizations: {}, patterns: {}, domains: {}, filters: {}",
                db.categories.len(),
                db.organizations.len(),
                db.patterns.len(),
                db.domains.len(),
                db.filters.len()
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Stats { db } => {
            let db = load_db(&db)?;
            println!("source version: {}", db.source_version);
            println!("categories: {}", db.categories.len());
            println!("organizations: {}", db.organizations.len());
            println!("patterns: {}", db.patterns.len());
            println!("domains: {}", db.domains.len());
            println!("filters: {}", db.filters.len());
            let mut per_category: BTreeMap<&str, usize> = BTreeMap::new();
            for pattern in &db.patterns {
                if let Some(category) = db.category(pattern.category_idx) {
                    *per_category.entry(category.key.as_str()).or_default() += 1;
                }
            }
            println!("patterns by category:");
            for (key, count) in per_category {
                println!("  {key:<22} {count}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Check {
            db,
            profile,
            block_categories,
            allow_categories,
            request_type,
            source_url,
            json,
            queries,
        } => {
            let db = load_db(&db)?;
            let mut policy = match profile {
                Profile::Balanced => Policy::balanced(),
                Profile::Strict => Policy::strict(),
            };
            for key in &block_categories {
                policy.block_category(key);
            }
            for key in &allow_categories {
                policy.allow_category(key);
            }
            let engine = Engine::new(Arc::new(db), policy);

            if json {
                let verdicts: Vec<Verdict> = queries
                    .iter()
                    .map(|query| engine.check_input(query, source_url.as_deref(), &request_type))
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&verdicts)
                        .context("failed to serialize verdicts")?
                );
            } else {
                for query in &queries {
                    let verdict = engine.check_input(query, source_url.as_deref(), &request_type);
                    print_verdict(&verdict);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Demo { db, json } => {
            run_demo(&db, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::DnsProbe { domain, timeout_ms } => {
            run_dns_probe(&domain, timeout_ms).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Tun {
            db,
            wintun_dll,
            adapter_name,
            no_routes,
            allow_quic,
            blocked_only,
        } => {
            run_tun(
                &db,
                wintun_dll,
                &adapter_name,
                no_routes,
                allow_quic,
                blocked_only,
            )
            .await?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_tun(
    db_path: &Path,
    wintun_dll: Option<PathBuf>,
    adapter_name: &str,
    no_routes: bool,
    allow_quic: bool,
    blocked_only: bool,
) -> Result<()> {
    let db = load_db(db_path)?;
    let engine = Arc::new(Engine::new(Arc::new(db), Policy::balanced()));

    // Discover the physical default route before any TUN route is installed.
    let upstream = tb_net::tun_win::discover_default_route_v4();
    let wintun_config = WintunConfig {
        dll_path: wintun_dll,
        adapter_name: adapter_name.to_owned(),
        ..WintunConfig::default()
    };
    let (device, channels) = WintunDevice::start(&wintun_config).map_err(|err| anyhow!("{err}"))?;
    let tun_if_index = device.if_index();
    println!(
        "TUN adapter '{}' started (ifIndex {tun_if_index})",
        device.adapter_name()
    );

    let route_guard = if no_routes {
        None
    } else {
        let upstream = upstream.clone().ok_or_else(|| {
            anyhow!("no IPv4 default route found; cannot install LAN-safe routes (use --no-routes to skip)")
        })?;
        let routes = tun_win::plan_routes(tun_if_index, &upstream);
        let guard = tun_win::apply_routes(routes).map_err(|err| anyhow!("{err}"))?;
        println!(
            "Routes: 0.0.0.0/1 + 128.0.0.0/1 -> TUN; LAN/link-local/multicast bypass via ifIndex {} (gateway {}); IPv6 stays direct",
            upstream.if_index, upstream.gateway
        );
        Some(guard)
    };

    let mut proxy_config = TunProxyConfig {
        block_quic: !allow_quic,
        ..TunProxyConfig::default()
    };
    // Bind the proxy's own upstream sockets to the physical adapter (IP_UNICAST_IF),
    // otherwise they would be routed back into the TUN and loop.
    proxy_config.bypass_if_index = upstream.as_ref().map(|route| route.if_index);

    let (events_tx, mut events_rx) = mpsc::unbounded_channel::<RequestEvent>();
    let proxy = TunProxy::new(engine, proxy_config, Some(events_tx));
    let mut proxy_task = tokio::spawn(proxy.run(channels.packets_in, channels.packets_out));

    println!("TUN/SNI filtering active. Press Ctrl+C to stop.");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!();
                println!("Stopping...");
                break;
            }
            event = events_rx.recv() => {
                match event {
                    Some(event) => {
                        if !blocked_only || event.action == tb_engine::Action::Block {
                            print_tun_event(&event);
                        }
                    }
                    None => break,
                }
            }
            result = &mut proxy_task => {
                match result {
                    Ok(Ok(())) => eprintln!("proxy stopped"),
                    Ok(Err(err)) => eprintln!("proxy error: {err}"),
                    Err(err) => eprintln!("proxy task failed: {err}"),
                }
                break;
            }
        }
    }

    // Stop the proxy first (drops packet channels), then remove routes and the adapter.
    proxy_task.abort();
    let _ = proxy_task.await;
    drop(route_guard);
    device.shutdown();
    drop(device);
    println!("Stopped; routes removed.");
    Ok(())
}

fn print_tun_event(event: &RequestEvent) {
    let process = format!("{} (pid {})", event.process.name, event.process.pid);
    let mut details: Vec<String> = Vec::new();
    details.push(describe_tracker(event.tracker.as_ref()));
    if let Some(matched) = &event.matched {
        let label = match event.match_reason {
            Some(MatchReason::Domain) => "domain",
            Some(MatchReason::UrlFilter) => "filter",
            _ => "matched",
        };
        details.push(format!("{label} \"{matched}\""));
    }
    if let Some(skip) = event.skip_reason {
        details.push(describe_skip(skip).to_owned());
    }
    let target = match event.port {
        Some(port) => format!("{}:{port}", event.host),
        None => event.host.clone(),
    };
    println!(
        "{:<5} {} → {} [{}] · {}",
        event.action.as_str(),
        process,
        target,
        event.source.as_str(),
        details.join(" · ")
    );
}

async fn run_dns_probe(domain: &str, timeout_ms: u64) -> Result<()> {
    let system_dns = tb_net::windows::discover_system_dns();
    let system_text = if system_dns.is_empty() {
        "(не обнаружены)".to_owned()
    } else {
        system_dns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!("Системные DNS: {system_text}");
    let catalog = ResolverCatalog::new(&system_dns, Vec::new());
    let probes = probe_catalog(&catalog, domain, Duration::from_millis(timeout_ms), None).await;
    println!(
        "Проверка резолверов: домен {domain}, таймаут {timeout_ms} мс, всего адресов {}",
        probes.len()
    );
    for probe in &probes {
        let status = if probe.ok { "OK  " } else { "FAIL" };
        let latency = match probe.latency_ms {
            Some(ms) => format!("{ms:>5.0} ms"),
            None => "       ".to_owned(),
        };
        println!(
            "  {status} {latency}  {:<28} {:<18} {}",
            probe.name, probe.server, probe.detail
        );
    }
    Ok(())
}

fn load_db(path: &Path) -> Result<Database> {
    let bytes = fs::read(path).with_context(|| {
        format!(
            "failed to read artifact {} (run `trackbane convert` first)",
            path.display()
        )
    })?;
    Database::from_bytes(&bytes)
        .with_context(|| format!("failed to decode artifact {}", path.display()))
}

fn print_verdict(verdict: &Verdict) {
    let host = verdict.host.as_deref().unwrap_or("<no host>");
    println!("{:<5} {host}", verdict.action.as_str());
    if verdict.query != host {
        println!("      query: {}", verdict.query);
    }
    match &verdict.primary {
        Some(primary) => println!("      {}", describe_match(primary)),
        None => println!("      no known tracker matched"),
    }
    for other in &verdict.other_matches {
        println!("      also: {}", describe_match(other));
    }
}

fn describe_match(details: &MatchDetails) -> String {
    let mut out = match (&details.tracker, details.reason) {
        (Some(tracker), MatchReason::Domain) => format!(
            "{} · domain \"{}\"",
            describe_tracker(Some(tracker)),
            details.matched
        ),
        (Some(tracker), MatchReason::UrlFilter) => format!(
            "{} · filter \"{}\"",
            describe_tracker(Some(tracker)),
            details.matched
        ),
        (None, MatchReason::UrlFilter) => format!("(unattributed filter) \"{}\"", details.matched),
        (None, MatchReason::Domain) => format!("(unknown tracker) domain \"{}\"", details.matched),
    };
    if let Some(skip) = details.skip_reason {
        out.push_str(&format!(" ({})", describe_skip(skip)));
    }
    out
}

fn describe_tracker(tracker: Option<&TrackerInfo>) -> String {
    match tracker {
        None => "no known tracker".to_owned(),
        Some(tracker) => match &tracker.organization {
            Some(organization) => format!(
                "{} [{}] — {}",
                tracker.pattern_name, tracker.category_key, organization
            ),
            None => format!("{} [{}]", tracker.pattern_name, tracker.category_key),
        },
    }
}

fn describe_skip(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::CategoryNotBlocked => "allowed: category not blocked",
        SkipReason::DomainExcluded => "allowed: domain excluded by profile",
    }
}

/// Demo capture: feeds synthetic requests through the real engine and the activity store,
/// then prints the same per-process / per-address report the GPUI app is meant to render.
fn run_demo(db_path: &Path, json: bool) -> Result<()> {
    let db = load_db(db_path)?;
    let engine = Engine::new(Arc::new(db), Policy::balanced());
    let mut store = ActivityStore::new(500);

    let chrome = ProcessInfo::new(4321, "chrome.exe")
        .with_exe_path(r"C:\Program Files\Google\Chrome\Application\chrome.exe");
    let telegram = ProcessInfo::new(8888, "telegram.exe")
        .with_exe_path(r"C:\Program Files\Telegram Desktop\Telegram.exe");
    let svchost = ProcessInfo::new(1024, "svchost.exe");

    let base: u64 = 9 * 3_600_000; // 09:00:00.000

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

    // chrome.exe: browser traffic behind an HTTPS MITM proxy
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
    // telegram.exe: SNI-only capture (no URL/paths)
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
    // svchost.exe: OS-level telemetry / background traffic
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

    let snapshot = store.snapshot(50);

    if json {
        let processes: Vec<serde_json::Value> = snapshot
            .processes
            .iter()
            .map(|process| {
                let addresses = store.addresses(&process.name, process.pid);
                serde_json::json!({ "process": process, "addresses": addresses })
            })
            .collect();
        let output = serde_json::json!({
            "total_blocked": snapshot.total_blocked,
            "total_allowed": snapshot.total_allowed,
            "processes": processes,
            "recent": snapshot.recent,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
        return Ok(());
    }

    println!("Trackbane sample report (profile: balanced)");
    println!(
        "Blocked: {} · Allowed: {}",
        snapshot.total_blocked, snapshot.total_allowed
    );
    println!();
    print_process_table(&snapshot.processes);
    for process in &snapshot.processes {
        let addresses = store.addresses(&process.name, process.pid);
        if addresses.is_empty() {
            continue;
        }
        println!();
        println!("{} (pid {})", process.name, process.pid);
        for address in &addresses {
            println!("  {}", format_address(address));
        }
    }
    println!();
    print_recent(&snapshot.recent);
    Ok(())
}

fn print_process_table(processes: &[ProcessSummary]) {
    println!(
        "{:<28} {:>6} {:>8} {:>8} {:>6}  {}",
        "PROCESS", "PID", "BLOCKED", "ALLOWED", "HOSTS", "LAST SEEN"
    );
    for process in processes {
        println!(
            "{:<28} {:>6} {:>8} {:>8} {:>6}  {}",
            truncate(&process.name, 28),
            process.pid,
            process.blocked,
            process.allowed,
            process.unique_hosts,
            format_time_ms(process.last_seen_ms)
        );
    }
}

fn format_address(address: &AddressSummary) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(describe_tracker(address.tracker.as_ref()));
    if let Some(matched) = &address.matched {
        let label = match address.match_reason {
            Some(MatchReason::Domain) => "domain",
            Some(MatchReason::UrlFilter) => "filter",
            _ => "matched",
        };
        parts.push(format!("{label} \"{matched}\""));
    }
    if let Some(skip) = address.skip_reason {
        parts.push(describe_skip(skip).to_owned());
    }
    if let Some(url) = &address.last_url {
        parts.push(format!("last url: {url}"));
    }
    if !address.ports.is_empty() {
        let ports: Vec<String> = address.ports.iter().map(u16::to_string).collect();
        parts.push(format!("ports: {}", ports.join(", ")));
    }
    if !address.remote_ips.is_empty() {
        parts.push(format!("ips: {}", address.remote_ips.join(", ")));
    }
    if !address.sources.is_empty() {
        let sources: Vec<&str> = address
            .sources
            .iter()
            .map(|source| source.as_str())
            .collect();
        parts.push(format!("via {}", sources.join("+")));
    }
    let last = address
        .last_action
        .map(|action| action.as_str())
        .unwrap_or("-");
    format!(
        "{last:<5} {:<34} {:>3} blocked / {} allowed  {}",
        truncate(&address.host, 34),
        address.blocked,
        address.allowed,
        parts.join(" · ")
    )
}

fn print_recent(records: &[RequestRecord]) {
    println!("Latest events (newest first):");
    for record in records {
        let event = &record.event;
        let mut parts: Vec<String> = Vec::new();
        parts.push(describe_tracker(event.tracker.as_ref()));
        if let Some(matched) = &event.matched {
            let label = match event.match_reason {
                Some(MatchReason::Domain) => "domain",
                Some(MatchReason::UrlFilter) => "filter",
                _ => "matched",
            };
            parts.push(format!("{label} \"{matched}\""));
        }
        if let Some(skip) = event.skip_reason {
            parts.push(describe_skip(skip).to_owned());
        }
        if let Some(url) = &event.url {
            parts.push(url.clone());
        }
        let target = match event.port {
            Some(port) => format!("{}:{port}", event.host),
            None => event.host.clone(),
        };
        println!(
            "  #{:<4} {} {:<5} {} (pid {}) → {} [{}] · {}",
            record.id,
            format_time_ms(event.timestamp_ms),
            event.action.as_str(),
            event.process.name,
            event.process.pid,
            target,
            event.source.as_str(),
            parts.join(" · ")
        );
    }
}

fn format_time_ms(timestamp_ms: u64) -> String {
    let ms = timestamp_ms % 86_400_000;
    let hours = ms / 3_600_000;
    let minutes = (ms / 60_000) % 60;
    let seconds = (ms / 1_000) % 60;
    let millis = ms % 1_000;
    format!("{hours:02}:{minutes:02}:{seconds:02}.{millis:03}")
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

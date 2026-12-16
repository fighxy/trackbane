//! Real protection runtime for the UI: DNS filtering proxy + system DNS switch and,
//! when Wintun and Administrator rights are available, TUN/SNI filtering with per-process
//! attribution. Live `RequestEvent`s are sent to the UI.
//!
//! Cleanup is RAII: dropping [`Protection`] aborts proxy tasks, restores the original DNS
//! servers and removes the TUN routes. A small backup file allows restoring DNS after a hard
//! crash on the next start ([`recover_stale_dns`]).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tb_activity::{CaptureSource, ProcessInfo, RequestEvent};
use tb_engine::{Action, Engine, assess_host};
use tb_net::dns::{DnsProxy, DnsProxyConfig, DnsProxyEvent};
use tb_net::tun::{TunProxy, TunProxyConfig};
use tb_net::tun_win::{self, RouteGuard, WintunConfig, WintunDevice};
use tb_net::windows::{NetworkAdapter, assign_system_dns, discover_adapters, reset_system_dns};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use crate::logging;

pub const WINTUN_ADAPTER_NAME: &str = "Trackbane";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionMode {
    /// DNS filtering proxy only (no TUN/SNI).
    DnsOnly,
    /// DNS filtering proxy + TUN/SNI transparent proxy with per-process attribution.
    DnsAndTun,
}

impl ProtectionMode {
    pub fn label(self) -> &'static str {
        match self {
            ProtectionMode::DnsOnly => "DNS-фильтр",
            ProtectionMode::DnsAndTun => "DNS + TUN/SNI",
        }
    }
}

/// DNS configuration of the adapter captured before Trackbane switches it to `127.0.0.1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBackup {
    pub if_index: u32,
    /// Servers to restore; empty means "reset the adapter back to DHCP".
    pub servers: Vec<IpAddr>,
}

pub fn backup_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_DATA_HOME").map(PathBuf::from))
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
        })
        .unwrap_or_else(std::env::temp_dir);
    Some(base.join("Trackbane").join("dns_backup.txt"))
}

pub fn encode_backup(backup: &DnsBackup) -> String {
    let mut out = format!("{}\n", backup.if_index);
    for ip in &backup.servers {
        out.push_str(&ip.to_string());
        out.push('\n');
    }
    out
}

pub fn decode_backup(text: &str) -> Option<DnsBackup> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let if_index = lines.next()?.parse().ok()?;
    let mut servers = Vec::new();
    for line in lines {
        servers.push(line.parse().ok()?);
    }
    Some(DnsBackup { if_index, servers })
}

fn write_backup(path: &Path, backup: &DnsBackup) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, encode_backup(backup));
}

fn remove_backup(path: &Path) {
    let _ = std::fs::remove_file(path);
}

fn restore_backup(backup: &DnsBackup) -> Result<(), String> {
    if backup.servers.is_empty() {
        reset_system_dns(backup.if_index)
    } else {
        assign_system_dns(backup.if_index, &backup.servers)
    }
}

fn usable_dns_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return false;
    }
    if let IpAddr::V6(v6) = ip {
        if (v6.segments()[0] & 0xFFC0) == 0xFE80 {
            return false;
        }
    }
    true
}

fn servers_to_restore(adapter: &NetworkAdapter) -> Vec<IpAddr> {
    adapter
        .dns_servers
        .iter()
        .copied()
        .filter(|ip| usable_dns_ip(*ip))
        .collect()
}

/// If a previous Trackbane run crashed while DNS was switched to `127.0.0.1`, restore the
/// saved servers. Does nothing when the DNS proxy is still alive (another instance running)
/// or when the adapter no longer points to loopback.
pub fn recover_stale_dns() -> Option<String> {
    let path = backup_file_path()?;
    let text = std::fs::read_to_string(&path).ok()?;
    let Some(backup) = decode_backup(&text) else {
        remove_backup(&path);
        return None;
    };

    // Another Trackbane instance may be protecting right now: its DNS proxy listens on 127.0.0.1:53.
    let loopback_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let proxy_alive =
        std::net::TcpStream::connect_timeout(&loopback_dns, Duration::from_millis(150)).is_ok();
    if proxy_alive {
        logging::info(
            "stale DNS backup found, but 127.0.0.1:53 is in use (another instance is active): skipping recovery",
        );
        return None;
    }

    let adapter = discover_adapters()
        .into_iter()
        .find(|adapter| adapter.if_index == backup.if_index);
    let points_to_loopback = adapter
        .as_ref()
        .is_some_and(|adapter| adapter.dns_servers.iter().any(|ip| ip.is_loopback()));
    remove_backup(&path);
    if !points_to_loopback {
        logging::info("stale DNS backup removed: adapter does not point to loopback");
        return None;
    }
    match restore_backup(&backup) {
        Ok(()) => {
            logging::info(format!(
                "stale DNS restored after previous crash (ifIndex {}, servers: {:?})",
                backup.if_index, backup.servers
            ));
            Some("DNS восстановлен после предыдущего аварийного завершения Trackbane".to_owned())
        }
        Err(err) => {
            logging::error(format!("failed to restore stale DNS: {err}"));
            Some(format!(
                "Не удалось восстановить DNS после аварийного завершения: {err}"
            ))
        }
    }
}

pub struct StartParams {
    pub engine: Arc<Engine>,
    pub upstreams: Vec<SocketAddr>,
    pub adapter: NetworkAdapter,
    pub events: UnboundedSender<RequestEvent>,
    pub wintun_dll: Option<PathBuf>,
    pub allow_tun: bool,
    pub block_quic: bool,
}

/// Active protection. Dropping it restores DNS, removes routes and stops the Wintun session.
pub struct Protection {
    tasks: Vec<JoinHandle<()>>,
    backup: Option<DnsBackup>,
    backup_path: Option<PathBuf>,
    routes: Option<RouteGuard>,
    device: Option<WintunDevice>,
    mode: ProtectionMode,
    note: Option<String>,
    cleaned: bool,
}

impl Protection {
    pub fn mode(&self) -> ProtectionMode {
        self.mode
    }

    /// Human-readable note (e.g. why TUN/SNI is unavailable and only DNS mode is active).
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        logging::info(format!(
            "stopping protection (mode: {}, tasks: {})",
            self.mode.label(),
            self.tasks.len()
        ));
        for task in self.tasks.drain(..) {
            task.abort();
        }
        // Restore DNS first: the proxy is already being stopped, so leaving 127.0.0.1 in the
        // system settings for long would break name resolution.
        if let Some(backup) = self.backup.take() {
            match restore_backup(&backup) {
                Ok(()) => logging::info(format!(
                    "DNS restored (ifIndex {}, servers: {:?})",
                    backup.if_index, backup.servers
                )),
                Err(err) => logging::error(format!("failed to restore DNS: {err}")),
            }
        }
        if let Some(path) = &self.backup_path {
            remove_backup(path);
        }
        // Remove routes before shutting the adapter down.
        self.routes.take();
        if let Some(device) = self.device.take() {
            device.shutdown();
            drop(device);
        }
    }
}

impl Drop for Protection {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Convert a DNS proxy decision into an activity event (DNS queries have no process attribution).
pub fn dns_event_to_request(event: DnsProxyEvent) -> RequestEvent {
    let primary = event.verdict.primary.as_ref();
    RequestEvent {
        timestamp_ms: event.timestamp_ms,
        process: ProcessInfo::new(0, "DNS-клиент"),
        host: event.host,
        url: None,
        port: Some(53),
        remote_ips: Vec::new(),
        source: CaptureSource::Dns,
        action: event.verdict.action,
        tracker: primary.and_then(|details| details.tracker.clone()),
        matched: primary.map(|details| details.matched.clone()),
        match_reason: primary.map(|details| details.reason),
        skip_reason: primary.and_then(|details| details.skip_reason),
    }
}

fn keep_dns_event(event: &DnsProxyEvent) -> bool {
    // Forward blocked queries and allowed known trackers; skip ordinary allowed lookups so the
    // activity feed is not flooded with DNS traffic. Unknown allowed hosts that look like
    // analytics/tracking candidates are kept for the real-time review queue.
    if event.verdict.action == Action::Block
        || event
            .verdict
            .primary
            .as_ref()
            .and_then(|details| details.tracker.as_ref())
            .is_some()
    {
        return true;
    }
    event.verdict.primary.is_none() && assess_host(&event.host).is_some()
}

/// Start protection: DNS filtering proxy on 127.0.0.1:53 + system DNS switch, then TUN/SNI if
/// Wintun, a default route and Administrator rights allow it.
pub async fn start_protection(params: StartParams) -> Result<Protection, String> {
    let StartParams {
        engine,
        upstreams,
        adapter,
        events,
        wintun_dll,
        allow_tun,
        block_quic,
    } = params;

    logging::info(format!(
        "starting protection: upstreams={:?}, adapter={} (ifIndex {}), allow_tun={}, block_quic={}, wintun_dll={:?}",
        upstreams, adapter.name, adapter.if_index, allow_tun, block_quic, wintun_dll
    ));

    if upstreams.is_empty() {
        let message = "Не выбрано ни одного DNS-резолвера для upstream (вкладка DNS)".to_owned();
        logging::error(&message);
        return Err(message);
    }
    if adapter.dns_servers.iter().any(|ip| ip.is_loopback()) {
        let message = "DNS адаптера уже указывает на loopback (127.0.0.1). Сбросьте DNS на DHCP на вкладке DNS и повторите.".to_owned();
        logging::error(&message);
        return Err(message);
    }

    // 1. DNS filtering proxy on 127.0.0.1:53 (UDP + TCP).
    let (dns_tx, mut dns_rx) = tokio::sync::mpsc::unbounded_channel::<DnsProxyEvent>();
    let dns_config = DnsProxyConfig::new(upstreams)
        .with_timeout(Duration::from_millis(2500))
        .with_events(dns_tx)
        // Bind upstream DNS sockets to the physical adapter so they never enter the TUN.
        .with_bypass_if_index(adapter.if_index);
    let proxy = DnsProxy::new(Arc::clone(&engine), dns_config).map_err(|err| err.to_string())?;
    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let udp_socket = match proxy.bind_udp(listen).await {
        Ok(socket) => socket,
        Err(err) => {
            let message = format!("Не удалось занять {listen} (UDP): {err}");
            logging::error(&message);
            return Err(message);
        }
    };
    let tcp_listener = match proxy.bind_tcp(listen).await {
        Ok(listener) => listener,
        Err(err) => {
            let message = format!("Не удалось занять {listen} (TCP): {err}");
            logging::error(&message);
            return Err(message);
        }
    };
    logging::info(format!("DNS proxy listening on {listen}"));

    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    let udp_proxy = proxy.clone();
    tasks.push(tokio::spawn(async move {
        let _ = udp_proxy.serve_udp(udp_socket).await;
    }));
    let tcp_proxy = proxy.clone();
    tasks.push(tokio::spawn(async move {
        let _ = tcp_proxy.serve_tcp(tcp_listener).await;
    }));
    let ui_events = events.clone();
    tasks.push(tokio::spawn(async move {
        while let Some(event) = dns_rx.recv().await {
            if !keep_dns_event(&event) {
                continue;
            }
            if ui_events.send(dns_event_to_request(event)).is_err() {
                break;
            }
        }
    }));

    // 2. Remember the current DNS and switch the adapter to Trackbane's local proxy.
    let backup = DnsBackup {
        if_index: adapter.if_index,
        servers: servers_to_restore(&adapter),
    };
    let backup_path = backup_file_path();
    if let Some(path) = &backup_path {
        write_backup(path, &backup);
    }
    let if_index = adapter.if_index;
    let assign_result = tokio::task::spawn_blocking(move || {
        assign_system_dns(if_index, &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
    })
    .await;
    match assign_result {
        Ok(Ok(())) => {
            logging::info(format!(
                "system DNS switched to 127.0.0.1 (ifIndex {}); backup: {:?}",
                backup.if_index, backup.servers
            ));
        }
        Ok(Err(err)) => {
            for task in &tasks {
                task.abort();
            }
            if let Some(path) = &backup_path {
                remove_backup(path);
            }
            let message =
                format!("Не удалось назначить DNS 127.0.0.1 (нужны права администратора): {err}");
            logging::error(&message);
            return Err(message);
        }
        Err(err) => {
            for task in &tasks {
                task.abort();
            }
            if let Some(path) = &backup_path {
                remove_backup(path);
            }
            let message = format!("Ошибка фоновой задачи: {err}");
            logging::error(&message);
            return Err(message);
        }
    }

    // 3. TUN/SNI (optional: falls back to DNS-only mode with a note).
    let mut routes: Option<RouteGuard> = None;
    let mut device: Option<WintunDevice> = None;
    let mut mode = ProtectionMode::DnsOnly;
    let mut note: Option<String> = None;

    if allow_tun {
        match try_start_tun(
            Arc::clone(&engine),
            &wintun_dll,
            block_quic,
            events.clone(),
            &mut tasks,
        )
        .await
        {
            Ok((tun_device, tun_routes)) => {
                logging::info(format!(
                    "TUN/SNI started (adapter ifIndex {})",
                    tun_device.if_index()
                ));
                device = Some(tun_device);
                routes = Some(tun_routes);
                mode = ProtectionMode::DnsAndTun;
            }
            Err(err) => {
                let message = format!("TUN/SNI недоступен: {err}");
                logging::warn(&message);
                note = Some(message);
            }
        }
    } else {
        note = Some("TUN/SNI отключён параметром --no-tun".to_owned());
        logging::info("TUN/SNI disabled by --no-tun");
    }

    logging::info(format!(
        "protection active: {} (note: {:?})",
        mode.label(),
        note
    ));

    Ok(Protection {
        tasks,
        backup: Some(backup),
        backup_path,
        routes,
        device,
        mode,
        note,
        cleaned: false,
    })
}

async fn try_start_tun(
    engine: Arc<Engine>,
    wintun_dll: &Option<PathBuf>,
    block_quic: bool,
    events: UnboundedSender<RequestEvent>,
    tasks: &mut Vec<JoinHandle<()>>,
) -> Result<(WintunDevice, RouteGuard), String> {
    let config = WintunConfig {
        dll_path: wintun_dll.clone(),
        adapter_name: WINTUN_ADAPTER_NAME.to_owned(),
        ..WintunConfig::default()
    };
    let (device, channels) = tokio::task::spawn_blocking(move || WintunDevice::start(&config))
        .await
        .map_err(|err| format!("ошибка фоновой задачи: {err}"))?
        .map_err(|err| err.to_string())?;
    let tun_if_index = device.if_index();
    logging::info(format!("Wintun adapter ready (ifIndex {tun_if_index})"));

    let Some(upstream) = tun_win::discover_default_route_v4() else {
        device.shutdown();
        return Err("не найден IPv4 default route физического адаптера".to_owned());
    };
    logging::info(format!(
        "physical default route: ifIndex {}, gateway {}, metric {}",
        upstream.if_index, upstream.gateway, upstream.metric
    ));
    let planned = tun_win::plan_routes(tun_if_index, &upstream);
    let guard = match tokio::task::spawn_blocking(move || tun_win::apply_routes(planned)).await {
        Ok(Ok(guard)) => guard,
        Ok(Err(err)) => {
            device.shutdown();
            return Err(err.to_string());
        }
        Err(err) => {
            device.shutdown();
            return Err(format!("ошибка фоновой задачи: {err}"));
        }
    };

    let proxy_config = TunProxyConfig {
        block_quic,
        bypass_if_index: Some(upstream.if_index),
        ..TunProxyConfig::default()
    };
    let proxy = TunProxy::new(engine, proxy_config, Some(events));
    let tun_stats = proxy.stats();
    tasks.push(tokio::spawn(async move {
        let _ = proxy.run(channels.packets_in, channels.packets_out).await;
    }));
    // Periodic diagnostics: shows event/connection rates and self-loop counter in the log.
    tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.tick().await;
        loop {
            interval.tick().await;
            let stats = tun_stats.snapshot();
            logging::info(format!(
                "TUN stats: tcp accepted={} relayed={} blocked={} self_loops={} rejected={} active={} | udp datagrams={} self_loops={} quic_dropped={} rejected={} | ipv6_dropped={}",
                stats.tcp_accepted,
                stats.tcp_relayed,
                stats.tcp_blocked,
                stats.tcp_self_loops,
                stats.tcp_rejected,
                stats.active_tcp,
                stats.udp_datagrams,
                stats.udp_self_loops,
                stats.udp_quic_dropped,
                stats.udp_rejected,
                stats.ipv6_dropped
            ));
        }
    }));

    Ok((device, guard))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn backup_roundtrip() {
        let with_servers = DnsBackup {
            if_index: 16,
            servers: vec![
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
        };
        let encoded = encode_backup(&with_servers);
        assert_eq!(decode_backup(&encoded), Some(with_servers));

        let dhcp = DnsBackup {
            if_index: 7,
            servers: Vec::new(),
        };
        assert_eq!(decode_backup(&encode_backup(&dhcp)), Some(dhcp));
        assert_eq!(decode_backup(""), None);
        assert_eq!(decode_backup("not-a-number\n8.8.8.8"), None);
    }

    #[test]
    fn usable_dns_filter_skips_loopback_and_link_local() {
        assert!(!usable_dns_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!usable_dns_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!usable_dns_ip("fe80::1".parse().expect("valid ip")));
        assert!(usable_dns_ip("8.8.8.8".parse().expect("valid ip")));
        assert!(usable_dns_ip("192.168.100.1".parse().expect("valid ip")));
    }
}

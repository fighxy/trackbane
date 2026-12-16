//! DNS upstreams: built-in public resolvers, probing, and the UI-facing resolver catalog.
//!
//! The built-in list is deliberately plain DNS (UDP/53) so it works without extra TLS/HTTP
//! stacks and through the typical ISP network in Russia. Notes were verified on a dev machine
//! without VPN (2026-12-16, ~150-230 ms RTT for working servers, see README).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

/// A public DNS resolver offered in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicResolver {
    pub name: &'static str,
    pub ip: IpAddr,
    /// Short note about reachability/protocols, shown in the UI next to the resolver.
    pub note: &'static str,
}

/// Built-in public resolvers.
///
/// Ordered for networks in Russia: Yandex DNS first (lowest latency on the test machine, works
/// over UDP/TCP/DoT), then Cloudflare, Google, Quad9, OpenDNS, AdGuard unfiltered.
///
/// Probed 2026-12-16 from a Russian ISP without VPN (UDP/53, example.com):
/// - Yandex 77.88.8.8: OK 156 ms (TCP/53 OK, DoT OK, DoH at this host is not offered)
/// - Cloudflare 1.1.1.1: OK 150 ms (TCP/53 OK, DoH OK, DoT :853 timeout)
/// - Google 8.8.8.8: OK 185 ms (TCP/53 OK, DoH OK, DoT OK)
/// - Quad9 9.9.9.9: OK 221 ms (TCP/53 OK, DoT OK, DoH returned HTTP 505)
/// - OpenDNS 208.67.222.222: OK 169 ms (DoH OK)
/// - AdGuard unfiltered 94.140.14.140: OK 180 ms (TCP/53, DoH, DoT timeout; 94.140.14.141 did not answer)
pub const PUBLIC_RESOLVERS: &[PublicResolver] = &[
    PublicResolver {
        name: "Yandex DNS (basic)",
        ip: IpAddr::V4(Ipv4Addr::new(77, 88, 8, 8)),
        note: "RU; UDP/TCP 53 и DoT :853 работают (проверено без VPN)",
    },
    PublicResolver {
        name: "Cloudflare",
        ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        note: "UDP/TCP 53 и DoH работают; DoT :853 — таймаут",
    },
    PublicResolver {
        name: "Google",
        ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        note: "UDP/TCP 53, DoH, DoT работают (текущий системный DNS этой машины)",
    },
    PublicResolver {
        name: "Quad9",
        ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        note: "UDP/TCP 53 и DoT работают; DoH отвечает HTTP 505",
    },
    PublicResolver {
        name: "OpenDNS",
        ip: IpAddr::V4(Ipv4Addr::new(208, 67, 222, 222)),
        note: "UDP 53 и DoH работают",
    },
    PublicResolver {
        name: "AdGuard DNS (unfiltered)",
        ip: IpAddr::V4(Ipv4Addr::new(94, 140, 14, 140)),
        note: "UDP 53 работает; TCP/53, DoH, DoT — таймаут",
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolverKind {
    /// DNS servers currently configured in Windows.
    System,
    /// Built-in candidates from [`PUBLIC_RESOLVERS`].
    Builtin,
    /// User-defined resolver.
    Custom,
}

/// Resolver entry shown in the DNS screen of the UI (can be selected, probed and assigned).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverEntry {
    /// Stable id: `system`, `builtin:<index>`, `custom:<ip>`.
    pub id: String,
    pub name: String,
    /// IPv4/IPv6 addresses; port 53 is implied.
    pub addresses: Vec<IpAddr>,
    pub kind: ResolverKind,
    pub note: String,
}

/// Everything the UI needs to render the resolver list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverCatalog {
    pub system: ResolverEntry,
    pub builtin: Vec<ResolverEntry>,
    pub custom: Vec<ResolverEntry>,
}

impl ResolverCatalog {
    /// Build a catalog from currently configured system DNS servers and user-defined resolvers.
    pub fn new(system_dns: &[IpAddr], custom: Vec<ResolverEntry>) -> Self {
        let builtin = PUBLIC_RESOLVERS
            .iter()
            .enumerate()
            .map(|(index, resolver)| ResolverEntry {
                id: format!("builtin:{index}"),
                name: resolver.name.to_owned(),
                addresses: vec![resolver.ip],
                kind: ResolverKind::Builtin,
                note: resolver.note.to_owned(),
            })
            .collect();
        let system = ResolverEntry {
            id: "system".to_owned(),
            name: "Системные (текущие)".to_owned(),
            addresses: system_dns.to_vec(),
            kind: ResolverKind::System,
            note: "DNS-серверы, назначенные Windows на активных адаптерах".to_owned(),
        };
        Self {
            system,
            builtin,
            custom,
        }
    }

    pub fn all(&self) -> impl Iterator<Item = &ResolverEntry> {
        std::iter::once(&self.system)
            .chain(self.builtin.iter())
            .chain(self.custom.iter())
    }

    pub fn find(&self, id: &str) -> Option<&ResolverEntry> {
        self.all().find(|entry| entry.id == id)
    }
}

/// Create a custom resolver entry; the id is derived from the first address.
pub fn make_custom_resolver(name: impl Into<String>, addresses: Vec<IpAddr>) -> ResolverEntry {
    let name = name.into();
    let id = match addresses.first() {
        Some(ip) => format!("custom:{ip}"),
        None => format!("custom:{name}"),
    };
    ResolverEntry {
        id,
        name,
        addresses,
        kind: ResolverKind::Custom,
        note: "Пользовательский DNS-сервер".to_owned(),
    }
}

fn default_true() -> bool {
    true
}

/// Persisted user choice from the DNS screen: which resolvers are assigned as Trackbane's
/// upstreams (in priority order), plus custom resolvers and whether to append the built-in
/// public fallbacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSelection {
    /// Resolver ids in priority order: `system`, `builtin:*`, `custom:*`.
    pub selected_ids: Vec<String>,
    /// Custom resolvers defined by the user.
    #[serde(default)]
    pub custom: Vec<ResolverEntry>,
    /// Append built-in public resolvers after the selected ones (recommended).
    #[serde(default = "default_true")]
    pub include_fallbacks: bool,
}

impl Default for DnsSelection {
    fn default() -> Self {
        Self {
            selected_ids: vec!["system".to_owned()],
            custom: Vec::new(),
            include_fallbacks: true,
        }
    }
}

impl DnsSelection {
    pub fn catalog(&self, system_dns: &[IpAddr]) -> ResolverCatalog {
        ResolverCatalog::new(system_dns, self.custom.clone())
    }

    /// Ordered upstream list for the DNS proxy: selected resolvers first, then (optionally)
    /// the built-in public fallbacks. Loopback/unspecified addresses are skipped.
    pub fn upstreams(&self, system_dns: &[IpAddr]) -> Vec<SocketAddr> {
        build_upstreams(system_dns, self)
    }
}

/// Built-in public resolvers as `SocketAddr`s (port 53).
pub fn fallback_upstreams() -> Vec<SocketAddr> {
    PUBLIC_RESOLVERS
        .iter()
        .map(|resolver| SocketAddr::new(resolver.ip, 53))
        .collect()
}

/// Build the upstream list for the DNS proxy.
pub fn build_upstreams(system_dns: &[IpAddr], selection: &DnsSelection) -> Vec<SocketAddr> {
    let catalog = selection.catalog(system_dns);
    let mut out: Vec<SocketAddr> = Vec::new();
    let mut push = |addr: SocketAddr| {
        let ip = addr.ip();
        if !ip.is_loopback() && !ip.is_unspecified() && !out.contains(&addr) {
            out.push(addr);
        }
    };
    for id in &selection.selected_ids {
        if let Some(entry) = catalog.find(id) {
            for ip in &entry.addresses {
                push(SocketAddr::new(*ip, 53));
            }
        }
    }
    if selection.include_fallbacks {
        for addr in fallback_upstreams() {
            push(addr);
        }
    }
    out
}

/// Result of probing one resolver address; the UI shows it next to the resolver entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolverProbe {
    pub resolver_id: String,
    pub name: String,
    /// Address that was probed (port 53).
    pub server: SocketAddr,
    pub ok: bool,
    pub latency_ms: Option<f64>,
    pub detail: String,
}

/// Probe every resolver in the catalog (optionally only the given ids) concurrently.
pub async fn probe_catalog(
    catalog: &ResolverCatalog,
    domain: &str,
    timeout: Duration,
    only_ids: Option<&[String]>,
) -> Vec<ResolverProbe> {
    let entries: Vec<ResolverEntry> = catalog
        .all()
        .filter(|entry| match only_ids {
            None => true,
            Some(ids) => ids.iter().any(|id| id == &entry.id),
        })
        .cloned()
        .collect();

    let mut tasks = Vec::new();
    for entry in entries {
        for ip in entry.addresses {
            let server = SocketAddr::new(ip, 53);
            let resolver_id = entry.id.clone();
            let name = entry.name.clone();
            let domain = domain.to_owned();
            tasks.push(tokio::spawn(async move {
                match probe_server(server, &domain, timeout).await {
                    Ok(latency_ms) => ResolverProbe {
                        resolver_id,
                        name,
                        server,
                        ok: true,
                        latency_ms: Some(latency_ms),
                        detail: format!("A-запрос {domain}: OK"),
                    },
                    Err(detail) => ResolverProbe {
                        resolver_id,
                        name,
                        server,
                        ok: false,
                        latency_ms: None,
                        detail,
                    },
                }
            }));
        }
    }

    let mut out = Vec::with_capacity(tasks.len());
    for task in tasks {
        if let Ok(probe) = task.await {
            out.push(probe);
        }
    }
    out.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then_with(|| {
                a.latency_ms
                    .unwrap_or(f64::MAX)
                    .total_cmp(&b.latency_ms.unwrap_or(f64::MAX))
            })
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.server.cmp(&b.server))
    });
    out
}

/// Send one plain-UDP A query and return the measured latency in milliseconds.
pub async fn probe_server(
    server: SocketAddr,
    domain: &str,
    timeout: Duration,
) -> Result<f64, String> {
    let query = build_probe_query(domain).ok_or_else(|| "invalid domain name".to_owned())?;
    let bind_addr = if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|err| format!("bind failed: {err}"))?;
    let started = Instant::now();
    socket
        .send_to(&query, server)
        .await
        .map_err(|err| format!("send failed: {err}"))?;
    let deadline = started + timeout;
    let mut buf = [0u8; 1232];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("timeout after {} ms", timeout.as_millis()));
        }
        match tokio::time::timeout(deadline - now, socket.recv_from(&mut buf)).await {
            Ok(Ok((len, from))) if from == server => {
                let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
                let (rcode, answers) = parse_probe_response(&buf[..len], &query)?;
                if rcode != 0 {
                    return Err(format!("DNS rcode={rcode}"));
                }
                if answers == 0 {
                    return Err("empty answer".to_owned());
                }
                return Ok(latency_ms);
            }
            Ok(Ok(_)) => continue,
            Ok(Err(err)) => return Err(format!("recv failed: {err}")),
            Err(_) => return Err(format!("timeout after {} ms", timeout.as_millis())),
        }
    }
}

fn random_query_id() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let pid = u64::from(std::process::id());
    ((nanos ^ (pid << 16) ^ (nanos >> 16)) & 0xffff) as u16
}

fn build_probe_query(domain: &str) -> Option<Vec<u8>> {
    let name = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let id = random_query_id();
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // RD
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    Some(packet)
}

fn parse_probe_response(buf: &[u8], query: &[u8]) -> Result<(u8, u16), String> {
    if buf.len() < 12 {
        return Err("short response".to_owned());
    }
    if buf[..2] != query[..2] {
        return Err("transaction id mismatch".to_owned());
    }
    if (buf[2] & 0x80) == 0 {
        return Err("not a DNS response".to_owned());
    }
    let rcode = buf[3] & 0x0f;
    let answers = u16::from_be_bytes([buf[6], buf[7]]);
    Ok((rcode, answers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_selection_prefers_system_then_fallbacks() {
        let selection = DnsSelection::default();
        assert_eq!(selection.selected_ids, vec!["system".to_owned()]);
        assert!(selection.include_fallbacks);

        let system = [
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 100, 1)),
        ];
        let upstreams = selection.upstreams(&system);
        assert_eq!(upstreams[0], SocketAddr::new(system[0], 53));
        assert_eq!(upstreams[1], SocketAddr::new(system[1], 53));
        // Google is already present as system DNS, so the fallback list must not duplicate it.
        let google = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        assert_eq!(upstreams.iter().filter(|addr| **addr == google).count(), 1);
        assert!(upstreams.contains(&SocketAddr::new(PUBLIC_RESOLVERS[0].ip, 53)));
    }

    #[test]
    fn loopback_and_duplicates_are_filtered_out() {
        let selection = DnsSelection {
            selected_ids: vec!["custom:77.88.8.8".to_owned(), "builtin:0".to_owned()],
            custom: vec![make_custom_resolver(
                "My DNS",
                vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V4(Ipv4Addr::new(77, 88, 8, 8)),
                ],
            )],
            include_fallbacks: false,
        };
        let system = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let upstreams = selection.upstreams(&system);
        assert_eq!(
            upstreams,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(77, 88, 8, 8)), 53)]
        );
    }

    #[test]
    fn catalog_lists_system_builtin_and_custom() {
        let system = vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];
        let custom = vec![make_custom_resolver(
            "Office DNS",
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
        )];
        let catalog = ResolverCatalog::new(&system, custom);
        assert_eq!(catalog.system.kind, ResolverKind::System);
        assert_eq!(catalog.builtin.len(), PUBLIC_RESOLVERS.len());
        assert_eq!(catalog.custom.len(), 1);
        assert!(catalog.find("builtin:0").is_some());
        assert!(catalog.find("custom:10.0.0.2").is_some());
        assert!(catalog.find("missing").is_none());
    }

    #[test]
    fn builds_valid_probe_query() {
        let query = build_probe_query("Example.COM.").expect("valid query");
        assert_eq!(query.len(), 12 + 1 + 7 + 1 + 3 + 1 + 4);
        assert_eq!(&query[12..14], &[7, b'e']);
        assert_eq!(&query[query.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);
        assert!(build_probe_query("bad domain").is_none());
    }
}

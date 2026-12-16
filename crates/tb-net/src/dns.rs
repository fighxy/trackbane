//! LAN-safe DNS filtering proxy (UDP + TCP).
//!
//! The proxy listens on loopback (normally `127.0.0.1:53`). For every query it checks the
//! question names:
//! - local names (single-label, `.local`, `.lan`, `.home.arpa`, `.arpa`, ...) are **never
//!   filtered** and are forwarded untouched to the upstream DNS, so LAN hostnames keep resolving
//!   through the router/system DNS exactly as before;
//! - public names are checked against the Trackbane engine. Blocked names get `NXDOMAIN`
//!   locally; allowed names are forwarded to the configured upstreams in priority order.
//!
//! Upstreams are typically the system DNS discovered before switching the adapter to
//! `127.0.0.1`, followed by built-in public fallbacks (see [`crate::upstreams`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use tb_engine::{Action, Engine, Verdict};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::UnboundedSender;

use crate::bypass::is_local_name;
use crate::tun::apply_ip_unicast_if;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTransport {
    Udp,
    Tcp,
}

/// Decision event emitted for every non-local query name (for the activity feed / tests).
///
/// NOTE: a DNS query comes from the Windows DNS Client service, not from the application that
/// triggered it, so DNS events carry no process attribution. Per-process statistics come from
/// the connection-level (TUN/SNI + `GetExtendedTcpTable`) path.
#[derive(Debug, Clone)]
pub struct DnsProxyEvent {
    pub timestamp_ms: u64,
    pub host: String,
    pub transport: DnsTransport,
    pub verdict: Verdict,
}

#[derive(Debug, Clone)]
pub struct DnsProxyConfig {
    /// Upstream DNS servers, tried in priority order (see `upstreams::build_upstreams`).
    pub upstreams: Vec<SocketAddr>,
    /// Timeout for one upstream attempt (UDP or TCP).
    pub timeout: Duration,
    /// Optional sink for query decisions.
    pub events: Option<UnboundedSender<DnsProxyEvent>>,
    /// Physical adapter interface index. When set on Windows, upstream sockets are bound to it
    /// via `IP_UNICAST_IF` so DNS queries do not enter the TUN adapter (and its NAT).
    pub bypass_if_index: Option<u32>,
}

impl DnsProxyConfig {
    pub fn new(upstreams: Vec<SocketAddr>) -> Self {
        Self {
            upstreams,
            timeout: Duration::from_millis(2500),
            events: None,
            bypass_if_index: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_events(mut self, events: UnboundedSender<DnsProxyEvent>) -> Self {
        self.events = Some(events);
        self
    }

    pub fn with_bypass_if_index(mut self, if_index: u32) -> Self {
        self.bypass_if_index = Some(if_index);
        self
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DnsProxyError {
    #[error("at least one upstream DNS server is required")]
    NoUpstreams,
}

enum Decision {
    /// Answer locally with these DNS message bytes.
    Block(Vec<u8>),
    /// Forward the original packet to the upstreams.
    Forward,
    /// Ignore the packet (malformed or not a query).
    Drop,
}

#[derive(Clone)]
pub struct DnsProxy {
    inner: Arc<Inner>,
}

struct Inner {
    engine: Arc<Engine>,
    upstreams: Vec<SocketAddr>,
    timeout: Duration,
    events: Option<UnboundedSender<DnsProxyEvent>>,
    bypass_if_index: Option<u32>,
}

impl DnsProxy {
    pub fn new(engine: Arc<Engine>, config: DnsProxyConfig) -> Result<Self, DnsProxyError> {
        if config.upstreams.is_empty() {
            return Err(DnsProxyError::NoUpstreams);
        }
        Ok(Self {
            inner: Arc::new(Inner {
                engine,
                upstreams: config.upstreams,
                timeout: config.timeout,
                events: config.events,
                bypass_if_index: config.bypass_if_index,
            }),
        })
    }

    pub async fn bind_udp(&self, addr: SocketAddr) -> std::io::Result<UdpSocket> {
        UdpSocket::bind(addr).await
    }

    pub async fn bind_tcp(&self, addr: SocketAddr) -> std::io::Result<TcpListener> {
        TcpListener::bind(addr).await
    }

    /// Serve UDP DNS queries until the socket fails.
    pub async fn serve_udp(self, socket: UdpSocket) -> std::io::Result<()> {
        let socket = Arc::new(socket);
        let mut buf = vec![0u8; 4096];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    let packet = buf[..len.min(buf.len())].to_vec();
                    let proxy = self.clone();
                    let socket = Arc::clone(&socket);
                    tokio::spawn(async move {
                        if let Some(response) = proxy.handle_udp_packet(packet).await {
                            let _ = socket.send_to(&response, peer).await;
                        }
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Serve TCP DNS connections (2-byte length-prefixed messages) until the listener fails.
    pub async fn serve_tcp(self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, _peer) = listener.accept().await?;
            let proxy = self.clone();
            tokio::spawn(async move {
                let _ = proxy.handle_tcp_connection(stream).await;
            });
        }
    }

    async fn handle_udp_packet(&self, packet: Vec<u8>) -> Option<Vec<u8>> {
        match self.decide(&packet, DnsTransport::Udp).await {
            Decision::Block(response) => Some(response),
            Decision::Forward => self.forward_udp(&packet).await,
            Decision::Drop => None,
        }
    }

    async fn handle_tcp_connection(&self, mut stream: TcpStream) -> std::io::Result<()> {
        loop {
            let mut len_buf = [0u8; 2];
            match stream.read_exact(&mut len_buf).await {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(err) => return Err(err),
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 {
                return Ok(());
            }
            let mut packet = vec![0u8; len];
            stream.read_exact(&mut packet).await?;
            match self.decide(&packet, DnsTransport::Tcp).await {
                Decision::Block(response) => write_tcp_message(&mut stream, &response).await?,
                Decision::Forward => match self.forward_tcp(&packet).await {
                    Some(response) => write_tcp_message(&mut stream, &response).await?,
                    None => return Ok(()),
                },
                Decision::Drop => return Ok(()),
            }
        }
    }

    async fn decide(&self, packet: &[u8], transport: DnsTransport) -> Decision {
        let Ok(request) = Message::from_vec(packet) else {
            return Decision::Drop;
        };
        if request.metadata.message_type != MessageType::Query {
            return Decision::Drop;
        }
        if request.metadata.op_code != OpCode::Query {
            return Decision::Forward;
        }

        let mut blocked = false;
        for query in &request.queries {
            let raw_name = query.name().to_ascii();
            let host = raw_name.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || is_local_name(&host) {
                // LAN names and reverse lookups bypass filtering completely.
                continue;
            }
            let verdict = self.inner.engine.check_host(&host);
            if verdict.action == Action::Block {
                blocked = true;
            }
            if let Some(events) = &self.inner.events {
                let _ = events.send(DnsProxyEvent {
                    timestamp_ms: unix_ms(),
                    host,
                    transport,
                    verdict,
                });
            }
        }

        if blocked {
            match build_block_response(&request) {
                Some(response) => Decision::Block(response),
                None => Decision::Drop,
            }
        } else {
            Decision::Forward
        }
    }

    async fn forward_udp(&self, packet: &[u8]) -> Option<Vec<u8>> {
        for upstream in &self.inner.upstreams {
            if let Some(response) = query_upstream_udp(
                packet,
                *upstream,
                self.inner.timeout,
                self.inner.bypass_if_index,
            )
            .await
            {
                return Some(response);
            }
        }
        None
    }

    async fn forward_tcp(&self, packet: &[u8]) -> Option<Vec<u8>> {
        for upstream in &self.inner.upstreams {
            if let Some(response) = query_upstream_tcp(
                packet,
                *upstream,
                self.inner.timeout,
                self.inner.bypass_if_index,
            )
            .await
            {
                return Some(response);
            }
        }
        None
    }
}

/// Synthesize an `NXDOMAIN` response for a blocked query, preserving id, flags, question and EDNS.
fn build_block_response(request: &Message) -> Option<Vec<u8>> {
    let mut response = Message::error_msg(
        request.metadata.id,
        request.metadata.op_code,
        ResponseCode::NXDomain,
    );
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.checking_disabled = request.metadata.checking_disabled;
    response.queries = request.queries.clone();
    response.edns = request.edns.clone();
    response.to_vec().ok()
}

async fn write_tcp_message(stream: &mut TcpStream, message: &[u8]) -> std::io::Result<()> {
    let Ok(len) = u16::try_from(message.len()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS message exceeds 65535 bytes",
        ));
    };
    let mut framed = Vec::with_capacity(2 + message.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(message);
    stream.write_all(&framed).await
}

async fn query_upstream_udp(
    packet: &[u8],
    upstream: SocketAddr,
    timeout: Duration,
    bypass_if_index: Option<u32>,
) -> Option<Vec<u8>> {
    let future = async {
        let socket = match bypass_if_index {
            Some(if_index) if upstream.is_ipv4() => match bind_udp_bypassing_tun(if_index) {
                Some(socket) => socket,
                None => {
                    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                    UdpSocket::bind(bind_addr).await.ok()?
                }
            },
            _ => {
                let bind_addr = if upstream.is_ipv4() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                };
                UdpSocket::bind(bind_addr).await.ok()?
            }
        };
        socket.connect(upstream).await.ok()?;
        socket.send(packet).await.ok()?;
        let mut buf = vec![0u8; 65_535];
        loop {
            let len = socket.recv(&mut buf).await.ok()?;
            if len >= 2 && packet.len() >= 2 && buf[0] == packet[0] && buf[1] == packet[1] {
                buf.truncate(len);
                return Some(buf);
            }
        }
    };
    tokio::time::timeout(timeout, future).await.ok().flatten()
}

/// Best-effort: bind an upstream UDP socket to the physical adapter. Returns `None` when the
/// interface binding is unavailable so the caller can fall back to a regular wildcard bind.
fn bind_udp_bypassing_tun(if_index: u32) -> Option<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .ok()?;
    apply_ip_unicast_if(&socket, if_index).ok()?;
    socket
        .bind(&socket2::SockAddr::from(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
        )))
        .ok()?;
    socket.set_nonblocking(true).ok()?;
    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket).ok()
}

/// Best-effort: create a TCP socket bound to the physical adapter with a known ephemeral port.
/// Returns `None` when socket setup fails so the caller can fall back to a regular connect.
fn tcp_stream_bypassing_tun(if_index: u32) -> Option<std::net::TcpStream> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .ok()?;
    apply_ip_unicast_if(&socket, if_index).ok()?;
    socket
        .bind(&socket2::SockAddr::from(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
        )))
        .ok()?;
    socket.set_nonblocking(true).ok()?;
    Some(socket.into())
}

async fn query_upstream_tcp(
    packet: &[u8],
    upstream: SocketAddr,
    timeout: Duration,
    bypass_if_index: Option<u32>,
) -> Option<Vec<u8>> {
    let future = async {
        let bound_stream = match bypass_if_index {
            Some(if_index) if upstream.is_ipv4() => tcp_stream_bypassing_tun(if_index),
            _ => None,
        };
        let mut stream = match bound_stream {
            Some(std_stream) => {
                let tcp_socket = tokio::net::TcpSocket::from_std_stream(std_stream);
                tcp_socket.connect(upstream).await.ok()?
            }
            None => TcpStream::connect(upstream).await.ok()?,
        };
        let len = u16::try_from(packet.len()).ok()?;
        let mut framed = Vec::with_capacity(2 + packet.len());
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(packet);
        stream.write_all(&framed).await.ok()?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.ok()?;
        let response_len = u16::from_be_bytes(len_buf) as usize;
        let mut response = vec![0u8; response_len];
        stream.read_exact(&mut response).await.ok()?;
        Some(response)
    };
    tokio::time::timeout(timeout, future).await.ok().flatten()
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};
    use std::time::Duration;
    use tb_data::Database;
    use tb_engine::Policy;
    use tokio::sync::mpsc;

    fn sample_engine() -> Arc<Engine> {
        let json = r##"{
          "categories": {
            "advertising": {"name": "Advertising", "color": "#f00", "description": ""},
            "site_analytics": {"name": "Site Analytics", "color": "#0f0", "description": ""}
          },
          "organizations": {"google": {"name": "Google"}},
          "patterns": {
            "google": {"name": "Google", "category": "advertising", "organization": "google"},
            "google_signals": {"name": "Google Signals", "category": "advertising", "organization": "google"}
          },
          "domains": {
            "google.com": "google",
            "analytics.google.com": "google_signals"
          },
          "filters": {}
        }"##;
        let db = Arc::new(Database::from_json_str(json, "test").expect("sample db"));
        Arc::new(Engine::new(db, Policy::balanced()))
    }

    fn make_query(name: &str) -> Vec<u8> {
        let mut message = Message::query();
        let parsed = Name::from_ascii(name).expect("valid name");
        message.add_query(Query::query(parsed, RecordType::A));
        message.to_vec().expect("encode query")
    }

    async fn spawn_fake_upstream() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind fake upstream");
        let addr = socket.local_addr().expect("fake upstream addr");
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(request) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.metadata.recursion_available = true;
                response.queries = request.queries.clone();
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });
        addr
    }

    async fn udp_exchange(client: &UdpSocket, proxy_addr: SocketAddr, query: &[u8]) -> Message {
        client.send_to(query, proxy_addr).await.expect("send query");
        let mut buf = vec![0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("response timeout")
            .expect("recv response");
        Message::from_vec(&buf[..len]).expect("parse response")
    }

    #[test]
    fn bypass_if_index_is_stored_in_config() {
        let config = DnsProxyConfig::new(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            53,
        )])
        .with_bypass_if_index(42);
        let proxy = DnsProxy::new(sample_engine(), config).expect("proxy config");
        assert_eq!(proxy.inner.bypass_if_index, Some(42));
    }

    #[tokio::test]
    async fn blocks_trackers_forwards_lan_and_allowed_names() {
        let upstream = spawn_fake_upstream().await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let config = DnsProxyConfig::new(vec![upstream])
            .with_timeout(Duration::from_millis(500))
            .with_events(tx);
        let proxy = DnsProxy::new(sample_engine(), config).expect("proxy config");
        let server_socket = proxy
            .bind_udp("127.0.0.1:0".parse::<SocketAddr>().expect("addr"))
            .await
            .expect("bind proxy");
        let proxy_addr = server_socket.local_addr().expect("proxy addr");
        tokio::spawn(proxy.serve_udp(server_socket));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");

        // 1. Tracker subdomain is blocked locally with NXDOMAIN and never reaches the upstream.
        let blocked = udp_exchange(&client, proxy_addr, &make_query("analytics.google.com.")).await;
        assert_eq!(blocked.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(blocked.metadata.message_type, MessageType::Response);
        let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("event timeout")
            .expect("event");
        assert_eq!(event.host, "analytics.google.com");
        assert_eq!(event.transport, DnsTransport::Udp);
        assert_eq!(event.verdict.action, Action::Block);

        // 2. Allowed public name goes to the upstream; event explains why the tracker was allowed.
        let allowed = udp_exchange(&client, proxy_addr, &make_query("www.google.com.")).await;
        assert_eq!(allowed.metadata.response_code, ResponseCode::NoError);
        let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("event timeout")
            .expect("event");
        assert_eq!(event.host, "www.google.com");
        assert_eq!(event.verdict.action, Action::Allow);

        // 3. Local name is forwarded untouched and produces no filtering event.
        let local = udp_exchange(&client, proxy_addr, &make_query("router.local.")).await;
        assert_eq!(local.metadata.response_code, ResponseCode::NoError);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rx.recv())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn tcp_blocks_tracker_with_nxdomain() {
        let config = DnsProxyConfig::new(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            53,
        )])
        .with_timeout(Duration::from_millis(200));
        let proxy = DnsProxy::new(sample_engine(), config).expect("proxy config");
        let listener = proxy
            .bind_tcp("127.0.0.1:0".parse::<SocketAddr>().expect("addr"))
            .await
            .expect("bind tcp");
        let proxy_addr = listener.local_addr().expect("tcp addr");
        tokio::spawn(proxy.serve_tcp(listener));

        let mut stream = TcpStream::connect(proxy_addr).await.expect("connect tcp");
        let query = make_query("analytics.google.com.");
        let len = u16::try_from(query.len()).expect("query length");
        stream
            .write_all(&len.to_be_bytes())
            .await
            .expect("write length");
        stream.write_all(&query).await.expect("write query");

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.expect("read length");
        let response_len = u16::from_be_bytes(len_buf) as usize;
        let mut response = vec![0u8; response_len];
        stream
            .read_exact(&mut response)
            .await
            .expect("read response");
        let message = Message::from_vec(&response).expect("parse response");
        assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
    }
}

//! TUN/SNI transparent proxy core (platform-independent).
//!
//! Consumes raw IP packets captured from a TUN device (`packets_in`), feeds them into a
//! userspace TCP/IP stack (`netstack-smoltcp`), and writes the stack's response packets to
//! `packets_out`. For every intercepted TCP connection:
//!
//! 1. LAN/local destinations are relayed without filtering (defence in depth on top of the
//!    bypass routes installed by [`crate::tun_win`]);
//! 2. the first client bytes are sniffed for TLS SNI or HTTP `Host` ([`crate::sniff`]);
//! 3. the hostname is checked against the Trackbane engine; blocked connections are dropped
//!    before any upstream connection is opened, allowed ones are relayed with the sniffed
//!    prefix preserved;
//! 4. every identified connection produces a [`RequestEvent`] with the owning process
//!    (looked up by the client's local address/port + original remote address via
//!    `GetExtendedTcpTable`), the tracker attribution and the destination details.
//!
//! UDP datagrams are NAT-forwarded through ephemeral host sockets (so games, calls, etc. keep
//! working); external UDP/443 (QUIC) is dropped by default so browsers fall back to TCP/TLS
//! where SNI is visible. ICMP echo is answered by the userspace stack.
//!
//! Loop protection: outbound sockets created by the proxy itself must leave through the physical
//! adapter (`IP_UNICAST_IF` on Windows). As a safety net, connections/datagrams owned by this
//! process (detected by PID for TCP and by the registered outbound local ports for UDP/TCP) are
//! dropped instead of being relayed, so a misrouted outbound socket can never build an endless
//! relay chain.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::{SinkExt, StreamExt};
use netstack_smoltcp::udp::UdpMsg;
use netstack_smoltcp::{StackBuilder, TcpStream as NetTcpStream, UdpSocket as NetUdpSocket};
use tb_activity::{CaptureSource, ProcessInfo, RequestEvent};
use tb_engine::{Action, Engine};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream as HostTcpStream, UdpSocket as HostUdpSocket};
use tokio::sync::{Mutex, mpsc};

use crate::bypass::is_lan_ip;
use crate::sniff::{SniffKind, sniff_stream};
use crate::windows::connection_process;

pub const DEFAULT_MTU: usize = 1500;
pub const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_UDP_IDLE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct TunProxyConfig {
    /// Virtual MTU of the userspace stack (should match the TUN adapter MTU).
    pub mtu: usize,
    /// Drop external UDP/443 (QUIC) datagrams so HTTPS clients fall back to TCP/TLS, where
    /// the SNI hostname is visible to the sniffer.
    pub block_quic: bool,
    /// Maximum bytes read from a client while sniffing the hostname.
    pub sniff_limit: usize,
    /// Maximum time to wait for the client to reveal its hostname before relaying unfiltered.
    pub sniff_timeout: Duration,
    /// Idle timeout for forwarded UDP sessions.
    pub udp_idle: Duration,
    /// Interface index of the physical adapter (the original default route). On Windows,
    /// outbound sockets created by the proxy are bound to it via `IP_UNICAST_IF`; otherwise
    /// they would be routed back into the TUN adapter (routing loop).
    pub bypass_if_index: Option<u32>,
}

impl Default for TunProxyConfig {
    fn default() -> Self {
        Self {
            mtu: DEFAULT_MTU,
            block_quic: true,
            sniff_limit: crate::sniff::DEFAULT_SNIFF_LIMIT,
            sniff_timeout: DEFAULT_SNIFF_TIMEOUT,
            udp_idle: DEFAULT_UDP_IDLE,
            bypass_if_index: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TunProxyError {
    #[error("failed to initialise netstack: {0}")]
    Stack(#[from] std::io::Error),
}

/// Runtime counters exposed for diagnostics/logging.
#[derive(Debug, Default)]
pub struct TunStats {
    tcp_accepted: AtomicU64,
    tcp_relayed: AtomicU64,
    tcp_blocked: AtomicU64,
    tcp_self_loops: AtomicU64,
    active_tcp: AtomicU64,
    udp_datagrams: AtomicU64,
    udp_self_loops: AtomicU64,
    udp_quic_dropped: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TunStatsSnapshot {
    pub tcp_accepted: u64,
    pub tcp_relayed: u64,
    pub tcp_blocked: u64,
    pub tcp_self_loops: u64,
    pub active_tcp: u64,
    pub udp_datagrams: u64,
    pub udp_self_loops: u64,
    pub udp_quic_dropped: u64,
}

impl TunStats {
    pub fn snapshot(&self) -> TunStatsSnapshot {
        TunStatsSnapshot {
            tcp_accepted: self.tcp_accepted.load(Ordering::Relaxed),
            tcp_relayed: self.tcp_relayed.load(Ordering::Relaxed),
            tcp_blocked: self.tcp_blocked.load(Ordering::Relaxed),
            tcp_self_loops: self.tcp_self_loops.load(Ordering::Relaxed),
            active_tcp: self.active_tcp.load(Ordering::Relaxed),
            udp_datagrams: self.udp_datagrams.load(Ordering::Relaxed),
            udp_self_loops: self.udp_self_loops.load(Ordering::Relaxed),
            udp_quic_dropped: self.udp_quic_dropped.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone)]
pub struct TunProxy {
    inner: Arc<Inner>,
}

struct Inner {
    engine: Arc<Engine>,
    config: TunProxyConfig,
    events: Option<mpsc::UnboundedSender<RequestEvent>>,
    stats: Arc<TunStats>,
    /// Local ports of outbound sockets created by this proxy (loop detection).
    outbound_ports: StdMutex<HashSet<u16>>,
}

struct UdpSession {
    socket: Arc<HostUdpSocket>,
    last_used_ms: Arc<AtomicU64>,
    _lease: Option<OutboundPortLease>,
}

/// RAII registration of an outbound local port in [`Inner::outbound_ports`].
struct OutboundPortLease {
    inner: Arc<Inner>,
    port: u16,
}

impl Drop for OutboundPortLease {
    fn drop(&mut self) {
        if let Ok(mut ports) = self.inner.outbound_ports.lock() {
            ports.remove(&self.port);
        }
    }
}

struct ActiveTcpGuard<'a>(&'a AtomicU64);

impl Drop for ActiveTcpGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Inner {
    fn register_outbound_port(self: &Arc<Self>, port: u16) -> OutboundPortLease {
        if let Ok(mut ports) = self.outbound_ports.lock() {
            ports.insert(port);
        }
        OutboundPortLease {
            inner: Arc::clone(self),
            port,
        }
    }

    fn is_outbound_port(&self, port: u16) -> bool {
        self.outbound_ports
            .lock()
            .map(|ports| ports.contains(&port))
            .unwrap_or(false)
    }
}

impl TunProxy {
    pub fn new(
        engine: Arc<Engine>,
        config: TunProxyConfig,
        events: Option<mpsc::UnboundedSender<RequestEvent>>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                engine,
                config,
                events,
                stats: Arc::new(TunStats::default()),
                outbound_ports: StdMutex::new(HashSet::new()),
            }),
        }
    }

    pub fn config(&self) -> &TunProxyConfig {
        &self.inner.config
    }

    pub fn stats(&self) -> Arc<TunStats> {
        Arc::clone(&self.inner.stats)
    }

    /// Run the proxy until `packets_in` is closed or the netstack fails.
    pub async fn run(
        self,
        packets_in: mpsc::Receiver<Vec<u8>>,
        packets_out: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), TunProxyError> {
        let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .enable_icmp(true)
            .mtu(self.inner.config.mtu)
            .build()?;
        if let Some(runner) = runner {
            tokio::spawn(async move {
                let _ = runner.await;
            });
        }
        let (mut stack_sink, mut stack_stream) = stack.split();

        // TUN -> netstack
        let mut input_packets = packets_in;
        let input_task = tokio::spawn(async move {
            while let Some(packet) = input_packets.recv().await {
                if stack_sink.send(packet).await.is_err() {
                    break;
                }
            }
        });

        // netstack -> TUN
        let output_task = tokio::spawn(async move {
            while let Some(packet) = stack_stream.next().await {
                let Ok(packet) = packet else {
                    break;
                };
                if packets_out.send(packet).await.is_err() {
                    break;
                }
            }
        });

        // Intercepted TCP connections
        let tcp_proxy = self.clone();
        let tcp_task = tokio::spawn(async move {
            if let Some(mut listener) = tcp_listener {
                while let Some((stream, client_addr, remote_addr)) = listener.next().await {
                    let proxy = tcp_proxy.clone();
                    tokio::spawn(async move {
                        proxy.handle_tcp(stream, client_addr, remote_addr).await;
                    });
                }
            }
        });

        // Intercepted UDP datagrams
        let udp_proxy = self.clone();
        let udp_task = tokio::spawn(async move {
            if let Some(socket) = udp_socket {
                udp_proxy.run_udp(socket).await;
            }
        });

        let _ = input_task.await;
        tcp_task.abort();
        udp_task.abort();
        output_task.abort();
        Ok(())
    }

    async fn handle_tcp(
        &self,
        mut stream: NetTcpStream,
        client_addr: SocketAddr,
        remote_addr: SocketAddr,
    ) {
        let stats = &self.inner.stats;
        stats.tcp_accepted.fetch_add(1, Ordering::Relaxed);
        stats.active_tcp.fetch_add(1, Ordering::Relaxed);
        let _active = ActiveTcpGuard(&stats.active_tcp);

        // Defence in depth: LAN/link-local destinations are never filtered or blocked, even if
        // a packet reaches the stack despite the bypass routes.
        if is_lan_ip(remote_addr.ip()) {
            stats.tcp_relayed.fetch_add(1, Ordering::Relaxed);
            self.relay(&mut stream, remote_addr, &[]).await;
            return;
        }

        // Loop guards: an outbound socket of this very process must never be relayed back into
        // the TUN, otherwise every relay would spawn another relay endlessly.
        if self.inner.is_outbound_port(client_addr.port()) {
            stats.tcp_self_loops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let process = connection_process(client_addr, remote_addr)
            .unwrap_or_else(|| ProcessInfo::new(0, "unknown"));
        if process.pid != 0 && process.pid == std::process::id() {
            stats.tcp_self_loops.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let (found, prefix) = sniff_stream(
            &mut stream,
            self.inner.config.sniff_limit,
            self.inner.config.sniff_timeout,
        )
        .await;

        if let Some((host, kind)) = found {
            let verdict = self.inner.engine.check_host(&host);
            let source = match kind {
                SniffKind::TlsSni => CaptureSource::Sni,
                SniffKind::HttpHost => CaptureSource::Http,
            };
            let event_host = verdict.host.clone().unwrap_or_else(|| host.clone());
            let event =
                RequestEvent::from_verdict(unix_ms(), process, event_host, &verdict, source)
                    .with_port(remote_addr.port())
                    .with_remote_ips([remote_addr.ip().to_string()]);
            if let Some(events) = &self.inner.events {
                let _ = events.send(event);
            }
            if verdict.action == Action::Block {
                stats.tcp_blocked.fetch_add(1, Ordering::Relaxed);
                // Dropping the netstack stream tears the client connection down; no upstream
                // connection is ever opened for a blocked host.
                return;
            }
        }

        stats.tcp_relayed.fetch_add(1, Ordering::Relaxed);
        self.relay(&mut stream, remote_addr, &prefix).await;
    }

    /// Relay the intercepted stream to the real destination, preserving the sniffed prefix.
    async fn relay(&self, stream: &mut NetTcpStream, remote_addr: SocketAddr, prefix: &[u8]) {
        let Ok((mut upstream, _lease)) = self.open_upstream_tcp(remote_addr).await else {
            return;
        };
        if !prefix.is_empty() && upstream.write_all(prefix).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(stream, &mut upstream).await;
    }

    /// Connect to the real destination. With `bypass_if_index` set on Windows, the socket is
    /// bound to the physical interface (`IP_UNICAST_IF`) and registered for loop detection
    /// before `connect`, so it does not loop back into the TUN adapter.
    async fn open_upstream_tcp(
        &self,
        remote: SocketAddr,
    ) -> std::io::Result<(HostTcpStream, Option<OutboundPortLease>)> {
        if let Some(if_index) = self.inner.config.bypass_if_index {
            if remote.is_ipv4() {
                let socket = socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )?;
                apply_ip_unicast_if(&socket, if_index)?;
                // Bind an ephemeral port explicitly so the local port is known before connect
                // and can be registered for loop detection.
                socket.bind(&socket2::SockAddr::from(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    0,
                )))?;
                let local_port = socket
                    .local_addr()
                    .ok()
                    .and_then(|address| address.as_socket())
                    .map(|address| address.port());
                socket.set_nonblocking(true)?;
                let lease = local_port.map(|port| self.inner.register_outbound_port(port));
                let std_stream: std::net::TcpStream = socket.into();
                let tcp_socket = TcpSocket::from_std_stream(std_stream);
                let stream = tcp_socket.connect(remote).await?;
                return Ok((stream, lease));
            }
        }
        let stream = HostTcpStream::connect(remote).await?;
        Ok((stream, None))
    }

    async fn run_udp(self, udp_socket: NetUdpSocket) {
        let (mut reader, writer) = udp_socket.split();
        let (reply_tx, mut reply_rx) = mpsc::channel::<UdpMsg>(512);
        // Remote answers -> netstack (they appear to the application as packets from the server).
        let writer_task = tokio::spawn(async move {
            let mut writer = writer;
            while let Some(message) = reply_rx.recv().await {
                if writer.send(message).await.is_err() {
                    break;
                }
            }
        });

        let sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpSession>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut recv_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let mut cleanup = tokio::time::interval(Duration::from_secs(15));
        cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = cleanup.tick() => {
                    recv_tasks.retain(|task| !task.is_finished());
                    let idle_ms = u64::try_from(self.inner.config.udp_idle.as_millis()).unwrap_or(u64::MAX).max(1);
                    let now = unix_ms();
                    let mut map = sessions.lock().await;
                    map.retain(|_, session| {
                        now.saturating_sub(session.last_used_ms.load(Ordering::Relaxed)) < idle_ms
                    });
                }
                item = reader.next() => {
                    let Some((payload, client_addr, remote_addr)) = item else {
                        break;
                    };
                    let stats = &self.inner.stats;
                    stats.udp_datagrams.fetch_add(1, Ordering::Relaxed);
                    // Loop guard: a datagram sent by one of our own outbound NAT sockets must
                    // never be forwarded again (that would create an endless session chain).
                    if self.inner.is_outbound_port(client_addr.port()) {
                        stats.udp_self_loops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // Drop QUIC to external hosts: HTTPS then falls back to TCP/TLS with visible SNI.
                    if self.inner.config.block_quic
                        && remote_addr.port() == 443
                        && !is_lan_ip(remote_addr.ip())
                    {
                        stats.udp_quic_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let key = (client_addr, remote_addr);
                    let existing = {
                        let map = sessions.lock().await;
                        map.get(&key).map(|session| {
                            session.last_used_ms.store(unix_ms(), Ordering::Relaxed);
                            Arc::clone(&session.socket)
                        })
                    };
                    let socket_opt = if let Some(socket) = existing {
                        Some(socket)
                    } else {
                        match self.open_udp_session_socket(remote_addr).await {
                            Ok((socket, lease)) => {
                                // Connected socket: only datagrams from `remote_addr` are received.
                                if socket.connect(remote_addr).await.is_err() {
                                    None
                                } else {
                                    let socket = Arc::new(socket);
                                    let last_used_ms = Arc::new(AtomicU64::new(unix_ms()));
                                    let reply_tx = reply_tx.clone();
                                    let idle = self.inner.config.udp_idle;
                                    let task_socket = Arc::clone(&socket);
                                    let task_last_used = Arc::clone(&last_used_ms);
                                    recv_tasks.push(tokio::spawn(async move {
                                        let mut buf = vec![0u8; 65_535];
                                        loop {
                                            match tokio::time::timeout(idle, task_socket.recv(&mut buf)).await {
                                                Ok(Ok(len)) => {
                                                    task_last_used.store(unix_ms(), Ordering::Relaxed);
                                                    // Reply: source = original server, destination = client.
                                                    let message: UdpMsg =
                                                        (buf[..len].to_vec(), remote_addr, client_addr);
                                                    if reply_tx.send(message).await.is_err() {
                                                        break;
                                                    }
                                                }
                                                _ => break,
                                            }
                                        }
                                    }));
                                    let mut map = sessions.lock().await;
                                    map.insert(
                                        key,
                                        UdpSession {
                                            socket: Arc::clone(&socket),
                                            last_used_ms,
                                            _lease: lease,
                                        },
                                    );
                                    Some(socket)
                                }
                            }
                            Err(_) => None,
                        }
                    };
                    if let Some(socket) = socket_opt {
                        let _ = socket.send(&payload).await;
                    }
                }
            }
        }
        for task in recv_tasks {
            task.abort();
        }
        writer_task.abort();
    }

    /// Create an outbound UDP socket bound to the physical interface (when configured) and
    /// registered for loop detection.
    async fn open_udp_session_socket(
        &self,
        remote: SocketAddr,
    ) -> std::io::Result<(HostUdpSocket, Option<OutboundPortLease>)> {
        if let Some(if_index) = self.inner.config.bypass_if_index {
            if remote.is_ipv4() {
                let socket = socket2::Socket::new(
                    socket2::Domain::IPV4,
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?;
                apply_ip_unicast_if(&socket, if_index)?;
                socket.bind(&socket2::SockAddr::from(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    0,
                )))?;
                let local_port = socket
                    .local_addr()
                    .ok()
                    .and_then(|address| address.as_socket())
                    .map(|address| address.port());
                socket.set_nonblocking(true)?;
                let lease = local_port.map(|port| self.inner.register_outbound_port(port));
                let std_socket: std::net::UdpSocket = socket.into();
                let udp = HostUdpSocket::from_std(std_socket)?;
                return Ok((udp, lease));
            }
        }
        let bind_addr = if remote.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        Ok((HostUdpSocket::bind(bind_addr).await?, None))
    }
}

/// `IP_UNICAST_IF`: MSDN requires the interface index in network byte order.
#[cfg(windows)]
fn apply_ip_unicast_if(socket: &socket2::Socket, if_index: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, SOCKET_ERROR, setsockopt,
    };

    let value: u32 = if_index.to_be();
    // std's RawSocket is not `usize`; WinSock's SOCKET is `usize`.
    let raw = socket.as_raw_socket() as usize;
    let ret = unsafe {
        setsockopt(
            raw,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&value as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if ret == SOCKET_ERROR {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn apply_ip_unicast_if(_socket: &socket2::Socket, _if_index: u32) -> std::io::Result<()> {
    Ok(())
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

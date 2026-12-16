//! Windows TUN device (Wintun) and LAN-safe split-default route management.
//!
//! Requires Administrator rights and the signed `wintun.dll` from <https://www.wintun.net/>
//! (place it next to the executable or pass an explicit path).
//!
//! Routing design (IPv4 only; IPv6 traffic deliberately stays direct and untouched):
//! - `0.0.0.0/1` and `128.0.0.0/1` are routed into the TUN adapter, overriding the physical
//!   `0.0.0.0/0` default route;
//! - LAN/link-local/multicast/broadcast prefixes are routed back to the physical adapter
//!   (via the original gateway or on-link), so local network resources, other PCs, printers,
//!   mDNS/SSDP/NetBIOS discovery and router access never enter the tunnel;
//! - added routes are removed automatically when [`RouteGuard`] is dropped.
//!
//! On non-Windows targets this module still compiles: [`plan_routes`] is available everywhere,
//! while OS calls return [`TunError::Unsupported`].

use std::net::Ipv4Addr;
use std::path::PathBuf;

use tokio::sync::mpsc;

pub const DEFAULT_ADAPTER_NAME: &str = "Trackbane";
pub const DEFAULT_TUN_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);
pub const DEFAULT_TUN_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
/// 256 KiB Wintun ring buffer (power of two within Wintun limits).
pub const DEFAULT_RING_CAPACITY: u32 = 0x0004_0000;

#[derive(Debug, Clone)]
pub struct WintunConfig {
    /// Path to `wintun.dll`. `None` lets Windows search the default library paths (next to
    /// the executable / system directories).
    pub dll_path: Option<PathBuf>,
    /// Adapter name shown in Windows (reused if the adapter already exists).
    pub adapter_name: String,
    /// Tunnel type string passed to Wintun.
    pub tunnel_type: String,
    /// IPv4 address assigned to the TUN adapter (also used as source address for intercepted
    /// connections, so the proxy can map them back to the owning process).
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub mtu: usize,
    pub ring_capacity: u32,
}

impl Default for WintunConfig {
    fn default() -> Self {
        Self {
            dll_path: None,
            adapter_name: DEFAULT_ADAPTER_NAME.to_owned(),
            tunnel_type: "Trackbane".to_owned(),
            address: DEFAULT_TUN_ADDRESS,
            netmask: DEFAULT_TUN_NETMASK,
            mtu: crate::tun::DEFAULT_MTU,
            ring_capacity: DEFAULT_RING_CAPACITY,
        }
    }
}

/// Original IPv4 default route of the physical network (what TUN mode must bypass for LAN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRouteV4 {
    pub if_index: u32,
    pub gateway: Ipv4Addr,
    pub metric: u32,
}

/// A route installed while TUN mode is active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub destination: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub next_hop: Ipv4Addr,
    pub if_index: u32,
    pub metric: u32,
    /// `true` for on-link routes (DIRECT), `false` for routes through `next_hop` (INDIRECT).
    pub on_link: bool,
}

impl RouteEntry {
    pub fn prefix(&self) -> String {
        format!("{}/{}", self.destination, u32::from(self.mask).count_ones())
    }
}

/// Compute the LAN-safe route plan for TUN mode (pure function, testable on any platform).
///
/// Order matters: bypass routes are listed first, then the two TUN split-default routes.
pub fn plan_routes(tun_if_index: u32, upstream: &DefaultRouteV4) -> Vec<RouteEntry> {
    // Bypass routes get a deliberately higher metric than typical physical/VPN routes, so an
    // existing route for the same prefix (e.g. Tailscale's 100.64.0.0/10) keeps priority,
    // while the bypass still wins over the TUN's 0.0.0.0/1 + 128.0.0.0/1 capture routes.
    let metric = upstream.metric.saturating_add(50);
    let mut routes = Vec::new();

    // Private / virtual-LAN ranges: back to the physical adapter via the original gateway.
    // Existing on-link routes for the local subnet are more specific and keep working as before.
    let via_gateway: [(Ipv4Addr, Ipv4Addr); 4] = [
        (Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0)),
        (Ipv4Addr::new(100, 64, 0, 0), Ipv4Addr::new(255, 192, 0, 0)),
        (Ipv4Addr::new(172, 16, 0, 0), Ipv4Addr::new(255, 240, 0, 0)),
        (Ipv4Addr::new(192, 168, 0, 0), Ipv4Addr::new(255, 255, 0, 0)),
    ];
    for (destination, mask) in via_gateway {
        routes.push(RouteEntry {
            destination,
            mask,
            next_hop: upstream.gateway,
            if_index: upstream.if_index,
            metric,
            on_link: false,
        });
    }

    // Link-local, multicast and broadcast stay on-link on the physical adapter.
    let on_link: [(Ipv4Addr, Ipv4Addr); 3] = [
        (Ipv4Addr::new(169, 254, 0, 0), Ipv4Addr::new(255, 255, 0, 0)),
        (Ipv4Addr::new(224, 0, 0, 0), Ipv4Addr::new(240, 0, 0, 0)),
        (
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(255, 255, 255, 255),
        ),
    ];
    for (destination, mask) in on_link {
        routes.push(RouteEntry {
            destination,
            mask,
            next_hop: Ipv4Addr::UNSPECIFIED,
            if_index: upstream.if_index,
            metric,
            on_link: true,
        });
    }

    // Split default route into the TUN adapter (/1 is more specific than the physical /0).
    routes.push(RouteEntry {
        destination: Ipv4Addr::new(0, 0, 0, 0),
        mask: Ipv4Addr::new(128, 0, 0, 0),
        next_hop: Ipv4Addr::UNSPECIFIED,
        if_index: tun_if_index,
        metric: 1,
        on_link: true,
    });
    routes.push(RouteEntry {
        destination: Ipv4Addr::new(128, 0, 0, 0),
        mask: Ipv4Addr::new(128, 0, 0, 0),
        next_hop: Ipv4Addr::UNSPECIFIED,
        if_index: tun_if_index,
        metric: 1,
        on_link: true,
    });

    routes
}

/// Packet channels between the TUN device threads and [`crate::tun::TunProxy`].
pub struct TunChannels {
    /// Raw IP packets read from the TUN adapter.
    pub packets_in: mpsc::Receiver<Vec<u8>>,
    /// Raw IP packets to write to the TUN adapter.
    pub packets_out: mpsc::Sender<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum TunError {
    #[error("Wintun error: {0}")]
    Wintun(String),
    #[error("failed to load wintun.dll: {0}")]
    WintunLoad(String),
    #[error("failed to configure Wintun adapter: {0}")]
    AdapterConfig(String),
    #[error("no IPv4 default route found on a physical adapter")]
    NoDefaultRoute,
    #[error("failed to change routes: {0}")]
    Routes(String),
    #[error("TUN mode is only implemented on Windows")]
    Unsupported,
}

#[cfg(windows)]
mod imp {
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr};
    use std::ptr;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::mpsc;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpForwardTable, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
    };

    use super::{DefaultRouteV4, RouteEntry, TunChannels, TunError, WintunConfig};

    /// Run a PowerShell snippet with a hidden window; returns stderr/stdout text on failure.
    fn run_powershell(script: &str) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|err| format!("failed to start powershell.exe: {err}"))?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            Err(if stderr.is_empty() { stdout } else { stderr })
        }
    }

    fn add_script(entries: &[RouteEntry]) -> String {
        let mut script = String::from(
            "$ErrorActionPreference = 'Stop'; Import-Module NetTCPIP -ErrorAction SilentlyContinue; ",
        );
        for entry in entries {
            let prefix = entry.prefix();
            if entry.on_link {
                script.push_str(&format!(
                    "New-NetRoute -DestinationPrefix '{prefix}' -InterfaceIndex {} -RouteMetric {} -PolicyStore ActiveStore | Out-Null; ",
                    entry.if_index, entry.metric
                ));
            } else {
                script.push_str(&format!(
                    "New-NetRoute -DestinationPrefix '{prefix}' -InterfaceIndex {} -NextHop '{}' -RouteMetric {} -PolicyStore ActiveStore | Out-Null; ",
                    entry.if_index, entry.next_hop, entry.metric
                ));
            }
        }
        script
    }

    fn remove_script(entries: &[RouteEntry]) -> String {
        let mut script = String::from(
            "$ErrorActionPreference = 'SilentlyContinue'; Import-Module NetTCPIP -ErrorAction SilentlyContinue; ",
        );
        for entry in entries {
            script.push_str(&format!(
                "Remove-NetRoute -DestinationPrefix '{}' -InterfaceIndex {} -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue | Out-Null; ",
                entry.prefix(),
                entry.if_index
            ));
        }
        script
    }

    /// Installed routes; removing them happens automatically on drop.
    pub struct RouteGuard {
        entries: Vec<RouteEntry>,
    }

    impl Drop for RouteGuard {
        fn drop(&mut self) {
            if !self.entries.is_empty() {
                let _ = run_powershell(&remove_script(&self.entries));
            }
        }
    }

    /// Add routes from the plan via `New-NetRoute -PolicyStore ActiveStore` (modern routing API;
    /// the legacy `CreateIpForwardEntry` rejects split-default routes such as `0.0.0.0/1` with
    /// ERROR_BAD_ARGUMENTS). On failure the partially added routes are rolled back.
    pub fn apply_routes(entries: Vec<RouteEntry>) -> Result<RouteGuard, TunError> {
        if entries.is_empty() {
            return Ok(RouteGuard { entries });
        }
        if let Err(err) = run_powershell(&add_script(&entries)) {
            let _ = run_powershell(&remove_script(&entries));
            return Err(TunError::Routes(err));
        }
        Ok(RouteGuard { entries })
    }

    /// Best (lowest metric) IPv4 default route currently in the system table.
    pub fn discover_default_route_v4() -> Option<DefaultRouteV4> {
        unsafe {
            let mut size: u32 = 0;
            let _ = GetIpForwardTable(ptr::null_mut(), &mut size, 0);
            if size == 0 {
                return None;
            }
            let mut buffer = vec![0u64; (size as usize).div_ceil(8) + 1];
            let ret = GetIpForwardTable(
                buffer.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>(),
                &mut size,
                0,
            );
            if ret != 0 {
                return None;
            }
            let base = buffer.as_ptr().cast::<u8>();
            let count = ptr::read_unaligned(base.cast::<u32>()) as usize;
            let row_size = size_of::<MIB_IPFORWARDROW>();
            let table_start = size_of::<u32>();
            let capacity = buffer.len() * size_of::<u64>();
            let mut best: Option<DefaultRouteV4> = None;
            for index in 0..count {
                let Some(offset) = table_start.checked_add(index.checked_mul(row_size)?) else {
                    break;
                };
                if offset.checked_add(row_size)? > capacity {
                    break;
                }
                let row = ptr::read_unaligned(base.add(offset).cast::<MIB_IPFORWARDROW>());
                if row.dwForwardDest != 0 || row.dwForwardMask != 0 || row.dwForwardNextHop == 0 {
                    continue;
                }
                let gateway = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());
                if gateway.is_unspecified() || gateway.is_multicast() {
                    continue;
                }
                let candidate = DefaultRouteV4 {
                    if_index: row.dwForwardIfIndex,
                    gateway,
                    metric: row.dwForwardMetric1,
                };
                if best
                    .as_ref()
                    .is_none_or(|current| candidate.metric < current.metric)
                {
                    best = Some(candidate);
                }
            }
            best
        }
    }

    pub struct WintunDevice {
        _adapter: Arc<wintun::Adapter>,
        session: Arc<wintun::Session>,
        if_index: u32,
        adapter_name: String,
        reader: Option<std::thread::JoinHandle<()>>,
    }

    impl WintunDevice {
        /// Create/open the Wintun adapter, configure its address/mask/MTU, start a session and
        /// spawn the packet pump threads.
        pub fn start(config: &WintunConfig) -> Result<(WintunDevice, TunChannels), TunError> {
            let wintun = match &config.dll_path {
                Some(path) => unsafe { wintun::load_from_path(path) }
                    .map_err(|err| TunError::WintunLoad(err.to_string()))?,
                None => unsafe { wintun::load() }
                    .map_err(|err| TunError::WintunLoad(err.to_string()))?,
            };
            let adapter = match wintun::Adapter::open(&wintun, &config.adapter_name) {
                Ok(adapter) => adapter,
                Err(_) => wintun::Adapter::create(
                    &wintun,
                    &config.adapter_name,
                    &config.tunnel_type,
                    None,
                )
                .map_err(|err| TunError::Wintun(err.to_string()))?,
            };
            adapter
                .set_network_addresses_tuple(
                    IpAddr::V4(config.address),
                    IpAddr::V4(config.netmask),
                    None,
                )
                .map_err(|err| TunError::AdapterConfig(err.to_string()))?;
            adapter
                .set_mtu(config.mtu)
                .map_err(|err| TunError::AdapterConfig(err.to_string()))?;
            let if_index = adapter
                .get_adapter_index()
                .map_err(|err| TunError::AdapterConfig(err.to_string()))?;
            let session = Arc::new(
                adapter
                    .start_session(config.ring_capacity)
                    .map_err(|err| TunError::Wintun(err.to_string()))?,
            );

            let (packets_in_tx, packets_in) = mpsc::channel::<Vec<u8>>(1024);
            let (packets_out, packets_out_rx) = mpsc::channel::<Vec<u8>>(1024);

            // Reader thread: Wintun -> packets_in
            let reader_session = Arc::clone(&session);
            let reader = std::thread::Builder::new()
                .name("trackbane-tun-rx".to_owned())
                .spawn(move || {
                    while let Ok(packet) = reader_session.receive_blocking() {
                        let bytes = packet.bytes().to_vec();
                        if bytes.is_empty() {
                            continue;
                        }
                        if packets_in_tx.blocking_send(bytes).is_err() {
                            break;
                        }
                    }
                })
                .map_err(|err| TunError::Wintun(format!("failed to spawn reader thread: {err}")))?;

            // Writer thread: packets_out -> Wintun. Holds only a Weak session so dropping the
            // device does not deadlock on joining this thread.
            let writer_session = Arc::downgrade(&session);
            let writer_result = std::thread::Builder::new()
                .name("trackbane-tun-tx".to_owned())
                .spawn(move || {
                    let mut packets_out_rx = packets_out_rx;
                    while let Some(bytes) = packets_out_rx.blocking_recv() {
                        let Some(session) = writer_session.upgrade() else {
                            break;
                        };
                        let Ok(len) = u16::try_from(bytes.len()) else {
                            continue;
                        };
                        let mut attempts = 0u32;
                        loop {
                            match session.allocate_send_packet(len) {
                                Ok(mut packet) => {
                                    packet.bytes_mut().copy_from_slice(&bytes);
                                    session.send_packet(packet);
                                    break;
                                }
                                Err(_) if attempts < 50 => {
                                    attempts += 1;
                                    std::thread::sleep(Duration::from_millis(1));
                                }
                                Err(_) => break,
                            }
                        }
                    }
                });
            if let Err(err) = writer_result {
                let _ = session.shutdown();
                return Err(TunError::Wintun(format!(
                    "failed to spawn writer thread: {err}"
                )));
            }

            Ok((
                WintunDevice {
                    _adapter: adapter,
                    session,
                    if_index,
                    adapter_name: config.adapter_name.clone(),
                    reader: Some(reader),
                },
                TunChannels {
                    packets_in,
                    packets_out,
                },
            ))
        }

        pub fn if_index(&self) -> u32 {
            self.if_index
        }

        pub fn adapter_name(&self) -> &str {
            &self.adapter_name
        }

        pub fn shutdown(&self) {
            let _ = self.session.shutdown();
        }
    }

    impl Drop for WintunDevice {
        fn drop(&mut self) {
            let _ = self.session.shutdown();
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{DefaultRouteV4, RouteEntry, TunChannels, TunError, WintunConfig};

    pub struct RouteGuard;

    pub fn apply_routes(_entries: Vec<RouteEntry>) -> Result<RouteGuard, TunError> {
        Err(TunError::Unsupported)
    }

    pub fn discover_default_route_v4() -> Option<DefaultRouteV4> {
        None
    }

    pub struct WintunDevice {
        if_index: u32,
        adapter_name: String,
    }

    impl WintunDevice {
        pub fn start(_config: &WintunConfig) -> Result<(WintunDevice, TunChannels), TunError> {
            Err(TunError::Unsupported)
        }

        pub fn if_index(&self) -> u32 {
            self.if_index
        }

        pub fn adapter_name(&self) -> &str {
            &self.adapter_name
        }

        pub fn shutdown(&self) {}
    }
}

pub use imp::{RouteGuard, WintunDevice, apply_routes, discover_default_route_v4};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_routes_bypasses_lan_and_splits_default_into_tun() {
        let upstream = DefaultRouteV4 {
            if_index: 16,
            gateway: Ipv4Addr::new(192, 168, 100, 1),
            metric: 35,
        };
        let routes = plan_routes(42, &upstream);
        assert_eq!(routes.len(), 9);

        // The last two routes capture all IPv4 traffic into the TUN adapter.
        let tun_routes: Vec<&RouteEntry> = routes.iter().filter(|r| r.if_index == 42).collect();
        assert_eq!(tun_routes.len(), 2);
        assert_eq!(tun_routes[0].prefix(), "0.0.0.0/1");
        assert_eq!(tun_routes[1].prefix(), "128.0.0.0/1");
        assert!(tun_routes.iter().all(|r| r.on_link && r.metric == 1));

        // LAN ranges stay on the physical adapter (7 bypass prefixes).
        let bypass_prefixes: Vec<String> = routes
            .iter()
            .filter(|r| r.if_index == upstream.if_index)
            .map(RouteEntry::prefix)
            .collect();
        assert_eq!(
            bypass_prefixes,
            vec![
                "10.0.0.0/8",
                "100.64.0.0/10",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
            ]
        );
        for route in routes.iter().filter(|r| r.if_index == upstream.if_index) {
            if route.on_link {
                assert!(route.next_hop.is_unspecified());
            } else {
                assert_eq!(route.next_hop, upstream.gateway);
            }
        }
    }
}

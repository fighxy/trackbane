//! Windows platform helpers: system DNS discovery/assignment and TCP connection → process.
//!
//! Every operation is an explicit function; nothing is changed implicitly. On non-Windows
//! targets the functions return empty/None/Err so the crate still builds.

use std::net::IpAddr;

/// A network adapter with its currently configured DNS servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAdapter {
    pub if_index: u32,
    pub name: String,
    pub description: String,
    /// Windows `IfType`: 6 = Ethernet, 71 = IEEE 802.11, 24 = loopback, 131 = tunnel.
    pub if_type: u32,
    pub is_up: bool,
    pub dns_servers: Vec<IpAddr>,
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::ptr;
    use std::slice;

    use tb_activity::ProcessInfo;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetExtendedTcpTable, IP_ADAPTER_ADDRESSES_LH, MIB_TCP6ROW_OWNER_PID,
        MIB_TCPROW_OWNER_PID, SOCKET_ADDRESS, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    use super::NetworkAdapter;

    const IF_TYPE_ETHERNET: u32 = 6;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_IEEE80211: u32 = 71;

    /// All non-loopback adapters with their configured DNS servers.
    pub fn discover_adapters() -> Vec<NetworkAdapter> {
        let mut size: u32 = 32 * 1024;
        let mut buffer: Vec<u64> = Vec::new();
        let mut ok = false;
        for _ in 0..6 {
            buffer = vec![0u64; (size as usize).div_ceil(8) + 1];
            let ret = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    0,
                    ptr::null(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
            if ret == ERROR_SUCCESS {
                ok = true;
                break;
            }
            if ret != ERROR_BUFFER_OVERFLOW && ret != ERROR_INSUFFICIENT_BUFFER {
                return Vec::new();
            }
        }
        if !ok {
            return Vec::new();
        }

        let mut adapters = Vec::new();
        unsafe {
            let mut current = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            let mut guard = 0usize;
            while !current.is_null() && guard < 1024 {
                guard += 1;
                let adapter = &*current;
                current = adapter.Next;
                let if_type = adapter.IfType;
                if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
                    continue;
                }
                let if_index = adapter.Anonymous1.Anonymous.IfIndex;
                let name = pwstr_to_string(adapter.FriendlyName);
                let description = pwstr_to_string(adapter.Description);
                let is_up = adapter.OperStatus == IfOperStatusUp;
                let mut dns_servers = Vec::new();
                let mut dns = adapter.FirstDnsServerAddress;
                let mut dns_guard = 0usize;
                while !dns.is_null() && dns_guard < 64 {
                    dns_guard += 1;
                    let entry = &*dns;
                    dns = entry.Next;
                    if let Some(ip) = sockaddr_to_ip(&entry.Address) {
                        if !dns_servers.contains(&ip) {
                            dns_servers.push(ip);
                        }
                    }
                }
                adapters.push(NetworkAdapter {
                    if_index,
                    name,
                    description,
                    if_type,
                    is_up,
                    dns_servers,
                });
            }
        }
        adapters
    }

    fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        unsafe {
            while len < 4096 && *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(slice::from_raw_parts(ptr, len))
        }
    }

    fn sockaddr_to_ip(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
        let length = address.iSockaddrLength;
        if address.lpSockaddr.is_null() || length < 8 {
            return None;
        }
        let bytes =
            unsafe { slice::from_raw_parts(address.lpSockaddr.cast::<u8>(), length as usize) };
        let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
        if family == AF_INET && bytes.len() >= 8 {
            Some(IpAddr::V4(Ipv4Addr::new(
                bytes[4], bytes[5], bytes[6], bytes[7],
            )))
        } else if family == AF_INET6 && bytes.len() >= 24 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        } else {
            None
        }
    }

    fn usable_dns_ip(ip: IpAddr) -> bool {
        if ip.is_loopback() || ip.is_unspecified() {
            return false;
        }
        // Link-local IPv6 DNS (router on fe80::1) needs a scope id; skip it for plain forwarding,
        // the IPv4/router DNS covers local names.
        if let IpAddr::V6(v6) = ip {
            if (v6.segments()[0] & 0xFFC0) == 0xFE80 {
                return false;
            }
        }
        true
    }

    /// DNS servers currently configured on active adapters (loopback and link-local IPv6 skipped).
    /// This is what the DNS proxy forwards to first, so local names keep resolving via the router
    /// or the custom DNS the user had before Trackbane.
    pub fn discover_system_dns() -> Vec<IpAddr> {
        let mut out = Vec::new();
        for adapter in discover_adapters() {
            if !adapter.is_up {
                continue;
            }
            for ip in adapter.dns_servers {
                if usable_dns_ip(ip) && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out
    }

    fn adapter_sort_key(adapter: &NetworkAdapter) -> (u8, u32) {
        let priority = match adapter.if_type {
            IF_TYPE_ETHERNET => 0u8,
            IF_TYPE_IEEE80211 => 1u8,
            _ => 2u8,
        };
        (priority, adapter.if_index)
    }

    /// The adapter the UI should assign DNS on: an up Ethernet/Wi-Fi adapter, preferring one
    /// with configured DNS servers.
    pub fn primary_adapter() -> Option<NetworkAdapter> {
        let mut adapters: Vec<NetworkAdapter> = discover_adapters()
            .into_iter()
            .filter(|adapter| adapter.is_up && !adapter.dns_servers.is_empty())
            .collect();
        if adapters.is_empty() {
            adapters = discover_adapters()
                .into_iter()
                .filter(|adapter| adapter.is_up)
                .collect();
        }
        adapters.sort_by_key(adapter_sort_key);
        adapters.into_iter().next()
    }

    /// Assign DNS servers to an adapter (e.g. `[127.0.0.1]` to route queries through Trackbane's
    /// DNS proxy). Requires an elevated process; PowerShell errors are returned as text.
    /// An empty `servers` slice resets the adapter back to automatic (DHCP) DNS.
    pub fn assign_system_dns(if_index: u32, servers: &[IpAddr]) -> Result<(), String> {
        let script = if servers.is_empty() {
            format!("Set-DnsClientServerAddress -InterfaceIndex {if_index} -ResetServerAddresses")
        } else {
            let list = servers
                .iter()
                .map(|ip| format!("'{ip}'"))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "Set-DnsClientServerAddress -InterfaceIndex {if_index} -ServerAddresses @({list})"
            )
        };
        run_powershell(&script)
    }

    /// Reset an adapter back to automatically obtained DNS (DHCP).
    pub fn reset_system_dns(if_index: u32) -> Result<(), String> {
        assign_system_dns(if_index, &[])
    }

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

    /// Owning PID of the TCP connection `local ↔ remote`, via `GetExtendedTcpTable`.
    /// Used to attribute intercepted connections to processes (the source port seen by the
    /// local proxy/TUN stack is the `local` port of the original connection).
    pub fn tcp_owner_pid(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
        match (local, remote) {
            (SocketAddr::V4(local), SocketAddr::V4(remote)) => ipv4_owner_pid(local, remote),
            (SocketAddr::V6(local), SocketAddr::V6(remote)) => ipv6_owner_pid(local, remote),
            _ => None,
        }
    }

    fn ipv4_owner_pid(local: SocketAddrV4, remote: SocketAddrV4) -> Option<u32> {
        unsafe {
            let mut size: u32 = 0;
            let mut buffer: Vec<u64> = Vec::new();
            let mut ok = false;
            for _ in 0..4 {
                let _ = GetExtendedTcpTable(
                    ptr::null_mut(),
                    &mut size,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if size == 0 {
                    return None;
                }
                buffer = vec![0u64; (size as usize).div_ceil(8) + 1];
                let ret = GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast::<c_void>(),
                    &mut size,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if ret == ERROR_SUCCESS {
                    ok = true;
                    break;
                }
                if ret != ERROR_INSUFFICIENT_BUFFER {
                    return None;
                }
            }
            if !ok {
                return None;
            }
            let base = buffer.as_ptr().cast::<u8>();
            let count = ptr::read_unaligned(base.cast::<u32>()) as usize;
            let row_size = size_of::<MIB_TCPROW_OWNER_PID>();
            let table_start = size_of::<u32>();
            let capacity = buffer.len() * size_of::<u64>();
            for index in 0..count {
                let offset = table_start.checked_add(index.checked_mul(row_size)?)?;
                if offset.checked_add(row_size)? > capacity {
                    break;
                }
                let row = ptr::read_unaligned(base.add(offset).cast::<MIB_TCPROW_OWNER_PID>());
                let row_local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                let row_local_port = u16::from_be(row.dwLocalPort as u16);
                let row_remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                let row_remote_port = u16::from_be(row.dwRemotePort as u16);
                if row_local_ip == *local.ip()
                    && row_local_port == local.port()
                    && row_remote_ip == *remote.ip()
                    && row_remote_port == remote.port()
                {
                    return Some(row.dwOwningPid);
                }
            }
            None
        }
    }

    fn ipv6_owner_pid(local: SocketAddrV6, remote: SocketAddrV6) -> Option<u32> {
        unsafe {
            let mut size: u32 = 0;
            let mut buffer: Vec<u64> = Vec::new();
            let mut ok = false;
            for _ in 0..4 {
                let _ = GetExtendedTcpTable(
                    ptr::null_mut(),
                    &mut size,
                    0,
                    u32::from(AF_INET6),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if size == 0 {
                    return None;
                }
                buffer = vec![0u64; (size as usize).div_ceil(8) + 1];
                let ret = GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast::<c_void>(),
                    &mut size,
                    0,
                    u32::from(AF_INET6),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if ret == ERROR_SUCCESS {
                    ok = true;
                    break;
                }
                if ret != ERROR_INSUFFICIENT_BUFFER {
                    return None;
                }
            }
            if !ok {
                return None;
            }
            let base = buffer.as_ptr().cast::<u8>();
            let count = ptr::read_unaligned(base.cast::<u32>()) as usize;
            let row_size = size_of::<MIB_TCP6ROW_OWNER_PID>();
            let table_start = size_of::<u32>();
            let capacity = buffer.len() * size_of::<u64>();
            for index in 0..count {
                let offset = table_start.checked_add(index.checked_mul(row_size)?)?;
                if offset.checked_add(row_size)? > capacity {
                    break;
                }
                let row = ptr::read_unaligned(base.add(offset).cast::<MIB_TCP6ROW_OWNER_PID>());
                let row_local_ip = Ipv6Addr::from(row.ucLocalAddr);
                let row_local_port = u16::from_be(row.dwLocalPort as u16);
                let row_remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
                let row_remote_port = u16::from_be(row.dwRemotePort as u16);
                if row_local_ip == *local.ip()
                    && row_local_port == local.port()
                    && row_remote_ip == *remote.ip()
                    && row_remote_port == remote.port()
                {
                    return Some(row.dwOwningPid);
                }
            }
            None
        }
    }

    /// Full image path and image name for a PID (System PID 4 is resolved without opening it).
    pub fn process_info(pid: u32) -> Option<ProcessInfo> {
        if pid == 0 {
            return None;
        }
        if pid == 4 {
            return Some(ProcessInfo::new(4, "System"));
        }
        unsafe {
            let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buffer = vec![0u16; 32_768];
            let mut len = buffer.len() as u32;
            let ok = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                buffer.as_mut_ptr(),
                &mut len,
            );
            let _ = CloseHandle(handle);
            if ok == 0 || len == 0 {
                return None;
            }
            let path = String::from_utf16_lossy(&buffer[..len as usize]);
            let name = path
                .rsplit(['\\', '/'])
                .next()
                .filter(|part| !part.is_empty())
                .unwrap_or(path.as_str())
                .to_owned();
            Some(ProcessInfo::new(pid, name).with_exe_path(path))
        }
    }

    /// Convenience: owning process of a TCP connection, with a `pid:<n>` fallback name if the
    /// process cannot be opened (protected processes).
    pub fn connection_process(local: SocketAddr, remote: SocketAddr) -> Option<ProcessInfo> {
        let pid = tcp_owner_pid(local, remote)?;
        Some(process_info(pid).unwrap_or_else(|| ProcessInfo::new(pid, format!("pid:{pid}"))))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::net::{IpAddr, SocketAddr};

    use tb_activity::ProcessInfo;

    use super::NetworkAdapter;

    pub fn discover_adapters() -> Vec<NetworkAdapter> {
        Vec::new()
    }

    pub fn discover_system_dns() -> Vec<IpAddr> {
        Vec::new()
    }

    pub fn primary_adapter() -> Option<NetworkAdapter> {
        None
    }

    pub fn assign_system_dns(_if_index: u32, _servers: &[IpAddr]) -> Result<(), String> {
        Err("system DNS assignment is implemented for Windows only".to_owned())
    }

    pub fn reset_system_dns(_if_index: u32) -> Result<(), String> {
        Err("system DNS assignment is implemented for Windows only".to_owned())
    }

    pub fn tcp_owner_pid(_local: SocketAddr, _remote: SocketAddr) -> Option<u32> {
        None
    }

    pub fn process_info(_pid: u32) -> Option<ProcessInfo> {
        None
    }

    pub fn connection_process(_local: SocketAddr, _remote: SocketAddr) -> Option<ProcessInfo> {
        None
    }
}

pub use imp::{
    assign_system_dns, connection_process, discover_adapters, discover_system_dns, primary_adapter,
    process_info, reset_system_dns, tcp_owner_pid,
};

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn adapter_discovery_does_not_panic() {
        for adapter in discover_adapters() {
            assert!(adapter.if_index != 0);
        }
        let _ = discover_system_dns();
        let _ = primary_adapter();
    }

    #[test]
    fn resolves_current_process_image() {
        let pid = std::process::id();
        let info = process_info(pid).expect("current process info");
        assert_eq!(info.pid, pid);
        assert!(!info.name.is_empty());
        assert!(info.exe_path.is_some());
    }
}

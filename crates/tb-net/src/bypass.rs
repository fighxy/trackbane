//! LAN safety: what must never be intercepted or filtered.
//!
//! Trackbane only deals with traffic to the outside internet. Everything that belongs to the
//! local host or the local network — private ranges, link-local, multicast/broadcast, CGNAT
//! virtual LANs (Tailscale/ZeroTier), local DNS names — must pass untouched so that shared
//! folders, printers, Remote Desktop, game sessions and router access keep working.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IPv4 ranges that must always bypass the tunnel / interception (for TUN route planning).
///
/// When the TUN mode is implemented, every prefix from this list is routed back to the original
/// gateway/interface with a lower metric, so LAN packets never enter Trackbane at all.
pub const LAN_BYPASS_V4: &[&str] = &[
    "0.0.0.0/8",          // "this network"
    "10.0.0.0/8",         // RFC 1918 private
    "100.64.0.0/10",      // CGNAT, also Tailscale / ZeroTier virtual LANs
    "169.254.0.0/16",     // link-local (APIPA, WS-Discovery, SSDP fallback)
    "172.16.0.0/12",      // RFC 1918 private
    "192.168.0.0/16",     // RFC 1918 private
    "224.0.0.0/4",        // multicast (mDNS, SSDP, LLMNR, NetBIOS)
    "255.255.255.255/32", // limited broadcast
];

/// IPv6 ranges that must always bypass the tunnel / interception.
pub const LAN_BYPASS_V6: &[&str] = &[
    "::/128",    // unspecified
    "::1/128",   // loopback
    "fc00::/7",  // unique local addresses (ULA)
    "fe80::/10", // link-local
    "ff00::/8",  // multicast
];

/// Local DNS suffixes (plus any single-label name) that are never filtered and are always
/// forwarded to the upstream DNS unchanged. `arpa` covers `in-addr.arpa` / `ip6.arpa` reverse
/// lookups for LAN addresses.
pub const LOCAL_NAME_SUFFIXES: &[&str] = &[
    "local",
    "localhost",
    "localdomain",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "corp",
    "private",
    "arpa",
];

/// True for loopback, RFC 1918, link-local, CGNAT, multicast and broadcast addresses.
pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_lan_v4(v4),
        IpAddr::V6(v6) => is_lan_v6(v6),
    }
}

pub fn is_lan_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0                                   // 0.0.0.0/8
        || o[0] == 10                           // 10.0.0.0/8
        || o[0] == 127                          // 127.0.0.0/8 loopback
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10
        || (o[0] == 169 && o[1] == 254)         // 169.254.0.0/16
        || (o[0] == 172 && (o[1] & 0xF0) == 16) // 172.16.0.0/12
        || (o[0] == 192 && o[1] == 168)         // 192.168.0.0/16
        || (o[0] & 0xF0) == 224                 // 224.0.0.0/4 multicast
        || ip == Ipv4Addr::BROADCAST // 255.255.255.255
}

pub fn is_lan_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_lan_v4(mapped);
    }
    let segments = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segments[0] & 0xFE00) == 0xFC00 // fc00::/7 ULA
        || (segments[0] & 0xFFC0) == 0xFE80 // fe80::/10 link-local
}

/// Only destinations outside the local host/LAN may be intercepted by Trackbane.
pub fn should_intercept_destination(ip: IpAddr) -> bool {
    !is_lan_ip(ip)
}

/// True for single-label names (`router`, `DESKTOP-ABC`), local suffixes (`.local`, `.lan`,
/// `.home.arpa`, ...) and reverse-DNS names (`.arpa`). Such names must never be blocked.
pub fn is_local_name(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return true;
    }
    if !host.contains('.') {
        return true;
    }
    LOCAL_NAME_SUFFIXES.iter().any(|suffix| {
        host == *suffix
            || host
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// DNS filtering only applies to non-local (public) names.
pub fn should_filter_name(host: &str) -> bool {
    !is_local_name(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn classifies_lan_ipv4() {
        for lan in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "192.168.100.1",
            "169.254.10.20",
            "100.64.0.1",
            "100.127.255.254",
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "0.0.0.0",
        ] {
            let ip = IpAddr::from_str(lan).expect("valid ip");
            assert!(is_lan_ip(ip), "{lan} must be treated as LAN");
            assert!(!should_intercept_destination(ip));
        }
        for public in [
            "8.8.8.8",
            "1.1.1.1",
            "172.15.0.1",
            "172.32.0.1",
            "100.128.0.1",
            "93.184.216.34",
        ] {
            let ip = IpAddr::from_str(public).expect("valid ip");
            assert!(!is_lan_ip(ip), "{public} must be public");
            assert!(should_intercept_destination(ip));
        }
    }

    #[test]
    fn classifies_lan_ipv6() {
        for lan in [
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::fb",
            "::ffff:192.168.1.1",
            "::ffff:10.0.0.1",
        ] {
            let ip = IpAddr::from_str(lan).expect("valid ip");
            assert!(is_lan_ip(ip), "{lan} must be treated as LAN");
        }
        for public in [
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            let ip = IpAddr::from_str(public).expect("valid ip");
            assert!(!is_lan_ip(ip), "{public} must be public");
        }
    }

    #[test]
    fn detects_local_names() {
        for local in [
            "router",
            "DESKTOP-ABC123",
            "wpad",
            "printer.local",
            "my-pc.lan",
            "nas.home.arpa",
            "files.corp",
            "_http._tcp.local",
            "1.100.168.192.in-addr.arpa",
            "",
        ] {
            assert!(is_local_name(local), "{local:?} must be local");
            assert!(!should_filter_name(local));
        }
        for public in [
            "example.com",
            "notlocal.com",
            "local.example.com",
            "mc.yandex.ru",
            "router.local.example.org",
        ] {
            assert!(!is_local_name(public), "{public:?} must be public");
            assert!(should_filter_name(public));
        }
    }

    #[test]
    fn route_tables_cover_private_ranges() {
        for prefix in LAN_BYPASS_V4 {
            let addr = prefix.split('/').next().unwrap_or_default();
            let ip = IpAddr::from_str(addr).expect("valid v4 prefix");
            assert!(
                is_lan_ip(ip),
                "{prefix} should be inside LAN classification"
            );
        }
        assert!(LAN_BYPASS_V6.iter().any(|prefix| *prefix == "fe80::/10"));
    }
}

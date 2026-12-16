//! Trackbane network layer.
//!
//! Scope:
//! - [`bypass`]: LAN safety rules — what must never be intercepted or filtered;
//! - [`dns`]: LAN-safe DNS filtering proxy (UDP + TCP) with upstream fallback;
//! - [`upstreams`]: built-in resolver catalog, probing, UI-facing resolver selection;
//! - [`sni`] / [`sniff`]: TLS ClientHello SNI and HTTP Host sniffing without decryption;
//! - [`tun`]: TUN/SNI transparent proxy core (netstack-smoltcp, per-process attribution);
//! - [`tun_win`]: Windows Wintun adapter + LAN-safe split-default route management;
//! - [`windows`]: OS integration (system DNS discovery/assignment, TCP connection → PID/process).
//!
//! Nothing here changes system settings by itself: applying DNS is an explicit call
//! ([`windows::assign_system_dns`]) and TUN routes are applied explicitly
//! ([`tun_win::apply_routes`]) with automatic removal on drop.

pub mod bypass;
pub mod dns;
pub mod sni;
pub mod sniff;
pub mod tun;
pub mod tun_win;
pub mod upstreams;
pub mod windows;

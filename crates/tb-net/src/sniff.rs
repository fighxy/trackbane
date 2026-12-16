//! First-bytes protocol sniffing for TUN connections: TLS SNI and HTTP `Host`.
//!
//! For every intercepted TCP connection the first bytes sent by the client are inspected
//! without decrypting anything: a TLS `ClientHello` reveals the SNI hostname, a plain HTTP
//! request reveals the `Host` header. The bytes consumed during sniffing are returned and
//! must be forwarded to the upstream unchanged.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::sni::extract_sni;

/// Default maximum number of bytes read from a client before it must reveal its hostname.
pub const DEFAULT_SNIFF_LIMIT: usize = 16 * 1024 + 5;
const HTTP_HEADER_LIMIT: usize = 8 * 1024;
const TLS_MAX_RECORD_LEN: usize = 16 * 1024;
const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffKind {
    TlsSni,
    HttpHost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrefixVerdict {
    Found { host: String, kind: SniffKind },
    NeedMore,
    Unknown,
}

/// Inspect the accumulated client prefix: either a hostname is found, more bytes are needed,
/// or the protocol is not TLS/HTTP (the connection should be relayed unfiltered).
pub fn sniff_prefix(buf: &[u8]) -> PrefixVerdict {
    let Some(&first) = buf.first() else {
        return PrefixVerdict::NeedMore;
    };
    if first == 0x16 {
        return sniff_tls(buf);
    }
    // Could the buffer still be a prefix of an HTTP method? (e.g. "GE" -> "GET ")
    if buf.len() < 16 && HTTP_METHODS.iter().any(|method| method.starts_with(buf)) {
        return PrefixVerdict::NeedMore;
    }
    if HTTP_METHODS.iter().any(|method| buf.starts_with(method)) {
        return sniff_http(buf);
    }
    PrefixVerdict::Unknown
}

fn sniff_tls(buf: &[u8]) -> PrefixVerdict {
    if buf.len() < 5 {
        return PrefixVerdict::NeedMore;
    }
    if buf[1] != 0x03 {
        return PrefixVerdict::Unknown;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len == 0 || record_len > TLS_MAX_RECORD_LEN {
        return PrefixVerdict::Unknown;
    }
    let total = 5 + record_len;
    if buf.len() < total {
        return PrefixVerdict::NeedMore;
    }
    match extract_sni(&buf[..total]) {
        Some(host) => PrefixVerdict::Found {
            host,
            kind: SniffKind::TlsSni,
        },
        None => PrefixVerdict::Unknown,
    }
}

fn sniff_http(buf: &[u8]) -> PrefixVerdict {
    if let Some(pos) = find_header_end(buf) {
        return verdict_from_http_head(&buf[..pos]);
    }
    if buf.len() >= HTTP_HEADER_LIMIT {
        return verdict_from_http_head(&buf[..HTTP_HEADER_LIMIT]);
    }
    PrefixVerdict::NeedMore
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn verdict_from_http_head(head: &[u8]) -> PrefixVerdict {
    match extract_http_host(head) {
        Some(host) => PrefixVerdict::Found {
            host,
            kind: SniffKind::HttpHost,
        },
        None => PrefixVerdict::Unknown,
    }
}

/// Extract the `Host` header value (without port) from the start of an HTTP request.
pub fn extract_http_host(head: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    if !request_line.contains(" HTTP/") {
        return None;
    }
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("host") {
            return normalize_http_host(value.trim());
        }
    }
    None
}

fn normalize_http_host(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let host_port = value
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(value);
    if host_port.starts_with('[') {
        return None; // IPv6 literal: nothing to filter
    }
    let host = host_port.split(':').next().unwrap_or(host_port);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(host)
}

/// Read from `stream` until the hostname can be determined, the limit is reached, the peer
/// closes, an error occurs or `timeout` expires. Returns the sniffed hostname (if any) and all
/// bytes consumed from the stream; those bytes must be forwarded to the upstream unchanged.
pub async fn sniff_stream<S>(
    stream: &mut S,
    limit: usize,
    timeout: Duration,
) -> (Option<(String, SniffKind)>, Vec<u8>)
where
    S: AsyncRead + Unpin,
{
    let limit = limit.max(16);
    let mut prefix: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if prefix.len() >= limit {
            break;
        }
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                // Keep every byte read: they are forwarded to the upstream after the decision.
                prefix.extend_from_slice(&chunk[..read]);
                match sniff_prefix(&prefix) {
                    PrefixVerdict::Found { host, kind } => return (Some((host, kind)), prefix),
                    PrefixVerdict::Unknown => break,
                    PrefixVerdict::NeedMore => {}
                }
            }
            Ok(Err(_)) => break,
            Err(_) => break,
        }
    }
    (None, prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls_client_hello(host: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression

        let mut sni = Vec::new();
        sni.extend_from_slice(&((host.len() as u16) + 3).to_be_bytes());
        sni.push(0x00);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host.as_bytes());

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![0x01];
        handshake.push(((body.len() >> 16) & 0xff) as u8);
        handshake.push(((body.len() >> 8) & 0xff) as u8);
        handshake.push((body.len() & 0xff) as u8);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn detects_tls_and_http_prefixes() {
        let hello = tls_client_hello("Tracker.Example");
        assert_eq!(
            sniff_prefix(&hello),
            PrefixVerdict::Found {
                host: "tracker.example".to_owned(),
                kind: SniffKind::TlsSni
            }
        );
        assert_eq!(sniff_prefix(&hello[..3]), PrefixVerdict::NeedMore);
        assert_eq!(
            sniff_prefix(&hello[..hello.len() - 1]),
            PrefixVerdict::NeedMore
        );

        let http =
            b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(
            sniff_prefix(http),
            PrefixVerdict::Found {
                host: "example.com".to_owned(),
                kind: SniffKind::HttpHost
            }
        );
        assert_eq!(sniff_prefix(b"GE"), PrefixVerdict::NeedMore);
        assert_eq!(sniff_prefix(b"GET / HTTP/1.1\r\n"), PrefixVerdict::NeedMore);
        assert_eq!(
            sniff_prefix(b"SSH-2.0-OpenSSH_9.0\r\n"),
            PrefixVerdict::Unknown
        );
        assert_eq!(
            sniff_prefix(&[0x16, 0x03, 0x01, 0x00, 0x05, 0, 0, 0, 0, 0]),
            PrefixVerdict::Unknown
        );
    }

    #[test]
    fn extracts_host_header() {
        let head = b"POST /x HTTP/1.1\r\nAccept: */*\r\nhost:  sub.example.org \r\n\r\n";
        assert_eq!(extract_http_host(head).as_deref(), Some("sub.example.org"));
        assert_eq!(
            extract_http_host(b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n"),
            None
        );
        assert_eq!(extract_http_host(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn sniff_stream_returns_prefix_and_host() {
        let hello = tls_client_hello("mc.yandex.ru");
        let payload = hello.clone();
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = client.write_all(&payload).await;
            // keep the client side open
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let (found, prefix) =
            sniff_stream(&mut server, DEFAULT_SNIFF_LIMIT, Duration::from_secs(1)).await;
        assert_eq!(found, Some(("mc.yandex.ru".to_owned(), SniffKind::TlsSni)));
        assert_eq!(prefix, hello);
        let _ = writer.await;
    }

    #[tokio::test]
    async fn sniff_stream_relays_unknown_protocol_prefix() {
        let data = b"SSH-2.0-OpenSSH_9.0\r\n";
        let (mut client, mut server) = tokio::io::duplex(64);
        let payload = data.to_vec();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = client.write_all(&payload).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let (found, prefix) =
            sniff_stream(&mut server, DEFAULT_SNIFF_LIMIT, Duration::from_secs(1)).await;
        assert_eq!(found, None);
        assert_eq!(prefix, data);
    }
}

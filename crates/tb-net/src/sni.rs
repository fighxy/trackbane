//! Minimal TLS ClientHello parser: extracts the SNI hostname without decrypting traffic.
//!
//! Used by the upcoming TUN/SNI mode to attribute connections to hostnames. The parser is
//! defensive: malformed or truncated input yields `None` and never panics.

/// Extract the SNI hostname from a TLS record or from raw handshake bytes.
///
/// Accepts either:
/// - one TLS record starting with `0x16` (Handshake) whose first message is a ClientHello, or
/// - the ClientHello handshake bytes directly (starting with `0x01`).
pub fn extract_sni(bytes: &[u8]) -> Option<String> {
    if let Some(handshake) = strip_handshake_record(bytes) {
        return parse_client_hello(handshake).and_then(|name| validate_sni(&name));
    }
    parse_client_hello(bytes).and_then(|name| validate_sni(&name))
}

/// If `bytes` is a single TLS handshake record containing a ClientHello, return its payload.
fn strip_handshake_record(bytes: &[u8]) -> Option<&[u8]> {
    const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
    const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
    if bytes.len() < 5 || bytes[0] != CONTENT_TYPE_HANDSHAKE {
        return None;
    }
    let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let payload = bytes.get(5..5usize.checked_add(record_len)?)?;
    if payload.first().copied() == Some(HANDSHAKE_CLIENT_HELLO) {
        Some(payload)
    } else {
        None
    }
}

fn parse_client_hello(data: &[u8]) -> Option<String> {
    // Handshake header: type(1) == ClientHello, length(3).
    let header = data.get(0..4)?;
    if header[0] != 0x01 {
        return None;
    }
    let body_len =
        ((header[1] as usize) << 16) | ((header[2] as usize) << 8) | (header[3] as usize);
    let body = data.get(4..4usize.checked_add(body_len)?)?;

    let mut pos = 0usize;
    // legacy_version(2) + random(32)
    pos = pos.checked_add(34)?;
    // session_id
    let session_id_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;
    // cipher_suites
    let cipher_len = read_u16(body, pos)? as usize;
    pos = pos.checked_add(2)?.checked_add(cipher_len)?;
    // compression_methods
    let compression_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(compression_len)?;

    if pos >= body.len() {
        return None; // no extensions
    }
    let extensions_len = read_u16(body, pos)? as usize;
    pos = pos.checked_add(2)?;
    let extensions_end = pos.checked_add(extensions_len)?.min(body.len());

    while pos.checked_add(4)? <= extensions_end {
        let extension_type = read_u16(body, pos)?;
        let extension_len = read_u16(body, pos.checked_add(2)?)? as usize;
        let data_start = pos.checked_add(4)?;
        let data_end = data_start.checked_add(extension_len)?;
        let extension = body.get(data_start..data_end)?;
        pos = data_end;
        if extension_type == 0x0000 {
            return parse_server_name_extension(extension);
        }
    }
    None
}

fn parse_server_name_extension(extension: &[u8]) -> Option<String> {
    let list_len = read_u16(extension, 0)? as usize;
    let list_end = 2usize.checked_add(list_len)?.min(extension.len());
    let list = extension.get(2..list_end)?;
    let mut pos = 0usize;
    while pos.checked_add(3)? <= list.len() {
        let name_type = list[pos];
        let name_len = read_u16(list, pos + 1)? as usize;
        let name_start = pos.checked_add(3)?;
        let name_bytes = list.get(name_start..name_start.checked_add(name_len)?)?;
        if name_type == 0x00 {
            return std::str::from_utf8(name_bytes).ok().map(str::to_owned);
        }
        pos = name_start.checked_add(name_len)?;
    }
    None
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn validate_sni(name: &str) -> Option<String> {
    let host = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.contains("..") {
        return None;
    }
    let valid = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    if valid { Some(host) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(host: Option<&str>) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression methods

        let mut extensions = Vec::new();
        if let Some(host) = host {
            let mut sni = Vec::new();
            let name_len = host.len() as u16;
            sni.extend_from_slice(&(name_len + 3).to_be_bytes()); // list length
            sni.push(0x00); // host_name
            sni.extend_from_slice(&name_len.to_be_bytes());
            sni.extend_from_slice(host.as_bytes());

            extensions.extend_from_slice(&0x0000u16.to_be_bytes());
            extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&sni);
        }
        // An unrelated extension (supported_versions, empty payload) to exercise skipping.
        extensions.extend_from_slice(&0x002bu16.to_be_bytes());
        extensions.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01);
        let len = body.len();
        handshake.push(((len >> 16) & 0xff) as u8);
        handshake.push(((len >> 8) & 0xff) as u8);
        handshake.push((len & 0xff) as u8);
        handshake.extend_from_slice(&body);
        handshake
    }

    fn tls_record(payload: &[u8]) -> Vec<u8> {
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    #[test]
    fn extracts_sni_from_handshake_and_record() {
        let handshake = client_hello(Some("Example.COM"));
        assert_eq!(extract_sni(&handshake).as_deref(), Some("example.com"));
        let record = tls_record(&handshake);
        assert_eq!(extract_sni(&record).as_deref(), Some("example.com"));
    }

    #[test]
    fn returns_none_without_sni() {
        let handshake = client_hello(None);
        assert_eq!(extract_sni(&handshake), None);
    }

    #[test]
    fn tolerates_truncated_and_garbage_input() {
        let record = tls_record(&client_hello(Some("tracker.example")));
        for cut in 0..record.len() {
            let _ = extract_sni(&record[..cut]);
        }
        assert_eq!(extract_sni(&[]), None);
        assert_eq!(extract_sni(&[0x16, 0x03, 0x01, 0xff, 0xff]), None);
        assert_eq!(extract_sni(&[0x47, 0x45, 0x54, 0x20]), None); // "GET "
    }

    #[test]
    fn strips_trailing_dot() {
        let handshake = client_hello(Some("Printer.Lan."));
        assert_eq!(extract_sni(&handshake).as_deref(), Some("printer.lan"));
    }
}

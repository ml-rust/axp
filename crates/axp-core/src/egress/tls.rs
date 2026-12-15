//! Streaming, directly fuzzable TLS ClientHello SNI inspector (RFC 0005 §3).

use super::addr::{NormalizedHost, normalize_request_host};

/// Maximum permitted byte length of a buffered TLS ClientHello across records.
pub const MAX_TLS_CLIENT_HELLO_BYTES: usize = 16 * 1024;

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const SNI_NAME_TYPE_HOST_NAME: u8 = 0x00;

/// Result of inspecting buffered client bytes for a TLS ClientHello SNI extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloOutcome {
    /// Buffered bytes are a valid prefix of a ClientHello; read more bytes.
    NeedMore,
    /// ClientHello is complete and either omits `server_name` (`0x0000`) or
    /// carries Encrypted ClientHello (`0xfe0d`).
    NoSni,
    /// ClientHello is complete and carries a `server_name` hostname
    /// (lowercased, with any single trailing `.` stripped).
    Sni(String),
    /// Malformed TLS record/ClientHello or exceeds [`MAX_TLS_CLIENT_HELLO_BYTES`].
    Invalid,
}

/// Inspect buffered bytes from a `CONNECT` or SOCKS5 tunnel whose first byte was `0x16`.
///
/// Reassembles a `ClientHello` handshake message fragmented across multiple
/// TCP reads and multiple TLS handshake records (`0x16`), up to
/// [`MAX_TLS_CLIENT_HELLO_BYTES`].
pub fn inspect_tls_client_hello(buf: &[u8]) -> ClientHelloOutcome {
    if buf.len() > MAX_TLS_CLIENT_HELLO_BYTES {
        return ClientHelloOutcome::Invalid;
    }
    if buf.is_empty() {
        return ClientHelloOutcome::NeedMore;
    }

    let mut handshake = Vec::new();
    let mut offset = 0usize;
    let mut expected_hs_len: Option<usize> = None;

    while offset < buf.len() {
        if let Some(hs_len) = expected_hs_len
            && handshake.len() >= 4 + hs_len
        {
            break;
        }

        let rem = &buf[offset..];
        if rem[0] != TLS_CONTENT_TYPE_HANDSHAKE {
            return ClientHelloOutcome::Invalid;
        }
        if rem.len() >= 2 && rem[1] != 0x03 {
            return ClientHelloOutcome::Invalid;
        }
        if rem.len() >= 3 && rem[2] > 0x04 {
            return ClientHelloOutcome::Invalid;
        }
        if rem.len() < 5 {
            return ClientHelloOutcome::NeedMore;
        }

        let rec_len = u16::from_be_bytes([rem[3], rem[4]]) as usize;
        if rec_len == 0 || offset + 5 + rec_len > MAX_TLS_CLIENT_HELLO_BYTES {
            return ClientHelloOutcome::Invalid;
        }
        if rem.len() < 5 + rec_len {
            // Check early handshake header bytes if we can assemble >= 1 byte.
            let available_frag = &rem[5..];
            if handshake.is_empty()
                && !available_frag.is_empty()
                && available_frag[0] != TLS_HANDSHAKE_CLIENT_HELLO
            {
                return ClientHelloOutcome::Invalid;
            }
            return ClientHelloOutcome::NeedMore;
        }

        handshake.extend_from_slice(&rem[5..5 + rec_len]);
        offset += 5 + rec_len;

        if handshake[0] != TLS_HANDSHAKE_CLIENT_HELLO {
            return ClientHelloOutcome::Invalid;
        }
        if expected_hs_len.is_none() && handshake.len() >= 4 {
            let hs_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | (handshake[3] as usize);
            if 4 + hs_len > MAX_TLS_CLIENT_HELLO_BYTES {
                return ClientHelloOutcome::Invalid;
            }
            expected_hs_len = Some(hs_len);
        }
    }

    let Some(hs_len) = expected_hs_len else {
        return ClientHelloOutcome::NeedMore;
    };
    if handshake.len() < 4 + hs_len {
        return ClientHelloOutcome::NeedMore;
    }

    parse_client_hello_body(&handshake[4..4 + hs_len])
}

fn parse_client_hello_body(body: &[u8]) -> ClientHelloOutcome {
    let mut p = 0usize;

    // legacy_version (2 bytes) + random (32 bytes)
    if body.len() < 34 {
        return ClientHelloOutcome::Invalid;
    }
    if body[0] != 0x03 || body[1] > 0x04 {
        return ClientHelloOutcome::Invalid;
    }
    p += 34;

    // legacy_session_id<0..32>
    if p >= body.len() {
        return ClientHelloOutcome::Invalid;
    }
    let session_id_len = body[p] as usize;
    p += 1;
    if session_id_len > 32 || p + session_id_len > body.len() {
        return ClientHelloOutcome::Invalid;
    }
    p += session_id_len;

    // cipher_suites<2..2^16-2>
    if p + 2 > body.len() {
        return ClientHelloOutcome::Invalid;
    }
    let cipher_suites_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if cipher_suites_len < 2
        || !cipher_suites_len.is_multiple_of(2)
        || p + cipher_suites_len > body.len()
    {
        return ClientHelloOutcome::Invalid;
    }
    p += cipher_suites_len;

    // legacy_compression_methods<1..2^8-1>
    if p >= body.len() {
        return ClientHelloOutcome::Invalid;
    }
    let comp_len = body[p] as usize;
    p += 1;
    if comp_len < 1 || p + comp_len > body.len() {
        return ClientHelloOutcome::Invalid;
    }
    p += comp_len;

    // No extensions at all -> valid ClientHello without SNI.
    if p == body.len() {
        return ClientHelloOutcome::NoSni;
    }

    // extensions<0..2^16-1>
    if p + 2 > body.len() {
        return ClientHelloOutcome::Invalid;
    }
    let ext_total_len = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if p + ext_total_len != body.len() {
        return ClientHelloOutcome::Invalid;
    }

    let mut ext = &body[p..];
    let mut has_ech = false;
    let mut seen_sni_ext = false;
    let mut sni: Option<String> = None;

    while !ext.is_empty() {
        if ext.len() < 4 {
            return ClientHelloOutcome::Invalid;
        }
        let ext_type = u16::from_be_bytes([ext[0], ext[1]]);
        let ext_len = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        ext = &ext[4..];
        if ext.len() < ext_len {
            return ClientHelloOutcome::Invalid;
        }
        let ext_data = &ext[..ext_len];
        ext = &ext[ext_len..];

        match ext_type {
            TLS_EXT_ENCRYPTED_CLIENT_HELLO => {
                has_ech = true;
            }
            TLS_EXT_SERVER_NAME => {
                if seen_sni_ext {
                    return ClientHelloOutcome::Invalid;
                }
                seen_sni_ext = true;
                match parse_server_name_ext(ext_data) {
                    Ok(name) => sni = Some(name),
                    Err(()) => return ClientHelloOutcome::Invalid,
                }
            }
            _ => {}
        }
    }

    if has_ech {
        ClientHelloOutcome::NoSni
    } else if let Some(name) = sni {
        ClientHelloOutcome::Sni(name)
    } else {
        ClientHelloOutcome::NoSni
    }
}

fn parse_server_name_ext(data: &[u8]) -> Result<String, ()> {
    if data.len() < 2 {
        return Err(());
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if list_len == 0 || 2 + list_len != data.len() {
        return Err(());
    }

    let mut list = &data[2..];
    let mut host_name: Option<String> = None;

    while !list.is_empty() {
        if list.len() < 3 {
            return Err(());
        }
        let name_type = list[0];
        let name_len = u16::from_be_bytes([list[1], list[2]]) as usize;
        list = &list[3..];
        if list.len() < name_len {
            return Err(());
        }
        let name_bytes = &list[..name_len];
        list = &list[name_len..];

        if name_type == SNI_NAME_TYPE_HOST_NAME {
            if host_name.is_some() || name_len == 0 {
                return Err(());
            }
            let raw = std::str::from_utf8(name_bytes).map_err(|_| ())?;
            match normalize_request_host(raw) {
                Ok(NormalizedHost::Dns(dns)) => host_name = Some(dns),
                _ => return Err(()),
            }
        }
    }

    host_name.ok_or(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello_body(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(0x00); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // compression methods len
        body.push(0x00); // null compression
        if !extensions.is_empty() {
            body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            body.extend_from_slice(extensions);
        }
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn sni_extension(host: &[u8]) -> Vec<u8> {
        let entry_len = 1 + 2 + host.len();
        let ext_len = 2 + entry_len;
        let mut out = Vec::new();
        out.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
        out.extend_from_slice(&(ext_len as u16).to_be_bytes());
        out.extend_from_slice(&(entry_len as u16).to_be_bytes());
        out.push(SNI_NAME_TYPE_HOST_NAME);
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(host);
        out
    }

    fn ech_extension() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&TLS_EXT_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        out
    }

    fn wrap_record(payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + payload.len());
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    #[test]
    fn single_and_multi_record_sni_reassembly() {
        let ext = sni_extension(b"API.GitHub.COM.");
        let hs = build_client_hello_body(&ext);

        // Single record, partial -> NeedMore, complete -> Sni
        let single = wrap_record(&hs);
        assert_eq!(
            inspect_tls_client_hello(&single[..10]),
            ClientHelloOutcome::NeedMore
        );
        assert_eq!(
            inspect_tls_client_hello(&single),
            ClientHelloOutcome::Sni("api.github.com".into())
        );

        // Split across 2 TLS records
        let split = hs.len() / 2;
        let mut two_records = wrap_record(&hs[..split]);
        assert_eq!(
            inspect_tls_client_hello(&two_records),
            ClientHelloOutcome::NeedMore
        );
        two_records.extend_from_slice(&wrap_record(&hs[split..]));
        assert_eq!(
            inspect_tls_client_hello(&two_records),
            ClientHelloOutcome::Sni("api.github.com".into())
        );
    }

    #[test]
    fn passes_on_absent_sni_or_ech() {
        let no_ext = wrap_record(&build_client_hello_body(&[]));
        assert_eq!(inspect_tls_client_hello(&no_ext), ClientHelloOutcome::NoSni);

        // ECH present alongside an outer public_name SNI -> NoSni (pass)
        let mut exts = sni_extension(b"public-ech.example.com");
        exts.extend_from_slice(&ech_extension());
        let ech = wrap_record(&build_client_hello_body(&exts));
        assert_eq!(inspect_tls_client_hello(&ech), ClientHelloOutcome::NoSni);
    }

    #[test]
    fn rejects_malformed_and_oversized_client_hello() {
        // Non-handshake record
        assert_eq!(
            inspect_tls_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]),
            ClientHelloOutcome::Invalid
        );
        // Non-ClientHello handshake message (ServerHello 0x02)
        assert_eq!(
            inspect_tls_client_hello(&wrap_record(&[0x02, 0x00, 0x00, 0x04, 0, 0, 0, 0])),
            ClientHelloOutcome::Invalid
        );
        // Trailing bytes inside ClientHello extensions
        let mut bad_ext = sni_extension(b"example.com");
        bad_ext.push(0xff);
        assert_eq!(
            inspect_tls_client_hello(&wrap_record(&build_client_hello_body(&bad_ext))),
            ClientHelloOutcome::Invalid
        );
        // Exceeds 16 KiB
        let big = vec![0x16; MAX_TLS_CLIENT_HELLO_BYTES + 1];
        assert_eq!(inspect_tls_client_hello(&big), ClientHelloOutcome::Invalid);
    }
}

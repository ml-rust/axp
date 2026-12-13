//! Strict HTTP forward-proxy and CONNECT head parser (RFC 0005 §3).

use std::fmt;
use std::net::IpAddr;

use base64::{Engine as _, engine::general_purpose};

use super::addr::canonical_ip;

/// Maximum permitted byte length of an HTTP request head, including the `\r\n\r\n` terminator.
pub const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;

/// Parsed HTTP proxy request kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpMethod {
    /// `CONNECT host:port` tunnel request.
    Connect,
    /// Absolute-form forward-proxy request (inner `String` is the HTTP method, e.g. `"GET"`).
    Forward(String),
}

/// Parsed HTTP request head returned by [`parse_http_head`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpRequest {
    /// Request mode (`Connect` or `Forward(method)`).
    pub method: HttpMethod,
    /// Unnormalized destination host string extracted from the target.
    pub raw_host: String,
    /// Destination TCP port (`1..=65535`; defaults to `80` for `http://` forward requests).
    pub port: u16,
    /// Raw value of the `Proxy-Authorization` header, if present.
    pub auth_header: Option<String>,
    /// Rewritten origin-form head (`Connection: close\r\n\r\n`) for forward requests.
    pub forward_head: Option<Vec<u8>>,
}

/// Error returned by [`parse_http_head`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpParseError {
    /// Buffer does not yet contain a complete `\r\n\r\n`-terminated head.
    Incomplete,
    /// Request head exceeds [`MAX_HTTP_HEAD_BYTES`].
    HeadTooLarge,
    /// Bare `\r` or `\n` encountered without `\r\n` pairing.
    InvalidLineEnding,
    /// Obsolete line folding (` ` or `\t` at the start of a header line).
    ObsoleteLineFolding,
    /// Malformed HTTP request line.
    InvalidRequestLine,
    /// HTTP version is neither `HTTP/1.0` nor `HTTP/1.1`.
    UnsupportedVersion,
    /// Malformed header syntax, invalid header name token, or control characters.
    InvalidHeader,
    /// Duplicate singleton header (`Host`, `Content-Length`, or `Proxy-Authorization`).
    DuplicateHeader(&'static str),
    /// Non-numeric, empty, or multi-value `Content-Length`.
    InvalidContentLength,
    /// Both `Transfer-Encoding` and `Content-Length` were present.
    ConflictingBodyFraming,
    /// `Transfer-Encoding` was empty or its final coding was not `chunked`.
    InvalidTransferEncoding,
    /// `CONNECT` request included a request body (`Content-Length > 0` or `Transfer-Encoding`).
    ConnectWithBody,
    /// Malformed request target or port.
    InvalidTarget,
    /// Target authority contained disallowed userinfo (`@`) or invalid host syntax.
    InvalidHost,
    /// `Host` header did not match the forward URI authority.
    HostMismatch,
}

impl fmt::Display for HttpParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("incomplete HTTP request head"),
            Self::HeadTooLarge => f.write_str("HTTP request head exceeds 16 KiB limit"),
            Self::InvalidLineEnding => f.write_str("bare CR or LF in HTTP request head"),
            Self::ObsoleteLineFolding => f.write_str("obsolete line folding is not allowed"),
            Self::InvalidRequestLine => f.write_str("invalid HTTP request line"),
            Self::UnsupportedVersion => f.write_str("HTTP version must be HTTP/1.0 or HTTP/1.1"),
            Self::InvalidHeader => f.write_str("invalid HTTP header"),
            Self::DuplicateHeader(name) => write!(f, "duplicate {name} header"),
            Self::InvalidContentLength => f.write_str("invalid Content-Length header"),
            Self::ConflictingBodyFraming => {
                f.write_str("Transfer-Encoding and Content-Length cannot both be present")
            }
            Self::InvalidTransferEncoding => {
                f.write_str("Transfer-Encoding final coding must be chunked")
            }
            Self::ConnectWithBody => f.write_str("CONNECT requests must not carry a body"),
            Self::InvalidTarget => f.write_str("invalid HTTP proxy request target"),
            Self::InvalidHost => f.write_str("invalid host or disallowed userinfo"),
            Self::HostMismatch => f.write_str("Host header does not match URI authority"),
        }
    }
}

impl std::error::Error for HttpParseError {}

/// Parse and strictly validate an HTTP proxy request head per RFC 0005 §3.
///
/// Enforces the 16 KiB head cap, strict `\r\n` framing, token header names,
/// no obsolete line folding, duplicate/body-framing checks, `CONNECT` body
/// rejection, forward-proxy absolute `http://` URI parsing, `Host` header
/// consistency, and hop-by-hop header stripping.
pub fn parse_http_head(buf: &[u8]) -> Result<ParsedHttpRequest, HttpParseError> {
    let search_slice = &buf[..buf.len().min(MAX_HTTP_HEAD_BYTES)];
    let Some(term_pos) = find_crlf_crlf(search_slice) else {
        if has_bare_line_ending(search_slice) {
            return Err(HttpParseError::InvalidLineEnding);
        }
        if buf.len() >= MAX_HTTP_HEAD_BYTES {
            return Err(HttpParseError::HeadTooLarge);
        }
        return Err(HttpParseError::Incomplete);
    };

    let head = &search_slice[..term_pos];
    if head.is_empty() {
        return Err(HttpParseError::InvalidRequestLine);
    }

    let mut lines = split_crlf_lines(head)?;
    let request_line_bytes = lines.next().ok_or(HttpParseError::InvalidRequestLine)?;
    let request_line =
        std::str::from_utf8(request_line_bytes).map_err(|_| HttpParseError::InvalidRequestLine)?;
    if request_line.is_empty() {
        return Err(HttpParseError::InvalidRequestLine);
    }

    let (method, target, version) = parse_request_line(request_line)?;

    let mut host_header: Option<&str> = None;
    let mut content_length: Option<u64> = None;
    let mut has_transfer_encoding = false;
    let mut last_te_coding: Option<String> = None;
    let mut auth_header: Option<String> = None;
    let mut connection_tokens: Option<Vec<&str>> = None;
    let mut raw_headers: Vec<(&str, &str)> = Vec::new();

    for line_bytes in lines {
        if line_bytes.is_empty() {
            return Err(HttpParseError::InvalidHeader);
        }
        if matches!(line_bytes[0], b' ' | b'\t') {
            return Err(HttpParseError::ObsoleteLineFolding);
        }

        let colon_pos = line_bytes
            .iter()
            .position(|&b| b == b':')
            .ok_or(HttpParseError::InvalidHeader)?;
        let name_bytes = &line_bytes[..colon_pos];
        let val_bytes = &line_bytes[colon_pos + 1..];

        if name_bytes.is_empty() || !name_bytes.iter().copied().all(is_tchar) {
            return Err(HttpParseError::InvalidHeader);
        }
        if !is_valid_header_value(val_bytes) {
            return Err(HttpParseError::InvalidHeader);
        }

        let name = std::str::from_utf8(name_bytes).map_err(|_| HttpParseError::InvalidHeader)?;
        let val = trim_ows_bytes(val_bytes);
        // Header values may only contain ASCII or obs-text; if non-UTF-8 obs-text
        // appears on non-special headers we only accept UTF-8/ASCII here for
        // safe string handling (or check UTF-8 on special headers).
        let val_str = std::str::from_utf8(val).map_err(|_| HttpParseError::InvalidHeader)?;

        if name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err(HttpParseError::DuplicateHeader("Host"));
            }
            host_header = Some(val_str);
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpParseError::DuplicateHeader("Content-Length"));
            }
            if val_str.is_empty() || !val_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpParseError::InvalidContentLength);
            }
            let parsed = val_str
                .parse::<u64>()
                .map_err(|_| HttpParseError::InvalidContentLength)?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("proxy-authorization") {
            if auth_header.is_some() {
                return Err(HttpParseError::DuplicateHeader("Proxy-Authorization"));
            }
            auth_header = Some(val_str.to_owned());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            for part in val_str.split(',') {
                let coding = trim_ows_str(part);
                if coding.is_empty() || !coding.bytes().all(is_tchar) {
                    return Err(HttpParseError::InvalidTransferEncoding);
                }
                last_te_coding = Some(coding.to_ascii_lowercase());
            }
        } else if name.eq_ignore_ascii_case("connection") {
            for part in val_str.split(',') {
                let token = trim_ows_str(part);
                if !token.is_empty()
                    && !token.eq_ignore_ascii_case("close")
                    && !token.eq_ignore_ascii_case("keep-alive")
                {
                    connection_tokens.get_or_insert_with(Vec::new).push(token);
                }
            }
        }

        raw_headers.push((name, val_str));
    }

    if has_transfer_encoding {
        if content_length.is_some() {
            return Err(HttpParseError::ConflictingBodyFraming);
        }
        if last_te_coding.as_deref() != Some("chunked") {
            return Err(HttpParseError::InvalidTransferEncoding);
        }
    }

    if method == "CONNECT" {
        if has_transfer_encoding || content_length.is_some_and(|len| len > 0) {
            return Err(HttpParseError::ConnectWithBody);
        }
        let (raw_host, port) = parse_connect_authority(target)?;
        return Ok(ParsedHttpRequest {
            method: HttpMethod::Connect,
            raw_host,
            port,
            auth_header,
            forward_head: None,
        });
    }

    let (raw_host, port, origin_form) = parse_forward_uri(target)?;
    if let Some(host_val) = host_header {
        verify_host_header(host_val, &raw_host, port)?;
    }

    let mut rewritten = Vec::with_capacity(head.len() + 32);
    rewritten.extend_from_slice(method.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(origin_form.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(version.as_bytes());
    rewritten.extend_from_slice(b"\r\n");

    for (name, val) in raw_headers {
        if is_hop_by_hop_header(name)
            || connection_tokens
                .as_ref()
                .is_some_and(|tokens| tokens.iter().any(|t| t.eq_ignore_ascii_case(name)))
        {
            continue;
        }
        rewritten.extend_from_slice(name.as_bytes());
        rewritten.extend_from_slice(b": ");
        rewritten.extend_from_slice(val.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");

    Ok(ParsedHttpRequest {
        method: HttpMethod::Forward(method.to_owned()),
        raw_host,
        port,
        auth_header,
        forward_head: Some(rewritten),
    })
}

/// Extract the password from a `Proxy-Authorization: Basic ...` header when
/// the username matches `"axp"` in constant time.
pub fn extract_basic_auth_password(header: &str) -> Option<String> {
    let trimmed = trim_ows_str(header);
    if trimmed.len() < 6 {
        return None;
    }
    let (scheme, rest) = trimmed.split_at(5);
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    let b64 = trim_ows_str(rest);
    if b64.is_empty() {
        return None;
    }
    let decoded = general_purpose::STANDARD.decode(b64).ok()?;
    let decoded_str = String::from_utf8(decoded).ok()?;
    let (user, pass) = decoded_str.split_once(':')?;
    if !constant_time_eq(user.as_bytes(), b"axp") {
        return None;
    }
    Some(pass.to_owned())
}

/// Constant-time verification of a `Proxy-Authorization: Basic ...` header value
/// against expected username `"axp"` and `expected_password`.
pub fn verify_basic_auth(header: &str, expected_password: &str) -> bool {
    let trimmed = trim_ows_str(header);
    if trimmed.len() < 6 {
        return false;
    }
    let (scheme, rest) = trimmed.split_at(5);
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    if !rest.starts_with(' ') && !rest.starts_with('\t') {
        return false;
    }
    let b64 = trim_ows_str(rest);
    if b64.is_empty() {
        return false;
    }
    let Ok(decoded) = general_purpose::STANDARD.decode(b64) else {
        return false;
    };

    let mut expected = Vec::with_capacity(4 + expected_password.len());
    expected.extend_from_slice(b"axp:");
    expected.extend_from_slice(expected_password.as_bytes());

    constant_time_eq(&decoded, &expected)
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) fn has_bare_line_ending(buf: &[u8]) -> bool {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\0' {
            return true;
        }
        if b == b'\n' && (i == 0 || buf[i - 1] != b'\r') {
            return true;
        }
        if b == b'\r' && i + 1 < buf.len() && buf[i + 1] != b'\n' {
            return true;
        }
    }
    false
}

fn split_crlf_lines(head: &[u8]) -> Result<impl Iterator<Item = &[u8]>, HttpParseError> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < head.len() {
        match head[i] {
            b'\0' => return Err(HttpParseError::InvalidHeader),
            b'\n' => return Err(HttpParseError::InvalidLineEnding),
            b'\r' => {
                if i + 1 >= head.len() || head[i + 1] != b'\n' {
                    return Err(HttpParseError::InvalidLineEnding);
                }
                lines.push(&head[start..i]);
                i += 2;
                start = i;
            }
            _ => i += 1,
        }
    }
    lines.push(&head[start..]);
    Ok(lines.into_iter())
}

fn parse_request_line(line: &str) -> Result<(&str, &str, &str), HttpParseError> {
    let mut parts = line.split(' ');
    let method = parts.next().ok_or(HttpParseError::InvalidRequestLine)?;
    let target = parts.next().ok_or(HttpParseError::InvalidRequestLine)?;
    let version = parts.next().ok_or(HttpParseError::InvalidRequestLine)?;
    if parts.next().is_some() {
        return Err(HttpParseError::InvalidRequestLine);
    }
    if method.is_empty() || !method.bytes().all(is_tchar) {
        return Err(HttpParseError::InvalidRequestLine);
    }
    if target.is_empty()
        || target
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(HttpParseError::InvalidRequestLine);
    }
    if version != "HTTP/1.0" && version != "HTTP/1.1" {
        return Err(HttpParseError::UnsupportedVersion);
    }
    Ok((method, target, version))
}

fn parse_connect_authority(target: &str) -> Result<(String, u16), HttpParseError> {
    if target.contains('@') {
        return Err(HttpParseError::InvalidHost);
    }
    if target.contains('/')
        || target.contains('?')
        || target.contains('#')
        || target.contains("://")
    {
        return Err(HttpParseError::InvalidTarget);
    }
    let (host, port_opt) = split_authority_host_port(target)?;
    let port = port_opt.ok_or(HttpParseError::InvalidTarget)?;
    Ok((host.to_owned(), port))
}

fn parse_forward_uri(target: &str) -> Result<(String, u16, String), HttpParseError> {
    if target
        .as_bytes()
        .get(..7)
        .is_none_or(|prefix| !prefix.eq_ignore_ascii_case(b"http://"))
    {
        return Err(HttpParseError::InvalidTarget);
    }
    let rest = &target[7..];
    if rest.is_empty() {
        return Err(HttpParseError::InvalidTarget);
    }

    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let suffix = &rest[split_idx..];

    if authority.is_empty() {
        return Err(HttpParseError::InvalidTarget);
    }
    if authority.contains('@') {
        return Err(HttpParseError::InvalidHost);
    }
    if suffix.contains('#') {
        return Err(HttpParseError::InvalidTarget);
    }

    let (raw_host, port_opt) = split_authority_host_port(authority)?;
    let port = port_opt.unwrap_or(80);
    let origin_form = if suffix.is_empty() {
        "/".to_owned()
    } else if suffix.starts_with('/') {
        suffix.to_owned()
    } else {
        format!("/{suffix}")
    };

    Ok((raw_host.to_owned(), port, origin_form))
}

fn split_authority_host_port(authority: &str) -> Result<(&str, Option<u16>), HttpParseError> {
    if authority.starts_with('[') {
        let close = authority.find(']').ok_or(HttpParseError::InvalidTarget)?;
        let host = &authority[..=close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        let port_str = rest
            .strip_prefix(':')
            .ok_or(HttpParseError::InvalidTarget)?;
        let port = parse_port_str(port_str)?;
        return Ok((host, Some(port)));
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(HttpParseError::InvalidTarget);
    }
    if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return Err(HttpParseError::InvalidTarget);
        }
        let port = parse_port_str(port_str)?;
        Ok((host, Some(port)))
    } else {
        if authority.is_empty() {
            return Err(HttpParseError::InvalidTarget);
        }
        Ok((authority, None))
    }
}

fn parse_port_str(port_str: &str) -> Result<u16, HttpParseError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpParseError::InvalidTarget);
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| HttpParseError::InvalidTarget)?;
    if port == 0 {
        return Err(HttpParseError::InvalidTarget);
    }
    Ok(port)
}

fn verify_host_header(host_val: &str, uri_host: &str, uri_port: u16) -> Result<(), HttpParseError> {
    if host_val.is_empty()
        || host_val.contains('@')
        || host_val.contains('/')
        || host_val.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(HttpParseError::HostMismatch);
    }
    let (h_host, h_port_opt) =
        split_authority_host_port(host_val).map_err(|_| HttpParseError::HostMismatch)?;
    let h_port = h_port_opt.unwrap_or(80);
    if h_port != uri_port {
        return Err(HttpParseError::HostMismatch);
    }
    if !hosts_match(h_host, uri_host) {
        return Err(HttpParseError::HostMismatch);
    }
    Ok(())
}

fn hosts_match(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    let a_unbracketed = a
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(a);
    let b_unbracketed = b
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(b);
    if let (Ok(ip_a), Ok(ip_b)) = (
        a_unbracketed.parse::<IpAddr>(),
        b_unbracketed.parse::<IpAddr>(),
    ) {
        return canonical_ip(ip_a) == canonical_ip(ip_b);
    }
    false
}

fn is_hop_by_hop_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
}

fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn is_valid_header_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn trim_ows_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn trim_ows_str(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_connect() {
        let raw = b"CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\nProxy-Authorization: Basic YXhwOnNlY3JldA==\r\n\r\n";
        let req = parse_http_head(raw).unwrap();
        assert_eq!(req.method, HttpMethod::Connect);
        assert_eq!(req.raw_host, "api.github.com");
        assert_eq!(req.port, 443);
        assert_eq!(req.auth_header.as_deref(), Some("Basic YXhwOnNlY3JldA=="));
        assert!(req.forward_head.is_none());
    }

    #[test]
    fn parse_valid_forward_strips_hop_headers_and_rewrites_origin_form() {
        let raw = b"GET http://example.com/v1/items?a=1 HTTP/1.1\r\n\
Host: example.com\r\n\
Proxy-Authorization: Basic YXhwOnNlY3JldA==\r\n\
Proxy-Connection: keep-alive\r\n\
Connection: Keep-Alive, X-Secret-Hop\r\n\
X-Secret-Hop: drop-me\r\n\
Keep-Alive: timeout=5\r\n\
TE: trailers\r\n\
Trailer: X-Checksum\r\n\
Upgrade: h2c\r\n\
User-Agent: axp-test/1.0\r\n\
\r\n";
        let req = parse_http_head(raw).unwrap();
        assert_eq!(req.method, HttpMethod::Forward("GET".into()));
        assert_eq!(req.raw_host, "example.com");
        assert_eq!(req.port, 80);
        let rewritten = String::from_utf8(req.forward_head.unwrap()).unwrap();
        assert_eq!(
            rewritten,
            "GET /v1/items?a=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: axp-test/1.0\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn parse_forward_default_root_and_port() {
        let raw = b"HEAD http://example.com:8080 HTTP/1.0\r\nHost: example.com:8080\r\n\r\n";
        let req = parse_http_head(raw).unwrap();
        assert_eq!(req.method, HttpMethod::Forward("HEAD".into()));
        assert_eq!(req.port, 8080);
        let rewritten = String::from_utf8(req.forward_head.unwrap()).unwrap();
        assert!(rewritten.starts_with("HEAD / HTTP/1.0\r\n"));
    }

    #[test]
    fn rejects_strict_framing_violations() {
        // Head over 16 KiB
        let big = format!(
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Pad: {}\r\n\r\n",
            "a".repeat(MAX_HTTP_HEAD_BYTES)
        );
        assert_eq!(
            parse_http_head(big.as_bytes()),
            Err(HttpParseError::HeadTooLarge)
        );

        // Bare LF
        assert_eq!(
            parse_http_head(b"CONNECT a.com:443 HTTP/1.1\nHost: a.com:443\r\n\r\n"),
            Err(HttpParseError::InvalidLineEnding)
        );

        // Bare CR
        assert_eq!(
            parse_http_head(b"CONNECT a.com:443 HTTP/1.1\rHost: a.com:443\r\n\r\n"),
            Err(HttpParseError::InvalidLineEnding)
        );

        // Obsolete line folding
        assert_eq!(
            parse_http_head(
                b"GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nX-Test: 1\r\n 2\r\n\r\n"
            ),
            Err(HttpParseError::ObsoleteLineFolding)
        );

        // Whitespace before colon
        assert_eq!(
            parse_http_head(b"GET http://a.com/ HTTP/1.1\r\nHost : a.com\r\n\r\n"),
            Err(HttpParseError::InvalidHeader)
        );

        // HTTP/2.0
        assert_eq!(
            parse_http_head(b"CONNECT a.com:443 HTTP/2.0\r\n\r\n"),
            Err(HttpParseError::UnsupportedVersion)
        );

        // Duplicate Host
        assert_eq!(
            parse_http_head(b"GET http://a.com/ HTTP/1.1\r\nHost: a.com\r\nHost: a.com\r\n\r\n"),
            Err(HttpParseError::DuplicateHeader("Host"))
        );

        // Duplicate Content-Length
        assert_eq!(
            parse_http_head(
                b"POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n"
            ),
            Err(HttpParseError::DuplicateHeader("Content-Length"))
        );

        // Multi-value Content-Length
        assert_eq!(
            parse_http_head(
                b"POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nContent-Length: 1, 1\r\n\r\n"
            ),
            Err(HttpParseError::InvalidContentLength)
        );

        // Duplicate Proxy-Authorization
        assert_eq!(
            parse_http_head(
                b"CONNECT a.com:443 HTTP/1.1\r\nProxy-Authorization: Basic a\r\nProxy-Authorization: Basic b\r\n\r\n"
            ),
            Err(HttpParseError::DuplicateHeader("Proxy-Authorization"))
        );

        // Transfer-Encoding + Content-Length
        assert_eq!(
            parse_http_head(
                b"POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            Err(HttpParseError::ConflictingBodyFraming)
        );

        // Transfer-Encoding != chunked
        assert_eq!(
            parse_http_head(
                b"POST http://a.com/ HTTP/1.1\r\nHost: a.com\r\nTransfer-Encoding: gzip\r\n\r\n"
            ),
            Err(HttpParseError::InvalidTransferEncoding)
        );

        // CONNECT with body
        assert_eq!(
            parse_http_head(b"CONNECT a.com:443 HTTP/1.1\r\nContent-Length: 5\r\n\r\n"),
            Err(HttpParseError::ConnectWithBody)
        );
        assert_eq!(
            parse_http_head(b"CONNECT a.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(HttpParseError::ConnectWithBody)
        );

        // CONNECT with Content-Length: 0 is allowed
        assert!(
            parse_http_head(b"CONNECT a.com:443 HTTP/1.1\r\nContent-Length: 0\r\n\r\n").is_ok()
        );

        // Host mismatch
        assert_eq!(
            parse_http_head(b"GET http://a.com/ HTTP/1.1\r\nHost: b.com\r\n\r\n"),
            Err(HttpParseError::HostMismatch)
        );

        // Userinfo rejected
        assert_eq!(
            parse_http_head(b"CONNECT user@a.com:443 HTTP/1.1\r\n\r\n"),
            Err(HttpParseError::InvalidHost)
        );
        assert_eq!(
            parse_http_head(b"GET http://user@a.com/ HTTP/1.1\r\n\r\n"),
            Err(HttpParseError::InvalidHost)
        );
    }

    #[test]
    fn basic_auth_verification() {
        let pw = "0123456789abcdef0123456789abcdef";
        let creds = general_purpose::STANDARD.encode(format!("axp:{pw}"));
        let hdr = format!("Basic {creds}");
        assert!(verify_basic_auth(&hdr, pw));
        assert!(verify_basic_auth(&format!("basic {creds}"), pw));
        assert!(!verify_basic_auth(&hdr, "wrong"));
        assert!(!verify_basic_auth("Bearer token", pw));
        let wrong_user = general_purpose::STANDARD.encode(format!("bob:{pw}"));
        assert!(!verify_basic_auth(&format!("Basic {wrong_user}"), pw));
    }

    #[test]
    fn forward_proxy_rejects_non_ascii_across_scheme_boundary_without_panic() {
        let raw = b"' HT/1P.\xd9\xab'# HTTP/1.0\r\n\r\n";
        let err = parse_http_head(raw).unwrap_err();
        assert_eq!(err, HttpParseError::InvalidTarget);
    }
}

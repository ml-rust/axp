//! Strict, directly fuzzable SOCKS5 (RFC 1928 / RFC 1929) wire parsers (RFC 0005 §3).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::http::constant_time_eq;

/// SOCKS5 protocol version byte.
pub const SOCKS_VERSION_5: u8 = 0x05;
/// RFC 1929 username/password subnegotiation version byte.
pub const SOCKS5_AUTH_VERSION: u8 = 0x01;
/// SOCKS5 authentication method: username/password (RFC 1929).
pub const SOCKS5_METHOD_USERPASS: u8 = 0x02;
/// SOCKS5 authentication method: no acceptable methods.
pub const SOCKS5_METHOD_NO_ACCEPTABLE: u8 = 0xff;

/// SOCKS5 command codes.
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;
/// SOCKS5 BIND command (unsupported).
pub const SOCKS5_CMD_BIND: u8 = 0x02;
/// SOCKS5 UDP ASSOCIATE command (unsupported).
pub const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;

/// SOCKS5 reply codes (RFC 1928 §6).
pub const SOCKS5_REP_SUCCEEDED: u8 = 0x00;
/// General SOCKS server failure (also used for `egress_limit`).
pub const SOCKS5_REP_GENERAL_FAILURE: u8 = 0x01;
/// Connection not allowed by ruleset (`egress_not_granted`, `egress_private_address`).
pub const SOCKS5_REP_NOT_ALLOWED: u8 = 0x02;
/// Host unreachable (`egress_resolve_failed`).
pub const SOCKS5_REP_HOST_UNREACHABLE: u8 = 0x04;
/// Connection refused (`egress_connect_failed`).
pub const SOCKS5_REP_CONNECTION_REFUSED: u8 = 0x05;
/// Command not supported (`BIND`, `UDP ASSOCIATE`).
pub const SOCKS5_REP_CMD_NOT_SUPPORTED: u8 = 0x07;
/// Address type not supported / invalid address (`invalid_host`).
pub const SOCKS5_REP_ADDR_NOT_SUPPORTED: u8 = 0x08;

/// Parsed SOCKS5 client greeting (`[VER, NMETHODS, METHODS...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Greeting {
    /// Offered authentication method IDs.
    pub methods: Vec<u8>,
    /// Number of bytes consumed from the input slice.
    pub consumed: usize,
}

impl Socks5Greeting {
    /// Returns `true` if the client offered RFC 1929 username/password auth (`0x02`).
    pub fn supports_userpass(&self) -> bool {
        self.methods.contains(&SOCKS5_METHOD_USERPASS)
    }
}

/// Parsed RFC 1929 username/password subnegotiation packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Auth {
    /// Presented username bytes.
    pub username: Vec<u8>,
    /// Presented password bytes.
    pub password: Vec<u8>,
    /// Number of bytes consumed from the input slice.
    pub consumed: usize,
}

/// Destination address decoded from a SOCKS5 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Target {
    /// IPv4 (`0x01`) or IPv6 (`0x04`) literal address.
    Ip(IpAddr),
    /// Domain name (`0x03`).
    Domain(String),
}

/// Parsed SOCKS5 `CONNECT` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Request {
    /// Destination address.
    pub target: Socks5Target,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// Number of bytes consumed from the input slice.
    pub consumed: usize,
}

/// Error returned by SOCKS5 greeting, auth, and request parsers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5ParseError {
    /// More bytes are required to complete the message.
    Incomplete,
    /// Client requested an unsupported SOCKS version (e.g. `0x04` for SOCKS4).
    UnsupportedVersion(u8),
    /// Malformed greeting, auth frame, or reserved byte.
    InvalidFrame,
    /// Unsupported command (`BIND`, `UDP ASSOCIATE`, etc.) -> reply `0x07`.
    CommandNotSupported(u8),
    /// Invalid or unsupported address / port -> reply `0x08`.
    InvalidAddress,
}

impl fmt::Display for Socks5ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("incomplete SOCKS5 message"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SOCKS version: {v:#04x}"),
            Self::InvalidFrame => f.write_str("invalid SOCKS5 frame"),
            Self::CommandNotSupported(c) => write!(f, "unsupported SOCKS5 command: {c:#04x}"),
            Self::InvalidAddress => f.write_str("invalid or unsupported SOCKS5 address"),
        }
    }
}

impl std::error::Error for Socks5ParseError {}

/// Parse a SOCKS5 client greeting (`VER | NMETHODS | METHODS`).
pub fn parse_socks5_greeting(buf: &[u8]) -> Result<Socks5Greeting, Socks5ParseError> {
    if buf.is_empty() {
        return Err(Socks5ParseError::Incomplete);
    }
    if buf[0] != SOCKS_VERSION_5 {
        return Err(Socks5ParseError::UnsupportedVersion(buf[0]));
    }
    if buf.len() < 2 {
        return Err(Socks5ParseError::Incomplete);
    }
    let nmethods = buf[1] as usize;
    if nmethods == 0 {
        return Err(Socks5ParseError::InvalidFrame);
    }
    let total = 2 + nmethods;
    if buf.len() < total {
        return Err(Socks5ParseError::Incomplete);
    }
    Ok(Socks5Greeting {
        methods: buf[2..total].to_vec(),
        consumed: total,
    })
}

/// Parse an RFC 1929 username/password authentication message (`VER | ULEN | UNAME | PLEN | PASSWD`).
pub fn parse_socks5_auth(buf: &[u8]) -> Result<Socks5Auth, Socks5ParseError> {
    if buf.is_empty() {
        return Err(Socks5ParseError::Incomplete);
    }
    if buf[0] != SOCKS5_AUTH_VERSION {
        return Err(Socks5ParseError::InvalidFrame);
    }
    if buf.len() < 2 {
        return Err(Socks5ParseError::Incomplete);
    }
    let ulen = buf[1] as usize;
    let plen_idx = 2 + ulen;
    if buf.len() <= plen_idx {
        return Err(Socks5ParseError::Incomplete);
    }
    let plen = buf[plen_idx] as usize;
    let total = plen_idx + 1 + plen;
    if buf.len() < total {
        return Err(Socks5ParseError::Incomplete);
    }
    Ok(Socks5Auth {
        username: buf[2..2 + ulen].to_vec(),
        password: buf[plen_idx + 1..total].to_vec(),
        consumed: total,
    })
}

/// Constant-time check that an RFC 1929 auth frame matches user `"axp"` and `expected_password`.
pub fn verify_socks5_auth(auth: &Socks5Auth, expected_password: &str) -> bool {
    let user_ok = constant_time_eq(&auth.username, b"axp");
    let pass_ok = constant_time_eq(&auth.password, expected_password.as_bytes());
    user_ok && pass_ok
}

/// Extract the UTF-8 password from an RFC 1929 auth frame when the username
/// matches `"axp"` in constant time.
pub fn extract_socks5_auth_password(auth: &Socks5Auth) -> Option<&str> {
    if !constant_time_eq(&auth.username, b"axp") {
        return None;
    }
    std::str::from_utf8(&auth.password).ok()
}

/// Parse a SOCKS5 request (`VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT`).
///
/// Supports IPv4 (`0x01`), Domain (`0x03`), and IPv6 (`0x04`).
/// Distinguishes `CONNECT` (`0x01`) from unsupported commands (`BIND` `0x02`,
/// `UDP ASSOCIATE` `0x03`, etc. -> `CommandNotSupported`) and invalid addresses
/// (`InvalidAddress`).
pub fn parse_socks5_request(buf: &[u8]) -> Result<Socks5Request, Socks5ParseError> {
    if buf.is_empty() {
        return Err(Socks5ParseError::Incomplete);
    }
    if buf[0] != SOCKS_VERSION_5 {
        return Err(Socks5ParseError::UnsupportedVersion(buf[0]));
    }
    if buf.len() < 4 {
        return Err(Socks5ParseError::Incomplete);
    }
    let cmd = buf[1];
    let rsv = buf[2];
    let atyp = buf[3];
    if rsv != 0x00 {
        return Err(Socks5ParseError::InvalidFrame);
    }

    let (target, port_offset) = match atyp {
        0x01 => {
            if buf.len() < 4 + 4 + 2 {
                return Err(Socks5ParseError::Incomplete);
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            (Socks5Target::Ip(IpAddr::V4(ip)), 8)
        }
        0x03 => {
            if buf.len() < 5 {
                return Err(Socks5ParseError::Incomplete);
            }
            let len = buf[4] as usize;
            if len == 0 {
                return Err(Socks5ParseError::InvalidAddress);
            }
            let end = 5 + len;
            if buf.len() < end + 2 {
                return Err(Socks5ParseError::Incomplete);
            }
            let domain = std::str::from_utf8(&buf[5..end])
                .map_err(|_| Socks5ParseError::InvalidAddress)?
                .to_owned();
            (Socks5Target::Domain(domain), end)
        }
        0x04 => {
            if buf.len() < 4 + 16 + 2 {
                return Err(Socks5ParseError::Incomplete);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            let ip = Ipv6Addr::from(octets);
            (Socks5Target::Ip(IpAddr::V6(ip)), 20)
        }
        _ => return Err(Socks5ParseError::InvalidAddress),
    };

    let port = u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]]);
    let consumed = port_offset + 2;

    if cmd != SOCKS5_CMD_CONNECT {
        return Err(Socks5ParseError::CommandNotSupported(cmd));
    }
    if port == 0 {
        return Err(Socks5ParseError::InvalidAddress);
    }

    Ok(Socks5Request {
        target,
        port,
        consumed,
    })
}

/// Encode a SOCKS5 reply packet (`VER | REP | RSV | ATYP | BND.ADDR | BND.PORT`).
pub fn socks5_reply(rep: u8, bind_addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(22);
    out.push(SOCKS_VERSION_5);
    out.push(rep);
    out.push(0x00);
    match bind_addr {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greeting_parses_and_rejects_socks4() {
        let g = parse_socks5_greeting(&[0x05, 0x02, 0x00, 0x02, 0x99]).unwrap();
        assert_eq!(g.methods, vec![0x00, 0x02]);
        assert_eq!(g.consumed, 4);
        assert!(g.supports_userpass());

        assert_eq!(
            parse_socks5_greeting(&[0x04, 0x01, 0x00]),
            Err(Socks5ParseError::UnsupportedVersion(0x04))
        );
        assert_eq!(
            parse_socks5_greeting(&[0x05, 0x00]),
            Err(Socks5ParseError::InvalidFrame)
        );
        assert_eq!(
            parse_socks5_greeting(&[0x05, 0x02, 0x00]),
            Err(Socks5ParseError::Incomplete)
        );
    }

    #[test]
    fn auth_parses_and_verifies() {
        let mut buf = vec![0x01, 3];
        buf.extend_from_slice(b"axp");
        buf.push(6);
        buf.extend_from_slice(b"secret");
        let auth = parse_socks5_auth(&buf).unwrap();
        assert_eq!(auth.consumed, buf.len());
        assert!(verify_socks5_auth(&auth, "secret"));
        assert!(!verify_socks5_auth(&auth, "other"));

        assert_eq!(
            parse_socks5_auth(&[0x02, 1, b'a', 1, b'b']),
            Err(Socks5ParseError::InvalidFrame)
        );
        assert_eq!(
            parse_socks5_auth(&buf[..buf.len() - 1]),
            Err(Socks5ParseError::Incomplete)
        );
    }

    #[test]
    fn request_parses_ipv4_domain_ipv6_and_errors() {
        // IPv4 CONNECT 10.0.4.20:443
        let req =
            parse_socks5_request(&[0x05, 0x01, 0x00, 0x01, 10, 0, 4, 20, 0x01, 0xbb]).unwrap();
        assert_eq!(req.target, Socks5Target::Ip("10.0.4.20".parse().unwrap()));
        assert_eq!(req.port, 443);
        assert_eq!(req.consumed, 10);

        // Domain CONNECT example.com:80
        let mut dom = vec![0x05, 0x01, 0x00, 0x03, 11];
        dom.extend_from_slice(b"example.com");
        dom.extend_from_slice(&80u16.to_be_bytes());
        let req = parse_socks5_request(&dom).unwrap();
        assert_eq!(req.target, Socks5Target::Domain("example.com".into()));
        assert_eq!(req.port, 80);

        // IPv6 CONNECT [::ffff:10.0.4.20]:443
        let mut v6 = vec![0x05, 0x01, 0x00, 0x04];
        v6.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 4, 20]);
        v6.extend_from_slice(&443u16.to_be_bytes());
        let req = parse_socks5_request(&v6).unwrap();
        assert_eq!(
            req.target,
            Socks5Target::Ip("::ffff:10.0.4.20".parse().unwrap())
        );
        assert_eq!(req.port, 443);

        // BIND / UDP ASSOCIATE -> CommandNotSupported (0x07)
        assert_eq!(
            parse_socks5_request(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
            Err(Socks5ParseError::CommandNotSupported(0x02))
        );
        assert_eq!(
            parse_socks5_request(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
            Err(Socks5ParseError::CommandNotSupported(0x03))
        );

        // Invalid ATYP / empty domain / port 0 -> InvalidAddress (0x08)
        assert_eq!(
            parse_socks5_request(&[0x05, 0x01, 0x00, 0x09, 0, 0, 0, 0, 0, 80]),
            Err(Socks5ParseError::InvalidAddress)
        );
        assert_eq!(
            parse_socks5_request(&[0x05, 0x01, 0x00, 0x03, 0, 0, 80]),
            Err(Socks5ParseError::InvalidAddress)
        );
        assert_eq!(
            parse_socks5_request(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 0]),
            Err(Socks5ParseError::InvalidAddress)
        );
    }
}

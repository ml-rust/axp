//! Request host normalization and IANA Special-Purpose IP address classification (RFC 0005 §3).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Normalized destination host extracted from an HTTP or SOCKS5 proxy request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NormalizedHost {
    /// Lowercased ASCII DNS name with at most one trailing `.` stripped.
    Dns(String),
    /// Canonical IP address (`::ffff:a.b.c.d` rewritten to `IpAddr::V4`).
    Ip(IpAddr),
}

impl fmt::Display for NormalizedHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => f.write_str(name),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Normalize a raw host string from an HTTP `CONNECT`, HTTP forward URI, or SOCKS5 request.
///
/// - Rejects empty strings, whitespace, non-ASCII bytes, zone IDs (`%`), userinfo (`@`),
///   delimiters (`/`, `?`, `#`, `\`, `:`), control bytes, and malformed brackets/labels.
/// - Rewrites IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4`.
/// - Lowercases DNS names and strips at most one trailing `.`.
pub fn normalize_request_host(raw: &str) -> Result<NormalizedHost, &'static str> {
    if raw.is_empty() {
        return Err("host must not be empty");
    }
    if !raw.is_ascii() {
        return Err("host must be ASCII");
    }
    if raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("host must not contain whitespace");
    }
    if raw.contains('@') {
        return Err("host must not contain userinfo (`@`)");
    }
    if raw.contains('%') {
        return Err("host must not contain a zone id (`%`)");
    }

    if let Some(inner) = raw.strip_prefix('[') {
        let Some(addr_str) = inner.strip_suffix(']') else {
            return Err("malformed bracketed IPv6 literal");
        };
        let v6: Ipv6Addr = addr_str.parse().map_err(|_| "invalid IPv6 literal")?;
        return Ok(NormalizedHost::Ip(canonical_ip(IpAddr::V6(v6))));
    }
    if raw.contains('[') || raw.contains(']') {
        return Err("unexpected bracket in host");
    }

    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(NormalizedHost::Ip(canonical_ip(ip)));
    }

    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() {
        return Err("host must not be empty");
    }
    if stripped.starts_with('.') || stripped.ends_with('.') || stripped.contains("..") {
        return Err("host contains empty DNS label");
    }
    if stripped.len() > 253 {
        return Err("DNS name exceeds 253 bytes");
    }
    if !stripped.bytes().all(is_valid_dns_byte) {
        return Err("host contains invalid characters");
    }

    Ok(NormalizedHost::Dns(stripped.to_ascii_lowercase()))
}

fn is_valid_dns_byte(b: u8) -> bool {
    matches!(
        b,
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_'
    )
}

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Returns `true` only when `ip` is globally reachable according to the
/// IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 0005 §3).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();

    // 0.0.0.0/8 ("This host on this network", RFC 1122)
    if a == 0 {
        return false;
    }
    // 10.0.0.0/8 (Private-Use, RFC 1918)
    if a == 10 {
        return false;
    }
    // 100.64.0.0/10 (Shared Address Space / CGNAT, RFC 6598)
    if a == 100 && (b & 0b1100_0000) == 64 {
        return false;
    }
    // 127.0.0.0/8 (Loopback, RFC 1122)
    if a == 127 {
        return false;
    }
    // 169.254.0.0/16 (Link-Local, RFC 3927; includes cloud metadata)
    if a == 169 && b == 254 {
        return false;
    }
    // 172.16.0.0/12 (Private-Use, RFC 1918)
    if a == 172 && (b & 0xf0) == 16 {
        return false;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments, RFC 6890):
    // Globally Reachable: False, except .9 (PCP Anycast) and .10 (TURN Anycast).
    if a == 192 && b == 0 && c == 0 {
        return d == 9 || d == 10;
    }
    // 192.0.2.0/24 (TEST-NET-1, RFC 5737)
    if a == 192 && b == 0 && c == 2 {
        return false;
    }
    // 192.88.99.0/24 (Deprecated 6to4 Relay Anycast, RFC 7526)
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    // 192.168.0.0/16 (Private-Use, RFC 1918)
    if a == 192 && b == 168 {
        return false;
    }
    // 198.18.0.0/15 (Benchmarking, RFC 2544)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 198.51.100.0/24 (TEST-NET-2, RFC 5737)
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3, RFC 5737)
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    // 224.0.0.0/4 (Multicast) and 240.0.0.0/4 (Reserved / Limited Broadcast 255.255.255.255)
    if a >= 224 {
        return false;
    }

    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let embedded_v4 = Ipv4Addr::from(((seg[6] as u32) << 16) | (seg[7] as u32));

    // ::/128 (Unspecified) and ::1/128 (Loopback)
    if seg[0..7] == [0, 0, 0, 0, 0, 0, 0] && (seg[7] == 0 || seg[7] == 1) {
        return false;
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if seg[0..6] == [0, 0, 0, 0, 0, 0xffff] {
        return is_public_ipv4(embedded_v4);
    }
    // ::ffff:0:0:0/96 (IPv4-translated, RFC 2765)
    if seg[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return false;
    }
    // ::/96 (IPv4-compatible IPv6, deprecated)
    if seg[0..6] == [0, 0, 0, 0, 0, 0] {
        return is_public_ipv4(embedded_v4);
    }
    // 64:ff9b::/96 (NAT64 Well-Known Prefix, RFC 6052)
    if seg[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return is_public_ipv4(embedded_v4);
    }
    // 64:ff9b:1::/48 (NAT64 Local-Use Prefix, RFC 8215)
    if seg[0..3] == [0x0064, 0xff9b, 0x0001] {
        return is_public_local_nat64(ip, embedded_v4);
    }
    // 100::/64 (Discard-Only, RFC 6666) and 100:0:0:1::/64 (Dummy, RFC 9780)
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && (seg[3] == 0 || seg[3] == 1) {
        return false;
    }
    // 2001::/23 (IETF Protocol Assignments, RFC 2928): Globally Reachable:
    // False, except PCP, TURN and DNS-SD anycast, AMT and AS112-v6.
    if seg[0] == 0x2001 && seg[1] < 0x0200 {
        return (seg[1..7] == [1, 0, 0, 0, 0, 0] && matches!(seg[7], 1..=3))
            || seg[1] == 3
            || seg[1..3] == [4, 0x0112];
    }
    // 2001:db8::/32 (Documentation, RFC 3849)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    // 2002::/16 (6to4, RFC 3056) — judge embedded IPv4 in segments 1..3
    if seg[0] == 0x2002 {
        let six_to_four_v4 = Ipv4Addr::from(((seg[1] as u32) << 16) | (seg[2] as u32));
        return is_public_ipv4(six_to_four_v4);
    }
    // 3fff::/20 (Documentation, RFC 9637)
    if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000 {
        return false;
    }
    // 5f00::/16 (SRv6 SIDs, RFC 9602)
    if seg[0] == 0x5f00 {
        return false;
    }
    // fc00::/7 (Unique Local, RFC 4193)
    if (seg[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // fe80::/10 (Link-Local, RFC 4291)
    if (seg[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // fec0::/10 (Site-Local, deprecated)
    if (seg[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // ff00::/8 (Multicast, RFC 4291)
    if (seg[0] & 0xff00) == 0xff00 {
        return false;
    }

    true
}

/// Whether an address in the local-use NAT64 prefix `64:ff9b:1::/48` reaches a
/// public IPv4 address. An operator picks the translator's prefix length
/// (RFC 6052 §2.2), and this host cannot see which. An address with no bits
/// between the `/48` and the last 32 bits has one reading. For any other, every
/// reading must be public.
fn is_public_local_nat64(ip: Ipv6Addr, last_32: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[6..12] == [0; 6] {
        return is_public_ipv4(last_32);
    }
    // Octet 8 carries no address bits for the /48, /56 and /64 lengths.
    [
        Ipv4Addr::new(o[6], o[7], o[9], o[10]),
        Ipv4Addr::new(o[7], o[9], o[10], o[11]),
        Ipv4Addr::new(o[9], o[10], o[11], o[12]),
        last_32,
    ]
    .into_iter()
    .all(is_public_ipv4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_dns_and_ip_forms() {
        assert_eq!(
            normalize_request_host("GITHUB.COM."),
            Ok(NormalizedHost::Dns("github.com".into()))
        );
        assert_eq!(
            normalize_request_host("api.Example.COM"),
            Ok(NormalizedHost::Dns("api.example.com".into()))
        );
        assert_eq!(
            normalize_request_host("10.0.4.20"),
            Ok(NormalizedHost::Ip("10.0.4.20".parse().unwrap()))
        );
        assert_eq!(
            normalize_request_host("[2001:DB8::0:1]"),
            Ok(NormalizedHost::Ip("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(
            normalize_request_host("[::ffff:10.0.4.20]"),
            Ok(NormalizedHost::Ip("10.0.4.20".parse().unwrap()))
        );
        assert_eq!(
            normalize_request_host("::ffff:127.0.0.1"),
            Ok(NormalizedHost::Ip("127.0.0.1".parse().unwrap()))
        );
    }

    #[test]
    fn normalize_rejects_invalid_hosts() {
        assert!(normalize_request_host("").is_err());
        assert!(normalize_request_host(".").is_err());
        assert!(normalize_request_host("example.com..").is_err());
        assert!(normalize_request_host("bad..host.com").is_err());
        assert!(normalize_request_host("exa mple.com").is_err());
        assert!(normalize_request_host("bücher.de").is_err());
        assert!(normalize_request_host("user@example.com").is_err());
        assert!(normalize_request_host("[fe80::1%eth0]").is_err());
        assert!(normalize_request_host("fe80::1%25eth0").is_err());
        assert!(normalize_request_host("[::1").is_err());
        assert!(normalize_request_host("[127.0.0.1]").is_err());
        assert!(normalize_request_host("example.com:443").is_err());
        assert!(normalize_request_host("example.com/path").is_err());
    }

    #[test]
    fn public_vs_non_public_ipv4() {
        let non_public = [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
        ];
        for s in non_public {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_public_ip(ip), "{s} should be non-public");
        }

        let public = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.1",
            "198.20.0.1",
        ];
        for s in public {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_public_ip(ip), "{s} should be public");
        }
    }

    #[test]
    fn public_vs_non_public_ipv6() {
        let non_public = [
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b:1::127.0.0.1",
            "64:ff9b:1:ff::10.0.0.1",
            // A `/48`, `/56` or `/64` translator reads 192.168.1.1 here, and
            // the last 32 bits are a public address.
            "64:ff9b:1:c0a8:1:100:808:808",
            "64:ff9b:1:c0:a8:101:808:808",
            "64:ff9b:1:0:c0:a801:108:808",
            "100::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:2::1",
            "2001:db8::1",
            "2001:10::1",
            "2001:20::1",
            "2001:30::1",
            "2001:40::1",
            "2001:1ff::1",
            "2001:1::4",
            "2001:4:113::1",
            "2002:7f00:1::1",
            "2002:0a00:0001::1",
            "2002:a9fe:a9fe::1",
            "3fff::1",
            "3fff:fff::1",
            "5f00::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "ff02::1",
        ];
        for s in non_public {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_public_ip(ip), "{s} should be non-public");
        }

        let public = [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "64:ff9b::1.1.1.1",
            "64:ff9b:1::1.1.1.1",
            "2002:0808:0808::1",
            "2001:1::1",
            "2001:3::1",
            "2001:4:112::1",
            "2001:200::1",
            "4000::1",
        ];
        for s in public {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_public_ip(ip), "{s} should be public");
        }
    }
}

//! IP helpers with Python `ipaddress` semantics (Python 3.11, the Debian 12 interpreter):
//! `ip_or_none`, `net_or_none`, `is_global`, `in_networks`, `collapse`, the Cloudflare and private ranges.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Cloudflare's published ranges (Python `CLOUDFLARE`), used when `PERIMETER/cloudflare.txt` is missing or bad.
pub const CLOUDFLARE: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Python `PRIVATE4`.
pub const PRIVATE4: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"];
/// Python `PRIVATE6`.
pub const PRIVATE6: &[&str] = &["fc00::/7", "fe80::/10", "::1/128"];

const PY_PRIVATE4: &[(u32, u8)] = &[
    (0x0000_0000, 8),
    (0x0A00_0000, 8),
    (0x7F00_0000, 8),
    (0xA9FE_0000, 16),
    (0xAC10_0000, 12),
    (0xC000_0000, 29),
    (0xC000_00AA, 31),
    (0xC000_0200, 24),
    (0xC0A8_0000, 16),
    (0xC612_0000, 15),
    (0xC633_6400, 24),
    (0xCB00_7100, 24),
    (0xF000_0000, 4),
    (0xFFFF_FFFF, 32),
];

const PY_PRIVATE6: &[(u128, u8)] = &[
    (1, 128),
    (0, 128),
    (0xffff_0000_0000, 96),
    (0x0100_0000_0000_0000_0000_0000_0000_0000, 64),
    (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),
    (0x2001_0002_0000_0000_0000_0000_0000_0000, 48),
    (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),
    (0x2001_0010_0000_0000_0000_0000_0000_0000, 28),
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),
];

fn in4(addr: Ipv4Addr, net: u32, len: u8) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
    u32::from(addr) & mask == net & mask
}

fn in6(addr: Ipv6Addr, net: u128, len: u8) -> bool {
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len)) };
    u128::from(addr) & mask == net & mask
}

/// Python `ipaddress.ip_address(x).is_private` (3.11 tables).
pub fn is_private(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => PY_PRIVATE4.iter().any(|(n, l)| in4(a, *n, *l)),
        IpAddr::V6(a) => PY_PRIVATE6.iter().any(|(n, l)| in6(a, *n, *l)),
    }
}

/// Python `ipaddress.ip_address(x).is_global` (3.11): IPv4 not in 100.64.0.0/10 and not private; IPv6 not private.
pub fn is_global(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => !in4(a, 0x6440_0000, 10) && !is_private(addr),
        IpAddr::V6(_) => !is_private(addr),
    }
}

/// Strict parse (Python `ipaddress.ip_address(text)` without stripping). IPv4 octets with leading zeros are refused.
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    let addr: IpAddr = text.parse().ok()?;
    if let IpAddr::V4(_) = addr
        && text.split('.').any(|o| o.len() > 1 && o.starts_with('0'))
    {
        return None;
    }
    Some(addr)
}

/// Unwraps an IPv4-mapped IPv6 address (`::ffff:1.2.3.4` -> `1.2.3.4`).
pub fn unmap(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
        v4 => v4,
    }
}

/// Python `ip_or_none`: one host address in canonical text, IPv4-mapped unwrapped, scoped addresses refused.
pub fn ip_or_none(text: &str) -> Option<String> {
    parse_ip(text.trim()).map(|a| unmap(a).to_string())
}

/// Like [`ip_or_none`] but returns the address.
pub fn ip_addr_or_none(text: &str) -> Option<IpAddr> {
    parse_ip(text.trim()).map(unmap)
}

/// Python `is_public`: a valid single address that is global.
pub fn is_public(text: &str) -> bool {
    ip_addr_or_none(text).is_some_and(is_global)
}

/// Python `net_or_none`: a network with host bits cleared (strict=False); a bare address is a /32 or /128; an
/// IPv4-mapped /128 becomes the IPv4 /32; empty text or a scope (`%`) gives None.
pub fn net_or_none(text: &str) -> Option<IpNet> {
    let text = text.trim();
    if text.is_empty() || text.contains('%') {
        return None;
    }
    let (addr_text, len) = match text.split_once('/') {
        Some((a, l)) => {
            if l.is_empty() || !l.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (a, Some(l.parse::<u8>().ok()?))
        }
        None => (text, None),
    };
    let addr = parse_ip(addr_text)?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(max);
    if len > max {
        return None;
    }
    let net = IpNet::new(addr, len).ok()?.trunc();
    if let IpNet::V6(v6) = net
        && v6.prefix_len() == 128
        && let Some(v4) = v6.addr().to_ipv4_mapped()
    {
        return Ipv4Net::new(v4, 32).ok().map(IpNet::V4);
    }
    Some(net)
}

/// Python `ip_network(text)` with strict=True: host bits set is an error.
pub fn net_strict(text: &str) -> Option<IpNet> {
    let net = net_or_none(text)?;
    let (addr_text, _) = text.trim().split_once('/').unwrap_or((text.trim(), ""));
    let addr = parse_ip(addr_text)?;
    if unmap(addr) == net.network() || addr == net.network() { Some(net) } else { None }
}

/// Python `in_networks(ip, nets)`: strict parse (no unwrapping), same family and inside.
pub fn in_networks(ip: &str, nets: &[IpNet]) -> bool {
    parse_ip(ip).is_some_and(|a| nets.iter().any(|n| n.contains(&a)))
}

/// Same as [`in_networks`] for a parsed address.
pub fn addr_in_networks(addr: IpAddr, nets: &[IpNet]) -> bool {
    nets.iter().any(|n| n.contains(&addr))
}

/// Python `collapse(nets, family)`: valid networks of one family (4 or 6), merged, sorted, as text.
pub fn collapse<S: AsRef<str>>(nets: &[S], family: u8) -> Vec<String> {
    if family == 4 {
        let v: Vec<Ipv4Net> =
            nets.iter().filter_map(|n| net_or_none(n.as_ref())).filter_map(|n| if let IpNet::V4(x) = n { Some(x) } else { None }).collect();
        Ipv4Net::aggregate(&v).into_iter().map(|n| n.to_string()).collect()
    } else {
        let v: Vec<Ipv6Net> =
            nets.iter().filter_map(|n| net_or_none(n.as_ref())).filter_map(|n| if let IpNet::V6(x) = n { Some(x) } else { None }).collect();
        Ipv6Net::aggregate(&v).into_iter().map(|n| n.to_string()).collect()
    }
}

/// Python `cloudflare_ranges()`: `PERIMETER/cloudflare.txt` (comments and blank lines skipped, every line a strict
/// network, at least one IPv4) or the built-in list.
pub fn cloudflare_ranges(perimeter: &Path) -> Vec<String> {
    if let Ok(text) = std::fs::read_to_string(perimeter.join("cloudflare.txt")) {
        let found: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        let nets: Option<Vec<String>> = found.iter().map(|n| net_strict(n).map(|x| x.to_string())).collect();
        if let Some(nets) = nets
            && nets.iter().any(|n| !n.contains(':'))
        {
            return nets;
        }
    }
    CLOUDFLARE.iter().map(|s| (*s).to_owned()).collect()
}

/// Parsed Cloudflare networks.
pub fn cloudflare_networks(perimeter: &Path) -> Vec<IpNet> {
    cloudflare_ranges(perimeter).iter().filter_map(|n| net_or_none(n)).collect()
}

/// The /24 (IPv4) or /64 (IPv6) around a global address (Python `owner_networks`).
pub fn neighbourhood(ip: &str) -> Option<IpNet> {
    let addr = parse_ip(ip)?;
    if !is_global(addr) {
        return None;
    }
    let len = if addr.is_ipv4() { 24 } else { 64 };
    IpNet::new(addr, len).ok().map(|n| n.trunc())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_or_none_like_python() {
        assert_eq!(ip_or_none(" 1.2.3.4 ").as_deref(), Some("1.2.3.4"));
        assert_eq!(ip_or_none("::ffff:8.8.8.8").as_deref(), Some("8.8.8.8"));
        assert_eq!(ip_or_none("2001:DB8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(ip_or_none("fe80::1%eth0"), None);
        assert_eq!(ip_or_none("01.2.3.4"), None);
        assert_eq!(ip_or_none("nope"), None);
        assert_eq!(ip_or_none(""), None);
    }

    #[test]
    fn global_like_python_3_11() {
        for (ip, global) in [
            ("8.8.8.8", true),
            ("45.1.1.1", true),
            ("10.1.2.3", false),
            ("100.64.0.1", false),
            ("127.0.0.1", false),
            ("192.0.2.1", false),
            ("198.18.0.1", false),
            ("224.0.0.1", true),
            ("255.255.255.255", false),
            ("2a01:4f8::1", true),
            ("2001:db8::1", false),
            ("fe80::1", false),
            ("::1", false),
            ("fd00::1", false),
        ] {
            assert_eq!(is_public(ip), global, "{ip}");
        }
    }

    #[test]
    fn networks() {
        assert_eq!(net_or_none("10.1.2.3/8").map(|n| n.to_string()).as_deref(), Some("10.0.0.0/8"));
        assert_eq!(net_or_none("1.2.3.4").map(|n| n.to_string()).as_deref(), Some("1.2.3.4/32"));
        assert_eq!(net_or_none("::ffff:1.2.3.4/128").map(|n| n.to_string()).as_deref(), Some("1.2.3.4/32"));
        assert_eq!(net_or_none("1.2.3.4/33"), None);
        assert_eq!(net_or_none("1.2.3.4/"), None);
        assert_eq!(net_or_none("fe80::1%1/64"), None);
        assert!(net_strict("10.0.0.0/8").is_some());
        assert!(net_strict("10.0.0.1/8").is_none());
        let nets = vec![net_or_none("10.0.0.0/8").unwrap()];
        assert!(in_networks("10.9.9.9", &nets));
        assert!(!in_networks(" 10.9.9.9", &nets));
        assert!(!in_networks("::ffff:10.9.9.9", &nets));
        assert_eq!(collapse(&["10.0.0.0/25", "10.0.0.128/25", "bad", "::1"], 4), ["10.0.0.0/24"]);
        assert_eq!(collapse(&["10.0.0.0/25", "::1", "::/128"], 6), ["::/127"]);
        assert_eq!(neighbourhood("45.1.2.3").map(|n| n.to_string()).as_deref(), Some("45.1.2.0/24"));
        assert_eq!(neighbourhood("10.0.0.1"), None);
    }

    #[test]
    fn cloudflare_file() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(cloudflare_ranges(dir.path()).len(), CLOUDFLARE.len());
        std::fs::write(dir.path().join("cloudflare.txt"), "# Cloudflare\n  # IPv4\n173.245.48.0/20\n  # IPv6\n2400:cb00::/32\n").unwrap();
        assert_eq!(cloudflare_ranges(dir.path()), ["173.245.48.0/20", "2400:cb00::/32"]);
        std::fs::write(dir.path().join("cloudflare.txt"), "2400:cb00::/32\n").unwrap();
        assert_eq!(cloudflare_ranges(dir.path()).len(), CLOUDFLARE.len(), "IPv6 only: built-in list");
        std::fs::write(dir.path().join("cloudflare.txt"), "173.245.48.1/20\n").unwrap();
        assert_eq!(cloudflare_ranges(dir.path()).len(), CLOUDFLARE.len(), "host bits: built-in list");
    }
}

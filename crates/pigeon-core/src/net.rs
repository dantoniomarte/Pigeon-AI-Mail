//! Minimal CIDR matching for address lists (trusted proxies).
//!
//! This crate carries no dependency for network parsing: the only thing the
//! server needs is "is this address inside one of those prefixes", and a
//! hand-rolled matcher is small enough to test exhaustively. It is deliberately
//! **not** a general IP toolkit — no ranges, no host names, no DNS.
//!
//! Two spellings parse: `10.0.0.0/8` (a network and a prefix length) and a bare
//! address (`127.0.0.1`), which means the single-host prefix (`/32` for IPv4,
//! `/128` for IPv6). An IPv4-mapped IPv6 address (`::ffff:10.0.0.1`, what a
//! dual-stack listener reports for an IPv4 peer) is compared as its IPv4 form, so
//! one `10.0.0.0/8` entry covers both listeners.

use std::net::IpAddr;

use crate::error::{CoreError, Result};

/// One network prefix: a base address plus the number of leading bits that
/// identify the network.
///
/// The base is stored **masked**, so two spellings of the same network
/// (`10.0.0.0/8` and `10.1.2.3/8`) compare equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    base: IpAddr,
    prefix: u8,
}

impl IpCidr {
    /// Parse `a.b.c.d/len`, `a:b::c/len`, or a bare address (a single host).
    ///
    /// A prefix longer than the family allows (`10.0.0.0/33`, `::1/129`) is an
    /// error rather than a silently widened or narrowed network: an operator who
    /// mistypes a trusted-proxy list must learn about it, not quietly trust
    /// everything or nothing.
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(CoreError::Config(
                "an empty string is not a CIDR".to_string(),
            ));
        }
        let (address, prefix) = match input.split_once('/') {
            Some((address, prefix)) => {
                let prefix: u8 = prefix.trim().parse().map_err(|_| {
                    CoreError::Config(format!("prefix length {prefix:?} is not a number of bits"))
                })?;
                (address.trim(), Some(prefix))
            }
            None => (input, None),
        };
        let base: IpAddr = address.parse().map_err(|_| {
            CoreError::Config(format!("{address:?} is not an IPv4 or IPv6 address"))
        })?;
        // Family is decided by the NORMALIZED base (security review of the #6
        // fix): a `::ffff:a.b.c.d` entry is an IPv4 network, so a V6-sized
        // prefix must be rejected here — reaching the V4 mask math with it
        // would underflow (a per-request panic in debug, a silently wrong
        // trust boundary in release). The base itself is normalized too, so
        // `mask` and `contains` always see the same family.
        let base = normalize(base);
        let max = match base {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(CoreError::Config(format!(
                "/{prefix} is out of range for {address} (0-{max})"
            )));
        }
        Ok(Self {
            base: mask(base, prefix),
            prefix,
        })
    }

    /// The masked network address.
    pub fn base(&self) -> IpAddr {
        self.base
    }

    /// The number of leading bits that identify the network.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// True when `ip` falls inside this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (normalize(self.base), normalize(ip)) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                (u32::from(base) & v4_mask(self.prefix)) == (u32::from(ip) & v4_mask(self.prefix))
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                (u128::from(base) & v6_mask(self.prefix)) == (u128::from(ip) & v6_mask(self.prefix))
            }
            // A prefix of one family never matches an address of the other.
            _ => false,
        }
    }
}

impl std::fmt::Display for IpCidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

/// True when `ip` is inside any prefix in `networks` (an empty list matches
/// nothing, which is the documented default: trust no proxy).
pub fn is_trusted(networks: &[IpCidr], ip: IpAddr) -> bool {
    networks.iter().any(|network| network.contains(ip))
}

/// An IPv4-mapped IPv6 address compared as its IPv4 form.
///
/// A listener bound to `::` reports an IPv4 peer as `::ffff:a.b.c.d`; without
/// this normalization a `10.0.0.0/8` entry would silently fail to match it.
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & v4_mask(prefix)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & v6_mask(prefix)).into()),
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("address")
    }

    #[test]
    fn an_ipv4_mapped_base_with_a_v6_prefix_is_rejected_at_parse_time() {
        // Security review of the #6 fix: the base normalizes to V4, so a V6-sized
        // prefix can never reach the V4 mask math (which would underflow).
        // This must be a config error naming the entry, never a parsed network.
        let error = IpCidr::parse("::ffff:10.0.0.0/104").expect_err("v6 prefix on a mapped base");
        assert!(
            error.to_string().contains("out of range"),
            "names the range: {error}"
        );
        assert!(IpCidr::parse("::ffff:10.0.0.0/33").is_err());
    }

    #[test]
    fn an_ipv4_mapped_base_behaves_as_its_ipv4_form() {
        // The bare mapped spelling is what a dual-stack listener reports as the
        // proxy's peer: it must parse (default /32 after normalization) and
        // contain the same V4 address WITHOUT family-confused mask math.
        let host = IpCidr::parse("::ffff:127.0.0.1").expect("parses");
        assert!(host.contains(ip("127.0.0.1")));
        assert!(!host.contains(ip("127.0.0.2")));
        let net = IpCidr::parse("::ffff:192.0.2.0/24").expect("parses");
        assert!(net.contains(ip("192.0.2.9")));
        assert!(!net.contains(ip("192.0.3.1")));
    }

    #[test]
    fn a_prefix_matches_only_its_own_network() {
        let lan = IpCidr::parse("10.0.0.0/8").expect("parses");
        assert!(lan.contains(ip("10.0.0.1")));
        assert!(lan.contains(ip("10.255.255.255")));
        assert!(!lan.contains(ip("11.0.0.1")));
        assert!(!lan.contains(ip("9.255.255.255")));

        let host = IpCidr::parse("127.0.0.1").expect("bare address is a host");
        assert_eq!(host.prefix(), 32);
        assert!(host.contains(ip("127.0.0.1")));
        assert!(!host.contains(ip("127.0.0.2")));

        let slash = IpCidr::parse("127.0.0.1/32").expect("parses");
        assert_eq!(slash, host);

        let everything = IpCidr::parse("0.0.0.0/0").expect("parses");
        assert!(everything.contains(ip("0.0.0.0")));
        assert!(everything.contains(ip("203.0.113.9")));
    }

    #[test]
    fn the_base_is_masked_so_one_network_has_one_spelling() {
        let masked = IpCidr::parse("10.1.2.3/8").expect("parses");
        assert_eq!(masked.base(), ip("10.0.0.0"));
        assert_eq!(masked.to_string(), "10.0.0.0/8");
        assert_eq!(masked, IpCidr::parse("10.0.0.0/8").expect("parses"));
    }

    #[test]
    fn ipv6_prefixes_work_and_never_match_ipv4() {
        let loopback = IpCidr::parse("::1/128").expect("parses");
        assert!(loopback.contains(ip("::1")));
        assert!(!loopback.contains(ip("::2")));
        assert!(
            !loopback.contains(ip("127.0.0.1")),
            "a v6 prefix must not match a v4 address"
        );

        let ula = IpCidr::parse("fd00::/8").expect("parses");
        assert!(ula.contains(ip("fd12:3456::1")));
        assert!(!ula.contains(ip("fe80::1")));
    }

    #[test]
    fn an_ipv4_mapped_peer_matches_an_ipv4_prefix() {
        // What a dual-stack listener reports for an IPv4 client.
        let lan = IpCidr::parse("10.0.0.0/8").expect("parses");
        assert!(lan.contains(ip("::ffff:10.1.2.3")));
        let loopback = IpCidr::parse("127.0.0.1/32").expect("parses");
        assert!(loopback.contains(ip("::ffff:127.0.0.1")));
    }

    #[test]
    fn garbage_is_an_error_and_never_a_silent_trust_all() {
        for bad in [
            "",
            " ",
            "10.0.0.0/",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/abc",
            "not-an-address",
            "10.0.0.0/-1",
            "example.com/8",
        ] {
            let error = IpCidr::parse(bad).expect_err(bad);
            assert!(
                matches!(error, CoreError::Config(_)),
                "{bad:?} must be a config error, got {error}"
            );
        }
    }

    #[test]
    fn an_empty_list_trusts_nobody() {
        assert!(!is_trusted(&[], ip("127.0.0.1")));
        let trusted = [IpCidr::parse("127.0.0.0/8").expect("parses")];
        assert!(is_trusted(&trusted, ip("127.0.0.1")));
        assert!(!is_trusted(&trusted, ip("203.0.113.1")));
    }
}

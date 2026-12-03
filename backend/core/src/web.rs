//! Which web hosts the operator let the agent fetch from, and which network
//! addresses a name may resolve to.
//!
//! The list comes only from `--allow-fetch` or `JANI_ALLOW_FETCH`. Fetching is
//! egress: whatever the agent has read can be put into a URL, so the list is an
//! operator grant and settings files cannot add to it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_ALLOWED_HOSTS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedHost {
    /// Lower case; IPv6 without brackets.
    host: String,
    /// `*.example.com`: any name below `example.com`, not `example.com` itself.
    below: bool,
    port: Option<u16>,
}

impl AllowedHost {
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("--allow-fetch '{text}': {why}");
        let entry = text.trim().to_ascii_lowercase();
        if entry.contains("://") || entry.contains('/') {
            return Err(bad("name a host, not a URL"));
        }
        if entry.contains('@') || entry.contains(char::is_whitespace) {
            return Err(bad("name only a host and an optional port"));
        }
        let (below, entry) = match entry.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, entry.as_str()),
        };
        let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
            let (host, tail) = rest.split_once(']').ok_or_else(|| bad("unclosed '['"))?;
            if host.parse::<Ipv6Addr>().is_err() {
                return Err(bad("not an IPv6 address"));
            }
            let port = match tail {
                "" => None,
                _ => Some(
                    tail.strip_prefix(':')
                        .ok_or_else(|| bad("unexpected text after ']'"))?,
                ),
            };
            (host, port)
        } else {
            match entry.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (entry, None),
            }
        };
        let port = port
            .map(|port| {
                port.parse::<u16>()
                    .ok()
                    .filter(|port| *port > 0)
                    .ok_or_else(|| bad("the port must be 1..65535"))
            })
            .transpose()?;
        let literal = host.parse::<IpAddr>().ok();
        if literal.is_none() {
            let labels: Vec<&str> = host.split('.').collect();
            let well_formed = !host.is_empty()
                && host.len() <= 253
                && labels.iter().all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if !well_formed {
                return Err(bad(
                    "not a host name; write international names in their xn-- form",
                ));
            }
            // A last label of digits is how an address is written, and parsers
            // disagree about the short forms.
            if labels
                .last()
                .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(bad("not a host name or a complete IP address"));
            }
            if below && labels.len() < 2 {
                return Err(bad("a wildcard needs at least two labels after '*.'"));
            }
        } else if below {
            return Err(bad("a wildcard cannot be used with an IP address"));
        }
        if let Some(address) = literal {
            if !address.is_loopback() && !is_public_address(address) {
                return Err(bad("private and reserved addresses cannot be fetched"));
            }
        }
        Ok(Self {
            host: host.to_string(),
            below,
            port,
        })
    }

    /// True for the local machine, which may be fetched over plain HTTP.
    pub fn is_loopback(&self) -> bool {
        !self.below && is_loopback_name(&self.host)
    }

    /// `host` is lower case and without brackets.
    pub fn matches(&self, host: &str, port: u16, secure: bool) -> bool {
        let named = if self.below {
            host.strip_suffix(&self.host)
                .is_some_and(|front| front.len() > 1 && front.ends_with('.'))
        } else {
            host == self.host
        };
        if !named {
            return false;
        }
        match self.port {
            Some(allowed) => allowed == port,
            // Plain HTTP only ever reaches the local machine.
            None => port == if secure { 443 } else { 80 },
        }
    }
}

impl std::fmt::Display for AllowedHost {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.below {
            out.write_str("*.")?;
        }
        if self.host.contains(':') {
            write!(out, "[{}]", self.host)?;
        } else {
            out.write_str(&self.host)?;
        }
        if let Some(port) = self.port {
            write!(out, ":{port}")?;
        }
        Ok(())
    }
}

pub fn is_loopback_name(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// True only for addresses on the public internet. Anything private, local,
/// reserved, or that can smuggle one of those inside another format is not.
pub fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

fn public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

fn public_v6(address: Ipv6Addr) -> bool {
    let s = address.segments();
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    // IPv4 mapped, and the well-known NAT64 prefix: judged by what is inside.
    if s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff {
        return public_v4(embedded(s[6], s[7]));
    }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return public_v4(embedded(s[6], s[7]));
    }
    // Everything else must be global unicast, less the ranges inside it that are
    // set aside or tunnel to IPv4 (Teredo, 6to4).
    (s[0] & 0xe000) == 0x2000
        && !(s[0] == 0x2001 && s[1] < 0x0200)
        && !(s[0] == 0x2001 && s[1] == 0x0db8)
        && s[0] != 0x2002
        && !(s[0] == 0x3fff && s[1] < 0x1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(entry: &str) -> AllowedHost {
        AllowedHost::parse(entry).unwrap()
    }

    #[test]
    fn a_name_matches_itself_on_the_secure_port_only() {
        let docs = allowed("Docs.RS");
        assert!(docs.matches("docs.rs", 443, true));
        for (host, port, secure) in [
            ("docs.rs", 8443, true),
            ("www.docs.rs", 443, true),
            ("evildocs.rs", 443, true),
            ("docs.rs.evil.com", 443, true),
        ] {
            assert!(!docs.matches(host, port, secure), "{host}:{port}");
        }
        assert!(allowed("docs.rs:8443").matches("docs.rs", 8443, true));
        assert!(!allowed("docs.rs:8443").matches("docs.rs", 443, true));
    }

    #[test]
    fn a_wildcard_covers_names_below_only() {
        let entry = allowed("*.example.com");
        assert!(entry.matches("a.example.com", 443, true));
        assert!(entry.matches("a.b.example.com", 443, true));
        for host in [
            "example.com",
            "badexample.com",
            ".example.com",
            "a.example.org",
        ] {
            assert!(!entry.matches(host, 443, true), "{host}");
        }
    }

    #[test]
    fn the_local_machine_is_reachable_only_when_named() {
        for entry in [
            "localhost:3000",
            "127.0.0.1:3000",
            "[::1]:3000",
            "localhost",
        ] {
            assert!(allowed(entry).is_loopback(), "{entry}");
            assert_eq!(allowed(entry).to_string(), entry);
        }
        assert!(allowed("localhost:3000").matches("localhost", 3000, false));
        assert!(allowed("localhost").matches("localhost", 80, false));
        assert!(!allowed("localhost:3000").matches("127.0.0.1", 3000, false));
        assert!(!allowed("*.example.com").is_loopback());
    }

    #[test]
    fn entries_that_would_widen_or_confuse_are_refused() {
        for entry in [
            "",
            "*",
            "*.com",
            "*.",
            "https://docs.rs",
            "docs.rs/path",
            "user@docs.rs",
            "docs .rs",
            "docs.rs:0",
            "docs.rs:70000",
            "docs.rs:",
            "-docs.rs",
            "docs..rs",
            "127.1",
            "0x7f.0.0.1",
            "10.0.0.1",
            "192.168.1.1:80",
            "169.254.169.254",
            "[fd00::1]",
            "[::1",
            "[docs.rs]",
            "*.127.0.0.1",
        ] {
            assert!(AllowedHost::parse(entry).is_err(), "{entry:?}");
        }
    }

    #[test]
    fn private_and_disguised_addresses_are_not_public() {
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.168.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff::1",
        ] {
            assert!(!is_public_address(address.parse().unwrap()), "{address}");
        }
        for address in [
            "1.1.1.1",
            "93.184.216.34",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
        ] {
            assert!(is_public_address(address.parse().unwrap()), "{address}");
        }
    }
}

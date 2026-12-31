//! Names a client asks to learn whether it may resolve somewhere else.
//!
//! These are not hosts: browsers and operating systems query them to
//! decide if this network's resolver should be used at all. Forwarding
//! them hands the decision to an upstream that knows nothing about this
//! network. Google Public DNS, for one, answers `_dns.resolver.arpa`
//! with its own `DoH` endpoint, which invites the client to leave.
//!
//! Every signal is answered locally, after the lists: an exception
//! (`@@||mask.icloud.com^`) turns one off.

/// How a signal is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// The name does not exist.
    NxDomain,
    /// The name exists and has no such record.
    NoData,
}

/// One "may I resolve elsewhere?" name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal {
    /// Normalized: lowercase, no trailing dot.
    pub name: &'static str,
    /// Subdomains carry the same meaning.
    pub subtree: bool,
    pub reply: Reply,
    /// What the client would do with a real answer.
    pub purpose: &'static str,
}

pub const SIGNALS: &[Signal] = &[
    // RFC 9462 section 4: a resolver with no designated resolvers SHOULD
    // answer NODATA; section 6.1: a forwarder SHOULD NOT forward it.
    Signal {
        name: "resolver.arpa",
        subtree: true,
        reply: Reply::NoData,
        purpose: "encrypted resolver discovery",
    },
    // <https://developer.apple.com/icloud/prepare-your-network-for-icloud-private-relay/>
    Signal {
        name: "mask.icloud.com",
        subtree: false,
        reply: Reply::NxDomain,
        purpose: "iCloud Private Relay",
    },
    Signal {
        name: "mask-h2.icloud.com",
        subtree: false,
        reply: Reply::NxDomain,
        purpose: "iCloud Private Relay",
    },
    // <https://support.mozilla.org/en-US/kb/canary-domain-use-application-dnsnet>
    Signal {
        name: "use-application-dns.net",
        subtree: false,
        reply: Reply::NxDomain,
        purpose: "Firefox DNS over HTTPS",
    },
];

/// The signal `qname` carries, if any. `qname` must be normalized.
#[must_use]
pub fn lookup(qname: &str) -> Option<&'static Signal> {
    SIGNALS.iter().find(|s| {
        qname
            .strip_suffix(s.name)
            .is_some_and(|rest| rest.is_empty() || (s.subtree && rest.ends_with('.')))
    })
}

impl Signal {
    /// The rule text shown by `log` and `explain`.
    #[must_use]
    pub fn rule(&self) -> String {
        format!("built-in: {}", self.purpose)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_signal_names_match() {
        let name = |q: &str| lookup(q).map(|s| s.name);
        assert_eq!(name("_dns.resolver.arpa"), Some("resolver.arpa"));
        assert_eq!(name("resolver.arpa"), Some("resolver.arpa"));
        assert_eq!(name("mask.icloud.com"), Some("mask.icloud.com"));
        assert_eq!(name("notresolver.arpa"), None);
        assert_eq!(name("www.mask.icloud.com"), None);
        assert_eq!(name("icloud.com"), None);
        assert_eq!(name(""), None);
    }
}

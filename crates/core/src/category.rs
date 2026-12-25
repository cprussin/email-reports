//! Sorts mail that failed DMARC by how much it matters.

use serde::{Deserialize, Serialize};

use crate::dmarc::is_under;

/// Forwarders and scanners that break DMARC on mail they pass along, by the
/// domain their servers' names are under.
const KNOWN_FORWARDERS: &[(&str, &str)] = &[(
    "cloud-sec-av.com",
    "Avanan (Check Point Harmony Email & Collaboration)",
)];

/// What a batch of messages is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// DMARC passed.
    Pass,
    /// DMARC failed at a host that is a known forwarder.
    KnownForwarder,
    /// DMARC failed, but an aligned signature verified: our mail, relayed.
    LikelyForwarded,
    /// DMARC failed, from an unauthorized sender or a spoofer.
    Unknown,
}

impl Category {
    /// Sorts mail that failed DMARC.
    #[must_use]
    pub const fn of_failure(is_known_forwarder: bool, aligned_dkim: bool) -> Self {
        if is_known_forwarder {
            Self::KnownForwarder
        } else if aligned_dkim {
            Self::LikelyForwarded
        } else {
            Self::Unknown
        }
    }

    /// The name it is stored under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::KnownForwarder => "known_forwarder",
            Self::LikelyForwarded => "likely_forwarded",
            Self::Unknown => "unknown",
        }
    }
}

/// The known forwarder one of `hostnames` belongs to.
///
/// The names must be forward-confirmed. An address's owner can point its
/// reverse DNS at any name.
#[must_use]
pub fn known_forwarder(hostnames: &[String]) -> Option<&'static str> {
    KNOWN_FORWARDERS
        .iter()
        .find(|(domain, _)| hostnames.iter().any(|host| is_under(host, domain)))
        .map(|(_, vendor)| *vendor)
}

#[cfg(test)]
mod tests {
    use super::{Category, known_forwarder};

    #[test]
    fn a_known_forwarder_wins_over_its_signature() {
        assert_eq!(Category::of_failure(true, true), Category::KnownForwarder);
        assert_eq!(Category::of_failure(true, false), Category::KnownForwarder);
        assert_eq!(Category::of_failure(false, true), Category::LikelyForwarded);
        assert_eq!(Category::of_failure(false, false), Category::Unknown);
    }

    #[test]
    fn matches_a_forwarder_on_whole_labels() {
        let is_known = |host: &str| known_forwarder(&[host.to_owned()]).is_some();
        assert!(is_known("ip-10-0-0-1.us.cloud-sec-av.com"));
        assert!(!is_known("evilcloud-sec-av.com"));
        assert!(!is_known("cloud-sec-av.com.example.net"));
        assert_eq!(known_forwarder(&[]), None);
    }
}

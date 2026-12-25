//! Reverse DNS, over the JSON that DNS-over-HTTPS resolvers answer with.

use std::net::IpAddr;

use serde::Deserialize;

/// Why a lookup has no answer. The caller may try it again.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The response is not a DNS answer.
    #[error("unreadable DNS response: {0}")]
    Json(#[from] serde_json::Error),
    /// The resolver failed, with this response code.
    #[error("DNS response code {0}")]
    Status(u16),
}

/// The record types looked up here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordType {
    /// An IPv4 address.
    A,
    /// An IPv6 address.
    Aaaa,
    /// The name of an address.
    Ptr,
}

impl RecordType {
    /// The type that gives a name's addresses in `ip`'s family.
    #[must_use]
    pub const fn for_address(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::A,
            IpAddr::V6(_) => Self::Aaaa,
        }
    }

    /// Its number in the DNS.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ptr => 12,
            Self::Aaaa => 28,
        }
    }
}

/// The name that `ip`'s PTR records are at.
#[must_use]
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(ip) => {
            let mut name = String::new();
            for digit in format!("{:032x}", ip.to_bits()).chars().rev() {
                name.push(digit);
                name.push('.');
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// The records of one type in a response. A name with none gives none.
///
/// # Errors
///
/// When the response is not an answer, so the lookup is worth repeating.
pub fn answers(json: &str, record_type: RecordType) -> Result<Vec<String>, Error> {
    const NO_ERROR: u16 = 0;
    const NO_SUCH_NAME: u16 = 3;

    let response: Response = serde_json::from_str(json)?;
    match response.status {
        NO_ERROR | NO_SUCH_NAME => Ok(response
            .answer
            .into_iter()
            .filter(|answer| answer.record_type == record_type.code())
            .map(|answer| answer.data)
            .collect()),
        status => Err(Error::Status(status)),
    }
}

/// A PTR record's target as a hostname, if it is one.
#[must_use]
pub fn hostname(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let is_valid = name.len() <= 253 && name.split('.').all(is_label);
    is_valid.then_some(name)
}

fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Deserialize)]
struct Response {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "Answer", default)]
    answer: Vec<Answer>,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(rename = "type")]
    record_type: u16,
    data: String,
}

#[cfg(test)]
mod tests {
    use super::{Error, RecordType, answers, hostname, reverse_name};

    #[test]
    fn names_an_address() {
        assert_eq!(
            reverse_name("192.0.2.1".parse().unwrap()),
            "1.2.0.192.in-addr.arpa"
        );
        assert_eq!(
            reverse_name("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn follows_an_alias_to_its_records() {
        let json = r#"{"Status":0,"Answer":[
            {"name":"a","type":5,"data":"b."},{"name":"b","type":12,"data":"host.example."}]}"#;
        assert_eq!(answers(json, RecordType::Ptr).unwrap(), ["host.example."]);
    }

    #[test]
    fn no_such_name_is_an_answer_and_a_failure_is_not() {
        assert_eq!(
            answers(r#"{"Status":3}"#, RecordType::Ptr).unwrap(),
            Vec::<String>::new()
        );
        assert!(matches!(
            answers(r#"{"Status":2}"#, RecordType::Ptr),
            Err(Error::Status(2))
        ));
        assert!(matches!(
            answers("busy", RecordType::Ptr),
            Err(Error::Json(_))
        ));
    }

    #[test]
    fn a_hostname_is_checked_before_it_is_used() {
        assert_eq!(
            hostname("Mail.Example.COM.").as_deref(),
            Some("mail.example.com")
        );
        assert_eq!(hostname("bad name.example"), None);
        assert_eq!(hostname("-a.example"), None);
        assert_eq!(hostname("."), None);
    }
}

//! Says what is wrong, for the email about it.

use serde::Deserialize;

/// Something that needs a person.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Finding {
    /// What makes it one finding, however often it recurs.
    pub key: String,
    /// What went wrong.
    pub kind: Kind,
    /// The domain it is about. Empty when it is about no one domain.
    pub domain: String,
    /// The messages, sessions or files affected.
    pub count: u64,
    /// One example.
    pub detail: String,
}

/// The ways things go wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Our own mail fails DMARC.
    OwnMail,
    /// Mail servers could not reach us securely.
    Tls,
    /// Our mail passes DMARC on SPF alone.
    Dkim,
    /// A mailing service sends as us, without authorization.
    Service,
    /// Reports have stopped.
    Silence,
    /// A report could not be read.
    Unreadable,
    /// A message was given up on.
    Stuck,
}

impl Finding {
    /// What is wrong, in one line.
    #[must_use]
    pub fn title(&self) -> String {
        let Self { domain, .. } = self;
        let count = |one, many| {
            let noun = if self.count == 1 { one } else { many };
            format!("{} {noun}", self.count)
        };
        match self.kind {
            Kind::OwnMail => format!(
                "{domain}: {} failed DMARC",
                count("message of our own", "messages of our own")
            ),
            Kind::Tls => format!(
                "{domain}: {} to us failed TLS",
                count("delivery", "deliveries")
            ),
            Kind::Dkim => format!(
                "{domain}: DKIM failed on {} that passed SPF",
                count("message", "messages")
            ),
            Kind::Service => {
                format!(
                    "{domain}: a mailing service sent {} that failed DMARC",
                    count("message", "messages")
                )
            }
            Kind::Silence => "No DMARC report for two days".to_owned(),
            Kind::Unreadable => format!(
                "{} could not be read",
                count("part of a report", "parts of reports")
            ),
            Kind::Stuck => format!("Gave up on {}", count("message", "messages")),
        }
    }

    /// What it means, and what to do.
    #[must_use]
    pub const fn advice(&self) -> &'static str {
        match self.kind {
            Kind::OwnMail => {
                "The sending server is one of ours, so real mail may be rejected. Check its SPF and DKIM."
            }
            Kind::Tls => {
                "Senders may be unable to deliver. Check the mail servers' certificates, and the MTA-STS policy."
            }
            Kind::Dkim => {
                "Mail that is forwarded will fail DMARC. Check the DKIM key is published and signing is on."
            }
            Kind::Service => {
                "If this is a service we use, authorize it. If not, ignore it. It is reported once."
            }
            Kind::Silence => "Check the rua address, its DNS records, and Resend.",
            Kind::Unreadable => "Check the raw message, and whether the parser needs a fix.",
            Kind::Stuck => "Check the Worker's logs. The raw messages are still stored.",
        }
    }
}

/// The subject and text of an email about `findings`, worst first.
#[must_use]
pub fn email(mut findings: Vec<Finding>, dashboard: Option<&str>) -> (String, String) {
    findings.sort_by(|a, b| (a.kind, &a.domain).cmp(&(b.kind, &b.domain)));
    let subject = match findings.as_slice() {
        [finding] => finding.title(),
        findings => format!("{} email problems", findings.len()),
    };
    let sections = findings.iter().map(|finding| {
        let Finding { detail, .. } = finding;
        format!("{}\n{detail}\n{}", finding.title(), finding.advice())
    });
    let body = sections
        .chain(dashboard.map(str::to_owned))
        .collect::<Vec<_>>()
        .join("\n\n");
    (subject, body)
}

#[cfg(test)]
mod tests {
    use super::{Finding, Kind, email};

    fn finding(kind: Kind) -> Finding {
        Finding {
            key: "key".to_owned(),
            kind,
            domain: "example.com".to_owned(),
            count: 3,
            detail: "192.0.2.1 (mail.example.net)".to_owned(),
        }
    }

    #[test]
    fn one_finding_is_the_subject() {
        let (subject, body) = email(vec![finding(Kind::Tls)], Some("https://dash.example"));
        assert_eq!(subject, "example.com: 3 deliveries to us failed TLS");
        assert!(body.contains("192.0.2.1 (mail.example.net)"));
        assert!(body.ends_with("\n\nhttps://dash.example"));
    }

    #[test]
    fn the_worst_comes_first() {
        let (subject, body) = email(vec![finding(Kind::Stuck), finding(Kind::OwnMail)], None);
        assert_eq!(subject, "2 email problems");
        assert!(body.starts_with("example.com: 3 messages of our own failed DMARC"));
    }
}

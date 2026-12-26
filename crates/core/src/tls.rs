//! SMTP TLS reports.

use serde::{Deserialize, Serialize};

use crate::text::one_line;

/// Why a document is not a TLS report.
#[derive(Debug, thiserror::Error)]
#[error("not a TLS report: {0}")]
pub struct Error(#[from] serde_json::Error);

/// One sender's account of its connections to one or more domains.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Who sent the report.
    pub org: String,
    /// The reporter's own ID for it, unique only to that reporter.
    pub report_id: String,
    /// When the period covered begins, as RFC 3339.
    pub begin: String,
    /// When the period covered ends, as RFC 3339.
    pub end: String,
    /// Results for each policy applied.
    pub policies: Vec<Policy>,
}

/// Results under one policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Policy {
    /// The domain mail was sent to.
    pub domain: String,
    /// `sts`, `tlsa` or `no-policy-found`.
    pub kind: String,
    /// Sessions that were encrypted as the policy asks.
    pub successes: u64,
    /// Sessions that were not.
    pub failures: u64,
    /// What went wrong.
    pub details: Vec<Failure>,
}

/// Sessions that failed one way.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Failure {
    /// The kind of failure, such as `certificate-expired`.
    pub kind: String,
    /// How many sessions.
    pub sessions: u64,
    /// The sending server's address.
    pub sending_ip: Option<String>,
    /// The receiving server's address.
    pub receiving_ip: Option<String>,
    /// The receiving server's name.
    pub receiving_host: Option<String>,
    /// The reporter's error code or text.
    pub reason: Option<String>,
}

/// Reads a report.
///
/// # Errors
///
/// When `data` is not a TLS report.
pub fn parse(data: &[u8]) -> Result<Report, Error> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let wire: wire::Report = serde_json::from_slice(data)?;
    Ok(Report {
        org: one_line(&wire.organization_name),
        report_id: one_line(&wire.id),
        begin: one_line(&wire.date_range.start_datetime),
        end: one_line(&wire.date_range.end_datetime),
        policies: wire.policies.into_iter().map(Policy::from).collect(),
    })
}

impl From<wire::PolicyResult> for Policy {
    fn from(result: wire::PolicyResult) -> Self {
        Self {
            domain: one_line(&result.policy.policy_domain).to_lowercase(),
            kind: one_line(&result.policy.policy_type).to_lowercase(),
            successes: result.summary.total_successful_session_count,
            failures: result.summary.total_failure_session_count,
            details: result
                .failure_details
                .into_iter()
                .map(Failure::from)
                .collect(),
        }
    }
}

impl From<wire::FailureDetails> for Failure {
    fn from(details: wire::FailureDetails) -> Self {
        let clean = |value: Option<String>| value.as_deref().map(one_line);
        Self {
            kind: one_line(&details.result_type).to_lowercase(),
            sessions: details.failed_session_count,
            sending_ip: clean(details.sending_mta_ip),
            receiving_ip: clean(details.receiving_ip),
            receiving_host: clean(details.receiving_mx_hostname),
            reason: clean(details.failure_reason_code),
        }
    }
}

/// The JSON, as RFC 8460 section 4.4 has it.
mod wire {
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub(super) struct Report {
        pub(super) organization_name: String,
        pub(super) date_range: DateRange,
        #[serde(rename = "report-id")]
        pub(super) id: String,
        pub(super) policies: Vec<PolicyResult>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub(super) struct DateRange {
        pub(super) start_datetime: String,
        pub(super) end_datetime: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub(super) struct PolicyResult {
        pub(super) policy: Policy,
        pub(super) summary: Summary,
        #[serde(default, deserialize_with = "super::null_as_empty")]
        pub(super) failure_details: Vec<FailureDetails>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub(super) struct Policy {
        pub(super) policy_type: String,
        pub(super) policy_domain: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub(super) struct Summary {
        pub(super) total_successful_session_count: u64,
        pub(super) total_failure_session_count: u64,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub(super) struct FailureDetails {
        pub(super) result_type: String,
        pub(super) failed_session_count: u64,
        pub(super) sending_mta_ip: Option<String>,
        pub(super) receiving_ip: Option<String>,
        pub(super) receiving_mx_hostname: Option<String>,
        pub(super) failure_reason_code: Option<String>,
    }
}

fn null_as_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Option::unwrap_or_default)
}

#[cfg(test)]
mod tests {
    use super::parse;

    const REPORT: &str = r#"{
      "organization-name": "Company-X",
      "date-range": {
        "start-datetime": "2026-04-01T00:00:00Z",
        "end-datetime": "2026-04-01T23:59:59Z"
      },
      "contact-info": "sts-reporting@company-x.example",
      "report-id": "5065427c",
      "policies": [{
        "policy": {
          "policy-type": "sts",
          "policy-string": ["version: STSv1", "mode: enforce"],
          "policy-domain": "Company-Y.example",
          "mx-host": ["*.mail.company-y.example"]
        },
        "summary": {
          "total-successful-session-count": 5326,
          "total-failure-session-count": 303
        },
        "failure-details": [{
          "result-type": "certificate-expired",
          "sending-mta-ip": "2001:db8:abcd:12::1",
          "receiving-mx-hostname": "mx1.mail.company-y.example",
          "failed-session-count": 100
        }]
      }]
    }"#;

    #[test]
    fn reads_a_report() {
        let report = parse(REPORT.as_bytes()).unwrap();
        assert_eq!(
            (report.org.as_str(), report.report_id.as_str()),
            ("Company-X", "5065427c")
        );
        let policy = &report.policies[0];
        assert_eq!(
            (policy.domain.as_str(), policy.kind.as_str()),
            ("company-y.example", "sts")
        );
        assert_eq!((policy.successes, policy.failures), (5326, 303));
        assert_eq!(policy.details[0].kind, "certificate-expired");
        assert_eq!(policy.details[0].sessions, 100);
        assert_eq!(policy.details[0].receiving_ip, None);
    }

    #[test]
    fn failure_details_may_be_null() {
        let (start, _) = REPORT.split_once("\"failure-details\"").unwrap();
        let report = parse(format!("{start}\"failure-details\": null}}]}}").as_bytes()).unwrap();
        assert_eq!(report.policies[0].details, []);
    }

    #[test]
    fn refuses_other_json() {
        assert!(parse(b"{}").is_err());
    }
}

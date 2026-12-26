//! What the pages show, as the database has it.

use email_reports_core::Problem;
use email_reports_core::alert::Finding;
use email_reports_core::category::Category;
use email_reports_core::dmarc::{DkimAuth, Override, SpfAuth};
use email_reports_core::tls::Failure;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer};

use crate::Filter;

/// The categories that are failures, in the order they are drawn.
pub(crate) const FAILURES: [Category; 3] = [
    Category::Unknown,
    Category::KnownForwarder,
    Category::LikelyForwarded,
];

/// Everything on the first page.
#[derive(Clone, Debug, Default)]
pub struct Overview {
    /// Every domain with a report, for the filter.
    pub domains: Vec<String>,
    /// What needs a person.
    pub findings: Vec<Finding>,
    /// Messages by day and category, oldest first. Has every day.
    pub days: Vec<Day>,
    /// Each domain's results.
    pub results: Vec<Domain>,
    /// The addresses that failed, most messages first.
    pub senders: Vec<Sender>,
    /// The latest reports.
    pub reports: Vec<Report>,
    /// What could not be read, newest first, with its message.
    pub problems: Vec<(String, Problem)>,
    /// When the last DMARC report came, as `2026-12-25`.
    pub last_report: Option<String>,
}

/// One day's messages.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Day {
    /// The date, as `2026-12-25`.
    pub date: String,
    /// Messages that passed.
    pub pass: u64,
    /// Messages from known forwarders.
    pub known_forwarder: u64,
    /// Our messages, relayed.
    pub likely_forwarded: u64,
    /// Messages from anyone else.
    pub unknown: u64,
}

/// One domain's results.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Domain {
    /// The domain.
    pub domain: String,
    /// Messages sent as it.
    pub messages: u64,
    /// How many of them passed DMARC.
    pub passed: u64,
    /// How many failed, from no known forwarder.
    pub unknown: u64,
    /// Encrypted sessions to it.
    pub tls_successes: u64,
    /// Sessions to it that failed.
    pub tls_failures: u64,
}

/// One address's mail of one category, as one domain.
#[derive(Clone, Debug, Deserialize)]
pub struct Sender {
    /// The address.
    pub ip: String,
    /// Its confirmed name.
    pub hostname: Option<String>,
    /// The known forwarder it belongs to.
    pub vendor: Option<String>,
    /// The domain it sent as.
    pub domain: String,
    /// What its mail is. Absent until it is looked up.
    pub category: Option<Category>,
    /// How many messages.
    pub count: u64,
    /// How many of them were delivered.
    pub delivered: u64,
    /// The last day it was seen.
    pub last: String,
}

/// A list of senders.
#[derive(Clone, Debug, Default)]
pub struct Senders {
    /// Every domain with a report, for the filter.
    pub domains: Vec<String>,
    /// Whether those that only passed are left out.
    pub only_failures: bool,
    /// The senders, most messages first.
    pub senders: Vec<Sender>,
}

/// One address.
#[derive(Clone, Debug, Default)]
pub struct SenderDetail {
    /// The address.
    pub ip: String,
    /// Its messages by day.
    pub days: Vec<Day>,
    /// Its records, newest first.
    pub records: Vec<Record>,
}

/// What a report is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    /// Who sent mail as us.
    Dmarc,
    /// Whether mail to us was encrypted.
    Tls,
}

impl ReportKind {
    /// The name it is stored under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dmarc => "dmarc",
            Self::Tls => "tls",
        }
    }
}

/// One report.
#[derive(Clone, Debug, Deserialize)]
pub struct Report {
    /// Our ID for it.
    pub id: String,
    /// The message it came in.
    pub message_id: String,
    /// What it is about.
    pub kind: ReportKind,
    /// Who sent it.
    pub org: String,
    /// The domains it is about.
    pub domain: String,
    /// The reporter's ID for it.
    pub report_id: Option<String>,
    /// The day it is about, as `2026-12-25`.
    pub day: String,
    /// When the time it covers begins, as `2026-12-25 00:00`.
    pub begin: Option<String>,
    /// When the time it covers ends.
    pub end: Option<String>,
    /// When it came.
    pub received: String,
    /// Messages or sessions in it.
    pub total: u64,
    /// How many of them failed.
    pub failed: u64,
}

/// Which reports to list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    /// The domain and period.
    pub filter: Filter,
    /// The one kind shown, if not both.
    pub kind: Option<ReportKind>,
    /// The one day shown, if not all.
    pub day: Option<String>,
    /// Whether those without a failure are left out.
    pub only_failures: bool,
    /// Which page, from 0.
    pub page: u16,
}

/// A page of the list of reports.
#[derive(Clone, Debug, Default)]
pub struct Reports {
    /// Every domain with a report, for the filter.
    pub domains: Vec<String>,
    /// The reports, newest first.
    pub reports: Vec<Report>,
    /// Whether there is another page.
    pub has_more: bool,
}

/// A batch of messages from one address, all with one outcome.
#[derive(Clone, Debug, Deserialize)]
pub struct Record {
    /// Our ID for the report it is in.
    pub report_id: String,
    /// Who sent the report.
    pub org: String,
    /// The day it is about.
    pub day: String,
    /// The sending address.
    pub ip: String,
    /// The address's confirmed names.
    #[serde(deserialize_with = "json")]
    pub hostnames: Vec<String>,
    /// The known forwarder it belongs to.
    pub vendor: Option<String>,
    /// The domain it was sent as.
    pub domain: String,
    /// The policy that applied.
    pub policy: String,
    /// How many messages.
    pub count: u64,
    /// What the receiver did with them.
    pub disposition: String,
    /// The aligned DKIM verdict.
    pub dkim: String,
    /// The aligned SPF verdict.
    pub spf: String,
    /// What the mail is. Absent until the address is looked up.
    pub category: Option<Category>,
    /// Each DKIM signature found.
    #[serde(deserialize_with = "json")]
    pub dkim_auth: Vec<DkimAuth>,
    /// Each SPF check made.
    #[serde(deserialize_with = "json")]
    pub spf_auth: Vec<SpfAuth>,
    /// Why the receiver departed from the policy.
    #[serde(deserialize_with = "json")]
    pub overrides: Vec<Override>,
}

/// TLS results under one policy.
#[derive(Clone, Debug, Deserialize)]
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
    #[serde(deserialize_with = "json")]
    pub details: Vec<Failure>,
}

impl Day {
    pub(crate) const fn of(&self, category: Category) -> u64 {
        match category {
            Category::Pass => self.pass,
            Category::KnownForwarder => self.known_forwarder,
            Category::LikelyForwarded => self.likely_forwarded,
            Category::Unknown => self.unknown,
        }
    }

    pub(crate) fn failures(&self) -> u64 {
        FAILURES.iter().map(|category| self.of(*category)).sum()
    }
}

/// Reads a column of JSON. A null is an empty list.
fn json<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    Option::<String>::deserialize(deserializer)?.map_or_else(
        || Ok(Vec::new()),
        |text| serde_json::from_str(&text).map_err(D::Error::custom),
    )
}

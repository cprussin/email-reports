//! Finds what needs a person.

use email_reports_core::alert::Finding;
use serde::Deserialize;
use worker::d1::D1Type;
use worker::{Env, Result};

use crate::DATABASE;

const FINDINGS: &str = include_str!("findings.sql");

/// Services that send mail for others, by the domain their servers are under.
/// Most spoofed mail comes from elsewhere, so these are more likely a service
/// someone forgot to authorize.
const MAILING_SERVICES: &[&str] = &[
    "amazonses.com",
    "createsend.com",
    "exacttarget.com",
    "hubspotemail.net",
    "mailgun.net",
    "mandrillapp.com",
    "mcdlv.net",
    "mcsv.net",
    "mtasv.net",
    "rsgsv.net",
    "salesforce.com",
    "sendgrid.net",
    "sparkpostmail.com",
    "zendesk.com",
];

/// A finding, and whether to email about it.
#[derive(Deserialize)]
pub(crate) struct Row {
    #[serde(flatten)]
    pub(crate) finding: Finding,
    /// 1 or 0, as SQLite has no booleans.
    pub(crate) is_due: u8,
}

/// Everything wrong in the last 7 days.
pub(crate) async fn list(env: &Env) -> Result<Vec<Row>> {
    let senders: Vec<_> = env
        .var("OWN_SENDERS")?
        .to_string()
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let services: Vec<_> = MAILING_SERVICES
        .iter()
        .filter(|service| !senders.iter().any(|sender| sender == *service))
        .collect();
    env.d1(DATABASE)?
        .prepare(FINDINGS)
        .bind_refs(&[
            D1Type::Text(&serde_json::to_string(&senders)?),
            D1Type::Text(&serde_json::to_string(&services)?),
        ])?
        .all()
        .await?
        .results()
}

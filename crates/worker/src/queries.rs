//! Reads what the dashboard shows.

use email_reports_core::Problem;
use email_reports_dashboard::{
    Day, Domain, Filter, Listing, Overview, Policy, Record, Report, ReportKind, Reports, Sender,
    SenderDetail, Senders,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use worker::d1::{D1Database, D1Type};
use worker::{Env, Result};

use crate::{DATABASE, findings};

/// Rows in the first page's lists.
const PREVIEW: i32 = 8;

const MAX_SENDERS: i32 = 200;

const PAGE: i32 = 50;

const NAMES: &str = "SELECT domain FROM dmarc_records
UNION SELECT domain FROM tls_policies ORDER BY domain";

const PROBLEMS: &str = "SELECT problems.message_id,
  date(messages.received_at, 'unixepoch') || ' ' || problems.label AS label,
  problems.reason
FROM problems INNER JOIN messages ON problems.message_id = messages.id
ORDER BY messages.received_at DESC LIMIT 20";

const LAST_REPORT: &str = "SELECT date(max(messages.received_at), 'unixepoch') AS at
FROM dmarc_reports
INNER JOIN messages ON dmarc_reports.message_id = messages.id";

#[derive(Deserialize)]
struct Name {
    domain: String,
}

#[derive(Deserialize)]
struct Unread {
    message_id: String,
    #[serde(flatten)]
    problem: Problem,
}

#[derive(Deserialize)]
struct LastReport {
    at: Option<String>,
}

/// A report, with what is in it.
pub(crate) enum Contents {
    Dmarc(Report, Vec<Record>),
    Tls(Report, Vec<Policy>),
}

pub(crate) async fn overview(env: &Env, filter: &Filter) -> Result<Overview> {
    let database = env.d1(DATABASE)?;
    let last_report: Vec<LastReport> = rows(&database, LAST_REPORT, &[]).await?;
    let problems: Vec<Unread> = rows(&database, PROBLEMS, &[]).await?;
    Ok(Overview {
        domains: names(&database).await?,
        findings: findings::list(env)
            .await?
            .into_iter()
            .map(|row| row.finding)
            .collect(),
        days: days(&database, filter, None).await?,
        results: rows::<Domain>(
            &database,
            include_str!("queries/domains.sql"),
            &[D1Type::Integer(filter.days.into()), domain(filter)],
        )
        .await?,
        senders: list_senders(&database, filter, true, PREVIEW).await?,
        reports: list_reports(&database, &listing(filter), PREVIEW).await?,
        problems: problems
            .into_iter()
            .map(|unread| (unread.message_id, unread.problem))
            .collect(),
        last_report: last_report.into_iter().find_map(|row| row.at),
    })
}

pub(crate) async fn reports(env: &Env, listing: &Listing) -> Result<Reports> {
    let database = env.d1(DATABASE)?;
    // One more than fits, to see whether there is another page.
    let mut reports = list_reports(&database, listing, PAGE.saturating_add(1)).await?;
    let page = usize::try_from(PAGE).unwrap_or_default();
    let has_more = reports.len() > page;
    reports.truncate(page);
    Ok(Reports {
        domains: names(&database).await?,
        reports,
        has_more,
    })
}

/// The report with this ID, if there is one.
pub(crate) async fn report(env: &Env, id: &str) -> Result<Option<Contents>> {
    let database = env.d1(DATABASE)?;
    let found: Vec<Report> = rows(
        &database,
        include_str!("queries/report.sql"),
        &[D1Type::Text(id)],
    )
    .await?;
    let Some(report) = found.into_iter().next() else {
        return Ok(None);
    };
    Ok(Some(match report.kind {
        ReportKind::Dmarc => {
            let parameters = [D1Type::Text(id), D1Type::Null, D1Type::Null];
            let sql = include_str!("queries/records.sql");
            Contents::Dmarc(report, rows(&database, sql, &parameters).await?)
        }
        ReportKind::Tls => {
            let sql = include_str!("queries/policies.sql");
            Contents::Tls(report, rows(&database, sql, &[D1Type::Text(id)]).await?)
        }
    }))
}

pub(crate) async fn senders(env: &Env, filter: &Filter, only_failures: bool) -> Result<Senders> {
    let database = env.d1(DATABASE)?;
    Ok(Senders {
        domains: names(&database).await?,
        only_failures,
        senders: list_senders(&database, filter, only_failures, MAX_SENDERS).await?,
    })
}

pub(crate) async fn sender(env: &Env, filter: &Filter, ip: &str) -> Result<SenderDetail> {
    let database = env.d1(DATABASE)?;
    let parameters = [
        D1Type::Null,
        D1Type::Text(ip),
        D1Type::Integer(filter.days.into()),
    ];
    Ok(SenderDetail {
        ip: ip.to_owned(),
        days: days(&database, filter, Some(ip)).await?,
        records: rows(&database, include_str!("queries/records.sql"), &parameters).await?,
    })
}

/// Every domain with a report.
async fn names(database: &D1Database) -> Result<Vec<String>> {
    let names: Vec<Name> = rows(database, NAMES, &[]).await?;
    Ok(names.into_iter().map(|name| name.domain).collect())
}

async fn days(database: &D1Database, filter: &Filter, ip: Option<&str>) -> Result<Vec<Day>> {
    let parameters = [
        D1Type::Integer(filter.days.into()),
        domain(filter),
        ip.map_or(D1Type::Null, D1Type::Text),
    ];
    rows(database, include_str!("queries/days.sql"), &parameters).await
}

async fn list_senders(
    database: &D1Database,
    filter: &Filter,
    only_failures: bool,
    most: i32,
) -> Result<Vec<Sender>> {
    let parameters = [
        D1Type::Integer(filter.days.into()),
        domain(filter),
        D1Type::Integer(only_failures.into()),
        D1Type::Integer(most),
    ];
    rows(database, include_str!("queries/senders.sql"), &parameters).await
}

async fn list_reports(database: &D1Database, listing: &Listing, most: i32) -> Result<Vec<Report>> {
    let parameters = [
        D1Type::Integer(listing.filter.days.into()),
        domain(&listing.filter),
        listing
            .kind
            .map_or(D1Type::Null, |kind| D1Type::Text(kind.as_str())),
        listing.day.as_deref().map_or(D1Type::Null, D1Type::Text),
        D1Type::Integer(listing.only_failures.into()),
        D1Type::Integer(most),
        D1Type::Integer(PAGE.saturating_mul(listing.page.into())),
    ];
    rows(database, include_str!("queries/reports.sql"), &parameters).await
}

fn listing(filter: &Filter) -> Listing {
    Listing {
        filter: filter.clone(),
        ..Listing::default()
    }
}

fn domain(filter: &Filter) -> D1Type<'_> {
    filter.domain.as_deref().map_or(D1Type::Null, D1Type::Text)
}

async fn rows<T: DeserializeOwned>(
    database: &D1Database,
    sql: &str,
    parameters: &[D1Type<'_>],
) -> Result<Vec<T>> {
    database
        .prepare(sql)
        .bind_refs(parameters)?
        .all()
        .await?
        .results()
}

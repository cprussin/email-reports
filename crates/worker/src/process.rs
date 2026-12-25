//! Reads the reports out of collected mail, into D1.

use email_reports_core::category::Category;
use email_reports_core::message::{self, Contents};
use email_reports_core::{Problem, dmarc, tls};
use serde::{Deserialize, Serialize};
use worker::d1::{D1Database, D1PreparedStatement, D1Type};
use worker::{Env, Error, Result};

use crate::{DATABASE, RAW, raw_key};

/// Most messages read in a run.
const MAX_READ: i32 = 10;

/// Tries before a message is given up on.
const MAX_ATTEMPTS: i32 = 5;

/// Records in one statement. D1 takes at most 2 MB of text at a time.
const CHUNK: usize = 500;

#[derive(Deserialize)]
struct Id {
    id: String,
}

/// A DMARC record, sorted already if that takes no lookup.
#[derive(Serialize)]
struct Row<'a> {
    #[serde(flatten)]
    record: &'a dmarc::Record,
    category: Option<Category>,
}

/// Reads the oldest unread messages.
pub(crate) async fn run(env: &Env) -> Result<()> {
    let database = env.d1(DATABASE)?;
    let messages: Vec<Id> = database
        .prepare(
            "SELECT id FROM messages
            WHERE processed_at IS NULL AND attempts < ?1
            ORDER BY received_at LIMIT ?2",
        )
        .bind_refs(&[D1Type::Integer(MAX_ATTEMPTS), D1Type::Integer(MAX_READ)])?
        .all()
        .await?
        .results()?;

    let mut failures = Vec::new();
    for Id { id } in messages {
        if let Err(error) = read(env, &database, &id).await {
            failures.push(format!("{id}: {error}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Error::RustError(failures.join("\n")))
    }
}

async fn read(env: &Env, database: &D1Database, id: &str) -> Result<()> {
    database
        .prepare("UPDATE messages SET attempts = attempts + 1 WHERE id = ?1")
        .bind_refs([&D1Type::Text(id)])?
        .run()
        .await?;
    let object = env.bucket(RAW)?.get(raw_key(id)).execute().await?;
    let raw = object
        .as_ref()
        .and_then(worker::Object::body)
        .ok_or_else(|| Error::RustError("not in R2".to_owned()))?
        .bytes()
        .await?;

    let Contents {
        dmarc,
        tls,
        problems,
    } = message::read(&raw);
    let mut statements = vec![
        insert_problems(database, id, &problems)?,
        database
            .prepare("UPDATE messages SET processed_at = unixepoch() WHERE id = ?1")
            .bind_refs([&D1Type::Text(id)])?,
    ];
    for (index, report) in dmarc.iter().enumerate() {
        let report_id = format!("{id}/dmarc/{index}");
        statements.push(insert_dmarc_report(database, id, &report_id, report)?);
        for records in report.records.chunks(CHUNK) {
            statements.push(insert_dmarc_records(database, &report_id, records)?);
        }
    }
    for (index, report) in tls.iter().enumerate() {
        let report_id = format!("{id}/tls/{index}");
        statements.push(insert_tls_report(database, id, &report_id, report)?);
        statements.push(insert_tls_policies(database, &report_id, &report.policies)?);
    }
    // One transaction, so a message is stored whole or tried again.
    database.batch(statements).await?;
    Ok(())
}

fn insert_problems(
    database: &D1Database,
    message_id: &str,
    problems: &[Problem],
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO problems (message_id, label, reason)
            SELECT ?1, value ->> 'label', value ->> 'reason' FROM json_each(?2)",
        )
        .bind_refs(&[
            D1Type::Text(message_id),
            D1Type::Text(&serde_json::to_string(problems)?),
        ])
}

fn insert_dmarc_report(
    database: &D1Database,
    message_id: &str,
    id: &str,
    report: &dmarc::Report,
) -> Result<D1PreparedStatement> {
    // JSON, because D1 takes numbers only as i32 or f64.
    let range = serde_json::to_string(&(report.begin, report.end))?;
    database
        .prepare(
            "INSERT OR IGNORE INTO dmarc_reports
              (id, message_id, org, report_id, domain, begin_at, end_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6 ->> 0, ?6 ->> 1)",
        )
        .bind_refs(&[
            D1Type::Text(id),
            D1Type::Text(message_id),
            D1Type::Text(&report.org),
            report
                .report_id
                .as_deref()
                .map_or(D1Type::Null, D1Type::Text),
            D1Type::Text(&report.domain),
            D1Type::Text(&range),
        ])
}

/// Stores nothing if the report was a repeat, and so has no row.
fn insert_dmarc_records(
    database: &D1Database,
    report_id: &str,
    records: &[dmarc::Record],
) -> Result<D1PreparedStatement> {
    let rows: Vec<_> = records
        .iter()
        .map(|record| Row {
            record,
            category: record.passed().then_some(Category::Pass),
        })
        .collect();
    database
        .prepare(
            "INSERT INTO dmarc_records
              (report_id, domain, policy, ip, count, disposition, dkim, spf,
              aligned_dkim, dkim_auth, spf_auth, overrides, category)
            SELECT ?1, value ->> 'domain', value ->> 'policy', value ->> 'ip',
              value ->> 'count', value ->> 'disposition', value ->> 'dkim',
              value ->> 'spf', value ->> 'aligned_dkim', value -> 'dkim_auth',
              value -> 'spf_auth', value -> 'overrides', value ->> 'category'
            FROM json_each(?2)
            WHERE EXISTS (SELECT 1 FROM dmarc_reports WHERE id = ?1)",
        )
        .bind_refs(&[
            D1Type::Text(report_id),
            D1Type::Text(&serde_json::to_string(&rows)?),
        ])
}

fn insert_tls_report(
    database: &D1Database,
    message_id: &str,
    id: &str,
    report: &tls::Report,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "INSERT OR IGNORE INTO tls_reports
              (id, message_id, org, report_id, begin_at, end_at)
            VALUES (?1, ?2, ?3, ?4, unixepoch(?5), unixepoch(?6))",
        )
        .bind_refs(&[
            D1Type::Text(id),
            D1Type::Text(message_id),
            D1Type::Text(&report.org),
            D1Type::Text(&report.report_id),
            D1Type::Text(&report.begin),
            D1Type::Text(&report.end),
        ])
}

/// Stores nothing if the report was a repeat, and so has no row.
fn insert_tls_policies(
    database: &D1Database,
    report_id: &str,
    policies: &[tls::Policy],
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO tls_policies
              (report_id, domain, kind, successes, failures, details)
            SELECT ?1, value ->> 'domain', value ->> 'kind',
              value ->> 'successes', value ->> 'failures', value -> 'details'
            FROM json_each(?2)
            WHERE EXISTS (SELECT 1 FROM tls_reports WHERE id = ?1)",
        )
        .bind_refs(&[
            D1Type::Text(report_id),
            D1Type::Text(&serde_json::to_string(policies)?),
        ])
}

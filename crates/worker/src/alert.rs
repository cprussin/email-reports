//! Emails about whatever needs a person.

use email_reports_core::alert::{Finding, email};
use serde_json::json;
use worker::d1::D1Type;
use worker::{Env, Result, Url};

use crate::{DATABASE, findings, http};

const API: &str = "https://api.resend.com/emails";

/// Sends one email about every finding that is new, or due to be repeated.
pub(crate) async fn run(env: &Env) -> Result<()> {
    let findings: Vec<Finding> = findings::list(env)
        .await?
        .into_iter()
        .filter(|row| row.is_due == 1)
        .map(|row| row.finding)
        .collect();
    if findings.is_empty() {
        return Ok(());
    }

    let keys: Vec<_> = findings.iter().map(|finding| &finding.key).collect();
    let keys = serde_json::to_string(&keys)?;
    send(env, findings).await?;
    env.d1(DATABASE)?
        .prepare(
            "INSERT INTO alerts (key, notified_at)
            SELECT value, unixepoch() FROM json_each(?1) WHERE true
            ON CONFLICT (key) DO UPDATE SET notified_at = excluded.notified_at",
        )
        .bind_refs([&D1Type::Text(&keys)])?
        .run()
        .await?;
    Ok(())
}

async fn send(env: &Env, findings: Vec<Finding>) -> Result<()> {
    let dashboard = env.var("DASHBOARD_URL").ok().map(|url| url.to_string());
    let (subject, text) = email(findings, dashboard.as_deref());
    let body = json!({
        "from": env.var("ALERT_FROM")?.to_string(),
        "to": [env.var("ALERT_TO")?.to_string()],
        "subject": subject,
        "text": text,
    });
    let authorization = format!("Bearer {}", env.secret("RESEND_API_KEY")?);
    http::post(
        &Url::parse(API)?,
        &[
            ("authorization", &authorization),
            ("content-type", "application/json"),
        ],
        &body.to_string(),
    )
    .await?;
    Ok(())
}

//! Serves the dashboard.

use email_reports_core::Problem;
use email_reports_dashboard::{
    Data, Day, Filter, PERIODS, Refusal, STYLE, Source, Tls, render, render_login,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use worker::d1::{D1Database, D1Type};
use worker::{Env, Method, Request, Response, Result, Url};

use crate::{DATABASE, findings, login};

const DEFAULT_DAYS: u16 = 30;

/// No script runs, nothing outside loads, and no other site can frame it.
const POLICY: &str = "default-src 'none'; style-src 'self'; form-action 'self'; \
    base-uri 'none'; frame-ancestors 'none'";

/// Records in the filter, with the day each is about. Every query takes the
/// days in ?1 and the domain in ?2.
const RECORDS: &str = "WITH records AS (
  SELECT dmarc_records.*,
    date(coalesce(dmarc_reports.begin_at, messages.received_at), 'unixepoch') AS day
  FROM dmarc_records
  INNER JOIN dmarc_reports ON dmarc_records.report_id = dmarc_reports.id
  INNER JOIN messages ON dmarc_reports.message_id = messages.id
  WHERE day > date('now', '-' || ?1 || ' days')
    AND (?2 IS NULL OR dmarc_records.domain = ?2)
)";

const DAYS: &str = ", days (date) AS (
  SELECT date('now', '-' || (?1 - 1) || ' days')
  UNION ALL
  SELECT date(date, '+1 day') FROM days WHERE date < date('now')
)
SELECT date,
  coalesce(sum(count) FILTER (WHERE category = 'pass'), 0) AS pass,
  coalesce(sum(count) FILTER (WHERE category = 'known_forwarder'), 0) AS known_forwarder,
  coalesce(sum(count) FILTER (WHERE category = 'likely_forwarded'), 0) AS likely_forwarded,
  coalesce(sum(count) FILTER (
    WHERE records.day IS NOT NULL AND (category = 'unknown' OR category IS NULL)
  ), 0) AS unknown
FROM days LEFT JOIN records ON records.day = days.date
GROUP BY date ORDER BY date";

const SOURCES: &str = "
SELECT ip, max(hostnames ->> 0) AS hostname, max(vendor) AS vendor, domain,
  category, sum(count) AS count,
  coalesce(sum(count) FILTER (WHERE disposition = 'none'), 0) AS delivered,
  max(day) AS last
FROM records
WHERE category IS NOT 'pass'
GROUP BY ip, domain, category
ORDER BY sum(count) DESC, ip LIMIT 100";

const TLS: &str = "SELECT domain, sum(successes) AS successes,
  sum(failures) AS failures,
  (SELECT group_concat(DISTINCT detail.value ->> 'kind')
    FROM tls_policies AS other, json_each(other.details) AS detail
    INNER JOIN tls_reports ON other.report_id = tls_reports.id
    INNER JOIN messages ON tls_reports.message_id = messages.id
    WHERE other.domain = tls_policies.domain
      AND messages.received_at > unixepoch() - ?1 * 86400) AS kinds
FROM tls_policies
INNER JOIN tls_reports ON tls_policies.report_id = tls_reports.id
INNER JOIN messages ON tls_reports.message_id = messages.id
WHERE messages.received_at > unixepoch() - ?1 * 86400
  AND (?2 IS NULL OR domain = ?2)
GROUP BY domain ORDER BY domain";

const DOMAINS: &str = "SELECT domain FROM dmarc_records
UNION SELECT domain FROM tls_policies ORDER BY domain";

const PROBLEMS: &str = "SELECT date(messages.received_at, 'unixepoch') || ' '
    || problems.message_id || ' ' || problems.label AS label, problems.reason
FROM problems INNER JOIN messages ON problems.message_id = messages.id
ORDER BY messages.received_at DESC LIMIT 20";

const LAST_REPORT: &str = "SELECT date(max(messages.received_at), 'unixepoch') AS at
FROM dmarc_reports
INNER JOIN messages ON dmarc_reports.message_id = messages.id";

#[derive(Deserialize)]
struct Domain {
    domain: String,
}

#[derive(Deserialize)]
struct LastReport {
    at: Option<String>,
}

/// Answers a request. Those not logged in get only the login page.
pub(crate) async fn serve(request: &Request, env: &Env) -> Result<Response> {
    let mut response = respond(request, env).await?;
    let headers = response.headers_mut();
    headers.set("cache-control", "private, no-store")?;
    headers.set("content-security-policy", POLICY)?;
    headers.set("referrer-policy", "no-referrer")?;
    headers.set("x-content-type-options", "nosniff")?;
    Ok(response)
}

async fn respond(request: &Request, env: &Env) -> Result<Response> {
    let url = request.url()?;
    match (request.method(), url.path()) {
        (Method::Get, "/style.css") => {
            let response = Response::ok(STYLE)?;
            response.headers().set("content-type", "text/css")?;
            Ok(response)
        }
        (Method::Get, "/login") => {
            let (to, cookie) = login::start(&url, env)?;
            redirect(to.as_str(), &cookie)
        }
        (Method::Get, login::CALLBACK) => match login::finish(request, &url, env).await? {
            Ok(cookie) => redirect("/", &cookie),
            Err(refusal) => login_page(Some(&refusal)),
        },
        (Method::Post, "/logout") => redirect("/", &login::log_out()),
        _ if !login::is_logged_in(request, env)? => login_page(None),
        (Method::Get, "/") => {
            let filter = filter(&url);
            Response::from_html(render(&filter, &load(env, &filter).await?))
        }
        _ => Response::error("Not found", 404),
    }
}

fn login_page(refusal: Option<&Refusal>) -> Result<Response> {
    Ok(Response::from_html(render_login(refusal))?.with_status(401))
}

fn redirect(to: &str, cookie: &str) -> Result<Response> {
    let response = Response::empty()?.with_status(303);
    response.headers().set("location", to)?;
    response.headers().set("set-cookie", cookie)?;
    Ok(response)
}

fn filter(url: &Url) -> Filter {
    let value = |name| {
        url.query_pairs()
            .find(|(key, value)| key == name && !value.is_empty())
            .map(|(_, value)| value.into_owned())
    };
    Filter {
        days: value("days")
            .and_then(|days| days.parse().ok())
            .filter(|days| PERIODS.contains(days))
            .unwrap_or(DEFAULT_DAYS),
        domain: value("domain"),
    }
}

async fn load(env: &Env, filter: &Filter) -> Result<Data> {
    let database = env.d1(DATABASE)?;
    let domains: Vec<Domain> = rows(&database, DOMAINS, &[]).await?;
    let last_report: Vec<LastReport> = rows(&database, LAST_REPORT, &[]).await?;
    let parameters = [
        D1Type::Integer(filter.days.into()),
        filter.domain.as_deref().map_or(D1Type::Null, D1Type::Text),
    ];
    Ok(Data {
        domains: domains.into_iter().map(|row| row.domain).collect(),
        findings: findings::list(env)
            .await?
            .into_iter()
            .map(|row| row.finding)
            .collect(),
        days: rows::<Day>(&database, &format!("{RECORDS}{DAYS}"), &parameters).await?,
        sources: rows::<Source>(&database, &format!("{RECORDS}{SOURCES}"), &parameters).await?,
        tls: rows::<Tls>(&database, TLS, &parameters).await?,
        problems: rows::<Problem>(&database, PROBLEMS, &[]).await?,
        last_report: last_report.into_iter().find_map(|row| row.at),
    })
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

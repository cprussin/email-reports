//! Copies the mail Resend receives into R2, unread.
//!
//! Polls rather than taking a webhook: no public endpoint, and a run that
//! fails is made up by the next.

use std::collections::HashSet;

use serde::Deserialize;
use worker::d1::D1Type;
use worker::{Env, Error, HttpMetadata, Result, Url, console_log};

use crate::{DATABASE, RAW, http, raw_key};

const API: &str = "https://api.resend.com/emails/receiving";

const LOOKBACK_MS: f64 = 7.0 * 24.0 * 60.0 * 60.0 * 1000.0;

const PAGE_SIZE: &str = "100";

/// Most pages listed in a run, at one request each.
const MAX_PAGES: usize = 10;

/// Most messages copied in a run, at two requests each.
const MAX_COPIED: usize = 10;

#[derive(Deserialize)]
struct Page {
    has_more: bool,
    data: Vec<Listed>,
}

#[derive(Deserialize)]
struct Listed {
    id: String,
    created_at: String,
    to: Vec<String>,
    received_for: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Email {
    raw: Option<Raw>,
}

#[derive(Deserialize)]
struct Raw {
    download_url: String,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

/// Copies new mail. `now` is in milliseconds.
pub(crate) async fn run(env: &Env, now: f64) -> Result<()> {
    let api_key = env.secret("RESEND_API_KEY")?.to_string();
    let domain = env.var("REPORT_DOMAIN")?.to_string().to_lowercase();

    let new: Vec<_> = unseen(env, list(&api_key, now).await?)
        .await?
        .into_iter()
        .filter(|email| email.is_to(&domain))
        .collect();

    // The rest wait for the next run. One bad message must not hold up the
    // others.
    let mut failures = Vec::new();
    for email in new.iter().take(MAX_COPIED) {
        if let Err(error) = copy(env, &api_key, email).await {
            failures.push(format!("{}: {error}", email.id));
        }
    }
    console_log!(
        "copied {} of {}",
        new.len().min(MAX_COPIED).saturating_sub(failures.len()),
        new.len()
    );
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Error::RustError(failures.join("\n")))
    }
}

impl Listed {
    fn is_to(&self, domain: &str) -> bool {
        self.to
            .iter()
            .chain(self.received_for.iter().flatten())
            .any(|address| {
                let address = address.to_lowercase();
                address
                    .trim_end_matches('>')
                    .rsplit_once('@')
                    .is_some_and(|(_, host)| host == domain)
            })
    }
}

/// Mail received in the lookback, newest first.
async fn list(api_key: &str, now: f64) -> Result<Vec<Listed>> {
    let since = worker::js_sys::Date::new(&(now - LOOKBACK_MS).into())
        .to_iso_string()
        .as_string()
        .unwrap_or_default();
    let mut emails: Vec<Listed> = Vec::new();
    for _ in 0..MAX_PAGES {
        let mut url = Url::parse(API)?;
        url.query_pairs_mut()
            .append_pair("start_date", &since)
            .append_pair("limit", PAGE_SIZE)
            .extend_pairs(emails.last().map(|email| ("after", email.id.as_str())));
        let page: Page = get_json(&url, api_key).await?;
        let is_last = !page.has_more || page.data.is_empty();
        emails.extend(page.data);
        if is_last {
            return Ok(emails);
        }
    }
    Err(Error::RustError(format!(
        "more than {MAX_PAGES} pages of mail"
    )))
}

/// The emails with no row in `messages`.
async fn unseen(env: &Env, emails: Vec<Listed>) -> Result<Vec<Listed>> {
    let ids: Vec<_> = emails.iter().map(|email| email.id.as_str()).collect();
    let ids = serde_json::to_string(&ids)?;
    let seen: HashSet<_> = env
        .d1(DATABASE)?
        .prepare("SELECT id FROM messages WHERE id IN (SELECT value FROM json_each(?1))")
        .bind_refs([&D1Type::Text(&ids)])?
        .all()
        .await?
        .results::<Id>()?
        .into_iter()
        .map(|row| row.id)
        .collect();
    Ok(emails
        .into_iter()
        .filter(|email| !seen.contains(&email.id))
        .collect())
}

async fn copy(env: &Env, api_key: &str, email: &Listed) -> Result<()> {
    let mut url = Url::parse(API)?;
    url.path_segments_mut()
        .map_err(|()| Error::RustError("URL has no path".to_owned()))?
        .push(&email.id);
    let Email { raw } = get_json(&url, api_key).await?;
    let raw = raw.ok_or_else(|| Error::RustError("Resend has no raw message".to_owned()))?;

    // The URL carries its own signature, so it does not get the API key.
    let message = http::get(&Url::parse(&raw.download_url)?, &[])
        .await?
        .bytes()
        .await?;
    env.bucket(RAW)?
        .put(raw_key(&email.id), message)
        .http_metadata(HttpMetadata {
            content_type: Some("message/rfc822".to_owned()),
            ..HttpMetadata::default()
        })
        .execute()
        .await?;

    // Last, so that a message with a row is always in R2.
    env.d1(DATABASE)?
        .prepare("INSERT INTO messages (id, received_at) VALUES (?1, coalesce(unixepoch(?2), unixepoch()))")
        .bind_refs(&[D1Type::Text(&email.id), D1Type::Text(&email.created_at)])?
        .run()
        .await?;
    Ok(())
}

async fn get_json<T: serde::de::DeserializeOwned>(url: &Url, api_key: &str) -> Result<T> {
    let authorization = format!("Bearer {api_key}");
    http::get(url, &[("authorization", &authorization)])
        .await?
        .json()
        .await
}

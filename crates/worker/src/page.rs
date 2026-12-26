//! Serves the dashboard.

use email_reports_dashboard::{
    Filter, ICON, Listing, PERIODS, Refusal, ReportKind, STYLE, render_dmarc, render_login,
    render_missing, render_overview, render_reports, render_sender, render_senders, render_tls,
};
use worker::{Env, Method, Request, Response, Result, Url};

use crate::queries::{self, Contents};
use crate::{RAW, login, raw_key};

/// No script runs, nothing outside loads, and no other site can frame it.
const POLICY: &str = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; \
    base-uri 'none'; frame-ancestors 'none'";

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
        (Method::Get, "/style.css") => typed(Response::ok(STYLE)?, "text/css"),
        (Method::Get, "/icon.svg") => typed(Response::ok(ICON)?, "image/svg+xml"),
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
        (Method::Get, path) => show(path, &url, env).await,
        _ => missing(),
    }
}

/// Answers someone who is logged in.
async fn show(path: &str, url: &Url, env: &Env) -> Result<Response> {
    let filter = filter(url);
    match path {
        "/" => Response::from_html(render_overview(
            &filter,
            &queries::overview(env, &filter).await?,
        )),
        "/reports" => {
            let listing = listing(url, filter);
            Response::from_html(render_reports(
                &listing,
                &queries::reports(env, &listing).await?,
            ))
        }
        "/senders" => {
            let only_failures = parameter(url, "show").as_deref() != Some("all");
            Response::from_html(render_senders(
                &filter,
                &queries::senders(env, &filter, only_failures).await?,
            ))
        }
        "/sender" => match parameter(url, "ip") {
            Some(ip) => Response::from_html(render_sender(
                &filter,
                &queries::sender(env, &filter, &ip).await?,
            )),
            None => missing(),
        },
        _ => {
            if let Some(id) = path.strip_prefix("/reports/") {
                report(env, id).await
            } else if let Some(id) = path.strip_prefix("/raw/") {
                raw(env, id).await
            } else {
                missing()
            }
        }
    }
}

async fn report(env: &Env, id: &str) -> Result<Response> {
    match queries::report(env, id).await? {
        Some(Contents::Dmarc(report, records)) => {
            Response::from_html(render_dmarc(&report, &records))
        }
        Some(Contents::Tls(report, policies)) => {
            Response::from_html(render_tls(&report, &policies))
        }
        None => missing(),
    }
}

/// The email a report came in. Always a download: a stranger wrote it.
async fn raw(env: &Env, id: &str) -> Result<Response> {
    let is_id = !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    if !is_id {
        return missing();
    }
    let object = env.bucket(RAW)?.get(raw_key(id)).execute().await?;
    let Some(body) = object.as_ref().and_then(worker::Object::body) else {
        return missing();
    };
    let response = Response::from_bytes(body.bytes().await?)?;
    response.headers().set(
        "content-disposition",
        &format!("attachment; filename=\"{id}.eml\""),
    )?;
    typed(response, "message/rfc822")
}

fn missing() -> Result<Response> {
    Ok(Response::from_html(render_missing())?.with_status(404))
}

fn typed(response: Response, kind: &str) -> Result<Response> {
    response.headers().set("content-type", kind)?;
    Ok(response)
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
    let default = Filter::default();
    Filter {
        days: parameter(url, "days")
            .and_then(|days| days.parse().ok())
            .filter(|days| PERIODS.contains(days))
            .unwrap_or(default.days),
        domain: parameter(url, "domain"),
    }
}

fn listing(url: &Url, filter: Filter) -> Listing {
    Listing {
        filter,
        kind: match parameter(url, "kind").as_deref() {
            Some("dmarc") => Some(ReportKind::Dmarc),
            Some("tls") => Some(ReportKind::Tls),
            _ => None,
        },
        day: parameter(url, "day"),
        only_failures: parameter(url, "show").as_deref() == Some("failed"),
        page: parameter(url, "page")
            .and_then(|page| page.parse().ok())
            .unwrap_or_default(),
    }
}

/// A value from the query, unless it is empty.
fn parameter(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(key, value)| key == name && !value.is_empty())
        .map(|(_, value)| value.into_owned())
}

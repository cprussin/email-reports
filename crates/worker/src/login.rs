//! Logs people in with Google, and lets in only those listed.
//!
//! Logging in sets a cookie with the address and when the login expires,
//! signed with the client secret. Nothing is stored, and a new secret logs
//! everyone out.

use data_encoding::BASE64URL_NOPAD;
use email_reports_dashboard::Refusal;
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::Deserialize;
use sha2::Sha256;
use worker::js_sys::Date;
use worker::{Env, Error, Request, Result, Url, console_error};

use crate::http;

/// Where Google sends people back to.
pub(crate) const CALLBACK: &str = "/callback";

const AUTHORIZE: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN: &str = "https://oauth2.googleapis.com/token";

/// Only sent over HTTPS, and no other host can set them.
const SESSION: &str = "__Host-session";
const STATE: &str = "__Host-state";

/// How long a login lasts, in seconds.
const SESSION_LIFETIME: u64 = 30 * 24 * 60 * 60;

/// How long there is to log in at Google, in seconds.
const STATE_LIFETIME: u64 = 10 * 60;

#[derive(Deserialize)]
struct Token {
    id_token: String,
}

#[derive(Deserialize)]
struct Claims {
    aud: String,
    email: String,
    email_verified: bool,
}

/// Whether the request is from someone logged in, and still allowed.
pub(crate) fn is_logged_in(request: &Request, env: &Env) -> Result<bool> {
    let Some(session) = cookie(request, SESSION)? else {
        return Ok(false);
    };
    Ok(verified(env, &session)?.is_some_and(|email| is_allowed(env, &email)))
}

/// Starts a login: where to go, and the cookie to take along.
pub(crate) fn start(url: &Url, env: &Env) -> Result<(Url, String)> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|error| Error::RustError(error.to_string()))?;
    let state = BASE64URL_NOPAD.encode(&bytes);
    let parameters = [
        ("client_id", env.var("GOOGLE_CLIENT_ID")?.to_string()),
        ("redirect_uri", callback(url)),
        ("response_type", "code".to_owned()),
        ("scope", "openid email".to_owned()),
        ("prompt", "select_account".to_owned()),
        ("state", state.clone()),
    ];
    let to = Url::parse_with_params(AUTHORIZE, parameters)?;
    Ok((to, set_cookie(STATE, &state, STATE_LIFETIME)))
}

/// Finishes a login Google has sent back. Returns the session's cookie.
pub(crate) async fn finish(
    request: &Request,
    url: &Url,
    env: &Env,
) -> Result<core::result::Result<String, Refusal>> {
    let parameter = |name| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    // Without this, a link could log its reader in as someone else.
    let state = cookie(request, STATE)?.filter(|state| !state.is_empty());
    let (Some(code), true) = (
        parameter("code"),
        state.is_some() && state == parameter("state"),
    ) else {
        return Ok(Err(Refusal::Failed));
    };
    let email = match identify(&code, url, env).await {
        Ok(email) => email,
        Err(error) => {
            console_error!("login: {error}");
            return Ok(Err(Refusal::Failed));
        }
    };
    if !is_allowed(env, &email) {
        return Ok(Err(Refusal::NotAllowed(email)));
    }
    let expires = now().saturating_add(SESSION_LIFETIME);
    let session = format!("{}.{expires}", BASE64URL_NOPAD.encode(email.as_bytes()));
    let signature = signer(env, &session)?.finalize().into_bytes();
    let signature = BASE64URL_NOPAD.encode(&signature);
    Ok(Ok(set_cookie(
        SESSION,
        &format!("{session}.{signature}"),
        SESSION_LIFETIME,
    )))
}

/// The cookie that logs out.
pub(crate) fn log_out() -> String {
    set_cookie(SESSION, "", 0)
}

/// Trades Google's code for the address of whoever logged in.
async fn identify(code: &str, url: &Url, env: &Env) -> Result<String> {
    let client = env.var("GOOGLE_CLIENT_ID")?.to_string();
    let form = Url::parse_with_params(
        TOKEN,
        [
            ("client_id", client.as_str()),
            ("client_secret", &secret(env)?),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", &callback(url)),
        ],
    )?;
    let token: Token = http::post(
        &Url::parse(TOKEN)?,
        &[("content-type", "application/x-www-form-urlencoded")],
        form.query().unwrap_or_default(),
    )
    .await?
    .json()
    .await?;
    // Straight from Google over TLS, so its signature needs no check.
    let claims = token
        .id_token
        .split('.')
        .nth(1)
        .and_then(|claims| BASE64URL_NOPAD.decode(claims.as_bytes()).ok())
        .ok_or_else(|| Error::RustError("not an ID token".to_owned()))?;
    let claims: Claims = serde_json::from_slice(&claims)?;
    if claims.aud == client && claims.email_verified {
        Ok(claims.email)
    } else {
        Err(Error::RustError("ID token is not for us".to_owned()))
    }
}

/// The address in a session, if we signed it and it has not expired.
fn verified(env: &Env, session: &str) -> Result<Option<String>> {
    let Some((signed, signature)) = session.rsplit_once('.') else {
        return Ok(None);
    };
    let Ok(signature) = BASE64URL_NOPAD.decode(signature.as_bytes()) else {
        return Ok(None);
    };
    if signer(env, signed)?.verify_slice(&signature).is_err() {
        return Ok(None);
    }
    Ok(signed.split_once('.').and_then(|(email, expires)| {
        expires
            .parse()
            .is_ok_and(|expires: u64| expires > now())
            .then(|| BASE64URL_NOPAD.decode(email.as_bytes()).ok())
            .flatten()
            .and_then(|email| String::from_utf8(email).ok())
    }))
}

/// Whether an address is listed. Nobody is, if there is no list.
fn is_allowed(env: &Env, email: &str) -> bool {
    env.var("ALLOWED_EMAILS").is_ok_and(|allowed| {
        allowed
            .to_string()
            .split_whitespace()
            .any(|allowed| allowed.eq_ignore_ascii_case(email))
    })
}

fn signer(env: &Env, message: &str) -> Result<Hmac<Sha256>> {
    Hmac::<Sha256>::new_from_slice(secret(env)?.as_bytes())
        .map(|signer| signer.chain_update(message))
        .map_err(|error| Error::RustError(error.to_string()))
}

/// The client secret. An empty one would let anyone sign a session.
fn secret(env: &Env) -> Result<String> {
    let secret = env.secret("GOOGLE_CLIENT_SECRET")?.to_string();
    if secret.is_empty() {
        Err(Error::RustError("GOOGLE_CLIENT_SECRET is empty".to_owned()))
    } else {
        Ok(secret)
    }
}

fn callback(url: &Url) -> String {
    format!("{}{CALLBACK}", url.origin().ascii_serialization())
}

fn cookie(request: &Request, name: &str) -> Result<Option<String>> {
    let cookies = request.headers().get("cookie")?.unwrap_or_default();
    Ok(cookies
        .split(';')
        .filter_map(|cookie| cookie.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned()))
}

/// Lax, not Strict, so that cookies come along from Google and from links in
/// emails.
fn set_cookie(name: &str, value: &str, lifetime: u64) -> String {
    format!("{name}={value}; Max-Age={lifetime}; Path=/; HttpOnly; Secure; SameSite=Lax")
}

/// The time, in Unix seconds.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::as_conversions,
    reason = "the time is positive, and far below the limit"
)]
fn now() -> u64 {
    (Date::now() / 1000.0) as u64
}

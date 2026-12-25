//! Lets in only those Cloudflare Access has logged in.
//!
//! Access checks requests before they reach the Worker, if it is set up to. The
//! token is checked here too, so that a page left out of Access shows nothing.

use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Crypto, CryptoKey, SubtleCrypto};
use worker::js_sys::{Array, Date, Object, Reflect, Uint8Array, global};
use worker::wasm_bindgen::{JsCast as _, JsValue};
use worker::{Env, Error, Request, Result, Url, wasm_bindgen_futures};

use crate::http;

const ALGORITHM: &str = "RSASSA-PKCS1-v1_5";

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
}

#[derive(Deserialize)]
struct Claims {
    aud: Vec<String>,
    exp: f64,
    iss: String,
}

#[derive(Deserialize)]
struct Certificates {
    keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    kid: String,
    n: String,
    e: String,
}

/// Fails unless the request has a token from our Access application.
pub(crate) async fn check(request: &Request, env: &Env) -> Result<()> {
    let team = format!("https://{}", env.var("ACCESS_TEAM_DOMAIN")?);
    let audience = env.var("ACCESS_AUD")?.to_string();
    let token = request
        .headers()
        .get("cf-access-jwt-assertion")?
        .ok_or_else(|| refused("no token"))?;

    let (signed, signature) = token
        .rsplit_once('.')
        .ok_or_else(|| refused("no signature"))?;
    let (header, claims) = signed.split_once('.').ok_or_else(|| refused("no claims"))?;
    let header: Header = serde_json::from_slice(&decode(header)?)?;
    if header.alg != "RS256" {
        return Err(refused("wrong algorithm"));
    }

    let mut certificates =
        http::get(&Url::parse(&format!("{team}/cdn-cgi/access/certs"))?, &[]).await?;
    let key = certificates
        .json::<Certificates>()
        .await?
        .keys
        .into_iter()
        .find(|key| key.kid == header.kid)
        .ok_or_else(|| refused("unknown key"))?;
    if !verify(&key, &decode(signature)?, signed.as_bytes()).await? {
        return Err(refused("bad signature"));
    }

    let claims: Claims = serde_json::from_slice(&decode(claims)?)?;
    if claims.iss != team || !claims.aud.contains(&audience) {
        Err(refused("token is for something else"))
    } else if claims.exp * 1000.0 <= Date::now() {
        Err(refused("token has expired"))
    } else {
        Ok(())
    }
}

fn refused(reason: &str) -> Error {
    Error::RustError(reason.to_owned())
}

fn decode(part: &str) -> Result<Vec<u8>> {
    BASE64URL_NOPAD
        .decode(part.as_bytes())
        .map_err(|_| refused("token is not base64"))
}

/// Verifies an RS256 signature, with the runtime's own cryptography.
async fn verify(key: &Key, signature: &[u8], signed: &[u8]) -> Result<bool> {
    let subtle: SubtleCrypto = Reflect::get(&global(), &"crypto".into())?
        .unchecked_into::<Crypto>()
        .subtle();
    let algorithm = object(&[
        ("name", ALGORITHM.into()),
        ("hash", object(&[("name", "SHA-256".into())])?.into()),
    ])?;
    let jwk = object(&[
        ("kty", "RSA".into()),
        ("n", key.n.as_str().into()),
        ("e", key.e.as_str().into()),
    ])?;
    let key: CryptoKey = JsFuture::from(subtle.import_key_with_object(
        "jwk",
        &jwk,
        &algorithm,
        false,
        &Array::of1(&"verify".into()),
    )?)
    .await?
    .unchecked_into();
    let is_valid = JsFuture::from(subtle.verify_with_str_and_buffer_source_and_buffer_source(
        ALGORITHM,
        &key,
        &Uint8Array::from(signature),
        &Uint8Array::from(signed),
    )?)
    .await?;
    Ok(is_valid == JsValue::TRUE)
}

fn object(fields: &[(&str, JsValue)]) -> Result<Object> {
    let object = Object::new();
    for (name, value) in fields {
        Reflect::set(&object, &(*name).into(), value)?;
    }
    Ok(object)
}

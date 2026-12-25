//! Outside requests.

use worker::wasm_bindgen::JsValue;
use worker::{Error, Fetch, Method, Request, RequestInit, Response, Result, Url};

/// Fetches `url`, failing unless the response is a success.
pub(crate) async fn get(url: &Url, headers: &[(&str, &str)]) -> Result<Response> {
    send(Method::Get, url, headers, None).await
}

/// Posts `body` to `url`, failing unless the response is a success.
pub(crate) async fn post(url: &Url, headers: &[(&str, &str)], body: &str) -> Result<Response> {
    send(Method::Post, url, headers, Some(body)).await
}

async fn send(
    method: Method,
    url: &Url,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<Response> {
    let mut init = RequestInit::new();
    init.with_method(method.clone())
        .with_body(body.map(JsValue::from_str));
    for (name, value) in headers {
        init.headers.set(name, value)?;
    }
    let request = Request::new_with_init(url.as_str(), &init)?;
    let mut response = Fetch::Request(request).send().await?;
    let status = response.status_code();
    if (200..300).contains(&status) {
        Ok(response)
    } else {
        // The query can hold a signature, so it is left out.
        let place = format!("{}{}", url.host_str().unwrap_or_default(), url.path());
        let body: String = response.text().await?.chars().take(500).collect();
        Err(Error::RustError(format!(
            "{} {place}: {status} {body}",
            method.as_ref()
        )))
    }
}

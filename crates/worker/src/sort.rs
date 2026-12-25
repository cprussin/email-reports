//! Sorts mail that failed DMARC, by who its address belongs to.

use std::net::IpAddr;

use email_reports_core::category::{Category, known_forwarder};
use email_reports_core::dns::{self, RecordType};
use serde::Deserialize;
use worker::d1::{D1Database, D1Type};
use worker::{Env, Error, Result, Url};

use crate::{DATABASE, http};

/// A Worker cannot send DNS packets, so it asks over HTTPS.
const RESOLVER: &str = "https://cloudflare-dns.com/dns-query";

/// Most addresses looked up in a run.
const MAX_ADDRESSES: i32 = 4;

/// Most names checked for one address, at one request each.
const MAX_NAMES: usize = 4;

/// Tries before an address is taken to have no name.
const MAX_LOOKUPS: i32 = 10;

#[derive(Deserialize)]
struct Address {
    ip: String,
    lookups: i32,
}

/// Sorts the addresses looked up least.
pub(crate) async fn run(env: &Env) -> Result<()> {
    let database = env.d1(DATABASE)?;
    let addresses: Vec<Address> = database
        .prepare(
            "SELECT ip, max(lookups) AS lookups FROM dmarc_records
            WHERE category IS NULL
            GROUP BY ip ORDER BY max(lookups), ip LIMIT ?1",
        )
        .bind_refs([&D1Type::Integer(MAX_ADDRESSES)])?
        .all()
        .await?
        .results()?;

    let mut failures = Vec::new();
    for Address { ip, lookups } in addresses {
        match hostnames(&ip).await {
            Ok(hostnames) => sort(&database, &ip, &hostnames).await?,
            Err(error) => {
                failures.push(format!("{ip}: {error}"));
                if lookups.saturating_add(1) >= MAX_LOOKUPS {
                    sort(&database, &ip, &[]).await?;
                } else {
                    count_lookup(&database, &ip).await?;
                }
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Error::RustError(failures.join("\n")))
    }
}

/// The names of an address that lead back to it.
///
/// An address's owner can point it at any name, so each is checked. A failed
/// lookup is an error, not an answer.
async fn hostnames(ip: &str) -> Result<Vec<String>> {
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return Ok(Vec::new());
    };
    let names = query(&dns::reverse_name(ip), RecordType::Ptr).await?;
    let mut confirmed = Vec::new();
    for name in names
        .iter()
        .filter_map(|name| dns::hostname(name))
        .take(MAX_NAMES)
    {
        let addresses = query(&name, RecordType::for_address(ip)).await?;
        if addresses.iter().any(|address| address.parse() == Ok(ip)) {
            confirmed.push(name);
        }
    }
    Ok(confirmed)
}

async fn query(name: &str, record_type: RecordType) -> Result<Vec<String>> {
    let mut url = Url::parse(RESOLVER)?;
    url.query_pairs_mut()
        .append_pair("name", name)
        .append_pair("type", &record_type.code().to_string());
    let body = http::get(&url, &[("accept", "application/dns-json")])
        .await?
        .text()
        .await?;
    dns::answers(&body, record_type).map_err(|error| Error::RustError(format!("{name}: {error}")))
}

async fn sort(database: &D1Database, ip: &str, hostnames: &[String]) -> Result<()> {
    let vendor = known_forwarder(hostnames);
    let category = |aligned_dkim| Category::of_failure(vendor.is_some(), aligned_dkim).as_str();
    database
        .prepare(
            "UPDATE dmarc_records SET hostnames = ?2, vendor = ?3,
              category = CASE WHEN aligned_dkim THEN ?4 ELSE ?5 END
            WHERE ip = ?1 AND category IS NULL",
        )
        .bind_refs(&[
            D1Type::Text(ip),
            D1Type::Text(&serde_json::to_string(hostnames)?),
            vendor.map_or(D1Type::Null, D1Type::Text),
            D1Type::Text(category(true)),
            D1Type::Text(category(false)),
        ])?
        .run()
        .await?;
    Ok(())
}

async fn count_lookup(database: &D1Database, ip: &str) -> Result<()> {
    database
        .prepare(
            "UPDATE dmarc_records SET lookups = lookups + 1
            WHERE ip = ?1 AND category IS NULL",
        )
        .bind_refs([&D1Type::Text(ip)])?
        .run()
        .await?;
    Ok(())
}

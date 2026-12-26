//! The list of senders, and the page for each.

use maud::html;

use crate::parts::{category, facts, meter, number};
use crate::shell::{Tab, choice, heading, page, periods};
use crate::{Day, Filter, Listing, SenderDetail, Senders, chart, parts, reports};

/// Renders the list.
#[must_use]
pub fn render(filter: &Filter, data: &Senders) -> String {
    let results = [("Failed DMARC", true), ("Everyone", false)].map(|(name, only_failures)| {
        (
            name.to_owned(),
            filter.senders(only_failures),
            data.only_failures == only_failures,
        )
    });
    page(
        "Senders",
        Tab::Senders,
        filter,
        &html! {
            (heading("Senders", filter, &data.domains, &|filter| {
                filter.senders(data.only_failures)
            }))
            div.controls { (choice("Result", results)) }
            section {
                @if data.senders.is_empty() {
                    p.muted { "No senders match." }
                } @else {
                    (parts::senders(&data.senders, filter))
                }
            }
        },
    )
}

/// Renders one sender.
#[must_use]
pub fn render_one(filter: &Filter, sender: &SenderDetail) -> String {
    let SenderDetail { ip, days, records } = sender;
    let passed: u64 = days.iter().map(|day| day.pass).sum();
    let failed: u64 = days.iter().map(Day::failures).sum();
    let messages = passed.saturating_add(failed);
    let mut names: Vec<_> = records
        .iter()
        .flat_map(|record| &record.hostnames)
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut domains: Vec<_> = records.iter().map(|record| &record.domain).collect();
    domains.sort_unstable();
    domains.dedup();
    let latest_failure = records
        .iter()
        .find(|record| record.dkim != "pass" && record.spf != "pass");
    page(
        ip,
        Tab::Senders,
        filter,
        &html! {
            p.back { a href=(filter.senders(true)) { "← Senders" } }
            div.heading {
                h1 { (ip) }
                div.controls { (periods(filter, &|filter| filter.sender(ip))) }
            }
            div.tiles {
                div.tile {
                    span.muted { "Messages" }
                    strong { (number(messages)) }
                    (chart::spark(days))
                }
                div.tile {
                    span.muted { "Passed DMARC" }
                    strong { (meter(passed, messages)) }
                }
                div.tile {
                    span.muted { "Failed" }
                    strong { (number(failed)) }
                }
            }
            section {
                h2 { "About this sender" }
                (facts(&[
                    ("Name", html! {
                        @for name in &names { div { (name) } }
                        @if names.is_empty() { "None confirmed" }
                    }),
                    ("Known as", html! {
                        (records.iter().find_map(|record| record.vendor.as_deref()).unwrap_or("Nobody we know"))
                    }),
                    ("Sent as", html! { @for domain in &domains { div { (domain) } } }),
                    ("Its failures are", html! {
                        @if let Some(record) = latest_failure {
                            (category(record.category))
                        } @else {
                            "None"
                        }
                    }),
                ]))
            }
            @if failed > 0 {
                section {
                    h2 { "Failures by day" }
                    (chart::render(days, &|date| Listing::of(filter).with_day(Some(date)).link()))
                }
            }
            section {
                h2 { "Its mail, by report" }
                @if records.is_empty() { p.muted { "None in this period." } }
                @for (index, record) in records.iter().enumerate() {
                    (reports::record(record, index == 0, true))
                }
            }
        },
    )
}

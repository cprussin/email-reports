//! The list of reports, and the page for each.

use email_reports_core::category::Category;
use email_reports_core::tls::Failure;
use maud::{Html, html};

use crate::parts::{
    category, counted, day, disposition, facts, kind, meter, number, time, verdict,
};
use crate::shell::{Tab, choice, heading, page};
use crate::{Filter, Listing, Policy, Record, Report, ReportKind, Reports, parts};

/// Most failures shown opened up.
const MAX_OPEN: usize = 5;

/// Renders the list.
#[must_use]
pub fn render(listing: &Listing, data: &Reports) -> String {
    let kinds = [None, Some(ReportKind::Dmarc), Some(ReportKind::Tls)].map(|choice| {
        (
            choice.map_or("Both", kind).to_owned(),
            listing.with_kind(choice).link(),
            listing.kind == choice,
        )
    });
    let results = [("All results", false), ("With failures", true)].map(|(name, only_failures)| {
        (
            name.to_owned(),
            listing.with_failures(only_failures).link(),
            listing.only_failures == only_failures,
        )
    });
    page(
        "Reports",
        Tab::Reports,
        &listing.filter,
        &html! {
            (heading("Reports", &listing.filter, &data.domains, &|filter| {
                listing.with_filter(filter).link()
            }))
            div.controls {
                (choice("Type", kinds))
                (choice("Result", results))
                @if let Some(date) = &listing.day {
                    a.chip href=(listing.with_day(None).link()) {
                        (day(date)) span aria-hidden="true" { " ✕" } span.unseen { ", show all days" }
                    }
                }
            }
            section {
                @if data.reports.is_empty() {
                    p.muted { "No reports match." }
                } @else {
                    (parts::reports(&data.reports))
                }
            }
            nav.pages aria-label="Pages" {
                @if let Some(page) = listing.page.checked_sub(1) {
                    a href=(listing.with_page(page).link()) { "← Newer" }
                }
                @if data.has_more {
                    a.next href=(listing.with_page(listing.page.saturating_add(1)).link()) { "Older →" }
                }
            }
        },
    )
}

/// Renders a DMARC report.
#[must_use]
pub fn render_dmarc(report: &Report, records: &[Record]) -> String {
    let failures = records.iter().filter(|record| has_failed(record)).count();
    detail(
        report,
        &html! {
            div.tiles {
                div.tile {
                    span.muted { "Messages" }
                    strong { (number(report.total)) }
                }
                div.tile {
                    span.muted { "Passed DMARC" }
                    strong { (meter(report.total.saturating_sub(report.failed), report.total)) }
                }
                div.tile {
                    span.muted { "Failed" }
                    strong { (number(report.failed)) }
                }
            }
            section {
                h2 { "Mail by sender" }
                @if records.is_empty() { p.muted { "The report has no mail in it." } }
                @for record in records {
                    (self::record(record, has_failed(record) && failures <= MAX_OPEN, false))
                }
            }
        },
    )
}

/// Renders a TLS report.
#[must_use]
pub fn render_tls(report: &Report, policies: &[Policy]) -> String {
    detail(
        report,
        &html! {
            div.tiles {
                div.tile {
                    span.muted { "Sessions" }
                    strong { (number(report.total)) }
                }
                div.tile {
                    span.muted { "Encrypted as asked" }
                    strong { (meter(report.total.saturating_sub(report.failed), report.total)) }
                }
                div.tile {
                    span.muted { "Failed" }
                    strong { (number(report.failed)) }
                }
            }
            @for policy in policies { (self::policy(policy)) }
        },
    )
}

fn detail(report: &Report, body: &Html) -> String {
    let title = format!("{} on {}", report.org, report.domain);
    let covers = match (&report.begin, &report.end) {
        (Some(begin), Some(end)) => format!("{} to {}", time(begin), time(end)),
        (Some(begin), None) => format!("From {}", time(begin)),
        _ => "Not stated".to_owned(),
    };
    page(
        &title,
        Tab::Reports,
        &Filter::default(),
        &html! {
            p.back { a href="/reports" { "← Reports" } }
            div.heading {
                h1 {
                    (title) " "
                    span class={ "tag " (report.kind.as_str()) } { (kind(report.kind)) }
                }
                a.button href={ "/raw/" (report.message_id) } { "Download the email" }
            }
            (body)
            section {
                h2 { "About this report" }
                (facts(&[
                    ("Reporter", html! { (report.org) }),
                    ("Covers", html! { (covers) }),
                    ("Received", html! { (time(&report.received)) }),
                    ("Report ID", html! { (report.report_id.as_deref().unwrap_or("Not stated")) }),
                ]))
            }
        },
    )
}

fn has_failed(record: &Record) -> bool {
    record.category != Some(Category::Pass)
}

/// One batch of mail, opening up to show why it passed or failed. It is headed
/// by its sender, or on the sender's own page, by its report.
pub(crate) fn record(record: &Record, is_open: bool, is_on_sender: bool) -> Html {
    let name = record.vendor.as_ref().or_else(|| record.hostnames.first());
    html! {
        details.record open[is_open] {
            summary {
                span.who {
                    @if is_on_sender {
                        strong { (day(&record.day)) }
                        span.muted { (record.org) }
                    } @else {
                        strong { (record.ip) }
                        @if let Some(name) = name { span.muted { (name) } }
                    }
                }
                (category(record.category))
                span.verdicts { (verdict("DKIM", &record.dkim)) (verdict("SPF", &record.spf)) }
                span.count { (counted(record.count, "message", "messages")) }
            }
            div.inside {
                p { (explain(record)) }
                (facts(&[
                    ("Sent as", html! { (record.domain) }),
                    ("What happened to it", html! { (disposition(&record.disposition)) }),
                    ("Policy", html! { code { (record.policy) } }),
                ]))
                (checks(record))
                @for reason in &record.overrides {
                    p {
                        "The receiver made an exception: " strong { (reason.kind) }
                        @if !reason.comment.is_empty() { ", “" (reason.comment) "”" }
                        "."
                    }
                }
                p {
                    @if is_on_sender {
                        a href={ "/reports/" (record.report_id) } { "See the whole report" }
                    } @else {
                        a href=(Filter::default().sender(&record.ip)) { "See everything from " (record.ip) }
                    }
                }
            }
        }
    }
}

/// Every check made, whether or not it counted.
fn checks(record: &Record) -> Html {
    html! {
            table.checks {
                thead { tr { th { "Check" } th { "Domain" } th { "Selector" } th { "Result" } } }
                tbody {
                    @for check in &record.dkim_auth {
                        tr {
                            td { "DKIM signature" }
                            td { (check.domain) }
                            td data-label="Selector" { (check.selector) }
                            td.result { (verdict(&check.result, &check.result)) }
                        }
                    }
                    @if record.dkim_auth.is_empty() {
                        tr { td { "DKIM signature" } td.result.muted colspan="3" { "None" } }
                    }
                    @for check in &record.spf_auth {
                        tr {
                            td { "SPF" }
                            td { (check.domain) }
                            td {}
                            td.result { (verdict(&check.result, &check.result)) }
                        }
                    }
                }
            }
        p.muted {
            "To count towards DMARC, a check has to pass for " (record.domain)
            " itself, or for a related domain if the policy allows it."
        }
    }
}

fn explain(record: &Record) -> String {
    let domain = &record.domain;
    match record.category {
        None => "This failed DMARC. Its sender has not been looked up yet.".to_owned(),
        Some(Category::Pass) => match (record.dkim == "pass", record.spf == "pass") {
            (true, true) => format!("Both DKIM and SPF show that this is {domain}'s mail."),
            (true, false) => format!(
                "DKIM shows that this is {domain}'s mail, which is enough. SPF not matching is \
                normal for mail that was forwarded or sent through a service."
            ),
            _ => format!(
                "Only SPF shows that this is {domain}'s mail. It would fail if it were forwarded."
            ),
        },
        Some(Category::KnownForwarder) => format!(
            "{} passed this mail on and changed it, which breaks DMARC. This is expected.",
            record.vendor.as_deref().unwrap_or("A known forwarder")
        ),
        Some(Category::LikelyForwarded) => format!(
            "This failed DMARC, but has a valid {domain} signature. It is most likely our own \
            mail, forwarded by someone else."
        ),
        Some(Category::Unknown) => format!(
            "Nothing shows that this is {domain}'s mail. Either someone is posing as {domain}, or \
            a service that sends for it needs setting up."
        ),
    }
}

fn policy(policy: &Policy) -> Html {
    html! {
        section {
            div.title {
                h2 { (policy.domain) }
                span.muted { (policy_kind(&policy.kind)) }
            }
            p {
                (counted(policy.successes, "session was", "sessions were")) " encrypted as asked, and "
                (number(policy.failures)) " failed."
            }
            @if !policy.details.is_empty() {
                    table.pairs {
                        thead {
                            tr {
                                th { "What went wrong" }
                                th.number { "Sessions" }
                                th { "Our server" }
                                th { "Their server" }
                                th { "Their note" }
                            }
                        }
                        tbody { @for failure in &policy.details { (self::failure(failure)) } }
                    }
            }
        }
    }
}

fn failure(failure: &Failure) -> Html {
    let ours = failure
        .receiving_host
        .as_deref()
        .or(failure.receiving_ip.as_deref());
    html! {
        tr {
            td {
                strong { (failure.kind) }
                @if let Some(meaning) = meaning(&failure.kind) { div.muted { (meaning) } }
            }
            td.number data-label="Sessions" { (number(failure.sessions)) }
            td data-label="Our server" { (ours.unwrap_or("–")) }
            td data-label="Their server" { (failure.sending_ip.as_deref().unwrap_or("–")) }
            td data-label="Their note" { (failure.reason.as_deref().unwrap_or("–")) }
        }
    }
}

fn policy_kind(kind: &str) -> &str {
    match kind {
        "sts" => "MTA-STS policy",
        "tlsa" => "DANE policy",
        "no-policy-found" => "No policy found",
        other => other,
    }
}

/// What a kind of failure means. RFC 8460 section 4.3 lists them.
fn meaning(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "starttls-not-supported" => "Our server did not offer encryption.",
        "certificate-host-mismatch" => "Our server's certificate is for another name.",
        "certificate-expired" => "Our server's certificate has expired.",
        "certificate-not-trusted" => "Our server's certificate is from no trusted authority.",
        "validation-failure" => "Encryption failed for some other reason.",
        "tlsa-invalid" => "The TLSA record is not valid.",
        "dnssec-invalid" => "DNSSEC did not verify.",
        "dane-required" => "They require DANE, and we have no usable TLSA record.",
        "sts-policy-fetch-error" => "They could not fetch our MTA-STS policy.",
        "sts-policy-invalid" => "Our MTA-STS policy is not valid.",
        "sts-webpki-invalid" => "The MTA-STS policy host's certificate did not verify.",
        _ => return None,
    })
}

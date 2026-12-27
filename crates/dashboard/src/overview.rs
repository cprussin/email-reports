//! The first page.

use email_reports_core::Problem;
use email_reports_core::alert::{Finding, Kind};
use maud::{Html, html};

use crate::parts::{counted, day, meter, number, percent};
use crate::shell::{Tab, heading, page};
use crate::{Day, Domain, Filter, Listing, Overview, ReportKind, chart, parts};

/// Renders the first page.
#[must_use]
pub fn render(filter: &Filter, data: &Overview) -> String {
    page(
        "Overview",
        Tab::Overview,
        filter,
        &html! {
            (heading("Overview", filter, &data.domains, &|filter| filter.overview()))
            (findings(&data.findings))
            (totals(filter, data))
            section {
                div.title {
                    h2 { "DMARC failures by day" }
                    span.muted { "Pick a day to see its reports" }
                }
                (chart::render(&data.days, &|date| {
                    Listing {
                        kind: Some(ReportKind::Dmarc),
                        only_failures: true,
                        ..Listing::of(filter)
                    }
                    .with_day(Some(date))
                    .link()
                }))
            }
            @if filter.domain.is_none() { (domains(&data.results, filter)) }
            section {
                div.title {
                    h2 { "Senders that failed DMARC" }
                    a href=(filter.senders(true)) { "All senders" }
                }
                @if data.senders.is_empty() {
                    p.muted { "None in this period." }
                } @else {
                    (parts::senders(&data.senders, filter))
                }
            }
            section {
                div.title {
                    h2 { "Latest reports" }
                    a href=(Listing::of(filter).link()) { "All reports" }
                }
                @if data.reports.is_empty() {
                    p.muted { "None in this period." }
                } @else {
                    (parts::reports(&data.reports))
                }
            }
            (problems(&data.problems))
        },
    )
}

fn findings(findings: &[Finding]) -> Html {
    html! {
        @if findings.is_empty() {
            section.status.good {
                span.mark aria-hidden="true" { "✓" }
                div {
                    h2 { "All clear" }
                    p.muted { "Nothing has needed you in the last 7 days." }
                }
            }
        } @else {
            section.status.bad {
                span.mark aria-hidden="true" { "!" }
                div {
                    h2 { "Needs attention" }
                    ul {
                        @for finding in findings {
                            li {
                                strong { (finding.title()) }
                                p { (finding.detail) }
                                p.muted { (finding.advice()) }
                                @if let Some(link) = evidence(finding) {
                                    p { a href=(link) { "See the reports" } }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The reports a finding came from.
fn evidence(finding: &Finding) -> Option<String> {
    let (kind, only_failures) = match finding.kind {
        Kind::OwnMail | Kind::Service => (ReportKind::Dmarc, true),
        // This mail passed, on SPF.
        Kind::Dkim => (ReportKind::Dmarc, false),
        Kind::Tls => (ReportKind::Tls, true),
        Kind::Silence | Kind::Unreadable | Kind::Stuck => return None,
    };
    Some(
        Listing {
            kind: Some(kind),
            only_failures,
            ..Listing::of(&Filter::default().with_domain(Some(&finding.domain)))
        }
        .link(),
    )
}

fn totals(filter: &Filter, data: &Overview) -> Html {
    let passed: u64 = data.days.iter().map(|day| day.pass).sum();
    let failed: u64 = data.days.iter().map(Day::failures).sum();
    let unknown: u64 = data.days.iter().map(|day| day.unknown).sum();
    let tls_failures: u64 = data.results.iter().map(|domain| domain.tls_failures).sum();
    let tls_successes: u64 = data.results.iter().map(|domain| domain.tls_successes).sum();
    let messages = passed.saturating_add(failed);
    let sessions = tls_failures.saturating_add(tls_successes);
    let tls = Listing {
        kind: Some(ReportKind::Tls),
        ..Listing::of(filter)
    };
    html! {
        div.tiles {
            a.tile href=(Listing::of(filter).with_kind(Some(ReportKind::Dmarc)).link()) {
                span.muted { "Messages" }
                strong { (number(messages)) }
                (chart::spark(&data.days))
            }
            a.tile href=(filter.senders(false)) {
                span.muted { "Passed DMARC" }
                strong { (percent(passed, messages)) }
                span.muted { (number(passed)) " of " (number(messages)) }
            }
            a.tile href=(filter.senders(true)) {
                span.muted { "From unknown senders" }
                strong { (number(unknown)) }
                span.muted { "failed DMARC, unexplained" }
            }
            a.tile href=(tls.with_failures(tls_failures > 0).link()) {
                span.muted { "TLS failures" }
                strong { (number(tls_failures)) }
                span.muted { "of " (counted(sessions, "session", "sessions")) }
            }
            div.tile {
                span.muted { "Last DMARC report" }
                strong { (data.last_report.as_deref().map_or_else(|| "None yet".to_owned(), day)) }
                span.muted { "checked every 15 minutes" }
            }
        }
    }
}

fn domains(domains: &[Domain], filter: &Filter) -> Html {
    html! {
        section {
            h2 { "Domains" }
            @if domains.is_empty() {
                p.muted { "No reports in this period." }
            } @else {
                    table.rows.domains {
                        thead {
                            tr {
                                th { "Domain" }
                                th { "Passed DMARC" }
                                th.number { "Messages" }
                                th.number { "Unknown" }
                                th.number { "TLS sessions" }
                                th.number { "TLS failures" }
                            }
                        }
                        tbody {
                            @for domain in domains {
                                tr {
                                    td {
                                        a.row href=(filter.with_domain(Some(&domain.domain)).overview()) {
                                            (domain.domain)
                                        }
                                    }
                                    td.share data-label="Passed DMARC" { (meter(domain.passed, domain.messages)) }
                                    td.number data-label="Messages" { (number(domain.messages)) }
                                    td.number data-label="Unknown" { (number(domain.unknown)) }
                                    td.number data-label="TLS sessions" {
                                        (number(domain.tls_successes.saturating_add(domain.tls_failures)))
                                    }
                                    td.number data-label="TLS failures" { (number(domain.tls_failures)) }
                                }
                            }
                        }
                    }
            }
        }
    }
}

fn problems(problems: &[(String, Problem)]) -> Html {
    html! {
        @if !problems.is_empty() {
            section {
                h2 { "Could not be read" }
                ul.plain {
                    @for (message, problem) in problems {
                        li {
                            strong { (problem.label) } ": " (problem.reason) " "
                            a href={ "/raw/" (message) } { "Download the email" }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use email_reports_core::category::Category;

    use super::render;
    use crate::{Day, Filter, Overview, Sender};

    #[test]
    fn an_empty_page_says_so() {
        let page = render(&Filter::default(), &Overview::default());
        assert!(page.contains("All clear"));
        assert!(page.contains("None yet"));
    }

    #[test]
    fn what_a_stranger_wrote_is_escaped() {
        let page = render(
            &Filter::default(),
            &Overview {
                days: vec![Day {
                    date: "2026-12-25".to_owned(),
                    unknown: 2,
                    ..Day::default()
                }],
                senders: vec![Sender {
                    ip: "<script>".to_owned(),
                    hostname: None,
                    vendor: None,
                    domain: "example.com".to_owned(),
                    category: Some(Category::Unknown),
                    count: 2,
                    delivered: 0,
                    last: "2026-12-25".to_owned(),
                }],
                ..Overview::default()
            },
        );
        assert!(!page.contains("<script>"));
        assert!(page.contains("&lt;script&gt;"));
        assert!(page.contains("ip=%3Cscript%3E"));
    }
}

//! Renders what the reports say as one page, with no script.

mod chart;

use email_reports_core::Problem;
use email_reports_core::alert::Finding;
use email_reports_core::category::Category;
use maud::{DOCTYPE, Html, html};
use serde::Deserialize;

/// The page's stylesheet.
pub const STYLE: &str = include_str!("style.css");

/// The periods the page can cover, in days.
pub const PERIODS: &[u16] = &[7, 30, 90];

/// The categories that are failures, in the order they are drawn.
const FAILURES: [Category; 3] = [
    Category::Unknown,
    Category::KnownForwarder,
    Category::LikelyForwarded,
];

/// What the page is showing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    /// How far back, in days.
    pub days: u16,
    /// The one domain shown, if not all.
    pub domain: Option<String>,
}

/// Everything on the page.
#[derive(Clone, Debug, Default)]
pub struct Data {
    /// Every domain with a report, for the filter.
    pub domains: Vec<String>,
    /// What needs a person.
    pub findings: Vec<Finding>,
    /// Messages by day and category, oldest first. Has every day.
    pub days: Vec<Day>,
    /// The addresses that failed, most messages first.
    pub sources: Vec<Source>,
    /// TLS results for each domain.
    pub tls: Vec<Tls>,
    /// What could not be read, newest first.
    pub problems: Vec<Problem>,
    /// When the last report was received, as `2026-12-25`.
    pub last_report: Option<String>,
}

/// One day's messages.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Day {
    /// The date, as `2026-12-25`.
    pub date: String,
    /// Messages that passed.
    pub pass: u64,
    /// Messages from known forwarders.
    pub known_forwarder: u64,
    /// Our messages, relayed.
    pub likely_forwarded: u64,
    /// Messages from anyone else.
    pub unknown: u64,
}

/// One address that failed DMARC.
#[derive(Clone, Debug, Deserialize)]
pub struct Source {
    /// The address.
    pub ip: String,
    /// Its confirmed name.
    pub hostname: Option<String>,
    /// The known forwarder it belongs to.
    pub vendor: Option<String>,
    /// The domain it sent as.
    pub domain: String,
    /// What its mail is. Absent until it is looked up.
    pub category: Option<Category>,
    /// How many messages.
    pub count: u64,
    /// How many of them were delivered anyway.
    pub delivered: u64,
    /// The last day it was seen.
    pub last: String,
}

/// One domain's TLS results.
#[derive(Clone, Debug, Deserialize)]
pub struct Tls {
    /// The domain.
    pub domain: String,
    /// Sessions that were encrypted.
    pub successes: u64,
    /// Sessions that failed.
    pub failures: u64,
    /// The kinds of failure seen.
    pub kinds: Option<String>,
}

impl Day {
    const fn of(&self, category: Category) -> u64 {
        match category {
            Category::Pass => self.pass,
            Category::KnownForwarder => self.known_forwarder,
            Category::LikelyForwarded => self.likely_forwarded,
            Category::Unknown => self.unknown,
        }
    }

    fn failures(&self) -> u64 {
        FAILURES.iter().map(|category| self.of(*category)).sum()
    }
}

/// Renders the dashboard.
#[must_use]
pub fn render(filter: &Filter, data: &Data) -> String {
    document(&html! {
        body {
            header {
                h1 { "Email reports" }
                (controls(filter, &data.domains))
            }
            main {
                (findings(&data.findings))
                (totals(data))
                section {
                    h2 { "DMARC failures by day" }
                    (chart::render(&data.days))
                }
                (sources(&data.sources))
                (tls(&data.tls))
                (problems(&data.problems))
            }
            footer {
                form method="post" action="/logout" { button { "Log out" } }
            }
        }
    })
}

/// Why someone was not let in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Logging in did not finish.
    Failed,
    /// This address is not listed.
    NotAllowed(String),
}

/// Renders the login page, saying why the last try was refused.
#[must_use]
pub fn render_login(refusal: Option<&Refusal>) -> String {
    document(&html! {
        body.login {
            main {
                (envelope())
                h1 { "Email reports" }
                @if let Some(refusal) = refusal {
                    p.refusal role="alert" {
                        @match refusal {
                            Refusal::Failed => "Signing in did not work. Try again.",
                            Refusal::NotAllowed(email) => { strong { (email) } " does not have access." }
                        }
                    }
                }
                a.google href="/login" { (google()) "Sign in with Google" }
            }
        }
    })
}

fn document(body: &Html) -> String {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width";
                meta name="color-scheme" content="light dark";
                title { "Email reports" }
                link rel="stylesheet" href="/style.css";
            }
            (body)
        }
    }
    .into_string()
}

const fn envelope() -> Html {
    html! {
        svg.logo.envelope viewBox="0 0 48 48" aria-hidden="true" {
            rect width="48" height="48" rx="12" {}
            path d="M11 16h26v17H11zM11 17l13 10 13-10" {}
        }
    }
}

/// Google's logo, in the colors it requires.
const fn google() -> Html {
    html! {
        svg.logo viewBox="0 0 48 48" aria-hidden="true" {
            path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" {}
            path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" {}
            path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" {}
            path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" {}
        }
    }
}

fn controls(filter: &Filter, domains: &[String]) -> Html {
    html! {
        form method="get" {
            label {
                "Domain "
                select name="domain" {
                    option value="" { "All" }
                    @for domain in domains {
                        option value=(domain) selected[filter.domain.as_ref() == Some(domain)] {
                            (domain)
                        }
                    }
                }
            }
            label {
                "Period "
                select name="days" {
                    @for days in PERIODS {
                        option value=(days) selected[filter.days == *days] { (days) " days" }
                    }
                }
            }
            button { "Show" }
        }
    }
}

fn findings(findings: &[Finding]) -> Html {
    html! {
        section {
            h2 { "Needs attention" }
            @if findings.is_empty() {
                p.good { span aria-hidden="true" { "✓ " } "Nothing in the last 7 days." }
            } @else {
                ul.findings {
                    @for finding in findings {
                        li {
                            strong { span aria-hidden="true" { "⚠ " } (finding.title()) }
                            p { (finding.detail) }
                            p.muted { (finding.advice()) }
                        }
                    }
                }
            }
        }
    }
}

fn totals(data: &Data) -> Html {
    let passed: u64 = data.days.iter().map(|day| day.pass).sum();
    let failed: u64 = data.days.iter().map(Day::failures).sum();
    let unknown: u64 = data.days.iter().map(|day| day.unknown).sum();
    let tls_failures: u64 = data.tls.iter().map(|tls| tls.failures).sum();
    let sent = passed.saturating_add(failed);
    html! {
        dl.tiles {
            div { dt { "Messages" } dd { (number(sent)) } }
            div { dt { "Passed DMARC" } dd { (percent(passed, sent)) } }
            div { dt { "Failed, unknown sender" } dd { (number(unknown)) } }
            div { dt { "TLS failures" } dd { (number(tls_failures)) } }
            div { dt { "Last report" } dd { (data.last_report.as_deref().unwrap_or("None yet")) } }
        }
    }
}

fn sources(sources: &[Source]) -> Html {
    html! {
        section {
            h2 { "Senders that failed DMARC" }
            @if sources.is_empty() {
                p.muted { "None." }
            } @else {
                div.scroll {
                    table {
                        thead {
                            tr {
                                th { "Sender" }
                                th { "Sent as" }
                                th { "Kind" }
                                th.number { "Messages" }
                                th.number { "Delivered" }
                                th { "Last seen" }
                            }
                        }
                        tbody {
                            @for source in sources {
                                tr {
                                    td {
                                        (source.ip)
                                        @if let Some(name) = source.vendor.as_ref().or(source.hostname.as_ref()) {
                                            br;
                                            span.muted { (name) }
                                        }
                                    }
                                    td { (source.domain) }
                                    td { (source.category.map_or("Not looked up yet", label)) }
                                    td.number { (number(source.count)) }
                                    td.number { (number(source.delivered)) }
                                    td { (source.last) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn tls(rows: &[Tls]) -> Html {
    html! {
        section {
            h2 { "TLS" }
            @if rows.is_empty() {
                p.muted { "No reports." }
            } @else {
                div.scroll {
                    table {
                        thead {
                            tr {
                                th { "Domain" }
                                th.number { "Encrypted" }
                                th.number { "Failed" }
                                th { "Why" }
                            }
                        }
                        tbody {
                            @for row in rows {
                                tr {
                                    td { (row.domain) }
                                    td.number { (number(row.successes)) }
                                    td.number { (number(row.failures)) }
                                    td { (row.kinds.as_deref().unwrap_or_default()) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn problems(problems: &[Problem]) -> Html {
    html! {
        @if !problems.is_empty() {
            section {
                h2 { "Could not be read" }
                ul {
                    @for problem in problems {
                        li { (problem.label) ": " (problem.reason) }
                    }
                }
            }
        }
    }
}

const fn label(category: Category) -> &'static str {
    match category {
        Category::Pass => "Passed",
        Category::KnownForwarder => "Known forwarder",
        Category::LikelyForwarded => "Likely forwarded",
        Category::Unknown => "Unknown sender",
    }
}

/// A number with its thousands separated.
fn number(value: u64) -> String {
    let digits = value.to_string();
    let mut separated = String::new();
    for (index, digit) in digits.chars().enumerate() {
        let left = digits.len().saturating_sub(index);
        if index > 0 && left.is_multiple_of(3) {
            separated.push(',');
        }
        separated.push(digit);
    }
    separated
}

/// A share, rounded down so that 100% means all.
fn percent(part: u64, whole: u64) -> String {
    let permille = u128::from(part)
        .saturating_mul(1000)
        .checked_div(u128::from(whole));
    permille.map_or_else(
        || "–".to_owned(),
        |permille| match (permille.div_euclid(10), permille.rem_euclid(10)) {
            (percent, 0) => format!("{percent}%"),
            (percent, tenth) => format!("{percent}.{tenth}%"),
        },
    )
}

#[cfg(test)]
mod tests {
    use email_reports_core::category::Category;

    use super::{Data, Day, Filter, Refusal, Source, number, percent, render, render_login};

    fn filter() -> Filter {
        Filter {
            days: 30,
            domain: Some("example.com".to_owned()),
        }
    }

    #[test]
    fn numbers_are_readable() {
        assert_eq!(number(0), "0");
        assert_eq!(number(999), "999");
        assert_eq!(number(1_234_567), "1,234,567");
    }

    #[test]
    fn all_but_one_is_not_all() {
        assert_eq!(percent(0, 0), "–");
        assert_eq!(percent(5, 5), "100%");
        assert_eq!(percent(99_999, 100_000), "99.9%");
    }

    #[test]
    fn an_empty_page_says_so() {
        let page = render(&filter(), &Data::default());
        assert!(page.contains("Nothing in the last 7 days."));
        assert!(page.contains("None yet"));
    }

    #[test]
    fn what_a_stranger_wrote_is_escaped() {
        let page = render(
            &filter(),
            &Data {
                domains: vec!["example.com".to_owned()],
                days: vec![Day {
                    date: "2026-12-25".to_owned(),
                    unknown: 2,
                    ..Day::default()
                }],
                sources: vec![Source {
                    ip: "<script>".to_owned(),
                    hostname: None,
                    vendor: None,
                    domain: "example.com".to_owned(),
                    category: Some(Category::Unknown),
                    count: 2,
                    delivered: 0,
                    last: "2026-12-25".to_owned(),
                }],
                ..Data::default()
            },
        );
        assert!(!page.contains("<script>"));
        assert!(page.contains("&lt;script&gt;"));
        assert!(page.contains("<option value=\"example.com\" selected>"));
    }

    #[test]
    fn says_who_was_refused() {
        assert!(!render_login(None).contains("role=\"alert\""));
        let page = render_login(Some(&Refusal::NotAllowed("<b>@example.com".to_owned())));
        assert!(page.contains("&lt;b&gt;@example.com"));
    }
}

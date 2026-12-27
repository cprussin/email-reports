//! Pieces that several pages use.

use email_reports_core::category::Category;
use maud::{Html, html};

use crate::data::FAILURES;
use crate::{Filter, Report, ReportKind, Sender};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

pub(crate) const fn label(category: Category) -> &'static str {
    match category {
        Category::Pass => "Passed",
        Category::KnownForwarder => "Known forwarder",
        Category::LikelyForwarded => "Likely forwarded",
        Category::Unknown => "Unknown sender",
    }
}

/// A category, with the color the chart gives it.
pub(crate) fn category(category: Option<Category>) -> Html {
    let series = FAILURES
        .iter()
        .position(|failure| Some(*failure) == category);
    let class = match (series, category) {
        (Some(index), _) => format!("key series-{index}"),
        (None, Some(_)) => "key passed".to_owned(),
        (None, None) => "key pending".to_owned(),
    };
    html! {
        span.badge { span class=(class) {} (category.map_or("Not looked up yet", label)) }
    }
}

/// A verdict on a check, such as `pass`.
pub(crate) fn verdict(name: &str, result: &str) -> Html {
    let has_passed = result == "pass";
    html! {
        span class={ "verdict " (if has_passed { "yes" } else { "no" }) } {
            span aria-hidden="true" { (if has_passed { "✓" } else { "✕" }) }
            " " (name)
            span.unseen { ": " (result) }
        }
    }
}

/// What a receiver did, in words.
pub(crate) fn disposition(disposition: &str) -> &str {
    match disposition {
        "none" | "pass" => "Delivered",
        "quarantine" => "Sent to spam",
        "reject" => "Rejected",
        other => other,
    }
}

/// How much of `whole` is `part`, as a bar and a number.
pub(crate) fn meter(part: u64, whole: u64) -> Html {
    html! {
        span.meter {
            @if whole > 0 {
                svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true" {
                    rect.track width="100" height="6" {}
                    rect.fill width=(width(part, whole)) height="6" {}
                }
            }
            span { (percent(part, whole)) }
        }
    }
}

/// A part of 100, for drawing.
fn width(part: u64, whole: u64) -> u64 {
    u128::from(part)
        .saturating_mul(100)
        .checked_div(u128::from(whole))
        .and_then(|width| width.try_into().ok())
        .unwrap_or_default()
}

pub(crate) fn senders(senders: &[Sender], filter: &Filter) -> Html {
    html! {
            table.rows.senders {
                thead {
                    tr {
                        th { "Sender" }
                        th { "Kind" }
                        th { "Sent as" }
                        th.number { "Messages" }
                        th.number { "Delivered" }
                        th { "Last seen" }
                    }
                }
                tbody {
                    @for sender in senders {
                        tr {
                            td {
                                a.row href=(filter.sender(&sender.ip)) { (sender.ip) }
                                @if let Some(name) = sender.vendor.as_ref().or(sender.hostname.as_ref()) {
                                    div.muted { (name) }
                                }
                            }
                            td.kind { (category(sender.category)) }
                            td.domain { span.narrow { "as " } (sender.domain) }
                            td.number.total { (number(sender.count)) (unit(sender.count, "message", "messages")) }
                            td.number.delivered { (number(sender.delivered)) span.narrow { " delivered" } }
                            td.day { (day(&sender.last)) }
                        }
                    }
                }
            }
    }
}

pub(crate) fn reports(reports: &[Report]) -> Html {
    html! {
            table.rows.reports {
                thead {
                    tr {
                        th { "Reporter" }
                        th { "Day" }
                        th { "Result" }
                        th { "Type" }
                        th { "Domain" }
                        th.number { "Total" }
                    }
                }
                tbody {
                    @for report in reports {
                        tr {
                            td { a.row href={ "/reports/" (report.id) } { (report.org) } }
                            td.day { (day(&report.day)) }
                            td.result { (result(report)) }
                            td.kind { span class={ "tag " (report.kind.as_str()) } { (kind(report.kind)) } }
                            td.domain { (report.domain) }
                            td.number.total {
                                (number(report.total))
                                @match report.kind {
                                    ReportKind::Dmarc => (unit(report.total, "message", "messages")),
                                    ReportKind::Tls => (unit(report.total, "session", "sessions")),
                                }
                            }
                        }
                    }
                }
            }
    }
}

/// What a number counts, for a phone, where columns have no headings.
fn unit(count: u64, one: &str, many: &str) -> Html {
    html! { span.narrow { " " (if count == 1 { one } else { many }) } }
}

pub(crate) const fn kind(kind: ReportKind) -> &'static str {
    match kind {
        ReportKind::Dmarc => "DMARC",
        ReportKind::Tls => "TLS",
    }
}

fn result(report: &Report) -> Html {
    html! {
        @if report.failed == 0 {
            span.verdict.yes { span aria-hidden="true" { "✓" } " All passed" }
        } @else {
            span.verdict.no { span aria-hidden="true" { "✕" } " " (number(report.failed)) " failed" }
        }
    }
}

/// A card for each of the pairs.
pub(crate) fn facts(facts: &[(&str, Html)]) -> Html {
    html! {
        dl.facts {
            @for (name, value) in facts {
                div { dt { (name) } dd { (value) } }
            }
        }
    }
}

/// `2026-12-05`, or that with a time after it, as `Dec 5`.
pub(crate) fn day(date: &str) -> String {
    let mut parts = date.get(..10).unwrap_or(date).split('-').skip(1);
    let month = parts
        .next()
        .and_then(|month| month.parse::<usize>().ok())
        .and_then(|month| MONTHS.get(month.checked_sub(1)?));
    match (month, parts.next()) {
        (Some(month), Some(day)) => format!("{month} {}", day.trim_start_matches('0')),
        _ => date.to_owned(),
    }
}

/// `2026-12-05 09:30` as `Dec 5, 2026, 09:30 UTC`.
pub(crate) fn time(time: &str) -> String {
    match (time.get(..4), time.split_once(' ')) {
        (Some(year), Some((date, clock))) => format!("{}, {year}, {clock} UTC", day(date)),
        _ => time.to_owned(),
    }
}

/// `count`, and the right one of two words for it.
pub(crate) fn counted(count: u64, one: &str, many: &str) -> String {
    format!("{} {}", number(count), if count == 1 { one } else { many })
}

/// A number with its thousands separated.
pub(crate) fn number(value: u64) -> String {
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
pub(crate) fn percent(part: u64, whole: u64) -> String {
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
    use super::{counted, day, number, percent, time};

    #[test]
    fn numbers_are_readable() {
        assert_eq!(number(0), "0");
        assert_eq!(number(999), "999");
        assert_eq!(number(1_234_567), "1,234,567");
        assert_eq!(counted(1, "message", "messages"), "1 message");
    }

    #[test]
    fn all_but_one_is_not_all() {
        assert_eq!(percent(0, 0), "–");
        assert_eq!(percent(5, 5), "100%");
        assert_eq!(percent(99_999, 100_000), "99.9%");
    }

    #[test]
    fn dates_are_readable() {
        assert_eq!(day("2026-12-05"), "Dec 5");
        assert_eq!(time("2026-01-20 09:30"), "Jan 20, 2026, 09:30 UTC");
        assert_eq!(day("2026-13-05"), "2026-13-05");
        assert_eq!(day("é"), "é");
        assert_eq!(time(""), "");
    }
}

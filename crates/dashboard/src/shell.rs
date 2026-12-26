//! What every page has around it.

use maud::{DOCTYPE, Html, html};

use crate::{Filter, Listing, PERIODS};

/// The part of the site a page is in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Overview,
    Reports,
    Senders,
}

/// Renders a page. `filter` is what its links to other parts keep.
pub(crate) fn page(title: &str, tab: Tab, filter: &Filter, body: &Html) -> String {
    let tabs = [
        (Tab::Overview, "Overview", filter.overview()),
        (Tab::Reports, "Reports", Listing::of(filter).link()),
        (Tab::Senders, "Senders", filter.senders(true)),
    ];
    document(
        title,
        &html! {
            body {
                header.bar {
                    div {
                        a.brand href="/" {
                            img src="/icon.svg" alt="" width="28" height="28";
                            span { "Email reports" }
                        }
                        nav aria-label="Main" {
                            @for (own, name, link) in tabs {
                                a href=(link) aria-current=[(own == tab).then_some("page")] { (name) }
                            }
                        }
                        form method="post" action="/logout" { button { "Log out" } }
                    }
                }
                main { (body) }
            }
        },
    )
}

pub(crate) fn document(title: &str, body: &Html) -> String {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width";
                meta name="color-scheme" content="light dark";
                title { (title) " · Email reports" }
                link rel="icon" href="/icon.svg";
                link rel="stylesheet" href="/style.css";
            }
            (body)
        }
    }
    .into_string()
}

/// A page's heading, with links to it for other domains and periods.
pub(crate) fn heading(
    title: &str,
    filter: &Filter,
    domains: &[String],
    link: &dyn Fn(Filter) -> String,
) -> Html {
    html! {
        div.heading {
            h1 { (title) }
            div.controls {
                details.menu {
                    summary { (filter.domain.as_deref().unwrap_or("All domains")) }
                    ul {
                        li {
                            a href=(link(filter.with_domain(None)))
                                aria-current=[filter.domain.is_none().then_some("true")] { "All domains" }
                        }
                        @for domain in domains {
                            li {
                                a href=(link(filter.with_domain(Some(domain))))
                                    aria-current=[(filter.domain.as_ref() == Some(domain)).then_some("true")] {
                                    (domain)
                                }
                            }
                        }
                    }
                }
                (periods(filter, link))
            }
        }
    }
}

/// Links to a page for other periods.
pub(crate) fn periods(filter: &Filter, link: &dyn Fn(Filter) -> String) -> Html {
    let choices = PERIODS.iter().map(|days| {
        (
            format!("{days} days"),
            link(filter.with_days(*days)),
            filter.days == *days,
        )
    });
    choice("Period", choices)
}

/// A row of links, one of them current.
pub(crate) fn choice(
    label: &str,
    choices: impl IntoIterator<Item = (String, String, bool)>,
) -> Html {
    html! {
        div.choice role="group" aria-label=(label) {
            @for (name, link, is_current) in choices {
                a href=(link) aria-current=[is_current.then_some("true")] { (name) }
            }
        }
    }
}

/// Renders a page for an address with nothing at it.
#[must_use]
pub fn render_missing() -> String {
    page(
        "Not found",
        Tab::Overview,
        &Filter::default(),
        &html! {
            section.empty {
                h1 { "Nothing here" }
                p.muted { "There is no such page, report or sender." }
                p { a href="/" { "Go to the overview" } }
            }
        },
    )
}

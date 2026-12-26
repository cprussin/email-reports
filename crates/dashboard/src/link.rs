//! Addresses of the pages.

use form_urlencoded::Serializer;

use crate::{Listing, ReportKind};

/// The domain and period a page covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    /// How far back, in days.
    pub days: u16,
    /// The one domain shown, if not all.
    pub domain: Option<String>,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            days: 30,
            domain: None,
        }
    }
}

impl Filter {
    pub(crate) fn with_domain(&self, domain: Option<&str>) -> Self {
        Self {
            domain: domain.map(str::to_owned),
            ..self.clone()
        }
    }

    pub(crate) fn with_days(&self, days: u16) -> Self {
        Self {
            days,
            ..self.clone()
        }
    }

    pub(crate) fn overview(&self) -> String {
        self.link("/", &[])
    }

    pub(crate) fn senders(&self, only_failures: bool) -> String {
        self.link(
            "/senders",
            &[("show", if only_failures { "failed" } else { "all" })],
        )
    }

    pub(crate) fn sender(&self, ip: &str) -> String {
        self.with_domain(None).link("/sender", &[("ip", ip)])
    }

    fn link(&self, path: &str, more: &[(&str, &str)]) -> String {
        let mut query = Serializer::new(String::new());
        query.append_pair("days", &self.days.to_string());
        if let Some(domain) = &self.domain {
            query.append_pair("domain", domain);
        }
        query.extend_pairs(more);
        format!("{path}?{}", query.finish())
    }
}

impl Listing {
    pub(crate) fn of(filter: &Filter) -> Self {
        Self {
            filter: filter.clone(),
            ..Self::default()
        }
    }

    pub(crate) fn link(&self) -> String {
        let page = self.page.to_string();
        let mut more = Vec::new();
        if let Some(kind) = self.kind {
            more.push(("kind", kind.as_str()));
        }
        if let Some(day) = &self.day {
            more.push(("day", day));
        }
        if self.only_failures {
            more.push(("show", "failed"));
        }
        if self.page > 0 {
            more.push(("page", &page));
        }
        self.filter.link("/reports", &more)
    }

    pub(crate) fn with_filter(&self, filter: Filter) -> Self {
        Self {
            filter,
            day: None,
            page: 0,
            ..self.clone()
        }
    }

    pub(crate) fn with_kind(&self, kind: Option<ReportKind>) -> Self {
        Self {
            kind,
            page: 0,
            ..self.clone()
        }
    }

    pub(crate) fn with_failures(&self, only_failures: bool) -> Self {
        Self {
            only_failures,
            page: 0,
            ..self.clone()
        }
    }

    pub(crate) fn with_day(&self, day: Option<&str>) -> Self {
        Self {
            day: day.map(str::to_owned),
            page: 0,
            ..self.clone()
        }
    }

    pub(crate) fn with_page(&self, page: u16) -> Self {
        Self {
            page,
            ..self.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Filter;
    use crate::{Listing, ReportKind};

    #[test]
    fn links_escape_what_strangers_wrote() {
        assert_eq!(
            Filter::default().sender("a&b=\"c"),
            "/sender?days=30&ip=a%26b%3D%22c"
        );
    }

    #[test]
    fn a_new_filter_starts_from_the_first_page() {
        let listing = Listing {
            page: 3,
            ..Listing::default()
        };
        assert_eq!(
            listing.with_kind(Some(ReportKind::Tls)).link(),
            "/reports?days=30&kind=tls"
        );
    }
}

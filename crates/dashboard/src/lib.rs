//! Renders what the reports say as pages, with no script.

mod chart;
mod data;
mod link;
mod login;
mod overview;
mod parts;
mod reports;
mod senders;
mod shell;

pub use data::{
    Day, Domain, Listing, Overview, Policy, Record, Report, ReportKind, Reports, Sender,
    SenderDetail, Senders,
};
pub use link::Filter;
pub use login::{Refusal, render as render_login};
pub use overview::render as render_overview;
pub use reports::{render as render_reports, render_dmarc, render_tls};
pub use senders::{render as render_senders, render_one as render_sender};
pub use shell::render_missing;

/// The pages' stylesheet.
pub const STYLE: &str = include_str!("style.css");

/// The pages' icon, as SVG.
pub const ICON: &str = include_str!("icon.svg");

/// The periods a page can cover, in days.
pub const PERIODS: &[u16] = &[7, 30, 90];

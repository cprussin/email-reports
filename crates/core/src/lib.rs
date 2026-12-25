//! Reads DMARC aggregate reports (RFC 7489) and SMTP TLS reports (RFC 8460)
//! out of the mail that carries them.
//!
//! Every input comes from a stranger. Text is cleaned as it is read, sizes are
//! capped, and whatever cannot be read is returned as a [`Problem`].

pub mod alert;
pub mod category;
pub mod dmarc;
pub mod dns;
pub mod message;
mod text;
pub mod tls;
mod unpack;

use serde::{Deserialize, Serialize};

/// Something in a message that could not be read.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Problem {
    /// Where it is, such as `reports.zip:one.xml`.
    pub label: String,
    /// What is wrong with it.
    pub reason: String,
}

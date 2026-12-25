//! Collects the report mail Resend receives, and stores what it says.
//!
//! Each run takes three steps, and a failure in one does not stop the next:
//!
//! 1. `collect` copies new mail to R2.
//! 2. `process` reads the reports out of it, into D1.
//! 3. `sort` looks up the addresses that failed DMARC, and sorts them.
//!
//! The free plan allows 50 outside requests a run. The steps' limits share
//! them out.

#![expect(
    clippy::future_not_send,
    reason = "a Worker has one thread, and JavaScript values cannot leave it"
)]

mod collect;
mod http;
mod process;
mod sort;

use worker::{Env, ScheduleContext, ScheduledEvent, console_error, event};

/// The D1 binding.
const DATABASE: &str = "DB";

/// The R2 binding.
const RAW: &str = "RAW";

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _context: ScheduleContext) {
    if let Err(error) = collect::run(&env, event.schedule()).await {
        console_error!("collect: {error}");
    }
    if let Err(error) = process::run(&env).await {
        console_error!("process: {error}");
    }
    if let Err(error) = sort::run(&env).await {
        console_error!("sort: {error}");
    }
}

/// Where a message is in R2.
fn raw_key(id: &str) -> String {
    format!("raw/{id}.eml")
}

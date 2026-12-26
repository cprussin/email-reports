//! Collects the report mail Resend receives, stores what it says, and shows it.
//!
//! Each run takes four steps, and a failure in one does not stop the next:
//!
//! 1. `collect` copies new mail to R2.
//! 2. `process` reads the reports out of it, into D1.
//! 3. `sort` looks up the addresses that failed DMARC, and sorts them.
//! 4. `alert` emails about whatever needs a person.
//!
//! The free plan allows 50 outside requests a run. The steps' limits share
//! them out.

#![expect(
    clippy::future_not_send,
    reason = "a Worker has one thread, and JavaScript values cannot leave it"
)]

mod alert;
mod collect;
mod findings;
mod http;
mod login;
mod page;
mod process;
mod queries;
mod sort;

use worker::{
    Context, Env, Request, Response, Result, ScheduleContext, ScheduledEvent, console_error, event,
};

/// The D1 binding.
const DATABASE: &str = "DB";

/// The R2 binding.
const RAW: &str = "RAW";

#[event(scheduled)]
async fn scheduled(event: ScheduledEvent, env: Env, _context: ScheduleContext) {
    let collected = log("collect", &collect::run(&env, event.schedule()).await);
    let processed = log("process", &process::run(&env).await);
    // Other people's DNS fails often, and is tried again.
    log("sort", &sort::run(&env).await);
    let alerted = log("alert", &alert::run(&env).await);
    if collected && processed && alerted {
        log("heartbeat", &beat(&env).await);
    }
}

#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: Context) -> Result<Response> {
    page::serve(&request, &env).await
}

/// Logs a step's failure. Returns whether it succeeded.
fn log(step: &str, result: &Result<()>) -> bool {
    if let Err(error) = result {
        console_error!("{step}: {error}");
    }
    result.is_ok()
}

/// Records that a run went well.
async fn beat(env: &Env) -> Result<()> {
    env.d1(DATABASE)?
        .prepare(
            "INSERT INTO heartbeat (id, finished_at) VALUES (1, unixepoch())
            ON CONFLICT (id) DO UPDATE SET finished_at = excluded.finished_at",
        )
        .run()
        .await?;
    Ok(())
}

/// Where a message is in R2.
fn raw_key(id: &str) -> String {
    format!("raw/{id}.eml")
}

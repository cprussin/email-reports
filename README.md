# email-reports

A Cloudflare Worker that reads the DMARC and SMTP TLS reports mail providers
send about a domain, so nobody has to read them by hand.

It emails only when something needs a person, and has a dashboard for the rest.

Every 15 minutes it:

1. Copies new mail from [Resend](https://resend.com) to R2.
2. Reads the reports out of it, into D1.
3. Looks up each address that failed DMARC, and sorts it:

| Category           | Meaning                                                      |
| ------------------ | ------------------------------------------------------------ |
| `pass`             | DMARC passed                                                 |
| `known_forwarder`  | A forwarder or scanner known to break DMARC                  |
| `likely_forwarded` | Our mail, relayed: an aligned signature survived             |
| `unknown`          | An unauthorized sender or a spoofer                          |

4. Emails about anything new that needs a person:
   - our own mail fails DMARC, or passes on SPF alone
   - a delivery to us fails TLS
   - a mailing service sends as us without authorization
   - reports stop, or cannot be read

A problem that goes on is repeated weekly. Spoofed and forwarded mail is only on
the dashboard.

## Dashboard

- **Overview**: what needs attention, failures by day, and each domain's results.
- **Reports**: every report, by domain, period, type and result. Each opens to
  what it says of each sender, why that passed or failed, and the email it came
  in.
- **Senders**: each address that sent as us, and everything reported about it.

## Deploy

Each release has the built Worker as an npm package. Depend on it by URL, and
point Wrangler at it:

```toml
name = "reports"
main = "node_modules/email-reports/dist/index.js"
compatibility_date = "2026-07-30"
workers_dev = true

[triggers]
crons = ["*/15 * * * *"]

[vars]
# Mail to any other domain on the Resend account is left alone.
REPORT_DOMAIN = "reports.example.com"
ALERT_FROM = "alerts@reports.example.com"
ALERT_TO = "you@example.com"
# Domains the names of our own mail servers are under.
OWN_SENDERS = "google.com amazonses.com"
# Links the emails to the dashboard. Optional.
DASHBOARD_URL = "https://reports.example.workers.dev"

# Who can see the dashboard, separated by spaces.
ALLOWED_EMAILS = "you@example.com"
GOOGLE_CLIENT_ID = "123-abc.apps.googleusercontent.com"

[[r2_buckets]]
binding = "RAW"
bucket_name = "email-reports"

[[d1_databases]]
binding = "DB"
database_name = "email-reports"
migrations_dir = "node_modules/email-reports/migrations"
```

Watch `heartbeat.finished_at` from outside: a Worker that has stopped cannot say
so.

`RESEND_API_KEY` is a secret, and needs full access: Resend has no narrower key
that can read received mail.

The dashboard's login needs a Google OAuth client, of type "Web application",
with the redirect URI `https://<the Worker's address>/callback`. Its secret is
the secret `GOOGLE_CLIENT_SECRET`; a new one logs everyone out.

## Develop

`nix develop` has every tool. Without Nix, install the ones `flake.nix` lists.

- `bun run test` runs what CI runs.
- `bun run fix` formats.
- A push to `main` with a new `version` in `package.json` publishes a release.

## Layout

- `crates/core`: reads and sorts reports. No Cloudflare in it.
- `crates/dashboard`: renders the dashboard.
- `crates/worker`: the Worker.
- `migrations`: the D1 schema.
- `e2e`: runs the built Worker in Cloudflare's runtime, with Resend and DNS
  stood in for.

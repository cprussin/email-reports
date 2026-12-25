# email-reports

A Cloudflare Worker that reads the DMARC and SMTP TLS reports mail providers
send about a domain, so nobody has to read them by hand.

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

## Deploy

Each release has the built Worker as an npm package. Depend on it by URL, and
point Wrangler at it:

```toml
name = "reports"
main = "node_modules/email-reports/dist/index.js"
compatibility_date = "2026-07-30"

[triggers]
crons = ["*/15 * * * *"]

[vars]
# Mail to any other domain on the Resend account is left alone.
REPORT_DOMAIN = "reports.example.com"

[[r2_buckets]]
binding = "RAW"
bucket_name = "email-reports"

[[d1_databases]]
binding = "DB"
database_name = "email-reports"
migrations_dir = "node_modules/email-reports/migrations"
```

`RESEND_API_KEY` is a secret, and needs full access: Resend has no narrower key
that can read received mail.

## Develop

`nix develop` has every tool. Without Nix, install the ones `flake.nix` lists.

- `bun run test` runs what CI runs.
- `bun run fix` formats.
- A push to `main` with a new `version` in `package.json` publishes a release.

## Layout

- `crates/core`: reads and sorts reports. No Cloudflare in it.
- `crates/worker`: the Worker.
- `migrations`: the D1 schema.
- `e2e`: runs the built Worker in Cloudflare's runtime, with Resend and DNS
  stood in for.

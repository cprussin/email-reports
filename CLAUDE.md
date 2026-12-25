# Working in this repository

- This repository is public. Keep out real domains, addresses, reports and
  account details.
- Everything in a report is written by a stranger. Parsing must not panic, and
  sizes must be capped.
- Every lint is an error. Fix the code rather than the lint. An exemption needs
  a reason beside it.
- Write the failing test first. Logic belongs in `crates/core`, where a unit
  test reaches it. `e2e` covers SQL, bindings and requests.
- A run may make 50 outside requests on Cloudflare's free plan. `lib.rs` says
  how the steps share them.
- Never edit a migration that has been released. Add another.
- American spelling. Short sentences. Comments say why.
- `bun run test` must pass before a push.

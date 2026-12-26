// Runs the built Worker in Cloudflare's runtime, against a stand-in for Resend
// and for DNS. Build it first, with `bun run build`.

import { afterEach, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { Miniflare, Response } from "miniflare";

const NOW = new Date("2026-12-25T00:00:00Z");

const MIGRATIONS = new URL("../migrations", import.meta.url).pathname;

const BUILD = new URL("../dist", import.meta.url).pathname;

type Mail = {
  created_at?: string;
  id: string;
  to: string[];
  received_for?: string[];
  /** What the raw message is. Null is one Resend has lost. */
  raw?: string | null;
};

type World = {
  broken?: string[];
  dns?: Record<string, { status?: number; answers?: string[] }>;
  mail: Mail[];
  pageSize?: number;
  /** What Google says of whoever logs in. Absent if it refuses the code. */
  google?: object;
  isLoginUnset?: boolean;
};

type RecordFields = {
  count?: number;
  dkim?: string;
  ip?: string;
  signature?: string;
  spf?: string;
  spfDomain?: string;
  spfResult?: string;
};

type Email = { from: string; subject: string; text: string; to: string[] };

type Request = { authorization: string | null; url: URL };

const running: Miniflare[] = [];

afterEach(async () => {
  await Promise.all(running.splice(0).map((worker) => worker.dispose()));
});

test("stores the raw message", async () => {
  const { bucket, requests, run } = await start({ mail: [report("a")] });
  await run();

  expect(await bucket()).toEqual({ "raw/a.eml": "mail a" });
  expect(requests[0]?.url.searchParams.get("start_date")).toBe(
    "2026-12-18T00:00:00.000Z",
  );
});

test("sends the API key to Resend and nowhere else", async () => {
  const { requests, run } = await start({
    mail: [report("a", dmarc(record()))],
  });
  await run();

  expect(new Set(requests.map(({ url }) => url.hostname))).toEqual(
    new Set(["api.resend.com", "files.example", "cloudflare-dns.com"]),
  );
  for (const { authorization, url } of requests) {
    expect(authorization).toBe(
      url.hostname === "api.resend.com" ? "Bearer key" : null,
    );
  }
});

test("does not fetch what it already has", async () => {
  const { requests, run } = await start({ mail: [report("a")] });
  await run();
  requests.length = 0;
  await run();

  expect(requests).toHaveLength(1);
});

test("leaves mail to other domains alone", async () => {
  const { bucket, run } = await start({
    mail: [
      { id: "other", to: ["help@example.com"] },
      { id: "lookalike", to: ["dmarc@evil-reports.example.com"] },
      {
        id: "envelope",
        received_for: ["DMARC@Reports.Example.com"],
        to: ["undisclosed"],
      },
      { id: "named", to: ["DMARC <dmarc@reports.example.com>"] },
    ],
  });
  await run();

  expect(Object.keys(await bucket())).toEqual([
    "raw/envelope.eml",
    "raw/named.eml",
  ]);
});

test("follows pages", async () => {
  const { bucket, run } = await start({
    mail: ["a", "b", "c"].map((id) => report(id)),
    pageSize: 1,
  });
  await run();

  expect(Object.keys(await bucket())).toHaveLength(3);
});

test("works through a backlog, within the free plan's 50 requests", async () => {
  const { bucket, requests, run } = await start({
    mail: Array.from({ length: 15 }, (_, index) =>
      report(`m${index}`, dmarc(record({ ip: `192.0.2.${index}` }), index)),
    ),
  });
  await run();
  expect(Object.keys(await bucket())).toHaveLength(10);
  expect(requests.length).toBeLessThanOrEqual(50);
  await run();
  expect(Object.keys(await bucket())).toHaveLength(15);
});

test("stores the rest when one fails, and retries the one", async () => {
  const world: World = {
    broken: ["a"],
    mail: [report("a"), report("b", null), report("c")],
  };
  const { bucket, run } = await start(world);
  await run();
  expect(Object.keys(await bucket())).toEqual(["raw/c.eml"]);

  world.broken = [];
  await run();
  expect(Object.keys(await bucket())).toEqual(["raw/a.eml", "raw/c.eml"]);
});

test("reads a DMARC report into the database, once", async () => {
  const xml = dmarc(record({ dkim: "pass" }) + record({ count: 0 }));
  const { query, run } = await start({
    mail: [report("a", xml), report("b", xml)],
  });
  await run();

  expect(
    await query("SELECT org, domain, begin_at, end_at FROM dmarc_reports"),
  ).toEqual([
    {
      begin_at: 1_756_684_800,
      domain: "example.com",
      end_at: 1_756_771_199,
      org: "reporter",
    },
  ]);
  expect(
    await query(
      `SELECT ip, count, policy, category, aligned_dkim,
        dkim_auth ->> '$[0].selector' AS selector FROM dmarc_records`,
    ),
  ).toEqual([
    {
      aligned_dkim: 1,
      category: "pass",
      count: 3,
      ip: "192.0.2.1",
      policy: "p=reject",
      selector: "s1",
    },
  ]);
  expect(await query("SELECT * FROM problems")).toEqual([]);
  expect(
    await query("SELECT id FROM messages WHERE processed_at IS NULL"),
  ).toEqual([]);
});

test("reads a TLS report into the database", async () => {
  const { query, run } = await start({ mail: [report("a", tls())] });
  await run();

  expect(
    await query("SELECT org, report_id, begin_at, end_at FROM tls_reports"),
  ).toEqual([
    {
      begin_at: 1_756_684_800,
      end_at: 1_756_771_199,
      org: "reporter",
      report_id: "t1",
    },
  ]);
  expect(
    await query(
      `SELECT domain, successes, failures,
        details ->> '$[0].kind' AS failure FROM tls_policies`,
    ),
  ).toEqual([
    {
      domain: "example.com",
      failure: "certificate-expired",
      failures: 1,
      successes: 5,
    },
  ]);
});

test("records mail with no report in it as a problem", async () => {
  const { query, run } = await start({ mail: [report("a")] });
  await run();

  expect(await query("SELECT * FROM problems")).toEqual([
    { label: "message", message_id: "a", reason: "no report in it" },
  ]);
});

test("sorts failures by who the address belongs to", async () => {
  const forwarder = "relay.us.cloud-sec-av.com";
  const { query, run } = await start({
    dns: {
      "1.2.0.192.in-addr.arpa": { answers: [`${forwarder}.`] },
      "2.2.0.192.in-addr.arpa": { answers: [`${forwarder}.`] },
      [forwarder]: { answers: ["192.0.2.1"] },
    },
    mail: [
      report(
        "a",
        dmarc(
          record({ dkim: "fail", ip: "192.0.2.1" }) +
            record({ dkim: "fail", ip: "192.0.2.2" }) +
            record({ dkim: "fail", ip: "192.0.2.3", signature: "pass" }),
        ),
      ),
    ],
  });
  await run();

  expect(
    await query(
      "SELECT ip, category, hostnames FROM dmarc_records ORDER BY ip",
    ),
  ).toEqual([
    {
      category: "known_forwarder",
      hostnames: `["${forwarder}"]`,
      ip: "192.0.2.1",
    },
    { category: "unknown", hostnames: "[]", ip: "192.0.2.2" },
    { category: "likely_forwarded", hostnames: "[]", ip: "192.0.2.3" },
  ]);
});

test("tries a failed lookup again, but not forever", async () => {
  const { query, run } = await start({
    dns: { "1.2.0.192.in-addr.arpa": { status: 2 } },
    mail: [report("a", dmarc(record({ dkim: "fail" })))],
  });
  const categories = () => query("SELECT category FROM dmarc_records");
  await run();
  expect(await categories()).toEqual([{ category: null }]);

  for (let runs = 1; runs < 10; runs++) {
    await run();
  }
  expect(await categories()).toEqual([{ category: "unknown" }]);
});

test("says nothing when nothing needs a person", async () => {
  const { emails, query, run } = await start({
    mail: [
      report("passes", dmarc(record({ dkim: "pass", spf: "pass" }), 1)),
      report("forwarded", dmarc(record({ signature: "pass" }), 2)),
      report("spoofed", dmarc(record({ signature: "none" }), 3)),
      report("spam"),
      report("encrypted", tls(0)),
    ],
  });
  await run();

  expect(emails).toEqual([]);
  expect(await query("SELECT id FROM heartbeat")).toEqual([{ id: 1 }]);
});

test("emails once about a TLS failure, until it is a week old", async () => {
  const world: World = { mail: [report("a", tls())] };
  const { emails, query, run } = await start(world);
  await run();
  await run();
  expect(emails).toEqual([
    {
      from: "alerts@reports.example.com",
      subject: "example.com: 1 delivery to us failed TLS",
      text: expect.stringContaining(
        "certificate-expired, reported by reporter",
      ),
      to: ["person@example.com"],
    },
  ]);

  await query("UPDATE alerts SET notified_at = notified_at - 8 * 86400");
  await run();
  expect(emails).toHaveLength(2);
});

test("emails when mail from an address we authorized fails", async () => {
  const { emails, run } = await start({
    mail: [report("a", dmarc(record({ spfDomain: "send.example.com" })))],
  });
  await run();

  expect(emails.map(({ subject }) => subject)).toEqual([
    "example.com: 3 messages of our own failed DMARC",
  ]);
});

test("emails when our sender's signature fails", async () => {
  const { emails, run } = await start({
    dns: named("mail-1.google.com"),
    mail: [report("a", dmarc(record()))],
  });
  await run();

  expect(emails.map(({ subject }) => subject)).toEqual([
    "example.com: 3 messages of our own failed DMARC",
  ]);
});

test("emails when DKIM fails on most mail that passes SPF", async () => {
  const { emails, run } = await start({
    mail: [
      report(
        "a",
        dmarc(
          record({ count: 5, spf: "pass" }) +
            record({ count: 2, dkim: "pass", spf: "pass" }),
        ),
      ),
    ],
  });
  await run();

  expect(emails.map(({ subject }) => subject)).toEqual([
    "example.com: DKIM failed on 5 messages that passed SPF",
  ]);
});

test("emails once about a mailing service", async () => {
  const { emails, query, run } = await start({
    dns: named("o1.sendgrid.net"),
    mail: [report("a", dmarc(record({ signature: "none" })))],
  });
  await run();
  expect(emails.map(({ subject }) => subject)).toEqual([
    "example.com: a mailing service sent 3 messages that failed DMARC",
  ]);

  await query("UPDATE alerts SET notified_at = notified_at - 8 * 86400");
  await run();
  expect(emails).toHaveLength(1);
});

test("emails when reports stop, or cannot be read", async () => {
  const { emails, run } = await start({
    mail: [
      {
        ...report("a", dmarc(record({ dkim: "pass" }))),
        created_at: new Date(Date.now() - 3 * 86_400_000).toISOString(),
      },
      report("b", attach("application/gzip", "bad.xml.gz", "<feedback>")),
    ],
  });
  await run();

  expect(emails).toHaveLength(1);
  expect(emails[0]?.subject).toBe("2 email problems");
  expect(emails[0]?.text).toContain("No DMARC report for two days");
  expect(emails[0]?.text).toContain("b bad.xml.gz: not valid XML");
});

test("shows the dashboard to those who log in", async () => {
  const { get, origin, run } = await start({
    google: PERSON,
    mail: [
      report("a", dmarc(record({ signature: "none" }), 1, recently())),
      report("b", tls()),
    ],
  });
  await run();

  const login = await get("/login");
  expect(login.status).toBe(303);
  const to = new URL(login.headers.get("location") ?? "");
  expect(to.origin + to.pathname).toBe(
    "https://accounts.google.com/o/oauth2/v2/auth",
  );
  const { state = "", ...parameters } = Object.fromEntries(to.searchParams);
  expect(state).toHaveLength(43);
  expect(parameters).toEqual({
    client_id: "client",
    prompt: "select_account",
    redirect_uri: `${origin}/callback`,
    response_type: "code",
    scope: "openid email",
  });
  expect(login.headers.get("set-cookie")).toBe(
    `__Host-state=${state}; Max-Age=600; Path=/; HttpOnly; Secure; SameSite=Lax`,
  );

  const callback = await get(
    `/callback?code=code&state=${state}`,
    `__Host-state=${state}`,
  );
  expect(callback.status).toBe(303);
  expect(callback.headers.get("location")).toBe("/");
  const [cookie, ...attributes] = (
    callback.headers.get("set-cookie") ?? ""
  ).split("; ");
  expect(attributes).toEqual([
    "Max-Age=2592000",
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
  ]);

  const { body, headers, status } = await get("/", `other=1; ${cookie}`);
  expect(status).toBe(200);
  expect(headers.get("content-security-policy")).toStartWith(
    "default-src 'none'",
  );
  expect(headers.get("cache-control")).toBe("private, no-store");
  expect(body).toContain("192.0.2.1");
  expect(body).toContain("Unknown sender");
  expect(body).toContain("example.com: 1 delivery to us failed TLS");
  expect((await get("/other", cookie)).status).toBe(404);

  const { body: other } = await get("/?domain=example.net&days=7", cookie);
  expect(other).not.toContain("192.0.2.1");
});

test("drills down from the overview to a report and its sender", async () => {
  const { get, run } = await start({
    dns: named("mail.example.org"),
    mail: [
      report(
        "a",
        dmarc(
          record({ signature: "none" }) +
            record({ count: 40, dkim: "pass", ip: "192.0.2.2" }),
          1,
          recently(),
        ),
      ),
      report(
        "b",
        dmarc(record({ dkim: "pass", ip: "192.0.2.2" }), 2, recently()),
      ),
      report("c", tls(2, recently())),
    ],
  });
  await run();
  const cookie = session({ expires: Math.floor(Date.now() / 1000) + 60 });
  const page = async (path: string) => {
    const { body, status } = await get(path, cookie);
    expect(status).toBe(200);
    return body;
  };

  const overview = await page("/");
  expect(overview).toContain('href="/reports/a/dmarc/0"');
  expect(overview).toContain('href="/sender?days=30&amp;ip=192.0.2.1"');
  expect(overview).toContain('href="/reports/c/tls/0"');

  const dmarcReport = await page("/reports/a/dmarc/0");
  expect(dmarcReport).toContain("reporter on example.com");
  expect(dmarcReport).toContain("mail.example.org");
  expect(dmarcReport).toContain("Nothing shows that this is example.com");
  expect(dmarcReport).toContain("40 messages");
  expect(dmarcReport).toContain("93%");
  expect(dmarcReport).toContain('href="/raw/a"');

  const tlsReport = await page("/reports/c/tls/0");
  expect(tlsReport).toContain("certificate-expired");
  expect(tlsReport).toContain("5 sessions were encrypted as asked, and 2");

  const failing = await page("/senders");
  expect(failing).toContain("192.0.2.1");
  expect(failing).not.toContain("192.0.2.2");
  expect(await page("/senders?show=all")).toContain("192.0.2.2");

  const sender = await page("/sender?ip=192.0.2.2");
  expect(sender).toContain('href="/reports/a/dmarc/0"');
  expect(sender).toContain('href="/reports/b/dmarc/0"');
  expect(sender).toContain("43");
  expect(sender).not.toContain("192.0.2.1");
});

test("lists the reports that match", async () => {
  const day = (days: number) => recently() - days * 86_400;
  const { get, run } = await start({
    mail: [
      report("a", dmarc(record(), 1, day(0))),
      report("b", dmarc(record({ dkim: "pass" }), 2, day(1))),
      report("c", dmarc(record(), 3, day(40))),
      report("d", tls(0, day(0))),
    ],
  });
  await run();
  const cookie = session({ expires: Math.floor(Date.now() / 1000) + 60 });
  const listed = async (query: string) => {
    const { body, status } = await get(`/reports?${query}`, cookie);
    expect(status).toBe(200);
    return [...body.matchAll(/href="\/reports\/(\w+)\//gu)]
      .map(([, id]) => id)
      .toSorted()
      .join(" ");
  };
  const date = new Date(day(1) * 1000).toISOString().slice(0, 10);

  expect(await listed("")).toBe("a b d");
  expect(await listed("days=90")).toBe("a b c d");
  expect(await listed("days=1000&page=x")).toBe("a b d");
  expect(await listed("kind=dmarc")).toBe("a b");
  expect(await listed("kind=tls")).toBe("d");
  expect(await listed("show=failed")).toBe("a");
  expect(await listed(`day=${date}`)).toBe("b");
  expect(await listed("domain=example.com")).toBe("a b d");
  expect(await listed("domain=example.net")).toBe("");
  expect(await listed("page=1")).toBe("");
});

test("pages through reports", async () => {
  const ids = Array.from({ length: 51 }, (_, index) => index + 1);
  const { get, query } = await start({ mail: [] });
  await query(
    "INSERT INTO messages (id, received_at) VALUES ('a', unixepoch())",
  );
  await query(
    `INSERT INTO dmarc_reports (id, message_id, org, report_id, domain, begin_at)
    SELECT 'a/dmarc/' || value, 'a', 'reporter', value, 'example.com', unixepoch()
    FROM json_each('${JSON.stringify(ids)}')`,
  );
  const cookie = session({ expires: Math.floor(Date.now() / 1000) + 60 });
  const count = (body: string) => body.split('href="/reports/a/').length - 1;

  const { body: first } = await get("/reports", cookie);
  expect(count(first)).toBe(50);
  expect(first).toContain("Older");
  const { body: second } = await get("/reports?page=1", cookie);
  expect(count(second)).toBe(1);
  expect(second).toContain("Newer");
  expect(second).not.toContain("Older");
});

test("gives out a report's email only as a download, to those logged in", async () => {
  const raw = dmarc(record());
  const { get, run } = await start({ mail: [report("a", raw)] });
  await run();
  const cookie = session({ expires: Math.floor(Date.now() / 1000) + 60 });

  const { body, headers } = await get("/raw/a", cookie);
  expect(body).toBe(raw);
  expect(headers.get("content-type")).toBe("message/rfc822");
  expect(headers.get("content-disposition")).toBe(
    'attachment; filename="a.eml"',
  );
  expect(headers.get("x-content-type-options")).toBe("nosniff");
  expect((await get("/raw/a")).body).not.toContain("reporter");

  for (const path of [
    "/raw/",
    "/raw/b",
    "/raw/%22",
    "/raw/a/b",
    "/reports/",
    "/reports/a",
    "/reports/a/dmarc/9",
    "/sender",
  ]) {
    expect((await get(path, cookie)).status).toBe(404);
  }
});

test("logs out", async () => {
  const { post } = await start({ mail: [] });
  const { headers, status } = await post("/logout");
  expect(status).toBe(303);
  expect(headers.get("set-cookie")).toStartWith("__Host-session=; Max-Age=0;");
});

test("refuses a login that is not whole, or not for us", async () => {
  const world: World = { google: PERSON, mail: [] };
  const { get } = await start(world);
  const refused = async (path: string, cookie: string, reason: string) => {
    const { body, headers, status } = await get(path, cookie);
    expect(status).toBe(401);
    expect(headers.get("set-cookie")).toBeNull();
    expect(body).toContain(reason);
  };

  for (const [path, cookie] of [
    ["/callback?code=code&state=a", ""],
    ["/callback?code=code&state=a", "__Host-state=b"],
    ["/callback?code=code&state=", "__Host-state="],
    ["/callback?code=code", "__Host-state=a"],
    ["/callback?error=access_denied&state=a", "__Host-state=a"],
    ["/callback?code=wrong&state=a", "__Host-state=a"],
  ] as const) {
    await refused(path, cookie, "did not work");
  }
  for (const [google, reason] of [
    [{ ...PERSON, aud: "other" }, "did not work"],
    [{ ...PERSON, email_verified: false }, "did not work"],
    [{ ...PERSON, email: "stranger@example.com" }, "does not have access"],
  ] as const) {
    world.google = google;
    await refused("/callback?code=code&state=a", "__Host-state=a", reason);
  }
});

test("shows only the login page to anyone else", async () => {
  const { get } = await start({ mail: [] });
  const later = Math.floor(Date.now() / 1000) + 60;
  expect((await get("/", session({ expires: later }))).status).toBe(200);

  const [email, , signature] = session({ expires: later }).split(".");
  for (const refused of [
    "",
    "__Host-session=",
    "__Host-session=..",
    `${email}.${later}`,
    `${email}.${later}.`,
    `${email}.${later + 1}.${signature}`,
    session({ expires: later - 120 }),
    session({ email: "stranger@example.com", expires: later }),
    session({ expires: later, secret: "other" }),
  ]) {
    for (const path of [
      "/",
      "/other",
      "/raw/a",
      "/reports",
      "/reports/a/dmarc/0",
      "/sender?ip=192.0.2.1",
      "/senders",
    ]) {
      const { body, status } = await get(path, refused);
      expect(status).toBe(401);
      expect(body).toContain("Sign in with Google");
      expect(body).not.toContain("Needs attention");
    }
  }
  expect((await get("/style.css")).status).toBe(200);
  expect((await get("/icon.svg")).status).toBe(200);
});

test("lets nobody in until login is set up", async () => {
  const { get } = await start({ isLoginUnset: true, mail: [] });
  const expires = Math.floor(Date.now() / 1000) + 60;
  expect((await get("/")).status).toBe(401);
  expect((await get("/", session({ expires }))).status).toBe(500);
});

const SECRET = "client secret";

const PERSON = {
  aud: "client",
  email: "person@example.com",
  email_verified: true,
};

const session = ({
  email = PERSON.email,
  expires,
  secret = SECRET,
}: {
  email?: string;
  expires: number;
  secret?: string;
}) => {
  const signed = `${Buffer.from(email).toString("base64url")}.${expires}`;
  const signature = createHmac("sha256", secret)
    .update(signed)
    .digest("base64url");
  return `__Host-session=${signed}.${signature}`;
};

/** Google's side of a login. */
const exchange = ({ google }: World, url: URL, body: string): Response => {
  const {
    code,
    redirect_uri: redirect,
    ...form
  } = Object.fromEntries(new URLSearchParams(body));
  expect(url.href).toBe("https://oauth2.googleapis.com/token");
  expect(redirect).toEndWith("/callback");
  expect(form).toMatchObject({
    client_id: "client",
    client_secret: SECRET,
    grant_type: "authorization_code",
  });
  if (google === undefined || code !== "code") {
    return Response.json({ error: "invalid_grant" }, { status: 400 });
  }
  const claims = Buffer.from(JSON.stringify(google)).toString("base64url");
  return Response.json({ id_token: `header.${claims}.signature` });
};

/** A day ago, in Unix time. */
const recently = () => Math.floor(Date.now() / 1000) - 86_400;

const named = (host: string): NonNullable<World["dns"]> => ({
  "1.2.0.192.in-addr.arpa": { answers: [`${host}.`] },
  [host]: { answers: ["192.0.2.1"] },
});

const start = async (world: World) => {
  const emails: Email[] = [];
  const requests: Request[] = [];
  const worker = new Miniflare({
    workers: [
      {
        config: {
          compatibilityDate: "2026-07-30",
          env: {
            ALERT_FROM: { type: "json", value: "alerts@reports.example.com" },
            ...(world.isLoginUnset
              ? {}
              : {
                  ALLOWED_EMAILS: {
                    type: "json",
                    value: "other@example.com Person@example.com",
                  },
                  GOOGLE_CLIENT_ID: { type: "json", value: "client" },
                  GOOGLE_CLIENT_SECRET: { type: "json", value: SECRET },
                }),
            ALERT_TO: { type: "json", value: "person@example.com" },
            DASHBOARD_URL: { type: "json", value: "https://dash.example" },
            DB: { type: "d1" },
            OWN_SENDERS: { type: "json", value: "google.com" },
            RAW: { type: "r2" },
            REPORT_DOMAIN: { type: "json", value: "reports.example.com" },
            RESEND_API_KEY: { type: "json", value: "key" },
          },
          manifest: {
            mainModule: "index.js",
            modules: await builtModules(),
            modulesRoot: BUILD,
          },
          name: "email-reports",
        },
        dev: {
          outboundService: {
            handler: async (request) => {
              const url = new URL(request.url);
              if (url.hostname === "oauth2.googleapis.com") {
                return exchange(world, url, await request.text());
              }
              if (request.method === "POST") {
                emails.push((await request.json()) as Email);
              }
              requests.push({
                authorization: request.headers.get("authorization"),
                url,
              });
              return respond(world, url);
            },
            type: "fetcher",
          },
        },
      },
    ],
  });
  running.push(worker);

  const database = await worker.getD1Database("DB");
  const files = await readdir(MIGRATIONS);
  for (const file of files.toSorted()) {
    const sql = await readFile(`${MIGRATIONS}/${file}`, "utf8");
    await database.batch(
      sql
        .replaceAll(/--.*$/gmu, "")
        .split(";")
        .filter((statement) => statement.trim() !== "")
        .map((statement) => database.prepare(statement)),
    );
  }

  const visit = async (path: string, init: RequestInit) => {
    const response = await fetch(new URL(path, await worker.ready), {
      ...init,
      redirect: "manual",
    });
    return {
      body: await response.text(),
      headers: response.headers,
      status: response.status,
    };
  };

  const origin = (await worker.ready).origin;

  return {
    bucket: async () => {
      const bucket = await worker.getR2Bucket("RAW");
      const { objects } = await bucket.list();
      return Object.fromEntries(
        await Promise.all(
          objects.map(async ({ key }) => {
            const object = await bucket.get(key);
            return [key, await object?.text()] as const;
          }),
        ),
      );
    },
    emails,
    get: (path: string, cookie = "") => visit(path, { headers: { cookie } }),
    origin,
    post: (path: string) => visit(path, { method: "POST" }),
    query: async (sql: string) => (await database.prepare(sql).all()).results,
    requests,
    run: async () => {
      const fetcher = await worker.getWorker();
      const { outcome } = await fetcher.scheduled({ scheduledTime: NOW });
      expect(outcome).toBe("ok");
    },
  };
};

const builtModules = async () => {
  const files = await readdir(BUILD, { recursive: true });
  return Object.fromEntries(
    await Promise.all(
      files
        .filter((file) => !file.startsWith(".") && /\.(?:js|wasm)$/u.test(file))
        .map(
          async (file) =>
            [
              file,
              {
                contents: new Uint8Array(await readFile(`${BUILD}/${file}`)),
                type: file.endsWith(".wasm") ? "wasm" : "esm",
              },
            ] as const,
        ),
    ),
  );
};

const respond = (
  { broken = [], dns = {}, mail, pageSize = 100 }: World,
  url: URL,
): Response => {
  switch (url.hostname) {
    case "files.example": {
      const id = url.pathname.slice(1);
      const raw = mail.find((email) => email.id === id)?.raw;
      return broken.includes(id)
        ? new Response("gone", { status: 500 })
        : new Response(raw ?? `mail ${id}`);
    }
    case "cloudflare-dns.com": {
      const { answers, status } = dns[url.searchParams.get("name") ?? ""] ?? {};
      const type = Number(url.searchParams.get("type"));
      return Response.json({
        Answer: answers?.map((data) => ({ data, type })),
        Status: status ?? (answers === undefined ? 3 : 0),
      });
    }
    case "api.resend.com": {
      return url.pathname === "/emails/receiving"
        ? list(mail, pageSize, url.searchParams.get("after"))
        : retrieve(mail, url.pathname.replace("/emails/receiving/", ""));
    }
    default: {
      throw new Error(`unexpected request to ${url}`);
    }
  }
};

const list = (mail: Mail[], pageSize: number, after: string | null) => {
  const start =
    after === null ? 0 : mail.findIndex(({ id }) => id === after) + 1;
  return Response.json({
    data: mail.slice(start, start + pageSize).map(({ raw: _, ...email }) => ({
      created_at: new Date().toISOString(),
      ...email,
    })),
    has_more: start + pageSize < mail.length,
  });
};

const retrieve = (mail: Mail[], id: string) =>
  Response.json({
    raw:
      mail.find((email) => email.id === id)?.raw === null
        ? null
        : { download_url: `https://files.example/${id}?signature=x` },
  });

const report = (id: string, raw?: string | null): Mail => ({
  id,
  ...(raw !== undefined && { raw }),
  to: ["dmarc@reports.example.com"],
});

const attach = (contentType: string, filename: string, body: string) =>
  [
    "From: reporter@example.net",
    "To: dmarc@reports.example.com",
    "MIME-Version: 1.0",
    `Content-Type: ${contentType}; name="${filename}"`,
    "Content-Transfer-Encoding: base64",
    "",
    gzipSync(body).toString("base64"),
    "",
  ].join("\r\n");

const dmarc = (records: string, id = 1, begin = 1_756_684_800) =>
  attach(
    "application/gzip",
    "report.xml.gz",
    `<?xml version="1.0"?><feedback>
      <report_metadata>
        <org_name>reporter</org_name><report_id>${id}</report_id>
        <date_range><begin>${begin}</begin><end>${begin + 86_399}</end></date_range>
      </report_metadata>
      <policy_published><domain>example.com</domain><p>reject</p></policy_published>
      ${records}
    </feedback>`,
  );

const record = ({
  count = 3,
  dkim = "fail",
  ip = "192.0.2.1",
  signature,
  spf = "fail",
  spfDomain = "bounce.example.net",
  spfResult = "pass",
}: RecordFields = {}) =>
  `<record>
    <row>
      <source_ip>${ip}</source_ip><count>${count}</count>
      <policy_evaluated>
        <disposition>none</disposition><dkim>${dkim}</dkim><spf>${spf}</spf>
      </policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim>
        <domain>example.com</domain><selector>s1</selector>
        <result>${signature ?? dkim}</result>
      </dkim>
      <spf><domain>${spfDomain}</domain><result>${spfResult}</result></spf>
    </auth_results>
  </record>`;

const tls = (failures = 1, begin = 1_756_684_800) =>
  attach(
    "application/tlsrpt+gzip",
    "report.json.gz",
    JSON.stringify({
      "date-range": {
        "end-datetime": new Date((begin + 86_399) * 1000).toISOString(),
        "start-datetime": new Date(begin * 1000).toISOString(),
      },
      "organization-name": "reporter",
      policies: [
        {
          "failure-details": [
            {
              "failed-session-count": failures,
              "result-type": "certificate-expired",
            },
          ],
          policy: { "policy-domain": "example.com", "policy-type": "sts" },
          summary: {
            "total-failure-session-count": failures,
            "total-successful-session-count": 5,
          },
        },
      ],
      "report-id": "t1",
    }),
  );

// Runs the built Worker in Cloudflare's runtime, against a stand-in for Resend
// and for DNS. Build it first, with `bun run build`.

import { afterEach, expect, test } from "bun:test";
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

test("shows the page to those Access let in", async () => {
  const { get, run } = await start({
    mail: [
      report("a", dmarc(record({ signature: "none" }), 1, recently())),
      report("b", tls()),
    ],
  });
  await run();

  const { body, headers, status } = await get("/", await token());
  expect(status).toBe(200);
  expect(headers.get("content-security-policy")).toStartWith(
    "default-src 'none'",
  );
  expect(body).toContain("192.0.2.1");
  expect(body).toContain("Unknown sender");
  expect(body).toContain("example.com: 1 delivery to us failed TLS");
  expect((await get("/style.css", await token())).status).toBe(200);
  expect((await get("/other", await token())).status).toBe(404);

  const { body: other } = await get(
    "/?domain=example.net&days=7",
    await token(),
  );
  expect(other).not.toContain("192.0.2.1");
});

test("shows nothing to anyone else", async () => {
  const { get } = await start({ mail: [] });
  const [header, , signature] = (await token()).split(".");
  const [, claims] = (await token({ aud: ["other"] })).split(".");

  for (const refused of [
    undefined,
    "",
    "a.b.c",
    await token({ aud: ["other"] }),
    await token({ exp: Date.now() / 1000 - 1 }),
    await token({ iss: "https://other.example" }),
    await token({}, { alg: "none" }),
    await token({}, { kid: "other" }),
    `${header}.${claims}.${signature}`,
  ]) {
    for (const path of ["/", "/style.css", "/other"]) {
      expect((await get(path, refused)).status).toBe(403);
    }
  }
});

const KEYS = await crypto.subtle.generateKey(
  {
    hash: "SHA-256",
    modulusLength: 2048,
    name: "RSASSA-PKCS1-v1_5",
    publicExponent: new Uint8Array([1, 0, 1]),
  },
  true,
  ["sign", "verify"],
);

const PUBLIC_KEY = {
  ...(await crypto.subtle.exportKey("jwk", KEYS.publicKey)),
  kid: "key",
};

const token = async (claims = {}, header = {}) => {
  const encode = (value: object) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const signed = [
    encode({ alg: "RS256", kid: "key", ...header }),
    encode({
      aud: ["dashboard"],
      exp: Math.floor(Date.now() / 1000) + 60,
      iss: "https://team.example",
      ...claims,
    }),
  ].join(".");
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    KEYS.privateKey,
    Buffer.from(signed),
  );
  return `${signed}.${Buffer.from(signature).toString("base64url")}`;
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
            ACCESS_AUD: { type: "json", value: "dashboard" },
            ACCESS_TEAM_DOMAIN: { type: "json", value: "team.example" },
            ALERT_FROM: { type: "json", value: "alerts@reports.example.com" },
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
    get: async (path: string, token?: string) => {
      const response = await fetch(new URL(path, await worker.ready), {
        headers:
          token === undefined ? {} : { "cf-access-jwt-assertion": token },
      });
      return {
        body: await response.text(),
        headers: response.headers,
        status: response.status,
      };
    },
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
    case "team.example": {
      return Response.json({ keys: [PUBLIC_KEY] });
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

const tls = (failures = 1) =>
  attach(
    "application/tlsrpt+gzip",
    "report.json.gz",
    JSON.stringify({
      "date-range": {
        "end-datetime": "2025-09-01T23:59:59Z",
        "start-datetime": "2025-09-01T00:00:00Z",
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

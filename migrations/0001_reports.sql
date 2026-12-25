-- Mail Resend received. The message itself is in R2, at `raw/<id>.eml`.
CREATE TABLE messages (
  id TEXT PRIMARY KEY,
  received_at INTEGER NOT NULL,
  -- Counted before each try, so a message that ends the Worker is given up on.
  attempts INTEGER NOT NULL DEFAULT 0,
  processed_at INTEGER
) STRICT;

CREATE INDEX messages_unprocessed ON messages (received_at)
WHERE processed_at IS NULL;

CREATE TABLE problems (
  message_id TEXT NOT NULL REFERENCES messages (id),
  label TEXT NOT NULL,
  reason TEXT NOT NULL
) STRICT;

CREATE INDEX problems_message ON problems (message_id);

CREATE TABLE dmarc_reports (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL REFERENCES messages (id),
  org TEXT NOT NULL,
  report_id TEXT,
  domain TEXT NOT NULL,
  begin_at INTEGER,
  end_at INTEGER,
  -- A reporter may send one report twice.
  UNIQUE (org, report_id, domain, begin_at)
) STRICT;

CREATE TABLE dmarc_records (
  report_id TEXT NOT NULL REFERENCES dmarc_reports (id),
  domain TEXT NOT NULL,
  policy TEXT NOT NULL,
  ip TEXT NOT NULL,
  count INTEGER NOT NULL,
  disposition TEXT NOT NULL,
  dkim TEXT NOT NULL,
  spf TEXT NOT NULL,
  aligned_dkim INTEGER NOT NULL,
  dkim_auth TEXT NOT NULL,
  spf_auth TEXT NOT NULL,
  overrides TEXT NOT NULL,
  -- Null until the address is looked up.
  category TEXT,
  hostnames TEXT,
  vendor TEXT,
  lookups INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX dmarc_records_report ON dmarc_records (report_id);

CREATE INDEX dmarc_records_unsorted ON dmarc_records (lookups, ip)
WHERE category IS NULL;

CREATE TABLE tls_reports (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL REFERENCES messages (id),
  org TEXT NOT NULL,
  report_id TEXT NOT NULL,
  begin_at INTEGER,
  end_at INTEGER,
  UNIQUE (org, report_id, begin_at)
) STRICT;

CREATE TABLE tls_policies (
  report_id TEXT NOT NULL REFERENCES tls_reports (id),
  domain TEXT NOT NULL,
  kind TEXT NOT NULL,
  successes INTEGER NOT NULL,
  failures INTEGER NOT NULL,
  details TEXT NOT NULL
) STRICT;

CREATE INDEX tls_policies_report ON tls_policies (report_id);

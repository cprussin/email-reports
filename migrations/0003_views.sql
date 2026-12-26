-- What the dashboard reads. A report's day is the one it is about, or failing
-- that the one it came.
CREATE VIEW dmarc_rows AS
SELECT
  dmarc_records.report_id,
  dmarc_records.domain,
  dmarc_records.policy,
  dmarc_records.ip,
  dmarc_records.count,
  dmarc_records.disposition,
  dmarc_records.dkim,
  dmarc_records.spf,
  dmarc_records.dkim_auth,
  dmarc_records.spf_auth,
  dmarc_records.overrides,
  dmarc_records.category,
  dmarc_records.hostnames,
  dmarc_records.vendor,
  dmarc_reports.org,
  date(
    coalesce(dmarc_reports.begin_at, messages.received_at), 'unixepoch'
  ) AS day
FROM dmarc_records
INNER JOIN dmarc_reports ON dmarc_records.report_id = dmarc_reports.id
INNER JOIN messages ON dmarc_reports.message_id = messages.id;

CREATE VIEW tls_rows AS
SELECT
  tls_policies.report_id,
  tls_policies.domain,
  tls_policies.kind,
  tls_policies.successes,
  tls_policies.failures,
  date(
    coalesce(tls_reports.begin_at, messages.received_at), 'unixepoch'
  ) AS day
FROM tls_policies
INNER JOIN tls_reports ON tls_policies.report_id = tls_reports.id
INNER JOIN messages ON tls_reports.message_id = messages.id;

CREATE VIEW reports AS
SELECT
  dmarc_reports.id,
  dmarc_reports.message_id,
  'dmarc' AS kind,
  dmarc_reports.org,
  dmarc_reports.domain,
  dmarc_reports.report_id,
  dmarc_reports.begin_at,
  dmarc_reports.end_at,
  messages.received_at,
  date(
    coalesce(dmarc_reports.begin_at, messages.received_at), 'unixepoch'
  ) AS day,
  (
    SELECT coalesce(sum(dmarc_records.count), 0) FROM dmarc_records
    WHERE dmarc_records.report_id = dmarc_reports.id
  ) AS total,
  (
    SELECT coalesce(sum(dmarc_records.count), 0) FROM dmarc_records
    WHERE
      dmarc_records.report_id = dmarc_reports.id
      AND dmarc_records.category IS NOT 'pass'
  ) AS failed
FROM dmarc_reports
INNER JOIN messages ON dmarc_reports.message_id = messages.id

UNION ALL

SELECT
  tls_reports.id,
  tls_reports.message_id,
  'tls' AS kind,
  tls_reports.org,
  (
    SELECT
      coalesce(
        replace(group_concat(DISTINCT tls_policies.domain), ',', ', '), ''
      )
    FROM tls_policies
    WHERE tls_policies.report_id = tls_reports.id
  ) AS domain,
  tls_reports.report_id,
  tls_reports.begin_at,
  tls_reports.end_at,
  messages.received_at,
  date(
    coalesce(tls_reports.begin_at, messages.received_at), 'unixepoch'
  ) AS day,
  (
    SELECT coalesce(sum(tls_policies.successes + tls_policies.failures), 0)
    FROM tls_policies
    WHERE tls_policies.report_id = tls_reports.id
  ) AS total,
  (
    SELECT coalesce(sum(tls_policies.failures), 0) FROM tls_policies
    WHERE tls_policies.report_id = tls_reports.id
  ) AS failed
FROM tls_reports
INNER JOIN messages ON tls_reports.message_id = messages.id;

CREATE INDEX dmarc_records_ip ON dmarc_records (ip);

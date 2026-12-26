-- Reports about the last ?1 days, newest first. ?2 is a domain, ?3 a kind and
-- ?4 a day, or null for all. Only those with a failure, if ?5 is 1. ?6 is how
-- many, and ?7 how many to skip.
SELECT
  id,
  message_id,
  kind,
  org,
  domain,
  report_id,
  day,
  total,
  failed,
  strftime('%Y-%m-%d %H:%M', begin_at, 'unixepoch') AS begin,
  strftime('%Y-%m-%d %H:%M', end_at, 'unixepoch') AS end,
  strftime('%Y-%m-%d %H:%M', received_at, 'unixepoch') AS received
FROM reports
WHERE
  day > date('now', '-' || ?1 || ' days')
  AND (
    ?2 IS NULL
    OR domain = ?2
    OR EXISTS (
      SELECT 1 FROM dmarc_records
      WHERE dmarc_records.report_id = reports.id AND dmarc_records.domain = ?2
    )
    OR EXISTS (
      SELECT 1 FROM tls_policies
      WHERE tls_policies.report_id = reports.id AND tls_policies.domain = ?2
    )
  )
  AND (?3 IS NULL OR kind = ?3)
  AND (?4 IS NULL OR day = ?4)
  AND (?5 = 0 OR failed > 0)
ORDER BY day DESC, received_at DESC, id ASC
LIMIT ?6 OFFSET ?7;

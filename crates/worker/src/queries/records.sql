-- The records in the report ?1, or from the address ?2 in the last ?3 days.
-- Failures come first in a report, and the newest first from an address.
SELECT
  report_id,
  org,
  day,
  ip,
  hostnames,
  vendor,
  domain,
  policy,
  count,
  disposition,
  dkim,
  spf,
  category,
  dkim_auth,
  spf_auth,
  overrides
FROM dmarc_rows
WHERE
  report_id = ?1
  OR (ip = ?2 AND day > date('now', '-' || ?3 || ' days'))
ORDER BY
  CASE WHEN ?1 IS NULL THEN day END DESC,
  category IS 'pass' ASC,
  count DESC,
  ip ASC
LIMIT 500;

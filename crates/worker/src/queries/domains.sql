-- Each domain's results in the last ?1 days. ?2 is one domain, or null for all.
SELECT
  domain,
  sum(messages) AS messages,
  sum(passed) AS passed,
  sum(unknown) AS unknown,
  sum(tls_successes) AS tls_successes,
  sum(tls_failures) AS tls_failures
FROM (
  SELECT
    domain,
    count AS messages,
    CASE WHEN category = 'pass' THEN count ELSE 0 END AS passed,
    CASE
      WHEN coalesce(category, 'unknown') = 'unknown' THEN count ELSE 0
    END AS unknown,
    0 AS tls_successes,
    0 AS tls_failures
  FROM dmarc_rows
  WHERE day > date('now', '-' || ?1 || ' days')

  UNION ALL

  SELECT
    domain,
    0 AS messages,
    0 AS passed,
    0 AS unknown,
    successes AS tls_successes,
    failures AS tls_failures
  FROM tls_rows
  WHERE day > date('now', '-' || ?1 || ' days')
)
WHERE ?2 IS NULL OR domain = ?2
GROUP BY domain
ORDER BY sum(messages) DESC, domain;

-- Every day in the last ?1. ?2 is a domain and ?3 an address, or null for all.
WITH days (date) AS (
  SELECT date('now', '-' || (?1 - 1) || ' days')
  UNION ALL
  SELECT date(date, '+1 day') FROM days
  WHERE date < date('now')
)

SELECT
  days.date,
  coalesce(sum(found.count) FILTER (WHERE found.category = 'pass'), 0) AS pass,
  coalesce(
    sum(found.count) FILTER (WHERE found.category = 'known_forwarder'), 0
  ) AS known_forwarder,
  coalesce(
    sum(found.count) FILTER (WHERE found.category = 'likely_forwarded'), 0
  ) AS likely_forwarded,
  coalesce(
    sum(found.count) FILTER (
      WHERE coalesce(found.category, 'unknown') = 'unknown'
    ),
    0
  ) AS unknown
FROM days
LEFT JOIN dmarc_rows AS found
  ON
    days.date = found.day
    AND (?2 IS NULL OR found.domain = ?2)
    AND (?3 IS NULL OR found.ip = ?3)
GROUP BY days.date
ORDER BY days.date;

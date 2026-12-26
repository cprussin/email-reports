-- Who sent in the last ?1 days, as the domain ?2 or as any if it is null.
-- Those that only passed are left out if ?3 is 1. At most ?4.
SELECT
  ip,
  domain,
  category,
  max(hostnames ->> 0) AS hostname,
  max(vendor) AS vendor,
  sum(count) AS count,
  coalesce(sum(count) FILTER (WHERE disposition = 'none'), 0) AS delivered,
  max(day) AS last
FROM dmarc_rows
WHERE
  day > date('now', '-' || ?1 || ' days')
  AND (?2 IS NULL OR domain = ?2)
  AND (?3 = 0 OR category IS NOT 'pass')
GROUP BY ip, domain, category
ORDER BY sum(count) DESC, ip
LIMIT ?4;

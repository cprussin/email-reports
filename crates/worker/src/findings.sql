-- What went wrong in the last 7 days, one row for each thing to say about it.
-- ?1 is a JSON list of our senders' domains, and ?2 one of mailing services'.
WITH recent AS (
  SELECT
    dmarc_records.*,
    dmarc_reports.domain AS policy_domain,
    messages.received_at,
    dmarc_records.ip || coalesce(
      ' (' || (dmarc_records.hostnames ->> 0) || ')', ''
    ) || ', reported by ' || dmarc_reports.org AS detail
  FROM dmarc_records
  INNER JOIN dmarc_reports ON dmarc_records.report_id = dmarc_reports.id
  INNER JOIN messages ON dmarc_reports.message_id = messages.id
  WHERE
    messages.received_at > unixepoch() - 7 * 86400
    AND dmarc_records.category IS NOT NULL
),

unknown AS (
  SELECT
    recent.*,
    -- SPF passing for our own domain means the address is one we authorized.
    EXISTS (
      SELECT 1 FROM json_each(recent.spf_auth) AS spf
      WHERE
        spf.value ->> 'result' = 'pass'
        AND (
          spf.value ->> 'domain' = recent.policy_domain
          OR substr(
            spf.value ->> 'domain', -length(recent.policy_domain) - 1
          ) = '.' || recent.policy_domain
        )
    )
    -- Our sender, with a signature that claims to be ours.
    OR (
      EXISTS (
        SELECT 1
        FROM json_each(recent.hostnames) AS host, json_each(?1) AS sender
        WHERE host.value LIKE '%.' || sender.value
      )
      AND EXISTS (
        SELECT 1 FROM json_each(recent.dkim_auth) AS dkim
        WHERE
          dkim.value ->> 'domain' = recent.policy_domain
          OR substr(
            dkim.value ->> 'domain', -length(recent.policy_domain) - 1
          ) = '.' || recent.policy_domain
      )
    ) AS is_ours
  FROM recent
  WHERE recent.category = 'unknown'
),

dmarc_findings AS (
  SELECT
    'own_mail/' || domain AS key,
    'own_mail' AS kind,
    domain,
    sum(count) AS count,
    max(detail) AS detail,
    max(received_at) AS last_at
  FROM unknown
  WHERE is_ours
  GROUP BY domain

  UNION ALL

  SELECT
    'service/' || unknown.domain || '/' || service.value AS key,
    'service' AS kind,
    unknown.domain,
    sum(unknown.count) AS count,
    max(unknown.detail) AS detail,
    max(unknown.received_at) AS last_at
  FROM unknown, json_each(?2) AS service
  WHERE
    NOT unknown.is_ours
    AND EXISTS (
      SELECT 1 FROM json_each(unknown.hostnames) AS host
      WHERE host.value LIKE '%.' || service.value
    )
  GROUP BY unknown.domain, service.value

  UNION ALL

  -- SPF does not survive forwarding, so this is mail straight from our
  -- sender. One failure can be a receiver's DNS, so most must fail.
  SELECT
    'dkim/' || domain AS key,
    'dkim' AS kind,
    domain,
    sum(count) FILTER (WHERE dkim <> 'pass') AS count,
    max(detail) FILTER (WHERE dkim <> 'pass') AS detail,
    max(received_at) FILTER (WHERE dkim <> 'pass') AS last_at
  FROM recent
  WHERE spf = 'pass'
  GROUP BY domain
  HAVING sum(count) FILTER (WHERE dkim <> 'pass') * 2 > sum(count)
),

other_findings AS (
  SELECT
    'tls/' || tls_policies.domain AS key,
    'tls' AS kind,
    tls_policies.domain,
    sum(tls_policies.failures) AS count,
    max(
      coalesce(tls_policies.details ->> '$[0].kind', 'no reason given')
      || coalesce(
        ' at ' || (tls_policies.details ->> '$[0].receiving_host'), ''
      )
      || ', reported by '
      || tls_reports.org
    ) AS detail,
    max(messages.received_at) AS last_at
  FROM tls_policies
  INNER JOIN tls_reports ON tls_policies.report_id = tls_reports.id
  INNER JOIN messages ON tls_reports.message_id = messages.id
  WHERE
    messages.received_at > unixepoch() - 7 * 86400
    AND tls_policies.failures > 0
  GROUP BY tls_policies.domain

  UNION ALL

  SELECT
    'silence/' || max(messages.received_at) AS key,
    'silence' AS kind,
    '' AS domain,
    1 AS count,
    'The last was received '
    || datetime(max(messages.received_at), 'unixepoch')
    || ' UTC' AS detail,
    unixepoch() AS last_at
  FROM dmarc_reports
  INNER JOIN messages ON dmarc_reports.message_id = messages.id
  HAVING max(messages.received_at) < unixepoch() - 2 * 86400

  UNION ALL

  -- Any mail to the address counts as a message, spam included.
  SELECT
    'unreadable' AS key,
    'unreadable' AS kind,
    '' AS domain,
    count(*) AS count,
    max(
      problems.message_id || ' ' || problems.label || ': ' || problems.reason
    ) AS detail,
    max(messages.received_at) AS last_at
  FROM problems
  INNER JOIN messages ON problems.message_id = messages.id
  WHERE
    messages.received_at > unixepoch() - 7 * 86400
    AND problems.reason <> 'no report in it'
  HAVING count(*) > 0

  UNION ALL

  SELECT
    'stuck' AS key,
    'stuck' AS kind,
    '' AS domain,
    count(*) AS count,
    max(id) AS detail,
    max(received_at) AS last_at
  FROM messages
  WHERE processed_at IS NULL AND attempts >= 5
  HAVING count(*) > 0
),

-- In two halves because D1 joins at most five queries in one.
findings AS (
  SELECT * FROM dmarc_findings
  UNION ALL
  SELECT * FROM other_findings
)

SELECT
  findings.key,
  findings.kind,
  findings.domain,
  findings.count,
  findings.detail,
  alerts.key IS NULL
  -- Said again weekly, while it goes on.
  OR (
    findings.kind <> 'service'
    AND findings.last_at > alerts.notified_at
    AND alerts.notified_at <= unixepoch() - 7 * 86400
  ) AS is_due
FROM findings
LEFT JOIN alerts ON findings.key = alerts.key

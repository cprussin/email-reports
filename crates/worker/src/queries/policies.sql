SELECT
  domain,
  kind,
  successes,
  failures,
  details
FROM tls_policies
WHERE report_id = ?1
ORDER BY failures DESC, domain ASC;

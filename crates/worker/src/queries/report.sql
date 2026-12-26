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
WHERE id = ?1;

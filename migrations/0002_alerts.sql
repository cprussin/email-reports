-- What was last sent about each finding.
CREATE TABLE alerts (
  key TEXT PRIMARY KEY,
  notified_at INTEGER NOT NULL
) STRICT;

-- One row. Something outside the Worker watches `finished_at`, because a
-- Worker that has stopped cannot say so.
CREATE TABLE heartbeat (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  finished_at INTEGER NOT NULL
) STRICT;

-- Only requests that added points are stored; plain traffic never reaches D1.
-- The query string is never stored (it can hold personal data); hits name the
-- rules it matched instead.
CREATE TABLE IF NOT EXISTS events (
  id         INTEGER PRIMARY KEY,
  ts         INTEGER NOT NULL,
  site       TEXT,
  ip         TEXT NOT NULL,
  method     TEXT,
  path       TEXT,
  status     INTEGER,
  ua         TEXT,
  family     TEXT,
  country    TEXT,
  asn        INTEGER,
  hits       TEXT NOT NULL,      -- JSON array of rule ids matched by this request
  scored     TEXT NOT NULL,      -- JSON array of rule ids that added points
  points     REAL NOT NULL,      -- the IP's total after this request
  level      TEXT NOT NULL,
  category   TEXT,
  frameworks TEXT NOT NULL,      -- JSON array
  ray        TEXT
);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_ip_ts ON events (ip, ts);

CREATE TABLE IF NOT EXISTS clients (
  ip         TEXT PRIMARY KEY,
  first_seen INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  sites      TEXT NOT NULL,      -- comma-separated
  points     REAL NOT NULL,
  max_level  TEXT NOT NULL,
  category   TEXT,
  frameworks TEXT NOT NULL,
  last_ua    TEXT,
  country    TEXT,
  asn        INTEGER
);
CREATE INDEX IF NOT EXISTS clients_last_seen ON clients (last_seen);

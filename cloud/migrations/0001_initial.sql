-- Times are UTC in the format of Date.toISOString(), so that they sort as text.
-- The CHECKs on them reject any other format and dates that do not exist.

CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  public_key TEXT NOT NULL,
  -- Everything below is empty until the first report. This time is of the cloud's clock.
  last_seen_at TEXT CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', last_seen_at) IS last_seen_at),
  state TEXT CHECK (state IN ('awake', 'screen_off', 'sleeping', 'shutdown')),
  -- When the device said it, by its own clock: a late report must not replace a newer one.
  state_at TEXT CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', state_at) IS state_at),
  agent_version TEXT,
  queue_size INTEGER CHECK (queue_size >= 0),
  unreadable_logs TEXT CHECK (json_valid(unreadable_logs))
) STRICT;

CREATE TABLE events (
  event_uid TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices (id),
  type TEXT NOT NULL,
  occurred_at TEXT NOT NULL
    CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', occurred_at) IS occurred_at),
  -- Only what 0009 allows to leave the PC: no user names, accounts or IP addresses.
  data_json TEXT NOT NULL CHECK (json_valid(data_json))
) STRICT;

CREATE INDEX events_by_time ON events (occurred_at);

CREATE TABLE alerts (
  id INTEGER PRIMARY KEY,
  -- Chosen by the agent. It must not be made from names or accounts.
  alert_uid TEXT NOT NULL UNIQUE,
  device_id TEXT NOT NULL REFERENCES devices (id),
  rule TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
  -- Phase 3 defines the other values, with the actions of the dashboard.
  status TEXT NOT NULL DEFAULT 'new',
  count INTEGER NOT NULL CHECK (count >= 1),
  first_at TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', first_at) IS first_at),
  last_at TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', last_at) IS last_at),
  CHECK (last_at >= first_at)
) STRICT;

CREATE INDEX alerts_by_time ON alerts (last_at);

CREATE TABLE nonces (
  device_id TEXT NOT NULL REFERENCES devices (id),
  nonce TEXT NOT NULL,
  used_at TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', used_at) IS used_at),
  PRIMARY KEY (device_id, nonce)
) STRICT, WITHOUT ROWID;

CREATE INDEX nonces_by_time ON nonces (used_at);

-- One row for each time that a device stopped talking when it should not.
CREATE TABLE silences (
  id INTEGER PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices (id),
  severity TEXT NOT NULL CHECK (severity IN ('info', 'warning')),
  -- The last thing it said.
  state TEXT NOT NULL CHECK (state IN ('awake', 'screen_off', 'sleeping', 'shutdown')),
  -- All by the cloud's clock: the last contact, when the silence was noticed, and a contact
  -- after it, empty while it lasts.
  since TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', since) IS since),
  found_at TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', found_at) IS found_at),
  ended_at TEXT CHECK (ended_at IS NULL OR strftime('%Y-%m-%dT%H:%M:%fZ', ended_at) IS ended_at),
  UNIQUE (device_id, since)
) STRICT;

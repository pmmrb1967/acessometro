-- What NextDNS blocked for security. Blocks of ads, trackers and own lists are not here.
CREATE TABLE network_blocks (
  -- As NextDNS names them, not the devices of the agents. Empty if NextDNS does not know.
  client_id TEXT NOT NULL,
  client_name TEXT NOT NULL,
  domain TEXT NOT NULL,
  -- UTC. One row for each device, domain and day.
  day TEXT NOT NULL CHECK (date(day) IS day),
  reasons TEXT NOT NULL CHECK (json_valid(reasons)),
  count INTEGER NOT NULL CHECK (count >= 1),
  first_at TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', first_at) IS first_at),
  last_at TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', last_at) IS last_at),
  PRIMARY KEY (client_id, domain, day)
) STRICT, WITHOUT ROWID;

CREATE INDEX network_blocks_by_time ON network_blocks (last_at);

-- Where the reading of an outside service is, and if it works.
CREATE TABLE readings (
  source TEXT PRIMARY KEY,
  -- Everything before this time was read.
  position TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', position) IS position),
  -- Only while there are more pages of the same reading: its limits, and the next page.
  since TEXT CHECK (since IS NULL OR strftime('%Y-%m-%dT%H:%M:%fZ', since) IS since),
  until TEXT CHECK (until IS NULL OR strftime('%Y-%m-%dT%H:%M:%fZ', until) IS until),
  cursor TEXT,
  ok_at TEXT CHECK (ok_at IS NULL OR strftime('%Y-%m-%dT%H:%M:%fZ', ok_at) IS ok_at),
  -- Empty if the last reading worked. Never what the service answered.
  error TEXT,
  CHECK ((since IS NULL) = (cursor IS NULL) AND (until IS NULL) = (cursor IS NULL))
) STRICT;

-- The devices as NextDNS names them. Not those of the agents.
CREATE TABLE network_clients (
  client_id TEXT PRIMARY KEY,
  client_name TEXT NOT NULL,
  -- Days are UTC. While a device is being learned, no domain of it is new.
  first_day TEXT NOT NULL CHECK (date(first_day) IS first_day),
  last_day TEXT NOT NULL CHECK (date(last_day) IS last_day),
  -- What is still to be read of this device: from one time to another, and the next page.
  since TEXT CHECK (since IS NULL OR strftime('%Y-%m-%dT%H:%M:%fZ', since) IS since),
  until TEXT CHECK (until IS NULL OR strftime('%Y-%m-%dT%H:%M:%fZ', until) IS until),
  cursor TEXT,
  CHECK ((since IS NULL) = (until IS NULL) AND (cursor IS NULL OR since IS NOT NULL))
) STRICT;

-- Main domains only (example.com), and only days: no times, no counts.
CREATE TABLE domains_seen (
  client_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  first_day TEXT NOT NULL CHECK (date(first_day) IS first_day),
  last_day TEXT NOT NULL CHECK (date(last_day) IS last_day),
  -- 1 if it appeared after the device was learned.
  is_new INTEGER NOT NULL CHECK (is_new IN (0, 1)),
  PRIMARY KEY (client_id, domain),
  CHECK (last_day >= first_day)
) STRICT, WITHOUT ROWID;

CREATE INDEX domains_seen_by_day ON domains_seen (last_day);

-- What is to be said on Telegram. A row is written together with its cause, and waits here
-- until Telegram accepts it.
CREATE TABLE messages (
  id INTEGER PRIMARY KEY,
  -- What it is about, so that nothing is said twice.
  subject TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('silence', 'contact', 'network')),
  -- The values for the text. No domains, user names or IP addresses.
  data_json TEXT NOT NULL CHECK (json_valid(data_json)),
  created_at TEXT NOT NULL CHECK (strftime('%Y-%m-%dT%H:%M:%fZ', created_at) IS created_at),
  sent_at TEXT CHECK (sent_at IS NULL OR strftime('%Y-%m-%dT%H:%M:%fZ', sent_at) IS sent_at),
  -- Why the last try failed. Never what Telegram answered.
  error TEXT
) STRICT;

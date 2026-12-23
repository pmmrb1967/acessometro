# 0002 — Local store

**Status:** accepted on 2026-12-23.

## Context

The agent must not lose or repeat events or alerts when the PC restarts, the
process dies or the network fails.

## Decision

One SQLite file with three tables: events, read bookmarks (one per channel) and
the send queue.

- **One transaction per batch.** New events, the alerts they cause and the
  channel bookmark are saved together or not at all.
- **Duplicates are ignored by key:** `event_uid` for events and `message_key`
  for messages.
- **Retries wait 5 s, then twice as long each time, up to 15 min.** They never
  stop. One failing message does not hold back the others.
- **Retention is 90 days** for events and sent messages. Unsent messages are
  never deleted.
- **Every commit is flushed to disk** (`synchronous = FULL`), so that a power
  cut does not cause a repeated alert.

## Consequences

- **An alert can still arrive twice** in one case: the agent dies after
  Telegram accepts a message and before that is recorded. The alternative is to
  risk losing the alert, which is worse.
- The file holds user names and IP addresses. The installer must restrict its
  permissions, and those of the `-wal` and `-shm` files next to it.
- Deleting old rows does not shrink the file. SQLite reuses the space.
- Changing the format of `event_uid` or `message_key` would cause duplicates.

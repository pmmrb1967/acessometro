# 0004 — Reading the event log

**Status:** accepted on 2026-12-23.

## Context

The agent must see an event in well under 60 seconds, use little of the PC and
never miss or repeat an event, even if a log is cleared or the clock changes.

## Decision

- **Read every 10 seconds** instead of subscribing. A subscription can stop
  without an error, and would still need a reading to catch up after a restart.
- **Look at the newest event first.** The filtered query runs only if something
  was written since the last reading. It takes about 50 ms on a log with 35,000
  events; the check takes almost nothing.
- **The bookmark is the number and time of the newest event.** An event counts
  as new if either is later, because numbers can restart when a log is cleared
  and the clock can be set back. The store ignores events read twice.
- **The first run starts from now**, with no alerts about the past.
- **Each channel fails alone.** The error is stored and shown by `recent`, with
  the time of the last good reading.
- **Characters that XML forbids are replaced.** Otherwise a login attempt with
  such a user name would be unreadable, and hidden from the rules.
- **Only logins by people are stored.** Services sign in all the time.
- **`pywin32` is the only runtime dependency.** Only `windows_log.py` uses it.

## Consequences

- An event waits up to 10 seconds before the rules see it.
- An event that still cannot be read is skipped and logged, without content.
- Events that Windows deletes before the agent reads them are lost. The
  Security log covered about two days on this PC.
- Info alerts (R10) are stored for the daily summary and not queued.

## Check with real events

On 2026-12-23, elevated in the console: five wrong passwords, the right one and
a Chrome Remote Desktop connection gave exactly one R1, one R2 and one R3. All
six channels were readable.

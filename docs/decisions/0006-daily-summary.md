# 0006 — Daily summary

**Status:** accepted on 2026-12-23.

## Context

Phase 1 has no alert for a silent agent. A message every day shows that it is
alive, and is also the place for what does not deserve an alert.

## Decision

- **One message a day at 09:00**, in the time of the PC, even with nothing to
  report.
- **If the PC was off or asleep at 09:00**, the summary is sent when it is back.
  One message covers all the time since the last one.
- **It has only counts:** detections by alert type, logins and new services. It
  also names the Windows logs that cannot be read. No user names, addresses or
  domains.
- **The database marks what was counted**, instead of selecting by time. An
  alert that goes on after 09:00, or a log that is read late, is counted once in
  the next summary. This is version 2 of the database, and older files are
  upgraded when opened.
- **The summary and the marks are saved in one transaction**, and there is one
  key per day, so a restart or a clock correction does not repeat it.
- **It uses the same queue as the alerts**, with the same retries.
- **Without Telegram set up, no summaries are made.** The next one covers that
  time.

## Consequences

- No summary by the time the PC has been on for a few minutes after 09:00 means
  that the agent, the network or Telegram has a problem. Nobody warns about it
  until Phase 2.
- The first summary starts counting when this version first runs with Telegram.
- An administrator login writes two events and counts as one.
- **A restart can add one login.** Windows may sign the user in by itself after a
  restart and leave the session locked (see 0001). Seen on 2026-12-24. It is not
  filtered: only the time tells it apart, and ignoring logins just after startup
  could hide a real one. Counting one too many is the safer mistake.
- An agent from before this version refuses the upgraded database.

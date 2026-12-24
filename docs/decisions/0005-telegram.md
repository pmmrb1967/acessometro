# 0005 — Telegram alerts

**Status:** accepted on 2026-12-23.

## Decision

- **A message has the alert type, device and time**, as plain text. Alerts more
  than 5 minutes old also say how late they are.
- **No network, or a problem at Telegram:** the whole queue pauses for 5 s, then
  twice as long each time up to 1 minute. The limit is short so that alerts
  arrive soon after the network returns.
- **Telegram asks to slow down:** the queue pauses for as long as it says.
- **Wrong token or blocked bot:** the queue pauses for up to 15 minutes.
- **One message refused:** only that one waits, as described in 0002.
- **At most 5 messages every 10 seconds**, below Telegram's limits.
- **The bot token is encrypted with DPAPI** (since 0007, for this PC and with
  its own file permissions). It is part of every Telegram address, so the request log of
  `httpx` is off and errors never carry the address.
- **The chat is confirmed with a random code.** Bots are public, and anyone can
  write to them, so a name is not proof.
- **Proxies set in the environment are ignored**, so that they cannot receive
  the alerts.
- **`httpx` is a new runtime dependency**, as planned in `CLAUDE.md`.

## Consequences

- An alert can arrive twice if Telegram accepts it and the answer is lost.
- Telegram, a third party, sees the alert type, device name and time.
- After `set-telegram`, a running agent must be restarted.

## Check with the real bot

On 2026-12-23 the test message arrived, then the three alerts that were waiting
in the queue, marked as late. A Chrome Remote Desktop connection made 23 minutes
after the previous one was only counted, as decided in 0003.

Later that day a live R4 alert was sent about 5 s after the event. On 2026-12-24,
with the service running, a live R3 alert arrived a few seconds after the
connection, as seen on the phone.

The same day the PC spent 12 minutes offline with two alerts in the queue. Sending
resumed 1 minute after the network returned, and each alert arrived once, marked
as late. After a restart the service started by itself and sent nothing again.

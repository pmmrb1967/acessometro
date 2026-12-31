# Acessómetro

A personal security monitor for Windows 11. It tells you on your phone when
someone gets into your PC, tries to, or changes something that puts it at risk.

```
⚠️ WARNING: Remote connection
Device: MY-PC
Time: 2026-01-15 14:32:10
```

It is made for one person with a few PCs, not for a company. There is no server
to maintain: a small Windows service reads the event logs, applies a few rules
and sends a message.

## Status

In development. **Only the Windows agent sends alerts today.** The cloud part
receives its reports and notices when a PC goes silent, but does not say so yet.

| Part | State |
|---|---|
| Windows agent with Telegram alerts | Works, in use on one PC |
| Alert when a PC goes silent | On trial: written down, not sent |
| NextDNS reading | Being built |
| Dashboard, as an installable web app | Planned |
| Blocking domains, emergency actions on the PC | Planned |

The full plan is in [planning/PLAN.md](planning/PLAN.md).

## What it detects

| Alert | Level |
|---|---|
| 5 failed logins in 10 minutes | Critical |
| A successful login right after those failures | Critical |
| New local account | Critical |
| Account added to Administrators | Critical |
| Defender real-time protection or the firewall turned off | Critical |
| Security log cleared | Critical |
| Threat detected by Defender | Critical |
| Remote connection, by Chrome Remote Desktop or RDP | Warning |
| Chrome Remote Desktop connection denied | Warning |
| New Windows service | Daily summary |

Some of these events are too risky to cause on purpose, so their rules follow
Microsoft's documentation and were not tested with a real event: log cleared,
Defender alerts and remote RDP sessions. The details are in
[0001](docs/decisions/0001-validated-events.md) and
[0003](docs/decisions/0003-detection-rules.md).

## How it behaves

- **Few alerts.** Identical alerts within 30 minutes become one, with a count.
- **Works through network failures.** Alerts wait on the PC and are sent later,
  marked as late.
- **A daily summary at 09:00** also shows that the agent is alive.
- **Little data leaves the PC.** A message carries the alert type, the device and
  the time. No user names, addresses or domains.
- **Low privileges.** The service has its own account, is not an administrator and
  opens no ports.

## What it does not do

- It is not an antivirus and it does not block anything. Keep Defender on.
- It reads the Windows logs only. It does not watch the network.
- It does not see access to phones or tablets.
- An attacker with administrator rights can stop it. For now, the only sign is a
  missing daily summary.

**No alerts does not mean that everything is safe.**

## Install

You need Windows 11, administrator rights, [uv](https://docs.astral.sh/uv/), Git
and a Telegram account. Follow [docs/installation.md](docs/installation.md).

## Development

```powershell
cd agent
uv sync
uv run pytest
uv run ruff check . ; uv run ruff format --check . ; uv run mypy
```

Python 3.12+, SQLite, `pywin32` and `httpx`. The rules are pure functions, tested
with anonymised real events where they exist. The reasons behind the design are in
[docs/decisions](docs/decisions).

## Licence

Copyright © 2026 Paulo Barbosa. [GNU AGPL-3.0](LICENSE) or any later version
(`AGPL-3.0-or-later`): you can use, study, change and share the code. If you
distribute a changed version, or offer one as a service on the internet, you must
make its source code available under the same licence. There is no warranty.

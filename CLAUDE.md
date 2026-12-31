# CLAUDE.md — Acessómetro

Personal security dashboard: an agent on a Windows PC detects access and sensitive changes, the cloud applies rules and sends alerts, a PWA shows everything.

**Read before starting:** `planning/INTENT.md` (why, and the limits) and `planning/PLAN.md` (current phase and acceptance criteria). `planning/PRIVATE.md` has the facts about my devices and is ignored by Git.

## How to work

1. Work **only on the active phase** shown at the top of `PLAN.md`. Do not jump ahead.
2. Before writing code, present a short plan for the task and wait for my OK.
3. Keep tasks small: one branch and one commit per task, tests included.
4. At the end of each task, run the checks and update the checkboxes in `PLAN.md`.
5. A phase only closes when **all** its acceptance criteria pass and I confirm it.
6. New architecture decisions go to `docs/decisions/NNNN-title.md` (context, decision, consequences).
7. If something is undefined or contradicts `INTENT.md`, ask. Do not invent requirements.

## Language

- **Everything in the project is in English:** code, UI, alerts, documentation, commits and file names.
- Keep UI and alert text in a single strings file per component, so another language can be added later.
- In chat, reply in the language I write in.

## Structure

```
acessometro/
├── CLAUDE.md
├── planning/           INTENT.md and PLAN.md; PRIVATE.md stays out of Git
├── agent/              Windows agent (Python)
│   ├── src/acessometro_agent/
│   │   ├── collectors/   Event log reader; sources.py lists the channels and events
│   │   ├── rules/        Detection rules: pure functions, no I/O
│   │   ├── notifiers/    Telegram
│   │   ├── cloud/        Reports to the cloud: signing key, content and sending (Phase 2)
│   │   ├── events.py     Event XML parser: pure function, no I/O
│   │   ├── power.py      State of the PC: awake, screen off, sleeping, off
│   │   ├── protected.py  Secrets on disk: DPAPI and file permissions
│   │   ├── config.py     Limits read from a TOML file
│   │   ├── store.py      Local SQLite: queue, bookmarks, history
│   │   ├── summary.py    Daily summary at 09:00
│   │   ├── runner.py     Main loop, shared by the console and the service
│   │   ├── logs.py       Log file of the service
│   │   ├── cli.py        Console commands
│   │   ├── strings.py    All the text shown to the user
│   │   └── service.py    Windows service
│   ├── scripts/          Install and uninstall (PowerShell)
│   └── tests/fixtures/   Real anonymised events, as XML
├── cloud/              Cloudflare (TypeScript) — from Phase 2
│   ├── ingest/           Worker that receives agent data and runs the cron
│   ├── app/              Worker that serves the API and PWA, with passkey login
│   ├── shared/           Types, rules and data access
│   └── migrations/       D1 migrations
├── web/                PWA (React + Vite) — from Phase 3
└── docs/decisions/
```

Create each folder only when its phase starts.

## Technology

| Part | Choice |
|---|---|
| Agent | Python 3.12+, `uv` with its own environment, `pywin32`, `httpx`, SQLite |
| Cloud | Cloudflare Workers, TypeScript, Hono, D1 |
| Web | React, TypeScript, Vite, installable PWA |
| Dashboard login | Passkeys (`docs/decisions/0010-dashboard-login.md`) |
| Tests | `pytest` for the agent, `vitest` for cloud and web |
| Quality | `ruff` and `mypy --strict` for the agent, `eslint` and `tsc --noEmit` elsewhere |

If the PC has conda, **do not use the `base` environment** or install anything into it.

## Commands

```powershell
# Phase 0 survey (elevated, to include the Security log)
powershell -NoProfile -File agent\scripts\survey-events.ps1
powershell -NoProfile -File agent\scripts\export-samples.ps1    # raw XML with personal data, to captures/

# Install or update the service (elevated). -WhatIf shows what it would do
powershell -NoProfile -ExecutionPolicy Bypass -File agent\scripts\install.ps1 -WhatIf
powershell -NoProfile -ExecutionPolicy Bypass -File agent\scripts\uninstall.ps1 -WhatIf

# Agent (inside agent/)
uv sync
uv run pytest
uv run ruff check . ; uv run ruff format --check . ; uv run mypy
uv run acessometro-agent run       # runs in the console, without installing the service
uv run acessometro-agent recent    # channel status, latest alerts and events
uv run acessometro-agent set-telegram   # elevated; asks for the bot token and stores it encrypted
uv run acessometro-agent test-alert     # elevated; sends a test message
uv run acessometro-agent set-cloud --address https://...   # elevated; creates the signing key

# Cloud (inside cloud/, from Phase 2)
npm ci
npm test ; npm run lint ; npm run typecheck
npm run migrate:local
npm run register-device -- <device> <public key> "<name>"   # local database; --remote for the real one
npm run migrate:remote ; npm run deploy:ingest   # only with my OK
npx wrangler dev --config ingest/wrangler.toml
```

Update this section when the real commands change.

## Security rules (non-negotiable)

1. **No free-form commands.** The cloud never sends the PC text to execute. Phase 5 actions are a closed list, with parameters validated by the agent.
2. **The agent opens no ports.** It only makes outbound HTTPS connections.
3. **Least privilege.** The service runs under the virtual account `NT SERVICE\Acessometro`, in the Event Log Readers group. Never as SYSTEM or administrator.
4. **Secrets stay out of code and Git.** On the PC, protected by DPAPI and file permissions; in the cloud, with `wrangler secret put`. Never in logs, tests or error messages.
5. **The NextDNS key lives only in the cloud.** It gives access to the whole account, so it never reaches the browser or the agent.
6. **All incoming data is hostile.** An attacker may have chosen the user names, machine names and domains: validate, limit size and escape on display. No `dangerouslySetInnerHTML`; SQL always parameterised.
7. **Telegram and push carry the minimum:** alert type, device and time. No IP, no user name, no domains.
8. **The `app` Worker validates the session on every request.** Login is by passkey only, with fingerprint, face or PIN. An address without a session check must be on a short, explicit list. Never write the cryptography ourselves.
9. **New dependencies** need a justification and my OK.
10. **The repository is public.** Facts about my devices, their protection and my habits go in `planning/PRIVATE.md`, never in tracked files or commit messages. Public documents keep only the conclusion.

## Never do without asking me

- Install, stop or remove the Windows service on my PC.
- Change the audit policy, firewall, Defender or Chrome Remote Desktop.
- Run `wrangler deploy`, migrations on remote D1 or `git push`.
- Change lists in my real NextDNS profile. For tests, use mocked responses or a test profile.

## Code rules

- Detection rules are **pure functions**: they take events, use the time recorded in them, and return alerts. They must be testable without Windows.
- Store dates in **UTC, ISO 8601**. Convert to Europe/Lisbon only for display.
- Every event has a stable `event_uid` (machine + channel + RecordId + creation time). Resending must never create duplicates.
- Read fields by **name from the event XML**, never from the message text, which changes with the Windows language.
- Identify system groups and accounts by **SID** (Administrators = `S-1-5-32-544`), not by name.
- Network failures: store in the local queue and retry with increasing delays. Never lose events or block reading.
- Always show the age of the data. Old data must never appear as the current state.

## Tests

- Every rule needs three cases: it fires, it does not fire, it does not repeat.
- Use real events captured in Phase 0, **anonymised** (none of my names, IPs or SIDs).
- Fixing a bug starts with a test that reproduces it.

## Definition of done

- [ ] Acceptance criterion met and demonstrated
- [ ] Tests, lint and types pass
- [ ] No secrets or personal data in the diff
- [ ] `PLAN.md` updated and documentation consistent

# PLAN — Acessómetro

**Active phase: 2 — Cloud** (Phase 0 closed on 2026-12-22, Phase 1 on 2026-12-30)

| Phase | Deliverable | Depends on |
|---|---|---|
| 0 | Confirm that Windows records what we need | — |
| 1 | PC agent with Telegram alerts | 0 |
| 2 | Cloud: ingestion, silence alert, NextDNS reading | 1 |
| 2b | Three more detections in the agent | 2 |
| 3 | Dashboard (PWA) with its own notifications and icon badge | 2b |
| 4 | Block and allow domains | 3 |
| 5 | Emergency actions on the PC | 4 and a security review |
| 6 | Decide whether to open to other users | 3 months of use |

Every phase follows the same cycle: **requirements → design → build → test → deploy → real use and review**. Each one is useful on its own: the project can stop at any phase without wasted work.

---

## Architecture

```
Windows PC                        Cloudflare                      Me
┌──────────────────┐   HTTPS     ┌─────────────────────┐
│ Agent (Python)   │───signed───▶│ Worker "ingest"     │──push──▶ PWA
│ event log        │             │ rules + cron        │──────▶ Telegram
│ → rules          │             └─────────┬───────────┘       (critical only)
│ → SQLite queue   │                       │ D1
└──────────────────┘             ┌─────────┴───────────┐
                                 │ Worker "app"        │◀──── passkey ───── browser
NextDNS API ◀──── read (cron) ───│ API + PWA           │
            ◀──── block/allow ───└─────────────────────┘
```

There are two Workers because the agent does not log in like a person: it signs its requests. Splitting them avoids opening exceptions in the dashboard. The `ingest` Worker runs the cron that reads NextDNS; the `app` Worker sends block and allow requests.

## Decisions made

| # | Decision | Why |
|---|---|---|
| D1 | PC rules run **in the agent** | Alerts work even without the cloud, and less information leaves the PC |
| D2 | The agent signs requests with **Ed25519** | The cloud only stores the public key; if it is compromised, nobody can impersonate the PC |
| D3 | **Passkeys** for login, changed from Cloudflare Access on 2026-12-26 | No passwords to store or steal. Access asks for payment details, also on the free plan. See `docs/decisions/0010-dashboard-login.md` |
| D4 | **Hono/TypeScript** in the cloud | Light and suited to the 10 ms limit |
| D5 | **Telegram in Phase 1**, PWA push as the main channel from Phase 3 | Telegram needs no dashboard; later it stays only as a backup for critical alerts |

## Notifications

| Level | Example | Phase 1 | From Phase 3 |
|---|---|---|---|
| **Critical** | Antivirus turned off, new administrator | Immediate Telegram | Push + Telegram |
| **Warning** | Remote connection to the PC | Immediate Telegram | Push |
| **Info** | Normal local login | Daily summary | Dashboard and summary only |

**App icon (Phase 3).** What each system allows for an installed PWA:

- **Windows (Chrome or Edge):** numeric badge through `navigator.setAppBadge(n)`.
- **Android:** Chrome does not support this API. The system marks the icon when there is an unread notification, usually with a dot.
- **iPhone/iPad (16.4+):** number, with the app on the Home Screen and notifications allowed.
- **Changing the icon colour** by status is not reliably possible on any of them. The colour (green, yellow, red, grey) goes at the top of the dashboard and in the notification's own icon.

Always check that the function exists before calling it. The badge shows **unhandled** alerts, not the total.

---

## Phase 0 — Validation on the PC

**Goal:** prove with real events that each detection is possible, before writing the agent. Read-only.

### Events

| What | Channel | ID | Result |
|---|---|---|---|
| Successful login | Security | 4624 (type 2 local, 10 RDP, 11 cached) | **Corrected:** unlocking is type 2 here, not 7. Types 10 and 11 documented, not triggered |
| Failed login | Security | 4625 | **Confirmed**, password and PIN |
| Account locked out | Security | 4740 | Documented, not triggered |
| Account created / deleted | Security | 4720 / 4726 | **Confirmed** |
| Added to local group | Security | 4732 (filter by SID `S-1-5-32-544`) | **Confirmed** |
| Security log cleared | Security | 1102 | Documented, not triggered |
| New service | System | 7045 | **Confirmed** |
| RDP session: logon, disconnect, reconnect | TerminalServices-LocalSessionManager/Operational | 21, 24, 25 | 21 **confirmed** for local sessions only. The rest documented, not triggered |
| Chrome Remote Desktop: connected, disconnected, denied | Application, source `chromoting` | 1 / 2 / 3 | **Confirmed** |
| Threat detected / protection turned off | Windows Defender/Operational | 1116 / 5001 | Documented, not triggered |
| Firewall turned off | Windows Firewall With Advanced Security/Firewall | 2082, SettingType 1, SettingValue `00000000` | **Confirmed.** 2003 is the older form: documented, not seen |
| Sleep / shutdown | System | 42 / 1074 | **Confirmed**, but 42 does not cover Modern Standby. See 0009 |

An event counts as **confirmed** when it was seen on a real PC. Events that need a risky action to trigger are marked **documented, not triggered**. RDP is never turned on just to test.

RDP event 1149 does **not** mean a successful login. Do not use it for that.

### Tasks

- [x] Read-only PowerShell script that shows the events above for the last 7 days
- [x] Check the audit policy (`auditpol /get /category:*`) and list what needs enabling. Use GUIDs, because names change with the Windows language
- [x] Check which antivirus is active (`Get-MpComputerStatus`)
- [x] Trigger each case and save the XML: failed login, Chrome Remote Desktop connection, wrong PIN on the lock screen
- [x] Confirm whether a failed PIN or Windows Hello attempt creates any event. It may not
- [x] Anonymise the XML files and store them in `agent/tests/fixtures/`
- [x] With `curl`, look at a real NextDNS `/profiles/<id>/logs` response and find the field that separates security blocks from ad blocks
- [x] Record the results in `docs/decisions/0001-validated-events.md`

### Acceptance criteria

- [x] There is a sample XML for a failed login and for Chrome Remote Desktop (connected and disconnected)
- [x] Every row of the table is marked as confirmed, corrected, impossible, or documented but not triggered (accepted on 2026-12-22)
- [x] If anything is impossible, `INTENT.md` has been updated to match

---

## Phase 1 — Agent with Telegram

**Goal:** know in under 60 seconds that someone got into the PC, or tried to.

### Rules

| Rule | Condition | Level |
|---|---|---|
| R1 Repeated attempts | 5 or more failed logins in 10 min | Critical |
| R2 Success after failures | Successful login within 10 min of R1 | Critical |
| R3 Remote connection | RDP or Chrome Remote Desktop session started | Warning |
| R4 Remote access denied | Chrome Remote Desktop rejected a client | Warning |
| R5 New account | Local account created | Critical |
| R6 New administrator | Account added to Administrators | Critical |
| R7 Protection off | Real-time protection or firewall disabled | Critical |
| R8 Tracks erased | Security log cleared | Critical |
| R9 Threat detected | Defender detection | Critical |
| R10 New service | Service installed | Info |

Identical alerts are grouped for 30 minutes, with a count. Thresholds live in a configuration file.

R3 always alerts, even when it is me. That is how I can tell my connections from someone else's. Repeated connections from the same Google account within 30 minutes are only counted; another account always alerts at once. What counts as identical for each rule is in `docs/decisions/0003-detection-rules.md`.

### Tasks

- [x] `agent/` project with `uv`, `ruff`, `mypy`, `pytest`, and the event XML parser (`events.py`)
- [x] `store.py`: SQLite with events, send queue and a read bookmark per channel
- [x] One collector per channel, resuming at the right point after a restart
- [x] Rules R1 to R10 as pure functions, with tests
- [x] Telegram notifier: retry on failure and message rate limit
- [x] Daily summary at 09:00 (also acts as a sign of life)
- [x] `run`, `recent`, `set-telegram` and `test-alert` commands
- [x] Windows service under the `NT SERVICE\Acessometro` account
- [x] `install.ps1` and `uninstall.ps1`: code in `Program Files`, data in `ProgramData`, restricted permissions, auditing enabled only where needed and restored on uninstall (installed on 2026-12-23, uninstalled and installed again on 2026-12-30; the auditing part was not needed on this PC)
- [x] `docs/installation.md`, including how to create the bot and get the `chat_id`

### Acceptance criteria

- [x] 5 deliberate failed logins trigger **one** R1 alert
- [x] A Chrome Remote Desktop connection triggers R3 in under 60 s
- [x] Creating and deleting a test account triggers R5
- [x] After 10 minutes offline, alerts arrive later with no losses or duplicates
- [x] After a PC restart, the service starts by itself and does not repeat old events
- [x] An unprivileged user cannot change the code or read the secrets
- [x] One week of real use, with thresholds adjusted to the false alarms (one false alarm, in R1, fixed; no threshold needed changing)

---

## Phase 2 — Cloud

**Goal:** know when the agent goes silent, and bring in NextDNS data.

### Data model (D1)

| Table | Main fields |
|---|---|
| `devices` | id, name, kind, public_key, last_seen_at, state |
| `events` | event_uid (unique), device_id, type, occurred_at, data_json |
| `alerts` | id, device_id, rule, severity, status, count, first_at, last_at |
| `domains_seen` | client_id, domain, first_day, last_day, is_new |
| `audit_log` | id, at, actor, action, target, result |

### Tasks

Agreed on 2026-12-26, in this order. The reasons are in `docs/decisions/0009-phase-2-design.md`.

- [x] Test on this PC whether Windows tells a service about Modern Standby in time to send a message. It does, so silence with the screen off also alerts.
- [x] `cloud/` project: TypeScript, tests, lint and the first D1 migration, all local. `domains_seen` and `audit_log` come with the tasks that use them
- [x] `ingest` Worker: validates size, Ed25519 signature, clock (±5 min), single-use nonce and schema
- [x] Agent: create and store the signing key, and register the PC. Proven on the local database; the real PC is registered with the first deploy
- [x] Agent: reports with state every 5 min, alerts and relevant events; announces screen off, sleep and shutdown, but not a stopped service
  - [x] Reports, alerts, events and shutdown
  - [x] Screen off, sleep and shutdown with Fast Startup. Proven with the recorded sequences; on the real PC, with the first deploy
- [x] First deploy and end-to-end check, with the real PC: screen off, sleep, shut down and restart
- [ ] Silence alert: 10 min without contact while awake → Warning; 24 h without contact → notice. One week of trial before it sends anything
  - [x] Notice each silence and write it down, without sending
  - [ ] Trial week from 2026-12-31: compare what was written with the Windows log
  - [x] Messages on Telegram, also when contact returns, tested with an invented Telegram and deployed. Off until the token is set
  - [ ] After the trial, turn them on and check them on the real PC
- [x] Agent: says on Telegram when the cloud does not answer for 30 min
- [x] NextDNS reading: security blocks only, in small pages because of the 10 ms CPU limit.
  - [x] Reading and storage, tested with invented answers and deployed. Off until the key is set
  - [x] Check with the test profile
  - [x] Turn it on for the real profile
- [ ] New domains per device: 14 days of learning without alerts, then only in the summary
  - [x] Daily reading and storage, tested with invented answers and deployed
  - [x] Check the first real reading, on 2027-01-01
  - [x] Network summary on Telegram, at most once a day and only with counts. Off until the token is set
  - [ ] See how many are new each day before the learning ends, on 2027-01-14
- [x] Delete old data: nonces after 15 min, events and network blocks after 30 days, alerts and silences after 90 days, domains 90 days after last seen
- [x] Spread the work of the cron, which used 5 to 12 ms of CPU in each run. The free plan gives 10. Now 2 to 7 ms

A single cron every 5 min does everything. The free account allows only 5 cron triggers.

Moved to Phase 3: sending the PC alerts to Telegram from the cloud, keeping direct sending as a fallback.

### Acceptance criteria

- [x] A request that is wrongly signed, replayed or outside the time window is rejected
- [ ] Stopping the service while the PC is on triggers an alert within 15 min
- [ ] Putting the PC to sleep normally triggers no alert
- [ ] No secret appears in the Cloudflare logs. Checked on 2027-01-01 without the Telegram token; check again when it is set
- [x] Daily usage stays below 20% of the free limits

---

## Phase 2b — More detections

**Goal:** notice three quiet ways of weakening the PC that Phase 1 does not alert on. Nothing starts before Phase 2 closes.

### Rules

The events are candidates, not facts. As in Phase 0, each one is confirmed on the PC before any rule is written.

| Rule | Condition | Level | To explore |
|---|---|---|---|
| R11 Antivirus exclusion | A Defender exclusion was added | Warning | Defender/Operational 5007, which records the old and new setting. Is every kind recorded (folder, file type, process)? How many 5007 are unrelated? |
| R12 Remote access tool | A known remote access tool was installed as a service (AnyDesk, TeamViewer, RustDesk and similar) | Warning | System 7045, already read. Which service names do they use? |
| R13 Remote Desktop opened | RDP was turned on | Warning | Is there any reliable event? Candidates: firewall rule changes and the RDP service logs |
| R14 Remote Desktop user | Account added to Remote Desktop Users, SID `S-1-5-32-555` | Warning | Security 4732, already read |

Known limits: a remote access tool that runs without installing a service leaves no 7045, and a renamed service escapes a list of names.

If no log shows that RDP was turned on, reading the setting itself is a separate decision, because `INTENT.md` says that the agent reads the Windows logs only.

### Tasks

- [ ] Explore: list the existing 5007, 7045 and firewall events, read-only
- [ ] Explore: trigger each case, with my OK for each one because they change Defender, services or RDP, and undo it at once. A virtual machine is preferred for RDP and for the remote access tools
- [ ] Anonymised fixtures, and the results in `docs/decisions/`. Drop any rule that proves impossible or too noisy, and say so here
- [ ] R11 Antivirus exclusion, with tests
- [ ] R12 Remote access tool, with tests. The same service must not also count as R10
- [ ] R13 and R14 Remote Desktop, with tests
- [ ] Update the README, the installed agent and the table of subjects in 0003

### Acceptance criteria

- [ ] Every rule is confirmed with a real event, or marked here as dropped with the reason
- [ ] Each confirmed case arrives on Telegram in under 60 s, once
- [ ] Removing an exclusion, and other Defender setting changes, trigger no alert
- [ ] One week of real use stays within the limit of 3 immediate alerts, not counting my own remote connections

---

## Phase 3 — Dashboard and own notifications

**Goal:** see everything from anywhere, with a badge on the icon.

### Screens

1. **Home:** overall status, one card per device with last contact, unhandled alerts.
2. **Alerts:** filter by level and device; actions **It was me**, **Investigate**, **Resolved**.
3. **Access:** timeline of PC logins and logouts, with route and result.
4. **Network:** security blocks and new domains, per device.
5. **Settings:** rule thresholds, channels, quiet hours (critical alerts ignore them).

Overall status: **green** with no unhandled alerts, **yellow** with warnings, **red** with critical alerts, **grey** when recent data is missing. Grey takes precedence over green. Always use text as well as colour.

### Tasks

- [x] Test a maintained passkey library on Workers. Done ahead of the phase, on 2027-01-02, at my request: `@simplewebauthn/server` works. The result is in 0010
- [ ] `app` Worker with passkey login: at least two devices, one-time code for the first one and for recovery, sessions validated on every request, Telegram message when a device is added
- [ ] Security review of the login before the first real use
- [ ] Protection against forged requests (CSRF) and a strict content security policy (CSP)
- [ ] Installable PWA
- [ ] Web Push with VAPID keys; delete expired subscriptions
- [ ] Icon badge, as described under "Notifications"
- [ ] Move the Telegram sending of the PC alerts to the cloud, keeping direct sending as a fallback if it fails for 5 min, without duplicates
- [ ] Telegram reduced to critical alerts
- [ ] The five screens, designed for mobile first. Mock-up approved on 2026-12-26: the home screen opens with the overall status in words and colour, and a 24-hour disc with when the PC was in use, with the screen off or asleep, and each access

### Acceptance criteria

- [ ] Without a session, no API endpoint returns data
- [ ] An alert produces a push on the phone and a number on the PC icon
- [ ] Handling the last alert clears the badge
- [ ] With the agent stopped, the dashboard turns grey, never green
- [ ] A user name containing HTML is shown as text

---

## Phase 4 — Block and allow

- [ ] **Block** and **Allow** buttons that change the NextDNS lists
- [ ] Confirmation with the full domain and a warning for essential domains (Microsoft, Google, Cloudflare, NextDNS, Telegram)
- [ ] **Undo** available for every action, recorded in `audit_log`
- [ ] State in the UI that a block applies to **all** devices in the profile

**Acceptance:** block, confirm on the device, undo and confirm again, with everything recorded.

---

## Phase 5 — Actions on the PC

> Starts only after a written security review. This is the only phase where the cloud influences the PC.
>
> **Before it starts, decide again about Cloudflare Access in front of the passkeys.** A mistake in the login would then be serious.

- [ ] Closed list: turn off Chrome Remote Desktop, block an IP for a limited time
- [ ] The agent fetches the actions; nothing enters the PC on the cloud's initiative
- [ ] Separate, minimal component with elevated privileges; the main agent stays without them
- [ ] Fresh authentication before each action, 5-minute validity and single use
- [ ] Remote access can only be turned back on locally, at the PC. The UI warns that if I am away, I lose access

**Acceptance:** an action that is off the list, expired or replayed is rejected by the agent, with tests for each case.

---

## Phase 6 — Open to others?

Decide after 3 months of use, with these questions:

- Was it useful? How many real alerts and how many false ones?
- Did anyone ask for it? Who?
- Am I willing to be responsible for other people's sensitive data (GDPR, incidents, support)?

If yes, before any code: per-user data separation, a signed installer, visible consent on the monitored device, a privacy policy and a licence.

---

## Security: what can go wrong

| Threat | Mitigation |
|---|---|
| Someone gets into the dashboard | Passkeys, session validated on every request, security review, fresh authentication for PC actions |
| Someone sends fake events | Ed25519 signature, nonce and time window |
| The Cloudflare account is compromised | 2FA on the account, no free-form commands, minimal data |
| The NextDNS key leaks | Cloud only, and a key of its own. In the NextDNS account a key can be deleted and a new one created |
| The agent is stopped | Silence alert |
| Malicious code through a user name or domain | Validation, escaping and CSP |
| Compromised dependency | Few dependencies, pinned versions, review before updating |

## Open decisions

- [x] Repository visibility: **public**
- [x] Licence: **AGPL-3.0-or-later**, as in my other projects
- [x] Daily summary time: **09:00**

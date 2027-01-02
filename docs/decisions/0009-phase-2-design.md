# 0009 — Phase 2 design: cloud, silence and NextDNS

**Status:** accepted on 2026-12-26. Being built since Phase 1 closed on 2026-12-30.
The first task, the standby test, ended on 2026-12-31.

## How a PC with Modern Standby sleeps

Measured over 30 days on one PC.

- Classic sleep (S3) is not available, and event 42, listed in `PLAN.md`, does not
  appear.
- Most periods between events 506 and 507 are only the screen being off. Many last
  over 15 minutes.
- Real sleep usually begins hours after the screen goes off.
- The longest period was well under 24 hours.

What this means:

- **Event 506 says "screen off", not "asleep".** For hours after it the PC is on
  and the agent works normally.
- **Kernel-Power event 566 marks the start of real sleep.** `NextSessionType` says what
  begins: 0 = screen on, 1 = screen off, 2 = sleep, 3 = off. It was there for all 110
  sleeps of more than a minute, within 0.01 s. An earlier version of this document said
  that no event did.
- **Windows wakes up many times with the screen off**, for seconds or for up to half an
  hour, and always went back to sleep. It may then have no network.
- **While the PC sleeps the agent runs now and then, often without network.** A
  daily summary can arrive hours late. Microsoft documents that services may be
  slowed down to 1 s in every 30 s, or suspended
  ([source](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/prepare-software-for-modern-standby)).
- A plain rule of "no contact for 15 minutes" would fire almost every night.

## Silence alert

Each report carries the state of the PC:

| State | Sent when | Silence means |
|---|---|---|
| `awake` | Every 5 minutes with the screen on | **Alert** |
| `screen_off` | When the screen goes off, then every 5 minutes | **Alert** |
| `sleeping` | At once when real sleep begins, and until the screen is on again | Expected |
| `shutdown` | Windows is shutting down, or suspending with Fast Startup | Expected |

- **Stopping the service is not a shutdown.** Today the code treats both the
  same way. Only a real shutdown may announce itself, or stopping the service
  would silence the alert.
- **The limit is 10 minutes without contact, not 15.** The cron runs every 5
  minutes, so the alert comes 10 to 15 minutes after the last contact. With a
  limit of 15 it could take 20, and fail the criterion.
- **One alert per silence**, and a message when contact returns.
- **24 hours without any contact** always gives a notice, whatever the state, unless that
  silence was already told. The
  longest period measured was well below that.
- **The network failing at home also counts as silence.** The message says "no
  contact", never "the agent was stopped".
- **A PC that never sleeps** gets a setting so that silence always alerts. This
  is for a PC that is always on.
- **First a week of trial:** the cloud records the silence alerts it would send
  and does not send them. We compare them with the Windows log, then turn it on.

Built on 2026-12-31, without sending. The cron of the `ingest` Worker writes each silence
once in the table `silences`: the last contact, when it was noticed and when contact
returned, all by the cloud's clock. A PC that never reported does not count.

**Known limit:** if somebody stops the agent while the PC sleeps, the silence looks
normal. It is noticed when the daily summary does not arrive, or after 24 hours.

### The standby test

A temporary service measured it on this PC on 2026-12-30 and 2026-12-31. It sent a
request at each notice from Windows.

| Case | Result |
|---|---|
| Sleep, by hand and by itself, on battery and plugged in | The request ended 0.9 to 4.8 s after sleep began, in time |
| Sleep again seconds after a wake-up | No network, but the cloud already had `sleeping` |
| Shut down with Fast Startup | The request ended 0.8 s after the notice, before Windows suspended |

- **The cloud would have known in all 6 sleeps measured with event 566.** So silence with
  the screen off also alerts, and `INTENT.md` is met.
- **The suspend notice does not help with sleep.** It came late or not at all.
- **With Fast Startup, "Shut down" does not stop the services.** Windows suspends them,
  and gives only the suspend notice. This was measured once.
- **The margin is small on battery**, where the network can be gone about 6 s after sleep
  begins. An announcement that fails causes at most a false alarm, and the trial week of
  the silence alert counts them.
- The temporary service was removed from the PC and its code was not kept.

## Reports from the PC

One address, `POST /v1/report`, for heartbeats, alerts and events.

- **Signature:** Ed25519 over the method, path, device, time, nonce and SHA-256
  of the body. The private key is created on the PC, stored like the bot token
  (0007), and never leaves it. The cloud has only the public key.
- **Order of the checks:** size (32 KB at most), known device, signature, time
  (±5 minutes), nonce not used, schema. The nonce is saved only after the
  signature is right, so strangers cannot fill the table.
- **Answers do not explain a refusal**, except a wrong clock on a correctly
  signed request.
- **Repeating is safe:** events and alerts have stable keys, so a report sent
  twice is stored once.
- **Only the agent starts connections.** The answer says what was accepted and
  never carries instructions.
- A new table, `nonces`, is needed. Rows are deleted after 15 minutes.

**Known limit:** anyone can call the address and use up the free 100,000 requests
a day. The PC alerts do not depend on it.

### The key of the PC

Built on 2026-12-30.

- **`set-cloud` creates the key** and a random identifier, and shows only the
  identifier and the public key. The private key is never shown.
- **`cloud.bin` holds the key, the identifier and the address of the cloud**, protected
  like the token (0007). The address is there so that only an administrator can send
  the reports elsewhere. It must be `https`, except on `127.0.0.1` for tests.
- **A key is replaced only with `--replace`**, always with a new identifier. The cloud
  never replaces the key of a registered PC.
- **The name of the PC in the cloud is chosen by hand**, never the Windows name.
- An administrator of the PC can read the key, as with the token. If the PC is
  compromised, delete its registration in the cloud.

### The exact format

Built on 2026-12-30. Four headers: `X-Device` (UUID), `X-Time` (UTC with
milliseconds, `2026-01-10T03:00:00.000Z`), `X-Nonce` (16 random bytes in base64url,
22 characters) and `X-Signature` (base64). The signed text has 7 lines, joined by a
line feed and without one at the end:

```
acessometro-report-v1
POST
/v1/report
<X-Device>
<X-Time>
<X-Nonce>
<SHA-256 of the body, in lowercase hexadecimal>
```

`cloud/test/signed-report.json` has a complete example with a public test key. The
agent must produce the same signature.

| Answer | Meaning for the agent |
|---|---|
| 200 | Everything was stored |
| 400 | Signed well, but the content is not valid. Sending it again does not help |
| 401 | Refused, without a reason |
| 409 | The clock is wrong. The answer has `server_time` |
| 413 | Too large |
| 500 | Nothing was stored. Send it again later, with a new nonce |

- **A report has at most 50 alerts and 50 events.** It is stored in one operation,
  all or nothing.
- **There is no free text in a report.** Every value is a number, a time, a hash or one
  of a list (`cloud/ingest/report.ts`), so a name or an address cannot get in by
  mistake. A new kind of event needs the cloud to be updated before the agent.
- **A late report does not replace a newer state.** The order is by `X-Time`.

### When the agent reports

Built on 2026-12-30.

- **Every 5 minutes, or in the next cycle (10 s) if there is an alert.** Events wait
  for the regular report. Telegram always goes first in each cycle.
- **The history stays on the PC.** Only what happens after the first start with a key
  is sent. Logins by Windows itself and the browser check are never sent.
- **Something is marked as sent only after a 200.** Without network it waits: 10 s,
  then twice as long each time, up to 5 minutes.
- **A report that is not accepted (400) is split** until the item to blame is found.
  It stays only on the PC, and the log says its kind. If even an empty report is not
  accepted, the agent and the cloud do not match: everything is kept, and it tries again
  after 15 minutes, as with a 401.
- **With a wrong clock (409) it signs with the time of the cloud.** It never changes the
  clock of the PC.
- **The shutdown is announced at the early notice of Windows** (`PRESHUTDOWN`), before the
  other services and the network stop, and without waiting for the main loop. There are at
  most two attempts of about 2 seconds. Stopping only the service announces nothing.

### How the agent knows the state

Built on 2026-12-31.

- **Its own thread waits for event 566** and sends `sleeping` or `shutdown` at once, without
  alerts or events. Screen on and off go in the next cycle (10 s).
- **The suspend notice also means `shutdown`**, unless the PC was already sleeping, as when
  it goes from sleep to hibernation.
- **Only the screen going on ends `sleeping`.** Otherwise a wake-up of 5 seconds without
  network at the end would cause a false alarm.
- **If the announcement fails**, the next cycle tries again, if the PC is still running.
- **While it is not `awake`, the agent also reads the last event 566 in each cycle.** If
  Windows missed a notice, the PC must not look asleep for ever, because that hides a
  stopped agent.
- **Not a callback of Windows:** closing it while an event arrives blocked the process.

Checked with the installed agent and the real Worker on 2026-12-31:

| Case | Accepted by the cloud |
|---|---|
| Screen off | 7 s later |
| Sleep | 1.3 s after it began. The report of the screen was sent at the same moment, and the newer state won |
| Shut down with Fast Startup | 0.4 s after the notice |
| Screen on again | 3 to 8 s later |
| Restart, with the normal shutdown notice | A request arrived, but the network stopped 0.4 s later and the answer was lost. This is why the agent now uses the early notice |
| Restart, with the early notice | The answer arrived, and Windows stopped the network only afterwards |

### What leaves the PC

| Sent | Never sent |
|---|---|
| Rule, level, times and count of each alert | User names and Google accounts |
| Event type, time and route (local, Chrome Remote Desktop, RDP) | IP addresses |
| State, agent version, queue size, logs that cannot be read | Service, file and threat names |

`INTENT.md` asks "who got in". In Phase 2 the cloud shows type, route and time;
the account stays on the PC. Phase 3 decides whether the dashboard needs more.

## Telegram

**The agent keeps sending the PC alerts itself, and the move to the cloud waits for
Phase 3.** `PLAN.md` had it in Phase 2.

- The direct path is proven: seconds, 12 minutes offline, no duplicates.
- Moving it now adds the cloud as something that can fail, needs a fallback that
  can cause duplicates, and gives nothing until there is a dashboard and push.
- In Phase 2 the cloud sends only what the PC cannot: silence and NextDNS.

The cloud uses the same bot, with the token stored by `wrangler secret put`.

Built on 2027-01-01, and off until the secrets `TELEGRAM_TOKEN` and `TELEGRAM_CHAT` exist:

- **Each message is stored with its cause**, in the table `messages`, and waits there until
  Telegram accepts it. The next run tries again, in order. If Telegram accepts one and the
  answer is lost, it arrives twice, which is better than never.
- **Silence:** one message when it is noticed and one when contact returns. Silences from
  before the messages were on are never told.
- **Network summary:** after 09:00 in Lisbon, about the days before. Only counts, never names.
  Nothing is sent when there is nothing to say. If NextDNS could not be read until the end it
  says so, and what is read late goes in the next summary.

## Who watches the cloud

Wrangler keeps a login that can change or delete the cloud side. Someone who
controls the Windows user that deploys could turn off the silence alert.

- **Each side watches the other.** If the agent has network but the cloud does not
  answer for 30 minutes, the agent says so directly on Telegram. Built on 2026-12-31:
  - "Has network" means that Telegram answers after each failure of the cloud. Without
    network, asleep or off, the 30 minutes start again.
  - A refusal counts too: it is what a deleted Worker or registration looks like.
  - One message when it is lost and one when it returns, also across restarts.
  - Checked on the real PC, by making the cloud refuse it: both messages arrived, and the
    cloud wrote down the silence too.
- An attacker must then stop both, and the missing daily summary is still a sign.
- **Accepted for now.** Before Phase 5, when the cloud starts to influence the
  PC, review this access again.

## NextDNS

- **The key is entered in the Cloudflare dashboard from another device**, not from
  a monitored PC. It gives access to the whole account. It is created only when the
  reading task starts; until then, tests use invented answers.
- The profile ID is stored as a secret too.
- **Security blocks:** read in small pages with a saved position, using the
  reasons in 0001. An unknown reason is shown, never dropped.
  The first real blocks, on 2027-01-02, showed that `disguised-trackers` counted as security.
  It is a privacy setting, so it and the other privacy reasons are now left out.
  Built on 2026-12-31:
  - Every 5 minutes, after the silence check, up to 3 pages of 100 blocks. It asks only for
    blocks, so normal browsing is never read. The rest waits for the next run.
  - It starts when the key is there. The history from before is not read.
  - Stored: device, full blocked domain, reasons, count, first and last time, in one row for
    each device, domain and day. Not stored: IP addresses, ads, trackers and own lists. The
    full domain is needed to understand the block, and to act on it in Phase 4.
  - The blocks and the position are stored together, so nothing is lost or counted twice.
  - The last 2 minutes wait, because entries may still be on their way to the log.
  - **The key can also change the account**, and the documentation has no read-only keys. The
    code only reads. The project has a key of its own, which can be deleted in the account
    page without affecting anything else.
  - Checked with the test profile on 2026-12-31: of 9 lookups from two devices, the 5 blocked
    for security were stored with their reasons, and the ads and the normal domain were not.
- **New domains need care.** Reading every query is close to the browsing history
  that `INTENT.md` excludes, and may not fit in 10 ms. The task first checks
  whether NextDNS gives totals per domain. Only the main domain is stored
  (`example.com`), and it is deleted 90 days after it was last seen.
  Built on 2026-12-31, and confirmed by the user before turning it on for real data:
  - NextDNS does give totals per main domain and device, so no query is read one by one.
  - Once a day, after 01:00 UTC, for the day before. The days before the first use are not
    read.
  - Stored: device, main domain, first and last day, and if it was new. No times, no counts.
    Blocked queries are left out, because they never reached the domain.
  - Each device has its own 14 days of learning. One that was away for 90 days starts again.
  - The first real reading, on 2027-01-01, worked. For NextDNS the main domain of a shared
    service is one level longer, such as `name.workers.dev` or `name.googleapis.com`. This
    tells apart the sites of different owners, but may add noise from large companies. To be
    looked at before the learning ends.
- **The cloud sends its own short network summary**, only when there is something
  to say. The PC summary stays as it is. Phase 3 joins them.

## Cloud account

- Its own Cloudflare account, free plan, D1 with `--jurisdiction eu`, and
  `account_id` fixed in every configuration file.
- **Workers Logs off**, and nothing personal in addresses, because addresses are
  logged more easily than bodies.
- Expected use is about 300 requests a day of 100,000. The use of D1 is measured
  in the trial week.
- **First deploy on 2026-12-31.** With a temporary device, since deleted, the real Worker
  accepted a valid report and refused the unsigned, unknown, repeated, changed, late,
  badly formed and too large ones. Previews are off, so there is only one address.

## Deleting old data

Built on 2026-12-31. The same cron deletes, after the silence check, at most 500 rows of each
table in each run. Since 2027-01-01 that is every 10 minutes, so a row can stay a little longer.

| Data | Kept for |
|---|---|
| Nonces | 15 minutes. After 10 a copied request is refused by its time |
| Events and network blocks | 30 days |
| Alerts, messages, and silences that ended | 90 days |
| Domains and network devices | 90 days after they were last seen |

This is only the cloud. The PC has its own limits (0002).

## Logs and usage

Measured on the real Worker on 2027-01-01.

- **Logs:** nothing is stored, and the code writes nothing. The live view of the account shows
  the headers of each request, with the signature, but no secret and no content.
- **Daily use of D1:** 55,000 rows read and 2,000 written, 1% and 2% of the free limits.
- **Requests:** 288 runs of the cron, and a report at least every 5 minutes while the PC is on.
  Below 1% of 100,000.
- **CPU:** 3 to 7 ms for a report, and 12, 5, 9 and 9 ms for four runs of the cron. The free
  plan gives 10 ms and only tolerates going over it now and then. So the silence check and
  Telegram run every 5 minutes, and the rest takes turns, each part every 10 minutes: the
  security blocks in one run, the domains and the deletion of old data in the next.
  After this, six runs used 2 to 7 ms.

## New dependencies

Approved by the user on 2026-12-26.

| Where | What | Why |
|---|---|---|
| Agent | `cryptography` | Python has no Ed25519 of its own, and writing it ourselves would be unsafe |
| Cloud | `hono` | Already chosen in D4 |
| Cloud | `zod` | Validates every field that arrives. Used in the user's other projects |
| Cloud, development only | `wrangler`, `typescript`, `vitest`, `@cloudflare/vitest-plugin`, `eslint` | Already chosen in `CLAUDE.md` |
| Cloud, development only | `typescript-eslint` | `eslint` cannot read TypeScript without it. Approved on 2026-12-30 |

TypeScript stays at 6.0 until `typescript-eslint` accepts version 7.

A shared secret would avoid `cryptography`, but then the cloud could impersonate
the PC, which D2 rules out.

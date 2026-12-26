# 0001 — Validated events

**Status:** accepted on 2026-12-22. The result per event is in the table in `planning/PLAN.md`.

## Audit policy

Checked on 2026-12-22 with `auditpol /get /category:* /r`, matched by GUID.

| Events | Subcategory | GUID | Needed | Current | Change |
|---|---|---|---|---|---|
| 4624, 4625 | Logon | `0CCE9215-69AE-11D9-BED3-505054503030` | Success and Failure | Success and Failure | None |
| 4720, 4726, 4740 | User Account Management | `0CCE9235-69AE-11D9-BED3-505054503030` | Success | Success | None |
| 4732 | Security Group Management | `0CCE9237-69AE-11D9-BED3-505054503030` | Success | Success | None |
| 4625 on an account already locked | Account Lockout | `0CCE9217-69AE-11D9-BED3-505054503030` | Failure (optional) | Success | None, see below |
| 1102 | None, always recorded | - | - | - | None |

**Decision:** Phase 1 needs no audit policy change on this PC. The installer
must still check these GUIDs, because another PC may differ.

Account Lockout failures stay off. Windows locks an account after 10 failures
in 10 minutes and R1 fires at 5, so the alert comes before the lockout. The
lockout itself is recorded as 4740.

## Antivirus

Checked on 2026-12-22 with `Get-MpComputerStatus`, Windows Security Center and
the installed programs.

Defender is the active and only registered antivirus. McAfee is not installed
on the PC: no program, service or Store app. Defender events 1116 and 5001 are
therefore the right source for R7 and R9.

## Findings that affect Phase 1

- **Browsers cause false failed logins.** Chrome and Edge test for a blank
  password with an empty login, which Windows records as 4625, type 2,
  SubStatus `0xc000006e` (account restriction). R1 must not count this code.
  With a password on the account the code is `0xc000006a`: see 0003.
  Source: `password_manager_util_win.cc` in Chromium.
- **Developer tools can create local accounts.** Some sandboxes do this, so
  R5 can fire for a legitimate install. It should still alert.
- **The Security log can cover only about two days.** An agent stopped for
  longer while the PC is on loses events. Consider a larger log, with approval.
- **Chrome Remote Desktop reconnects often:** 33 connections in 7 days. R3
  grouping needs a decision before Phase 1 rules are written.

## Triggered events

Triggered on 2026-12-22 and exported with `agent/scripts/export-samples.ps1`.

| Action | Result | Evidence |
|---|---|---|
| Wrong password at the lock screen | Confirmed | 4625, type 2, SubStatus `0xc000006a` |
| Wrong Windows Hello PIN | Confirmed | The same 4625, plus HelloForBusiness/Operational 7001 (error) |
| Correct PIN or password at the lock screen | Confirmed | 4624, type 2 |
| Chrome Remote Desktop connected / disconnected | Confirmed | Application, `chromoting`, 1 / 2 |
| Chrome Remote Desktop route | Confirmed | `chromoting` 4: client and host address, connection type |

Not tested: a fingerprint or face that is not recognised.

What the collectors and rules must handle:

- **Unlocking is type 2 here, not type 7.** No type 7 event appeared.
- **One login writes two 4624 events** for an administrator, one per token
  (`ElevatedToken` differs). Count them as one.
- **Not every 4624 or 4625 of type 2 is a sign-in.** Changing a password or
  enrolling a PIN also writes them. Sign-ins at the lock screen had
  `LogonProcessName` = `User32`; the others had `Advapi`.
- **Unlocking through Chrome Remote Desktop looks local.** A 4624 written during
  a remote session had type 2 and address `127.0.0.1`, like one at the keyboard.
  Only the `chromoting` events show that someone was connected remotely.
- **`chromoting` fields have no names.** They must be read by position, an
  exception to the rule of reading by name. Validate the number of fields.
- **Windows can sign the user in by itself after a restart.** On 2026-12-24 it
  wrote a 4624 pair 12 s after startup, 19 s before the user unlocked the PC. The
  type, logon process, package, program, address and token fields had the same
  kind of values as a login by a person. After R1, such a login would also
  trigger R2.
- **The RDP session log can cover only about two hours.** On 2026-12-25 its 1 MB
  was full of event 59, written by the Microsoft account service (`wlidsvc`), up
  to 862 in an hour. The agent reads every 10 seconds, so this matters only if it
  is stopped for longer while the PC is on.

## Fixtures

`agent/tests/fixtures/` holds real events, anonymised: 18 triggered in Phase 0, plus a service
installation (7045) added with the rules, with an invented service. User, machine, SIDs,
accounts, addresses, activity and logon IDs were replaced and dates were moved
to January 2026. Order and intervals are real, except for `chromoting-3-denied`,
which comes from an older event. Record IDs were renumbered across all channels.

`security-4625-browser-check` is the browser false alarm that R1 must ignore.

## NextDNS block reasons

Checked on 2026-12-22 with `agent/scripts/inspect-nextdns.ps1`, by sending 12
lookups to a separate test profile. The official documentation does not list
the security reason IDs.

The field is `reasons[].id` in `/profiles/<id>/logs`:

| Kind | Format | Seen |
|---|---|---|
| Ads and trackers | `blocklist:` prefix | `blocklist:nextdns-recommended` |
| Own block list | `denylist` (documented, not seen) | - |
| Security | Plain ID, no prefix | `threat-intelligence-feeds`, `ai-threat-detection`, `ddns`, `tunneling`, `decentralized-web-gateways`, `free-hosting`, `nad` |

`nad` is taken to mean newly active domains. The other security IDs are unknown.

What Phase 2 must handle:

- **There is no common security marker.** Treat a block as security when a
  reason is neither `blocklist:*` nor `denylist`. Parental control IDs were not
  tested and need the same exclusion if that feature is used.
- **An unknown ID must be shown, never dropped**, because the API is in beta.
- **A query can have several reasons.** One was blocked by three at once.
- **A security block is not proof of an attack.** Dynamic DNS, tunnels and free
  hosting are also used legitimately, so they should not all alert equally.
- **Use `id`, not `name`:** the display name changes with the language.

## Triggered changes

Triggered on 2026-12-22 with `agent/scripts/trigger-changes.ps1`, which undoes
each change: a disabled test account and one unused firewall profile.

| Action | Result | Evidence |
|---|---|---|
| Create / delete a local account | Confirmed | 4720 / 4726, `TargetSid` is the account |
| Add an account to Administrators | Confirmed | 4732, `MemberSid` is the account, `TargetSid` = `S-1-5-32-544` |
| Turn a firewall profile off / on | Confirmed | 2082, `SettingType` 1, `SettingValue` `00000000` / `01000000` |

- **Read `SettingValue`, not `SettingValueString`:** the text ("No", "Yes") may
  change with the Windows language.
- **4732 has no member name** for a local account (`MemberName` is `-`). Use
  `MemberSid`.
- `Profiles` 1 was the Domain profile. The other values were not tested.

## Consequences

- Nothing in the table proved impossible, so `INTENT.md` does not change.
- **Not seen on this PC:** 4740, 1102, 1116, 5001, 2003, remote RDP sessions and
  logon types 10 and 11. Their triggers are risky or need RDP. R8, R9 and the
  Defender half of R7 therefore start from Microsoft's documentation, without a
  real fixture, and their tests must say so.

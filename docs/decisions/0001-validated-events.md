# 0001 — Validated events

**Status:** draft, completed as the Phase 0 tasks close.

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
  Source: `password_manager_util_win.cc` in Chromium.
- **Developer tools can create local accounts.** Some sandboxes do this, so
  R5 can fire for a legitimate install. It should still alert.
- **The Security log can cover only about two days.** An agent stopped for
  longer while the PC is on loses events. Consider a larger log, with approval.
- **Chrome Remote Desktop reconnects often:** 33 connections in 7 days. R3
  grouping needs a decision before Phase 1 rules are written.

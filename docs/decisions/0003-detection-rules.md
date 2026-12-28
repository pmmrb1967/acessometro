# 0003 — Detection rules and grouping

**Status:** accepted on 2026-12-23.

## Context

`planning/PLAN.md` defines R1 to R10 and says that identical alerts are grouped
for 30 minutes. It does not say what "identical" means.

## Decision

Two alerts are identical when they have the same rule, computer and subject:

| Rule | Subject | Reason |
|---|---|---|
| R1, R2, R8 | None | One alert per computer, whatever the account |
| R3 | Google account, or Windows user for RDP | Another account always alerts at once |
| R4 | None | Whoever is denied chooses the account and could flood the phone |
| R5, R6 | SID of the account | Each new account or administrator matters |
| R7 | Firewall or antivirus | Turning off three firewall profiles is one action |
| R9 | Threat ID | |
| R10 | Service name | |

- **The 30 minutes count from the first alert.** A long attack therefore alerts
  again every 30 minutes, instead of staying silent.
- **R1 ignores only the browser check:** code `0xc000006e`, type 2, caused by a
  signed-in user. The same code from the network or lock screen counts.
- **On an account with a password the check gives `0xc000006a`** (wrong password),
  the code of somebody guessing. It is ignored only if it is also about the user's
  own account, through `Advapi`, and comes from Chrome or Edge in `C:\Program
  Files`, where only administrators can write.
- **R2 accepts any login by a person,** except scheduled tasks and services.
  Changing the password right after R1 also fires it.
- **Rules use the time in the events, not the current time.** Events read late
  still alert, and the same events always give the same result.
- **An error in the configuration file stops the agent from loading it.** A
  typing mistake must not silently change a limit.

## Consequences

- **R3 can hide a connection.** Someone who connects with my Google account
  within 30 minutes of an alert only raises the count. Accepted by the user.
- **R1 can miss guesses made through the browser itself:** a malicious program
  already running as the user that controls the installed Chrome or Edge.
- A browser installed in the user's folder still counts, because any program of the
  user could replace it.
- The subject can hold personal data, so it never goes in a message.
- The agent must store the open groups, so that a restart does not repeat them.
- R8, R9, Defender 5001, firewall 2003 and remote RDP sessions are tested with
  events built from the templates Windows ships, not with real ones.

## False alarm on 2026-12-26

Six Edge windows with new profiles were opened within 30 seconds. Each start wrote
one 4625 with `0xc000006a`, and R1 fired. The sample from Phase 0 had
`0xc000006e`. The difference is most likely that the account has had a password
since then.

The fix was installed and checked live on the same day: the browser check wrote six
new failures and R1 did not fire. The count of the earlier alert did not change.

## Check with real events

A week of real events, without the Security log: grouping cut the Chrome Remote
Desktop alerts to less than half of the connections. There was no false R7.

# 0010 — Dashboard login with passkeys

**Status:** accepted on 2026-12-26. It replaces D3 (Cloudflare Access) in
`PLAN.md` and rule 8 in `CLAUDE.md`. Nothing is built before Phase 3.

## Context

D3 chose Cloudflare Access. Its setup asks for payment details, also on the free
plan: "this step is still needed but you will not be charged"
([source](https://developers.cloudflare.com/cloudflare-one/setup/)). The user
prefers not to give a card if there is another safe way.

## Options

| | Card | For | Against |
|---|---|---|---|
| Cloudflare Access | Yes | Login code is not ours; blocks strangers before our code runs | Needs the card |
| **Passkeys (chosen)** | No | No password to steal or guess; tied to our address, so a fake page cannot use it; little work for the 10 ms limit, to be measured | We write and test the login and the sessions |
| Password in our Worker | No | Already used in other projects of the user | Can be guessed, reused or phished; a safe hash is heavy for 10 ms |
| Google login | No | Little code | The dashboard would depend on an account that may also give remote access to a PC |

## Decision

- **Passkeys only**, with fingerprint, face or PIN required each time. The device
  plus the fingerprint or PIN are the two factors. No password and no email login.
- **At least two devices** registered, so that losing one does not lock the user
  out.
- **Adding a device** needs a login on another one. The first uses a code that
  works once, for 10 minutes, created from the Cloudflare account. The same code
  is the way back in if every device is lost.
- **Sessions:** random, stored in D1 only as a hash, in a cookie that scripts
  cannot read and other sites cannot send. They end after 7 days, and can be ended
  from another device.
- **A fresh passkey check** before changing devices, and before the actions of
  Phases 4 and 5.
- **Every API request checks the session**, by default. A test goes through all
  the addresses and fails if one answers without a session.
- **A Telegram message** when a device is added.
- The library to verify passkeys is chosen at the start of Phase 3.
  `@simplewebauthn/server` is the candidate, but its page lists Node and Deno and
  not Workers, so it must be tested there first. If no maintained library works,
  go back to the user, and do not write the cryptography ourselves.

## Test of the library

Done on 2027-01-02, before Phase 3, with `@simplewebauthn/server` 14.2.1 in a temporary folder.
It ran in the local copy of the Workers runtime, without the Node compatibility flag, and with
passkeys made by the simulated authenticator of a real browser. Nothing was deployed.

| Case | Result |
|---|---|
| Registration and 20 logins or more, with EdDSA, ES256 and RS256 keys | Accepted |
| Wrong address, wrong site, wrong or old challenge, changed signature | Refused |
| Counter that does not advance, login without fingerprint or PIN, malformed answer | Refused |
| Time of the check | About 2 ms more than an empty request, measured on the PC |
| Size | 131 KB compressed, and 25 packages without known vulnerabilities |

**It can be used.** What to keep in mind:

- The project names Workers as compatible but actively supports only Node and Deno. Our tests
  must run in the Workers runtime, and again at each update.
- One person maintains it, and fixes come only in the newest version. It had three advisories
  in 2026, all about attestation certificates. We do not ask for attestation, and should refuse
  any format other than `none`.
- It does not store or expire the challenges. That part is ours: each one works once and for a
  short time.
- Still to be tested: a real phone and PC, and the CPU time on the real Worker.

## Consequences

- The login becomes our code, and the most sensitive part of it. It needs a
  security review before the first real use.
- Android may sync passkeys through the Google account. Whoever controls that
  account and the screen lock of a device could then log in.
- Strangers can reach the login page. It shows nothing about the devices, and has
  limits on attempts.
- **Access is safer in one point:** it stops strangers before our code runs, so a
  mistake in our login would not open the door. We accept this while the dashboard
  holds only types, routes and times, without account names or IP addresses.
- **This is decided again before Phase 5**, when the cloud starts to influence the
  PC. Access can be added in front of the passkeys without changing them.

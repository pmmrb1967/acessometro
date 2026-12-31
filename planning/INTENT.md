# INTENT — Acessómetro

> Why this project exists, what it must achieve and what stays out.
> This file rarely changes. If a request contradicts it, stop and decide first.

## Problem

My devices already produce security signals, but they are scattered: Windows event log, Chrome Remote Desktop, NextDNS, Defender. Nobody sees them in time. Today, if someone tried to get into my PC, I would not know.

## Goal

A personal app that tells me, wherever I am:

1. **Who got into my PCs, or tried to**, when and by what route.
2. **What changed that could put me at risk** (accounts, administrators, antivirus, firewall, services).
3. **Which suspicious connections my devices make**, with the option to block or allow them.

## User

- Just one: me.
- Devices: Windows 11 PCs, a phone and a tablet. The details are in `PRIVATE.md`, outside Git.
- The project is built and validated on one PC first. Others are added and validated one by one when there is a final version. Some may be always on.
- Remote access can be legitimate, so a remote connection is a warning and not proof of an attack.

## What can be seen on each device

| Device | Access to the device | Domains contacted |
|---|---|---|
| Windows PCs | Yes, through the agent installed on each one | Yes, once NextDNS is set up on each one |
| Phone | No, Android does not expose it to a normal app | Yes, through NextDNS |
| Tablet | No, same reason | Yes, once NextDNS is set up |

The app must show this difference. It must never suggest that it monitors access to the phone or tablet.

## Success criteria

- A remote connection to the PC triggers an alert on my phone in under 60 seconds.
- 5 failed logins in 10 minutes trigger **one** alert, not five.
- At most 3 immediate alerts per week in normal use, not counting my own remote connections.
- If the agent goes silent while the PC is on, I am told within 15 minutes (from Phase 2).
- Monthly cost: €0 on the Cloudflare free plan.

## Out of scope

- **Our own antivirus or malware detection.** That is Defender's job.
- **Free-form commands sent to the PC.** There will never be a remote shell or scripts pushed from the cloud.
- **Content capture:** screen, keyboard, files, messages or detailed browsing history.
- **Monitoring other people's devices.**
- **Native app** in the stores. A PWA is enough.
- **Other users**, until the Phase 6 decision.

## Principles

1. **The app must not be the weakest link.** A badly protected security dashboard is worse than none.
2. **Be honest about limits.** "No alerts" does not mean "everything is safe". Missing or old data is shown as such.
3. **Few alerts, but good ones.** Too many alerts end up ignored.
4. **Minimal data.** Only what an alert needs leaves the PC, and it is deleted when its retention period ends.
5. **Read first, act later.** Blocking actions only arrive once reading is reliable.

## Accepted risks

- An attacker with administrator rights on the PC can stop the agent. The mitigation is the silence alert, not prevention.
- Phase 1 has no silence alert yet. The daily summary acts as a sign of life.
- The agent reads the Windows logs only. It does not watch the network ports of a PC, nor what happens inside containers or the Windows Subsystem for Linux (WSL).
- NextDNS only sees domains. Direct connections by IP, or through a VPN, do not show up.
- Third-party dependencies: Cloudflare, NextDNS and Telegram.

/** All the text that the cloud shows to the user. */

import type { Message } from "./messages";

const TIME_ZONE = "Europe/Lisbon";
const LATE = 15 * 60_000;

const LEVELS = { warning: "\u26a0\ufe0f WARNING", info: "\u2139\ufe0f INFO" };

export function textOf(message: Message, now: Date): string {
  const lines = linesOf(message);
  const late = now.getTime() - Date.parse(message.createdAt);
  if (late >= LATE) lines.push(`Late message: it was made ${age(late)} ago`);
  return lines.join("\n");
}

function linesOf(message: Message): string[] {
  switch (message.kind) {
    case "silence": {
      const { severity, device, since } = message.data;
      const lines = [`Device: ${device}`, `Last contact: ${localTime(since)}`];
      return severity === "warning"
        ? [
            `${LEVELS.warning}: No contact with the PC`,
            ...lines,
            "It did not say that it was going to sleep or shut down.",
          ]
        : [`${LEVELS.info}: No contact with the PC for 24 hours`, ...lines];
    }
    case "contact": {
      const { device, since, until } = message.data;
      return [
        "\u2705 The PC is in contact again",
        `Device: ${device}`,
        `Without contact since: ${localTime(since)}`,
        `Until: ${localTime(until)}`,
      ];
    }
    case "network": {
      const { firstDay, lastDay, blockedDomains, blockedTimes, newDomains, unread } = message.data;
      return [
        "\u{1f4cb} Network summary",
        firstDay === lastDay ? `Day: ${lastDay}` : `Days: ${firstDay} to ${lastDay}`,
        `Blocked for security: ${count(blockedDomains, "domain")}, ${count(blockedTimes, "time")}`,
        `New domains: ${String(newDomains)}`,
        ...(unread ? ["\u26a0\ufe0f Not complete: NextDNS could not be read until the end."] : []),
      ];
    }
  }
}

const count = (number: number, name: string) => `${String(number)} ${name}${number === 1 ? "" : "s"}`;

/** Like in the messages of the agent: 2026-01-10 03:00:00. */
function localTime(time: string): string {
  return new Date(time).toLocaleString("sv-SE", { timeZone: TIME_ZONE });
}

export function localHour(time: Date): number {
  return Number(time.toLocaleString("en-GB", { timeZone: TIME_ZONE, hour: "2-digit", hourCycle: "h23" }));
}

function age(milliseconds: number): string {
  const minutes = Math.floor(milliseconds / 60_000);
  if (minutes >= 24 * 60) return `${String(Math.floor(minutes / (24 * 60)))} d`;
  return minutes >= 60 ? `${String(Math.floor(minutes / 60))} h` : `${String(minutes)} min`;
}

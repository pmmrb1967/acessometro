/**
 * What a report may contain. There is no free text: every value is a number, a time, a hash or
 * one of a list. A user name or an address cannot get in, not even by mistake.
 */

import { z } from "zod";

import { isTime } from "./request";

const MAX_ITEMS = 50;
const MAX_NUMBER = 1_000_000;
const HASH = "[0-9a-f]{64}";

const time = z.string().refine(isTime);

const alert = z
  .strictObject({
    /** The rule and the identifier of the event that started the alert. */
    uid: z.string().regex(new RegExp(`^R[0-9]{1,2}:${HASH}$`)),
    rule: z.enum(["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10"]),
    level: z.enum(["info", "warning", "critical"]),
    count: z.int().min(1).max(MAX_NUMBER),
    first_at: time,
    last_at: time,
  })
  .refine((value) => value.uid.startsWith(`${value.rule}:`))
  .refine((value) => value.first_at <= value.last_at);

const event = z.strictObject({
  uid: z.string().regex(new RegExp(`^${HASH}$`)),
  type: z.enum([
    "login",
    "failed_login",
    "account_created",
    "account_deleted",
    "account_locked_out",
    "group_member_added",
    "security_log_cleared",
    "service_installed",
    "remote_connected",
    "remote_disconnected",
    "remote_denied",
    "session_started",
    "session_disconnected",
    "session_reconnected",
    "threat_detected",
    "antivirus_off",
    "firewall_changed",
  ]),
  at: time,
  route: z.enum(["local", "chrome_remote_desktop", "rdp"]).optional(),
});

const report = z.strictObject({
  state: z.enum(["awake", "screen_off", "sleeping", "shutdown"]),
  agent_version: z.string().regex(/^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/),
  queue_size: z.int().min(0).max(MAX_NUMBER),
  unreadable_logs: z
    .array(z.enum(["security", "system", "application", "sessions", "defender", "firewall"]))
    .max(6),
  alerts: z.array(alert).max(MAX_ITEMS),
  events: z.array(event).max(MAX_ITEMS),
});

export type Report = z.infer<typeof report>;

export function parseReport(body: Uint8Array): Report | null {
  let content: unknown;
  try {
    content = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return null;
  }
  return report.safeParse(content).data ?? null;
}

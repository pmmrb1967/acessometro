import { createScheduledController } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { checkSilences } from "../ingest/check";
import worker from "../ingest/index";
import { summarizeNetwork } from "../ingest/summary";
import { sendMessages } from "../ingest/telegram";
import { deleteOldData, saveReading, saveState, type State } from "../shared/store";

const db = env.DB;
const TOKEN = `12345678:${"FAKE".repeat(9)}`;
const START = Date.parse("2026-01-10T03:00:00.000Z");
const at = (minutes: number) => new Date(START + minutes * 60_000);
const DAY = 24 * 60;

let sent: string[];
let answer: (() => Response) | null;
const post = ((input: string, init?: RequestInit) => {
  expect(input).toBe(`https://api.telegram.org/bot${TOKEN}/sendMessage`);
  expect(init?.redirect).toBe("manual");
  if (answer) return Promise.resolve().then(answer);
  const body = JSON.parse(init?.body as string) as { chat_id: number; text: string };
  expect(Object.keys(body)).toEqual(["chat_id", "text"]);
  expect(body.chat_id).toBe(42);
  sent.push(body.text);
  return Promise.resolve(Response.json({ ok: true }));
}) as typeof fetch;

beforeEach(async () => {
  sent = [];
  answer = null;
  const tables = ["messages", "silences", "readings", "network_blocks", "domains_seen", "network_clients", "devices"];
  await db.batch(tables.map((t) => db.prepare(`DELETE FROM ${t}`)));
  await db.prepare("INSERT INTO devices (id, name, kind, public_key) VALUES ('pc-1', 'Test PC', 'pc', 'key')").run();
});
afterEach(() => {
  vi.unstubAllGlobals();
});

async function contact(minutes: number, state: State): Promise<void> {
  const time = at(minutes).toISOString();
  const report = { state, stateAt: time, agentVersion: "0.1.0", queueSize: 0, unreadableLogs: [] };
  await db.batch(saveState(db, "pc-1", time, report));
}
async function run(minutes: number, tell = true): Promise<void> {
  await checkSilences(db, at(minutes), tell);
  if (tell) await sendMessages(db, { token: TOKEN, chat: "42" }, at(minutes), post);
}
const errors = async () =>
  (await db.prepare("SELECT error FROM messages WHERE sent_at IS NULL").all()).results.map((r) => r.error);

const LOST = `⚠️ WARNING: No contact with the PC
Device: Test PC
Last contact: 2026-01-10 03:00:00
It did not say that it was going to sleep or shut down.`;
const BACK = `✅ The PC is in contact again
Device: Test PC
Without contact since: 2026-01-10 03:00:00
Until: 2026-01-10 04:00:00`;

it("tells a silence once, and once when contact returns", async () => {
  await contact(0, "awake");
  for (const minute of [5, 13, 18, 50]) await run(minute);
  expect(sent).toEqual([LOST]);
  await contact(60, "awake");
  for (const minute of [62, 67]) await run(minute);
  expect(sent).toEqual([LOST, BACK]);
});

it("says nothing of a PC that said it would sleep, until a day passes", async () => {
  await contact(0, "sleeping");
  for (const minute of [13, 60, DAY - 1]) await run(minute);
  expect(sent).toEqual([]);
  for (const minute of [DAY, DAY + 5]) await run(minute);
  expect(sent).toEqual([
    "ℹ️ INFO: No contact with the PC for 24 hours\nDevice: Test PC\nLast contact: 2026-01-10 03:00:00",
  ]);
});

it("shows the time of Lisbon in summer too", async () => {
  await db.prepare("UPDATE devices SET state = 'awake', last_seen_at = '2026-07-10T23:30:00.000Z'").run();
  const now = new Date("2026-07-10T23:45:00.000Z");
  await checkSilences(db, now, true);
  await sendMessages(db, { token: TOKEN, chat: "42" }, now, post);
  expect(sent[0]).toContain("Last contact: 2026-07-11 00:30:00");
});

it("does not tell the silences from before it was on, nor their end", async () => {
  await contact(0, "awake");
  await run(13, false);
  await run(20);
  await contact(25, "awake");
  await run(28);
  expect(sent).toEqual([]);
  await run(40);
  expect(sent).toHaveLength(1);
});

it.each<[string, () => Response]>([
  ["refused (403)", () => Response.json({ description: "private" }, { status: 403 })],
  ["refused (429)", () => new Response(null, { status: 429 })],
  ["refused (302)", () => new Response(null, { status: 302, headers: { Location: "https://other.example" } })],
  [
    "unreachable",
    () => {
      throw new Error(`https://api.telegram.org/bot${TOKEN}`);
    },
  ],
])("keeps the messages and their order: %s", async (error, failure) => {
  answer = failure;
  await contact(0, "awake");
  await run(13);
  await contact(60, "sleeping");
  await run(62);
  expect(await errors()).toEqual([error, null]);
  answer = null;
  await run(80);
  expect(sent).toEqual([
    `${LOST}\nLate message: it was made 1 h ago`,
    `${BACK}\nLate message: it was made 18 min ago`,
  ]);
  await run(85);
  expect(sent).toHaveLength(2);
});

it.each([
  ["../evil", "42", "bad token"],
  [TOKEN, "@name", "bad chat"],
])("does not send with wrong settings: %s %s", async (token, chat, error) => {
  await contact(0, "awake");
  await checkSilences(db, at(13), true);
  const never = vi.fn<typeof fetch>();
  await sendMessages(db, { token, chat }, at(13), never);
  expect(never).not.toHaveBeenCalled();
  expect(await errors()).toEqual([error]);
});

// The network summary. Day 0 is 2026-01-10, at 03:00.
const date = (day: number) => at(day * DAY).toISOString().slice(0, 10);
async function readUpTo(blocks: number, domains = blocks): Promise<void> {
  const save = (source: string, day: number) =>
    saveReading(db, source, { position: `${date(day)}T00:00:00.000Z`, next: null }, null);
  await db.batch([save("nextdns", blocks), save("nextdns-domains", domains)]);
}
const block = (client: string, domain: string, day: number, count: number) =>
  db
    .prepare("INSERT INTO network_blocks VALUES (?, 'Phone', ?, ?, '[]', ?, ?, ?)")
    .bind(client, domain, date(day), count, at(day * DAY).toISOString(), at(day * DAY).toISOString())
    .run();
const domain = (name: string, day: number, isNew: number) =>
  db
    .prepare("INSERT INTO domains_seen VALUES ('c', ?, ?, ?, ?)")
    .bind(name, date(day), date(day), isNew)
    .run();
/** Every hour of a day, from 00:00. */
async function summaries(day: number): Promise<void> {
  for (let hour = 0; hour < 24; hour++) await summarizeNetwork(db, at(day * DAY + (hour - 3) * 60));
  await sendMessages(db, { token: TOKEN, chat: "42" }, at(day * DAY + 6 * 60), post);
}

it("sums up the day before, without names, once and only if there is something", async () => {
  await block("a", "old.example", -1, 9);
  await summaries(0);
  await block("a", "evil.example", 0, 5);
  await block("b", "evil.example", 0, 1);
  await block("a", "today.example", 1, 1);
  await domain("new.example", 0, 1);
  await domain("known.example", 0, 0);
  await readUpTo(1);
  await summaries(1);
  expect(sent).toEqual([
    "📋 Network summary\nDay: 2026-01-10\nBlocked for security: 2 domains, 6 times\nNew domains: 1",
  ]);
  await readUpTo(2);
  await summaries(2);
  await readUpTo(3);
  await summaries(3);
  expect(sent).toHaveLength(2);
  expect(sent[1]).toContain("Day: 2026-01-11\nBlocked for security: 1 domain, 1 time\nNew domains: 0");
});

it("waits for 09:00", async () => {
  await summarizeNetwork(db, at(0));
  await block("a", "evil.example", 0, 1);
  await readUpTo(1);
  const count = () => db.prepare("SELECT count(*) AS n FROM messages").first("n");
  await summarizeNetwork(db, at(DAY + 5 * 60 + 59));
  expect(await count()).toBe(0);
  await summarizeNetwork(db, at(DAY + 6 * 60));
  expect(await count()).toBe(1);
});

it("says when NextDNS could not be read, and tells the late part the next day", async () => {
  await summaries(0);
  await readUpTo(0, 1);
  await domain("new.example", 0, 1);
  await summaries(1);
  expect(sent[0]).toContain("Blocked for security: 0 domains, 0 times\nNew domains: 1\n⚠️ Not complete");
  await block("a", "late.example", 0, 3);
  await readUpTo(2);
  await summaries(2);
  expect(sent[1]).toBe(
    "📋 Network summary\nDays: 2026-01-10 to 2026-01-11\nBlocked for security: 1 domain, 3 times\nNew domains: 0",
  );
});

it("a device still to be read makes the summary incomplete", async () => {
  await summaries(0);
  await readUpTo(1);
  await db
    .prepare("INSERT INTO network_clients VALUES ('c', 'Phone', ?1, ?1, ?2, ?3, NULL)")
    .bind(date(0), `${date(0)}T00:00:00.000Z`, `${date(1)}T00:00:00.000Z`)
    .run();
  await summaries(1);
  expect(sent[0]).toContain("Not complete");
});

it("on the schedule, sends only with both secrets", async () => {
  await contact(0, "awake");
  const real = vi.fn(post);
  vi.stubGlobal("fetch", real);
  await worker.scheduled(createScheduledController(), { ...env, TELEGRAM_TOKEN: TOKEN });
  expect(real).not.toHaveBeenCalled();
  await db.prepare("DELETE FROM silences").run();
  await worker.scheduled(createScheduledController(), { ...env, TELEGRAM_TOKEN: TOKEN, TELEGRAM_CHAT: "42" });
  expect(sent).toHaveLength(1);
});

it("deletes messages after 90 days", async () => {
  await contact(0, "awake");
  await run(13);
  const count = () => db.prepare("SELECT count(*) AS n FROM messages").first("n");
  await db.batch(deleteOldData(db, at(90 * DAY)));
  expect(await count()).toBe(1);
  await db.batch(deleteOldData(db, at(90 * DAY + 14)));
  expect(await count()).toBe(0);
});

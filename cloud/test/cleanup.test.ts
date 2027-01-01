import { createScheduledController } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach, expect, it } from "vitest";

import worker from "../ingest/index";
import { registerDevice } from "../shared/register";
import { deleteOldData } from "../shared/store";
import { example, NOW, send, signed } from "./signing";

const db = env.DB;
const TABLES = ["nonces", "events", "network_blocks", "alerts", "silences"];
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const ago = (milliseconds: number) => new Date(NOW.getTime() - milliseconds).toISOString();

beforeEach(async () => {
  await db.batch([...TABLES, "readings", "devices"].map((t) => db.prepare(`DELETE FROM ${t}`)));
  await registerDevice(db, example.device, example.public_key, "Test PC");
});

/** One row in a table, with this age. */
async function add(table: string, age: number, name = String(age)): Promise<void> {
  const at = ago(age);
  const sql: Record<string, [string, ...string[]]> = {
    nonces: ["INSERT INTO nonces VALUES (?, ?, ?)", example.device, name, at],
    events: ["INSERT INTO events VALUES (?, ?, 'login', ?, '{}')", name, example.device, at],
    network_blocks: [
      "INSERT INTO network_blocks VALUES ('c', 'Phone', ?, ?, '[]', 1, ?, ?)",
      name,
      at.slice(0, 10),
      at,
      at,
    ],
    alerts: [
      `INSERT INTO alerts (alert_uid, device_id, rule, severity, count, first_at, last_at)
       VALUES (?, ?, 'R1', 'warning', 1, '2020-01-01T00:00:00.000Z', ?)`,
      name,
      example.device,
      at,
    ],
    silences: [
      `INSERT INTO silences (device_id, severity, state, since, found_at, ended_at)
       VALUES (?, 'warning', 'awake', ?, ?, ?)`,
      example.device,
      at,
      at,
      at,
    ],
  };
  const [text, ...values] = sql[table] ?? [""];
  await db.prepare(text).bind(...values).run();
}
const count = async (table: string) => Number(await db.prepare(`SELECT count(*) AS n FROM ${table}`).first("n"));
const clean = (limit?: number) => db.batch(deleteOldData(db, NOW, limit));

it.each([
  ["nonces", 15 * MINUTE],
  ["events", 30 * DAY],
  ["network_blocks", 30 * DAY],
  ["alerts", 90 * DAY],
  ["silences", 90 * DAY],
])("%s: deletes only what is past its time", async (table, limit) => {
  await add(table, 0);
  await add(table, limit);
  await add(table, limit + 1);
  await add(table, limit * 3);
  await clean();
  expect(await count(table)).toBe(2);
});

it("deletes a few at a time, the oldest first", async () => {
  for (const days of [40, 50, 60, 70, 80]) await add("events", days * DAY);
  await clean(2);
  const left = await db.prepare("SELECT event_uid FROM events ORDER BY occurred_at DESC").all();
  expect(left.results.map((row) => Number(row.event_uid) / DAY)).toEqual([40, 50, 60]);
});

it("keeps a silence that lasts, however old", async () => {
  await add("silences", 400 * DAY);
  await db.prepare("UPDATE silences SET ended_at = NULL").run();
  await clean();
  expect(await count("silences")).toBe(1);
});

it("a copied request is refused before and after its nonce is deleted", async () => {
  const request = await signed({});
  expect((await send(request)).status).toBe(200);
  await clean();
  expect((await send(request)).status).toBe(401);

  // The worst case: a clock 5 minutes ahead makes the request valid for the longest time.
  const early = await signed({ time: new Date(NOW.getTime() + 5 * MINUTE).toISOString() });
  expect((await send(early)).status).toBe(200);
  const almost = new Date(NOW.getTime() + 10 * MINUTE);
  await db.batch(deleteOldData(db, almost));
  expect(await count("nonces")).toBe(2);
  await db.batch(deleteOldData(db, new Date(NOW.getTime() + 15 * MINUTE + 1)));
  expect(await count("nonces")).toBe(0);
});

it("runs on the schedule", async () => {
  await add("events", 0);
  await db.prepare("UPDATE events SET occurred_at = '2020-01-01T00:00:00.000Z'").run();
  const run = (time: string) =>
    worker.scheduled(createScheduledController({ scheduledTime: Date.parse(time) }), env);
  // It takes turns with the reading of the blocks.
  await run("2026-01-10T03:00:00.000Z");
  expect(await count("events")).toBe(1);
  await run("2026-01-10T03:05:00.000Z");
  expect(await count("events")).toBe(0);
});

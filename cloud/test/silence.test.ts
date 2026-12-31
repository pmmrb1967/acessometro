import { createScheduledController } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach, expect, it } from "vitest";

import { checkSilences } from "../ingest/check";
import worker from "../ingest/index";
import { silenceOf } from "../shared/silence";
import { addSilence, saveState, type State } from "../shared/store";

const db = env.DB;
const START = Date.parse("2026-01-10T03:00:00.000Z");
const at = (minutes: number) => new Date(START + minutes * 60_000);
const DAY = 24 * 60;

beforeEach(async () => {
  await db.batch(
    ["silences", "alerts", "events", "nonces", "devices"].map((t) => db.prepare(`DELETE FROM ${t}`)),
  );
  const add = db.prepare("INSERT INTO devices (id, name, kind, public_key) VALUES (?, ?, 'pc', 'key')");
  await db.batch([add.bind("pc-1", "Test PC"), add.bind("pc-2", "Never reported")]);
});

async function contact(minutes: number, state: State): Promise<void> {
  const time = at(minutes).toISOString();
  await db.batch(
    saveState(db, "pc-1", time, {
      state,
      stateAt: time,
      agentVersion: "0.1.0",
      queueSize: 0,
      unreadableLogs: [],
    }),
  );
}

/** The check runs every 5 minutes. */
async function checks(from: number, to: number): Promise<void> {
  for (let minute = from; minute <= to; minute += 5) await checkSilences(db, at(minute));
}

const silences = async () =>
  (await db.prepare("SELECT device_id, severity, state, since, found_at, ended_at FROM silences").all())
    .results;

it.each<[State, number, string | null]>([
  ["awake", 9.9, null],
  ["awake", 10, "warning"],
  ["screen_off", 10, "warning"],
  ["sleeping", 10, null],
  ["shutdown", 10, null],
  ["sleeping", DAY - 1, null],
  ["sleeping", DAY, "info"],
  ["shutdown", DAY, "info"],
  ["awake", DAY, "warning"],
  // The cloud's clock never goes back by much, but it must not count as silence.
  ["awake", -5, null],
])("%s for %d minutes: %s", (state, minutes, expected) => {
  expect(silenceOf({ state, lastSeenAt: at(0).toISOString() }, at(minutes))).toBe(expected);
});

it("writes a silence once, also after a day, and when it ends", async () => {
  await contact(0, "awake");
  await checks(3, 8);
  expect(await silences()).toEqual([]);
  await checks(13, 60);
  await checkSilences(db, at(DAY + 5));
  const found = {
    device_id: "pc-1",
    severity: "warning",
    state: "awake",
    since: at(0).toISOString(),
    found_at: at(13).toISOString(),
    ended_at: null,
  };
  expect(await silences()).toEqual([found]);

  await contact(DAY + 7, "awake");
  await checkSilences(db, at(DAY + 8));
  await contact(DAY + 12, "awake");
  await checkSilences(db, at(DAY + 13));
  expect(await silences()).toEqual([{ ...found, ended_at: at(DAY + 7).toISOString() }]);
});

it("tells a new silence after contact", async () => {
  await contact(0, "awake");
  await checks(13, 23);
  await contact(25, "screen_off");
  await checks(28, 43);
  expect((await silences()).map((s) => [s.state, s.since, s.ended_at])).toEqual([
    ["awake", at(0).toISOString(), at(25).toISOString()],
    ["screen_off", at(25).toISOString(), null],
  ]);
});

it("accepts the silence of a PC that sleeps or is off, for a day", async () => {
  await contact(0, "sleeping");
  await checks(5, 60);
  await checkSilences(db, at(DAY - 1));
  expect(await silences()).toEqual([]);
  await checks(DAY, DAY + 10);
  expect((await silences()).map((s) => s.severity)).toEqual(["info"]);
});

it("writes nothing if a report arrives during the check", async () => {
  await contact(0, "awake");
  const late = addSilence(db, "pc-1", at(0).toISOString(), "warning", at(13).toISOString());
  await contact(13, "awake");
  await late.run();
  expect(await silences()).toEqual([]);
});

it("runs on the schedule", async () => {
  await contact(0, "awake");
  // By the real clock, so the contact was long ago.
  await worker.scheduled(createScheduledController(), env);
  expect(await silences()).toHaveLength(1);
});

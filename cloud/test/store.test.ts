import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import { addEvents, saveAlerts, type Alert, type DeviceEvent } from "../shared/store";

const db = env.DB;
const EARLY = "2026-01-10T03:00:00.000Z";
const LATE = "2026-01-10T03:20:00.000Z";
const EVENT: DeviceEvent = {
  eventUid: "event-1",
  type: "login",
  occurredAt: EARLY,
  data: { route: "local" },
};
const ALERT: Alert = {
  alertUid: "alert-1",
  rule: "R1",
  severity: "critical",
  count: 1,
  firstAt: EARLY,
  lastAt: EARLY,
};

beforeEach(async () => {
  await db.batch(["alerts", "events", "nonces", "devices"].map((t) => db.prepare(`DELETE FROM ${t}`)));
  const add = db.prepare("INSERT INTO devices (id, name, kind, public_key) VALUES (?, ?, 'pc', 'key')");
  await db.batch([add.bind("pc-1", "Test PC"), add.bind("pc-2", "Other PC")]);
});

const events = (device: string, ...items: DeviceEvent[]) => db.batch(addEvents(db, device, items));
const alerts = (device: string, ...items: Alert[]) => db.batch(saveAlerts(db, device, items));
const stored = async (sql: string) => (await db.prepare(sql).all()).results;

describe("events", () => {
  it("stores an event sent twice only once", async () => {
    await events("pc-1", EVENT);
    await events("pc-1", EVENT, { ...EVENT, eventUid: "event-2" });
    expect(await stored("SELECT event_uid, device_id, data_json FROM events ORDER BY 1")).toEqual([
      { event_uid: "event-1", device_id: "pc-1", data_json: '{"route":"local"}' },
      { event_uid: "event-2", device_id: "pc-1", data_json: '{"route":"local"}' },
    ]);
  });

  it("stores hostile text as text", async () => {
    const type = "'); DROP TABLE events; --";
    await events("pc-1", { ...EVENT, type });
    expect(await stored("SELECT type FROM events")).toEqual([{ type }]);
  });

  it("rejects an unknown device", async () => {
    await expect(events("unknown", EVENT)).rejects.toThrow("FOREIGN KEY");
  });

  it.each(["2026-01-10 03:00:00", "2026-01-10T03:00:00+01:00", "2026-02-30T03:00:00.000Z", "now", ""])(
    "rejects the time %j and everything sent with it",
    async (occurredAt) => {
      await expect(events("pc-1", EVENT, { ...EVENT, eventUid: "event-2", occurredAt })).rejects.toThrow();
      expect(await stored("SELECT * FROM events")).toEqual([]);
    },
  );
});

describe("alerts", () => {
  const read = () => stored("SELECT count, last_at, status FROM alerts");

  it("updates an alert sent again, and never goes back", async () => {
    await alerts("pc-1", ALERT);
    await alerts("pc-1", { ...ALERT, count: 3, lastAt: LATE });
    await alerts("pc-1", { ...ALERT, count: 2 });
    expect(await read()).toEqual([{ count: 3, last_at: LATE, status: "new" }]);
  });

  it("does not let a device change the alert of another", async () => {
    await alerts("pc-1", ALERT);
    await alerts("pc-2", { ...ALERT, count: 9 });
    expect(await read()).toEqual([{ count: 1, last_at: EARLY, status: "new" }]);
  });

  it.each([
    ["severity", { ...ALERT, severity: "urgent" as Alert["severity"] }],
    ["count", { ...ALERT, count: 0 }],
    ["order of times", { ...ALERT, firstAt: LATE }],
  ])("rejects a wrong %s", async (_, alert) => {
    await expect(alerts("pc-1", alert)).rejects.toThrow("CHECK");
  });
});

it("rejects an unknown state of a device", async () => {
  const update = db.prepare("UPDATE devices SET state = ? WHERE id = 'pc-1'");
  await update.bind("sleeping").run();
  await expect(update.bind("off").run()).rejects.toThrow("CHECK");
});

it("accepts a nonce once for each device", async () => {
  const add = db.prepare("INSERT INTO nonces (device_id, nonce, used_at) VALUES (?, 'abc', ?)");
  await add.bind("pc-1", EARLY).run();
  await add.bind("pc-2", EARLY).run();
  await expect(add.bind("pc-1", LATE).run()).rejects.toThrow("UNIQUE");
});

it("accepts only real times as the last contact of a device", async () => {
  const update = db.prepare("UPDATE devices SET last_seen_at = ? WHERE id = 'pc-1'");
  await update.bind(EARLY).run();
  await expect(update.bind("yesterday").run()).rejects.toThrow("CHECK");
  await update.bind(null).run();
});

import { createScheduledController } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach, expect, it } from "vitest";

import worker from "../ingest/index";

const db = env.DB;
beforeEach(async () => {
  await db.batch(["silences", "readings", "devices"].map((t) => db.prepare(`DELETE FROM ${t}`)));
});

it("checks the silence in every run, and the readings of NextDNS take turns", async () => {
  const secrets = { ...env, NEXTDNS_API_KEY: "FAKE-KEY", NEXTDNS_PROFILE: "abc123" };
  const sources = async () =>
    (await db.prepare("SELECT source FROM readings ORDER BY source").all()).results.map((r) => r.source);
  const silences = () => db.prepare("SELECT count(*) AS n FROM silences").first("n");
  const silent = (id: string) =>
    db
      .prepare(
        `INSERT INTO devices (id, name, kind, public_key, state, last_seen_at)
         VALUES (?, 'Test PC', 'pc', 'key', 'awake', '2026-01-10T03:00:00.000Z')`,
      )
      .bind(id)
      .run();
  // The first run of each reading only stores where to start, without asking NextDNS.
  await silent("pc-1");
  await worker.scheduled(createScheduledController({ scheduledTime: Date.parse("2026-01-10T03:10:00.000Z") }), secrets);
  expect(await sources()).toEqual(["nextdns"]);
  expect(await silences()).toBe(1);
  await silent("pc-2");
  await worker.scheduled(createScheduledController({ scheduledTime: Date.parse("2026-01-10T03:15:00.000Z") }), secrets);
  expect(await sources()).toEqual(["nextdns", "nextdns-domains"]);
  expect(await silences()).toBe(2);
});

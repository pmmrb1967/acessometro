import { env } from "cloudflare:workers";
import { beforeEach, expect, it } from "vitest";

import { readDomains } from "../ingest/domains";
import { deleteOldData } from "../shared/store";

const db = env.DB;
const HOUR = 60 * 60_000;
const DAY = 24 * HOUR;
/** Day 0, at 15:00. */
const START = Date.parse("2026-01-10T15:00:00.000Z");
const day = (number: number) => new Date(START + number * DAY).toISOString().slice(0, 10);

/** Like the analytics of NextDNS: what each device contacted in each day. */
class Analytics {
  visits: { device: string; day: number; domain: unknown }[] = [];
  requests: URL[] = [];
  answer: ((url: URL) => Response | null) | null = null;
  pageSize = 500;

  readonly fetch = ((input: string, init?: RequestInit) => {
    const url = new URL(input);
    this.requests.push(url);
    expect(new Headers(init?.headers).get("X-Api-Key")).toBe("FAKE-KEY");
    expect(url.href).not.toContain("FAKE-KEY");
    const planned = this.answer?.(url);
    if (planned) return Promise.resolve(planned);
    const value = (name: string) => url.searchParams.get(name) ?? "";
    const inside = this.visits.filter(
      (v) => day(v.day) >= value("from").slice(0, 10) && day(v.day) < value("to").slice(0, 10),
    );
    if (url.pathname.endsWith("/devices")) {
      const ids = [...new Set(inside.map((v) => v.device))];
      return Promise.resolve(
        Response.json({ data: ids.map((id) => ({ id, name: `Name ${id}`, localIp: "192.0.2.1", queries: 5 })) }),
      );
    }
    const domains = [...new Set(inside.filter((v) => v.device === value("device")).map((v) => v.domain))];
    const start = Number(value("cursor"));
    const end = start + this.pageSize;
    return Promise.resolve(
      Response.json({
        data: domains.slice(start, end).map((domain) => ({ domain, queries: 7 })),
        meta: { pagination: { cursor: end < domains.length ? String(end) : null } },
      }),
    );
  }) as typeof fetch;

  visit(device: string, number: number, ...domains: unknown[]): void {
    for (const domain of domains) this.visits.push({ device, day: number, domain });
  }
}

let server: Analytics;
beforeEach(async () => {
  server = new Analytics();
  await db.batch(["domains_seen", "network_clients", "readings"].map((t) => db.prepare(`DELETE FROM ${t}`)));
});

const run = (time: number) =>
  readDomains(db, { key: "FAKE-KEY", profile: "abc123" }, new Date(time), server.fetch);
/** Several runs of the cron at 02:00 of this day. */
async function morning(number: number, runs = 4): Promise<void> {
  for (let i = 0; i < runs; i++) await run(START + number * DAY - 13 * HOUR + i * 5 * 60_000);
}
const rows = async (sql: string) => (await db.prepare(sql).all()).results;
const seen = () => rows("SELECT client_id, domain, first_day, last_day, is_new FROM domains_seen ORDER BY 1, 2");
const reading = () => db.prepare("SELECT * FROM readings").first();

it("reads each day once, on the next morning, and nothing from before", async () => {
  server.visit("D1", -1, "old.example");
  server.visit("D1", 0, "a.example", "B.example");
  server.visit("D2", 0, "a.example");
  await run(START);
  await run(START + 5 * HOUR);
  // Midnight has passed, but the totals may not be complete.
  await run(START + 9.5 * HOUR);
  expect(server.requests).toHaveLength(0);
  await morning(1);
  const asked = server.requests.length;
  expect(asked).toBe(3);
  await run(START + DAY);
  expect(server.requests).toHaveLength(asked);
  const row = { first_day: day(0), last_day: day(0), is_new: 0 };
  expect(await seen()).toEqual([
    { client_id: "D1", domain: "a.example", ...row },
    { client_id: "D1", domain: "b.example", ...row },
    { client_id: "D2", domain: "a.example", ...row },
  ]);
});

it("asks for main domains that were not blocked", async () => {
  server.visit("D1", 0, "a.example");
  await run(START);
  await morning(1);
  const [devices, domains] = server.requests;
  const times = { from: `${day(0)}T00:00:00.000Z`, to: `${day(1)}T00:00:00.000Z` };
  expect(devices?.pathname).toBe("/profiles/abc123/analytics/devices");
  expect(Object.fromEntries(devices?.searchParams ?? [])).toEqual({ ...times, limit: "1000" });
  expect(domains?.pathname).toBe("/profiles/abc123/analytics/domains");
  expect(Object.fromEntries(domains?.searchParams ?? [])).toEqual({
    ...times,
    status: "default,allowed",
    root: "true",
    device: "D1",
    limit: "500",
  });
});

it("learns each device for 14 days, and then marks what is new", async () => {
  await run(START);
  server.visit("D1", 0, "first.example");
  server.visit("D1", 13, "last-learned.example");
  server.visit("D1", 14, "first.example", "new.example");
  server.visit("D1", 15, "new.example");
  // A device that appears later has its own 14 days.
  server.visit("D2", 14, "new.example");
  for (let number = 1; number <= 16; number++) await morning(number);
  expect(await seen()).toEqual([
    { client_id: "D1", domain: "first.example", first_day: day(0), last_day: day(14), is_new: 0 },
    { client_id: "D1", domain: "last-learned.example", first_day: day(13), last_day: day(13), is_new: 0 },
    { client_id: "D1", domain: "new.example", first_day: day(14), last_day: day(15), is_new: 1 },
    { client_id: "D2", domain: "new.example", first_day: day(14), last_day: day(14), is_new: 0 },
  ]);
});

it("reads many domains in several runs", async () => {
  server.pageSize = 10;
  server.visit("D1", 0, ...Array.from({ length: 45 }, (_, i) => `d${String(i)}.example`));
  await run(START);
  await morning(1, 1);
  expect(await seen()).toHaveLength(20);
  await morning(1, 3);
  expect(await seen()).toHaveLength(45);
});

it.each([400, 403, 500])("after an error %d it goes on without losing days", async (status) => {
  await run(START);
  server.pageSize = 10;
  server.visit("D1", 0, ...Array.from({ length: 45 }, (_, i) => `d${String(i)}.example`));
  server.visit("D1", 1, "tomorrow.example");
  await morning(1, 1);
  server.answer = () => Response.json({ errors: [{ detail: "private" }] }, { status });
  await morning(1);
  await morning(2);
  expect(await reading()).toMatchObject({ error: `refused (${String(status)})` });
  server.answer = null;
  await morning(2, 6);
  expect(await seen()).toHaveLength(46);
  expect(await reading()).toMatchObject({ error: null });
  expect(await rows("SELECT * FROM network_clients WHERE since IS NOT NULL")).toEqual([]);
});

it("one device that fails does not stop the others", async () => {
  await run(START);
  server.visit("D1", 0, "a.example");
  server.visit("D2", 0, "a.example");
  server.answer = (url) => (url.searchParams.get("device") === "D1" ? new Response(null, { status: 404 }) : null);
  await morning(1, 40);
  expect((await seen()).map((s) => s.client_id)).toEqual(["D2"]);
});

it.each(["<html>", "{}", '{"data": [{"domain": "a.example"}]}', '{"data": 5}'])(
  "does not accept the answer %s",
  async (text) => {
    server.visit("D1", 0, "a.example");
    await run(START);
    server.answer = (url) => (url.pathname.endsWith("/domains") ? new Response(text) : null);
    await morning(1);
    expect(await reading()).toMatchObject({ error: "unexpected answer" });
    expect(await seen()).toEqual([]);
  },
);

it("leaves out names that cannot be shown, and stores hostile ones as text", async () => {
  server.visit("D1", 0, "a b", 5, null, "x".repeat(300), "\u0000", "<b>'--.example", "ok.example");
  await run(START);
  await morning(1);
  expect((await seen()).map((s) => s.domain)).toEqual(["<b>'--.example", "ok.example"]);
});

it("deletes domains and devices 90 days after they were last seen", async () => {
  server.visit("D1", 0, "a.example");
  server.visit("D2", 0, "a.example");
  server.visit("D2", 5, "b.example");
  await run(START);
  await morning(1);
  await morning(6);
  const count = async () => [(await seen()).length, (await rows("SELECT * FROM network_clients")).length];
  await db.batch(deleteOldData(db, new Date(START + 89 * DAY)));
  expect(await count()).toEqual([3, 2]);
  await db.batch(deleteOldData(db, new Date(START + 92 * DAY)));
  expect(await count()).toEqual([1, 1]);
});

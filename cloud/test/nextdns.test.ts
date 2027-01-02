import { createScheduledController } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import worker from "../ingest/index";
import { readBlocks } from "../ingest/nextdns";
import { parsePage, securityReasons } from "../shared/blocks";

const db = env.DB;
const START = Date.parse("2026-01-10T12:00:00.000Z");
const KEY = "FAKE-KEY";
const PROFILE = "abc123";
const FEED = "threat-intelligence-feeds";
const time = (seconds: number) => new Date(START + seconds * 1000).toISOString();

const entry = (seconds: number, domain = "bad.example.com", ...reasons: string[]) => ({
  timestamp: time(seconds),
  domain,
  root: "example.com",
  status: "blocked",
  clientIp: "203.0.113.10",
  reasons: (reasons.length ? reasons : [FEED]).map((id) => ({ id, name: "Name" })),
  device: { id: "D1", name: "Test phone", model: "x", localIp: "192.0.2.1" },
});

/** Answers like the log of NextDNS: oldest first, `limit` at a time, with a cursor. */
class NextDnsServer {
  entries: object[] = [];
  requests: URL[] = [];
  headers: Headers[] = [];
  redirects: (string | undefined)[] = [];
  answer: ((url: URL) => Response | null) | null = null;

  readonly fetch = ((input: string, init?: RequestInit) => {
    const url = new URL(input);
    this.requests.push(url);
    this.headers.push(new Headers(init?.headers));
    this.redirects.push(init?.redirect);
    const planned = this.answer?.(url);
    if (planned) return Promise.resolve(planned);
    const [from, to] = ["from", "to"].map((name) => url.searchParams.get(name) ?? "");
    const limit = Number(url.searchParams.get("limit"));
    const start = Number(url.searchParams.get("cursor") ?? 0);
    const found = (this.entries as { timestamp: string }[]).filter(
      (e) => e.timestamp >= (from ?? "") && e.timestamp < (to ?? ""),
    );
    const cursor = start + limit < found.length ? String(start + limit) : null;
    return Promise.resolve(
      Response.json({ data: found.slice(start, start + limit), meta: { pagination: { cursor } } }),
    );
  }) as typeof fetch;
}

let server: NextDnsServer;

beforeEach(async () => {
  server = new NextDnsServer();
  await db.batch(["network_blocks", "readings", "silences", "devices"].map((t) => db.prepare(`DELETE FROM ${t}`)));
});
afterEach(() => {
  vi.unstubAllGlobals();
});

/** One run, this many seconds after the start. */
const run = (seconds: number) =>
  readBlocks(db, { key: KEY, profile: PROFILE }, new Date(START + seconds * 1000), server.fetch);
const blocks = async () =>
  (await db.prepare("SELECT * FROM network_blocks ORDER BY domain, client_id, day").all()).results;
const total = async () => Number(await db.prepare("SELECT sum(count) AS n FROM network_blocks").first("n"));
const reading = () => db.prepare("SELECT * FROM readings").first();

it("starts from now, and stores only the security blocks", async () => {
  server.entries = [
    entry(-3600, "old.example.com"),
    entry(10),
    entry(20, "ads.example.com", "blocklist:nextdns-recommended"),
    entry(30, "mine.example.com", "denylist"),
    entry(40, "bad.example.com", "blocklist:x", "ddns"),
    entry(50, "new.example.com", "a-reason-from-the-future"),
  ];
  await run(0);
  expect(server.requests).toHaveLength(0);
  await run(300);
  expect(await blocks()).toEqual([
    {
      client_id: "D1",
      client_name: "Test phone",
      domain: "bad.example.com",
      day: "2026-01-10",
      reasons: `["ddns","${FEED}"]`,
      count: 2,
      first_at: time(10),
      last_at: time(40),
    },
    expect.objectContaining({ domain: "new.example.com", reasons: '["a-reason-from-the-future"]' }),
  ]);
  expect(JSON.stringify(await blocks())).not.toMatch(/203\.0\.113|192\.0\.2/);
});

it("asks only for blocks, and sends the key only to NextDNS", async () => {
  await run(0);
  await run(300);
  const [url] = server.requests;
  expect(url?.origin).toBe("https://api.nextdns.io");
  expect(url?.pathname).toBe(`/profiles/${PROFILE}/logs`);
  expect(Object.fromEntries(url?.searchParams ?? [])).toEqual({
    status: "blocked",
    sort: "asc",
    limit: "100",
    from: time(-120),
    to: time(180),
  });
  expect(url?.href).not.toContain(KEY);
  expect(server.headers[0]?.get("X-Api-Key")).toBe(KEY);
  expect(server.redirects).toEqual(["manual"]);
});

it("counts each block once, over several runs and days", async () => {
  server.entries = Array.from({ length: 60 }, (_, i) => entry(i * 60, "bad.example.com", i % 2 ? "nad" : FEED));
  server.entries.push(entry(13 * 3600));
  for (let seconds = 0; seconds <= 4200; seconds += 300) await run(seconds);
  await run(14 * 3600);
  expect((await blocks()).map((b) => [b.day, b.count, b.reasons])).toEqual([
    ["2026-01-10", 60, `["nad","${FEED}"]`],
    ["2026-01-11", 1, `["${FEED}"]`],
  ]);
});

it("reads a few pages in each run and goes on in the next", async () => {
  await run(0);
  server.entries = Array.from({ length: 450 }, (_, i) => entry(i / 10));
  await run(300);
  expect(server.requests).toHaveLength(3);
  expect(await total()).toBe(300);
  await run(600);
  expect(await total()).toBe(450);
  // Every page of a reading keeps the same limits.
  const limits = server.requests.slice(0, 5).map((u) => [u.searchParams.get("from"), u.searchParams.get("to")]);
  expect(new Set(limits.map(String)).size).toBe(1);
  await run(900);
  expect(await total()).toBe(450);
});

it("reads again from the last entry if the next page is lost", async () => {
  await run(0);
  server.entries = Array.from({ length: 350 }, (_, i) => entry(i / 10));
  await run(300);
  server.answer = (url) => (url.searchParams.has("cursor") ? new Response("{}", { status: 400 }) : null);
  await run(600);
  expect(await reading()).toMatchObject({ error: "refused (400)", cursor: null });
  await run(900);
  expect(await total()).toBe(350);
  expect(await reading()).toMatchObject({ error: null, position: time(780) });
});

it.each<[string, () => Response]>([
  ["refused (403)", () => Response.json({ errors: [{ code: "authRequired", detail: KEY }] }, { status: 403 })],
  ["refused (429)", () => new Response(null, { status: 429 })],
  ["refused (302)", () => new Response(null, { status: 302, headers: { Location: "https://other.example" } })],
  ["unexpected answer", () => new Response("<html>")],
  ["unexpected answer", () => Response.json({ errors: [{ code: "x" }] })],
  ["unexpected answer", () => new Response(" ".repeat(1_000_001))],
  [
    "unreachable",
    () => {
      throw new Error(`no route to /profiles/${PROFILE}`);
    },
  ],
])("%s: keeps its place and loses nothing", async (error, answer) => {
  await run(0);
  server.entries = [entry(10)];
  server.answer = answer;
  await run(300);
  await run(600);
  expect(await blocks()).toEqual([]);
  expect(await reading()).toMatchObject({ error, position: time(-120), ok_at: time(0) });
  server.answer = null;
  await run(900);
  expect(await total()).toBe(1);
  expect(await reading()).toMatchObject({ error: null, ok_at: time(900) });
});

it("goes on after a page without entries, but not for ever", async () => {
  await run(0);
  const page = (cursor: string | null, ...data: object[]) =>
    Response.json({ data, meta: { pagination: { cursor } } });
  server.answer = (url) => (url.searchParams.has("cursor") ? page("a", entry(10)) : page("a"));
  await run(300);
  expect(server.requests).toHaveLength(2);
  expect(await total()).toBe(1);
  expect(await reading()).toMatchObject({ position: time(180), cursor: null });
});

it("ignores what is outside the times that it asked for", async () => {
  await run(0);
  server.answer = () =>
    Response.json({ data: [entry(-300), entry(10), entry(180)], meta: { pagination: { cursor: null } } });
  await run(300);
  expect(await total()).toBe(1);
});

it("stores a block with strange content instead of hiding it", async () => {
  await run(0);
  const without = { ...entry(11, "a.example.com"), reasons: undefined };
  server.entries = [
    { ...entry(10), domain: "<img src=x onerror=alert(1)>\n" },
    without,
    { ...entry(12, "b.example.com"), reasons: [{ id: "<b>" }] },
    { ...entry(13, "c.example.com"), device: undefined },
    { ...entry(14, "d.example.com"), device: { id: "D2", name: "x".repeat(500) } },
    { ...entry(15, "e.example.com'); DROP TABLE network_blocks; --") },
  ];
  await run(300);
  expect((await blocks()).map((b) => [b.domain, b.client_id, String(b.client_name).length, b.reasons])).toEqual([
    ["(unreadable)", "D1", 10, `["${FEED}"]`],
    ["a.example.com", "D1", 10, '["unknown"]'],
    ["b.example.com", "D1", 10, '["unknown"]'],
    ["c.example.com", "", 0, `["${FEED}"]`],
    ["d.example.com", "D2", 64, `["${FEED}"]`],
  ]);
});

it("does nothing without the key, and the silences are checked even if NextDNS fails", async () => {
  const get = vi.fn(() => Promise.reject(new Error("x")));
  vi.stubGlobal("fetch", get);
  await worker.scheduled(createScheduledController({ scheduledTime: START }), env);
  expect(await reading()).toBeNull();

  await db
    .prepare(
      "INSERT INTO devices (id, name, kind, public_key, state, last_seen_at) VALUES ('pc', 'PC', 'pc', 'k', 'awake', ?)",
    )
    .bind(time(0))
    .run();
  await db.prepare("INSERT INTO readings (source, position) VALUES ('nextdns', ?)").bind(time(0)).run();
  await worker.scheduled(createScheduledController({ scheduledTime: START }), { ...env, NEXTDNS_API_KEY: KEY, NEXTDNS_PROFILE: PROFILE });
  expect(get).toHaveBeenCalledOnce();
  expect(await reading()).toMatchObject({ error: "unreachable" });
  expect(await db.prepare("SELECT count(*) AS n FROM silences").first("n")).toBe(1);
});

it.each([
  [["disguised-trackers"], []],
  [["rotating-ad-domains"], []],
  [["native:example"], []],
  [["disguised-trackers", "free-hosting"], ["free-hosting"]],
  // Shown, because nobody knows what it is.
  [["something-new"], ["something-new"]],
])("privacy is not security: %j", (ids, expected) => {
  const page = parsePage(
    JSON.stringify({
      data: [entry(1, "a.example.com", ...ids)],
      meta: { pagination: { cursor: null } },
    }),
  );
  expect(page?.entries.map(securityReasons)).toEqual([expected]);
});

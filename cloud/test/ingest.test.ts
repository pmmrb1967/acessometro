import { env } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";

import { createApp } from "../ingest/app";
import { MAX_BODY_BYTES } from "../ingest/request";
import { example, NOW, OTHER_DEVICE, report, send, signed, type Parts } from "./signing";

const db = env.DB;
const stored = async (sql: string) => (await db.prepare(sql).all()).results;
const device = async (id = example.device) =>
  db.prepare("SELECT * FROM devices WHERE id = ?").bind(id).first();
const minutes = (count: number) => new Date(NOW.getTime() + count * 60_000).toISOString();

const UID = "a".repeat(64);
const ALERT = {
  uid: `R1:${UID}`,
  rule: "R1",
  level: "critical",
  count: 5,
  first_at: "2026-01-10T02:50:00.000Z",
  last_at: "2026-01-10T02:55:00.000Z",
};
const EVENT = { uid: UID, type: "failed_login", at: "2026-01-10T02:50:00.000Z", route: "local" };

beforeEach(async () => {
  await db.batch(["alerts", "events", "nonces", "devices"].map((t) => db.prepare(`DELETE FROM ${t}`)));
  const add = db.prepare("INSERT INTO devices (id, name, kind, public_key) VALUES (?, 'PC', 'pc', ?)");
  await db.batch([
    add.bind(example.device, example.public_key),
    // Another device with another key.
    add.bind(OTHER_DEVICE, "PUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw="),
  ]);
});

describe("accepts", () => {
  it("the fixed example that the agent also uses", async () => {
    const response = await send({
      body: example.body,
      headers: {
        "X-Device": example.device,
        "X-Time": example.time,
        "X-Nonce": example.nonce,
        "X-Signature": example.signature,
      },
    });
    expect(response.status).toBe(200);
    expect((await signed({ nonce: example.nonce, body: example.body })).headers["X-Signature"]).toBe(
      example.signature,
    );
  });

  it("a report, and stores all of it", async () => {
    const body = report({
      state: "screen_off",
      queue_size: 2,
      unreadable_logs: ["security"],
      alerts: [ALERT],
      events: [EVENT, { uid: "b".repeat(64), type: "account_created", at: EVENT.at }],
    });
    const response = await send(await signed({ body }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ accepted: { alerts: 1, events: 2 } });
    expect(await device()).toMatchObject({
      last_seen_at: NOW.toISOString(),
      state: "screen_off",
      state_at: example.time,
      agent_version: "0.1.0",
      queue_size: 2,
      unreadable_logs: '["security"]',
    });
    expect(await stored("SELECT alert_uid, rule, severity, count FROM alerts")).toEqual([
      { alert_uid: ALERT.uid, rule: "R1", severity: "critical", count: 5 },
    ]);
    expect(await stored("SELECT type, data_json FROM events ORDER BY type")).toEqual([
      { type: "account_created", data_json: "{}" },
      { type: "failed_login", data_json: '{"route":"local"}' },
    ]);
  });

  it("the same content in a new request, without duplicates", async () => {
    const body = report({ alerts: [ALERT], events: [EVENT] });
    expect((await send(await signed({ body }))).status).toBe(200);
    expect((await send(await signed({ body }))).status).toBe(200);
    expect(await stored("SELECT 1 FROM alerts")).toHaveLength(1);
    expect(await stored("SELECT 1 FROM events")).toHaveLength(1);
  });

  it.each([-5, 5])("a clock that is %i minutes off", async (offset) => {
    expect((await send(await signed({ time: minutes(offset) }))).status).toBe(200);
  });

  it("a late report, but keeps the newer state", async () => {
    await send(await signed({ time: minutes(0), body: report({ state: "sleeping" }) }));
    const late = await signed({ time: minutes(-1), body: report({ state: "awake", events: [EVENT] }) });
    expect((await send(late)).status).toBe(200);
    expect(await device()).toMatchObject({ state: "sleeping", state_at: minutes(0) });
    expect(await stored("SELECT 1 FROM events")).toHaveLength(1);
  });

  it("the largest number of alerts and events", async () => {
    const uid = (i: number) => i.toString(16).padStart(64, "0");
    const events = Array.from({ length: 50 }, (_, i) => ({ ...EVENT, uid: uid(i) }));
    const alerts = Array.from({ length: 50 }, (_, i) => ({ ...ALERT, uid: `R1:${uid(i)}` }));
    const body = report({ events, alerts });
    expect(body.length).toBeLessThan(MAX_BODY_BYTES);
    expect((await send(await signed({ body }))).status).toBe(200);
    expect(await stored("SELECT 1 FROM events")).toHaveLength(50);
  });
});

/** Every refusal must leave the database as it was. */
async function refused(request: Parts, status: number): Promise<string> {
  const read = () =>
    Promise.all(["devices", "events", "alerts", "nonces"].map((t) => stored(`SELECT * FROM ${t}`)));
  const before = await read();
  const response = await send(request);
  expect(response.status).toBe(status);
  expect(await read()).toEqual(before);
  return response.text();
}

describe("refuses without explaining", () => {
  it.each<[string, (parts: Parts) => void]>([
    ["changed content", (p) => (p.body = p.body.replace("awake", "sleeping"))],
    ["another device", (p) => (p.headers["X-Device"] = OTHER_DEVICE)],
    ["an unknown device", (p) => (p.headers["X-Device"] = example.device.replace(/1$/, "9"))],
    ["a changed time", (p) => (p.headers["X-Time"] = minutes(1))],
    ["a changed nonce", (p) => (p.headers["X-Nonce"] = example.nonce.replace("AAEC", "BBEC"))],
    ["an empty signature", (p) => (p.headers["X-Signature"] = "")],
    ["a signature of zeros", (p) => (p.headers["X-Signature"] = `${"A".repeat(86)}==`)],
    ["a signature that is not base64", (p) => (p.headers["X-Signature"] = "!".repeat(88))],
    ["no signature", (p) => delete p.headers["X-Signature"]],
    ["no device", (p) => delete p.headers["X-Device"]],
    ["no time", (p) => delete p.headers["X-Time"]],
    ["no nonce", (p) => delete p.headers["X-Nonce"]],
  ])("%s", async (_, change) => {
    const parts = await signed({});
    change(parts);
    expect(await refused(parts, 401)).toBe("");
  });

  it("a signature made for another method or path", async () => {
    expect(await refused(await signed({ method: "GET" }), 401)).toBe("");
    expect(await refused(await signed({ path: "/v1/other" }), 401)).toBe("");
  });

  it.each(["short", "A".repeat(23), "AAECAwQFBgcICQoLDA0O\tw"])("the nonce %j", async (nonce) => {
    expect(await refused(await signed({ nonce }), 401)).toBe("");
  });

  it("a request sent twice", async () => {
    const parts = await signed({});
    expect((await send(parts)).status).toBe(200);
    expect(await refused(parts, 401)).toBe("");
  });

  it("all but one of the same request sent many times at once", async () => {
    const parts = await signed({ body: report({ events: [EVENT] }) });
    const answers = await Promise.all(Array.from({ length: 5 }, () => send(parts)));
    expect(answers.map((answer) => answer.status).sort()).toEqual([200, 401, 401, 401, 401]);
  });
});

describe("a wrong clock", () => {
  it.each([-5.01, 5.01, 60 * 24])("of %d minutes is told the right time", async (offset) => {
    const answer = await refused(await signed({ time: minutes(offset) }), 409);
    expect(JSON.parse(answer)).toEqual({ server_time: NOW.toISOString() });
  });

  it("is not told the time without the right signature", async () => {
    const parts = await signed({ time: minutes(60) });
    parts.headers["X-Signature"] = example.signature;
    expect(await refused(parts, 401)).toBe("");
  });
});

describe("size", () => {
  it("refuses more than the limit before anything else", async () => {
    expect(await refused({ body: "x".repeat(MAX_BODY_BYTES + 1), headers: {} }, 413)).toBe("");
  });

  it("stops reading a body that declares no size", async () => {
    let sent = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        sent += 1;
        controller.enqueue(new Uint8Array(1024));
      },
    });
    const response = await createApp(() => NOW).request("/v1/report", { method: "POST", body }, env);
    expect(response.status).toBe(413);
    expect(sent).toBeLessThan(50);
  });
});

describe("refuses the content", () => {
  it.each<[string, string]>([
    ["that is not JSON", "{"],
    ["that is not an object", "[]"],
    ["with an unknown field", report({ user: "somebody" })],
    ["with an unknown state", report({ state: "off" })],
    ["with an unknown log", report({ unreadable_logs: ["C:\\Users\\somebody"] })],
    ["with a free text version", report({ agent_version: "somebody" })],
    ["with a negative queue", report({ queue_size: -1 })],
    ["with an event of an unknown type", report({ events: [{ ...EVENT, type: "somebody" }] })],
    ["with an unknown route", report({ events: [{ ...EVENT, route: "192.0.2.1" }] })],
    ["with an extra field in an event", report({ events: [{ ...EVENT, account: "somebody" }] })],
    ["with a free text identifier", report({ events: [{ ...EVENT, uid: "somebody" }] })],
    ["with a date that does not exist", report({ events: [{ ...EVENT, at: "2026-02-30T00:00:00.000Z" }] })],
    ["with a time outside UTC", report({ events: [{ ...EVENT, at: "2026-01-10T03:00:00.000+01:00" }] })],
    ["with an unknown rule", report({ alerts: [{ ...ALERT, rule: "R99" }] })],
    ["with an unknown level", report({ alerts: [{ ...ALERT, level: "urgent" }] })],
    ["with an alert that ends before it starts", report({ alerts: [{ ...ALERT, first_at: NOW.toISOString() }] })],
    ["with an identifier of another rule", report({ alerts: [{ ...ALERT, uid: `R2:${UID}` }] })],
    ["with too many events", report({ events: Array.from({ length: 51 }, () => EVENT) })],
  ])("%s", async (_, body) => {
    expect(await refused(await signed({ body }), 400)).toBe("");
  });
});

it("stores nothing when one part cannot be stored", async () => {
  await db.prepare("CREATE TRIGGER broken BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT, 'x'); END").run();
  try {
    const body = report({ alerts: [ALERT], events: [EVENT] });
    expect(await refused(await signed({ body }), 500)).toBe("");
  } finally {
    await db.prepare("DROP TRIGGER broken").run();
  }
});

it.each([
  ["GET", "/v1/report"],
  ["PUT", "/v1/report"],
  ["POST", "/v1/report/"],
  ["POST", "/"],
])("answers %s %s with an empty 404", async (method, path) => {
  const response = await createApp(() => NOW).request(path, { method }, env);
  expect(response.status).toBe(404);
  expect(await response.text()).toBe("");
});

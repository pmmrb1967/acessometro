import { env } from "cloudflare:workers";
import { beforeEach, expect, it } from "vitest";

import { registerDevice } from "../shared/register";
import { example, send, signed } from "./signing";

const db = env.DB;
const count = async () => (await db.prepare("SELECT 1 FROM devices").all()).results.length;

beforeEach(async () => {
  await db.batch(["alerts", "events", "nonces", "devices"].map((t) => db.prepare(`DELETE FROM ${t}`)));
});

it("accepts the reports of a PC only after it is registered", async () => {
  expect((await send(await signed({}))).status).toBe(401);
  await registerDevice(db, example.device, example.public_key, "Portátil 1");
  expect((await send(await signed({}))).status).toBe(200);
});

it("never replaces the key of a registered PC", async () => {
  await registerDevice(db, example.device, example.public_key, "PC");
  const other = `${"A".repeat(43)}=`;
  await expect(registerDevice(db, example.device, other, "PC")).rejects.toThrow("already");
  expect(await db.prepare("SELECT public_key FROM devices").first("public_key")).toBe(example.public_key);
});

it.each([
  ["", example.public_key, "PC"],
  ["somebody", example.public_key, "PC"],
  [example.device, "", "PC"],
  [example.device, "short", "PC"],
  [example.device, example.public_key, ""],
  [example.device, example.public_key, "<b>PC</b>"],
  [example.device, example.public_key, "x".repeat(41)],
])("refuses %j, %j, %j", async (device, key, name) => {
  await expect(registerDevice(db, device, key, name)).rejects.toThrow();
  expect(await count()).toBe(0);
});

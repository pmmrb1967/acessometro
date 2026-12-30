import { exports } from "cloudflare:workers";
import { expect, it } from "vitest";

it.each(["GET", "POST"])("answers %s with an empty 404", async (method) => {
  const response = await exports.default.fetch("https://ingest.test/v1/report", { method });
  expect(response.status).toBe(404);
  expect(await response.text()).toBe("");
});

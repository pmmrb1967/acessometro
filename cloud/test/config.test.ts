import { expect, it } from "vitest";

import ingest from "../ingest/wrangler.toml?raw";
import remote from "../scripts/remote.toml?raw";

const value = (text: string, name: string) => new RegExp(`^${name} = "([^"]+)"`, "m").exec(text)?.[1];

it("registers the PC in the same database that the Worker uses", () => {
  for (const name of ["account_id", "database_id", "database_name"]) {
    expect(value(remote, name)).toBeDefined();
    expect(value(remote, name)).toBe(value(ingest, name));
  }
});

it("keeps the logs and the extra addresses off", () => {
  expect(ingest).toMatch(/\[observability\]\nenabled = false/);
  expect(ingest).toMatch(/^preview_urls = false$/m);
});

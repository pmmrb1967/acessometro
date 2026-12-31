// Registers a PC, with the values that "set-cloud" shows on the PC. Without --remote, only
// in the local database:
//   npm run register-device -- [--remote] <device> <public key> "<name>"
import { getPlatformProxy } from "wrangler";

import { registerDevice } from "../shared/register.ts";

const values = process.argv.slice(2).filter((value) => value !== "--remote");
const remote = values.length < process.argv.length - 2;
const [device = "", publicKey = "", name = ""] = values;
const proxy = await getPlatformProxy(
  remote
    ? { configPath: "scripts/remote.toml", persist: false, remoteBindings: true }
    : {
        configPath: "ingest/wrangler.toml",
        persist: { path: "ingest/.wrangler/state/v3" },
        remoteBindings: false,
      },
);
try {
  await registerDevice(proxy.env.DB, device, publicKey, name);
  console.log(`Registered in the ${remote ? "REAL" : "local"} database: ${name}`);
} catch (error) {
  console.error(error instanceof Error ? error.message : "It was not registered.");
  process.exitCode = 1;
} finally {
  await proxy.dispose();
}

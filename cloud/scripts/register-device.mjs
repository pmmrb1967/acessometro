// Registers a PC in the LOCAL database, with the values that "set-cloud" shows on the PC:
//   npm run register-device -- <device> <public key> "<name>"
import { getPlatformProxy } from "wrangler";

import { registerDevice } from "../shared/register.ts";

const [device = "", publicKey = "", name = ""] = process.argv.slice(2);
const local = await getPlatformProxy({
  configPath: "ingest/wrangler.toml",
  persist: { path: "ingest/.wrangler/state/v3" },
  remoteBindings: false,
});
try {
  await registerDevice(local.env.DB, device, publicKey, name);
  console.log(`Registered in the local database: ${name}`);
} catch (error) {
  console.error(error instanceof Error ? error.message : "It was not registered.");
  process.exitCode = 1;
} finally {
  await local.dispose();
}

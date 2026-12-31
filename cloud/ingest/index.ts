import { deleteOldData } from "../shared/store";
import { createApp } from "./app";
import { checkSilences } from "./check";
import { readDomains } from "./domains";
import { readBlocks } from "./nextdns";

const app = createApp(() => new Date());

export default {
  fetch: app.fetch,
  scheduled: async (_, env) => {
    const now = new Date();
    // First, so that nothing outside can delay or stop it.
    await checkSilences(env.DB, now);
    await env.DB.batch(deleteOldData(env.DB, now));
    const { NEXTDNS_API_KEY: key, NEXTDNS_PROFILE: profile } = env;
    if (!key || !profile) return;
    await readBlocks(env.DB, { key, profile }, now);
    await readDomains(env.DB, { key, profile }, now);
  },
} satisfies ExportedHandler<Env>;

import { deleteOldData } from "../shared/store";
import { createApp } from "./app";
import { checkSilences } from "./check";
import { readDomains } from "./domains";
import { readBlocks } from "./nextdns";
import { summarizeNetwork } from "./summary";
import { sendMessages } from "./telegram";

const app = createApp(() => new Date());

/** Both or nothing. */
const pair = (a?: string, b?: string): [string, string] | null => (a && b ? [a, b] : null);

export default {
  fetch: app.fetch,
  scheduled: async (_, env) => {
    const now = new Date();
    const nextdns = pair(env.NEXTDNS_API_KEY, env.NEXTDNS_PROFILE);
    const telegram = pair(env.TELEGRAM_TOKEN, env.TELEGRAM_CHAT);
    // First, so that nothing outside can delay or stop it.
    await checkSilences(env.DB, now, telegram !== null);
    if (telegram) {
      if (nextdns) await summarizeNetwork(env.DB, now);
      await sendMessages(env.DB, { token: telegram[0], chat: telegram[1] }, now);
    }
    await env.DB.batch(deleteOldData(env.DB, now));
    if (!nextdns) return;
    const [key, profile] = nextdns;
    await readBlocks(env.DB, { key, profile }, now);
    await readDomains(env.DB, { key, profile }, now);
  },
} satisfies ExportedHandler<Env>;

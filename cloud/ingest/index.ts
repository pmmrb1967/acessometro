import { deleteOldData } from "../shared/store";
import { createApp } from "./app";
import { checkSilences } from "./check";
import { readDomains } from "./domains";
import { readBlocks } from "./nextdns";
import { summarizeNetwork } from "./summary";
import { sendMessages } from "./telegram";

const app = createApp(() => new Date());

/** The time between two runs, as in wrangler.toml. */
const RUN = 5 * 60_000;

/** Both or nothing. */
const pair = (a?: string, b?: string): [string, string] | null => (a && b ? [a, b] : null);

export default {
  fetch: app.fetch,
  scheduled: async ({ scheduledTime }, env) => {
    const now = new Date();
    const nextdns = pair(env.NEXTDNS_API_KEY, env.NEXTDNS_PROFILE);
    const telegram = pair(env.TELEGRAM_TOKEN, env.TELEGRAM_CHAT);
    // First, so that nothing outside can delay or stop it.
    await checkSilences(env.DB, now, telegram !== null);
    if (telegram) {
      if (nextdns) await summarizeNetwork(env.DB, now);
      await sendMessages(env.DB, { token: telegram[0], chat: telegram[1] }, now);
    }
    // The rest takes turns, because the free plan gives 10 ms of CPU to each run.
    const source = nextdns && { key: nextdns[0], profile: nextdns[1] };
    if (Math.floor(scheduledTime / RUN) % 2 === 0) {
      if (source) await readBlocks(env.DB, source, now);
    } else {
      await env.DB.batch(deleteOldData(env.DB, now));
      if (source) await readDomains(env.DB, source, now);
    }
  },
} satisfies ExportedHandler<Env>;

import { createApp } from "./app";
import { checkSilences } from "./check";

const app = createApp(() => new Date());

export default {
  fetch: app.fetch,
  scheduled: (_, env) => checkSilences(env.DB, new Date()),
} satisfies ExportedHandler<Env>;

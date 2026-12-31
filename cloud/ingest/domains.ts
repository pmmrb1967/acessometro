/** Once a day, which main domains each device contacted. For the domains that are new. */

import { parseClients, parseDomains } from "../shared/domains";
import {
  addClients,
  addDomains,
  pendingClient,
  readingOf,
  restartClient,
  saveClientPage,
  saveReading,
  saveReadingError,
  type PendingClient,
} from "../shared/store";
import { ask, ReadingError, type NextDns } from "./nextdns-api";

const SOURCE = "nextdns-domains";
const HOUR = 60 * 60_000;
/** After midnight UTC, so that the totals of the day before are complete. */
const START = HOUR;
/** In each run, of one device. The rest waits 5 minutes. */
const PAGES_PER_RUN = 2;
const PAGE = "500";
const DEVICES = "1000";

export async function readDomains(
  db: D1Database,
  nextdns: NextDns,
  now: Date,
  get: typeof fetch = fetch,
): Promise<void> {
  const today = `${now.toISOString().slice(0, 10)}T00:00:00.000Z`;
  const reading = await readingOf(db, SOURCE);
  if (!reading) {
    // The days from before the first use are not read.
    await saveReading(db, SOURCE, { position: today, next: null }, now.toISOString()).run();
    return;
  }
  const isDue = reading.position < today && now.getTime() - Date.parse(today) >= START;
  let client = await pendingClient(db);
  if (!isDue && !client) return;
  try {
    if (isDue) {
      const text = await ask(get, nextdns, "analytics/devices", {
        from: reading.position,
        to: today,
        limit: DEVICES,
      });
      const clients = parseClients(text);
      if (!clients) throw new ReadingError("unexpected answer");
      await db.batch([
        ...addClients(db, clients, reading.position, today),
        saveReading(db, SOURCE, { position: today, next: null }, now.toISOString()),
      ]);
      client = await pendingClient(db);
    }
    if (client) await readClient(db, nextdns, client, get);
    await saveReading(db, SOURCE, { position: isDue ? today : reading.position, next: null }, now.toISOString()).run();
  } catch (error) {
    if (!(error instanceof ReadingError)) throw error;
    await db.batch([
      ...(error.badRequest && client ? [restartClient(db, client.id)] : []),
      saveReadingError(db, SOURCE, error.message),
    ]);
  }
}

async function readClient(
  db: D1Database,
  nextdns: NextDns,
  client: PendingClient,
  get: typeof fetch,
): Promise<void> {
  let cursor = client.cursor;
  for (let page = 0; page < PAGES_PER_RUN; page++) {
    const text = await ask(get, nextdns, "analytics/domains", {
      // What was blocked never reached the domain.
      status: "default,allowed",
      root: "true",
      device: client.id,
      from: client.since,
      to: client.until,
      limit: PAGE,
      ...(cursor === null ? {} : { cursor }),
    });
    const answer = parseDomains(text);
    if (!answer) throw new ReadingError("unexpected answer");
    // The same page again would never end.
    const next: string | null = answer.cursor === cursor ? null : answer.cursor;
    await db.batch([addDomains(db, client, answer.domains), saveClientPage(db, client.id, next)]);
    if (next === null) return;
    cursor = next;
  }
}

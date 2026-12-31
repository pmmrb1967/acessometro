/** Reads from NextDNS what it blocked for security. It never changes anything there. */

import { groupBlocks, parsePage, type Entry, type Page } from "../shared/blocks";
import { addBlocks, readingOf, saveReading, saveReadingError } from "../shared/store";
import { ask, ReadingError, type NextDns } from "./nextdns-api";

const SOURCE = "nextdns";
/** Small, because the free plan gives 10 ms of CPU. What is left waits 5 minutes. */
const PAGE = 100;
const PAGES_PER_RUN = 3;
/** The newest entries may still be on their way to the log. */
const DELAY = 2 * 60_000;

/** The limits of a reading, and the page to ask for. */
interface Window {
  since: string;
  until: string;
  cursor: string | null;
}

export async function readBlocks(
  db: D1Database,
  nextdns: NextDns,
  now: Date,
  get: typeof fetch = fetch,
): Promise<void> {
  const end = new Date(now.getTime() - DELAY).toISOString();
  let reading = await readingOf(db, SOURCE);
  if (!reading) {
    // The history from before the first use is not read.
    await saveReading(db, SOURCE, { position: end, next: null }, now.toISOString()).run();
    return;
  }
  for (let page = 0; page < PAGES_PER_RUN; page++) {
    const window: Window = reading.next ?? { since: reading.position, until: end, cursor: null };
    if (window.until <= window.since) return;
    let answer: Page;
    try {
      answer = await getPage(get, nextdns, window);
    } catch (error) {
      if (!(error instanceof ReadingError)) throw error;
      // The next page may have expired: the next run reads again from the last entry.
      const restart = error.badRequest && window.cursor !== null;
      await db.batch([
        ...(restart ? [saveReading(db, SOURCE, { ...reading, next: null }, null)] : []),
        saveReadingError(db, SOURCE, error.message),
      ]);
      return;
    }
    // The limits are checked here too, so that nothing counts twice.
    const entries = answer.entries.filter(
      ({ timestamp }) => timestamp >= window.since && timestamp < window.until,
    );
    // The same page again would never end.
    const cursor: string | null = answer.cursor === window.cursor ? null : answer.cursor;
    reading =
      cursor === null
        ? { position: window.until, next: null }
        : { position: after(entries, reading.position), next: { ...window, cursor } };
    // All or nothing: a page read again would count its blocks twice.
    await db.batch([
      ...addBlocks(db, groupBlocks(entries)),
      saveReading(db, SOURCE, reading, now.toISOString()),
    ]);
    if (!reading.next) return;
  }
}

/** Where to go on if the next page is lost. */
function after(entries: readonly Entry[], position: string): string {
  const last = entries.at(-1);
  return last ? new Date(Date.parse(last.timestamp) + 1).toISOString() : position;
}

async function getPage(
  get: typeof fetch,
  nextdns: NextDns,
  { since, until, cursor }: Window,
): Promise<Page> {
  const text = await ask(get, nextdns, "logs", {
    status: "blocked",
    sort: "asc",
    limit: String(PAGE),
    from: since,
    to: until,
    ...(cursor === null ? {} : { cursor }),
  });
  const page = parsePage(text);
  if (!page) throw new ReadingError("unexpected answer");
  return page;
}

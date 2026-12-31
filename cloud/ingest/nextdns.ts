/** Reads from NextDNS what it blocked for security. It never changes anything there. */

import { groupBlocks, parsePage, type Entry, type Page } from "../shared/blocks";
import { addBlocks, readingOf, saveReading, saveReadingError } from "../shared/store";

const SOURCE = "nextdns";
const API = "https://api.nextdns.io";
/** Small, because the free plan gives 10 ms of CPU. What is left waits 5 minutes. */
const PAGE = 100;
const PAGES_PER_RUN = 3;
/** The newest entries may still be on their way to the log. */
const DELAY = 2 * 60_000;
const TIMEOUT = 10_000;
const MAX_CHARS = 1_000_000;

export interface NextDns {
  key: string;
  profile: string;
}

/** The limits of a reading, and the page to ask for. */
interface Window {
  since: string;
  until: string;
  cursor: string | null;
}

class ReadingError extends Error {
  constructor(
    message: string,
    readonly badRequest = false,
  ) {
    super(message);
  }
}

export async function readBlocks(
  db: D1Database,
  { key, profile }: NextDns,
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
      answer = await getPage(get, key, profile, window);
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
  key: string,
  profile: string,
  { since, until, cursor }: Window,
): Promise<Page> {
  if (!/^[A-Za-z0-9]{1,20}$/.test(profile)) throw new ReadingError("bad profile");
  const query = new URLSearchParams({
    status: "blocked",
    sort: "asc",
    limit: String(PAGE),
    from: since,
    to: until,
  });
  if (cursor !== null) query.set("cursor", cursor);
  let status: number;
  let text: string;
  try {
    const response = await get(`${API}/profiles/${profile}/logs?${query.toString()}`, {
      headers: { "X-Api-Key": key },
      // The key must never reach another host.
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT),
    });
    status = response.status;
    text = await response.text();
  } catch {
    // Without the reason, which could quote the address and with it the profile.
    throw new ReadingError("unreachable");
  }
  if (status !== 200) throw new ReadingError(`refused (${String(status)})`, status === 400);
  const page = text.length <= MAX_CHARS ? parsePage(text) : null;
  if (!page) throw new ReadingError("unexpected answer");
  return page;
}

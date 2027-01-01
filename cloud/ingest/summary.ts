/** Once a day, what NextDNS showed until the day before, if there is something to say. */

import { tellNetwork } from "../shared/messages";
import { blocksBetween, newDomainsBetween, readUntil, readingOf, saveReading } from "../shared/store";
import { localHour } from "../shared/strings";

/** Like the summary of the PC. */
const HOUR = 9;
const DAY = 24 * 60 * 60_000;
/** Until where each kind was told. What was read late goes in the next summary. */
const BLOCKS = "summary-blocks";
const DOMAINS = "summary-domains";

export async function summarizeNetwork(db: D1Database, now: Date): Promise<void> {
  const today = now.toISOString().slice(0, 10);
  const toldBlocks = await dayOf(db, BLOCKS);
  const toldDomains = await dayOf(db, DOMAINS);
  const time = now.toISOString();
  const save = (source: string, day: string) =>
    saveReading(db, source, { position: `${day}T00:00:00.000Z`, next: null }, time);
  if (!toldBlocks || !toldDomains) {
    // What was stored before the messages were on is not told.
    await db.batch([save(BLOCKS, today), save(DOMAINS, today)]);
    return;
  }
  const last = await db.prepare("SELECT max(ok_at) AS at FROM readings WHERE source = ?").bind(BLOCKS).first<string>("at");
  if (localHour(now) < HOUR || (last !== null && last.slice(0, 10) === today)) return;

  const read = await readUntil(db);
  // Never back: NextDNS may have been read from the start again.
  const blocksEnd = later(toldBlocks, earlier(read.blocks, today));
  const domainsEnd = later(toldDomains, earlier(read.domains, today));
  const blocked = await blocksBetween(db, toldBlocks, blocksEnd);
  const newDomains = await newDomainsBetween(db, toldDomains, domainsEnd);
  const unread = blocksEnd < today || domainsEnd < today;
  const summary = {
    firstDay: earlier(toldBlocks, toldDomains),
    lastDay: new Date(Date.parse(today) - DAY).toISOString().slice(0, 10),
    blockedDomains: blocked.domains,
    blockedTimes: blocked.times,
    newDomains,
    unread,
  };
  await db.batch([
    ...(blocked.times > 0 || newDomains > 0 || unread ? [tellNetwork(db, today, summary, time)] : []),
    save(BLOCKS, blocksEnd),
    save(DOMAINS, domainsEnd),
  ]);
}

async function dayOf(db: D1Database, source: string): Promise<string | null> {
  return (await readingOf(db, source))?.position.slice(0, 10) ?? null;
}

const earlier = (a: string, b: string) => (a < b ? a : b);
const later = (a: string, b: string) => (a > b ? a : b);

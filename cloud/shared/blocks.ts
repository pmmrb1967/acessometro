/**
 * Which blocks of NextDNS are about security. Pure functions. Domains and names of devices
 * are chosen by others: they are limited here and must be escaped on display.
 */

import { z } from "zod";

export interface Block {
  clientId: string;
  clientName: string;
  domain: string;
  day: string;
  reasons: string[];
  count: number;
  firstAt: string;
  lastAt: string;
}

export interface Page {
  entries: Entry[];
  /** Empty on the last page. */
  cursor: string | null;
}

export const UNREADABLE = "(unreadable)";
export const UNKNOWN = "unknown";

// Something strange in one entry must neither stop the reading nor hide the block.
const Entry = z.object({
  timestamp: z.iso.datetime({ offset: true }).transform((time) => new Date(time).toISOString()),
  domain: z
    .string()
    .regex(/^[!-~]{1,253}$/)
    .catch(UNREADABLE),
  status: z.string(),
  reasons: z
    .array(
      z.object({
        id: z
          .string()
          .regex(/^[A-Za-z0-9:._-]{1,80}$/)
          .catch(UNKNOWN),
      }),
    )
    .catch([]),
  device: z
    .object({
      id: z.string().max(64).catch(""),
      name: z
        .string()
        .transform((name) => name.slice(0, 64))
        .catch(""),
    })
    .catch({ id: "", name: "" }),
});
export type Entry = z.infer<typeof Entry>;

const Answer = z.object({
  data: z.array(Entry).max(1000),
  meta: z.object({ pagination: z.object({ cursor: z.string().min(1).max(2000).nullable() }) }),
});

/** Empty if it is not an answer with a page of the log. */
export function parsePage(text: string): Page | null {
  let content: unknown;
  try {
    content = JSON.parse(text);
  } catch {
    return null;
  }
  const answer = Answer.safeParse(content);
  if (!answer.success) return null;
  return { entries: answer.data.data, cursor: answer.data.meta.pagination.cursor };
}

/**
 * Ads, privacy and the list of the user. NextDNS does not document these names: the first two
 * and "disguised-trackers" were seen in real answers, the others follow the same form.
 */
const NOT_SECURITY = /^(blocklist:.*|denylist|disguised-trackers|rotating-ad-domains|native:.*)$/s;

/** Everything else counts, also reasons that did not exist when this was written. */
export function securityReasons(entry: Entry): string[] {
  if (entry.status !== "blocked") return [];
  if (entry.reasons.length === 0) return [UNKNOWN];
  const ids = entry.reasons.map((reason) => reason.id);
  return [...new Set(ids.filter((id) => !NOT_SECURITY.test(id)))].sort();
}

/** One for each device, domain and day. */
export function groupBlocks(entries: readonly Entry[]): Block[] {
  const blocks = new Map<string, Block>();
  for (const entry of entries) {
    const reasons = securityReasons(entry);
    if (reasons.length === 0) continue;
    const { timestamp: at, domain, device } = entry;
    const day = at.slice(0, 10);
    const key = JSON.stringify([device.id, domain, day]);
    const block = blocks.get(key);
    if (block) {
      block.reasons = [...new Set([...block.reasons, ...reasons])].sort();
      block.count += 1;
      if (at < block.firstAt) block.firstAt = at;
      if (at > block.lastAt) block.lastAt = at;
    } else {
      blocks.set(key, {
        clientId: device.id,
        clientName: device.name,
        domain,
        day,
        reasons,
        count: 1,
        firstAt: at,
        lastAt: at,
      });
    }
  }
  return [...blocks.values()];
}

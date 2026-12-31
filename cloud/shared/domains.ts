/** What NextDNS says about devices and domains. Pure functions; names are chosen by others. */

import { z } from "zod";

/** NextDNS puts the queries without a device in one called "__UNIDENTIFIED__". */
export interface Client {
  id: string;
  name: string;
}

const cursor = z.object({ pagination: z.object({ cursor: z.string().min(1).max(2000).nullable() }) });
const Devices = z.object({
  data: z
    .array(
      z.object({
        id: z.string().min(1).max(64),
        name: z
          .string()
          .transform((name) => name.slice(0, 64))
          .catch(""),
      }),
    )
    .max(1000),
});
const Domains = z.object({ data: z.array(z.object({ domain: z.unknown() })).max(1000), meta: cursor });
const DOMAIN = /^[!-~]{1,253}$/;

export function parseClients(text: string): Client[] | null {
  const answer = Devices.safeParse(json(text));
  return answer.success ? answer.data.data : null;
}

/** Without the names that cannot be shown. */
export function parseDomains(text: string): { domains: string[]; cursor: string | null } | null {
  const answer = Domains.safeParse(json(text));
  if (!answer.success) return null;
  const names = answer.data.data.map(({ domain }) => domain);
  return {
    domains: names
      .filter((name): name is string => typeof name === "string" && DOMAIN.test(name))
      .map((name) => name.toLowerCase()),
    cursor: answer.data.meta.pagination.cursor,
  };
}

function json(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** The only place that talks to NextDNS. It only reads. */

const API = "https://api.nextdns.io";
const TIMEOUT = 10_000;
const MAX_CHARS = 1_000_000;

export interface NextDns {
  key: string;
  profile: string;
}

/** The message goes to the database, so it never has what NextDNS answered. */
export class ReadingError extends Error {
  constructor(
    message: string,
    readonly badRequest = false,
  ) {
    super(message);
  }
}

export async function ask(
  get: typeof fetch,
  { key, profile }: NextDns,
  what: "logs" | "analytics/devices" | "analytics/domains",
  parameters: Record<string, string>,
): Promise<string> {
  if (!/^[A-Za-z0-9]{1,20}$/.test(profile)) throw new ReadingError("bad profile");
  const query = new URLSearchParams(parameters).toString();
  let status: number;
  let text: string;
  try {
    const response = await get(`${API}/profiles/${profile}/${what}?${query}`, {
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
  if (text.length > MAX_CHARS) throw new ReadingError("unexpected answer");
  return text;
}

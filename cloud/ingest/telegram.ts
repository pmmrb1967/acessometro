/** Sends the messages that wait. The token is part of the address, so no address may be shown. */

import { markFailed, markSent, waitingMessages } from "../shared/messages";
import { textOf } from "../shared/strings";

const API = "https://api.telegram.org";
const TIMEOUT = 10_000;
const PER_RUN = 5;

export interface Telegram {
  token: string;
  chat: string;
}

export async function sendMessages(
  db: D1Database,
  telegram: Telegram,
  now: Date,
  post: typeof fetch = fetch,
): Promise<void> {
  for (const message of await waitingMessages(db, PER_RUN)) {
    const error = await send(post, telegram, textOf(message, now));
    if (error !== null) {
      // The others wait too, so that they arrive in order.
      await markFailed(db, message.id, error).run();
      return;
    }
    // If this fails the message is sent again: better twice than never.
    await markSent(db, message.id, now.toISOString()).run();
  }
}

/** Why it failed, without the address or what Telegram answered. */
async function send(post: typeof fetch, { token, chat }: Telegram, text: string): Promise<string | null> {
  if (!/^[0-9]{5,20}:[A-Za-z0-9_-]{30,100}$/.test(token)) return "bad token";
  if (!/^-?[0-9]{1,20}$/.test(chat)) return "bad chat";
  try {
    const response = await post(`${API}/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // Without a parse mode, so nothing in the text is taken as formatting.
      body: JSON.stringify({ chat_id: Number(chat), text }),
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT),
    });
    await response.body?.cancel();
    return response.status === 200 ? null : `refused (${String(response.status)})`;
  } catch {
    return "unreachable";
  }
}

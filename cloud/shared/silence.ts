/** Should the silence of a device be told? Why: docs/decisions/0009-phase-2-design.md. */

import type { State } from "./store";

const MINUTE = 60_000;
/** The PC reports every 5 minutes and the check runs every 5: told in 10 to 15 minutes. */
const LIMIT_ON = 10 * MINUTE;
/** Also when silence is expected. */
const LIMIT_ALWAYS = 24 * 60 * MINUTE;

export interface LastContact {
  state: State;
  /** UTC, by the cloud's clock. */
  lastSeenAt: string;
}

export function silenceOf({ state, lastSeenAt }: LastContact, now: Date): "warning" | "info" | null {
  const silent = now.getTime() - Date.parse(lastSeenAt);
  const on = state === "awake" || state === "screen_off";
  if (on && silent >= LIMIT_ON) return "warning";
  return silent >= LIMIT_ALWAYS ? "info" : null;
}

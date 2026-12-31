import { silenceOf } from "../shared/silence";
import { addSilence, endSilences, lastContacts } from "../shared/store";

/**
 * Runs every 5 minutes. For now it only writes down the silences that it would tell: a week
 * of trial shows how many are false.
 */
export async function checkSilences(db: D1Database, now: Date): Promise<void> {
  const found = (await lastContacts(db)).flatMap((device) => {
    const severity = silenceOf(device, now);
    return severity
      ? [addSilence(db, device.id, device.lastSeenAt, severity, now.toISOString())]
      : [];
  });
  await db.batch([endSilences(db), ...found]);
}

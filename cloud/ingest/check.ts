import { tellEndedSilences, tellNewSilences } from "../shared/messages";
import { silenceOf } from "../shared/silence";
import { addSilence, endSilences, lastContacts } from "../shared/store";

/** Runs every 5 minutes. Without `tell` it only writes the silences down, for the trial. */
export async function checkSilences(db: D1Database, now: Date, tell = false): Promise<void> {
  const time = now.toISOString();
  const found = (await lastContacts(db)).flatMap((device) => {
    const severity = silenceOf(device, now);
    return severity ? [addSilence(db, device.id, device.lastSeenAt, severity, time)] : [];
  });
  await db.batch([
    endSilences(db),
    ...found,
    // In the same batch, so that no silence is written down without its message.
    ...(tell ? [tellEndedSilences(db, time), tellNewSilences(db, time)] : []),
  ]);
}

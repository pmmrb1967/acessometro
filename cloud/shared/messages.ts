/** The messages for Telegram, stored until they are sent. */

interface Kinds {
  silence: { severity: "warning" | "info"; device: string; since: string };
  contact: { device: string; since: string; until: string };
  network: {
    firstDay: string;
    lastDay: string;
    blockedDomains: number;
    blockedTimes: number;
    newDomains: number;
    /** Something from these days is still to be read. */
    unread: boolean;
  };
}

export type NetworkSummary = Kinds["network"];

export type Message = {
  [Kind in keyof Kinds]: { id: number; kind: Kind; createdAt: string; data: Kinds[Kind] };
}[keyof Kinds];

/** The silences noticed now. Run it in the batch that writes them. */
export function tellNewSilences(db: D1Database, now: string): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO messages (subject, kind, data_json, created_at)
       SELECT 'silence:' || s.id, 'silence',
         json_object('severity', s.severity, 'device', d.name, 'since', s.since), ?1
       FROM silences AS s JOIN devices AS d ON d.id = s.device_id
       WHERE s.found_at = ?1 AND s.ended_at IS NULL
       ON CONFLICT (subject) DO NOTHING`,
    )
    .bind(now);
}

/** Only for the silences that were told. */
export function tellEndedSilences(db: D1Database, now: string): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO messages (subject, kind, data_json, created_at)
       SELECT 'contact:' || s.id, 'contact',
         json_object('device', d.name, 'since', s.since, 'until', s.ended_at), ?1
       FROM silences AS s JOIN devices AS d ON d.id = s.device_id
       JOIN messages AS m ON m.subject = 'silence:' || s.id
       WHERE s.ended_at IS NOT NULL
       ON CONFLICT (subject) DO NOTHING`,
    )
    .bind(now);
}

export function tellNetwork(
  db: D1Database,
  day: string,
  summary: NetworkSummary,
  now: string,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO messages (subject, kind, data_json, created_at) VALUES (?, 'network', ?, ?)
       ON CONFLICT (subject) DO NOTHING`,
    )
    .bind(`network:${day}`, JSON.stringify(summary), now);
}

/** The oldest first. */
export async function waitingMessages(db: D1Database, limit: number): Promise<Message[]> {
  const { results } = await db
    .prepare(
      `SELECT id, kind, data_json AS data, created_at AS createdAt FROM messages
       WHERE sent_at IS NULL ORDER BY id LIMIT ?`,
    )
    .bind(limit)
    .all<Omit<Message, "data"> & { data: string }>();
  // Only this file writes the JSON.
  return results.map((row) => ({ ...row, data: JSON.parse(row.data) as unknown }) as Message);
}

export function markSent(db: D1Database, id: number, now: string): D1PreparedStatement {
  return db.prepare("UPDATE messages SET sent_at = ?, error = NULL WHERE id = ?").bind(now, id);
}

export function markFailed(db: D1Database, id: number, error: string): D1PreparedStatement {
  return db.prepare("UPDATE messages SET error = ? WHERE id = ?").bind(error, id);
}

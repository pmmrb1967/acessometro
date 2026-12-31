/** Data access. Every value goes in as a parameter, never inside the SQL text. */

import type { LastContact } from "./silence";

export type Severity = "info" | "warning" | "critical";

export interface DeviceEvent {
  eventUid: string;
  type: string;
  /** UTC, in the format of Date.toISOString(). */
  occurredAt: string;
  data: Record<string, string>;
}

export interface Alert {
  alertUid: string;
  rule: string;
  severity: Severity;
  count: number;
  firstAt: string;
  lastAt: string;
}

export type State = "awake" | "screen_off" | "sleeping" | "shutdown";

export interface DeviceState {
  state: State;
  /** When the device said it, by its own clock. */
  stateAt: string;
  agentVersion: string;
  queueSize: number;
  unreadableLogs: readonly string[];
}

export function publicKeyOf(db: D1Database, deviceId: string): Promise<string | null> {
  return db.prepare("SELECT public_key FROM devices WHERE id = ?").bind(deviceId).first("public_key");
}

export async function isNonceUsed(db: D1Database, deviceId: string, nonce: string): Promise<boolean> {
  const query = db.prepare("SELECT 1 FROM nonces WHERE device_id = ? AND nonce = ?");
  return (await query.bind(deviceId, nonce).first()) !== null;
}

/** Fails if the nonce was already used, and with it the whole `db.batch()`. */
export function useNonce(
  db: D1Database,
  deviceId: string,
  nonce: string,
  usedAt: string,
): D1PreparedStatement {
  return db
    .prepare("INSERT INTO nonces (device_id, nonce, used_at) VALUES (?, ?, ?)")
    .bind(deviceId, nonce, usedAt);
}

/** Any report proves contact, but one that arrives late does not replace a newer state. */
export function saveState(
  db: D1Database,
  deviceId: string,
  seenAt: string,
  state: DeviceState,
): D1PreparedStatement[] {
  return [
    db
      .prepare("UPDATE devices SET last_seen_at = max(coalesce(last_seen_at, ''), ?) WHERE id = ?")
      .bind(seenAt, deviceId),
    db
      .prepare(
        `UPDATE devices
         SET state = ?1, state_at = ?2, agent_version = ?3, queue_size = ?4, unreadable_logs = ?5
         WHERE id = ?6 AND (state_at IS NULL OR state_at <= ?2)`,
      )
      .bind(
        state.state,
        state.stateAt,
        state.agentVersion,
        state.queueSize,
        JSON.stringify(state.unreadableLogs),
        deviceId,
      ),
  ];
}

/** Statements to run together with others in one `db.batch()`. Repeated events are ignored. */
export function addEvents(
  db: D1Database,
  deviceId: string,
  events: readonly DeviceEvent[],
): D1PreparedStatement[] {
  const insert = db.prepare(
    `INSERT INTO events (event_uid, device_id, type, occurred_at, data_json)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT (event_uid) DO NOTHING`,
  );
  return events.map((event) =>
    insert.bind(event.eventUid, deviceId, event.type, event.occurredAt, JSON.stringify(event.data)),
  );
}

/**
 * Statements to run in one `db.batch()`. An alert sent again only updates its count and last
 * time, and never goes back: reports may arrive out of order. A device cannot change the
 * alerts of another.
 */
export function saveAlerts(
  db: D1Database,
  deviceId: string,
  alerts: readonly Alert[],
): D1PreparedStatement[] {
  const save = db.prepare(
    `INSERT INTO alerts (alert_uid, device_id, rule, severity, count, first_at, last_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT (alert_uid) DO UPDATE
     SET count = max(count, excluded.count), last_at = max(last_at, excluded.last_at)
     WHERE device_id = excluded.device_id`,
  );
  return alerts.map((alert) =>
    save.bind(
      alert.alertUid,
      deviceId,
      alert.rule,
      alert.severity,
      alert.count,
      alert.firstAt,
      alert.lastAt,
    ),
  );
}

/** Devices that never reported are not here: there is no contact to lose. */
export async function lastContacts(db: D1Database): Promise<(LastContact & { id: string })[]> {
  const query = db.prepare(
    `SELECT id, state, last_seen_at AS lastSeenAt FROM devices
     WHERE state IS NOT NULL AND last_seen_at IS NOT NULL`,
  );
  return (await query.all<LastContact & { id: string }>()).results;
}

/** One row for each silence, and none if the device reported in the meantime. */
export function addSilence(
  db: D1Database,
  deviceId: string,
  since: string,
  severity: Severity,
  foundAt: string,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO silences (device_id, severity, state, since, found_at)
       SELECT id, ?3, state, last_seen_at, ?4 FROM devices WHERE id = ?1 AND last_seen_at = ?2
       ON CONFLICT (device_id, since) DO NOTHING`,
    )
    .bind(deviceId, since, severity, foundAt);
}

/** The silences of devices that are talking again. */
export function endSilences(db: D1Database): D1PreparedStatement {
  return db.prepare(
    `UPDATE silences SET ended_at = devices.last_seen_at FROM devices
     WHERE devices.id = silences.device_id AND silences.ended_at IS NULL
       AND devices.last_seen_at > silences.since`,
  );
}

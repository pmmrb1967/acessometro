/** Data access. Every value goes in as a parameter, never inside the SQL text. */

import type { Block } from "./blocks";
import type { Client } from "./domains";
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

export interface Reading {
  /** Everything before this time was read. */
  position: string;
  /** Only in the middle of a reading with several pages: its limits and the next page. */
  next: { since: string; until: string; cursor: string } | null;
}

export async function readingOf(db: D1Database, source: string): Promise<Reading | null> {
  const row = await db
    .prepare("SELECT position, since, until, cursor FROM readings WHERE source = ?")
    .bind(source)
    .first<{ position: string; since: string | null; until: string | null; cursor: string | null }>();
  if (!row) return null;
  const { position, since, until, cursor } = row;
  const more = since !== null && until !== null && cursor !== null;
  return { position, next: more ? { since, until, cursor } : null };
}

/** `okAt` is empty if the reading did not work. */
export function saveReading(
  db: D1Database,
  source: string,
  { position, next }: Reading,
  okAt: string | null,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO readings (source, position, since, until, cursor, ok_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (source) DO UPDATE SET position = excluded.position, since = excluded.since,
         until = excluded.until, cursor = excluded.cursor,
         ok_at = coalesce(excluded.ok_at, ok_at), error = NULL`,
    )
    .bind(source, position, next?.since ?? null, next?.until ?? null, next?.cursor ?? null, okAt);
}

export function saveReadingError(db: D1Database, source: string, error: string): D1PreparedStatement {
  return db.prepare("UPDATE readings SET error = ? WHERE source = ?").bind(error, source);
}

/** Adds to what is stored: run it in one `db.batch()` with the position of the reading. */
export function addBlocks(db: D1Database, blocks: readonly Block[]): D1PreparedStatement[] {
  const add = db.prepare(
    `INSERT INTO network_blocks
       (client_id, client_name, domain, day, reasons, count, first_at, last_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT (client_id, domain, day) DO UPDATE
     SET client_name = excluded.client_name, count = count + excluded.count,
       first_at = min(first_at, excluded.first_at), last_at = max(last_at, excluded.last_at),
       reasons = (SELECT json_group_array(value) FROM (
         SELECT value FROM json_each(network_blocks.reasons)
         UNION SELECT value FROM json_each(excluded.reasons)))`,
  );
  return blocks.map((block) =>
    add.bind(
      block.clientId,
      block.clientName,
      block.domain,
      block.day,
      JSON.stringify(block.reasons),
      block.count,
      block.firstAt,
      block.lastAt,
    ),
  );
}

/** How long each kind of data is kept, and where. The names are fixed, never from outside. */
const RETENTION = [
  // A copied request is refused by its time after 10 minutes, so the nonce is no longer needed.
  { table: "nonces", key: "device_id, nonce", time: "used_at", minutes: 15 },
  { table: "events", key: "event_uid", time: "occurred_at", minutes: 30 * 24 * 60 },
  { table: "network_blocks", key: "client_id, domain, day", time: "last_at", minutes: 30 * 24 * 60 },
  { table: "domains_seen", key: "client_id, domain", time: "last_day", minutes: 90 * 24 * 60 },
  // A device that comes back later is learned again.
  { table: "network_clients", key: "client_id", time: "last_day", minutes: 90 * 24 * 60 },
  { table: "alerts", key: "id", time: "last_at", minutes: 90 * 24 * 60 },
  { table: "messages", key: "id", time: "created_at", minutes: 90 * 24 * 60 },
  // One that lasts has no end, so it stays.
  { table: "silences", key: "id", time: "ended_at", minutes: 90 * 24 * 60 },
] as const;

/** Deletes at most `limit` rows of each table, the oldest first. What is left waits. */
export function deleteOldData(db: D1Database, now: Date, limit = 500): D1PreparedStatement[] {
  return RETENTION.map(({ table, key, time, minutes }) =>
    db
      .prepare(
        `DELETE FROM ${table} WHERE (${key}) IN
           (SELECT ${key} FROM ${table} WHERE ${time} < ? ORDER BY ${time} LIMIT ?)`,
      )
      .bind(new Date(now.getTime() - minutes * 60_000).toISOString(), limit),
  );
}

/** For this time everything that a device contacts is known. */
export const LEARNING_DAYS = 14;

export interface PendingClient {
  id: string;
  since: string;
  until: string;
  cursor: string | null;
}

/** Notes that there is something to read of these devices. */
export function addClients(
  db: D1Database,
  clients: readonly Client[],
  since: string,
  until: string,
): D1PreparedStatement[] {
  // What was still pending is read again together with the new day: nothing counts twice.
  const add = db.prepare(
    `INSERT INTO network_clients (client_id, client_name, first_day, last_day, since, until)
     VALUES (?1, ?2, date(?3), date(?4, '-1 day'), ?3, ?4)
     ON CONFLICT (client_id) DO UPDATE
     SET client_name = excluded.client_name, last_day = excluded.last_day,
       since = coalesce(since, excluded.since), until = excluded.until, cursor = NULL`,
  );
  return clients.map(({ id, name }) => add.bind(id, name, since, until));
}

/** Any of them, so that one that always fails does not stop the others. */
export function pendingClient(db: D1Database): Promise<PendingClient | null> {
  return db
    .prepare(
      `SELECT client_id AS id, since, until, cursor FROM network_clients
       WHERE since IS NOT NULL ORDER BY random() LIMIT 1`,
    )
    .first<PendingClient>();
}

/** One statement for all, because D1 charges and limits each one. */
export function addDomains(
  db: D1Database,
  { id, until }: PendingClient,
  domains: readonly string[],
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO domains_seen (client_id, domain, first_day, last_day, is_new)
       SELECT c.client_id, d.value, date(?2, '-1 day'), date(?2, '-1 day'),
         date(?2, '-1 day') >= date(c.first_day, ?4)
       FROM network_clients AS c, json_each(?3) AS d WHERE c.client_id = ?1
       ON CONFLICT (client_id, domain) DO UPDATE SET last_day = max(last_day, excluded.last_day)`,
    )
    .bind(id, until, JSON.stringify([...new Set(domains)]), `+${String(LEARNING_DAYS)} days`);
}

/** The next page to read of a device. Without one, it is finished. */
export function saveClientPage(db: D1Database, id: string, cursor: string | null): D1PreparedStatement {
  return cursor === null
    ? db
        .prepare("UPDATE network_clients SET since = NULL, until = NULL, cursor = NULL WHERE client_id = ?")
        .bind(id)
    : db.prepare("UPDATE network_clients SET cursor = ? WHERE client_id = ?").bind(cursor, id);
}

/** Read this device again from the first page. */
export function restartClient(db: D1Database, id: string): D1PreparedStatement {
  return db.prepare("UPDATE network_clients SET cursor = NULL WHERE client_id = ?").bind(id);
}

/** The first day of each kind that is not completely read. Empty if it was never read. */
export async function readUntil(db: D1Database): Promise<{ blocks: string; domains: string }> {
  const row = await db
    .prepare(
      `SELECT
         (SELECT date(position) FROM readings WHERE source = 'nextdns') AS blocks,
         (SELECT min(date(position), coalesce((SELECT date(min(since)) FROM network_clients), date(position)))
          FROM readings WHERE source = 'nextdns-domains') AS domains`,
    )
    .first<{ blocks: string | null; domains: string | null }>();
  return { blocks: row?.blocks ?? "", domains: row?.domains ?? "" };
}

/** Of these days, without the last one. The same domain in two devices counts twice. */
export async function blocksBetween(
  db: D1Database,
  from: string,
  to: string,
): Promise<{ domains: number; times: number }> {
  const row = await db
    .prepare(
      `SELECT count(*) AS domains, coalesce(sum(times), 0) AS times FROM
         (SELECT sum(count) AS times FROM network_blocks WHERE day >= ? AND day < ?
          GROUP BY client_id, domain)`,
    )
    .bind(from, to)
    .first<{ domains: number; times: number }>();
  return row ?? { domains: 0, times: 0 };
}

export async function newDomainsBetween(db: D1Database, from: string, to: string): Promise<number> {
  const query = db.prepare(
    "SELECT count(*) AS n FROM domains_seen WHERE is_new = 1 AND first_day >= ? AND first_day < ?",
  );
  return (await query.bind(from, to).first<number>("n")) ?? 0;
}

/** Data access. Every value goes in as a parameter, never inside the SQL text. */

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

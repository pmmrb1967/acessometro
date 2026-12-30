import { Hono } from "hono";

import { addEvents, isNonceUsed, publicKeyOf, saveAlerts, saveState, useNonce } from "../shared/store";
import { parseReport } from "./report";
import { isClockRight, isSignatureRight, readBody, readHeaders } from "./request";

/** `now` is a parameter so that tests can choose the time. */
export function createApp(now: () => Date): Hono<{ Bindings: Env }> {
  const app = new Hono<{ Bindings: Env }>();
  app.notFound((c) => c.body(null, 404));
  // Without the reason, which could quote what was sent.
  app.onError((_, c) => c.body(null, 500));

  app.post("/v1/report", async (c) => {
    const db = c.env.DB;
    const body = await readBody(c.req.raw);
    if (!body) return c.body(null, 413);

    // Every refusal until the signature is right looks the same.
    const signed = readHeaders(c.req.raw.headers);
    if (!signed) return c.body(null, 401);
    const publicKey = await publicKeyOf(db, signed.device);
    if (!publicKey) return c.body(null, 401);
    if (!(await isSignatureRight(publicKey, c.req.method, c.req.path, signed, body))) {
      return c.body(null, 401);
    }

    const seenAt = now();
    if (!isClockRight(signed.time, seenAt)) return c.json({ server_time: seenAt.toISOString() }, 409);
    if (await isNonceUsed(db, signed.device, signed.nonce)) return c.body(null, 401);
    const report = parseReport(body);
    if (!report) return c.body(null, 400);

    try {
      // All or nothing. The nonce comes first: a repeated one undoes everything.
      await db.batch([
        useNonce(db, signed.device, signed.nonce, seenAt.toISOString()),
        ...saveState(db, signed.device, seenAt.toISOString(), {
          state: report.state,
          stateAt: signed.time,
          agentVersion: report.agent_version,
          queueSize: report.queue_size,
          unreadableLogs: report.unreadable_logs,
        }),
        ...saveAlerts(
          db,
          signed.device,
          report.alerts.map((alert) => ({
            alertUid: alert.uid,
            rule: alert.rule,
            severity: alert.level,
            count: alert.count,
            firstAt: alert.first_at,
            lastAt: alert.last_at,
          })),
        ),
        ...addEvents(
          db,
          signed.device,
          report.events.map((event) => ({
            eventUid: event.uid,
            type: event.type,
            occurredAt: event.at,
            data: event.route ? { route: event.route } : {},
          })),
        ),
      ]);
    } catch (error) {
      // The same request arrived twice at the same moment, and the other one was first.
      if (await isNonceUsed(db, signed.device, signed.nonce)) return c.body(null, 401);
      throw error;
    }
    return c.json({ accepted: { alerts: report.alerts.length, events: report.events.length } });
  });

  return app;
}

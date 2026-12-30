import { env } from "cloudflare:workers";

import { createApp } from "../ingest/app";
import example from "./signed-report.json";

export { example };
export const NOW = new Date(example.time);
export const OTHER_DEVICE = "00000000-0000-4000-8000-000000000002";

export interface Parts {
  body: string;
  headers: Record<string, string>;
}

const hex = (bytes: ArrayBuffer) =>
  Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
const fromHex = (text: string) => Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const base64 = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes)));

// The fixed start of an Ed25519 private key in PKCS #8, the only format that can be imported.
const key = await crypto.subtle.importKey(
  "pkcs8",
  fromHex(`302e020100300506032b657004220420${example.private_key_hex}`),
  "Ed25519",
  false,
  ["sign"],
);

export function report(changes: Record<string, unknown> = {}): string {
  return JSON.stringify({ ...(JSON.parse(example.body) as object), ...changes });
}

/** A request signed like the agent will do it, written here again on purpose. */
export async function signed(changes: {
  method?: string;
  path?: string;
  time?: string;
  nonce?: string;
  body?: string;
}): Promise<Parts> {
  const encode = new TextEncoder();
  const time = changes.time ?? example.time;
  const nonce = changes.nonce ?? crypto.randomUUID().replaceAll("-", "").slice(0, 22);
  const body = changes.body ?? example.body;
  const message = [
    "acessometro-report-v1",
    changes.method ?? "POST",
    changes.path ?? "/v1/report",
    example.device,
    time,
    nonce,
    hex(await crypto.subtle.digest("SHA-256", encode.encode(body))),
  ].join("\n");
  const signature = base64(await crypto.subtle.sign("Ed25519", key, encode.encode(message)));
  return {
    body,
    headers: { "X-Device": example.device, "X-Time": time, "X-Nonce": nonce, "X-Signature": signature },
  };
}

export async function send({ body, headers }: Parts): Promise<Response> {
  return createApp(() => NOW).request("/v1/report", { method: "POST", body, headers }, env);
}

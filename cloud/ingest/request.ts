/** Proves who sent a request. The format is in docs/decisions/0009-phase-2-design.md. */

export const MAX_BODY_BYTES = 32 * 1024;
const MAX_CLOCK_ERROR_MS = 5 * 60 * 1000;

const DEVICE = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const NONCE = /^[A-Za-z0-9_-]{22}$/;
const SIGNATURE = /^[A-Za-z0-9+/]{86}==$/;

export interface Signed {
  device: string;
  time: string;
  nonce: string;
  signature: string;
}

/** The body, or null if it is too large. Counts what arrives: the header may lie or be missing. */
export async function readBody(request: Request): Promise<Uint8Array<ArrayBuffer> | null> {
  const body = new Uint8Array(MAX_BODY_BYTES);
  let size = 0;
  if (request.body) {
    const reader = (request.body as ReadableStream<Uint8Array>).getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.byteLength > MAX_BODY_BYTES) {
        await reader.cancel();
        return null;
      }
      body.set(value, size);
      size += value.byteLength;
    }
  }
  return body.slice(0, size);
}

/** What the headers claim, or null if any is missing or malformed. Nothing is proven yet. */
export function readHeaders(headers: Headers): Signed | null {
  const device = headers.get("X-Device") ?? "";
  const time = headers.get("X-Time") ?? "";
  const nonce = headers.get("X-Nonce") ?? "";
  const signature = headers.get("X-Signature") ?? "";
  if (!DEVICE.test(device) || !isTime(time) || !NONCE.test(nonce) || !SIGNATURE.test(signature)) {
    return null;
  }
  return { device, time, nonce, signature };
}

/** Exactly the format of Date.toISOString(), and a date that exists. */
export function isTime(text: string): boolean {
  const date = new Date(text);
  return !Number.isNaN(date.getTime()) && date.toISOString() === text;
}

export async function isSignatureRight(
  publicKey: string,
  method: string,
  path: string,
  signed: Signed,
  body: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", body));
  // No part can contain a line break, so two different requests never give the same text.
  const message = [
    "acessometro-report-v1",
    method,
    path,
    signed.device,
    signed.time,
    signed.nonce,
    Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join(""),
  ].join("\n");
  const key = await crypto.subtle.importKey("raw", fromBase64(publicKey), "Ed25519", false, ["verify"]);
  return crypto.subtle.verify(
    "Ed25519",
    key,
    fromBase64(signed.signature),
    new TextEncoder().encode(message),
  );
}

export function isClockRight(time: string, now: Date): boolean {
  return Math.abs(new Date(time).getTime() - now.getTime()) <= MAX_CLOCK_ERROR_MS;
}

function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
}

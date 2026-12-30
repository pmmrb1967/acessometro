/** Registers a device. Only run by hand, by whoever controls the database. */

const DEVICE = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const PUBLIC_KEY = /^[A-Za-z0-9+/]{43}=$/;
const NAME = /^[\p{L}\p{N}][\p{L}\p{N} _-]{0,39}$/u;

export async function registerDevice(
  db: D1Database,
  id: string,
  publicKey: string,
  name: string,
): Promise<void> {
  if (!DEVICE.test(id)) throw new Error("The device is not a valid identifier.");
  if (!PUBLIC_KEY.test(publicKey)) throw new Error("The public key is not valid.");
  if (!NAME.test(name)) {
    throw new Error("The name can have up to 40 letters, digits, spaces, - and _.");
  }
  const added = await db
    .prepare(
      `INSERT INTO devices (id, name, kind, public_key) VALUES (?, ?, 'pc', ?)
       ON CONFLICT (id) DO NOTHING`,
    )
    .bind(id, name, publicKey)
    .run();
  // Never replaced: that would let a new key take the place of a PC without anybody noticing.
  if (added.meta.changes !== 1) throw new Error("This device is already registered.");
}

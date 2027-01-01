/** Set by hand with "wrangler secret put" or in the dashboard. Without them, each part is off. */
interface Secrets {
  NEXTDNS_API_KEY?: string;
  NEXTDNS_PROFILE?: string;
  TELEGRAM_TOKEN?: string;
  TELEGRAM_CHAT?: string;
}

// eslint-disable-next-line @typescript-eslint/no-empty-object-type
interface Env extends Secrets {}

declare namespace Cloudflare {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface Env extends Secrets {}
}

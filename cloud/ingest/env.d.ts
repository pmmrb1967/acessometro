/** Set by hand with "wrangler secret put" or in the dashboard. Without them NextDNS is off. */
interface NextDnsSecrets {
  NEXTDNS_API_KEY?: string;
  NEXTDNS_PROFILE?: string;
}

// eslint-disable-next-line @typescript-eslint/no-empty-object-type
interface Env extends NextDnsSecrets {}

declare namespace Cloudflare {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface Env extends NextDnsSecrets {}
}

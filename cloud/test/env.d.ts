declare namespace Cloudflare {
  interface Env {
    /** Only in tests, from vitest.config.ts. */
    TEST_MIGRATIONS: import("cloudflare:test").D1Migration[];
  }
}

// Shared back-off for the tools that read a few hundred GitLab pages in a row (GitLab #2004, #2249).
// GitLab's free plan allows 100 requests per minute per user (MEASURED 2026-11-20: `Ratelimit-Name:
// burst_traffic_per_user_free_plan`, `Ratelimit-Limit: 100`), so a long read meets HTTP 429 unless it
// waits. Four attempts in a row ended at issue 1830, 1856, 1706 and 1814 on 2026-11-20. The waits (1, 2, 4 ... 64 s) add up to more than one window. When the limit does not clear,
// the helper throws an error that names what was not fetched, so a caller that prints nothing on
// failure never prints a partial figure as if it were complete.

export const RATE_LIMIT_WAITS_SECONDS: readonly number[] = [1, 2, 4, 8, 16, 32, 64];
/** A Retry-After beyond this is not waited for: the run fails loudly instead of sitting for minutes. */
export const MAX_RETRY_AFTER_SECONDS = 120;

/** The delay GitLab asked for, when the failure text carries a `Retry-After: <seconds>` header line. */
export function retryAfterSeconds(failure: unknown): number | undefined {
  const m = /retry-after:\s*(\d+)/i.exec(String(failure));
  return m ? Number(m[1]) : undefined;
}

export interface RateLimitHooks {
  /** Blocks for this many seconds. */
  sleep(seconds: number): void;
  /** Called before each wait. */
  onRetry(seconds: number): void;
}

/**
 * Runs `read`, retrying while it fails with HTTP 429, at most once per entry of RATE_LIMIT_WAITS_SECONDS; each wait is the
 * longer of that entry and the Retry-After GitLab sent. Any other failure is rethrown unchanged.
 * `what` names the request, for the error that ends a run whose limit never cleared.
 */
export function retryOnRateLimit<T>(read: () => T, what: string, hooks: RateLimitHooks): T {
  let waited = 0;
  for (let attempt = 0; ; attempt++) {
    try {
      return read();
    } catch (e) {
      if (!/HTTP 429/.test(String(e))) throw e;
      const backoff = RATE_LIMIT_WAITS_SECONDS[attempt];
      const asked = retryAfterSeconds(e);
      if (backoff === undefined) throw new Error(`GitLab still answered HTTP 429 after ${attempt} retries (${waited} s of waiting); ${what} and everything after it was not fetched`);
      if (asked !== undefined && asked > MAX_RETRY_AFTER_SECONDS) throw new Error(`GitLab answered HTTP 429 with Retry-After ${asked} s, more than the ${MAX_RETRY_AFTER_SECONDS} s this run waits; ${what} and everything after it was not fetched`);
      const seconds = Math.max(backoff, asked ?? 0);
      hooks.onRetry(seconds);
      hooks.sleep(seconds);
      waited += seconds;
    }
  }
}

/** A blocking sleep for the CLIs, which read GitLab synchronously. */
export const blockingSleep = (seconds: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, seconds * 1000); };

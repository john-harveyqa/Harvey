import { describe, expect, it } from "vitest";
import { MAX_RETRY_AFTER_SECONDS, RATE_LIMIT_WAITS_SECONDS, retryAfterSeconds, retryOnRateLimit } from "./rate-limit-retry.js";

const limited = (extra = ""): Error => new Error(`Command failed: glab api projects/:id/issues/2169/notes\nglab: HTTP 429${extra}`);

function harness(): { slept: number[]; hooks: { sleep(s: number): void; onRetry(s: number): void }; logged: number[] } {
  const slept: number[] = [], logged: number[] = [];
  return { slept, logged, hooks: { sleep: (s) => { slept.push(s); }, onRetry: (s) => { logged.push(s); } } };
}

describe("retryOnRateLimit (GitLab #2249)", () => {
  it("retries a 429 with doubling waits and returns the later answer", () => {
    const h = harness();
    let n = 0;
    const r = retryOnRateLimit(() => { if (++n <= 3) throw limited(); return "ok"; }, "req", h.hooks);
    expect({ r, n, slept: h.slept, logged: h.logged }).toEqual({ r: "ok", n: 4, slept: [1, 2, 4], logged: [1, 2, 4] });
  });

  it("honours a longer Retry-After and never waits less than the back-off", () => {
    const h = harness();
    let n = 0;
    retryOnRateLimit(() => { if (++n === 1) throw limited(" Retry-After: 30"); if (n === 2) throw limited(" Retry-After: 0"); return 1; }, "req", h.hooks);
    expect(h.slept).toEqual([30, 2]);
  });

  it("fails loud, naming the request, once the waits are spent, after exactly one try per wait plus the first", () => {
    const h = harness();
    let n = 0;
    expect(() => retryOnRateLimit(() => { n++; throw limited(); }, "projects/:id/issues/9/notes", h.hooks)).toThrow(/still answered HTTP 429 after 7 retries \(127 s of waiting\); projects\/:id\/issues\/9\/notes and everything after it was not fetched/);
    expect(n).toBe(RATE_LIMIT_WAITS_SECONDS.length + 1);
    expect(h.slept).toEqual([...RATE_LIMIT_WAITS_SECONDS]);
  });

  it("refuses to sit through a Retry-After longer than the budget", () => {
    const h = harness();
    expect(() => retryOnRateLimit(() => { throw limited(` Retry-After: ${MAX_RETRY_AFTER_SECONDS + 1}`); }, "req", h.hooks)).toThrow(/Retry-After 121 s.*req and everything after it was not fetched/);
    expect(h.slept).toEqual([]);
  });

  it("rethrows any other failure at once, without waiting", () => {
    const h = harness();
    let n = 0;
    expect(() => retryOnRateLimit(() => { n++; throw new Error("glab: HTTP 404"); }, "req", h.hooks)).toThrow("HTTP 404");
    expect({ n, slept: h.slept }).toEqual({ n: 1, slept: [] });
  });

  it("reads Retry-After from the failure text", () => {
    expect(retryAfterSeconds(limited(" retry-after: 7"))).toBe(7);
    expect(retryAfterSeconds(limited())).toBeUndefined();
  });
});

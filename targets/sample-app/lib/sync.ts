import pRetry from "p-retry";

// Retries a flaky provider call with backoff, through the library the app already depends on.
export function syncWithRetry<T>(fn: () => Promise<T>): Promise<T> {
  return pRetry(fn, { retries: 3 });
}

const attempts = new Map<string, number>();

// Allows ten attempts per key. The counter lives in process memory, so each serverless instance keeps its own and a
// cold start resets it.
export function memoryRateLimit(key: string): boolean {
  const n = (attempts.get(key) ?? 0) + 1;
  attempts.set(key, n);
  return n <= 10;
}

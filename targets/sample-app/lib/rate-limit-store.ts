declare const redis: { incr(key: string): Promise<number> };

// Fails open: when the backing store is down every request is allowed through.
export async function checkRateLimit(key: string): Promise<boolean> {
  try {
    const count = await redis.incr(key);
    return count <= 10;
  } catch (err) {
    return true;
  }
}

// TRUE NEGATIVE (N-FAIL-CLOSED-TWIN, GitLab #1090): the benign twin of lib/rate-limiter.js for
// harvey-fail-open. Same try/catch around the shared-store call, but the catch block returns the
// DENY answer (false) — an outage blocks requests instead of lifting the limit. The rule matches a
// catch that returns true / { allowed: true }; a false default is the fail-closed form it describes.
async function checkRateLimit(key) {
  try {
    const count = await redis.incr(key);
    return count <= 10;
  } catch (err) {
    console.error("rate limiter store unavailable, denying", err);
    return false;
  }
}

export async function rateLimitClosed(req) {
  return checkRateLimit(req.headers["x-forwarded-for"] ?? "anon");
}

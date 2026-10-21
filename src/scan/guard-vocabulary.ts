// The guard and role-check NAME vocabulary harvey-route-noauth and harvey-authed-no-role-check
// re-derive over a matched function span (#1093, src/scan/semgrep.ts). Moved here unchanged so the
// M4 diverged-clone pass (#1400, src/diverged-clones.ts) can ask the same question — "is this call
// an authentication/authorization check?" — without importing the Semgrep runner. Both expressions
// test call text: a name followed by `(`.
export const ROUTE_NOAUTH_GUARD_RE =
  /\b((assert|require|ensure|authenticate|authorize|guard)[a-z0-9_]*|(?=[a-z0-9_]*(check|verify|with))[a-z0-9_]*(admin|permission|auth|session|tenant|role|access|user|login|signature|jwt|webhook|hmac|token)[a-z0-9_]*|constantTimeEqual|timingSafeEqual|getUser|getSession|getServerSession|getCurrentUser|getAuthUser|getAuthenticatedUser|auth)\s*\(/i;
export const AUTHED_NO_ROLE_CHECK_GUARD_RE =
  /(is_?admin|hasrole|requirerole|checkrole|assertrole|assertadmin|requireadmin|ensureadmin|\bauthorize|\.role\b|permission|forbidden|\b403\b)/i;

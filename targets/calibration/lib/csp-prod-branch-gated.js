// GitLab #1890. Not next.config.js/middleware.ts/vercel.json for the reason lib/security-headers.js gives:
// a CSP string in those files would clear the planted P-NO-CSP fixture.

// PLANTED BUG (P-CSP-UNSAFE-INLINE-PROD-BRANCH): the same NODE_ENV ternary as lib/csp-dev-gated.js, but
// 'unsafe-inline' is in the PRODUCTION branch, so every production response weakens script-src. The
// development-branch exclusion of harvey-csp-unsafe-inline must not clear it.
const isProduction = process.env.NODE_ENV === "production";

export const cspHeaderProdBranch = {
  key: "Content-Security-Policy",
  value: `default-src 'self'; script-src 'self'${isProduction ? " 'unsafe-inline'" : ""}; object-src 'none'`,
};

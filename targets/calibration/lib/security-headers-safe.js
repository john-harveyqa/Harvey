// TRUE NEGATIVE (N-CSP-STRICT-TWIN, GitLab #1090): the benign twin of lib/security-headers.js for
// harvey-csp-unsafe-inline. A CSP header object whose script-src carries a nonce source and no
// 'unsafe-inline'/'unsafe-eval' — the nonce form the rule's message recommends. The rule's
// metavariable-regex requires an unsafe-* keyword inside script-src. Same class as
// N-CSP-PRESENT, which lives in the positive's own file and so cannot be its name-derived twin.
export const cspHeaderNonce = {
  key: "Content-Security-Policy",
  value: "default-src 'self'; script-src 'self' 'nonce-r4nd0m'; object-src 'none'; base-uri 'self'",
};

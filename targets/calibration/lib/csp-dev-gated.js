// GitLab #1890. Not next.config.js/middleware.ts/vercel.json for the reason lib/security-headers.js gives:
// a CSP string in those files would clear the planted P-NO-CSP fixture.

// TRUE NEGATIVE (N-CSP-UNSAFE-EVAL-DEV-TERNARY): the Next.js CSP guide's own development gate. The
// directive sits only in the development branch of a NODE_ENV ternary inside the template literal, so a
// production build never emits it. harvey-csp-unsafe-inline reads the condition through the constant.
const isDev = process.env.NODE_ENV === "development";

export const cspHeaderDevGated = {
  key: "Content-Security-Policy",
  value: `default-src 'self'; script-src 'self'${isDev ? " 'unsafe-eval'" : ""}; object-src 'none'`,
};

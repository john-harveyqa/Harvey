// M4's clone severity ladder and the security-path test it elevates on, shared by jscpd's clone rows
// (src/quality-scan.ts) and the diverged pass's data-only duplicate rows (src/diverged-clones.ts,
// GitLab #1804). This module imports nothing: src/scan/external-corpus.ts and the producer registry
// reach it through src/diverged-clones.ts, and the environment census interprets that import graph.

type CloneSeverity = "Info" | "Low" | "Medium";

export function severityForClone(lines: number): CloneSeverity {
  if (lines >= 50) return "Medium";
  if (lines >= 15) return "Low";
  return "Info";
}

// #361: a clone in an auth/guard/security path is the highest-value instance of M4's
// bug-multiplier framing — it's the code most likely to become an M1 finding when one copy gets
// patched and its siblings don't. One tier up, capped at Medium: still a maintainability finding
// (the copies are identical today), not a confirmed security defect.
export function elevateForSecurityPath(severity: CloneSeverity): CloneSeverity {
  if (severity === "Info") return "Low";
  if (severity === "Low") return "Medium";
  return severity;
}

// #226: dead code sitting in auth/guard/middleware/security paths is a different signal than
// routine slop — jharvieux/atc's cross-tenant Critical was preceded by exactly this (a guard
// helper written and never wired in, while the app leaned on broken RLS instead). Tokenizes on
// path separators, punctuation, and camelCase boundaries so it catches `AuthGuard.tsx` /
// `useAuthMiddleware.ts` as well as `lib/security/guards.ts`, without the false hits a loose
// substring match would produce (e.g. "author"/"authors" containing "auth").
const SECURITY_PATH_KEYWORDS = new Set(["auth", "guard", "guards", "middleware", "security"]);

export function touchesSecurityPath(path: string): boolean {
  const tokens = path.split(/[^a-zA-Z0-9]+|(?<=[a-z0-9])(?=[A-Z])/).map((t) => t.toLowerCase());
  return tokens.some((t) => SECURITY_PATH_KEYWORDS.has(t));
}

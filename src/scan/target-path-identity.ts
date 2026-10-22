// The one target-relative path-identity contract (GitLab #1373). Source admission
// (MechanicalScanContext), phase evidence (mechanical-phase-cache's examined-unit validation) and
// the client exports all read paths through it, so a filename one seam accepts is never refused,
// rewritten or collapsed by another.
//
// Identities are POSIX paths relative to the target root: "/" is the only separator and every other
// byte is a literal filename character. A backslash is therefore part of a name (`src/a\b.ts` is one
// file in `src/`, distinct from `src/a/b.ts`). The contract refuses identities that are not a safe
// relative path: empty paths, absolute or drive-letter paths, traversal/self/empty segments, and
// control characters, which a client artifact would have to escape to print. Admission declines those paths
// and discloses them (path-identity-coverage.ts) instead of letting validation refuse the scan.

/** Why `path` is not a canonical target-relative identity, or undefined when it is one. */
export function targetPathIdentityProblem(path: string): string | undefined {
  if (path.length === 0) return "is empty";
  if ([...path].some((character) => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127)) return "contains a control character";
  if (path.startsWith("/")) return "is absolute";
  if (/^[A-Za-z]:/.test(path)) return "starts with a drive-letter prefix";
  for (const segment of path.split("/")) {
    if (segment.length === 0) return "has an empty segment";
    if (segment === "." || segment === "..") return "has a self or traversal segment";
  }
  return undefined;
}

/**
 * A printable, separator-preserving spelling of a path the contract refuses, for evidence rows that
 * must name it. Each segment is percent-encoded, so control characters and `%` stay unambiguous.
 */
export function encodedTargetPath(path: string): string {
  return path.split("/").map(encodeURIComponent).join("/");
}

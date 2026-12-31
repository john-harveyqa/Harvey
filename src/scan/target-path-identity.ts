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

// GitLab#4095: what a findings document's maskedNames entry may say. `name` is one entry name of a tree, and `shown` is a
// form masking can make of it: at least one placeholder, and every other piece taken from `name` in the same order, each
// placeholder standing for at least one character. So an entry can hide part of a name and can never word anything else.
export const MASK_PLACEHOLDER = "[REDACTED]";
const ENTRY_NAME_LIMIT = 255;

export function isMaskedForm(name: unknown, shown: unknown): boolean {
  if (typeof name !== "string" || typeof shown !== "string" || !name || name.length > ENTRY_NAME_LIMIT || /[/\0]/.test(name)) return false;
  if (shown.length > name.length * MASK_PLACEHOLDER.length || shown.includes(name)) return false;
  const pieces = shown.split(MASK_PLACEHOLDER);
  const first = pieces[0]!;
  const last = pieces.at(-1)!;
  if (pieces.length < 2 || !name.startsWith(first) || !name.endsWith(last)) return false;
  let end = first.length;
  for (const piece of pieces.slice(1, -1)) {
    const at = name.indexOf(piece, end + 1);
    if (at < 0) return false;
    end = at + piece.length;
  }
  return name.length - last.length > end;
}

import { realpathSync } from "node:fs";
import { runClientGit } from "../client-git.js";
import { statSafe } from "../fs-walk.js";
import { redactSecrets } from "../secret-redact.js";

// A probe that asks git "is this a repository?" expects exactly one failure: git's own
// "fatal: not a git repository" (exit 128), or no git binary at all. Anything else (dubious
// ownership, a corrupt .git, a permissions error) is git REFUSING to answer, and reading that as
// "not a repository" silently changes what is scanned (GitLab #1663).
export function gitProbeRefusal(error: unknown): string | undefined {
  const failure = error as { status?: number | null; code?: string; stderr?: string | Buffer; message?: string };
  if (failure.code === "ENOENT") return undefined;
  const stderr = String(failure.stderr ?? "").trim();
  if (failure.status === 128 && stderr.startsWith("fatal: not a git repository")) return undefined;
  return stderr || failure.message || "git failed without a diagnostic";
}

// The first line of git's refusal, safe to quote in a client-facing reason: the target path is
// named "(repo-wide)" (a real path would differ per machine and run) and credentials are redacted.
// Git quotes the path it resolved, which is the realpath (`/private/var/...` on macOS), not the
// string the caller passed, so every single-quoted absolute path is rewritten, not only `dir`.
// 408-S1-3: git also prints paths outside the target unquoted (a linked worktree's shared config: "bad config line 8 in
// file /abs/main/.git/config"), so every remaining absolute path is rewritten too: a run that starts with `/` or a drive
// letter where no word, URL or relative path continues into it, never ending on punctuation. GitLab #2444: git prints a
// path raw, and a folder name can hold a space, a quote or a colon and space (413-R1-3, 413-S1-2), so three rules, in
// order, leave no part of one:
//   - after git's own `in file ` (a config error, at the end of its line) the path runs to the end of the line;
//   - a path that opens with a quote ends at the last same quote on the line that is followed by a colon, a space,
//     punctuation or the end of the line, not at the first quote inside a folder name;
//   - any other absolute path runs through spaces and quotes to the last colon and space that git's own reason follows
//     ("<path>: Permission denied"), else to the end of the line: git prints no reason after a path that ends its line,
//     and a folder name can hold ": " (GitLab #2461).
// Words after a path on its line can be lost with it. `/dev/null`, which a launcher message names, is not a local path.
// `[^\n]`, not `.`: a JavaScript `.` also stops at CR, U+2028 and U+2029, which a folder name can hold (413-S2-2).
const ABSOLUTE = String.raw`(?!\/dev\/null(?![\w/-]|\.\w))(?:\/|[A-Za-z]:[\\/])`;
const IN_FILE = new RegExp(String.raw`\bin file ${ABSOLUTE}[^\n]*$`);
const QUOTED_PATH = new RegExp(String.raw`(['"])${ABSOLUTE}[^\n]*\1(?=[:\s,;.)]|$)`, "g");
// The same, ending at the last same quote whatever follows it: a client's configuration value, echoed by git, can put
// text right after a quoted path, where QUOTED_PATH finds no closing quote.
const QUOTED_PATH_TO_LAST_QUOTE = new RegExp(String.raw`(['"])${ABSOLUTE}[^\n]*\1`, "g");
const LOCAL_PATH_START = new RegExp(String.raw`(?<![\w.~:/\\)-])${ABSOLUTE}`, "g");
const TO_END_OF_LINE = new RegExp(String.raw`${ABSOLUTE}[^\n]*[^\s'".,:;)]`, "y");
const COLON_SPACE = /:\s/g;
// What git prints after an unquoted path and a colon (strerror's wording; GitLab #2461). Any other tail is read as more of
// the path: a folder name can hold ": ", and git prints no reason after a path that ends its line ("invalid gitfile
// format: /Users/x/Client: Work/repo/.git"). A tail that holds a redaction mark is kept, for the credential rows.
const GIT_REASON = new RegExp(String.raw`(?:${[
  "Permission denied", "File exists", "No such file or directory", "Not a directory", "Is a directory", "Operation not permitted",
  "Read-only file system", "Directory not empty", "Too many levels of symbolic links", "File name too long", "Input/output error",
  "No space left on device", "Device or resource busy", "Resource temporarily unavailable", "Bad file descriptor", "Invalid argument",
  "Too many open files", "Stale file handle", "Disk quota exceeded", "Text file busy", "Operation timed out",
].join("|")})\.?$`, "iy");

export function gitRefusalSummary(text: string, dir: string): string {
  const first = text.split("\n").map((line) => line.trim()).find(Boolean) ?? "no diagnostic";
  const known = [...new Set([dir, statSafe(dir) ? realpathSync(dir) : dir])].sort((a, b) => b.length - a.length);
  const named = known.reduce((line, path) => line.replaceAll(path, "(repo-wide)"), first);
  // No single order of redaction and path rewrite hides everything. Rewriting first can take a credential's key into the
  // path and leave its value outside, unmarked (413-S2-1). Redacting first can take a path's first chunk as a credential's
  // value, after which the rest of the path is no longer seen as one (413-R3-1). And a quoted path can end at its closing
  // quote or at the last quote on the line. Every combination is run: when they all agree, that is the line; when they
  // differ, a credential, a quote or a local path overlap, and the line is withheld, keeping git's own severity word.
  const readings = new Set([false, true].flatMap((toLastQuote) => [
    redactSecrets(rewriteLocalPaths(redactSecrets(named), toLastQuote)),
    redactSecrets(rewriteLocalPaths(named, toLastQuote)),
  ]));
  if (readings.size === 1) return [...readings][0]!;
  const severity = /^(fatal|error|warning|hint):/i.exec(named)?.[1] ?? "git";
  return `${severity}: [REDACTED] (git's message named a local path beside a credential, so Harvey withholds it)`;
}

function rewriteLocalPaths(line: string, toLastQuote: boolean): string {
  const quoted = (_path: string, quote: string): string => (quote === "'" ? "'(repo-wide)'" : '"(local path)"');
  const strict = line.replace(IN_FILE, "in file (local path)").replace(QUOTED_PATH, quoted);
  return rewriteBarePaths(toLastQuote ? strict.replace(QUOTED_PATH_TO_LAST_QUOTE, quoted) : strict);
}

// A bare path ends at the last ": " that git's reason follows, else at the end of the line. The cut is decided one
// candidate at a time from the right, each in constant work, so a long line stays linear in its colons. A tail that
// holds a redaction mark counts as a reason only in the reading that redacted first: the readings then differ, and the
// line is withheld, because a credential beside a path leaves the end of the path unknown.
function rewriteBarePaths(line: string): string {
  const colons = [...line.matchAll(COLON_SPACE)].map((match) => match.index);
  const lastMark = line.lastIndexOf("[REDACTED]");
  let out = "";
  let at = 0;
  for (const start of line.matchAll(LOCAL_PATH_START)) {
    if (start.index < at) continue;
    let end = -1;
    for (let i = colons.length - 1; i >= 0 && colons[i]! >= start.index + start[0].length; i--) {
      GIT_REASON.lastIndex = colons[i]! + 2;
      if (lastMark >= colons[i]! + 2 || GIT_REASON.test(line)) { end = colons[i]!; break; }
    }
    if (end < 0) {
      TO_END_OF_LINE.lastIndex = start.index;
      end = TO_END_OF_LINE.test(line) ? TO_END_OF_LINE.lastIndex : -1;
    }
    if (end < 0) continue;
    out += `${line.slice(at, start.index)}(local path)`;
    at = end;
  }
  return out + line.slice(at);
}

// The refusal text for `dir` when git refuses to answer, else undefined (a repository root, or an
// ordinary "not a repository root"). run-audit hands it to the M1 probe's history-gap note.
export function gitRefusalOf(dir: string): string | undefined {
  const status = gitRepoRootStatus(dir);
  return status.state === "refused" ? gitRefusalSummary(status.reason, dir) : undefined;
}

type GitRepoRootStatus = { state: "root" } | { state: "not-root" } | { state: "refused"; reason: string };

// "Not a repository" and "a subdirectory of one" are answers; any other git failure (dubious
// ownership, a corrupt .git) is git refusing to answer, which the caller must not report as
// "an archive export or a subdirectory" (#1663).
export function gitRepoRootStatus(dir: string): GitRepoRootStatus {
  let top: string;
  try {
    top = runClientGit(dir, ["rev-parse", "--show-toplevel"]).trim();
  } catch (error) {
    const refusal = gitProbeRefusal(error);
    if (refusal === undefined) return { state: "not-root" };
    process.stderr.write(`${refusal}\n`);
    return { state: "refused", reason: refusal };
  }
  // Compare by filesystem identity (device + inode), not realpath string equality (#619): on a
  // case-insensitive filesystem (macOS default) git reports the toplevel in the case it recorded
  // for the work tree, which can differ from the caller's `dir` (e.g. .../atc vs .../ATC). Two
  // realpath strings differing only in case then compare unequal and false-negative a valid repo
  // root — silently skipping the git-history secret scan on a full checkout. dev+ino identity is
  // case-insensitive and symlink-safe: the same file has one (dev, ino) regardless of path case.
  const a = statSafe(top);
  const b = statSafe(dir);
  return a !== undefined && b !== undefined && a.dev === b.dev && a.ino === b.ino ? { state: "root" } : { state: "not-root" };
}

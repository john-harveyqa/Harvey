import { realpathSync } from "node:fs";
import { statSafe } from "../fs-walk.js";
import { hideQuotedValues, redactSecretsWithoutQuotedValues } from "../secret-redact.js";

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
// GitLab #2468: each rewrite below is decided from facts read once per line (the last quote that can close a path, the last
// colon git's reason follows, the last character that can end a path), so a line costs a fixed number of passes however
// many path starts it holds. The earlier single regexes each rescanned the rest of the line from every start they
// tried: a line of 40,000 characters made of `'/` took 5.5 s.
const QUOTED_PATH_START = new RegExp(String.raw`(['"])${ABSOLUTE}`, "g");
const QUOTE_CLOSER_FOLLOWER = /[:\s,;.)]/;
// GitLab #2472: git fills a path into a template with nothing between it and the text before, so a path can follow `-`
// (`git-<path>`, `--<path>`), `:` (`alias:<path>`) or `.` after a word (`branch.<path>.merge`), and a second `/` ends a
// prefix that has its own (`worktrees/<path>`). Three shapes stay as git printed them: a URL (`https://host`,
// `file:///x`, whose `:` is followed by `//`), a relative path (`./x`, `../x`, `~/x`, `src/a`) and a word glued to
// the path itself, which looks the same as a relative path (`-X<path>`).
const LOCAL_PATH_START = new RegExp(String.raw`(?:(?<![\w.~:/\\)-])|(?<=-)|(?<=[\w*]\.)|(?<=:)(?!\/\/)|(?<=[^:/]\/))${ABSOLUTE}`, "g");
const PATH_TAIL_PUNCTUATION = /[\s'".,:;)]/;
// What git prints after an unquoted path and a colon: the C library's strerror text (GitLab #2461). Any other tail is read
// as more of the path: a folder name can hold ": ", and git prints no reason after a path that ends its line ("invalid
// gitfile format: /Users/x/Client: Work/repo/.git"). The set is the union of macOS's strerror table (read on macOS 27 with
// os.strerror over errno 1 to 106) and glibc's: the 2.26 sysdeps/gnu/errlist.c table (every errno the library names) and
// the 2.36 manual/errno.texi list. A tail that holds a redaction mark is kept too, for the credential rows.
const GIT_REASONS = new Set([
  ".lib section in a.out corrupted", "Accessing a corrupted shared library", "Address already in use",
  "Address family not supported by protocol", "Address family not supported by protocol family", "Advertise error",
  "Argument list too long", "Attempting to link in too many shared libraries", "Attribute not found",
  "Authentication error", "Bad CPU type in executable", "Bad address", "Bad executable (or shared library)",
  "Bad file descriptor", "Bad font file format", "Bad message", "Bad procedure for program", "Block device required",
  "Broken pipe", "Can not access a needed shared library", "Can't assign requested address",
  "Can't send after socket shutdown", "Cannot allocate memory", "Cannot assign requested address",
  "Cannot exec a shared library directly", "Cannot send after transport endpoint shutdown",
  "Channel number out of range", "Communication error on send", "Computer bought the farm", "Connection refused",
  "Connection reset by peer", "Connection timed out", "Cross-device link", "Destination address required",
  "Device error", "Device not a stream", "Device not configured", "Device or resource busy", "Device power is off",
  "Directory not empty", "Disc quota exceeded", "Disk quota exceeded", "EMULTIHOP (Reserved)", "ENOLINK (Reserved)",
  "Exchange full", "Exec format error", "File descriptor in bad state", "File exists", "File locking deadlock error",
  "File name too long", "File too large", "Function not implemented", "Gratuitous error", "Host is down",
  "Identifier removed", "Illegal byte sequence", "Illegal seek", "Inappropriate file type or format",
  "Inappropriate ioctl for device", "Inappropriate operation for background process", "Input/output error",
  "Interface output queue is full", "Interrupted system call", "Interrupted system call should be restarted",
  "Invalid argument", "Invalid cross-device link", "Invalid exchange",
  "Invalid or incomplete multibyte or wide character", "Invalid request code", "Invalid request descriptor",
  "Invalid slot", "Is a directory", "Is a named type file", "Key has been revoked", "Key has expired",
  "Key was rejected by service", "Level 2 halted", "Level 2 not synchronized", "Level 3 halted", "Level 3 reset",
  "Link has been severed", "Link number out of range", "Machine is not on the network", "Malformed Mach-o file",
  "Memory page has hardware error", "Message too long", "Multihop attempted", "Name not unique on network",
  "Need authenticator", "Network dropped connection on reset", "Network is down", "Network is unreachable",
  "No CSI structure available", "No STREAM resources", "No XENIX semaphores available", "No anode",
  "No buffer space available", "No child processes", "No data available", "No locks available", "No medium found",
  "No message available on STREAM", "No message of desired type", "No route to host", "No space left on device",
  "No such device", "No such device or address", "No such file or directory", "No such process", "Not a STREAM",
  "Not a XENIX named type file", "Not a directory", "Not supported", "Numerical argument out of domain",
  "Numerical result out of range", "Object is remote", "Operation already in progress", "Operation canceled",
  "Operation not permitted", "Operation not possible due to RF-kill", "Operation not supported",
  "Operation not supported by device", "Operation not supported on socket", "Operation now in progress",
  "Operation timed out", "Operation would block", "Out of streams resources", "Owner died", "Package not installed",
  "Permission denied", "Policy not found", "Previous owner died", "Program version wrong",
  "Protocol driver not attached", "Protocol error", "Protocol family not supported", "Protocol not available",
  "Protocol not supported", "Protocol wrong type for socket", "RFS specific error", "RPC bad procedure for program",
  "RPC prog. not avail", "RPC program not available", "RPC program version wrong", "RPC struct is bad",
  "RPC version wrong", "Read-only file system", "Remote I/O error", "Remote address changed",
  "Required key not available", "Resource busy", "Resource deadlock avoided", "Resource temporarily unavailable",
  "Result too large", "STREAM ioctl timeout", "Shared library version mismatch", "Socket is already connected",
  "Socket is not connected", "Socket operation on non-socket", "Socket type not supported",
  "Software caused connection abort", "Srmount error", "Stale NFS file handle", "Stale file handle",
  "State not recoverable", "Streams pipe error", "Structure needs cleaning", "Text file busy", "Timer expired",
  "Too many levels of remote in path", "Too many levels of symbolic links", "Too many links", "Too many open files",
  "Too many open files in system", "Too many processes", "Too many references: can't splice",
  "Too many references: cannot splice", "Too many users", "Translator died",
  "Transport endpoint is already connected", "Transport endpoint is not connected",
  "Value too large for defined data type", "Value too large to be stored in data type", "Wrong medium type",
  "You really blew it this time",
]);
const LONGEST_REASON = 64;

function isGitReason(line: string, from: number): boolean {
  if (line.length - from > LONGEST_REASON) return false;
  const tail = line.slice(from);
  return GIT_REASONS.has(tail.endsWith(".") ? tail.slice(0, -1) : tail);
}

export function gitRefusalSummary(text: string, dir: string): string {
  const first = text.split("\n").map((line) => line.trim()).find(Boolean) ?? "no diagnostic";
  const known = [...new Set([dir, statSafe(dir) ? realpathSync.native(dir) : dir])].sort((a, b) => b.length - a.length);
  const named = known.reduce((line, path) => line.replaceAll(path, "(repo-wide)"), first);
  const severity = /^(fatal|error|warning|hint):/i.exec(named)?.[1] ?? "git";
  const withheld = `${severity}: [REDACTED] (git's message named a local path beside a credential, so Harvey withholds it)`;
  // The path rewrite reads a "[REDACTED]" in its input as a mark its own redaction made. Text that already holds one (a
  // folder name can) would move a path's end, so such a line is withheld whole (416-S1-1).
  if (named.includes("[REDACTED]")) return withheld;
  // No single order of redaction and path rewrite hides everything. Rewriting first can take a credential's key into the
  // path and leave its value outside, unmarked (413-S2-1). Redacting first can take a path's first chunk as a credential's
  // value, after which the rest of the path is no longer seen as one (413-R3-1). And a quoted path can end at its closing
  // quote or at the last quote on the line. Every combination is run: when they all agree, that is the line; when they
  // differ, a credential, a quote or a local path overlap, and the line is withheld, keeping git's own severity word.
  // GitLab #2495 (461-S2-1's rule): the readings use main's redaction (the quoted-value pass off), so a line is withheld
  // exactly where main withholds it; with the pass on, a quoted value could take a path whole and make readings agree that
  // main's did not. A printed line is the path-rewritten line as main redacts it, with the quoted values it holds hidden
  // on top.
  const redact = (line: string): string => redactSecretsWithoutQuotedValues(line);
  const readings = new Set([false, true].flatMap((toLastQuote) => [
    redact(rewriteLocalPaths(redact(named), toLastQuote)),
    redact(rewriteLocalPaths(named, toLastQuote)),
  ]));
  if (readings.size !== 1) return withheld;
  const rewritten = rewriteLocalPaths(named, false);
  return hideQuotedValues([...readings][0]!, rewritten);
}

function rewriteLocalPaths(line: string, toLastQuote: boolean): string {
  const strict = rewriteQuotedPaths(line.replace(IN_FILE, "in file (local path)"), false);
  return rewriteBarePaths(toLastQuote ? rewriteQuotedPaths(strict, true) : strict);
}

// A quoted path opens at a quote and an absolute path and ends at the LAST same quote on the line that can close it: one
// a colon, a space, punctuation or the end of the line follows, or (anyFollower) any quote at all. Whether such a quote
// lies beyond the opening does not depend on the opening, so it is found once per line, not once per opening.
function rewriteQuotedPaths(line: string, anyFollower: boolean): string {
  const lastCloser: Record<string, number> = { "'": -1, '"': -1 };
  for (let i = line.length - 1; i >= 0 && (lastCloser["'"]! < 0 || lastCloser['"']! < 0); i--) {
    const char = line[i]!;
    if ((char !== "'" && char !== '"') || lastCloser[char]! >= 0) continue;
    if (anyFollower || i + 1 === line.length || QUOTE_CLOSER_FOLLOWER.test(line[i + 1]!)) lastCloser[char] = i;
  }
  let out = "";
  let at = 0;
  QUOTED_PATH_START.lastIndex = 0;
  for (let open = QUOTED_PATH_START.exec(line); open; open = QUOTED_PATH_START.exec(line)) {
    const quote = open[1]!;
    if (lastCloser[quote]! < open.index + open[0].length) {
      QUOTED_PATH_START.lastIndex = open.index + 1;
      continue;
    }
    out += `${line.slice(at, open.index)}${quote === "'" ? "'(repo-wide)'" : '"(local path)"'}`;
    at = lastCloser[quote]! + 1;
    QUOTED_PATH_START.lastIndex = at;
  }
  return out + line.slice(at);
}

// A bare path ends at the last ": " that git's reason follows, else at the end of the line. Which colon that is does not
// depend on where the path starts (only whether it lies beyond the start does), so it is found once per line. A tail that
// holds a redaction mark counts as a reason only in the reading that redacted first: the readings then differ, and the
// line is withheld, because a credential beside a path leaves the end of the path unknown.
function rewriteBarePaths(line: string): string {
  const lastMark = line.lastIndexOf("[REDACTED]");
  let reasonColon = -1;
  for (let i = line.length - 2; i >= 0; i--) {
    if (line[i] === ":" && /\s/.test(line[i + 1]!) && (lastMark >= i + 2 || isGitReason(line, i + 2))) { reasonColon = i; break; }
  }
  let lastPathChar = line.length - 1;
  while (lastPathChar >= 0 && PATH_TAIL_PUNCTUATION.test(line[lastPathChar]!)) lastPathChar--;
  let out = "";
  let at = 0;
  for (const start of line.matchAll(LOCAL_PATH_START)) {
    if (start.index < at) continue;
    const firstUnclaimed = start.index + start[0].length;
    const end = reasonColon >= firstUnclaimed ? reasonColon : lastPathChar >= firstUnclaimed ? lastPathChar + 1 : -1;
    if (end < 0) continue;
    out += `${line.slice(at, start.index)}(local path)`;
    at = end;
  }
  return out + line.slice(at);
}

// GitLab #4160: git quotes what a client wrote under `.git` (a configuration value, the path a `commondir` or `.git` file
// names, a link's or ref's name) inside its own message. Everything from the first quote, path or labelled value on the
// line is that text, except what `known` names (the audited folder and the fixed entries of its `.git`, which the caller lists), and what is
// kept after it: git's own reason, and the configuration key the refused value belongs to. A value can hold quotes and
// line ends, so only the first line is read, and a quoted part runs to the last quote of its kind.
const KEY_TAIL = / for '[A-Za-z]+\.[A-Za-z]+'(?: in file \.git\/config)?(?:: (?:invalid unit|out of range))?$/;
// A quote that no letter precedes (not the apostrophe of "couldn't"), unless it is a key git names after "for "; a word
// holding a slash; or what git prints bare after a label and a colon that is not the severity's ("invalid color value:
// <value>"), and after "unknown date format ". MEASURED on git 2.43.0 by setting every key of `git help
// --config-for-completion` to a marker. Each alternative starts only where it can end, so a line is read a fixed number
// of times.
const CLIENT_TEXT_START = /(?<!for )(?<![A-Za-z])['"`]|(?<![A-Za-z])['"`](?![A-Za-z]+\.[A-Za-z]+['"`])|(?<!\S)[^\s'"`/\\]*[/\\]|(?<=\S: |unknown date format )(?<!^(?:fatal|error|warning|hint): )(?=[^\s'"`])/;
const AFTER_QUOTE = " does not appear to be a git repository";

export function withoutClientText(stderr: string, known: ReadonlySet<string>): string {
  const line = stderr.split("\n").map((each) => each.trim()).find(Boolean) ?? "";
  const colon = line.lastIndexOf(": ");
  const tail = KEY_TAIL.exec(line)?.[0] ?? (colon >= 0 && isGitReason(line, colon + 2) ? line.slice(colon) : "");
  const body = line.slice(0, line.length - tail.length);
  // The severity's own text holds neither.
  const start = CLIENT_TEXT_START.exec(body);
  if (!start) return line;
  const head = body.slice(0, start.index);
  const quote = body[start.index]!;
  if (!`'"\``.includes(quote)) {
    const bare = body.slice(start.index);
    return known.has(bare) ? line : `${head}${/[/\\]/.test(bare) ? "(local path)" : "[withheld]"}${tail}`;
  }
  const close = body.lastIndexOf(quote);
  const closed = close > start.index;
  const after = closed ? body.slice(close + 1) : "";
  if (known.has(body.slice(start.index + 1, closed ? close : body.length)) && (after === "" || after === AFTER_QUOTE)) return line;
  return `${head}'[withheld]'${after === AFTER_QUOTE ? after : ""}${tail}`;
}

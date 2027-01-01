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

// GitLab #4160: git writes what a client put under `.git` into its own messages, quoted, bare, and at the start of a
// line, and a value can be shaped like git's own words. So no text is judged by its shape: a message prints only when it
// is one of the wordings below, and then only its fixed words and what each slot allows. Any other message is withheld.
//   {path}  a path the caller knows (the audited folder, a fixed entry of its `.git`), else the kind of file it is
//   {key}   a configuration key of CONFIG_KEYS
//   {own}   an argument Harvey passes itself, or an object id
//   {value} always withheld
// MEASURED on git 2.43.0 by setting every key of `git help --config-for-completion` to a marker and by damaging each
// file git reads under `.git`.
const MESSAGES: readonly string[] = [
  "bad boolean config value '{value}' for '{key}'",
  "bad numeric config value '{value}' for '{key}' in file {path}: {unit}",
  "bad numeric config value '{value}' for '{key}': {unit}",
  "invalid value for '{key}': '{value}'",
  // A value with a line end, or a message git cut short, leaves the quote open.
  "bad boolean config value '{value}",
  "bad numeric config value '{value}",
  "invalid value for '{key}': '{value}",
  "bad config variable '{key}' in file '{path}' at line {int}",
  "bad config line {int} in file {path}",
  "unable to parse '{key}' from command-line config",
  "malformed value for {key}: {value}",
  "malformed value for {key}",
  "invalid color value: {value}",
  "invalid mode for object creation: {value}",
  "bad --ignore-submodules argument: {value}",
  "invalid --pretty format: {value}",
  "bad grep.patterntype argument: {value}",
  "unknown date format {value}",
  "unsupported option '{value}'",
  "Invalid untracked files mode '{value}'",
  "unknown fetch negotiation algorithm '{value}'",
  "unknown color-moved-ws mode '{value}', possible values are 'ignore-space-change', 'ignore-space-at-eol', 'ignore-all-space', 'allow-indentation-change'",
  "color moved setting must be one of 'no', 'default', 'blocks', 'zebra', 'dimmed-zebra', 'plain'",
  "core.commentChar should only be one ASCII character",
  "core.fsyncObjectFiles is deprecated; use core.fsync instead",
  "unknown repository extension found:",
  "unknown repository extensions found:",
  "Expected git repo version <= {int}, found {int}",
  "detected dubious ownership in repository at '{path}'",
  "'{path}' does not appear to be a git repository",
  "not a git repository (or any of the parent directories): .git",
  "not a git repository (or any parent up to mount point {path})",
  "not a git repository: '{path}'",
  "not a git repository: {path}",
  "invalid gitfile format: {path}",
  "Invalid path '{path}'",
  "Invalid path '{value}",
  "More than {int} nested symlinks on path '{path}'",
  "More than {int} nested symlinks on path '{value}",
  "failed to read orderfile '{path}': {reason}",
  "failed to read {path}: {reason}",
  "couldn't read {path}: {reason}",
  "could not read '{path}': {reason}",
  "could not open '{path}' for reading: {reason}",
  "could not lock config file {path}: {reason}",
  "cannot stat {path}: {reason}",
  "cannot change to '{path}': {reason}",
  "cannot chdir to '{path}': {reason}",
  "cannot chdir to {path}: {reason}",
  "unable to access '{path}': {reason}",
  "unable to access {path}: {reason}",
  "{path}: unable to map index file: {reason}",
  "{path}: index file open failed: {reason}",
  "{path}: index file smaller than expected",
  "index file corrupt",
  "bad signature 0x{value}",
  "index uses {value} extension, which we do not understand",
  "your current branch '{value}' does not have any commits yet",
  "your current branch appears to be broken",
  "ambiguous argument '{own}': unknown revision or path not in the working tree.",
  "bad revision '{own}'",
  "bad default revision '{own}'",
  "bad object {own}",
  "bad object {value}",
  "Needed a single revision",
  "unexpected line in .git/packed-refs: {value}",
  "unterminated line in .git/packed-refs: {value}",
  "unexpected line in {path}: {value}",
  "unterminated line in {path}: {value}",
  "object file {path} is empty",
  "loose object {own} (stored in {path}) is corrupt",
  "inflate: data stream error ({zlib})",
  "unable to unpack {own} header",
  "file {path} is not a GIT packfile",
  "index file {path} is too small",
  "bad shallow line: {value}",
  "unable to normalize alternate object path: {path}",
  "unable to read tree {own}",
  "unable to read {own}",
  "bad tree object {own}",
  "missing blob object '{own}'",
  "could not parse commit {own}",
  "Could not read {own}",
  "Failed to traverse parents of commit {own}",
  "revision walk setup failed",
  "lazy fetching disabled; some objects may not be available",
  "could not fetch {own} from promisor remote",
  "transport '{value}' not allowed",
  "{value} is not a valid attribute name: {path}:{int}",
  "{path}: {reason}",
];

// The keys git 2.43.0 names when a command Harvey runs refuses their value.
const CONFIG_KEYS: ReadonlySet<string> = new Set([
  ...["addembeddedrepo", "addemptypathspec", "addignoredfile", "amworkdir", "ambiguousfetchrefspec", "checkoutambiguousremotebranchname", "commitbeforemerge", "detachedhead", "diverging", "fetchshowforcedupdates", "graftfiledeprecated", "ignoredhook", "implicitidentity", "nestedtag", "objectnamewarning", "pushalreadyexists", "pushfetchfirst", "pushneedsforce", "pushnonffcurrent", "pushnonffmatching", "pushnonfastforward", "pushrefneedsupdate", "pushunqualifiedrefname", "pushupdaterejected", "resetnorefresh", "resolveconflict", "rmhints", "sequencerinuse", "setupstreamfailure", "skippedcherrypicks", "statusaheadbehindwarning", "statushints", "statusuoption", "submodulealternateerrorstrategydie", "submodulesnotupdated", "suggestdetachinghead", "updatesparsepath", "waitingforeditor", "worktreeaddorphan"].map((name) => `advice.${name}`),
  ...["abbrev", "autocrlf", "bare", "bigfilethreshold", "commitgraph", "compression", "deltabasecachelimit", "filemode", "ignorecase", "ignorestat", "logallrefupdates", "loosecompression", "maxtreedepth", "multipackindex", "packedgitlimit", "packedgitwindowsize", "precomposeunicode", "prefersymlinkrefs", "preloadindex", "protecthfs", "protectntfs", "quotepath", "repositoryformatversion", "safecrlf", "sharedrepository", "sparsecheckout", "sparsecheckoutcone", "symlinks", "trustctime", "usereplacerefs", "warnambiguousrefs"].map((name) => `core.${name}`),
  ...["algorithm", "autorefreshindex", "context", "indentheuristic", "interhunkcontext", "mnemonicprefix", "noprefix", "relative", "renamelimit", "renames", "statgraphwidth", "statnamewidth", "suppressblankempty", "wserrorhighlight"].map((name) => `diff.${name}`),
  ...["aheadbehind", "branch", "displaycommentprefix", "relativepaths", "renamelimit", "renames", "short", "showstash", "submodulesummary"].map((name) => `status.${name}`),
  ...["abbrevcommit", "diffmerges", "follow", "mailmap", "showroot", "showsignature"].map((name) => `log.${name}`),
  ...["column", "extendedregexp", "fullname", "linenumber"].map((name) => `grep.${name}`),
  ...["compression", "packsizelimit", "readreverseindex", "usebitmapboundarytraversal", "usesparse"].map((name) => `pack.${name}`),
  "branch.autosetupmerge", "branch.autosetuprebase", "color.advice", "color.diff", "color.grep", "color.pager", "color.status", "color.ui", "commitgraph.generationversion", "commitgraph.readchangedpaths", "extensions.objectformat", "extensions.worktreeconfig", "feature.experimental", "feature.manyfiles", "fetch.writecommitgraph", "format.encodeemailheaders", "format.filenamemaxlength", "gc.writecommitgraph", "index.skiphash", "index.sparse", "index.threads", "index.version", "push.default", "sparse.expectfilesoutsideofpatterns", "user.useconfigonly",
]);

const ZLIB_REASONS: ReadonlySet<string> = new Set(["incorrect header check", "incorrect data check", "incorrect length check", "invalid block type", "invalid stored block lengths", "invalid code lengths set", "invalid distance code", "invalid distance too far back", "invalid literal/length code", "unknown compression method", "invalid window size"]);
const OWN_ARGUMENT = /^(?:HEAD(?:\^\{commit\})?|[0-9a-f]{40}|[0-9a-f]{64})$/;

function fileKind(path: string, known: ReadonlySet<string>): string {
  if (known.has(path)) return path;
  if (/(?:^|\/)objects\/pack\/[^/]*\.pack$/.test(path)) return "(pack)";
  if (/(?:^|\/)objects\/pack\/[^/]*\.idx$/.test(path)) return "(pack index)";
  return /(?:^|\/)objects\/[0-9a-f]{2}\/[0-9a-f]+$/.test(path) ? "(loose object)" : "(local path)";
}

/** What each slot prints for the text git put there, or undefined when that text is not what the slot holds. */
const SLOTS: Readonly<Record<string, (text: string, known: ReadonlySet<string>) => string | undefined>> = {
  value: () => "[withheld]",
  path: fileKind,
  key: (text) => (CONFIG_KEYS.has(text.toLowerCase()) ? text : "[withheld]"),
  own: (text) => (OWN_ARGUMENT.test(text) ? text : undefined),
  int: (text) => (/^\d{1,9}$/.test(text) ? text : undefined),
  unit: (text) => (text === "invalid unit" || text === "out of range" ? text : undefined),
  reason: (text) => (isGitReason(text, 0) ? text : undefined),
  zlib: (text) => (ZLIB_REASONS.has(text) ? text : undefined),
};

// Fixed words and slot names, in turn: ["bad object ", "own", ""].
const WORDINGS = MESSAGES.map((message) => message.split(/\{(value|path|key|own|int|unit|reason|zlib)\}/));

/** `text` as the wording `parts` prints it, or undefined when it is not that wording. One search per fixed part, from the end. */
function asWording(parts: readonly string[], text: string, known: ReadonlySet<string>, whole: boolean): string | undefined {
  const first = parts[0]!;
  const last = parts.at(-1)!;
  if (parts.length === 1) return text === first ? first : undefined;
  if (!text.startsWith(first) || !text.endsWith(last)) return undefined;
  let end = text.length - last.length;
  let printed = last;
  for (let at = parts.length - 2; at >= 1; at -= 2) {
    const before = parts[at - 1]!;
    const from = at === 1 ? first.length : text.lastIndexOf(before, end - before.length) + before.length;
    // lastIndexOf answers -1 when the fixed part is not there.
    if (from < before.length || (at > 1 && from - before.length < first.length) || from > end) return undefined;
    const slot = SLOTS[parts[at]!]!(text.slice(from, end), known);
    if (slot === undefined) return undefined;
    // A key after a value is git's only when the message ends where git ended it: the value can hold the same words.
    const forged = !whole && parts[at] === "key" && parts.indexOf("value") >= 0 && parts.indexOf("value") < at;
    printed = `${before}${forged ? "[withheld]" : slot}${printed}`;
    end = from - before.length;
  }
  return printed;
}

const SEVERITY = /^(?:fatal|error|warning): /;

/** The first line of `git <command>`'s stderr, as Harvey may print it. */
export function withoutClientText(stderr: string, known: ReadonlySet<string>, command: string): string {
  const [line, ...rest] = stderr.split("\n").map((each) => each.trim()).filter(Boolean);
  if (line === undefined) return "";
  const severity = SEVERITY.exec(line)?.[0] ?? "";
  const text = line.slice(severity.length);
  const whole = rest.every((each) => SEVERITY.test(each));
  for (const parts of WORDINGS) {
    const printed = asWording(parts, text, known, whole);
    if (printed !== undefined) return `${severity}${printed}`;
  }
  return `${severity || "fatal: "}git ${command} gave a message Harvey does not print, because it can quote files the client wrote`;
}

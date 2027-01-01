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
  "Not a git repository. Use --no-index to compare two paths outside a working tree",
  "not a git repository (or any parent up to mount point {path})",
  "not a git repository: '{path}'",
  "not a git repository: {path}",
  "invalid gitfile format: {path}",
  "Invalid path '{path}'",
  "Invalid path '{value}",
  "More than {int} nested symlinks on path '{path}'",
  "More than {int} nested symlinks on path '{value}",
  "failed to read orderfile '{path}': {reason}",
  // git 2.43.0 gives the reason `Success` for an empty `.git/commondir`.
  "failed to read {path}: Success",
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
  // git cuts a message at 4096 bytes, so an include path too long loses the closing quote and the reason.
  "unable to access '{value}",
  "'{value}' has a null OID",
  // HEAD is git's word; any other ref name is the client's.
  "update_ref failed for ref 'HEAD': cannot update ref 'HEAD': trying to write ref 'HEAD' with nonexistent object {own}",
  "update_ref failed for ref '{value}': cannot update ref '{value}': trying to write ref '{value}' with nonexistent object {own}",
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
  // A clone writes the entry from inside the git directory; before the path rows, whose slot would take a colon in the line.
  "unexpected line in ./packed-refs: {value}",
  "unterminated line in ./packed-refs: {value}",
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
  "packfile {path} does not match index",
  "bad index version {int}",
  "unknown index entry format 0x{value}",
  "index file {path} is version {int} and is not supported by this binary (try upgrading GIT to a newer version)",
  "header for {own} too long, exceeds {int} bytes",
  "cannot use {path} as an exclude file",
  // From here, the die, error and warning calls of git 2.43.0's source (setup, config, object, pack, index, ref, commit,
  // tree, tag, attribute, ignore, mailmap, commit-graph and multi-pack-index files) that a read can reach; those of git's
  // writing commands are not listed.
  "no path in gitfile: {path}",
  "too large to be a .git file: '{path}'",
  "error reading {path}",
  "error opening '{path}': {reason}",
  "failed to stat '{path}': {reason}",
  "cannot use bare repository '{path}' (safe.bareRepository is '{value}')",
  "problem with core.sharedRepository filemode value (0{value}).",
  "core.bare and core.worktree do not make sense",
  "unable to set up work tree using invalid config",
  "this operation must be run in a work tree",
  "exceeded maximum include depth ({int}) while including",
  "could not expand include path '{path}'",
  "relative config includes must come from files",
  "remote URLs cannot be configured in file directly or indirectly included by includeIf.hasconfig:remote.*.url",
  "invalid config format: {value}",
  "key does not contain a section: {value}",
  "key does not contain variable name: {value}",
  "invalid key: {value}",
  "invalid section name '{value}'",
  "bad zlib compression level {value}",
  "bad pack compression level {value}",
  "abbrev length out of range: {value}",
  "missing value for '{key}'",
  "failed to expand user dir in: '{value}'",
  "'{value}' for '{key}' is not a valid timestamp",
  "invalid value for variable {key}",
  "ignoring unknown core.fsync component '{value}'",
  "ignoring unknown core.fsyncMethod value '{value}'",
  "must be one of nothing, matching, simple, upstream or current",
  "unable to load config blob object '{value}'",
  "unable to resolve config blob '{value}'",
  "reference '{value}' does not point to a blob",
  "unknown error occurred while reading the configuration files",
  "unable to parse command-line config",
  "refusing to work with overly long line in '{path}' on line {int}",
  "invalid config file {path}",
  "unable to mmap '{path}': {reason}",
  "fstat on {path} failed: {reason}",
  "object directory {path} does not exist; check .git/objects/info/alternates",
  "{path}: ignoring alternate object stores, nesting too deep",
  "unable to read alternates file: {reason}",
  "corrupt loose object '{own}'",
  "garbage at end of loose object '{own}'",
  "unable to parse {own} header",
  "unable to unpack header of {path}",
  "unable to parse header of {path}",
  "unable to unpack contents of {path}",
  "unable to mmap {path}: {reason}",
  "invalid object type",
  "replacement {own} not found for {own}",
  "packed object {own} (stored in {path}) is corrupt",
  "hash mismatch for {path} (expected {own})",
  "non-monotonic index {path}",
  "wrong index v1 file size in {path}",
  "wrong index v2 file size in {path}",
  "pack too large for current definition of off_t in {path}",
  "packfile {path} index unavailable",
  "packfile {path} not a regular file",
  "packfile {path} size changed",
  "file {path} is far too short to be a packfile",
  "packfile {path} is version {int} and not supported (try upgrading GIT to a newer version)",
  "packfile {path} claims to have {int} objects while index indicates {int} objects",
  "packfile {path} signature is unavailable",
  "packfile {path} cannot be accessed",
  "packfile {path} cannot be mapped: {reason}",
  "error reading from {path}: {reason}",
  "offset beyond end of packfile (truncated pack?)",
  "offset before end of packfile (broken .idx?)",
  "offset before start of pack index for {path} (corrupt index?)",
  "offset beyond end of pack index for {path} (truncated index?)",
  "bad object header",
  "failed to apply delta",
  "bad packed object CRC for {own}",
  "unknown object type {int} at offset {int} in {path}",
  "could not find object at offset {int} in pack {path}",
  "failed to validate delta base reference at offset {int} from {path}",
  "failed to read delta base object {own} at offset {int} from {path}",
  "failed to unpack compressed delta at offset {int} from {path}",
  "reverse-index file {path} is too small",
  "reverse-index file {path} is corrupt",
  "reverse-index file {path} has unknown signature",
  "reverse-index file {path} has unsupported version {int}",
  "reverse-index file {path} has unsupported hash id {int}",
  "bad index file sha1 signature",
  "malformed name field in the index, near path '{value}'",
  "unordered stage entries in index",
  "multiple stage entries for merged file '{value}'",
  "unordered stage entries for '{value}'",
  "{path}: cannot stat the open index: {reason}",
  "broken index, expect {own} in {path}, got {own}",
  "could not freshen shared index '{path}'",
  "index.version set, but the value is invalid.",
  "invalid IEOT version {int}",
  "unable to open git dir: {path}: {reason}",
  "unable to read tree entries {own}",
  "bad tree-ish {own}",
  "corrupt link extension (too short)",
  "corrupt delete bitmap in link extension",
  "corrupt replace bitmap in link extension",
  "garbage at the end of link extension",
  "position for delete {int} exceeds base index size {int}",
  "position for replacement {int} exceeds base index size {int}",
  "too many replacements ({int} vs {int})",
  "entry {int} is marked as both replaced and deleted",
  "corrupt link extension, entry {int} should have zero length name",
  "corrupt link extension, entry {int} should have non-zero length name",
  "bad graft data: {value}",
  "duplicate graft data: {value}",
  "could not parse {own}",
  "cannot read commit object {own}",
  "bad tree pointer in commit {own}",
  "bad tree pointer {own} in commit {own}",
  "bad parents in commit {own}",
  "bad parent {own} in commit {own}",
  "bad graft parent {own} in commit {own}",
  "commit {own} exists in commit-graph but not in the object database",
  "unable to parse commit {own}",
  "Object {own} not a commit",
  "bad replace ref name: {value}",
  "duplicate replace ref: {value}",
  "replace depth too high for object {own}",
  "ignoring overly long attributes line {int}",
  "cannot fstat gitattributes file '{path}': {reason}",
  "ignoring overly large gitattributes file '{path}'",
  "ignoring overly large gitattributes blob '{value}'",
  "could not open directory '{path}': {reason}",
  "your sparse-checkout file may have issues: pattern '{value}' is repeated",
  "disabling cone pattern matching",
  "unrecognized pattern: '{value}'",
  "unrecognized negative pattern: '{value}'",
  "index file corrupt in repo {path}",
  "commit-graph file is too small",
  "commit-graph file is too small to hold {int} chunks",
  "commit-graph is missing the OID Fanout chunk",
  "commit-graph is missing the OID Lookup chunk",
  "commit-graph is missing the Commit Data chunk",
  "commit-graph fanout values out of order",
  "commit-graph oid table and fanout disagree on size",
  "commit-graph oid fanout chunk is wrong size",
  "commit-graph commit data chunk is wrong size",
  "commit-graph generations chunk is wrong size",
  "commit-graph changed-path index chunk is too small",
  "commit-graph signature {value} does not match signature {value}",
  "commit-graph version {value} does not match version {value}",
  "commit-graph hash version {value} does not match version {value}",
  "commit-graph has no base graphs chunk",
  "commit-graph base graphs chunk is too small",
  "commit-graph chain does not match",
  "commit-graph chain file too small",
  "invalid commit-graph chain: line '{value}' not a hash",
  "unable to find all commit-graph files",
  "invalid commit position. commit-graph is likely corrupt",
  "commit-graph requires overflow generation data but has none",
  "commit-graph overflow generation data is too small",
  "commit-graph extra-edges pointer out of bounds",
  "could not find commit {own}",
  "unable to get type of object {own}",
  "multi-pack-index OID fanout is of the wrong size",
  "multi-pack-index OID lookup chunk is the wrong size",
  "multi-pack-index object offset chunk is the wrong size",
  "multi-pack-index file {path} is too small",
  "multi-pack-index signature 0x{value} does not match signature 0x{value}",
  "multi-pack-index version {int} not recognized",
  "multi-pack-index hash version {int} does not match version {int}",
  "multi-pack-index required pack-name chunk missing or corrupted",
  "multi-pack-index required OID fanout chunk missing or corrupted",
  "multi-pack-index required OID lookup chunk missing or corrupted",
  "multi-pack-index required object offsets chunk missing or corrupted",
  "multi-pack-index pack-name chunk is too short",
  "multi-pack-index pack names out of order: '{value}' before '{value}'",
  "multi-pack-index large offset out of bounds",
  "multi-pack-index reverse-index chunk is the wrong size",
  "invalid object type \"{value}\"",
  "object {own} is a {value}, not a {value}",
  "object {own} has unknown type id {int}",
  "unable to parse object: {own}",
  "hash mismatch {own}",
  "too-short tree file",
  "too-short tree object",
  "exceeded maximum allowed tree depth",
  "Object {own} not a tree",
  "Object {own} not a tag",
  "bad tag",
  "bad tag pointer to {own} in {own}",
  "unknown tag type '{value}' in {own}",
  "{own} is unknown object",
  "Invalid symlink '{path}': {reason}",
  "The empty string is not a valid path",
  "unable to open mailmap at {path}: {reason}",
  "unable to read mailmap object at {value}",
  "mailmap is not a blob: {value}",
  "ignoring dangling symref {value}",
  "ignoring broken ref {value}",
  "log for ref {value} has gap after {value}",
  "log for ref {value} unexpectedly ended on {value}",
  "log for {value} is empty",
  "loose refname is dangerous: {value}",
  "packed refname is dangerous: {value}",
  "error ummapping packed-refs file {path}: {reason}",
  "couldn't stat {path}: {reason}",
  "Duplicated ref: {value}",
  "Duplicated ref, and SHA1s don't match: {value}",
  "Reference directory conflict: {value}",
  "{value} does not point to a valid object!",
  "missing object referenced by '{value}'",
  "invalid parent position {int}",
  "unable to get sha1 of object {int} in {path}",
  "{own} {value} is not a commit!",
  "Negative patterns are ignored in git attributes",
  // Before "{path}: {reason}", which would take their own words for a path.
  "unable to open loose object {own}: {reason}",
  "mmap failed: {reason}",
  "unable to open object pack directory: {path}: {reason}",
  "unable to open {path}: {reason}",
  "{path}: {reason}",
];

// A failed push also carries what ssh, curl and the server wrote, and quotes the push URL, which is the client's text, in
// whatever spelling git or the operator's url rewrites made of it. So what stands where git puts the URL is withheld
// whatever it holds, and so is every host, address and port: git and curl can take part of a URL's user part for the host.
// A line that is none of these wordings, a `remote:` line or a status line is not printed.
//   {fixed}   one of PUSH_FIXED
//   {any}     kept as written: the server's reason (GitLab #4267 tracks server text)
//   {methods} ssh's list of authentication methods
// A row that ends in a withheld slot where an earlier one has a fixed one is its fallback, so the order matters.
const CURL = "fatal: unable to access '{value}': ";
const PUSH_MESSAGES: readonly string[] = [
  "error: failed to push some refs to '{value}'",
  `${CURL}Could not resolve host: {value}`,
  `${CURL}Could not resolve proxy: {value}`,
  `${CURL}Failed to connect to {value} port {value} after {int} ms: {fixed}`,
  `${CURL}Failed to connect to {value} port {value}: {reason}`,
  `${CURL}Failed to connect to {value}`,
  `${CURL}SSL: no alternative certificate subject name matches target host name '{value}'`,
  `${CURL}SSL certificate problem: {fixed}`,
  `${CURL}SSL certificate problem: {value}`,
  `${CURL}CONNECT tunnel failed, response {int}`,
  `${CURL}server certificate verification failed. CAfile: {value} CRLfile: {value}`,
  `${CURL}error setting certificate file: {value}`,
  `${CURL}Operation timed out after {int} milliseconds with {int} bytes received`,
  `${CURL}gnutls_handshake() failed: {value}`,
  `${CURL}URL rejected: {fixed}`,
  `${CURL}The requested URL returned error: {int}`,
  `${CURL}Received HTTP code {int} from proxy after CONNECT`,
  `${CURL}Connection timed out after {int} milliseconds`,
  `${CURL}Recv failure: {reason}`,
  `${CURL}{fixed}`,
  `${CURL}{value}`,
  "fatal: repository '{value}' not found",
  "fatal: Authentication failed for '{value}'",
  "fatal: could not read Username for '{value}': {fixed}",
  "fatal: could not read Username for '{value}': {reason}",
  "fatal: could not read Password for '{value}': {fixed}",
  "fatal: could not read Password for '{value}': {reason}",
  "fatal: '{value}' does not appear to be a git repository",
  "fatal: url contains a newline in its {value}",
  "fatal: credential url cannot be parsed: {value}",
  "fatal: Could not read from remote repository.",
  "Please make sure you have the correct access rights",
  "and the repository exists.",
  "fatal: the remote end hung up unexpectedly",
  "fatal: The remote end hung up unexpectedly",
  "fatal: the remote end hung up upon initial contact",
  "fatal: protocol error: bad line length character: {value}",
  // Free text of the server's, which also received the URL's user name: withheld.
  "fatal: remote error: {value}",
  "send-pack: unexpected disconnect while reading sideband packet",
  "error: RPC failed; HTTP {int} curl {int} The requested URL returned error: {int}",
  "error: RPC failed; {value}",
  "error: remote unpack failed: {any}",
  "error: cannot run {value}: {reason}",
  "fatal: unable to fork",
  "fatal: transport '{value}' not allowed",
  "fatal: ssh variant 'simple' does not support setting port",
  "ssh: Could not resolve hostname {value}: {fixed}",
  "ssh: Could not resolve hostname {value}",
  "ssh: connect to host {value} port {value}: {reason}",
  "ssh: connect to host {value}",
  "Host key verification failed.",
  "{value}: Permission denied ({methods}).",
  "Permission denied ({methods}).",
  "Unable to negotiate with {value} port {value}: no matching {fixed} found. Their offer: {value}",
  "Received disconnect from {value} port {value}: Too many authentication failures",
  "Permissions {int} for '{value}' are too open.",
  "Permissions {int} for {value} are too open.",
  "kex_exchange_identification: {fixed}",
  "kex_exchange_identification: {value}",
  "Connection closed by {value} port {value}",
  "Connection reset by {value} port {value}",
  "ERROR: Repository not found.",
  "ERROR: Permission to {value} denied to {value}.",
  "ERROR: The key you are authenticating with has been marked as read only.",
  "ERROR: This repository was archived so it is read-only.",
];

/** The fixed words of curl, ssh and git that a push line's {fixed} slot prints. */
const PUSH_FIXED: ReadonlySet<string> = new Set([
  "Couldn't connect to server", "Timeout was reached", "Empty reply from server", "terminal prompts disabled",
  "self-signed certificate", "self signed certificate", "self-signed certificate in certificate chain", "self signed certificate in certificate chain",
  "unable to get local issuer certificate", "certificate has expired",
  "Bad hostname", "Port number was not a decimal number between 0 and 65535", "Malformed input to a URL function",
  "Name or service not known", "Temporary failure in name resolution", "No address associated with hostname", "Name does not resolve",
  "nodename nor servname provided, or not known", "Non-recoverable failure in name resolution",
  "host key type", "key exchange method", "cipher", "MAC", "compression method",
  "Connection closed by remote host", "read: Connection reset by peer",
]);

// git's own fixed key names: what `git help --config-for-completion` prints on git 2.43.0, less the entries cut at a
// placeholder ("color." for a client-chosen part), lower-cased. git's words, never the client's; any other key is withheld.
const CONFIG_KEYS: ReadonlySet<string> = new Set(`
add.ignoreerrors add.interactive.usebuiltin advice.addembeddedrepo advice.addemptypathspec advice.addignoredfile advice.ambiguousfetchrefspec
advice.amworkdir advice.checkoutambiguousremotebranchname advice.commitbeforemerge advice.detachedhead advice.diverging advice.fetchshowforcedupdates
advice.graftfiledeprecated advice.ignoredhook advice.implicitidentity advice.nestedtag advice.objectnamewarning advice.pushalreadyexists
advice.pushfetchfirst advice.pushneedsforce advice.pushnonfastforward advice.pushnonffcurrent advice.pushnonffmatching advice.pushrefneedsupdate
advice.pushunqualifiedrefname advice.pushupdaterejected advice.resetnorefresh advice.resolveconflict advice.rmhints advice.sequencerinuse
advice.setupstreamfailure advice.skippedcherrypicks advice.statusaheadbehindwarning advice.statushints advice.statusuoption
advice.submodulealternateerrorstrategydie advice.submodulesnotupdated advice.suggestdetachinghead advice.updatesparsepath advice.waitingforeditor
advice.worktreeaddorphan am.keepcr am.threeway apply.ignorewhitespace apply.whitespace attr.tree author.email author.name blame.blankboundary
blame.coloring blame.date blame.ignorerevsfile blame.markignoredlines blame.markunblamablelines blame.showemail blame.showroot branch.autosetupmerge
branch.autosetuprebase branch.sort bundle.heuristic bundle.mode bundle.version checkout.defaultremote checkout.guess checkout.thresholdforparallelism
checkout.workers clean.requireforce clone.defaultremotename clone.filtersubmodules clone.rejectshallow color.advice color.advice.hint
color.blame.highlightrecent color.blame.repeatedlines color.branch color.branch.current color.branch.local color.branch.plain color.branch.remote
color.branch.reset color.branch.upstream color.branch.worktree color.decorate.branch color.decorate.grafted color.decorate.head
color.decorate.remotebranch color.decorate.stash color.decorate.tag color.diff color.diff.commit color.diff.context color.diff.contextbold
color.diff.contextdimmed color.diff.frag color.diff.func color.diff.meta color.diff.new color.diff.newbold color.diff.newdimmed color.diff.newmoved
color.diff.newmovedalternative color.diff.newmovedalternativedimmed color.diff.newmoveddimmed color.diff.old color.diff.oldbold color.diff.olddimmed
color.diff.oldmoved color.diff.oldmovedalternative color.diff.oldmovedalternativedimmed color.diff.oldmoveddimmed color.diff.plain
color.diff.whitespace color.grep color.grep.column color.grep.context color.grep.filename color.grep.function color.grep.linenumber color.grep.match
color.grep.matchcontext color.grep.matchselected color.grep.selected color.grep.separator color.interactive color.interactive.error
color.interactive.header color.interactive.help color.interactive.plain color.interactive.prompt color.interactive.reset color.pager color.push
color.push.error color.remote color.remote.error color.remote.hint color.remote.success color.remote.warning color.showbranch color.status
color.status.added color.status.branch color.status.changed color.status.header color.status.localbranch color.status.nobranch
color.status.remotebranch color.status.unmerged color.status.untracked color.status.updated color.transport color.transport.rejected color.ui
column.branch column.clean column.status column.tag column.ui commit.cleanup commit.gpgsign commit.status commit.template commit.verbose
commitgraph.generationversion commitgraph.maxnewfilters commitgraph.readchangedpaths committer.email committer.name completion.commands core.abbrev
core.alternaterefscommand core.alternaterefsprefixes core.askpass core.attributesfile core.autocrlf core.bare core.bigfilethreshold
core.checkroundtripencoding core.checkstat core.commentchar core.commitgraph core.compression core.createobject core.deltabasecachelimit core.editor
core.eol core.excludesfile core.filemode core.filesreflocktimeout core.fsmonitor core.fsmonitorhookversion core.fsync core.fsyncmethod
core.fsyncobjectfiles core.gitproxy core.hidedotfiles core.hookspath core.ignorecase core.ignorestat core.logallrefupdates core.loosecompression
core.maxtreedepth core.multipackindex core.notesref core.packedgitlimit core.packedgitwindowsize core.packedrefstimeout core.pager
core.precomposeunicode core.prefersymlinkrefs core.preloadindex core.protecthfs core.protectntfs core.quotepath core.repositoryformatversion
core.restrictinheritedhandles core.safecrlf core.sharedrepository core.sparsecheckout core.sparsecheckoutcone core.splitindex core.sshcommand
core.symlinks core.trustctime core.unsetenvvars core.untrackedcache core.usereplacerefs core.warnambiguousrefs core.whitespace core.worktree
credential.helper credential.protectprotocol credential.sanitizeprompt credential.usehttppath credential.username credentialcache.ignoresighup
credentialstore.locktimeoutms diff.algorithm diff.autorefreshindex diff.colormoved diff.colormovedws diff.context diff.dirstat diff.external
diff.guitool diff.ignoresubmodules diff.indentheuristic diff.interhunkcontext diff.mnemonicprefix diff.noprefix diff.orderfile diff.relative
diff.renamelimit diff.renames diff.statgraphwidth diff.statnamewidth diff.submodule diff.suppressblankempty diff.tool diff.wordregex
diff.wserrorhighlight difftool.guidefault difftool.prompt difftool.trustexitcode extensions.objectformat extensions.worktreeconfig
fastimport.unpacklimit feature.experimental feature.manyfiles fetch.bundlecreationtoken fetch.bundleuri fetch.fsck.skiplist fetch.fsckobjects
fetch.negotiationalgorithm fetch.output fetch.parallel fetch.prune fetch.prunetags fetch.recursesubmodules fetch.showforcedupdates fetch.unpacklimit
fetch.writecommitgraph format.attach format.cc format.coverfromdescription format.coverletter format.encodeemailheaders format.filenamemaxlength
format.forceinbodyfrom format.from format.headers format.mboxrd format.noprefix format.notes format.numbered format.outputdirectory format.pretty
format.signature format.signaturefile format.signoff format.subjectprefix format.suffix format.thread format.to format.useautobase fsck.baddate
fsck.baddateoverflow fsck.bademail fsck.badfilemode fsck.badname fsck.badobjectsha1 fsck.badparentsha1 fsck.badtagname fsck.badtimezone fsck.badtree
fsck.badtreesha1 fsck.badtype fsck.duplicateentries fsck.emptyname fsck.extraheaderentry fsck.fullpathname fsck.gitattributesblob
fsck.gitattributeslarge fsck.gitattributeslinelength fsck.gitattributesmissing fsck.gitattributessymlink fsck.gitignoresymlink fsck.gitmodulesblob
fsck.gitmoduleslarge fsck.gitmodulesmissing fsck.gitmodulesname fsck.gitmodulesparse fsck.gitmodulespath fsck.gitmodulessymlink fsck.gitmodulesupdate
fsck.gitmodulesurl fsck.hasdot fsck.hasdotdot fsck.hasdotgit fsck.largepathname fsck.mailmapsymlink fsck.missingauthor fsck.missingcommitter
fsck.missingemail fsck.missingnamebeforeemail fsck.missingobject fsck.missingspacebeforedate fsck.missingspacebeforeemail fsck.missingtag
fsck.missingtagentry fsck.missingtaggerentry fsck.missingtree fsck.missingtype fsck.missingtypeentry fsck.multipleauthors fsck.nulincommit
fsck.nulinheader fsck.nullsha1 fsck.skiplist fsck.treenotsorted fsck.unknowntype fsck.unterminatedheader fsck.zeropaddeddate fsck.zeropaddedfilemode
fsmonitor.allowremote fsmonitor.socketdir gc.aggressivedepth gc.aggressivewindow gc.auto gc.autodetach gc.autopacklimit gc.bigpackthreshold
gc.cruftpacks gc.logexpiry gc.maxcruftsize gc.packrefs gc.pruneexpire gc.recentobjectshook gc.reflogexpire gc.reflogexpireunreachable gc.repackfilter
gc.repackfilterto gc.rerereresolved gc.rerereunresolved gc.worktreepruneexpire gc.writecommitgraph gitcvs.allbinary gitcvs.commitmsgannotation
gitcvs.dbdriver gitcvs.dbname gitcvs.dbpass gitcvs.dbtablenameprefix gitcvs.dbuser gitcvs.enabled gitcvs.logfile gitcvs.usecrlfattr gitweb.avatar
gitweb.blame gitweb.category gitweb.description gitweb.grep gitweb.highlight gitweb.owner gitweb.patches gitweb.pickaxe gitweb.remote_heads
gitweb.showsizes gitweb.snapshot gitweb.url gpg.format gpg.mintrustlevel gpg.program gpg.ssh.allowedsignersfile gpg.ssh.defaultkeycommand
gpg.ssh.revocationfile grep.column grep.extendedregexp grep.fallbacktonoindex grep.fullname grep.linenumber grep.patterntype grep.threads
gui.blamehistoryctx gui.commitmsgwidth gui.copyblamethreshold gui.diffcontext gui.displayuntracked gui.encoding gui.fastcopyblame
gui.matchtrackingbranch gui.newbranchtemplate gui.pruneduringfetch gui.spellingdictionary gui.trustmtime help.autocorrect help.browser help.format
help.htmlpath http.cookiefile http.curloptresolve http.delegation http.emptyauth http.extraheader http.followredirects http.lowspeedlimit
http.lowspeedtime http.maxrequests http.minsessions http.noepsv http.pinnedpubkey http.postbuffer http.proxy http.proxyauthmethod http.proxysslcainfo
http.proxysslcert http.proxysslcertpasswordprotected http.proxysslkey http.savecookies http.schannelcheckrevoke http.schannelusesslcainfo
http.sslbackend http.sslcainfo http.sslcapath http.sslcert http.sslcertpasswordprotected http.sslcipherlist http.sslkey http.ssltry http.sslverify
http.sslversion http.useragent http.version i18n.commitencoding i18n.logoutputencoding imap.authmethod imap.folder imap.host imap.pass imap.port
imap.preformattedhtml imap.sslverify imap.tunnel imap.user include.path index.recordendofindexentries index.recordoffsettable index.skiphash
index.sparse index.threads index.version init.defaultbranch init.templatedir instaweb.browser instaweb.httpd instaweb.local instaweb.modulepath
instaweb.port interactive.difffilter interactive.singlekey log.abbrevcommit log.date log.decorate log.diffmerges log.excludedecoration log.follow
log.graphcolors log.initialdecorationset log.mailmap log.showroot log.showsignature lsrefs.unborn mailinfo.scissors mailmap.blob mailmap.file
maintenance.auto maintenance.commit-graph.auto maintenance.incremental-repack.auto maintenance.loose-objects.auto maintenance.strategy man.viewer
merge.autostash merge.branchdesc merge.conflictstyle merge.defaulttoupstream merge.directoryrenames merge.ff merge.guitool merge.log merge.renamelimit
merge.renames merge.renormalize merge.stat merge.suppressdest merge.tool merge.verbosity merge.verifysignatures mergetool.guidefault
mergetool.hideresolved mergetool.keepbackup mergetool.keeptemporaries mergetool.meld.hasoutput mergetool.meld.useautomerge mergetool.prompt
mergetool.vimdiff.layout mergetool.writetotemp notes.displayref notes.mergestrategy notes.rewritemode notes.rewriteref pack.allowpackreuse
pack.compression pack.deltacachelimit pack.deltacachesize pack.depth pack.indexversion pack.island pack.islandcore pack.packsizelimit
pack.preferbitmaptips pack.readreverseindex pack.threads pack.usebitmapboundarytraversal pack.usebitmaps pack.usesparse pack.window pack.windowmemory
pack.writebitmaphashcache pack.writebitmaplookuptable pack.writereverseindex protocol.allow protocol.version pull.ff pull.octopus pull.rebase
pull.twohead push.autosetupremote push.default push.followtags push.gpgsign push.negotiate push.pushoption push.recursesubmodules push.usebitmaps
push.useforceifincludes rebase.abbreviatecommands rebase.autosquash rebase.autostash rebase.backend rebase.forkpoint rebase.instructionformat
rebase.maxlabellength rebase.missingcommitscheck rebase.rebasemerges rebase.reschedulefailedexec rebase.stat rebase.updaterefs receive.advertiseatomic
receive.advertisepushoptions receive.autogc receive.certnonceseed receive.certnonceslop receive.denycurrentbranch receive.denydeletecurrent
receive.denydeletes receive.denynonfastforwards receive.fsck.baddate receive.fsck.baddateoverflow receive.fsck.bademail receive.fsck.badfilemode
receive.fsck.badname receive.fsck.badobjectsha1 receive.fsck.badparentsha1 receive.fsck.badtagname receive.fsck.badtimezone receive.fsck.badtree
receive.fsck.badtreesha1 receive.fsck.badtype receive.fsck.duplicateentries receive.fsck.emptyname receive.fsck.extraheaderentry
receive.fsck.fullpathname receive.fsck.gitattributesblob receive.fsck.gitattributeslarge receive.fsck.gitattributeslinelength
receive.fsck.gitattributesmissing receive.fsck.gitattributessymlink receive.fsck.gitignoresymlink receive.fsck.gitmodulesblob
receive.fsck.gitmoduleslarge receive.fsck.gitmodulesmissing receive.fsck.gitmodulesname receive.fsck.gitmodulesparse receive.fsck.gitmodulespath
receive.fsck.gitmodulessymlink receive.fsck.gitmodulesupdate receive.fsck.gitmodulesurl receive.fsck.hasdot receive.fsck.hasdotdot
receive.fsck.hasdotgit receive.fsck.largepathname receive.fsck.mailmapsymlink receive.fsck.missingauthor receive.fsck.missingcommitter
receive.fsck.missingemail receive.fsck.missingnamebeforeemail receive.fsck.missingobject receive.fsck.missingspacebeforedate
receive.fsck.missingspacebeforeemail receive.fsck.missingtag receive.fsck.missingtagentry receive.fsck.missingtaggerentry receive.fsck.missingtree
receive.fsck.missingtype receive.fsck.missingtypeentry receive.fsck.multipleauthors receive.fsck.nulincommit receive.fsck.nulinheader
receive.fsck.nullsha1 receive.fsck.skiplist receive.fsck.treenotsorted receive.fsck.unknowntype receive.fsck.unterminatedheader
receive.fsck.zeropaddeddate receive.fsck.zeropaddedfilemode receive.fsckobjects receive.hiderefs receive.keepalive receive.maxinputsize
receive.procreceiverefs receive.shallowupdate receive.unpacklimit receive.updateserverinfo remote.pushdefault repack.cruftdepth repack.cruftthreads
repack.cruftwindow repack.cruftwindowmemory repack.packkeptobjects repack.updateserverinfo repack.usedeltabaseoffset repack.usedeltaislands
repack.writebitmaps rerere.autoupdate rerere.enabled revert.reference safe.barerepository safe.directory sendemail.aliasesfile sendemail.aliasfiletype
sendemail.annotate sendemail.bcc sendemail.cc sendemail.cccmd sendemail.chainreplyto sendemail.confirm sendemail.envelopesender
sendemail.forbidsendmailvariables sendemail.from sendemail.headercmd sendemail.identity sendemail.multiedit sendemail.signedoffbycc
sendemail.smtpbatchsize sendemail.smtpdomain sendemail.smtpencryption sendemail.smtppass sendemail.smtprelogindelay sendemail.smtpserver
sendemail.smtpserveroption sendemail.smtpserverport sendemail.smtpsslcertpath sendemail.smtpuser sendemail.suppresscc sendemail.suppressfrom
sendemail.thread sendemail.to sendemail.tocmd sendemail.transferencoding sendemail.validate sendemail.xmailer sequence.editor showbranch.default
sparse.expectfilesoutsideofpatterns splitindex.maxpercentchange splitindex.sharedindexexpire ssh.variant stash.showincludeuntracked stash.showpatch
stash.showstat status.aheadbehind status.branch status.displaycommentprefix status.relativepaths status.renamelimit status.renames status.short
status.showstash status.showuntrackedfiles status.submodulesummary submodule.active submodule.alternateerrorstrategy submodule.alternatelocation
submodule.fetchjobs submodule.propagatebranches submodule.recurse tag.forcesignannotated tag.gpgsign tag.sort tar.umask trace2.configparams
trace2.destinationdebug trace2.envvars trace2.eventbrief trace2.eventnesting trace2.eventtarget trace2.maxfiles trace2.normalbrief trace2.normaltarget
trace2.perfbrief trace2.perftarget transfer.advertisesid transfer.bundleuri transfer.credentialsinurl transfer.fsckobjects transfer.hiderefs
transfer.unpacklimit uploadarchive.allowunreachable uploadpack.allowanysha1inwant uploadpack.allowfilter uploadpack.allowreachablesha1inwant
uploadpack.allowrefinwant uploadpack.allowtipsha1inwant uploadpack.hiderefs uploadpack.keepalive uploadpack.packobjectshook uploadpackfilter.allow
uploadpackfilter.tree.maxdepth user.email user.name user.signingkey user.useconfigonly versionsort.suffix web.browser worktree.guessremote
`.trim().split(/\s+/));

const ZLIB_REASONS: ReadonlySet<string> = new Set(["incorrect header check", "incorrect data check", "incorrect length check", "invalid block type", "invalid stored block lengths", "invalid code lengths set", "invalid distance code", "invalid distance too far back", "invalid literal/length code", "unknown compression method", "invalid window size"]);
const OWN_ARGUMENT = /^(?:HEAD(?:\^\{commit\})?|[0-9a-f]{40}|[0-9a-f]{64})$/;

function fileKind(path: string, known: ReadonlySet<string>): string {
  if (known.has(path)) return path;
  if (/(?:^|\/)objects\/pack\/[^/]*\.pack$/.test(path)) return "(pack)";
  if (/(?:^|\/)objects\/pack\/[^/]*\.idx$/.test(path)) return "(pack index)";
  return /(?:^|\/)objects\/[0-9a-f]{2}\/[0-9a-f]+$/.test(path) ? "(loose object)" : "(local path)";
}

// The method names ssh itself has. The server sends the list, so one holding any other entry is withheld whole.
const SSH_METHODS: ReadonlySet<string> = new Set(["publickey", "password", "keyboard-interactive", "hostbased", "gssapi-with-mic", "gssapi-keyex", "none"]);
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
  any: (text) => text,
  fixed: (text) => (PUSH_FIXED.has(text) ? text : undefined),
  methods: (text) => (text.split(",").every((method) => SSH_METHODS.has(method)) ? text : "[withheld]"),
};

// Fixed words and slot names, in turn: ["bad object ", "own", ""].
const inParts = (message: string): string[] => message.split(/\{(value|path|key|own|int|unit|reason|zlib|any|fixed|methods)\}/);
const WORDINGS = MESSAGES.map(inParts);
const PUSH_WORDINGS = PUSH_MESSAGES.map(inParts);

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

/**
 * asWording on a line that was trimmed: git's message can end in an empty slot (a blank line of `.git/packed-refs`), and
 * the space before it went with the trim.
 */
function asPrinted(parts: readonly string[], text: string, known: ReadonlySet<string>, whole: boolean): string | undefined {
  const printed = asWording(parts, text, known, whole);
  if (printed !== undefined || parts.length < 3 || parts.at(-1) !== "") return printed;
  const before = parts.at(-3)!;
  return before.endsWith(" ") && text.endsWith(before.trimEnd()) ? asWording(parts, `${text} `, known, whole) : undefined;
}

const SEVERITY = /^(?:fatal|error|warning): /;

/**
 * `git <command>`'s stderr as Harvey may print it: its first line, or when that is none of the wordings, the first later
 * one that is.
 */
export function withoutClientText(stderr: string, known: ReadonlySet<string>, command: string): string {
  const lines = stderr.split("\n").map((each) => each.trim()).filter(Boolean);
  if (lines.length === 0) return "";
  // A key is taken as git's own only when no line after it lacks a severity word.
  let continued = lines.length;
  while (continued > 0 && SEVERITY.test(lines[continued - 1]!)) continued--;
  for (const [at, line] of lines.entries()) {
    const severity = SEVERITY.exec(line)?.[0] ?? "";
    const text = line.slice(severity.length);
    for (const parts of WORDINGS) {
      const printed = asPrinted(parts, text, known, at + 1 >= continued);
      if (printed !== undefined) return `${severity}${printed}`;
    }
  }
  return `${SEVERITY.exec(lines[0]!)?.[0] ?? "fatal: "}git ${command} gave a message Harvey does not print, because it can quote files the client wrote`;
}

const REF_STATUS = /^! \[(?:rejected|remote rejected|remote failure)\] +[0-9a-f]{40,64} -> [^ ]+ \(/;
const NOTHING_KNOWN: ReadonlySet<string> = new Set();

// ssh's refused login begins with the URL's user part, which can read as a `remote:` line.
const LOGIN_REFUSED = inParts("{value}: Permission denied ({methods}).");

/** One trimmed line of a failed push's stderr as Harvey may print it, or undefined when it is not to be printed. */
export function pushLineWithoutClientText(line: string): string | undefined {
  const refused = asPrinted(LOGIN_REFUSED, line, NOTHING_KNOWN, true);
  if (refused !== undefined) return refused;
  if (line.startsWith("remote:") || (REF_STATUS.test(line) && line.endsWith(")"))) return line;
  for (const parts of PUSH_WORDINGS) {
    const printed = asPrinted(parts, line, NOTHING_KNOWN, true);
    if (printed !== undefined) return printed;
  }
  return undefined;
}

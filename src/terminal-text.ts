import { homedir, tmpdir } from "node:os";
import { realpathSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Finding } from "./findings.js";
import { stripTerminalControls } from "./terminal-controls.js";

// GitLab #1593: text a child process wrote for a TERMINAL reached the client's Module coverage table.
// A probe that failed quoted the child's output into its coverage reason, and gitleaks prints an
// ASCII-art banner and wraps every log line in ANSI colour codes. Quoted raw, both were rendered
// faithfully into report.html; and the 200-character HEAD cut kept the banner while dropping the
// lines that said why the child stopped.

// Box drawing, block elements and geometric shapes (U+2500–U+25FF): gitleaks's banner, Semgrep's
// boxed headers, progress bars. A line carrying one is decoration, not a diagnostic.
const DECORATION = /[\u2500-\u25ff]/;

// run-audit's per-run capture directory is `mkdtemp(<tmpdir>/harvey-audit-)`: a random name, and a file
// inside it that is `M3.json` in one run and `M3.invocation-2.json` in a retaining one. A child that
// echoes its `--out` path (hotspot-scan does) or a probe that names the artifact it could not find
// would put that run-unique path into a client-facing reason, so the same failure read differently on
// every run and the elided-prefix count moved with the path's length (GitLab #1723).
const CAPTURE_ARTIFACT_PATH = /\S*\/harvey-audit-[A-Za-z0-9]{6}\/\S*/g;

// GitLab #2155: a child's stack (Node's EACCES on an unreadable file) names the operator's absolute target path and a
// run-unique scratch directory (`/private/var/folders/.../T/harvey-scan-scope-kMWDBG/src/locked.ts`). The audit target
// root becomes `<target>`, and a `harvey-*` directory directly under the temp directory becomes `<tmp>/<its name>`, the
// six random characters mkdtemp appends written `*`, so the same failure reads the same on every run and the path inside
// the target, which says what failed, stays. The temp directory is os.tmpdir(), its /private form on macOS, /tmp, and
// the short one probe children get under a long one (`/tmp/hv-<uid>`, socket-safe-tmpdir.ts).
const PATH_BEFORE = String.raw`(?<![\w.~/\\-])`;
// GitLab #3472: a period ends a path only when nothing of a longer name follows it (`<root>.` closing a sentence, never `<root>.bak`).
const PATH_AFTER = String.raw`(?=[/\\\s'"\`:,;)\]}>]|\.+(?![\w.~-])|$)`;
// A path written as a URL is replaced with its scheme; a `file://` URL of any other path stays as written.
const FILE_SCHEME = "(?:file://)?";
const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const withoutTrailingSlash = (path: string): string => (path.length > 1 ? path.replace(/\/+$/, "") : path);
// macOS's /var and /tmp are links into /private, and a child that resolved a path prints the long form.
const privateForms = (path: string): string[] => {
  if (/^\/(?:var|tmp)(?:\/|$)/.test(path)) return [path, `/private${path}`];
  return /^\/private\/(?:var|tmp)(?:\/|$)/.test(path) ? [path, path.slice("/private".length)] : [path];
};
const TEMP_ROOTS = [...new Set([withoutTrailingSlash(tmpdir()), "/tmp"].flatMap(privateForms))].sort((a, b) => b.length - a.length);
const SCRATCH_PATH = new RegExp(`${PATH_BEFORE}${FILE_SCHEME}(?:${TEMP_ROOTS.map(escapeRegExp).join("|")})(?:/hv-\\d+)?/(harvey-(?:[A-Za-z0-9._-]*[A-Za-z0-9_-])?)${PATH_AFTER}`, "gm");

// A child's stack frames name Harvey's own checkout (`at resolveScanScope (/Users/<operator>/.../src/scan/scan-scope.ts)`),
// which is the operator's path too: it is written `<harvey>`.
const HARVEY_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
/** A folder as the run knows it: one path, or every spelling of it (see pathSpellings). */
type PathRoots = string | readonly string[];
// GitLab #3432 (287-R1-1): a child's output reaches a record with the home folder already written `~` (homeAsTilde), before
// run-audit knows the checkout root, so a folder under the home folder is matched in that spelling too.
const tildeForms = (path: string): string[] => pathSpellings(homedir()).flatMap((home) => (path.startsWith(`${home}/`) ? [`~${path.slice(home.length)}`] : []));
/** Every way a child can write a folder, longest first. */
const folderForms = (roots: PathRoots): string[] => {
  const written = (typeof roots === "string" ? [roots] : roots).map(withoutTrailingSlash).filter((path) => path.length > 1).flatMap(privateForms);
  // GitLab #3472: a `file://` URL percent-encodes the folder's spaces and other characters.
  return [...new Set(written.flatMap((path) => [path, ...tildeForms(path), ...(isAbsolute(path) ? [pathToFileURL(path).pathname] : [])]))].sort((a, b) => b.length - a.length);
};
const rootPattern = (roots: PathRoots): RegExp | undefined => {
  const forms = folderForms(roots);
  if (forms.length === 0) return undefined;
  return new RegExp(`${PATH_BEFORE}${FILE_SCHEME}(?:${forms.map(escapeRegExp).join("|")})${PATH_AFTER}`, "gm");
};

/**
 * Every absolute spelling the run can quote a folder by: as given, as `path.resolve` writes it (a relative path, a
 * trailing slash, `..` steps) and as its real path (a symlinked parent, a symlink that is the folder, macOS's /var and
 * /private/var). A probe quotes the spelling it was handed, so a rewrite that knows one leaves the others.
 */
export function pathSpellings(path: string): string[] {
  const forms = [path, resolve(path)];
  try { forms.push(realpathSync.native(path)); } catch { /* a folder that is gone has the spellings it was given */ }
  return [...new Set(forms.filter((form) => isAbsolute(form)).map(withoutTrailingSlash))];
}
const HARVEY_PATH = rootPattern(HARVEY_ROOT);
// An actual argument: the flag at the start of a line or after whitespace, then `=` or whitespace and a value that begins like an
// absolute path. The value runs to the next sentence boundary (`; `, `. `, ` [`, a line end), the nearest end that can be proved:
// a path holds any character, so a value is never taken to end at its first space.
const CHECKOUT_ROOT_ARGUMENT = /(^|\s)(--checkout-root(?:=|\s+))(?:\/|~|<tmp>\/|[A-Za-z]:[\\/])[^\n]*?(?=[;.]\s|\s\[|$)/gm;

/** What a call knows about the checkout folder. Nothing withholds unless it is set. */
interface RunPathOptions {
  /**
   * Set only by an assembly of a bundle that carries no record of the checkout (one retained before the record). Its texts
   * hold the command as it ran, so the value of a `--checkout-root` argument is replaced by a placeholder. A run, and a
   * bundle with the record, write the checkout by exact string and never withhold.
   */
  checkoutNotRecorded?: boolean;
}

/**
 * Absolute target, checkout, Harvey and scratch paths in a child's output, made stable and target-relative (GitLab #2155).
 * The checkout root (run-audit's `--checkout-root`) is the client's repository folder above the target, written
 * `<checkout>`, so the folders above the target are not the operator's layout in front of the client (GitLab #2538).
 */
export function relativizeRunPaths(text: string, targetRoot?: PathRoots, checkoutRoot?: PathRoots, options: RunPathOptions = {}): string {
  let out = text;
  // GitLab #3454: a root typed in another letter case names the folder a child writes by its disk spelling, so every absolute root is read through pathSpellings.
  const spelled = (roots: PathRoots): string[] => (typeof roots === "string" ? [roots] : roots).flatMap((root) => (isAbsolute(root) ? pathSpellings(root) : [root]));
  const target = targetRoot === undefined ? undefined : rootPattern(spelled(targetRoot));
  if (target) out = out.replace(target, "<target>");
  const checkout = checkoutRoot === undefined ? undefined : rootPattern(spelled(checkoutRoot));
  if (checkout) out = out.replace(checkout, "<checkout>");
  if (options.checkoutNotRecorded === true) out = out.replace(CHECKOUT_ROOT_ARGUMENT, "$1$2<checkout, path withheld: the bundle predates the checkout record>");
  if (HARVEY_PATH) out = out.replace(HARVEY_PATH, "<harvey>");
  return out.replace(SCRATCH_PATH, (_match, name: string) => `<tmp>/${name.replace(/-[A-Za-z0-9]{6}$/, "-*")}`);
}

/**
 * A child's output as M2 quotes it into a finding (GitLab #3432): the audited folders in every spelling, written
 * relativizeRunPaths's way, then the home folder as `~`. A `file://` URL is read as its path. Applied before any cut.
 */
export function relativizeChildOutput(output: string, targetRoot: string, checkoutRoot?: string): string {
  const paths = output.replace(/file:\/\/(?=\/)/g, "");
  return homeAsTilde(relativizeRunPaths(paths, pathSpellings(targetRoot), checkoutRoot === undefined ? undefined : pathSpellings(checkoutRoot)));
}

// A folder a quote's cut split (GitLab #3472) is what stands right before the `…`, when it is the start of a folder the run
// knows. A start no longer than the folder's first segment names nothing of this machine and stays, so a closing tag or a
// slash in a sentence is never taken for one. The boundary before it is PATH_BEFORE's, plus `<`.
// GitLab #3556: it is also a whole temp folder and the start of a Harvey scratch name under it (SCRATCH_PATH's shape), which
// the scratch rewrite does not match before a `…`. A one-segment temp folder (`/tmp`) is left to the rule above.
const SPLIT_SCRATCH = /^\/(?:hv-\d+\/)?(?:harvey-[A-Za-z0-9._-]*|h(?:a(?:r(?:v(?:ey?)?)?)?|v(?:-\d*)?)?)?$/;
const BEFORE_SPLIT_FOLDER = /(?:^|[^\w.~<\\/-])(?:file:\/\/)?$/;
function withoutSplitFolder(text: string, forms: readonly string[], tempForms: readonly string[]): string {
  let out = "";
  let copied = 0;
  for (let cut = text.indexOf("…"); cut >= 0; cut = text.indexOf("…", cut + 1)) {
    let split = 0;
    for (const form of forms) {
      const firstSegment = form.indexOf("/", 1) + 1;
      for (let length = Math.min(form.length, cut - copied); length > split && (length === form.length || (firstSegment > 0 && length > firstSegment)); length--) {
        if (text.startsWith(form.slice(0, length), cut - length) && BEFORE_SPLIT_FOLDER.test(text.slice(Math.max(0, cut - length - 8), cut - length))) split = length;
      }
    }
    for (const form of tempForms) {
      if (form.indexOf("/", 1) < 0) continue;
      const at = text.lastIndexOf(form, cut - form.length);
      if (at >= copied && cut - at > split && SPLIT_SCRATCH.test(text.slice(at + form.length, cut)) && BEFORE_SPLIT_FOLDER.test(text.slice(Math.max(0, at - 8), at))) split = cut - at;
    }
    if (split === 0) continue;
    const start = cut - split;
    out += text.slice(copied, text.startsWith("file://", start - 7) ? start - 7 : start);
    copied = cut;
  }
  return out + text.slice(copied);
}

/**
 * The findings a probe wrote, with the operator's folders in their prose written relativizeRunPaths's way and the home
 * folder as `~` (GitLab #3472): a probe quotes what the app and its services answered, and an answer can name them.
 * `location` is left as written: for a probe it is a URL or a table. A `file://` URL of any other path stays too. A folder
 * a quote's cut split is dropped (cutQuote): only here are the folders known.
 */
export function relativizeFindingProse(findings: readonly Finding[], targetRoot: string, checkoutRoot?: string): Finding[] {
  const target = pathSpellings(targetRoot);
  const checkout = checkoutRoot === undefined ? undefined : pathSpellings(checkoutRoot);
  const forms = folderForms([...target, ...(checkout ?? []), ...pathSpellings(homedir()), ...TEMP_ROOTS, HARVEY_ROOT]);
  const tempForms = folderForms(TEMP_ROOTS);
  // The findings are read back from the probe's JSON file, so a field is rewritten only when it holds text.
  const written = (text: string): string => (typeof text === "string" ? homeAsTilde(relativizeRunPaths(withoutSplitFolder(text, forms, tempForms), target, checkout)) : text);
  return findings.map((f) => ({ ...f, title: written(f.title), evidence: written(f.evidence), impact: written(f.impact) }));
}

/** The first `limit` characters of an answer a probe quotes, a cut one ending in `…` (relativizeFindingProse reads it). */
export function cutQuote(text: string, limit: number): string {
  return text.length <= limit ? text : `${text.slice(0, limit)}…`;
}

/** Every spelling of the operator's home folder written `~`. */
export function homeAsTilde(text: string): string {
  const home = rootPattern(pathSpellings(homedir()));
  return home ? text.replace(home, "~") : text;
}

/** `value` with every string in it (not its keys) written by relativizeRunPaths, so a document holds no operator path. */
export function relativizeRunPathsDeep<T>(value: T, targetRoot?: PathRoots, checkoutRoot?: PathRoots, options: RunPathOptions = {}): T {
  if (typeof value === "string") return relativizeRunPaths(value, targetRoot, checkoutRoot, options) as T;
  if (Array.isArray(value)) return value.map((item) => relativizeRunPathsDeep(item, targetRoot, checkoutRoot, options)) as T;
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, relativizeRunPathsDeep(item, targetRoot, checkoutRoot, options)])) as T;
  }
  return value;
}

/** A child's output with its escapes removed and its paths as childOutputExcerpt writes them, its lines still apart. */
export function childOutputText(output: string, targetRoot?: string): string {
  return relativizeRunPaths(stripTerminalControls(output).replace(CAPTURE_ARTIFACT_PATH, "<capture artifact>"), targetRoot);
}

/**
 * A child's output, made fit to quote in a client-facing reason: escapes and decoration lines
 * removed, run-unique capture paths named only as `<capture artifact>`, the target root and temp
 * scratch paths written relativizeRunPaths's stable way, lines joined with ` | `, and
 * — when it is longer than `limit` — the TAIL kept, because a child's last lines are where it says
 * why it stopped. The cut is stated, never silent.
 */
export function childOutputExcerpt(output: string, limit = 200, targetRoot?: string): string {
  return joinedExcerpt(childOutputText(output, targetRoot), limit);
}
/** What childOutputExcerpt keeps of a text childOutputText has already written. */
export function joinedExcerpt(written: string, limit = 200): string {
  const text = written
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !DECORATION.test(line))
    .join(" | ");
  if (text.length <= limit) return text;
  return `[${text.length - limit} earlier characters elided] …${text.slice(-limit)}`;
}

/**
 * childOutputText for an error that names paths: every spelling of each of `targets`, then of the home folder, is replaced.
 * It is cut only after that (childOutputExcerpt), so a cut never leaves part of a path the replacement would have matched.
 */
export function clientPathText(message: string, targets: readonly string[]): string {
  let out = message;
  for (const [roots, placeholder] of [[targets, "<target>"], [[homedir()], "~"]] as const) {
    const pattern = rootPattern(roots.flatMap(pathSpellings));
    if (pattern) out = out.replace(pattern, placeholder);
  }
  return childOutputText(out);
}

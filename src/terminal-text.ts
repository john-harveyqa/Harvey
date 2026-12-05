import { realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

// GitLab #1593: text a child process wrote for a TERMINAL reached the client's Module coverage table.
// A probe that failed quoted the child's output into its coverage reason, and gitleaks prints an
// ASCII-art banner and wraps every log line in ANSI colour codes. Quoted raw, both were rendered
// faithfully into report.html; and the 200-character HEAD cut kept the banner while dropping the
// lines that said why the child stopped.

// CSI (`ESC [ … final`), OSC (`ESC ] … BEL|ST`) and the two-byte escapes.
// eslint-disable-next-line no-control-regex -- matching escape sequences is this module's job
const ANSI_ESCAPE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])/g;
// Every other C0 control except tab and newline, plus DEL. `\r` goes too: a progress bar redraws
// a line with it, and a report cell is not a terminal.
// eslint-disable-next-line no-control-regex -- matching control characters is this module's job
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/g;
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
// A sentence's full stop after the path ends it too (`... receipt under <root>.`, 449 round 1), but not a dot that
// continues a name (`<root>.bak`).
const PATH_AFTER = String.raw`(?=[/\\\s'"\`:,;)\]}>]|\.(?:\s|$)|$)`;
const escapeRegExp = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const withoutTrailingSlash = (path: string): string => (path.length > 1 ? path.replace(/\/+$/, "") : path);
// macOS's /var and /tmp are links into /private, and a child that resolved a path prints the long form.
const privateForms = (path: string): string[] => {
  if (/^\/(?:var|tmp)(?:\/|$)/.test(path)) return [path, `/private${path}`];
  return /^\/private\/(?:var|tmp)(?:\/|$)/.test(path) ? [path, path.slice("/private".length)] : [path];
};
const TEMP_ROOTS = [...new Set([withoutTrailingSlash(tmpdir()), "/tmp"].flatMap(privateForms))].sort((a, b) => b.length - a.length);
const SCRATCH_PATH = new RegExp(`${PATH_BEFORE}(?:${TEMP_ROOTS.map(escapeRegExp).join("|")})(?:/hv-\\d+)?/(harvey-[A-Za-z0-9._-]*)${PATH_AFTER}`, "gm");

// A child's stack frames name Harvey's own checkout (`at resolveScanScope (/Users/<operator>/.../src/scan/scan-scope.ts)`),
// which is the operator's path too: it is written `<harvey>`.
const HARVEY_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
// GitLab #2502 (449 round 1): a root given through a link is also written as the path the link resolves to, which is
// what a child that resolved it prints.
const rootForms = (path: string): string[] => {
  let real: string | undefined;
  try {
    real = withoutTrailingSlash(realpathSync(path));
  } catch {
    real = undefined;
  }
  return [...new Set([path, ...(real !== undefined && real.length > 1 ? [real] : [])].flatMap(privateForms))];
};
const rootPattern = (root: string): RegExp | undefined => {
  const path = withoutTrailingSlash(root);
  if (path.length <= 1) return undefined;
  return new RegExp(`${PATH_BEFORE}(?:${rootForms(path).sort((a, b) => b.length - a.length).map(escapeRegExp).join("|")})${PATH_AFTER}`, "gm");
};
const HARVEY_PATH = rootPattern(HARVEY_ROOT);

/**
 * Absolute target, Harvey and scratch paths in a child's output, made stable and target-relative (GitLab #2155). A
 * run-unique capture path is named `<capture artifact>` first (GitLab #1723): its rule needs the six random characters
 * the scratch rewrite below writes `*`, so on any later step it no longer matched (449-R2-1).
 */
export function relativizeRunPaths(text: string, targetRoot?: string): string {
  let out = text.replace(CAPTURE_ARTIFACT_PATH, "<capture artifact>");
  const target = targetRoot === undefined ? undefined : rootPattern(targetRoot);
  if (target) out = out.replace(target, "<target>");
  if (HARVEY_PATH) out = out.replace(HARVEY_PATH, "<harvey>");
  return out.replace(SCRATCH_PATH, (_match, name: string) => `<tmp>/${name.replace(/-[A-Za-z0-9]{6}$/, "-*")}`);
}

/**
 * GitLab #2502 (449-R1-1, 449-S1-1): a client reason's run paths are written before its held values are hidden. Hidden
 * first, a held value inside the operator's checkout path (the folder `acme-postgres-svc` while the local Supabase
 * password `postgres` is held) broke the root, the rewrite no longer matched it, and the folders above the target
 * printed. Rewritten first, a held value inside the root goes with it. A held value the text holds that meets a path
 * the rewrite replaces and is not part of the target root (it holds the root, or runs across a rewritten path's edge)
 * would be split by rewriting first, so it is hidden whole first, and the rest is then written and left for the
 * caller to hide (449-R2-2: hiding every value first broke a root that holds a held word). Undefined when that still
 * leaves such a value: the caller hides first, as before. A value that runs across the root's edge is hidden whole
 * with the part of the root it covers, so the rest of that root occurrence is no longer the root and is not written.
 */
export function relativizeBeforeHiding(text: string, targetRoot: string, held: readonly string[]): string | undefined {
  const first = splitBy(text, targetRoot, held);
  if (first.length === 0) return relativizeRunPaths(text, targetRoot);
  const hidden = [...first].sort((a, b) => b.length - a.length).reduce((out, value) => out.replaceAll(value, "[REDACTED]"), text);
  const rest = held.filter((value) => !first.includes(value));
  return splitBy(hidden, targetRoot, rest).length === 0 ? relativizeRunPaths(hidden, targetRoot) : undefined;
}

// The held values the text holds that rewriting its paths first would split.
function splitBy(text: string, targetRoot: string, held: readonly string[]): string[] {
  const marked = relativizeRunPaths(text, targetRoot);
  const root = withoutTrailingSlash(targetRoot);
  const forms = root.length > 1 ? rootForms(root) : [];
  return held.filter((value) => {
    if (value === "" || !text.includes(value)) return false;
    // Each word character changed, every other kept, so a path's edges read the same: when the value touches no
    // rewritten path, rewriting the masked text gives the masked rewrite.
    const mask = value.replace(/\w/g, (character) => (character === "x" ? "y" : "x"));
    if (relativizeRunPaths(text.replaceAll(value, mask), targetRoot) === marked.replaceAll(value, mask)) return false;
    return !forms.some((form) => form.includes(value));
  });
}

/** Remove terminal escape sequences and control characters; keep the words. */
export function stripTerminalControls(text: string): string {
  return text.replace(ANSI_ESCAPE, "").replace(CONTROL, "");
}

/**
 * A child's output, made fit to quote in a client-facing reason: escapes and decoration lines
 * removed, run-unique capture paths named only as `<capture artifact>`, the target root and temp
 * scratch paths written relativizeRunPaths's stable way, lines joined with ` | `, and
 * — when it is longer than `limit` — the TAIL kept, because a child's last lines are where it says
 * why it stopped. The cut is stated, never silent.
 */
export function childOutputExcerpt(output: string, limit = 200, targetRoot?: string): string {
  const text = relativizeRunPaths(stripTerminalControls(output), targetRoot)
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !DECORATION.test(line))
    .join(" | ");
  if (text.length <= limit) return text;
  return `[${text.length - limit} earlier characters elided] …${text.slice(-limit)}`;
}

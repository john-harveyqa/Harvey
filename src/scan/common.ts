// Shared helpers for the mechanical scan modules (secrets, dependencies, semgrep,
// supply-chain, leftover-auth, supabase-*). Keeps Finding construction consistent so
// every module fills the schema's required fields the same way.

import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";
import { readEntriesSafe, WalkedFolders } from "../fs-walk.js";
import type { SourceInput } from "../detectors/common.js";
import type { Finding, PrecisionTier, Severity } from "../findings.js";

/** What a secret finding's location reads, before its line, when its scanner named a file outside every spelling of the audited folder (GitLab#3145). */
export const WITHHELD_LOCATION = "(location outside the audited folder)";

// GitLab#3145 (173-S1-1): a scanner reports a file under the folder it was handed, spelled however that folder was handed
// over. Every spelling of the audited folder is computed once from the disk: the scan copy and the audited folder as
// resolved, as the system names them (real paths) and, when absolute, as typed; longest first, so a folder inside another is
// stripped as its own. A relative `--dir` is no spelling the scanners see: they are handed absolute paths.
export function auditedFolderSpellings(dir: string, scanDir: string): string[] {
  const spellings = new Set<string>();
  for (const base of [scanDir, dir]) {
    spellings.add(resolve(base));
    try { spellings.add(realpathSync.native(base)); } catch { /* a folder that is gone has no real path to strip */ }
  }
  if (isAbsolute(dir)) spellings.add(dir.length > 1 ? dir.replace(/[\\/]+$/, "") : dir);
  return [...spellings].filter((spelling) => spelling.length > 1).sort((a, b) => b.length - a.length);
}

// GitLab#3163: the audited folder is read two ways and both must name one folder. The system's reading is the real path of
// the string as typed, which follows a link before it applies a `..` after it; the source copy reads the folder that way. The
// by-spelling reading takes `.` and `..` out as text, which is how the found-build pass derives its candidates. A target
// reached through a link with no `..` after it is one folder in both readings. When they differ the run is refused, so a
// folder the operator did not name is never scanned and its files never read as this client's. The text names no path.
export const AUDITED_FOLDER_REFUSAL = "Refused, nothing was scanned: the folder you named goes through a symbolic link and is then followed by a parent step (..), so the operating system and a reading of the text name two different folders, and it cannot be told which one you meant. Name the folder by its real path, with no parent step after a link, and rerun.";

export const AUDITED_FOLDER_UNRESOLVED = "Refused, nothing was scanned: the operating system could not resolve the folder you named (a part of it does not exist, a symbolic link in it is broken or points back at itself, or a part of it cannot be read), while the text of the path names a folder that exists, so it cannot be told which one you meant. Name the folder by its real path and rerun.";

/**
 * The audited folder, read once: its real path when the two readings name one folder, a refusal when they differ or the system
 * does not answer while the text names something that exists (the run is stopped, never continued on the text's folder), and
 * `absent` when neither reading names anything, which each caller reports as it always did. Callers read the returned real
 * path and never the typed string again.
 */
export function resolveAuditedFolder(dir: string): { real: string } | { refusal: string } | { absent: true } {
  let system: string;
  try {
    system = realpathSync.native(dir);
  } catch {
    try {
      lstatSync(resolve(dir));
      return { refusal: AUDITED_FOLDER_UNRESOLVED };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException)?.code;
      return code === "ENOENT" || code === "ENOTDIR" || code === "ELOOP" ? { absent: true } : { refusal: AUDITED_FOLDER_UNRESOLVED };
    }
  }
  let spelled: string | undefined;
  try { spelled = realpathSync.native(resolve(dir)); } catch { /* the folder the text names is absent: it is not the system's */ }
  return spelled === system ? { real: system } : { refusal: AUDITED_FOLDER_REFUSAL };
}

// A scanner path under a spelling of the audited folder reads relative to it. One that no spelling explains is never
// delivered: it would name a folder of the operator's machine, so it reads a fixed label.
export function auditedFolderPlace(spellings: readonly string[]): (file: string) => string {
  return (file) => {
    const root = spellings.find((spelling) => file.startsWith(`${spelling}/`));
    if (root !== undefined) return file.slice(root.length + 1);
    return isAbsolute(file) || file === ".." || file.startsWith("../") ? WITHHELD_LOCATION : file;
  };
}

// Operator rulings 2026-12-17 (GitLab#3054) and the supervisor's decision after the first review of PR 160: units a step that ran
// did not cover are proportionate. At or below BOTH bounds the row is a method note and the module stays assessed; above either
// bound, or when the population is not known, the step is reported as partly not run. The count bound closes dilution by decoy
// files: many trivial units beside a few that matter would keep the share small.
const PROPORTIONATE_GAP_PERCENT = 5;
const PROPORTIONATE_GAP_MAX_UNITS = 10;

export function proportionateGap(affected: number, population: number | undefined, unit: string, lead?: (shown: number) => string): { coverageClass: "method-limit" | "core-not-run"; sentence: string } {
  if (population === 0 && affected === 0) return { coverageClass: "method-limit", sentence: `There are no ${unit}, so there is nothing to look up and no gap.` };
  const bounds = `the share bound of ${PROPORTIONATE_GAP_PERCENT}% and the count bound of ${PROPORTIONATE_GAP_MAX_UNITS}`;
  if (population === undefined || population <= 0) {
    return { coverageClass: "core-not-run", sentence: `The number of ${unit} is not known on this run, so ${bounds} cannot be applied and the module reads partial.` };
  }
  const overShare = affected * 100 > population * PROPORTIONATE_GAP_PERCENT;
  const overCount = affected > PROPORTIONATE_GAP_MAX_UNITS;
  const shown = Math.round((affected * 1000) / population) / 10;
  const exceeded = overShare && overCount ? "both bounds are exceeded" : overShare ? "the share bound is exceeded" : "the count bound is exceeded";
  return {
    coverageClass: overShare || overCount ? "core-not-run" : "method-limit",
    sentence: `${lead ? lead(shown) : `${affected} of the ${population} ${unit} (${shown}%)`} against ${bounds}: ${overShare || overCount ? `${exceeded}, so the module reads partial` : "at or below both, so this is a limit of the method and the module stays assessed"}.`,
  };
}

const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", "coverage"]);
const SOURCE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs)$/;

// Recursive file-tree walk shared by the detectors that scan their own tree rather than the
// shared loadSources() pass. Their original reason — "loadSources() excludes plain .js" — stopped
// being true on 2026-07-25 (#1065 widened it); they keep their own walk because they run inside
// runMechanicalScan, which has no SourceInput[] to hand them. Was copy-pasted verbatim across bola-owner.ts, job-tenant-scope.ts,
// and leftover-auth.ts — extracted here so a fix/hardening lands once, not three times (#766).
// The #944 dangling-symlink guard: a bare `statSync().isDirectory()` FOLLOWS the link and throws
// ENOENT on a dangling one. MEASURED 2026-07-28 — this walker throws on liam, dub and cal-diy, 3 of
// the 15 #899 breadth targets, each over a committed link into a gitignored file (`.env`, an EE
// `LICENSE.md`). It runs inside runMechanicalScan, so the throw takes the whole M1 pass with it.
export function walkSourceFiles(dir: string, root: string = dir, out: SourceInput[] = [], walked: WalkedFolders = new WalkedFolders(dir)): SourceInput[] {
  for (const entry of readEntriesSafe(dir).entries) {
    const { name, path: full, isDirectory } = entry;
    if (SKIP_DIRS.has(name)) continue;
    if (isDirectory) { if (walked.enter(entry)) walkSourceFiles(full, root, out, walked); }
    else if (SOURCE_EXT.test(name)) out.push({ path: relative(root, full), text: readFileSync(full, "utf8") });
  }
  return out;
}

// A mechanical pass has no human triage step, so BFTB inputs (value/ease/safety) can't be
// judged per-finding yet — these are conservative per-severity defaults, overridable by
// callers that know more (e.g. "missing lockfile" is cheap+safe to fix regardless of severity).
const DEFAULT_BFTB: Record<Severity, { value: number; ease: number; safety: number }> = {
  Critical: { value: 5, ease: 3, safety: 4 },
  High: { value: 4, ease: 3, safety: 4 },
  Medium: { value: 3, ease: 4, safety: 4 },
  Low: { value: 2, ease: 4, safety: 5 },
  Perf: { value: 3, ease: 3, safety: 4 },
  Info: { value: 1, ease: 5, safety: 5 },
  Watch: { value: 1, ease: 3, safety: 4 },
};

interface MechanicalFindingInput {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  taxonomy: string;
  location: string;
  evidence: string;
  impact: string;
  fix: string;
  precisionTier: PrecisionTier;
  confidence?: Finding["confidence"];
  bftb?: { value: number; ease: number; safety: number };
  // #455 — CWE/OWASP identifiers, threaded through from the source (e.g. semgrep rule metadata).
  cwe?: Finding["cwe"];
  owasp?: Finding["owasp"];
  // #1077 — remediation links, threaded through from the source's own metadata the same way.
  references?: Finding["references"];
  // #874 — the npm package a Dependency CVE finding is about, so the reachability pass can rank it.
  dependency?: Finding["dependency"];
  // GitLab #1504 — the advisory's fixed releases, structured, so no consumer parses them from prose.
  fixedBoundaries?: Finding["fixedBoundaries"];
  // GitLab #1576 — the advisory's affected range, structured, rendered in one notation downstream.
  affectedRange?: Finding["affectedRange"];
  // GitLab #1449 — the vulnerable functions the advisory record names, for the review queue.
  vulnerableFunctions?: Finding["vulnerableFunctions"];
  // GitLab #3037 — what a coverage notice does to its module's row, declared by the producer from what it measured.
  coverageClass?: Finding["coverageClass"];
}

// "high" precision-tier findings are ground-truth (verified secret, decoded service-role
// hit, exact CVE match, advisor lint, HIGH-confidence ERROR Semgrep rule) so default their
// confidence to Confirmed; "review" tier findings are heuristic and need triage.
export function mechanicalFinding(input: MechanicalFindingInput): Finding {
  return {
    id: input.id,
    title: input.title,
    severity: input.severity,
    confidence: input.confidence ?? (input.precisionTier === "high" ? "Confirmed" : "Review"),
    category: input.category,
    taxonomy: input.taxonomy,
    location: input.location,
    status: "Open",
    evidence: input.evidence,
    impact: input.impact,
    fix: input.fix,
    ...(input.bftb ?? DEFAULT_BFTB[input.severity]),
    mechanical: true,
    precisionTier: input.precisionTier,
    ...(input.cwe ? { cwe: input.cwe } : {}),
    ...(input.owasp ? { owasp: input.owasp } : {}),
    ...(input.references ? { references: input.references } : {}),
    ...(input.dependency ? { dependency: input.dependency } : {}),
    ...(input.fixedBoundaries?.length ? { fixedBoundaries: input.fixedBoundaries } : {}),
    ...(input.affectedRange ? { affectedRange: input.affectedRange } : {}),
    ...(input.vulnerableFunctions?.length ? { vulnerableFunctions: input.vulnerableFunctions } : {}),
    ...(input.coverageClass ? { coverageClass: input.coverageClass } : {}),
  };
}

import { createHash } from "node:crypto";
import type { SourceInput } from "../detectors/common.js";
import {
  SOURCE_LANGUAGES,
  sourceLanguage,
  type SourceLanguage,
} from "../detectors/load-sources.js";
import type { Finding } from "../findings.js";
import { maskLiterals, matchingBrace } from "./brace-scan.js";
import { mechanicalFinding, proportionateGap } from "./common.js";
import { printedPath } from "./evidence-label.js";

export type SourcePopulationModule = "M5" | "M6";
type SourcePopulationStatus = "examined" | "partial" | "not-assessed" | "not-applicable";

export interface SourcePopulationRow {
  language: SourceLanguage;
  identified: { count: number; pathsDigest: string };
  examined: { count: number; pathsDigest: string };
  status: SourcePopulationStatus;
  reason?: string;
  /** Directories left out of the copy unread (withLeftOutDirectories): the count is short of the population by every file beneath them. */
  unreadDirectories?: number;
  provenance: string;
  falsifier: string;
}

export interface SourcePopulationReceipt {
  schema: 1;
  module: SourcePopulationModule;
  populations: SourcePopulationRow[];
}

const SOURCE_POPULATION_PREFIX = "HARVEY_SOURCE_POPULATION ";
export const M5_PYTHON_EMPTY_HANDLER_TAXONOMY = "M5 — Python empty/pass exception handler";
export const M5_GO_LIBRARY_PANIC_TAXONOMY = "M5 — Go library panic";
export const M5_RUST_STUB_TAXONOMY = "M5 — Rust production stub or unsafe unwrap";

function pathsDigest(paths: readonly string[]): string {
  const hash = createHash("sha256");
  for (const path of [...paths].sort()) {
    hash.update(String(path.length));
    hash.update("\0");
    hash.update(path);
  }
  return hash.digest("hex");
}

function byLanguage(files: readonly SourceInput[], language: SourceLanguage): SourceInput[] {
  return files.filter((file) => sourceLanguage(file.path) === language);
}

function supportedLanguages(module: SourcePopulationModule): ReadonlySet<SourceLanguage> {
  return module === "M5"
    ? new Set<SourceLanguage>(["javascript/typescript", ...(Object.keys(M5_POLYGLOT_CLASSIFIERS) as SourceLanguage[])])
    : new Set<SourceLanguage>(["javascript/typescript"]);
}

/**
 * The receipt of a population counted from a scratch copy that left `leftOut` directories out unread (GitLab #1440,
 * 39-R1-1), so no row may read as complete: an `examined` row becomes `partial`, and every row's reason names them.
 * Kept apart from sourcePopulationReceipt so a caller that has no left-out directories builds the same receipt; the
 * caller's own wide-directory row names them too (`wideRowId` is its id), and detect-static passes them to the M5 source-coverage rows (GitLab#3135).
 */
export function withLeftOutDirectories(receipt: SourcePopulationReceipt, leftOut: readonly { readonly path: string }[], wideRowId?: string): SourcePopulationReceipt {
  if (leftOut.length === 0) return receipt;
  if (wideRowId === undefined) throw new Error("a left-out directory is named by the row of the caller's own path: pass wideRowId");
  const named = leftOut.map((directory) => printedPath(directory.path)).sort().join(", ");
  const note = `${leftOut.length} director${leftOut.length === 1 ? "y" : "ies"} wider than the per-directory enumeration bound (${named}) `
    + `${leftOut.length === 1 ? "was" : "were"} left out of the copy unread, so this count leaves out every file beneath ${leftOut.length === 1 ? "it" : "them"}.`;
  return {
    ...receipt,
    populations: receipt.populations.map((row) => ({
      ...row,
      status: row.status === "examined" ? "partial" : row.status,
      reason: row.reason ? `${receipt.module === "M5" && row.status === "partial" && M5_BOUNDED_RULE_SETS[row.language] ? boundedReason(row.language, row.identified.count, leftOut.length, wideRowId) : row.reason} ${note}` : note,
      unreadDirectories: leftOut.length,
    })),
  };
}

// GitLab#3135: what each bounded M5 rule set reads, written from the classifiers below (pythonFindings, goFindings,
// rustFindings), and what no M5 check reads in that language, since the JavaScript/TypeScript detectors never see these files.
const M5_BOUNDED_RULE_SETS: Partial<Record<SourceLanguage, { covers: string; leaves: string }>> = {
  python: {
    covers: "`except` handlers whose first statement is `pass` or `...` (M5-PY-EMPTY-EXCEPT)",
    leaves: "dead or unused code, hardcoded deployment values and every other construct",
  },
  go: {
    covers: "`panic(...)` calls in packages other than `main` (M5-GO-LIBRARY-PANIC)",
    leaves: "dead or unused code, hardcoded deployment values and every other construct",
  },
  rust: {
    covers: "`todo!` and `unimplemented!` stubs, and `unsafe` blocks that call `.unwrap()` (M5-RUST-STUB)",
    leaves: "dead or unused code, hardcoded deployment values and every other construct",
  },
};

// What the three producers read in these files (GitLab#3135): the limited rule set, and the unused-CSS check, which looks up
// class names in their string literals and reports nothing about the code. The hardcoded-deployment and dead-code checks
// read JavaScript/TypeScript only.
function boundedReason(language: SourceLanguage, count: number, leftOut: number, wideRowId?: string): string {
  const set = M5_BOUNDED_RULE_SETS[language]!;
  const examined = leftOut === 0
    ? `All ${count} ${language} file(s) were examined by a bounded high-signal rule set; this is not full semantic coverage.`
    : `${count} ${language} file(s) were examined by a bounded high-signal rule set; this is not full semantic coverage. Any ${language} files beneath the directories left out of the copy are outside the copy this step read, and ${wideRowId} reports those directories.`;
  return `${examined} That rule set covers ${set.covers}. Beyond it, M5 opens ${language} files only for the unused-CSS check's class-name lookups, which report nothing about their code; ${set.leaves} are not read in them.`;
}

/** True for the M5 row of a language examined by a bounded rule set that no unread directory shortens: a method note, not a gap. */
export function isBoundedRuleSetRow(row: SourcePopulationRow): boolean {
  return row.status === "partial" && !row.unreadDirectories && M5_BOUNDED_RULE_SETS[row.language] !== undefined;
}

export function sourcePopulationReceipt(module: SourcePopulationModule, files: readonly SourceInput[]): SourcePopulationReceipt {
  const supported = supportedLanguages(module);
  return {
    schema: 1,
    module,
    populations: SOURCE_LANGUAGES.map((language) => {
      const identifiedFiles = byLanguage(files, language);
      const examinedFiles = supported.has(language) ? identifiedFiles : [];
      const identified = { count: identifiedFiles.length, pathsDigest: pathsDigest(identifiedFiles.map((file) => file.path)) };
      const examined = { count: examinedFiles.length, pathsDigest: pathsDigest(examinedFiles.map((file) => file.path)) };
      if (identifiedFiles.length === 0) {
        return {
          language,
          identified,
          examined,
          status: "not-applicable" as const,
          reason: `No ${language} source files were identified in this consumer's product-source population.`,
          provenance: "src/detectors/load-sources.ts#loadSourceInventory",
          falsifier: `Add a tracked ${language} product source file and rerun detect-static.`,
        };
      }
      if (!supported.has(language)) {
        return {
          language,
          identified,
          examined,
          status: "not-assessed" as const,
          reason: `${module} has no calibrated ${language} source classifier; ${identified.count} identified file(s) received no clean-coverage credit.`,
          provenance: "src/scan/polyglot-quality.ts#sourcePopulationReceipt",
          falsifier: `Add a registry-owned ${module} ${language} classifier with calibrated positive/benign fixtures, then rerun detect-static.`,
        };
      }
      if (module === "M5" && language !== "javascript/typescript") {
        return {
          language,
          identified,
          examined,
          status: "partial" as const,
          reason: boundedReason(language, identified.count, 0),
          provenance: "src/scan/polyglot-quality.ts#detectM5PolyglotQualityFindings",
          falsifier: `Expand the calibrated ${language} rule set and update this receipt only when the consumer examines the added constructs.`,
        };
      }
      return {
        language,
        identified,
        examined,
        status: "examined" as const,
        provenance: module === "M5"
          ? "src/cli/static-detect.ts M5 JavaScript/TypeScript detector set"
          : "src/detectors/handrolled.ts#detectHandrolledFindings",
        falsifier: `Remove the ${module} ${language} classifier from static-detect or narrow its input population.`,
      };
    }),
  };
}

export function formatSourcePopulationReceipt(receipt: SourcePopulationReceipt): string {
  return `${SOURCE_POPULATION_PREFIX}${receipt.module} ${JSON.stringify(receipt)}`;
}

export function parseSourcePopulationReceipt(stdout: string, module: SourcePopulationModule): SourcePopulationReceipt | undefined {
  const prefix = `${SOURCE_POPULATION_PREFIX}${module} `;
  const line = stdout.split(/\r?\n/).find((candidate) => candidate.startsWith(prefix));
  if (!line) return undefined;
  try {
    const value = JSON.parse(line.slice(prefix.length)) as SourcePopulationReceipt;
    if (value.schema !== 1 || value.module !== module || !Array.isArray(value.populations)) return undefined;
    return value;
  } catch {
    return undefined;
  }
}

function lineLocation(file: SourceInput, offset: number): string {
  return `${file.path}:${file.text.slice(0, offset).split("\n").length}`;
}

function stableId(stem: string, file: SourceInput, offset: number): string {
  return `${stem}-${file.path.replace(/[^a-zA-Z0-9]+/g, "-")}-${offset}`;
}

function pythonFindings(file: SourceInput): Finding[] {
  const findings: Finding[] = [];
  const pattern = /except(?:\s+[^:\n]+)?\s*:\s*(?:#.*\n\s*)?(pass|\.\.\.)(?:\s*(?:#.*)?)?(?=\n|$)/g;
  for (const match of file.text.matchAll(pattern)) {
    const offset = match.index ?? 0;
    findings.push(mechanicalFinding({
      id: stableId("M5-PY-EMPTY-EXCEPT", file, offset),
      title: "Python exception handler silently discards a failure",
      severity: "Low",
      category: "Maintainability",
      taxonomy: M5_PYTHON_EMPTY_HANDLER_TAXONOMY,
      location: lineLocation(file, offset),
      evidence: `An except block contains only \`${match[1]}\`, so this failure path has no observable outcome.`,
      impact: "Callers can continue as though the operation succeeded while the original failure is hidden.",
      fix: "Propagate or wrap the exception, return an explicit failure, compensate, or document a narrowly justified ignored exception.",
      precisionTier: "review",
    }));
  }
  return findings;
}

function goFindings(file: SourceInput): Finding[] {
  if (/^[^\S\n\r\u2028\u2029]*package\s+main\b/m.test(file.text)) return [];
  return [...file.text.matchAll(/\bpanic\s*\(/g)].map((match) => {
    const offset = match.index ?? 0;
    return mechanicalFinding({
      id: stableId("M5-GO-LIBRARY-PANIC", file, offset),
      title: "Go library code terminates the process with panic",
      severity: "Low",
      category: "Maintainability",
      taxonomy: M5_GO_LIBRARY_PANIC_TAXONOMY,
      location: lineLocation(file, offset),
      evidence: "A non-main Go package calls `panic(...)`; callers cannot recover through its normal error contract.",
      impact: "A recoverable library failure can terminate the hosting process or force callers to add an unsafe recovery boundary.",
      fix: "Return a descriptive error and let the application boundary decide whether the process must terminate.",
      precisionTier: "review",
    });
  });
}

function rustFindings(file: SourceInput): Finding[] {
  const stubDetail = "A production Rust path contains a `todo!`/`unimplemented!` stub that panics when reached.";
  const unsafeDetail = "An `unsafe` block also calls `.unwrap()`, combining unchecked invariants with a panic path.";
  const hits = [...file.text.matchAll(/\b(?:todo|unimplemented)!\s*\(/g)].map((match) => ({ offset: match.index ?? 0, detail: stubDetail }));
  // GitLab #1633: `[^{}]*` stopped at the first nested brace and went silent on a stray one. Scan to the
  // matching brace of each `unsafe {` instead; an unclosed block runs to the end of the file.
  const masked = maskLiterals(file.text, "rust");
  let reachedUntil = -1;
  for (const match of masked.matchAll(/\bunsafe\s*\{/g)) {
    const start = match.index ?? 0;
    if (start < reachedUntil) continue;
    const open = start + match[0].length - 1;
    const close = matchingBrace(masked, open);
    const end = close === -1 ? masked.length : close;
    if (/\.\s*unwrap\s*\(/.test(masked.slice(open, end))) {
      hits.push({ offset: start, detail: unsafeDetail });
      reachedUntil = end;
    }
  }
  return hits.map(({ offset, detail }) => mechanicalFinding({
    id: stableId("M5-RUST-STUB", file, offset),
    title: "Rust production path contains a panic-prone placeholder",
    severity: "Low",
    category: "Maintainability",
    taxonomy: M5_RUST_STUB_TAXONOMY,
    location: lineLocation(file, offset),
    evidence: detail,
    impact: "A reachable production path can panic instead of returning a typed failure.",
    fix: "Implement the branch or return a typed error; inside unsafe code, validate the invariant before unwrapping.",
    precisionTier: "review",
  }));
}

// GitLab #1419: the ONE list of non-JS languages the M5 classifier examines. The M5 receipt set
// (supportedLanguages) is derived from it, so a classifier added here is reported by the receipt and
// fails the scorecard discovery test in src/health-scorecard.test.ts until it has a scorecard case.
const M5_POLYGLOT_CLASSIFIERS: Partial<Record<SourceLanguage, (file: SourceInput) => Finding[]>> = {
  python: pythonFindings,
  go: goFindings,
  rust: rustFindings,
};

export function classifyM5PolyglotQualityFindings(files: readonly SourceInput[]): Finding[] {
  return files.flatMap((file) => {
    const language = sourceLanguage(file.path);
    const classify = language === undefined ? undefined : M5_POLYGLOT_CLASSIFIERS[language];
    return classify ? classify(file) : [];
  });
}

// GitLab#3076 (operator ruling 2026-12-18): source in a language the module has no classifier for is proportionate, like the
// Semgrep gaps. The population is the module's own receipt: every product source file the module identified, in every language.
// The gap is the files of every language with no classifier together, so a target that splits a few files over several
// languages is judged on the sum, and each such row reads the same class.
export function unexaminedLanguageGap(receipt: SourcePopulationReceipt): ReturnType<typeof proportionateGap> {
  const population = receipt.populations.reduce((sum, row) => sum + row.identified.count, 0);
  const unexamined = receipt.populations.filter((row) => row.status === "not-assessed").reduce((sum, row) => sum + row.identified.count, 0);
  return proportionateGap(unexamined, population, `product source files ${receipt.module} identified`, (shown) => `${unexamined} of the ${population} product source files ${receipt.module} identified (${shown}%) are in a language it has no classifier for`);
}

function sourcePopulationDisclosureFindings(receipt: SourcePopulationReceipt, wideRowId?: string): Finding[] {
  const gap = unexaminedLanguageGap(receipt);
  return receipt.populations
    .filter((row) => row.identified.count > 0 && ((row.status === "partial" && M5_BOUNDED_RULE_SETS[row.language] !== undefined) || row.status === "not-assessed"))
    .map((row) => {
      const common = {
        id: `${receipt.module}-SOURCE-COVERAGE-${row.language.replace(/[^a-z0-9]+/gi, "-").toUpperCase()}`,
        title: `${receipt.module} ${row.language} source coverage is ${row.status}`,
        severity: "Info" as const,
        category: "Coverage",
        taxonomy: `${receipt.module} — Source coverage ${row.status}: ${row.language}`,
        location: "(repo-wide)",
        fix: row.falsifier,
        precisionTier: "review" as const,
      };
      const digests = `Identified=${row.identified.count} (${row.identified.pathsDigest}); examined=${row.examined.count} (${row.examined.pathsDigest}). Provenance: ${row.provenance}. Falsifier: ${row.falsifier}`;
      // GitLab#3135 (operator ruling 2026-12-19): a language the module examines with a bounded rule set is a method note. Every
      // identified file was examined, by a smaller rule set the reason names, so the module stays assessed on this account.
      if (row.status === "partial") {
        return mechanicalFinding({
          ...common,
          title: `${receipt.module} ${row.language} source examined by a limited rule set`,
          evidence: `${row.reason} ${digests}`,
          impact: row.unreadDirectories
            ? `The audit does not present a bounded rule set as full semantic coverage. The rule set is a limit of the method: the step examined every identified file with it. The directories left out of the copy are reported by ${wideRowId} and keep ${receipt.module} partial.`
            : `The audit does not present a bounded rule set as full semantic coverage. The rule set is a limit of the method: the step examined every identified file with it, so ${receipt.module} stays assessed on this account.`,
          confidence: "N/A",
          coverageClass: "method-limit",
        });
      }
      const method = gap.coverageClass === "method-limit";
      return mechanicalFinding({
        ...common,
        // GitLab#3165: within the bounds the row is a method note, so its title states the limit; the taxonomy keeps the receipt status (a stable key).
        ...(method ? { title: `${receipt.module} has no ${row.language} classifier: ${row.identified.count} identified file(s) outside its rules` } : {}),
        evidence: `${row.reason} ${gap.sentence} ${digests}`,
        impact: `The audit does not present an unexamined or bounded source population as clean coverage.${method ? ` The unexamined share is within the bounds, so ${receipt.module} stays assessed and this row gives the count and the digest of the files for a hand review.` : ` The unexamined share is above a bound, so ${receipt.module} reads partial.`}`,
        confidence: "N/A",
        coverageClass: gap.coverageClass,
      });
    });
}

/** `wideRowId` is the id of the row that names `leftOut` in the same output: M1-WIDE-STATIC-00 from detect-static, M1-WIDE-00 from the mechanical scan. */
export function detectM5PolyglotQualityAndCoverageFindings(files: readonly SourceInput[], leftOut: readonly { readonly path: string }[] = [], wideRowId?: string): Finding[] {
  if (leftOut.length > 0 && wideRowId === undefined) throw new Error("a left-out directory is named by the row of the caller's own path: pass wideRowId");
  const receipt = withLeftOutDirectories(sourcePopulationReceipt("M5", files), leftOut, wideRowId);
  return [...classifyM5PolyglotQualityFindings(files), ...sourcePopulationDisclosureFindings(receipt, wideRowId)];
}

export function detectM6PolyglotCoverageFindings(files: readonly SourceInput[]): Finding[] {
  return sourcePopulationDisclosureFindings(sourcePopulationReceipt("M6", files));
}

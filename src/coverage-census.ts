// The independent denominator for Harvey's own code coverage (GitLab #1121).
//
// A coverage tool reports the files it happened to load. Its percentage can rise because a file
// fell out of its map, and nothing in its own output says so. This census is the yardstick the
// coverage map is reconciled against instead: it enumerates every Git-tracked first-party code
// candidate and gives each one exactly one disposition.
//
//   measured      in the coverage include of the root Vitest consumers (light, heavy)
//   excluded      not product code a Vitest worker could execute, for a named category and reason
//   not-assessed  product code no instrumented consumer executes yet, with the follow-up that owns it
//
// The coverage config's include/exclude is DERIVED from these rules (`coverageGlobs`), and the
// receipt builder (src/coverage-ratchet.ts) then requires the coverage map's file set to equal the
// census's measured set exactly. A config that drops a file, or a map that loses one, fails as a
// denominator deletion; a map row the census does not measure fails as a scope leak.
//
// Classification is in three stages, and every stage is total:
//   1. language — a candidate outside the JS/TS family is not-assessed by language (the istanbul
//      provider instruments only modules Vite transforms, so neither shell nor Python);
//   2. kind     — tests, declarations and test support are excluded wherever they live;
//   3. root     — the longest matching path rule decides the rest. A candidate no rule matches is
//      `unclassified`, which is the failure this module exists to raise: a new first-party root
//      joins the tree only once someone decides whether it is measured.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, matchesGlob } from "node:path";

export type CoverageConsumer = "light" | "heavy";

type Disposition =
  | { kind: "measured"; consumers: readonly CoverageConsumer[] }
  | { kind: "excluded"; category: string; reason: string }
  | { kind: "not-assessed"; reason: string; followUp: string };

interface RootRule {
  /** A directory prefix ending in `/`, or one exact path. */
  path: string;
  disposition: Disposition;
}

interface KindRule {
  id: string;
  globs: readonly string[];
  disposition: Disposition & { kind: "excluded" };
}

const JS_FAMILY = /\.(?:ts|tsx|mts|cts|js|mjs|cjs|jsx)$/;
const OTHER_LANGUAGE = /\.(?:sh|bash|py)$/;

// The issues that own the consumers these rows are missing: #1737 (child-process capture, #1121's
// remainder) and #2135 (consumers outside root Vitest, #1736's remainder after intake-site/ became
// measured). The census test checks only that every not-assessed row names a `GitLab #N` reference;
// it does not check the issue is still open, because the light suite does not query GitLab. Whether
// these two are open is a review question.
const CHILD_CAPTURE_FOLLOW_UP = "GitLab #1737";
const OTHER_CONSUMERS_FOLLOW_UP = "GitLab #2135";

const ROOT_SUITE: Disposition = { kind: "measured", consumers: ["light", "heavy"] };
const LIGHT_ONLY: Disposition = { kind: "measured", consumers: ["light"] };
const VITEST_MAIN_PROCESS: Disposition = {
  kind: "excluded",
  category: "test-runner-config",
  reason: "a Vitest config is evaluated in Vitest's main process; the istanbul provider instruments only modules a worker loads through Vite, so it never observes it, and it is not product code",
};
const TYPE_ONLY: Disposition = { kind: "excluded", category: "type-only", reason: "declares types only; TypeScript erases it to an empty module, so it holds no executable location" };
const VITEST_SETUP_FILE: Disposition = {
  kind: "excluded",
  category: "test-runner-setup",
  reason: "a Vitest setupFile: it runs in every worker as test harness, and Vitest removes setup files from the coverage map",
};

const KIND_RULES: readonly KindRule[] = [
  {
    id: "test",
    globs: ["**/*.test.{ts,tsx,mts,cts,js,mjs,cjs,jsx}", "**/*.spec.{ts,tsx,mts,cts,js,mjs,cjs,jsx}"],
    disposition: { kind: "excluded", category: "test", reason: "a test file is a coverage consumer, not the code it measures" },
  },
  {
    id: "declaration",
    globs: ["**/*.d.{ts,mts,cts}"],
    disposition: { kind: "excluded", category: "type-declaration", reason: "declarations are erased at compile time and hold no executable location" },
  },
  {
    id: "test-support",
    globs: ["**/*-test-support.ts", "src/cli/testing/**", "src/__tests__/**"],
    disposition: { kind: "excluded", category: "test-support", reason: "harness code that only tests execute; its coverage would measure the tests, not the product" },
  },
];

const ROOT_RULES: readonly RootRule[] = [
  { path: "src/", disposition: ROOT_SUITE },
  { path: "src/__fixtures__/", disposition: { kind: "excluded", category: "fixture", reason: "fixture programs a test spawns or reads as data; their behaviour is the input, not the product" } },
  { path: "src/scan/__fixtures__/", disposition: { kind: "excluded", category: "fixture", reason: "scanner corpus builders that write fixture files; they are inputs to scanner tests" } },
  // GitLab #1916. MEASURED 2026-11-11 (schedule:coverage-light job 17924569929): all three read 0 executed
  // statements although src/journey-run-report-reporter.test.ts drives each one. That test loads them with
  // Node's own require, as Cypress and WebdriverIO do, and require never passes through Vite's transform.
  { path: "src/journey-reporters/", disposition: { kind: "not-assessed", reason: "CommonJS reporters that Cypress and WebdriverIO load with require inside their own runner process; the light tests load them the same way, and the istanbul provider instruments only modules Vite transforms", followUp: CHILD_CAPTURE_FOLLOW_UP } },
  { path: "tools/", disposition: LIGHT_ONLY },
  { path: "tools/journey-browser.vitest.config.ts", disposition: VITEST_MAIN_PROCESS },
  { path: "tools/journey-runners.vitest.config.ts", disposition: VITEST_MAIN_PROCESS },
  { path: "tools/pg-controls.vitest.config.ts", disposition: VITEST_MAIN_PROCESS },
  { path: "tools/site-forms.vitest.config.ts", disposition: VITEST_MAIN_PROCESS },
  { path: "tools/test-deps.vitest.config.ts", disposition: VITEST_MAIN_PROCESS },
  { path: "report-template/", disposition: LIGHT_ONLY },
  { path: "dry-run/", disposition: LIGHT_ONLY },
  { path: "vitest.config.ts", disposition: VITEST_MAIN_PROCESS },
  { path: "vitest.guards.config.ts", disposition: VITEST_MAIN_PROCESS },
  // The reporter is imported directly by src/vitest-infrastructure-errors.test.ts, so worker coverage sees it.
  { path: "vitest.infrastructure-errors.ts", disposition: LIGHT_ONLY },
  // MEASURED 2026-11-05: with these three in the include, the map still had no row for them. Vitest's
  // own config resolution appends every `setupFiles` entry to `coverage.exclude` for any provider
  // (vitest 3.2.7, dist/chunks/coverage.*.js), so measuring them would be a promise the provider never
  // keeps. Their unit tests (src/vitest-*.test.ts) still run in the light suite.
  { path: "vitest.sync-child-bound.ts", disposition: VITEST_SETUP_FILE },
  { path: "vitest.test-boundary-yield.ts", disposition: VITEST_SETUP_FILE },
  { path: "src/vitest-event-loop-probe.ts", disposition: VITEST_SETUP_FILE },
  { path: "eslint.config.mjs", disposition: { kind: "excluded", category: "tool-config", reason: "ESLint configuration evaluated by the linter, not product code" } },
  { path: ".pnpmfile.mjs", disposition: { kind: "not-assessed", reason: "runs inside pnpm's own Node process, which only a spawned child reaches; worker coverage cannot observe it", followUp: CHILD_CAPTURE_FOLLOW_UP } },
  { path: "targets/", disposition: { kind: "excluded", category: "fixture", reason: "calibration targets and answer keys: code Harvey scans, never code Harvey runs" } },
  { path: "test-fixtures/", disposition: { kind: "excluded", category: "fixture", reason: "a physical comparison fixture the readiness tests spawn" } },
  { path: "epic-builder-web/", disposition: { kind: "excluded", category: "separate-package-suite", reason: "a separate app with its own vitest.config.ts and suite; the root consumers never load it" } },
  { path: "docs/", disposition: { kind: "excluded", category: "evidence", reason: "evidence reproduction scripts retained as provenance; nothing in the product or its suite executes them" } },
  { path: "site/", disposition: { kind: "not-assessed", reason: "separately deployed Next.js app; root Vitest reads its sources as text and its browser journeys run in test:site-forms, which is not instrumented", followUp: OTHER_CONSUMERS_FOLLOW_UP } },
  { path: "ci/", disposition: { kind: "not-assessed", reason: "CI contract scripts tested by `node --test` in ci:migration-contract, which is not instrumented", followUp: OTHER_CONSUMERS_FOLLOW_UP } },
  // GitLab #1736: the separately deployed Vercel function, driven in-process by src/intake-site.test.ts.
  { path: "intake-site/", disposition: LIGHT_ONLY },
  { path: "vendor/", disposition: { kind: "not-assessed", reason: "vendored copies of packages from other repositories (vendor/verify-guard, GitLab #1902); no light test loads them, and verify-guard's own node --test suite stayed upstream", followUp: "GitLab #2818" } },
];

const OTHER_LANGUAGE_DISPOSITION: Disposition = {
  kind: "not-assessed",
  reason: "shell and Python sources: the istanbul provider instruments only JavaScript-family modules Vite transforms, and no coverage tool for these languages is wired",
  followUp: OTHER_CONSUMERS_FOLLOW_UP,
};

export interface CensusRow {
  path: string;
  blob?: string;
  /** `language`, a kind rule id, or the root rule path that decided the row. */
  rule: string;
  disposition: Disposition;
}

export interface Census {
  rows: CensusRow[];
  /** Candidates no rule classifies. Non-empty is a failure. */
  unclassified: string[];
  /** Rules that classify nothing: a stale rule is a claim about a tree that no longer exists. */
  staleRules: string[];
  /** Root rules declared more than once. */
  duplicateRules: string[];
}

interface TrackedFile {
  path: string;
  executable: boolean;
  /** Blob id from the index, so a ratchet can tell an edited file from an untouched one. */
  blob?: string;
}

function isCandidate(file: TrackedFile): boolean {
  return JS_FAMILY.test(file.path) || OTHER_LANGUAGE.test(file.path) || file.executable;
}

function rootRuleFor(path: string, rules: readonly RootRule[]): RootRule | undefined {
  let best: RootRule | undefined;
  for (const rule of rules) {
    const hit = rule.path.endsWith("/") ? path.startsWith(rule.path) : path === rule.path;
    if (hit && (!best || rule.path.length > best.path.length)) best = rule;
  }
  return best;
}

/**
 * Classify every tracked file. Pure, so negative controls can feed it a synthetic tree;
 * `isTypeOnly` is the one fact that needs file contents, and `typeOnlyDetector` supplies it for a real tree.
 */
export function classifyCandidates(files: readonly TrackedFile[], rules: readonly RootRule[] = ROOT_RULES, isTypeOnly: (path: string) => boolean = () => false): Census {
  const rows: CensusRow[] = [];
  const unclassified: string[] = [];
  const used = new Set<string>();
  const seen = new Set<string>();
  const duplicateRules = rules.map((r) => r.path).filter((p, i, all) => all.indexOf(p) !== i);
  for (const file of files) {
    if (!isCandidate(file)) continue;
    if (seen.has(file.path)) throw new Error(`coverage census: duplicate path ${file.path}`);
    seen.add(file.path);
    // An excluded root (a fixture tree, an evidence directory) excludes its shell and Python files
    // too; the language stage only speaks for code that would otherwise be product code.
    const excludingRoot = rootRuleFor(file.path, rules);
    if (!JS_FAMILY.test(file.path) && excludingRoot?.disposition.kind === "excluded") {
      used.add(excludingRoot.path);
      rows.push({ path: file.path, blob: file.blob, rule: excludingRoot.path, disposition: excludingRoot.disposition });
      continue;
    }
    if (!JS_FAMILY.test(file.path)) {
      used.add("language");
      rows.push({ path: file.path, blob: file.blob, rule: "language", disposition: OTHER_LANGUAGE_DISPOSITION });
      continue;
    }
    const kind = KIND_RULES.find((rule) => rule.globs.some((glob) => matchesGlob(file.path, glob)));
    if (kind) {
      used.add(kind.id);
      rows.push({ path: file.path, blob: file.blob, rule: kind.id, disposition: kind.disposition });
      continue;
    }
    const root = rootRuleFor(file.path, rules);
    if (!root) {
      unclassified.push(file.path);
      continue;
    }
    used.add(root.path);
    if (root.disposition.kind === "measured" && isTypeOnly(file.path)) {
      rows.push({ path: file.path, blob: file.blob, rule: "type-only", disposition: TYPE_ONLY });
      continue;
    }
    rows.push({ path: file.path, blob: file.blob, rule: root.path, disposition: root.disposition });
  }
  const staleRules = [...KIND_RULES.map((r) => r.id), ...rules.map((r) => r.path)].filter((id) => !used.has(id));
  rows.sort((a, b) => a.path.localeCompare(b.path));
  return { rows, unclassified, staleRules, duplicateRules };
}

/**
 * Whether TypeScript erases a source to nothing. MEASURED 2026-11-05: the istanbul provider omits such
 * a module from its map (src/pentest/types.ts, src/scan/calibration/types.ts, src/trackers/types.ts),
 * so measuring it would read as a denominator deletion on every run. The compiler, not the coverage
 * tool, decides what erases. TypeScript loads on first use: vitest.config.ts imports this module on
 * every run and never classifies.
 */
export function typeOnlyDetector(root: string): (path: string) => boolean {
  const ts = createRequire(import.meta.url)("typescript") as typeof import("typescript");
  return (path) => {
    if (!/\.(?:ts|tsx|mts|cts)$/.test(path)) return false;
    const compilerOptions = { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ESNext };
    const { outputText } = ts.transpileModule(readFileSync(join(root, path), "utf8"), { fileName: path, compilerOptions });
    return outputText.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "").replace(/export\s*\{\s*\};?/g, "").trim() === "";
  };
}

/** Read-only git introspection of the Harvey checkout at `root`, with a fixed argv. */
function git(root: string, args: readonly string[]): string {
  return execFileSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
}

/** Every tracked file with its executable bit, from the index (`git ls-files -s`). */
export function trackedFiles(root: string): TrackedFile[] {
  return git(root, ["ls-files", "-s", "-z"]).split("\0").filter(Boolean).map((entry) => {
    const tab = entry.indexOf("\t");
    const [mode, blob] = entry.slice(0, tab).split(" ");
    return { path: entry.slice(tab + 1), executable: mode === "100755", blob };
  });
}

/** Failures that make the census unusable as a denominator. Empty means it can be trusted. */
export function censusProblems(census: Census): string[] {
  return [
    ...census.unclassified.map((p) => `unclassified first-party code path ${p}: add a measured, excluded or not-assessed rule in src/coverage-census.ts`),
    ...census.staleRules.map((r) => `stale census rule ${r}: it classifies no tracked file`),
    ...census.duplicateRules.map((r) => `duplicate census rule ${r}`),
  ];
}

export function measuredPaths(census: Census, consumer: CoverageConsumer): string[] {
  return census.rows.filter((r) => r.disposition.kind === "measured" && r.disposition.consumers.includes(consumer)).map((r) => r.path);
}

/** Digest of every row's path and disposition: two receipts may merge only over the same census. */
export function censusDigest(census: Census): string {
  const hash = createHash("sha256");
  for (const row of census.rows) hash.update(`${row.path}\0${row.disposition.kind}\0${row.disposition.kind === "measured" ? row.disposition.consumers.join(",") : row.disposition.kind === "excluded" ? row.disposition.category : row.disposition.followUp}\n`);
  return `sha256:${hash.digest("hex")}`;
}

/**
 * The include/exclude globs handed to the coverage provider, derived from the rules above so the
 * config stays in step with the census. A drift the derivation gets wrong is still caught: the
 * receipt builder compares the resulting map with `measuredPaths` row by row.
 */
function coverageGlobs(rules: readonly RootRule[]): { include: string[]; exclude: string[] } {
  const measured = rules.filter((r) => r.disposition.kind === "measured");
  const include = measured.map((r) => (r.path.endsWith("/") ? `${r.path}**/*.{ts,tsx,mts,cts,js,mjs,cjs,jsx}` : r.path));
  const insideMeasured = rules.filter((r) => r.disposition.kind !== "measured" && measured.some((m) => m.path.endsWith("/") && r.path.startsWith(m.path)));
  const exclude = [...KIND_RULES.flatMap((k) => k.globs), ...insideMeasured.map((r) => (r.path.endsWith("/") ? `${r.path}**` : r.path))];
  return { include, exclude };
}

/**
 * Every coverage option `vitest.config.ts` uses, so the receipt can digest exactly what measured
 * it. Inert unless a run passes `--coverage`.
 *
 * ISTANBUL, NOT V8. Istanbul instruments only the included sources, at transform time; V8 precise
 * coverage instruments everything the worker executes, the TypeScript compiler in node_modules
 * included. MEASURED 2026-11-05, the whole light suite under each:
 *   v8 (AST-aware remapping)  3 files failed: src/secret-spawn-guard.test.ts held its worker's event
 *                             loop 99.8 s in one synchronous call (9-16 s uncovered), two worker RPC
 *                             timeouts, src/source-inventory.test.ts over its 15 s loop budget (47 s)
 *   istanbul                  493 files passed, 0 failed, success true, 643 s at load average 38-61
 * The same three files alone at comparable load: istanbul 21/30/13 s, v8 28/85/33 s, uncovered 16/27/18 s.
 * A V8 light run therefore blows the 60 s worker RPC window #1120 holds every blocking call under,
 * and its receipt refuses the map as partial.
 *
 * The V8 provider's default remapper also counts an unloaded file's fake "(empty-report)" function
 * and branch as covered (functions 462/604 with one test file under coverage), so a V8 consumer would
 * need `experimentalAstAwareRemapping`. Istanbul counts real statements, branches and functions.
 *
 * `all` puts every measured file in the map, loaded or not, so an unloaded file is a zero row rather
 * than a missing one. Istanbul instruments Vite's transform output and remaps through its source map,
 * so rows name the original sources. It omits a module with no executable location, which the census
 * classifies as type-only instead.
 */
export function coverageOptions(reportsDirectory: string, rules: readonly RootRule[] = ROOT_RULES) {
  return {
    provider: "istanbul" as const,
    all: true,
    ...coverageGlobs(rules),
    reporter: ["json", "json-summary", "lcov", "html"] as ("json" | "json-summary" | "lcov" | "html")[],
    reportsDirectory,
    reportOnFailure: true,
    clean: true,
  };
}

/** Digest of the options that decide what is counted; the output directory is not one of them. */
export function coverageConfigDigest(rules: readonly RootRule[] = ROOT_RULES): string {
  // A fixed empty directory: where reports land does not change what is counted.
  const counted = coverageOptions("", rules);
  return `sha256:${createHash("sha256").update(JSON.stringify(counted)).digest("hex")}`;
}

export function gitHead(root: string): string {
  return git(root, ["rev-parse", "--verify", "HEAD^{commit}"]).trim();
}

/** Tracked paths whose working-tree bytes differ from HEAD: a receipt over them would not describe HEAD. */
export function modifiedTrackedPaths(root: string): string[] {
  return git(root, ["diff", "--name-only", "-z", "HEAD"]).split("\0").filter(Boolean);
}

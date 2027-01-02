// Reviewed path policy for light-suite test selection (GitLab #1603).
//
// Selection runs a test when something it was MEASURED to depend on changed (src/test-deps.ts). Two
// lists sit outside that measurement, and both are deliberately short and hand-reviewed:
//
//   ALWAYS_FULL      a change here invalidates the measurement itself (what the suite collects, how
//                    it runs, how children are launched, the tracer and the selector) or is the
//                    #1105 shape (CI configuration), so the whole suite runs when the change under
//                    test edits one. One that only main moved after the trace is named in the output
//                    and forces nothing by this list (GitLab #3783).
//   AFFECTS_NOTHING  a change here is known to be read by no test, so an MR touching only these
//                    files is not forced to the full suite by the uncovered-path rule. Every entry
//                    names why; an entry without a measured reason is a guess, and a guess here is
//                    exactly the green-without-running failure the uncovered-path rule exists for.
//
// A third list, MAIN_ONLY_TESTS (GitLab #3782), names test files a pull request run leaves out unless the
// pull request changes an input of theirs.
//
// Patterns are anchored regular expressions over repo-relative paths.

export interface PathPolicy {
  pattern: RegExp;
  reason: string;
}

export const ALWAYS_FULL: readonly PathPolicy[] = [
  { pattern: /^package\.json$/, reason: "dependency manifest and scripts: the suite's toolchain" }, // not when packageJsonSuiteChange finds the edit changes nothing of it (GitLab #3824)
  { pattern: /^pnpm-lock\.yaml$/, reason: "lockfile: every dependency version" },
  { pattern: /^pnpm-workspace\.yaml$/, reason: "workspace membership and build allowlist" },
  { pattern: /^\.npmrc$/, reason: "pnpm configuration" },
  { pattern: /^\.pnpmfile\.mjs$/, reason: "launch guard applied to every pnpm child" },
  { pattern: /(?:^|\/)\.gitignore$/, reason: "defines git's file universe, which every listing and content receipt is computed over (every .gitignore in the tree, 511-R1-3)" },
  { pattern: /^vitest(?:\..*)?\.config\.ts$/, reason: "vitest configuration: collection, pools, timeouts" },
  { pattern: /^vitest\.[^/]+\.ts$/, reason: "root vitest setup or reporter loaded by every test file" },
  { pattern: /^src\/vitest-event-loop-probe\.ts$/, reason: "setupFiles entry in vitest.config.ts: loaded by every light test file, so every row depends on it whether or not the trace recorded it (GitLab #1683)" },
  { pattern: /^tsconfig(?:\..*)?\.json$/, reason: "TypeScript configuration" },
  { pattern: /^\.gitlab-ci\.yml$/, reason: "CI configuration (GitLab #1105): 14 light tests read it" },
  { pattern: /^ci\/gitlab\//, reason: "CI scripts and contract (GitLab #1105)" },
  { pattern: /^\.github\/workflows\/ci\.yml$/, reason: "the hosted verify jobs' definition: their container image, environment and steps are the runtime every light test runs under (212-R1-2)" },
  { pattern: /^\.github\/actions\//, reason: "the shared setup action the hosted verify job runs before the suite (212-R1-2)" },
  { pattern: /^\.nvmrc$/, reason: "the Node version pin (212-R1-2)" },
  { pattern: /^tools\/harvey-tsx$/, reason: "launcher every CLI child runs through" },
  { pattern: /^tools\/test-deps/, reason: "the tracer and its vitest config" },
  { pattern: /^src\/test-deps(?:[^/]*)\.ts$/, reason: "the selector and manifest logic" },
  { pattern: /^src\/test-selection-policy\.ts$/, reason: "this policy" },
  { pattern: /^src\/cli\/test-deps\.ts$/, reason: "the selection CLI" },
  { pattern: /^src\/suite-scope\.ts$/, reason: "light-suite collection allowlist" },
  { pattern: /^src\/heavy-cli-tests\.ts$/, reason: "heavy/light split" },
];

// Deliberately NOT listed (GitLab #3824): src/heavy-test-workloads.json. vitest.config.ts leaves its test files out of
// the light suite, and that is all it does to a run. Which files the suite holds is not taken from the manifest: every
// selecting run asks vitest on the tree under test (`lightSuite` in src/cli/test-deps.ts), and a file the registry moves
// into or out of the suite then has no row, or a row and no test, which is FULL (`unexplainedStaleness`). The weights,
// ids and paths reach a test only through a file read, and each of those is a recorded edge.

// Deliberately NOT listed (GitLab #1730): `.gitlab/merge_request_templates/**`. It was uncovered, so
// every template edit ran the full suite, but src/acceptance-grammar-drift.test.ts now reads the
// template, so it has a measured dependent and an edit selects that test. Listing it here would skip
// the one test that guards it.
export const AFFECTS_NOTHING: readonly PathPolicy[] = [
];

/**
 * GitLab #3782: slow light-suite files that run on main after every merge and are left out of a pull request
 * run unless the pull request changes the file, an input the manifest records it reading or an ALWAYS_FULL
 * path (`mainOnlyLeftOut` and `selectTests` in src/test-deps.ts). Operator-approved list (John, 2026-12-26: the
 * GitLab #3782 files, and the exhaustive parts of the review-scope tests that GitLab #3781 asks for): a file is added or moved
 * only with a new approval. None may be on ci/gitlab/push-time-gates.json's list.
 */
interface MainOnlyTest {
  path: string;
  reason: string;
}

const APPROVED = "GitLab #3782, John, 2026-12-26";
// GitLab #3781: src/review-scope.test.ts stays on every pull request that changes what it reads; its exhaustive rows
// run a CLI or walk the tier rules over many trees. Each of these files reads src/review-scope.ts, so a change to the
// rules or their tables runs them all.
const EXHAUSTIVE = "GitLab #3781, John, 2026-12-26";

export const MAIN_ONLY_TESTS: readonly MainOnlyTest[] = [
  { path: "src/cli/environment-dependency-census.test.ts", reason: `slow: drives the census CLI end to end (${APPROVED})` },
  { path: "src/cli/dry-run-registry-input-cli.test.ts", reason: `slow: spawns the dry-run CLI over pinned registry inputs (${APPROVED})` },
  { path: "src/scan/mechanical-session.test.ts", reason: `slow: mechanical context lifetime and provenance (${APPROVED})` },
  { path: "src/effectiveness-route-graph.test.ts", reason: `slow: effectiveness inventory route graph (${APPROVED})` },
  { path: "src/cli/run-audit-replay.test.ts", reason: `slow: run-audit replay through child processes (${APPROVED})` },
  { path: "src/cli/dry-run-observe-cli.test.ts", reason: `slow: the live-OSV observation exit of the dry-run CLI (${APPROVED})` },
  { path: "src/scan/rule-corpus-pairing.test.ts", reason: `slow: every counted rule is paired with corpus evidence (${APPROVED})` },
  { path: "src/fix/rerun-engines.test.ts", reason: `slow: rerun engine taxonomy ownership (${APPROVED})` },
  { path: "src/source-inventory.test.ts", reason: `slow: builds real TypeScript programs (${APPROVED})` },
  { path: "src/review-scope-manifests.test.ts", reason: `slow: the tier rules over pnpm settings, test-routing files and package manifests (${EXHAUSTIVE})` },
  { path: "src/review-scope-supply-chain.test.ts", reason: `slow: the tier rules over lockfiles and the verify script chain (${EXHAUSTIVE})` },
  { path: "src/review-scope-gate.test.ts", reason: `slow: the review gate and history through the CLI, over fixture repositories (${EXHAUSTIVE})` },
  { path: "src/review-scope-rule-code.test.ts", reason: `slow: the CLI refusing rule code that is not the commit it reports on (${EXHAUSTIVE})` },
  { path: "src/review-scope-rule-code-newer-main.test.ts", reason: `slow: the CLI rating an MR by two rule sets (${EXHAUSTIVE})` },
  { path: "src/review-scope-rule-code-data.test.ts", reason: `slow: the CLI reading rule data and a planted checkout (${EXHAUSTIVE})` },
];

/**
 * GitLab #3782: markers reviewed as no input of one test file. A `repo` or `opaque` marker says the trace could not
 * record what the test reads, so the file runs on every change. An entry here says that for this file it can: the
 * named command's result is not an input, and everything else is a recorded edge. On a pull request run the file is
 * then selected by its recorded edges alone (`selectTests` in src/test-deps.ts). Any marker the entry does not name
 * keeps the file on every run. A marker names a subcommand and not its arguments, so `calls` lists every source line of
 * the file that starts that program, and src/test-deps.test.ts fails when the file's lines differ.
 */
interface DeclaredMarkers {
  path: string;
  markers: readonly string[];
  program: string;
  calls: readonly string[];
  reason: string;
}

export const DECLARED_NON_INPUT_MARKERS: readonly DeclaredMarkers[] = [
  {
    path: "src/cli/args-positional-ratchet.test.ts",
    markers: ["git status"],
    program: "git",
    calls: [`execFile("git", ["status", "--porcelain", "--untracked-files=all"], { cwd: REPO_ROOT, maxBuffer: 64 * 1024 * 1024 }, (error, stdout) => (error ? reject(error) : resolve(stdout)));`],
    reason: "compares the tree's status before and after its own runs, so what the tree holds is not an input of the result; what the CLIs under test read is recorded as child-process edges (GitLab #3782)",
  },
];

/**
 * Programs the tracer does not enter (not Node, not a shell) that read no repo file beyond the
 * arguments it already records, matched by executable name. Any other untraceable child keeps its
 * test on every selection (an `opaque` edge).
 */
const UNTRACED_NON_READERS: readonly PathPolicy[] = [
  { pattern: /^esbuild$/, reason: "tsx's transform service: it compiles exactly the modules the child's loader hooks already record" },
  { pattern: /^sysctl$/, reason: "kernel parameters (core count); no file input" },
  { pattern: /^(?:ps|pgrep)$/, reason: "process table; no file input" },
  { pattern: /^which$/, reason: "PATH lookup; no repo input" },
  { pattern: /^mkfifo$/, reason: "creates a pipe; no file input" },
  { pattern: /^(?:sleep|echo)$/, reason: "no input" },
  { pattern: /^(?:chmod|tar)$/, reason: "acts on its arguments, which the argument scan records" },
  { pattern: /^curl$/, reason: "network only" },
  { pattern: /^chrome-headless-shell$/, reason: "browser driven over a socket; no repo file input" },
  { pattern: /^gh$/, reason: "a stub written to a scratch directory by the tests that spawn it (src/cli/validate-acceptance.test.ts); the real GitHub CLI is network-only and dead since the GitLab migration" },
];

/**
 * GitLab #3824: package.json fields nothing between the hosted job's install and a test's result reads without a
 * recorded edge. Node takes `type`, `exports`, `imports`, `main` and `name` from the file in native code the tracer does
 * not see, and pnpm hands `name`, `version`, `config`, `engines` and `bin` to every script as npm_package_ variables
 * (MEASURED 2026-12-28 in pnpm 11.1.3), so none of those is here. A field added here needs the same check.
 */
const PACKAGE_JSON_INERT_FIELDS: readonly string[] = ["description"];

/** The script whose chain holds every script the hosted verify jobs run (.github/workflows/ci.yml); src/test-deps.test.ts holds the two together. */
const SUITE_ENTRY_SCRIPT = "verify";
/** Scripts `pnpm install` or another pnpm command runs by itself, hooks included. */
const LIFECYCLE_SCRIPT = /^(?:(?:pre|post)?(?:install|uninstall|prepare|pack|publish|version|rebuild)|prepublishOnly|dependencies|pnpm:.*)$/;

/** A script name that pnpm, a shell and a JavaScript object read only as itself: not empty, no blank, no path or pattern, no name every object answers to. */
const isOrdinaryScriptName = (name: string): boolean => /^[A-Za-z][\w:.-]*$/.test(name) && !(name in {});

type PackageJson = Record<string, unknown> & { scripts: Record<string, string> };

/**
 * The parsed manifest, or null unless it holds a `scripts` object of strings and is written exactly as JSON.stringify
 * writes it, which a file with a repeated key (Node and pnpm may resolve one differently) never is. U+FFFD is what a
 * byte that is no UTF-8 decodes to, so two files that hold it may differ where their texts agree.
 */
function plainPackageJson(text: string): PackageJson | null {
  let value: unknown;
  try { value = JSON.parse(text); } catch { return null; }
  if (value === null || typeof value !== "object" || Array.isArray(value) || `${JSON.stringify(value, null, 2)}\n` !== text || text.includes("\uFFFD")) return null;
  const scripts = (value as { scripts?: unknown }).scripts;
  if (scripts === undefined || scripts === null || typeof scripts !== "object" || Array.isArray(scripts) || Object.values(scripts).some((script) => typeof script !== "string")) return null;
  return value as PackageJson;
}

/** The names whose values differ, or that one side alone holds. Own entries only: `__proto__` is a key like any other in JSON. */
function differingKeys(a: object, b: object): string[] {
  const [x, y] = [a, b].map((side) => new Map(Object.entries(side).map(([key, value]) => [key, JSON.stringify(value)]))) as [Map<string, string>, Map<string, string>];
  return [...new Set([...x.keys(), ...y.keys()])].filter((key) => x.get(key) !== y.get(key)).sort();
}

/** The entry script, every script whose name stands anywhere in the text of one already found, and their hooks. More than what runs, never less. */
function suiteLaunchScripts(scripts: Record<string, string>): Set<string> {
  const found = new Set([SUITE_ENTRY_SCRIPT]);
  for (const name of found) {
    const text = scripts[name] ?? "";
    for (const other of Object.keys(scripts)) if (text.includes(other) || other === `pre${name}` || other === `post${name}`) found.add(other);
  }
  return found;
}

/**
 * GitLab #3824: what a package.json edit changes of the suite's toolchain, or null when it changes nothing of it. Null
 * means only inert fields and scripts that neither an install nor the verify chain runs differ; a test that reads the
 * file or runs one of its scripts through pnpm holds an edge to it and is selected as for any other path. Whatever is
 * not recognised is a change.
 */
export function packageJsonSuiteChange(before: string, after: string): string | null {
  const [old, now] = [plainPackageJson(before), plainPackageJson(after)];
  if (!old || !now) return "it is not plain two-space JSON with a scripts object of strings on both sides, so its fields are not compared";
  const launch = new Set([...suiteLaunchScripts(old.scripts), ...suiteLaunchScripts(now.scripts)]);
  // Each name that differs has to be shown harmless; a name nobody foresaw is a change (449-S1-1).
  const inertField = (name: string): boolean => PACKAGE_JSON_INERT_FIELDS.includes(name) && [old[name], now[name]].every((value) => value === undefined || typeof value === "string");
  const inertScript = (name: string): boolean => isOrdinaryScriptName(name) && !launch.has(name) && !LIFECYCLE_SCRIPT.test(name);
  // Escaped, so that a name with a line break stays inside its own line of the job log.
  const quoted = (name: string): string => `\`${JSON.stringify(name).slice(1, -1)}\``;
  const changes = [
    ...differingKeys(old, now).filter((name) => name !== "scripts" && !inertField(name)).map((name) => `its ${quoted(name)} differs`),
    ...differingKeys(old.scripts, now.scripts).filter((name) => !inertScript(name)).map((name) => `its script ${quoted(name)} differs, which is not shown to stay out of the install and the verify job`),
  ];
  return changes.length === 0 ? null : changes.join("; ");
}

export function isUntracedNonReader(name: string, policy: readonly PathPolicy[] = UNTRACED_NON_READERS): boolean {
  return policy.some((rule) => rule.pattern.test(name));
}

export function alwaysFullReason(path: string, policy: readonly PathPolicy[] = ALWAYS_FULL): string | null {
  return policy.find((rule) => rule.pattern.test(path))?.reason ?? null;
}

export function affectsNothingReason(path: string, policy: readonly PathPolicy[] = AFFECTS_NOTHING): string | null {
  return policy.find((rule) => rule.pattern.test(path))?.reason ?? null;
}

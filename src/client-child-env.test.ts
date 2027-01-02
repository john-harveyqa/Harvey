// GitLab #2350: a child that runs the client's own code gets an allowlisted environment, never the operator's.
// Three parts: the builder itself; the discovery ratchet over every child_process call the audited spawn policy
// (src/secret-spawn-policy.json, conserved against the source by src/secret-spawn-guard.test.ts) records; and the
// journey runner's seam. The other seams are tested beside their own code (fix/verify, mutation-scan, the mutation
// workspace runner, lighthouse-scan, the next-auth mint, the corpus package manager). GitLab #2391 adds a fourth: the
// same census for child_process calls under tools/, which the spawn policy does not cover, and for what run-audit's
// steps load (the M10 Prisma seam is in src/audit-runner.test.ts).
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CLIENT_ENV_PASSTHROUGH, clientChildEnv } from "./client-child-env.js";
import { readRecursiveSafe, statSafe } from "./fs-walk.js";
import { spawnBoundedJourneyTask } from "./journey-run-exec.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const FAKE = "harvey-fake-engagement-token-2350";

describe("clientChildEnv (GitLab #2350)", () => {
  const parent = { PATH: "/usr/bin:/bin", HOME: "/home/operator", LANG: "en_US.UTF-8", HARVEY_FAKE_ENGAGEMENT_TOKEN: FAKE, DATABASE_URL: "postgres://op:pw@prod/db", npm_config__authToken: "npm-token", HTTPS_PROXY: "http://user:pw@proxy:8080", NODE_ENV: "production" };

  it("keeps the allowlisted parent names and drops every other parent variable", () => {
    expect({ ...clientChildEnv(parent) }).toEqual({ PATH: "/usr/bin:/bin", HOME: "/home/operator", LANG: "en_US.UTF-8" });
  });

  it("adds grants verbatim, lets a grant win over a parent value and leaves out an undefined one", () => {
    expect({ ...clientChildEnv(parent, { DATABASE_URL: "postgres://standup/db", PATH: "/granted", TZ: undefined }) }).toEqual({ PATH: "/granted", HOME: "/home/operator", LANG: "en_US.UTF-8", DATABASE_URL: "postgres://standup/db" });
  });

  it("passes the names the operator lists, and only those", () => {
    const env = clientChildEnv({ ...parent, [CLIENT_ENV_PASSTHROUGH]: " HTTPS_PROXY, DATABASE_URL ,," });
    expect(env.HTTPS_PROXY).toBe(parent.HTTPS_PROXY);
    expect(env.DATABASE_URL).toBe(parent.DATABASE_URL);
    expect(env.HARVEY_FAKE_ENGAGEMENT_TOKEN).toBeUndefined();
    expect(env[CLIENT_ENV_PASSTHROUGH]).toBeUndefined();
  });

  it("refuses a passthrough entry that is not a variable name", () => {
    expect(() => clientChildEnv({ ...parent, [CLIENT_ENV_PASSTHROUGH]: "DATABASE_URL,$(id)" })).toThrow(/"\$\(id\)"/);
  });

  // src/corpus-dependency-preparation.ts builds its installs' environment from these names; the package-manager launcher
  // cuts that environment to the allowlist, so every one of them must survive the cut.
  it("keeps every name the corpus dependency preparation hands its installs", () => {
    const names = ["CI", "HOME", "PATH", "TMPDIR", "COREPACK_ENV_FILE", "COREPACK_HOME", "COREPACK_DEFAULT_TO_LATEST", "COREPACK_ENABLE_PROJECT_SPEC", "COREPACK_ENABLE_STRICT", "COREPACK_ENABLE_NETWORK", "COREPACK_ENABLE_AUTO_PIN", "COREPACK_NPM_REGISTRY", "COREPACK_INTEGRITY_KEYS", "PNPM_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "LOCALAPPDATA"];
    const source = readFileSync(join(ROOT, "src/corpus-dependency-preparation.ts"), "utf8");
    const listed = /const SELECTOR_ENVIRONMENT = \[([^\]]*)\]/.exec(source)?.[1];
    expect(listed, "SELECTOR_ENVIRONMENT moved; update this test").toBeDefined();
    expect([...listed!.matchAll(/"([A-Z_]+)"/g)].map((match) => match[1]).every((name) => names.includes(name!))).toBe(true);
    const env = clientChildEnv(Object.fromEntries(names.map((name) => [name, `value-${name}`])));
    expect(Object.keys(env).sort()).toEqual([...names].sort());
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// The discovery ratchet. Every child_process call is a row of the audited spawn policy, and the spawn guard fails until a
// new call has one. Here every row's `path#symbol` must be classified: a child that runs client code (its environment
// must be built by a reviewed builder, below), a wrapper whose call sites are classified by the program they start, or a
// child that runs only Harvey's own code or a tool on client files as data. A new spawn in a new function fails until it
// is classified. Not caught: a second spawn added inside a function already classified as Harvey-only.
// ---------------------------------------------------------------------------------------------------------------------

/** Builders whose result is the whole environment of a client-code child. */
const BUILDERS = new Set(["clientChildEnv", "knipChildEnv"]);

/**
 * The inventory (criterion 1): each child that runs client code by design, what it runs and what it is granted.
 * GitLab #2383 (operator decision 2026-12-01: sandbox like knip) adds `sandbox`: "seatbelt" when the child runs under
 * src/client-sandbox.ts on a host with a sandbox, or the open issue that carries it and why it is not there yet (what
 * was measured and what was only read is in each issue).
 */
type Sandboxing = "seatbelt" | { issue: number; why: string };
// GitLab #2449 (operator ruling 2026-12-03, option B): where the host has a sandbox, M8's install goes through
// src/client-install.ts into the copy Stryker runs from; these calls are the in-place install of a host with none.
const INSTALL_WITHOUT_SANDBOX: Sandboxing = { issue: 2368, why: "runs only where the host has no sandbox (Linux) or the operator turned it off with HARVEY_CLIENT_SANDBOX=unavailable; on macOS the install runs sandboxed in a throwaway copy (src/client-install.ts, GitLab #2449)" };
const CLIENT_CODE: Record<string, { runs: string; grants: string; sandbox: Sandboxing }> = {
  "src/fix/verify.ts#runCommand.<callback:Promise:0>": { runs: "the client's verify commands (its CI steps, test and build scripts) through /bin/sh", grants: "HARVEY_CLIENT_VERIFY_COMMAND, the program itself", sandbox: "seatbelt" },
  // GitLab #4258: both in-place installs, at the target and at a workspace root, are this one ownedRunSync call.
  "src/cli/mutation-scan.ts#installInPlace": { runs: "the client's package manager installing Stryker into the target or at its workspace root (its .npmrc, lifecycle scripts)", grants: "nothing", sandbox: INSTALL_WITHOUT_SANDBOX },
  // GitLab #2449: the marker tests are in src/client-install.test.ts (the stand-ups' install) and src/cli/mutation-scan.test.ts
  // (M8's two installs); the copy is Harvey's (stageInstallCopy, or M8's staged Stryker copy).
  // GitLab #4049: the call is ownedRunSync's (RELAY below), which starts it as the leader of its own process group.
  "src/client-install.ts#installInRunCopy": { runs: "the client's package manager in a throwaway copy of the checkout: M8's Stryker install (lifecycle scripts) and the stand-ups' npm install --ignore-scripts (the checkout's .npmrc)", grants: "CI=1 for the stand-ups", sandbox: "seatbelt" },
  // GitLab #2448: the marker tests of these five are in src/cli/mutation-scan.test.ts ("M8's client-code children run in
  // the sandbox"). The workspace runner's Harvey CLI branch runs outside the sandbox by design (it reads Harvey's
  // checkout) and sandboxes the client children it starts at their own spawns, runStryker and compareMutantWithNativeVitest.
  "src/cli/mutation-scan.ts#runSuite": { runs: "the client's test runner (stub check)", grants: "the TZ/LANG/LC_ALL values the target declares for its suite (detectTestEnv)", sandbox: "seatbelt" },
  "src/cli/mutation-scan.ts#runStryker": { runs: "Stryker from the client's node_modules, running its suite", grants: "the target-declared test values", sandbox: "seatbelt" },
  // GitLab #3312: program text Stryker starts, so the checks below, which read this repository's own calls, do not read it.
  // It starts the suite inside the run of the row above, with that run's environment less its own variable.
  "src/mutation-sandbox.ts#template:STRYKER_COMMAND_PROGRAM": { runs: "the test command of Stryker's command runner, started by Stryker", grants: "nothing beyond what runStryker's child was given", sandbox: "seatbelt" },
  "src/cli/mutation-scan.ts#runLineCoverage": { runs: "the client's test runner under coverage", grants: "the target-declared test values", sandbox: "seatbelt" },
  "src/cli/mutation-scan.ts#compareMutantWithNativeVitest": { runs: "the client's vitest", grants: "the target-declared test values", sandbox: "seatbelt" },
  // GitLab #4289: its marker test is in the same describe of src/cli/mutation-scan.test.ts.
  "src/cli/mutation-scan.ts#testFilesStrykerOmitted": { runs: "the client's vitest listing its tests, which loads its configuration and test files", grants: "the target-declared test values", sandbox: "seatbelt" },
  "src/mutation-workspace-runner.ts#command": { runs: "a workspace's vitest discovery and baseline, and Harvey's mutation CLI that runs its tests", grants: "the workspace-declared test values, CI=true, and TSX_TSCONFIG_PATH for Harvey's own CLI", sandbox: "seatbelt" },
  "src/journey-run-exec.ts#spawnBoundedJourneyTask.<callback:Promise:0>": { runs: "the client's end-to-end suite", grants: "the environment admission built (src/journey-run-admission.ts): toolchain PATH, a task TMPDIR, fixed CI/colour/locale values, HOME and browser caches, operator-approved names, the report path", sandbox: { issue: 2451, why: "not wired in: the headless shell starts under the profile with its own rendezvous mach name opened (MEASURED on GitLab #2451), but that browser mode is not in the profile yet, an admitted non-loopback origin needs an operator decision, and the suite's output folder is not yet redirected out of the checkout" } },
  "src/pentest/next-auth-session.ts#mintNextAuthSession": { runs: "node -e resolving the target's own next-auth", grants: "HARVEY_MINT_NEXTAUTH_SECRET, the signing secret", sandbox: "seatbelt" },
  // GitLab #2450: the marker tests of these two are in src/client-app-run.test.ts ("the stand-ups' and Lighthouse's app
  // steps, enforced"), and each caller's seam beside it (live-standup, prisma-standup, lighthouse-scan).
  "src/client-app-run.ts#runClientStep": { runs: "the target's npm build (both stand-ups and Lighthouse) and its Prisma CLI through npx (the Prisma stand-up), in the copy Harvey made for the run", grants: "the stand-ups' app values (the disposable stack's URLs and keys or database URL, NEXTAUTH_SECRET, .env.example placeholders, a forced custom-auth secret), PORT, HOSTNAME, CI; for the Prisma CLI the database URL in every datasource name and its package cache", sandbox: "seatbelt" },
  "src/client-app-run.ts#startClientApp": { runs: "the target's start script, `next start` or `vite preview` (both stand-ups and Lighthouse), in the copy Harvey made for the run", grants: "the stand-ups' app values, PORT, HOSTNAME, CI; nothing for Lighthouse", sandbox: "seatbelt" },
  "src/corpus-package-manager.ts#observePackageManager.<callback:Promise:0>": { runs: "the target's package manager and install (lifecycle scripts), in the clone Harvey made", grants: "the caller's preparation environment cut to the allowlist, Harvey's NODE_OPTIONS preload and HARVEY_MANAGER_TRACE", sandbox: "seatbelt" },
  "src/cli/quality-scan.ts#execKnip": { runs: "knip, which evaluates the client's configuration files (GitLab #2349)", grants: "knipChildEnv: its own PATH, HOME and TMPDIR, the locale, the loader cache setting", sandbox: "seatbelt" },
};

/**
 * GitLab #4049: ownedRunSync (src/client-run-sync.ts) starts a client-code run through a process of Harvey's own, so the
 * spawn itself is in the runner and names whatever it is handed. The rules on a client-code spawn (its environment's
 * builder, its sandbox wrapper) are held at each production call of ownedRunSync instead, and each caller is a row of
 * CLIENT_CODE.
 */
const RELAY = { name: "ownedRunSync", module: "src/client-run-sync.ts", spawn: "src/client-run-sync-runner.ts#runOwned" };

const CLIENT_PROGRAMS = new Set(["npm", "npx", "node", "yarn", "bun", "corepack", "pnpm"]);
// git is not one: in a target's checkout it goes through src/client-git.ts (GitLab #2348).
const HARVEY_TOOLS = new Set(["psql", "curl", "docker", "supabase", "lsof", "bash"]);

/** Wrappers that start both kinds of child: each call site is classified by the literal program it starts. */
const WRAPPERS: Record<string, { reason: string; files: Record<string, string[]> }> = {
  "src/pentest/live-standup.ts#createStandUpCommands.sh": {
    reason: "the stand-ups' command runner: psql, curl, docker, supabase, lsof and Harvey's own pentest CLI, and the target's npm install on a host with no sandbox (its build and Prisma CLI go through src/client-app-run.ts, GitLab #2450)",
    files: { "src/pentest/live-standup.ts": ["Sh"], "src/pentest/prisma-standup.ts": ["Sh"], "src/pentest/app-bind.ts": ["Run"] },
  },
};

const GIT = "git in a repository Harvey created or its own, never a client checkout (src/client-git.test.ts reviews every git child, GitLab #2348)";
const CLIENT_GIT = "git in a client checkout through src/client-git.ts, which runs nothing the checkout's configuration names and builds the environment (GitLab #2348)";
const HARVEY_REPO = "runs in or on Harvey's own repository";
const SCANNER = "a scanner binary reading client files as data";
const FORGE = "a forge CLI (glab or gh) on Harvey's own tracker";
const HARVEY_CLI = "Harvey's own CLI; the client-code children it starts are classified at their own spawn";
const NOT_CLIENT_CODE: Record<string, string> = {
  "src/cli/breadth-sweep.ts#runScanner": HARVEY_CLI,
  "src/cli/corpus-drift.ts#runMutationScan": HARVEY_CLI,
  "src/cli/corpus-m8.ts#<module>": HARVEY_CLI,
  "src/cli/cpu-bound-child-test-support.ts#startCpuBoundedChild": "test support: starts the owned tests' own programs",
  "src/cli/dry-run-drift.ts#changedPaths": HARVEY_REPO,
  "src/cli/dry-run.ts#buildScratchTarget": "git in the repository Harvey initialises over a copy of --target that takes no .git entry (GitLab #2348)",
  "src/cli/dry-run.ts#generateDryRun": "git in the repository Harvey initialises over a copy of --target that takes no .git entry (GitLab #2348)",
  "src/cli/dry-run.ts#main": "a scanner --version probe",
  "src/cli/environment-dependency-census.ts#generateInOwnProcess": HARVEY_REPO,
  "src/cli/environment-dependency-census.ts#git": HARVEY_REPO,
  "src/cli/epic.ts#openEditor": "the operator's own EDITOR on an operator file",
  "src/cli/escape-rate.ts#mergeCount": HARVEY_REPO,
  "src/github-read.ts#githubApi": FORGE,
  "src/cli/fixture-drift.ts#gitleaksDrift.<callback:requireBinary:1>": "a scanner --version probe",
  "src/cli/fixture-drift.ts#gitleaksDrift.rerun": "Harvey's own fixture builder script",
  "src/cli/fixture-drift.ts#jscpdDrift.<callback:requireBinary:1>": "a scanner --version probe",
  "src/cli/fixture-drift.ts#jscpdDrift.rerun": "jscpd on Harvey's own calibration fixture",
  "src/cli/fixture-drift.ts#knipDrift.<callback:requireBinary:1>": "a scanner --version probe",
  "src/cli/fixture-drift.ts#knipDrift.rerun": "knip on Harvey's own synthetic seed",
  "src/cli/fixture-drift.ts#semgrepDrift.<callback:requireBinary:1>": "a scanner --version probe",
  "src/cli/fixture-drift.ts#semgrepDrift.rerun": "Harvey's own fixture builder script",
  "src/cli/fixture-drift.ts#strykerDrift": "npm ci in Harvey's own calibration test-quality fixture",
  "src/cli/fixture-drift.ts#strykerDrift.rerun": "Stryker in Harvey's own calibration test-quality fixture",
  "src/cli/fixture-drift.ts#trufflehogDrift.<callback:requireBinary:1>": "a scanner --version probe",
  "src/cli/genai-admission-census.ts#<module>": GIT,
  "src/cli/genai-admission-census.ts#tallyFor": GIT,
  "src/cli/guard-mutation-census.ts#main.<callback:Promise:0>": FORGE,
  "src/cli/osv-fixture-drift.ts#osvVersion": "a scanner --version probe",
  "src/cli/osv-fixture-drift.ts#runOsvScanner": "osv-scanner on Harvey's own calibration lockfile",
  "src/cli/path-scope-census.ts#git": HARVEY_REPO,
  "src/cli/recapture-trufflehog-fixtures.ts#<module>": "a scanner --version probe",
  "src/cli/relay-census.ts#<module>": FORGE,
  "src/cli/review-replay.ts#git": HARVEY_REPO,
  "src/cli/review-replay.ts#runReviewer.<callback:Promise:0>": "claude on a checkout of Harvey's own repository",
  "src/path-holders.ts#runLsof": "lsof on a temporary directory the replay itself created: no client file or script",
  "src/cli/secbench-tree.ts#build": "npm with Harvey-written package.json and --ignore-scripts or --package-lock-only: no client file or script",
  "src/cli/superseded-acceptance-census.ts#<module>": FORGE,
  "src/cli/test-deps.ts#git": HARVEY_REPO,
  "src/cli/test-deps.ts#lightSuite": HARVEY_REPO,
  "src/cli/validate-acceptance.ts#currentRepo": FORGE,
  "src/cli/validate-acceptance.ts#gh": FORGE,
  "src/cli/validate-alert-paths.ts#<module>": HARVEY_REPO,
  "src/cli/validate-alert-paths.ts#runGh.<callback:retrying:0>": FORGE,
  "src/cli/validate-free-recall.ts#<module>": GIT,
  "src/cli/validate-free-recall.ts#runMechanicalTier": HARVEY_CLI,
  "src/cli/validate-memory.ts#gitRaw": HARVEY_REPO,
  "src/cli/validate-reasons.ts#blameLine": HARVEY_REPO,
  "src/cli/validate-reasons.ts#branchCommits": HARVEY_REPO,
  "src/cli/validate-reasons.ts#commitsSince": HARVEY_REPO,
  "src/cli/validate-reasons.ts#ghOutput": FORGE,
  "src/cli/validate-reasons.ts#runFalsifier": "falsifier programs recorded in Harvey's own repository",
  "src/cli/validate-source-recall.ts#<module>": GIT,
  "src/cli/validate-source-recall.ts#git": GIT,
  "src/cli/validate-supervised-declines.ts#gh": FORGE,
  "src/cli/validate-test-only-exports.ts#runKnip": "knip on Harvey's own repository",
  "src/corpus-dependency-preparation.ts#discoverKnipExecutableConfigs.<callback:Promise:0>": "Harvey's discovery script importing only knip's own modules; it reads client configuration as JSON",
  "src/corpus-drift-relevance.ts#git": GIT,
  "src/corpus-drift-relevance.ts#prefetchBlobs": GIT,
  "src/corpus-mechanical-readiness.ts#currentHarnessReceipt": HARVEY_REPO,
  "src/corpus-mechanical-readiness.ts#currentMechanicalTargetProvenanceAdapter.git": GIT,
  "src/corpus-mechanical-readiness.ts#materializePinnedTrackedTree": GIT,
  "src/corpus-mechanical-readiness.ts#prepareCurrentMechanicalTarget": GIT,
  "src/corpus-scanner-runner.ts#waitForScannerChild.<callback:Promise:0>": HARVEY_CLI,
  "src/client-git.ts#cloneClientRepository": CLIENT_GIT,
  "src/client-git.ts#endMarked": "a fixed /bin/ps read of the process table with a literal environment; no client data in argv (GitLab #4089)",
  "src/client-run-sync.ts#ownedRunSync": "Harvey's own committed runner script, given a three-constant environment; the client run reaches it as data on its standard input (GitLab #4049, RELAY above)",
  "src/client-git.ts#operatorGit": "git config reading back the launcher's own override outside any repository, with the launcher's environment",
  "src/client-git.ts#pushClientCommit": "the fix tier's live git push, in a clone Harvey makes from the client's repository (no client configuration, hook or include), over https or ssh only, with clientChildEnv plus the operator's ssh agent, ssh and credential settings (GitLab #2413)",
  "src/client-git.ts#operatorRead": "git config and git version reading the operator's own configuration outside any repository",
  "src/client-git.ts#run": CLIENT_GIT,
  "src/client-git.ts#runClientGitAsync.<callback:Promise:0>": CLIENT_GIT,
  "src/client-sandbox.ts#detectClientSandbox": "node -e 0 under sandbox-exec, probing the sandbox",
  "src/client-sandbox.ts#nodeImageFiles": "node -e 0, listing the images Node loads",
  "src/coverage-census.ts#git": HARVEY_REPO,
  "src/disposable-target.ts#gitSentinel": "git reading a client checkout through a private control view Harvey writes (only inert settings, no hooks) with a fixed environment",
  "src/disposable-target.ts#gitSentinel.flatten": "git config --no-includes --file on a copy of the client's config, in Harvey's private control view, with a fixed environment",
  "src/doctrine.ts#checkoutDrift.git": HARVEY_REPO,
  "src/doctrine.ts#supervisedFiles": HARVEY_REPO,
  "src/environment-dependency-census-discovery.ts#readCensusSnapshot.git": HARVEY_REPO,
  "src/fix/materialize-calibration.ts#git": "git in Harvey's own generated calibration worktree",
  "src/fix/syntax-checkers.ts#runChecker": "gofmt or rustfmt parsing a client file as data",
  "src/fix/transport.ts#defaultRunner": "gh, the operator's forge CLI, started in the filesystem root with GH_REPO naming the client's repository and clientChildEnv plus the operator's gh settings; git goes through src/client-git.ts (GitLab #2413)",
  "src/grouped-spawn.ts#runInOwnGroup.<callback:Promise:0>": "its only caller, src/cli/test-deps.ts, runs Harvey's own vitest",
  "src/guard-mutation-process.ts#runGuardCommand": HARVEY_REPO,
  "src/heavy-test-plan.mjs#main": HARVEY_REPO,
  "src/history-publication-inspection.ts#git": GIT,
  "src/history-publication-inspection.ts#readObjects.<callback:Promise:0>": GIT,
  "src/history-publication-inspection.ts#scan": SCANNER,
  "src/local-verify.ts#capture": HARVEY_REPO,
  "src/local-verify.ts#run": HARVEY_REPO,
  "src/probe-exec.ts#executeChild.<callback:Promise:0>": "run-audit's probe runner: every ctx.exec call starts pnpm with a Harvey script (checked below)",
  "src/prepush.ts#runCommand": "pnpm prepush: Harvey's own gate tests, effectiveness digest, census, knip and git, over its own checkout, never a client's tree (GitLab #3779)",
  "src/process-group-cpu.ts#processGroupCpuMs.<callback:Promise:0>": "the system ps",
  "src/cli/signal-guard-test-support.ts#readOwnTable": "test support: a fixed /bin/ps read of the process table for the signal guard, no client data in argv (GitLab#2604)",
  "src/cli/process-start-test-support.ts#startOf": "test support: a fixed /bin/ps read of one process a test started, no client data in argv (GitLab#2604)",
  "src/owned-group-watch.ts#startedAt": "a fixed /bin/ps read of the start time of one child Harvey just spawned, with a constructed environment; no client data in argv (GitLab#2968)",
  "src/owned-group-watch.ts#watchOwnedGroup": "Harvey's own committed watcher script, given a pid, a start time and a two-constant environment; it runs no client code and receives none of the client child's grants (GitLab#2968)",
  "src/owned-group-watcher.mjs#leader": "the watcher's fixed /bin/ps read of who holds one pid, under the two-constant environment it was started with; no client data in argv (GitLab#2968)",
  "src/process-tree.ts#readProcessTable": "a fixed /bin/ps read of the process table with a constructed environment; no client data in argv (GitLab#2604)",
  "src/python-child.ts#runIsolatedPython": "python3 -I running Harvey's own program text",
  "src/python-child.ts#runIsolatedPythonAsync.<callback:Promise:0>": "python3 -I running Harvey's own program text",
  "src/mac-owed-gitlab.ts#glab": FORGE,
  "src/rate-limit-retry.ts#glabReader.<anonymous-function>": FORGE,
  "src/review-threads-github.ts#createGhApi.graphql": FORGE,
  "src/review-threads.ts#createGlabApi.run": FORGE,
  "src/review-threads-cloud.ts#ghRest.run": FORGE,
  "src/review-verdicts.ts#createCommentsApi.run": FORGE,
  // GitLab #2454: the system's own log tool and sandbox-exec with fixed argv; the client's check they watch is classified at src/fix/verify.ts.
  "src/sandbox-denials.ts#watchSandboxDenials.<callback:Promise:0>": "/usr/bin/log stream reading the sandbox's denial reports, with a fixed predicate, PATH and LC_ALL only",
  "src/sandbox-denials.ts#watchSandboxDenials.<callback:Promise:0>.delivered": "/bin/cat under sandbox-exec with Harvey's own fixed profile, denied one read as the report stream's marker; env {}",
  "src/scan/built-bundle-secrets.ts#runBounded.<callback:Promise:0>": SCANNER,
  "src/scan/corpus-clone.ts#cloneAtPin": GIT,
  "src/scan/corpus-clone.ts#cloneAtPin.git": GIT,
  "src/scan/corpus-clone.ts#cloneAtPinCached": GIT,
  "src/scan/corpus-clone.ts#isFreshClone": GIT,
  "src/scan/dependencies.ts#runOsvScanner": SCANNER,
  "src/scan/duplication.ts#runJscpd": SCANNER,
  "src/scan/git-history-secret-gate.ts#git": "git in Harvey's own generated history fixture",
  "src/scan/git-history-secret-gate.ts#runTruffleHogGitJson": SCANNER,
  "src/scan/knip-calibration.ts#scoreKnipCalibration": HARVEY_CLI,
  "src/scan/mechanical-phase-cache.ts#binaryVersion": "a scanner --version probe",
  "src/scan/mechanical-phase-cache.ts#resolveGitTree": GIT,
  "src/scan/rule-corpus-pairing.ts#pairUnits": HARVEY_REPO,
  "src/scan/secrets.ts#runGitleaks": SCANNER,
  // GitLab #4258: an ownedRunSync call (RELAY above); src/scan/scanner-root.test.ts holds its built environment.
  "src/scan/secrets.ts#runTruffleHogJson": SCANNER,
  "src/scan/semgrep-pin.ts#semgrepEngineMismatch": "a scanner --version probe",
  "src/scan/semgrep-pin.ts#venvVersion": "a scanner --version probe",
  "src/scan/semgrep.ts#execSemgrep": SCANNER,
  "src/scan/semgrep.ts#execSemgrepAsync.<callback:Promise:0>": SCANNER,
  "src/scan/semgrep.ts#fetchRegistryPack": "curl fetching a Semgrep registry pack",
  "src/scan/semgrep.ts#validateRegistryPackConfigs": SCANNER,
  "src/scan/supabase-splinter.ts#runSplinter": "psql running Harvey's own SQL against the stand-up database",
  "src/trackers/fix-diff.ts#defaultRunner.<callback:Promise:0>": "the effect command a caller names (no production caller names one); git goes through src/client-git.ts",
  "src/readiness-process-containment.ts#template:OBSERVER": "Harvey's own observer program text inside the readiness container",
};

interface PolicyRow { path: string; symbol: string; callKey: string }
interface Policy { entries: PolicyRow[]; templates?: { templateKey: string }[] }
const policy = JSON.parse(readFileSync(join(ROOT, "src/secret-spawn-policy.json"), "utf8")) as Policy;
const CALL_KEY = /^.*:(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork):([0-9a-f]{16}):\d+$/;
const sources = new Map<string, ts.SourceFile>();
const sourceOf = (path: string): ts.SourceFile => {
  let source = sources.get(path);
  if (!source) {
    source = ts.createSourceFile(path, readFileSync(join(ROOT, path), "utf8"), ts.ScriptTarget.Latest, true);
    sources.set(path, source);
  }
  return source;
};
const printer = ts.createPrinter({ removeComments: true });
const unwrap = (node: ts.Expression): ts.Expression => {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) node = node.expression;
  return node;
};
function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

/** The calls in `path` whose printed text has the spawn guard's call-key digest. */
function callsByDigest(path: string, digest: string): ts.CallExpression[] {
  const source = sourceOf(path), found: ts.CallExpression[] = [];
  walk(source, (node) => {
    if (ts.isCallExpression(node) && createHash("sha256").update(printer.printNode(ts.EmitHint.Unspecified, node, source).trim()).digest("hex").slice(0, 16) === digest) found.push(node);
  });
  return found;
}

/** Every production call of RELAY's function: its file, the function it is in, and the call. */
function relayedCalls(): { key: string; path: string; call: ts.CallExpression }[] {
  const found: { key: string; path: string; call: ts.CallExpression }[] = [];
  for (const file of readRecursiveSafe(join(ROOT, "src"))) {
    const path = `src/${file}`;
    if (!/\.[cm]?tsx?$/.test(path) || /\.test\.[cm]?tsx?$/.test(path) || path === RELAY.module || !readFileSync(join(ROOT, path), "utf8").includes(RELAY.name)) continue;
    walk(sourceOf(path), (node) => {
      if (!ts.isCallExpression(node) || node.expression.getText() !== RELAY.name) return;
      let holder: ts.Node = node;
      while (holder.parent && !(ts.isFunctionDeclaration(holder) && holder.name)) holder = holder.parent;
      found.push({ key: `${path}#${ts.isFunctionDeclaration(holder) ? holder.name!.text : "<module>"}`, path, call: node });
    });
  }
  return found;
}

/** Why `call` does not start the program a sandbox wrapper returned in `path`, or undefined when it does. */
function notWrapped(path: string, call: ts.CallExpression): string | undefined {
  const program = call.arguments[0] && unwrap(call.arguments[0]);
  const holder = program && ts.isPropertyAccessExpression(program) && program.name.text === "file" && ts.isIdentifier(program.expression) ? program.expression.text : undefined;
  const wrapped = holder !== undefined && new RegExp(`\\b${holder} = (?:sandboxedClientRun|seatbeltCommand)\\(`).test(sourceOf(path).text);
  return wrapped ? undefined : `the program is \`${program?.getText().slice(0, 60)}\`, not the file of a sandboxedClientRun or seatbeltCommand result`;
}

/** Why `expression` is not an environment built by a reviewed builder, or undefined when it is. */
function notBuilt(path: string, expression: ts.Expression | undefined, seen = new Set<string>()): string | undefined {
  if (!expression) return "no env option, so the child inherits the parent's whole environment";
  const node = unwrap(expression);
  if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && BUILDERS.has(node.expression.text)) {
    // A grant may read one named variable (`process.env[NAME]`), never hand on process.env whole.
    let whole = false;
    if (node.arguments[1]) walk(node.arguments[1], (child) => {
      if (!ts.isPropertyAccessExpression(child) || child.getText() !== "process.env") return;
      const parent = child.parent;
      if (!((ts.isElementAccessExpression(parent) || ts.isPropertyAccessExpression(parent)) && parent.expression === child)) whole = true;
    });
    return whole ? "a grant hands on process.env whole" : undefined;
  }
  if (ts.isIdentifier(node) && !seen.has(node.text)) {
    const declarations: ts.VariableDeclaration[] = [];
    walk(sourceOf(path), (candidate) => { if (ts.isVariableDeclaration(candidate) && ts.isIdentifier(candidate.name) && candidate.name.text === node.text) declarations.push(candidate); });
    if (declarations.length === 0) return `${node.text} is not a variable this file builds`;
    for (const declaration of declarations) {
      const reason = notBuilt(path, declaration.initializer, new Set([...seen, node.text]));
      if (reason) return `${node.text}: ${reason}`;
    }
    return undefined;
  }
  return `env is \`${node.getText().slice(0, 80)}\`, not a call to ${[...BUILDERS].join(" or ")}`;
}

function envOption(call: ts.CallExpression): ts.Expression | undefined {
  const options = call.arguments.slice(1).map(unwrap).find(ts.isObjectLiteralExpression);
  const property = options?.properties.find((member) => member.name !== undefined && ts.isIdentifier(member.name) && member.name.text === "env");
  if (property && ts.isPropertyAssignment(property)) return property.initializer;
  if (property && ts.isShorthandPropertyAssignment(property)) return property.name;
  return undefined;
}

/** Every call of a wrapper in `path`: a callee named `sh`, or a parameter whose declared type is one of `types`. */
function wrapperCalls(path: string, types: string[]): ts.CallExpression[] {
  const calls: ts.CallExpression[] = [];
  const typedParameter = (call: ts.CallExpression, name: string): boolean => {
    for (let node: ts.Node | undefined = call.parent; node; node = node.parent) {
      if (ts.isFunctionLike(node) && node.parameters.some((parameter) => ts.isIdentifier(parameter.name) && parameter.name.text === name && parameter.type !== undefined && ts.isTypeReferenceNode(parameter.type) && types.includes(parameter.type.typeName.getText()))) return true;
    }
    return false;
  };
  walk(sourceOf(path), (node) => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && (node.expression.text === "sh" || typedParameter(node, node.expression.text))) calls.push(node);
  });
  return calls;
}

/** The first three literal argv tokens, read through a variable when every declaration of it in the file agrees. */
function leadingArgs(path: string, args: ts.Expression | undefined): string[] {
  const literal = (node: ts.Expression | undefined): string[] | undefined => node && ts.isArrayLiteralExpression(node) ? node.elements.slice(0, 3).map((element) => (ts.isStringLiteralLike(element) ? element.text : "")) : undefined;
  if (!args || !ts.isIdentifier(args)) return literal(args) ?? [];
  const found = new Set<string>();
  walk(sourceOf(path), (node) => { if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.name.text === args.text) found.add(JSON.stringify(literal(node.initializer && unwrap(node.initializer)) ?? [])); });
  return found.size === 1 ? JSON.parse([...found][0]!) as string[] : [];
}

function wrapperCallProblem(path: string, call: ts.CallExpression): string | undefined {
  const at = `${path}:${sourceOf(path).getLineAndCharacterOfPosition(call.getStart()).line + 1}`;
  const program = call.arguments[0] && unwrap(call.arguments[0]);
  if (!program || !ts.isStringLiteralLike(program)) return `${at}: the program is not a string literal, so it cannot be classified`;
  const leading = leadingArgs(path, call.arguments[1] && unwrap(call.arguments[1]));
  const harveyCli = program.text === "pnpm" && leading[0] === "exec" && leading[1] === "tsx" && (leading[2] ?? "").startsWith("src/cli/");
  if (HARVEY_TOOLS.has(program.text) || harveyCli) return undefined;
  if (!CLIENT_PROGRAMS.has(program.text)) return `${at}: ${program.text} is neither a reviewed tool nor a client program`;
  const problem = notBuilt(path, call.arguments[3]);
  return problem ? `${at}: ${program.text} runs client code but ${problem}` : undefined;
}

describe("client-code children get a built environment (GitLab #2350 discovery ratchet)", () => {
  const rows = policy.entries;
  const keys = new Set([...rows.map((row) => `${row.path}#${row.symbol}`), ...(policy.templates ?? []).map((row) => row.templateKey)]);

  it("reads a populated spawn policy", () => {
    expect(rows.length).toBeGreaterThan(100);
  });

  it("classifies every spawn the audited policy records, and nothing it does not", () => {
    const classified = [CLIENT_CODE, WRAPPERS, NOT_CLIENT_CODE].flatMap((table) => Object.keys(table));
    expect(classified.length, "a key is classified twice").toBe(new Set(classified).size);
    expect(keys.delete(RELAY.spawn), "the relay's own spawn").toBe(true);
    for (const { key } of relayedCalls()) keys.add(key);
    expect([...keys].filter((key) => !classified.includes(key)), "classify each new spawn: CLIENT_CODE, WRAPPERS or NOT_CLIENT_CODE").toEqual([]);
    expect(classified.filter((key) => !keys.has(key)), "stale classification: no policy row has this key").toEqual([]);
  });

  it("builds the environment of every client-code spawn with a reviewed builder", () => {
    const problems: string[] = [];
    for (const row of rows.filter((entry) => `${entry.path}#${entry.symbol}` in CLIENT_CODE)) {
      const digest = CALL_KEY.exec(row.callKey)?.[1];
      const calls = digest ? callsByDigest(row.path, digest) : [];
      if (calls.length === 0) problems.push(`${row.callKey}: no call in ${row.path} has this digest`);
      for (const call of calls) {
        const problem = notBuilt(row.path, envOption(call));
        if (problem) problems.push(`${row.callKey}: ${problem}`);
      }
    }
    const relayed = relayedCalls();
    expect(relayed.length, "the relay census went blind").toBeGreaterThan(0);
    for (const { key, path, call } of relayed) {
      if (NOT_CLIENT_CODE[key] === SCANNER) continue;
      const problem = key in CLIENT_CODE ? notBuilt(path, envOption(call)) : "not a row of CLIENT_CODE";
      if (problem) problems.push(`${key}: ${problem}`);
    }
    expect(problems).toEqual([]);
  });

  // GitLab #2383: a row marked "seatbelt" starts the program a sandbox wrapper returned, and nothing else. The call's
  // program must read `<name>.file` where <name> is, in the same file, the result of sandboxedClientRun or (knip, which
  // builds its own profile) seatbeltCommand. A row not marked names the open issue that carries it, and the operator's
  // tier table (the run-audit skill) names that issue, so no child is unsandboxed without saying so.
  it("starts every child marked sandboxed through a sandbox wrapper, and names the issue of every other where the operator chooses tiers", () => {
    const problems: string[] = [];
    const skill = readFileSync(join(ROOT, ".agents/skills/run-audit/SKILL.md"), "utf8");
    let sandboxed = 0;
    for (const row of rows) {
      const entry = CLIENT_CODE[`${row.path}#${row.symbol}`];
      if (!entry) continue;
      if (entry.sandbox !== "seatbelt") {
        if (!skill.includes(`GitLab #${entry.sandbox.issue}`)) problems.push(`${row.callKey}: the run-audit skill does not name GitLab #${entry.sandbox.issue}`);
        continue;
      }
      sandboxed++;
      const digest = CALL_KEY.exec(row.callKey)?.[1];
      for (const call of digest ? callsByDigest(row.path, digest) : []) {
        const problem = notWrapped(row.path, call);
        if (problem) problems.push(`${row.callKey}: ${problem}`);
      }
    }
    for (const { key, path, call } of relayedCalls()) {
      if (NOT_CLIENT_CODE[key] === SCANNER) continue;
      const marked = CLIENT_CODE[key]?.sandbox;
      if (marked !== undefined && marked !== "seatbelt") {
        if (!skill.includes(`GitLab #${marked.issue}`)) problems.push(`${key}: the run-audit skill does not name GitLab #${marked.issue}`);
        continue;
      }
      sandboxed++;
      const problem = marked === "seatbelt" ? notWrapped(path, call) : "not marked sandboxed";
      if (problem) problems.push(`${key}: ${problem}`);
    }
    expect(problems).toEqual([]);
    expect(sandboxed, "the rows marked sandboxed; a new one needs its marker test").toBe(13);
  });

  it("builds the environment of every wrapper call that starts a client program", () => {
    const problems: string[] = [];
    let examined = 0;
    for (const wrapper of Object.values(WRAPPERS)) {
      for (const [path, types] of Object.entries(wrapper.files)) {
        const calls = wrapperCalls(path, types);
        examined += calls.length;
        for (const call of calls) {
          const problem = wrapperCallProblem(path, call);
          if (problem) problems.push(problem);
        }
      }
    }
    expect(examined, "the wrapper census went blind").toBeGreaterThan(20);
    expect(problems).toEqual([]);
  });

  it("starts nothing but pnpm through run-audit's probe runner", () => {
    const { calls, unread } = stepCalls("src/audit-runners.ts");
    const programs = calls.filter((call) => call.expression.getText() === "ctx.exec").map((call) => {
      const program = call.arguments[0] && unwrap(call.arguments[0]);
      return program && ts.isStringLiteralLike(program) ? program.text : program?.getText() ?? "<none>";
    });
    expect(unread).toEqual([]);
    expect(programs.length).toBeGreaterThan(5);
    expect(programs.filter((program) => program !== "pnpm")).toEqual([]);
  });

  // Review 380-R1-1: the passthrough list is read from the parent and not passed on, so an environment the builder already
  // cut, cut again, loses every name the operator listed. Every production call hands it the operator's own environment,
  // except the two callers that own a bounded environment by design (journey admission, corpus preparation); and the
  // next-auth mint, which cuts its `env` argument, is handed process.env by every caller.
  it("hands the builder the operator's own environment, never one it already cut", () => {
    const owned: Record<string, string> = { "src/journey-run-exec.ts": "{}", "src/corpus-package-manager.ts": "invocation.env", "src/pentest/next-auth-session.ts": "env" };
    const problems: string[] = [];
    let calls = 0;
    // GitLab #2391: tools/ too, where run-audit's M10 step hands the target's Prisma CLI the builder's result.
    const files = ["src", "tools"].flatMap((root) => readRecursiveSafe(join(ROOT, root)).map((file) => `${root}/${file}`))
      .filter((path) => /\.[cm]?[jt]sx?$/.test(path) && !/\.test\.[cm]?[jt]sx?$/.test(path) && !path.includes("/__fixtures__/") && !path.includes("/node_modules/"));
    for (const path of files) {
      if (!/\b(?:clientChildEnv|mintNextAuthSession)\(/.test(readFileSync(join(ROOT, path), "utf8"))) continue;
      walk(sourceOf(path), (node) => {
        if (!ts.isCallExpression(node) || !ts.isIdentifier(node.expression)) return;
        const at = `${path}:${sourceOf(path).getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
        if (node.expression.text === "clientChildEnv") {
          calls++;
          const parent = node.arguments[0]?.getText() ?? "<none>";
          if (parent !== "process.env" && parent !== owned[path]) problems.push(`${at}: clientChildEnv is handed ${parent}, not the operator's own environment`);
        } else if (node.expression.text === "mintNextAuthSession") {
          const env = node.arguments[1]?.getText() ?? "<none>";
          if (env !== "process.env") problems.push(`${at}: mintNextAuthSession is handed ${env}, which it cuts again`);
        }
      });
    }
    expect(calls, "the builder census went blind").toBeGreaterThan(10);
    expect(problems).toEqual([]);
  });

  // The ratchet's own failing direction, on the shapes it must refuse.
  it.each([
    ["no env option", "spawn(\"npm\", [\"test\"], { cwd: dir });", "inherits"],
    ["a parent spread", "spawn(\"npm\", [\"test\"], { cwd: dir, env: { ...process.env, CI: \"1\" } });", "not a call to"],
    ["a builder granted process.env whole", "spawn(\"npm\", [\"test\"], { env: clientChildEnv(process.env, process.env) });", "hands on process.env whole"],
    ["a builder granted a spread of process.env", "spawn(\"npm\", [\"test\"], { env: clientChildEnv(process.env, { ...process.env, CI: \"1\" }) });", "hands on process.env whole"],
    ["a variable holding a parent spread", "const env = { ...process.env }; spawn(\"npm\", [\"test\"], { env });", "env: env is"],
  ])("refuses %s", (_shape, text, expected) => {
    const path = `fixture-${createHash("sha256").update(text).digest("hex").slice(0, 8)}.ts`;
    sources.set(path, ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true));
    const call = [...(function* find(node: ts.Node): Generator<ts.CallExpression> { if (ts.isCallExpression(node) && node.expression.getText() === "spawn") yield node; for (const child of node.getChildren()) yield* find(child); })(sourceOf(path))][0]!;
    expect(notBuilt(path, envOption(call))).toContain(expected);
  });

  it("accepts a grant that reads one named variable", () => {
    const path = "fixture-named-grant.ts";
    sources.set(path, ts.createSourceFile(path, 'spawn("node", [cli], { env: clientChildEnv(process.env, { LIST: process.env[LIST_NAME], CI: process.env.CI }) });', ts.ScriptTarget.Latest, true));
    const call = [...(function* find(node: ts.Node): Generator<ts.CallExpression> { if (ts.isCallExpression(node) && node.expression.getText() === "spawn") yield node; for (const child of node.getChildren()) yield* find(child); })(sourceOf(path))][0]!;
    expect(notBuilt(path, envOption(call))).toBeUndefined();
  });

  it("refuses a client program started through the stand-up runner without a built environment", () => {
    const path = "fixture-wrapper.ts";
    sources.set(path, ts.createSourceFile(path, 'type Sh = () => void;\nfunction f(run: Sh) { sh("npm", ["run", "build"], dir); run("npx", ["prisma"], dir, { ...process.env }); run("pnpm", ["exec", "tsx", "src/cli/pentest.ts"], process.cwd(), env); sh(program, []); sh("make", []); }', ts.ScriptTarget.Latest, true));
    const problems = wrapperCalls(path, ["Sh"]).map((call) => wrapperCallProblem(path, call));
    expect(problems).toEqual([
      expect.stringContaining("npm runs client code but no env option"),
      expect.stringContaining("npx runs client code but env is"),
      undefined,
      expect.stringContaining("not a string literal"),
      expect.stringContaining("make is neither"),
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// GitLab #2391: the same rule outside src/. The audited spawn policy covers src/ only, and the Prisma CLI run-audit's M10
// step starts (tools/pii-classify.mjs) had the operator's whole environment with nothing to flag it. Here every
// child_process call under tools/ is discovered from the source itself, keyed `path#enclosing function` with its count of
// calls, and classified; under vendor/ too (GitLab #2819), where the vendored verify-guard starts the verify steps. A
// new call fails until it is classified, a second call in a classified function changes the
// count, and a client-code call must take a reviewed builder. Shell scripts are classified whole (every line can start a
// program), as is the test-deps tracer that wraps child_process. Then the scripts run-audit executes: their entry files
// and everything they import statically must sit under src/ (the spawn policy) or tools/ (this census), or mention no
// child process at all. Every shape the census does not read is refused, not passed (review 384-S1-1). Still not read:
// a module name built from parts that never spell child_process, handed to a function that wraps require; and a child
// started through a program a classified call runs (the shell scripts' own commands are read by a person, not parsed).
// ---------------------------------------------------------------------------------------------------------------------

const TOOLS_CLIENT_CODE: Record<string, { calls: number; runs: string; grants: string }> = {
  "tools/pii-classify.mjs#prismaSchemaToSql": { calls: 1, runs: "the target's own installed Prisma CLI (`prisma migrate diff --from-empty`), run by run-audit's M10 schema step on a target with a schema.prisma", grants: "nothing: the diff from an empty schema connects to nothing" },
};

const TOOLS_NOT_CLIENT_CODE: Record<string, { calls: number; reason: string }> = {
  "tools/funes-memory.ts#requireFunesVersion": { calls: 1, reason: "the operator's funes binary, --version, with its own sanitized environment" },
  "tools/funes-memory.ts#runFunes": { calls: 1, reason: "the operator's funes binary on Harvey's own session index, with its own sanitized environment" },
  "tools/issue-reference-census.mjs#git": { calls: 1, reason: HARVEY_REPO },
  "tools/local-yield.mjs#glabOnce": { calls: 1, reason: FORGE },
  "tools/local-yield.mjs#runChild": { calls: 1, reason: "the command the operator or package.json hands the yield wrapper: Harvey's own test and verify steps" },
  "tools/verify-steps.mjs#runStep": { calls: 1, reason: "each step package.json's verify:steps hands the runner on its own command line: Harvey's own verify steps, in Harvey's own repository" },
  "tools/memory-apply-patch-guard.mjs#memoryAt": { calls: 2, reason: HARVEY_REPO },
  "tools/memory-apply-patch-guard.mjs#isBranchLocalRenumber": { calls: 1, reason: HARVEY_REPO },
  "tools/mutation-workspace-acceptance.mjs#run": { calls: 1, reason: "Harvey's own mutation-scan CLI on a fixture this script writes" },
  "tools/mutation-workspace-acceptance.mjs#<module>": { calls: 2, reason: "Harvey's mutation-scan CLI, and the provisioned vitest, on fixtures this script writes" },
  "tools/postgrest-delete-probe-harness.mjs#docker": { calls: 1, reason: "docker running Harvey's own probe containers" },
  "tools/report-pdf-acceptance.mjs#run": { calls: 1, reason: "Harvey's own report renderer, a tsx one-liner over Harvey's baseline module, and python3 running Harvey's report-pdf-inspect.py, all on Harvey's own fixture report" },
  "tools/report-pdf-acceptance.mjs#execText": { calls: 1, reason: "the system ps" },
  "tools/sample-app-history.mjs#isolatedGit.run": { calls: 1, reason: "git on a repository the generator itself creates from the sample app's tracked files, with an environment built from nothing" },
  "tools/sample-app-proof.mjs#proveSampleApp.step": { calls: 1, reason: "npm, and node over the proof's own generated route loader, on a temporary copy of the sample app's tracked files, under an emptied environment, with install scripts off; the sample app is Harvey's own fixture" },
  "tools/sample-neutral-root.mjs#sh": { calls: 1, reason: "git (archive and rev-parse of Harvey's own HEAD), tar of a file the operator names, and docker building and running Harvey's own neutral-root image, whose containers run Harvey's own CLIs over the sample app, Harvey's own fixture (GitLab#3118)" },
  "tools/stryker-ts7-acceptance.mjs#<module>": { calls: 1, reason: "Harvey's own mutation-scan CLI on Harvey's own fixture" },
  "vendor/verify-guard/src/guard.mjs#run": { calls: 1, reason: "the command verify-guard is handed on its own command line (package.json's verify:guarded hands it `pnpm verify:steps`, Harvey's own verify steps), with the caller's environment plus the vitest worker-count variable when the host is loaded (childEnv)" },
};

/**
 * Calls under tools/ whose PROGRAM is not written at the call (a parameter, a variable, an element of one): wrappers,
 * like the src/ ratchet's WRAPPERS. Each says where its program comes from; where it is a parameter, every call of the
 * wrapper in its file must hand it one of the reviewed programs (argument `index`), so a new caller that hands it a
 * target binary fails until reviewed. A client-code call (TOOLS_CLIENT_CODE) is held to the builder instead.
 */
const TOOLS_WRAPPERS: Record<string, { program: string; callers?: { name: string; index: number; programs: string[] } }> = {
  "tools/funes-memory.ts#requireFunesVersion": { program: "its executable parameter", callers: { name: "requireFunesVersion", index: 1, programs: ["executable"] } },
  "tools/funes-memory.ts#runFunes": { program: "funesExecutable(): the operator's FUNES_BIN, else funes on PATH" },
  "tools/local-yield.mjs#runChild": { program: "the command after `--` on the yield wrapper's own command line, through its injected exec", callers: { name: "exec", index: 0, programs: ["command", '["taskpolicy", "-b", ...command]'] } },
  "tools/verify-steps.mjs#runStep": { program: "the first word of each step after a `--` on the runner's own command line, through its injected exec", callers: { name: "exec", index: 0, programs: ["step"] } },
  "tools/sample-app-proof.mjs#proveSampleApp.step": { program: "its command parameter: npm, or the running node for the route load", callers: { name: "step", index: 1, programs: ['"npm"', "process.execPath"] } },
  "tools/sample-neutral-root.mjs#sh": { program: "its command parameter", callers: { name: "sh", index: 0, programs: ['"docker"', '"git"', '"tar"'] } },
  "tools/report-pdf-acceptance.mjs#run": { program: "its command parameter", callers: { name: "run", index: 0, programs: ["process.execPath", "python"] } },
  "tools/report-pdf-acceptance.mjs#execText": { program: "its command parameter", callers: { name: "execText", index: 0, programs: ['"ps"'] } },
  // Its one caller is vendor/verify-guard/verify-guard.mjs, `run(process.argv.slice(2))`, in another file.
  "vendor/verify-guard/src/guard.mjs#run": { program: "the first word of its argv parameter: the command line the verify-guard bin is handed" },
};

/** Files classified whole: every line of a shell script can start a program, and the tracer wraps child_process. */
const TOOLS_FILES: Record<string, string> = {
  "tools/git-hooks/pre-push": "git reads of the checkout being pushed, then `pnpm prepush` over Harvey's own tree (GitLab #3779): never client code",
  "tools/harvey-tsx": "Harvey's guarded launcher: execs Harvey's own tsx on a Harvey script, after refusing unsafe debug settings",
  "tools/typecheck-parts.sh": "tsc over Harvey's own tsconfig parts",
  "tools/quick-scan-after-verify-repro.sh": "pnpm verify:changed and a vitest run, in Harvey's own repository",
  "tools/corpus-pin-fetch-falsifier.sh": "git fetch of a corpus pin into a throwaway empty repository: the fetched tree is data, never checked out or run",
  "tools/test-deps-trace.mjs": "the light-suite dependency tracer: it wraps the spawn family for the test that is running, adds its own preload and records paths, and starts no child of its own",
  "tools/vercel-install-falsifier.sh": "git archive of a Harvey revision's deploy upload, then a frozen pnpm install or `vercel build` of that copy with no credentials (GitLab #1902): Harvey's own tree, never client code",
  "tools/sample-neutral-root/entrypoint.sh": "the entry point of Harvey's own neutral-root image (GitLab#3118): socat from a private socket to the daemon's, then the command it is given as the image's unprivileged user with an environment built from nothing",
};

const CHILD_PROCESS_MODULES = new Set(["child_process", "node:child_process"]);
const SPAWN_PRIMITIVES = new Set(["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"]);
/** Ways to start a program other than child_process, refused in source code (comments aside) unless the file is classified whole. */
const OTHER_STARTERS = /\bsubprocess\b|\bos\.(?:system|popen|exec|spawn)|\bexeca\b|cross-spawn|process\.binding/;
/** Text that says a non-source file, or a file run-audit loads from outside src/ and tools/, can start a program. */
const STARTS_PROGRAMS = new RegExp(`child_process|${OTHER_STARTERS.source}`);
const SOURCE = /\.[cm]?[jt]sx?$/;

/** The enclosing named functions of `node`, outermost first, or `<module>`. */
function enclosingSymbol(node: ts.Node): string {
  const names: string[] = [];
  for (let current = node.parent; current; current = current.parent) {
    if ((ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current) || ts.isClassDeclaration(current)) && current.name) names.unshift(current.name.getText());
    else if ((ts.isArrowFunction(current) || ts.isFunctionExpression(current)) && ts.isVariableDeclaration(current.parent) && ts.isIdentifier(current.parent.name)) names.unshift(current.parent.name.text);
  }
  return names.length ? names.join(".") : "<module>";
}

/**
 * Every call of a child_process primitive in `path`, and every reason the census refuses the file: a load of
 * child_process in any shape but a plain import or a `require` bound to a name or a destructuring, a module loaded by a
 * computed name, a primitive used other than as a direct call, and any other mention of child_process in the code
 * (comments aside), counted whatever the number of calls the file already has (review 384-S1-1).
 */
function childProcessCalls(path: string): { calls: { key: string; call: ts.CallExpression }[]; unread: string[] } {
  const source = sourceOf(path);
  const at = (node: ts.Node) => `${path}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
  const named = new Set<string>(), modules = new Set<string>(), unread: string[] = [];
  let mentions = 0;
  const loaders = new Set(["require"]);
  walk(source, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isCallExpression(unwrap(node.initializer)) && (unwrap(node.initializer) as ts.CallExpression).expression.getText() === "createRequire") loaders.add(node.name.text);
  });
  const isLoader = (call: ts.CallExpression): boolean => call.expression.kind === ts.SyntaxKind.ImportKeyword
    || (ts.isIdentifier(call.expression) && loaders.has(call.expression.text))
    || (ts.isPropertyAccessExpression(call.expression) && call.expression.name.text === "require")
    || (ts.isCallExpression(call.expression) && call.expression.expression.getText() === "createRequire");
  walk(source, (node) => {
    // A loader handed on under another name (`const load = require`) loads what this census never sees.
    if (ts.isIdentifier(node) && loaders.has(node.text) && !(ts.isCallExpression(node.parent) && node.parent.expression === node)
      && !(ts.isVariableDeclaration(node.parent) && node.parent.name === node) && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) unread.push(`${at(node)}: ${node.text} is used other than as a direct call`);
    if (ts.isCallExpression(node) && isLoader(node) && !(node.arguments[0] && ts.isStringLiteralLike(node.arguments[0]))) unread.push(`${at(node)}: a module is loaded by a computed name, which this census does not follow`);
    if (!ts.isStringLiteralLike(node) || !CHILD_PROCESS_MODULES.has(node.text)) return;
    mentions++;
    const parent = node.parent;
    if (ts.isImportDeclaration(parent) && parent.moduleSpecifier === node) {
      const clause = parent.importClause, bindings = clause?.namedBindings;
      if (clause?.name) modules.add(clause.name.text);
      if (bindings && ts.isNamespaceImport(bindings)) modules.add(bindings.name.text);
      if (bindings && ts.isNamedImports(bindings)) for (const element of bindings.elements) if (SPAWN_PRIMITIVES.has((element.propertyName ?? element.name).text)) named.add(element.name.text);
      return;
    }
    const required = ts.isCallExpression(parent) && parent.arguments[0] === node && ts.isIdentifier(parent.expression) && parent.expression.text === "require";
    const declaration = parent.parent;
    if (required && ts.isVariableDeclaration(declaration) && ts.isIdentifier(declaration.name)) modules.add(declaration.name.text);
    else if (required && ts.isVariableDeclaration(declaration) && ts.isObjectBindingPattern(declaration.name)) {
      for (const element of declaration.name.elements) if (ts.isIdentifier(element.name) && SPAWN_PRIMITIVES.has((element.propertyName ?? element.name).getText())) named.add(element.name.text);
    } else unread.push(`${at(node)}: child_process is named in a shape this census does not read`);
  });
  // The backstop: every mention of child_process in the code, comments removed, must be a string literal read above.
  const code = printer.printFile(source);
  const printed = (code.match(/child_process/g) ?? []).length;
  if (printed !== mentions) unread.push(`${path}: child_process appears ${printed} time(s) in the code but only ${mentions} as a module name this census reads`);
  const other = OTHER_STARTERS.exec(code);
  if (other) unread.push(`${path}: the code names ${other[0]}, a way to start a program this census does not read`);
  const calls: { key: string; call: ts.CallExpression }[] = [];
  walk(source, (node) => {
    if (!ts.isIdentifier(node) || !(named.has(node.text) || modules.has(node.text))) return;
    const parent = node.parent;
    if (ts.isImportSpecifier(parent) || ts.isImportClause(parent) || ts.isNamespaceImport(parent) || ts.isBindingElement(parent)) return;
    if ((ts.isVariableDeclaration(parent) || ts.isPropertyAssignment(parent)) && parent.name === node) return;
    if (ts.isPropertyAccessExpression(parent) && parent.name === node) return;
    const call = named.has(node.text)
      ? ts.isCallExpression(parent) && parent.expression === node ? parent : undefined
      : ts.isPropertyAccessExpression(parent) && parent.expression === node && SPAWN_PRIMITIVES.has(parent.name.text) && ts.isCallExpression(parent.parent) && parent.parent.expression === parent ? parent.parent : undefined;
    if (call) calls.push({ key: `${path}#${enclosingSymbol(call)}`, call });
    else unread.push(`${at(node)}: ${node.text} from child_process is used other than as a direct call`);
  });
  return { calls, unread };
}

const isShell = (path: string): boolean => !SOURCE.test(path) && (path.endsWith(".sh") || readFileSync(join(ROOT, path), "utf8").startsWith("#!"));

/**
 * The literal words of an argv: an array literal, or a variable the enclosing function declares once with one (review
 * 384-R1-3). A word that is not a string literal reads as "", and an argv held any other way reads as no words at all.
 */
function argvWords(call: ts.Node, argv: ts.Expression | undefined): string[] {
  const literal = (node: ts.Expression): string[] => ts.isArrayLiteralExpression(node) ? node.elements.map((element) => (ts.isStringLiteralLike(element) ? element.text : "")) : [];
  if (!argv) return [];
  const node = unwrap(argv);
  if (!ts.isIdentifier(node)) return literal(node);
  let scope: ts.Node = call;
  while (scope.parent && !ts.isFunctionLike(scope)) scope = scope.parent;
  const declarations: ts.VariableDeclaration[] = [];
  walk(scope, (candidate) => { if (ts.isVariableDeclaration(candidate) && ts.isIdentifier(candidate.name) && candidate.name.text === node.text) declarations.push(candidate); });
  return declarations.length === 1 && declarations[0]!.initializer ? literal(unwrap(declarations[0]!.initializer)) : [];
}

/**
 * run-audit's steps in `path`: every direct `ctx.exec(...)` and `runCli(...)` call, and every reason the census refuses
 * the file (review 384-S2-2): `exec` or `runCli` reached any other way (destructured from a context, held in a variable,
 * handed to a helper, called on another name, indexed by a string), and, as a backstop over the comment-free code, any
 * mention of either name that is not an identifier or string text this walk accounted for. A regular expression's own
 * `.exec` is not a step.
 */
function stepCalls(path: string): { calls: ts.CallExpression[]; unread: string[] } {
  const source = sourceOf(path);
  const at = (node: ts.Node) => `${path}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
  const calls: ts.CallExpression[] = [], unread: string[] = [];
  const NAMES = ["exec", "runCli"] as const;
  const seen: Record<string, number> = { exec: 0, runCli: 0 };
  const calledAs = (callee: ts.Node): boolean => ts.isCallExpression(callee.parent) && callee.parent.expression === callee;
  walk(source, (node) => {
    if (ts.isStringLiteralLike(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node) || ts.isRegularExpressionLiteral(node)) {
      for (const name of NAMES) seen[name]! += (node.text.match(new RegExp(`\\b${name}\\b`, "g")) ?? []).length;
      if (ts.isStringLiteralLike(node) && (NAMES as readonly string[]).includes(node.text) && ts.isElementAccessExpression(node.parent) && node.parent.argumentExpression === node) unread.push(`${at(node)}: ${node.text} is reached by a string index, which this census does not read`);
      return;
    }
    if (!ts.isIdentifier(node) || !(NAMES as readonly string[]).includes(node.text)) return;
    seen[node.text]!++;
    const parent = node.parent;
    if (node.text === "runCli") {
      if (ts.isVariableDeclaration(parent) && parent.name === node) return;
      if (calledAs(node)) return void calls.push(node.parent as ts.CallExpression);
      return void unread.push(`${at(node)}: runCli is used other than as a direct call`);
    }
    if (ts.isPropertyAccessExpression(parent) && parent.name === node && calledAs(parent)) {
      if (ts.isRegularExpressionLiteral(unwrap(parent.expression))) return;
      if (parent.expression.getText() === "ctx") return void calls.push(parent.parent as ts.CallExpression);
    }
    unread.push(`${at(node)}: exec is reached in a shape this census does not read (only a direct ctx.exec(...) call is a step)`);
  });
  const code = printer.printFile(source);
  for (const name of NAMES) {
    const printed = (code.match(new RegExp(`\\b${name}\\b`, "g")) ?? []).length;
    if (printed !== seen[name]) unread.push(`${path}: ${name} appears ${printed} time(s) in the code but only ${seen[name]} where this census looked`);
  }
  return { calls, unread };
}

/** The relative source imports of `path`, resolved to repository paths. */
function sourceImports(path: string): string[] {
  const resolved: string[] = [];
  for (const { fileName } of ts.preProcessFile(readFileSync(join(ROOT, path), "utf8"), true, true).importedFiles) {
    if (!fileName.startsWith(".")) continue;
    const spec = join(dirname(path), fileName), base = spec.replace(/\.[cm]?js$/, "");
    const found = [spec, ...[".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs"].map((ext) => `${base}${ext}`), join(spec, "index.ts"), join(spec, "index.js")]
      .find((candidate) => SOURCE.test(candidate) && statSafe(join(ROOT, candidate))?.isFile());
    if (found) resolved.push(found.split("\\").join("/"));
  }
  return resolved;
}

describe("client-code children outside src/ get a built environment (GitLab #2391 discovery)", () => {
  const files = ["tools", "vendor"].flatMap((root) => readRecursiveSafe(join(ROOT, root)).map((file) => `${root}/${file}`))
    // vendor/ holds folders (vendor/verify-guard/src); the walk lists them beside the files.
    .filter((path) => !/\.(?:test|spec)\.[cm]?[jt]sx?$/.test(path) && !/\.d\.[cm]?ts$/.test(path) && !path.includes("/node_modules/") && !path.includes("/__fixtures__/") && statSafe(join(ROOT, path))?.isFile() === true);

  it("classifies every child_process call under tools/ and vendor/, with its count, and nothing else", () => {
    const found = new Map<string, number>(), problems: string[] = [];
    for (const path of files) {
      if (path in TOOLS_FILES) continue;
      const text = readFileSync(join(ROOT, path), "utf8");
      if (!SOURCE.test(path)) {
        if (isShell(path) || STARTS_PROGRAMS.test(text)) problems.push(`${path}: can start a program and is not classified in TOOLS_FILES`);
        continue;
      }
      const { calls, unread } = childProcessCalls(path);
      problems.push(...unread);
      for (const { key } of calls) found.set(key, (found.get(key) ?? 0) + 1);
    }
    const classified = new Map([...Object.entries(TOOLS_CLIENT_CODE), ...Object.entries(TOOLS_NOT_CLIENT_CODE)].map(([key, row]) => [key, row.calls]));
    expect(classified.size, "a key is classified twice").toBe(Object.keys(TOOLS_CLIENT_CODE).length + Object.keys(TOOLS_NOT_CLIENT_CODE).length);
    expect(problems).toEqual([]);
    expect(Object.fromEntries(found), "classify each new call (TOOLS_CLIENT_CODE or TOOLS_NOT_CLIENT_CODE) with its count of calls").toEqual(Object.fromEntries(classified));
    expect(Object.keys(TOOLS_FILES).filter((path) => !files.includes(path)), "stale TOOLS_FILES row").toEqual([]);
  });

  it("builds the environment of every client-code call under tools/ with a reviewed builder", () => {
    const problems: string[] = [];
    let examined = 0;
    for (const path of new Set(Object.keys(TOOLS_CLIENT_CODE).map((key) => key.split("#")[0]!))) {
      for (const { key, call } of childProcessCalls(path).calls) {
        if (!(key in TOOLS_CLIENT_CODE)) continue;
        examined++;
        const problem = notBuilt(path, envOption(call));
        if (problem) problems.push(`${key}: ${problem}`);
      }
    }
    expect(examined).toBe(Object.values(TOOLS_CLIENT_CODE).reduce((sum, row) => sum + row.calls, 0));
    expect(problems).toEqual([]);
  });

  // Round 2: a wrapper is classified once at its definition, so its callers are read here.
  it("names the program of every call under tools/ and vendor/, and reads every caller of a wrapper that takes its program", () => {
    const problems: string[] = [];
    const wrapped = new Set<string>();
    for (const path of files.filter((file) => SOURCE.test(file) && !(file in TOOLS_FILES))) {
      for (const { key, call } of childProcessCalls(path).calls) {
        const program = call.arguments[0] && unwrap(call.arguments[0]);
        if (program && (ts.isStringLiteralLike(program) || program.getText() === "process.execPath")) continue;
        if (key in TOOLS_CLIENT_CODE) continue;
        if (!(key in TOOLS_WRAPPERS)) { problems.push(`${key}: its program is \`${program?.getText() ?? "<none>"}\`, not written at the call; classify it in TOOLS_WRAPPERS`); continue; }
        wrapped.add(key);
      }
    }
    for (const [key, { callers }] of Object.entries(TOOLS_WRAPPERS)) {
      if (!wrapped.has(key)) problems.push(`${key}: stale TOOLS_WRAPPERS row`);
      if (!callers) continue;
      const path = key.split("#")[0]!;
      let seen = 0;
      walk(sourceOf(path), (node) => {
        if (!ts.isCallExpression(node) || !ts.isIdentifier(node.expression) || node.expression.text !== callers.name) return;
        seen++;
        const program = node.arguments[callers.index]?.getText() ?? "<none>";
        if (!callers.programs.includes(program)) problems.push(`${path}:${sourceOf(path).getLineAndCharacterOfPosition(node.getStart()).line + 1}: ${callers.name} is handed the program \`${program}\`, which TOOLS_WRAPPERS does not list for ${key}`);
      });
      if (seen === 0) problems.push(`${key}: no call of ${callers.name} in ${path}; the caller census went blind`);
    }
    expect(problems).toEqual([]);
  });

  it("runs only code under src/ and tools/, or code that starts no program, from run-audit's own steps", () => {
    const scripts = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts;
    const entries = new Set(["src/cli/run-audit.ts"]);
    const { calls, unread } = stepCalls("src/audit-runners.ts");
    const problems = [...unread];
    let steps = 0;
    for (const node of calls) {
      const callee = node.expression.getText();
      // runCli's own body hands on the script its callers name; each runCli call is read below instead.
      if (callee === "ctx.exec" && enclosingSymbol(node) === "runCli") continue;
      steps++;
      const at = `src/audit-runners.ts:${sourceOf("src/audit-runners.ts").getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
      const words = callee === "runCli"
        ? [node.arguments[1] && ts.isStringLiteralLike(node.arguments[1]) ? node.arguments[1].text : ""]
        : argvWords(node, node.arguments[1]);
      const [first, second, third] = words.filter((word) => !word.startsWith("--"));
      if (first === "exec" && second === "tsx" && third?.startsWith("src/")) { entries.add(third); continue; }
      if (first === undefined || first === "") { problems.push(`${at}: the script ${callee} runs is not a literal this census can read; spell its argv as an array literal or a const holding one`); continue; }
      const script = scripts[first];
      if (!script) { problems.push(`${at}: pnpm ${first} is not a package.json script`); continue; }
      const operands = script.split(/\s+/).filter((word) => existsSync(join(ROOT, word)));
      if (operands.length === 0) problems.push(`${at}: pnpm ${first} runs \`${script}\`, which names no file this test can read`);
      for (const operand of operands) {
        if (SOURCE.test(operand)) entries.add(operand);
        else if (!(operand in TOOLS_FILES)) problems.push(`${at}: pnpm ${first} runs ${operand}, which is neither source nor classified in TOOLS_FILES`);
      }
    }
    expect(steps, "the run-audit step census went blind").toBeGreaterThan(10);
    expect([...entries]).toEqual(expect.arrayContaining(["tools/pii-classify.mjs", "src/cli/grade-journeys.ts"]));
    const reached = new Set<string>(), queue = [...entries];
    while (queue.length) {
      const path = queue.pop()!;
      if (reached.has(path)) continue;
      reached.add(path);
      queue.push(...sourceImports(path));
    }
    const outside = [...reached].filter((path) => !path.startsWith("src/") && !path.startsWith("tools/"));
    for (const path of outside) if (STARTS_PROGRAMS.test(readFileSync(join(ROOT, path), "utf8"))) problems.push(`${path}: run-audit loads it and it can start a program, but no spawn census covers it`);
    expect(reached.size, "the import walk went blind").toBeGreaterThan(100);
    expect(problems).toEqual([]);
  });

  // The census's own failing direction, on the shapes it must read or refuse.
  it("reads every import shape of the spawn family and refuses the ones it cannot read", () => {
    const path = "fixture-tools-census.mjs";
    sources.set(path, ts.createSourceFile(path, [
      'import cp, * as ns from "node:child_process";',
      'import { spawn as launch, execFileSync } from "child_process";',
      'const { spawnSync } = require("child_process");',
      'const req = require("node:child_process");',
      "function one() { launch(\"npm\", []); cp.exec(\"ls\"); }",
      "const two = () => { ns.fork(\"x\"); req.execSync(\"y\"); spawnSync(\"z\"); };",
      "execFileSync(\"prisma\", [], { env: process.env });",
      "const wrapped = promisify(execFileSync); cp.spawn.call(null); export { launch };",
      'const later = await import("node:child_process");',
    ].join("\n"), ts.ScriptTarget.Latest, true));
    const { calls, unread } = childProcessCalls(path);
    expect(calls.map((call) => call.key)).toEqual([`${path}#one`, `${path}#one`, `${path}#two`, `${path}#two`, `${path}#two`, `${path}#<module>`]);
    expect(unread).toEqual([
      expect.stringContaining(":9: child_process is named in a shape"),
      expect.stringContaining(":8: execFileSync from child_process is used other than as a direct call"),
      expect.stringContaining(":8: cp from child_process is used other than as a direct call"),
      expect.stringContaining(":8: launch from child_process is used other than as a direct call"),
    ]);
    expect(notBuilt(path, envOption(calls[5]!.call))).toContain("not a call to");
  });

  // Review 384-S1-1: each shape sits beside one classified direct call, so a file that already has a call is still read
  // whole. Before the review these all returned only the classified call and nothing unread.
  it.each([
    ["createRequire", 'const { spawn } = createRequire(import.meta.url)("node:child_process");\nfunction b() { spawn("npm", []); }', [":3: child_process is named in a shape"]],
    ["a createRequire loader handed a computed name", 'const load = createRequire(import.meta.url);\nconst cp = load(name);\nfunction b() { cp.spawn("npm", []); }', [":4: a module is loaded by a computed name"]],
    ["an aliased require", 'const load = require;\nconst { spawn } = load("child_process");', [":3: require is used other than as a direct call", ":4: child_process is named in a shape"]],
    ["module.require", 'const { spawn } = module.require("child_process");', [":3: child_process is named in a shape"]],
    ["a computed dynamic import", "const cp = await import(name);", [":3: a module is loaded by a computed name"]],
    ["a concatenated module name", 'const cp = require("node:" + "child_process");', [":3: a module is loaded by a computed name", ":3: child_process is named in a shape"]],
    ["a module name inside other text", 'const name = "node:child_process, then a trim";', ["child_process appears 2 time(s) in the code but only 1"]],
    ["another way to start a program", 'import { execa } from "execa";\nawait execa("npm", ["test"]);', ["the code names execa"]],
  ])("refuses %s beside a classified call", (_shape, shape, expected) => {
    const path = `fixture-loader-${createHash("sha256").update(shape).digest("hex").slice(0, 8)}.mjs`;
    sources.set(path, ts.createSourceFile(path, `import { execFileSync } from "node:child_process";\nfunction a() { execFileSync("git", []); }\n${shape}`, ts.ScriptTarget.Latest, true));
    const { calls, unread } = childProcessCalls(path);
    expect(calls.map((call) => call.key)).toEqual([`${path}#a`]);
    expect(unread).toEqual(expected.map((text) => expect.stringContaining(text)));
  });

  it("reads a step's argv from an array literal or a const holding one, and nothing else", () => {
    const path = "fixture-steps.ts";
    sources.set(path, ts.createSourceFile(path, [
      'function literal(ctx) { return ctx.exec("pnpm", ["--silent", "quick-scan", dir]); }',
      'function held(ctx) { const argv = ["grade-journeys", ...source, "--out", out]; return ctx.exec("pnpm", argv); }',
      'function chosen(ctx) { const argv = flag ? ["a"] : ["b"]; return ctx.exec("pnpm", argv); }',
      'function passed(ctx, argv) { return ctx.exec("pnpm", argv); }',
      'function spread(ctx) { return ctx.exec("pnpm", [...prefix, "x"]); }',
    ].join("\n"), ts.ScriptTarget.Latest, true));
    const words: string[][] = [];
    walk(sourceOf(path), (node) => { if (ts.isCallExpression(node) && node.expression.getText() === "ctx.exec") words.push(argvWords(node, node.arguments[1])); });
    expect(words).toEqual([["--silent", "quick-scan", ""], ["grade-journeys", "", "--out", ""], [], [], ["", "x"]]);
  });

  // Review 384-S2-2: each shape sits beside one read ctx.exec call; before the review only `ctx.exec(...)` and
  // `runCli(...)` call text was selected, so every other shape here passed in silence.
  it("refuses every way of reaching a step's exec but a direct ctx.exec call", () => {
    const path = "fixture-step-shapes.ts";
    sources.set(path, ts.createSourceFile(path, [
      'function read(ctx) { return ctx.exec("pnpm", ["quick-scan"]); }',
      'function destructured(ctx) { const { exec } = ctx; return exec("pnpm", ["x"]); }',
      'function aliased(ctx) { const run = ctx.exec; return run("pnpm", ["x"]); }',
      "function passed(ctx) { return step(ctx.exec); }",
      'function renamed(context) { return context.exec("pnpm", ["x"]); }',
      'function indexed(ctx) { return ctx["exec"]("pnpm", ["x"]); }',
      "const viaCli = runCli;",
      "const cause = /M10/.exec(out);",
    ].join("\n"), ts.ScriptTarget.Latest, true));
    const { calls, unread } = stepCalls(path);
    expect(calls.map((call) => sourceOf(path).getLineAndCharacterOfPosition(call.getStart()).line + 1)).toEqual([1]);
    expect(unread).toEqual([
      expect.stringContaining(":2: exec is reached in a shape"),
      expect.stringContaining(":2: exec is reached in a shape"),
      expect.stringContaining(":3: exec is reached in a shape"),
      expect.stringContaining(":4: exec is reached in a shape"),
      expect.stringContaining(":5: exec is reached in a shape"),
      expect.stringContaining(":6: exec is reached by a string index"),
      expect.stringContaining(":7: runCli is used other than as a direct call"),
    ]);
  });

  // The probes live in src/audit-runners.ts. A file that takes a RunContext elsewhere could run a step this census never
  // reads, so each one is reviewed here and only the probes file may start a step through a context's exec. The one other
  // call hands the probes' own command, arguments and options on unchanged, to note which steps started (GitLab #3469).
  it("reads steps only where run-audit's probes live, and reviews every other file that takes a RunContext", () => {
    const RUN_CONTEXT_FILES: Record<string, string> = {
      "src/audit-runners.ts": "the probes: every step is read by stepCalls",
      "src/audit-runner.ts": "declares RunContext, runs the registry and forwards the probes' exec calls",
      "src/cli/run-audit.ts": "builds run-audit's context; its exec is probeExec with the run's receipt",
      "src/cli/validate-conservation.ts": "builds the calibration gate's context with probeExec",
      "src/audit-pass-artifact.ts": "reads a context's pass-artifact fields, never its exec",
      "src/dynamic-validate.ts": "names RunContext.exec in a comment",
      "src/probe-exec.ts": "the exec implementation itself",
    };
    const found = readRecursiveSafe(join(ROOT, "src")).map((file) => `src/${file}`)
      .filter((path) => SOURCE.test(path) && !/\.test\.[cm]?[jt]sx?$/.test(path) && !/(?:^|\/)(?:__tests__|__fixtures__|node_modules)\//.test(path))
      .filter((path) => readFileSync(join(ROOT, path), "utf8").includes("RunContext"));
    expect(found.sort()).toEqual(Object.keys(RUN_CONTEXT_FILES).sort());
    const elsewhere = found.filter((path) => path !== "src/audit-runners.ts").flatMap((path) => stepCalls(path).calls.map((call) => `${path}: ${call.getText().slice(0, 60)}`));
    expect(elsewhere).toEqual(["src/audit-runner.ts: ctx.exec(command, args, opts)"]);
  });
});

describe("the journey runner's child sees only the admitted environment (GitLab #2350)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    vi.unstubAllEnvs();
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it("hides a parent credential from the client's suite", async () => {
    vi.stubEnv("HARVEY_FAKE_ENGAGEMENT_TOKEN", FAKE);
    const cwd = mkdtempSync(join(tmpdir(), "harvey-journey-env-")); dirs.push(cwd);
    const observed = await spawnBoundedJourneyTask({
      bin: process.execPath,
      args: ["-e", "process.stdout.write(`token=${process.env.HARVEY_FAKE_ENGAGEMENT_TOKEN ?? 'hidden'} approved=${process.env.APPROVED_NAME}`)"],
      cwd, env: { PATH: process.env.PATH ?? "", APPROVED_NAME: "approved-value" }, reportPath: null, outputDir: join(cwd, "test-results"),
    }, { timeoutMs: 30_000, killGraceMs: 1_000, retainBytes: 4_096 });
    expect(observed.state).toBe("exited");
    expect(observed.stdout.head.toString("utf8")).toBe("token=hidden approved=approved-value");
  });
});

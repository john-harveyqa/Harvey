import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { finishes, plantLinkPair } from "../__tests__/client-links.js";
import type { Leftover } from "../client-run-group.js";
import { clientSandbox } from "../client-sandbox.js";
import type { Finding } from "../findings.js";
import { requireSandboxReports } from "../sandbox-reports-test-support.js";
import { readNamesSafe } from "../fs-walk.js";
import type { CommandRun, DetectorRun } from "./verify.js";
import { disposeCorpus, materialize } from "./materialize-calibration.js";
import { type FixResult, renderPrBody } from "./result.js";
import {
  buildVerificationEvidence,
  cmdKey,
  detectRunner,
  discoverClientCommands,
  extractCiRunSteps,
  linkNodeModules,
  withBaselineWorktree,
  isPullRequestTriggered,
  runBaseline,
  type DiscoveredCommand,
} from "./verify-harness.js";

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-vh-"));
  created.push(dir);
  for (const [rel, body] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(join(full, ".."), { recursive: true });
    writeFileSync(full, body);
  }
  return dir;
}

const cleanDetector: DetectorRun = { detectorId: "d", fired: false, output: "clean" };

describe("discoverClientCommands", () => {
  it("discovers the root verify command and records its provenance", () => {
    const dir = scratch({ "package.json": JSON.stringify({ scripts: { verify: "tsc && vitest" } }) });
    const cmds = discoverClientCommands(dir);
    expect(cmds).toEqual([{ command: "pnpm run verify", workspace: "", source: "package.json (root)" }]);
  });

  it("adds affected-workspace commands (monorepo rule) alongside the root", () => {
    const dir = scratch({
      "package.json": JSON.stringify({ scripts: { lint: "eslint ." } }),
      "apps/web/package.json": JSON.stringify({ scripts: { test: "vitest" } }),
    });
    const cmds = discoverClientCommands(dir, ["apps/web"]);
    expect(cmds).toContainEqual({ command: "pnpm run lint", workspace: "", source: "package.json (root)" });
    expect(cmds).toContainEqual({ command: "pnpm run test", workspace: "apps/web", source: "package.json (apps/web)" });
  });

  it("appends PR-triggered CI steps the scripts don't cover", () => {
    const dir = scratch({ "package.json": JSON.stringify({ scripts: { verify: "x" } }) });
    const ci: DiscoveredCommand[] = [{ command: "pnpm knip", workspace: "", source: "ci-workflow (ci.yml)" }];
    const cmds = discoverClientCommands(dir, [], "pnpm", ci);
    expect(cmds.map((c) => c.command)).toEqual(["pnpm run verify", "pnpm knip"]);
    expect(cmds[1]!.source).toContain("ci-workflow");
  });
});

describe("isPullRequestTriggered", () => {
  it("recognizes inline-array, bare, and block on: forms", () => {
    expect(isPullRequestTriggered("on: [push, pull_request]\n")).toBe(true);
    expect(isPullRequestTriggered("on: pull_request\n")).toBe(true);
    expect(isPullRequestTriggered("on:\n  pull_request:\n    branches: [main]\n")).toBe(true);
  });
  it("rejects a push-only workflow", () => {
    expect(isPullRequestTriggered("on:\n  push:\n    branches: [main]\n")).toBe(false);
  });
});

describe("extractCiRunSteps", () => {
  it("extracts inline and block run: steps from PR-triggered workflows only", () => {
    const dir = scratch({
      ".github/workflows/ci.yml": [
        "on: [pull_request]",
        "jobs:",
        "  build:",
        "    steps:",
        "      - run: pnpm install",
        "      - run: |",
        "          pnpm knip",
        "          pnpm check:duplication",
      ].join("\n"),
      ".github/workflows/deploy.yml": ["on:", "  push:", "    branches: [main]", "jobs:", "  d:", "    steps:", "      - run: deploy"].join("\n"),
    });
    const steps = extractCiRunSteps(join(dir, ".github/workflows"));
    const cmds = steps.map((s) => s.command);
    expect(cmds).toContain("pnpm install");
    expect(cmds).toContain("pnpm knip\npnpm check:duplication");
    expect(cmds).not.toContain("deploy"); // push-only workflow is not a PR gate
  });

  it("preserves step, job, and workflow-default working directories in precedence order", () => {
    const dir = scratch({
      ".github/workflows/ci.yml": [
        "on: [pull_request]",
        "defaults:",
        "  run:",
        "    working-directory: apps/workflow",
        "jobs:",
        "  inherited:",
        "    steps:",
        "      - run: node workflow.cjs",
        "  overridden:",
        "    defaults:",
        "      run:",
        "        working-directory: apps/job",
        "    steps:",
        "      - run: node job.cjs",
        "      - name: step override",
        "        working-directory: apps/step",
        "        run: node step.cjs",
      ].join("\n"),
    });

    expect(extractCiRunSteps(join(dir, ".github/workflows"))).toEqual([
      { command: "node workflow.cjs", workspace: "apps/workflow", source: "ci-workflow (ci.yml)" },
      { command: "node job.cjs", workspace: "apps/job", source: "ci-workflow (ci.yml)" },
      { command: "node step.cjs", workspace: "apps/step", source: "ci-workflow (ci.yml)" },
    ]);
  });

  it("keeps dynamic working-directory semantics as an explicit needs-CI disclosure", async () => {
    const dir = scratch({
      ".github/workflows/ci.yml": [
        "on: [pull_request]",
        "jobs:",
        "  test:",
        "    defaults:",
        "      run:",
        "        working-directory: ${{ matrix.package }}",
        "    steps:",
        "      - run: node check.cjs",
      ].join("\n"),
    });
    const commands = extractCiRunSteps(join(dir, ".github/workflows"));
    expect(commands).toEqual([
      {
        command: "node check.cjs",
        workspace: "",
        source: "ci-workflow (ci.yml)",
        notRunnableLocally: "dynamic workflow working-directory `${{ matrix.package }}` requires GitHub Actions",
      },
    ]);
    const ev = await buildVerificationEvidence(
      {
        findingId: "F",
        baselineCommit: "b",
        worktreeCommit: "w",
        detectorBefore: { detectorId: "d", fired: true, output: "" },
        detectorAfter: cleanDetector,
        commands,
        baseline: new Map(),
        needsCi: (command) => command.notRunnableLocally !== undefined,
      },
      "/fixed",
      async () => { throw new Error("dynamic workflow step must not run locally"); },
    );
    expect(ev.clientChecks[0]).toMatchObject({ skipped: "needs-ci", cwd: "/fixed" });
    expect(ev.clientChecks[0]!.outputTail).toContain("dynamic workflow working-directory");
  });

  it("returns a blocking discovery record for an admitted malformed workflow", () => {
    const dir = scratch({
      ".github/workflows/broken.yml": [
        "on: [pull_request]",
        "jobs:",
        "  test:",
        "    steps:",
        "      - run: [node check.cjs",
      ].join("\n"),
    });
    expect(extractCiRunSteps(join(dir, ".github/workflows"))).toEqual([
      {
        command: "workflow discovery failed: broken.yml",
        workspace: "",
        source: "ci-workflow (broken.yml)",
        discoveryFailure: "workflow YAML could not be parsed; CI commands were not discovered",
      },
    ]);
  });
});

describe("buildVerificationEvidence", () => {
  const commands: DiscoveredCommand[] = [{ command: "pnpm run verify", workspace: "", source: "package.json (root)" }];
  const okRun = async (command: string, cwd: string): Promise<CommandRun> => ({ command, cwd, exitCode: 0, durationMs: 5, outputTail: "ok" });
  const failRun = async (command: string, cwd: string): Promise<CommandRun> => ({ command, cwd, exitCode: 1, durationMs: 5, outputTail: "boom" });

  it("is green when the detector is clean and the client check passes — green is decided, not asserted", async () => {
    const baseline = await runBaseline(commands, "/base", okRun);
    const ev = await buildVerificationEvidence(
      { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: cleanDetector, commands, baseline },
      "/fixed",
      okRun,
    );
    expect(ev.green).toBe(true);
    expect(ev.clientChecks[0]!.cwd).toBe("/fixed");
  });

  it("is not green when the detector did not run, even with the client check passing", async () => {
    const baseline = await runBaseline(commands, "/base", okRun);
    const ev = await buildVerificationEvidence(
      { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: { detectorId: "d", fired: false, output: "", notRun: "no resolver" }, commands, baseline },
      "/fixed",
      okRun,
    );
    expect(ev.green).toBe(false);
  });

  it("carries a pre-existing baseline failure as skipped, never attributing it to the fix", async () => {
    const baseline = await runBaseline(commands, "/base", failRun); // failed on the pinned commit
    const ev = await buildVerificationEvidence(
      { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: cleanDetector, commands, baseline },
      "/fixed",
      okRun,
    );
    expect(ev.clientChecks[0]!.skipped).toBe("pre-existing-failure-on-baseline");
    expect(ev.green).toBe(true); // ambient failure does not sink the fix
  });

  it("records a needs-ci command as skipped and does not count it against green", async () => {
    const baseline = new Map();
    const invoked: Array<{ command: string; cwd: string }> = [];
    const ev = await buildVerificationEvidence(
      { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: cleanDetector, commands, baseline, needsCi: () => true },
      "/fixed",
      async (command, cwd) => {
        invoked.push({ command, cwd });
        return failRun(command, cwd);
      },
    );
    expect(ev.clientChecks[0]!.skipped).toBe("needs-ci");
    expect(ev.green).toBe(true);
    // The disclosure alone is not proof: a future implementation could run the command and then
    // discard its result. The callback is the production execution seam.
    expect(invoked).toEqual([]);
  });

  it("observes a runnable command through the same callback seam", async () => {
    const baseline = new Map();
    const invoked: Array<{ command: string; cwd: string }> = [];
    const ev = await buildVerificationEvidence(
      { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: cleanDetector, commands, baseline },
      "/fixed",
      async (command, cwd) => {
        invoked.push({ command, cwd });
        return okRun(command, cwd);
      },
    );
    // GitLab #2489, 446-R3-1: pnpm's install first, as on the baseline.
    expect(invoked).toEqual([{ command: "pnpm install", cwd: "/fixed" }, { command: "pnpm run verify", cwd: "/fixed" }]);
    expect(ev.green).toBe(true);
  });

  it("is not green when a runnable client check fails in the fixed worktree", async () => {
    const baseline = await runBaseline(commands, "/base", okRun);
    const ev = await buildVerificationEvidence(
      { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: cleanDetector, commands, baseline },
      "/fixed",
      failRun,
    );
    expect(ev.green).toBe(false);
  });
});

// GitLab #2454: a check that fails on the baseline inside the sandbox is the client's own failure only when the sandbox
// denied it nothing control runs of the same runner (its script started by a shell that does nothing) were not denied.
describe("a sandboxed baseline failure, by its cause (GitLab #2454)", () => {
  const MANIFEST = `${JSON.stringify({ name: "client", scripts: { verify: "vitest run" } }, null, 2)}\n`;
  const denial = (process: string, pid: number, operation: string, target: string) => ({ process, pid, operation, target });
  const noise = (base: number) => [denial("node", base, "file-read-data", "/dev/dtracehelper"), denial("sh", base + 1, "file-read-data", "/dev/dtracehelper"), denial("node", base + 2, "file-read-data", "/dev/dtracehelper")];
  interface Call { control: boolean; observeDenials: boolean | undefined; shell?: string; manifest: string }
  /**
   * A runner that answers as the sandbox did: a control (started with a script shell) passes with `control`, the check
   * fails with `check`. Each call records the bytes of `watched` at that moment, the file a manifest link leads to.
   */
  function sandboxRunner(root: string, check: CommandRun["denials"], control: { exitCode: number; denials?: CommandRun["denials"]; ignoresShell?: true; ranShell?: true } = { exitCode: 0, denials: { denials: noise(1) } }, watched = join(root, "package.json")) {
    const calls: Call[] = [];
    const run = async (command: string, cwd: string, _runCopy: string, options?: { observeDenials?: boolean; scriptShell?: string }): Promise<CommandRun> => {
      const isControl = options?.scriptShell !== undefined;
      calls.push({ control: isControl, observeDenials: options?.observeDenials, manifest: readFileSync(watched, "utf8"), ...(isControl ? { shell: readFileSync(options.scriptShell!, "utf8") } : {}) });
      // A runner that used the control shell printed its proof; one that ignores it (424-R2-1) ran the client script. A control
      // that failed printed it only when the shell ran and then its Node failed (`ranShell`): otherwise the runner failed at
      // start (GitLab #2491) and ran no script at all.
      const ranShell = isControl && control.ignoresShell !== true && (control.exitCode === 0 || control.ranShell === true);
      const proof = ranShell ? /^echo (\S+)$/m.exec(readFileSync(options.scriptShell!, "utf8"))?.[1] ?? "" : isControl && control.ignoresShell !== true ? "ERR runner failed at start" : "suite output";
      return isControl
        ? { command, cwd, exitCode: control.exitCode, durationMs: 1, outputTail: `> verify\n${proof}\n`, sandboxed: true, ...(control.denials ? { denials: control.denials } : {}) }
        : { command, cwd, exitCode: 1, durationMs: 1, outputTail: "suite failed", sandboxed: true, ...(check ? { denials: check } : {}) };
    };
    return { calls, run };
  }
  const evidence = async (commands: DiscoveredCommand[], baseline: Map<string, CommandRun>) => buildVerificationEvidence(
    { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: cleanDetector, commands, baseline },
    "/fixed",
    async (command, cwd) => ({ command, cwd, exitCode: 0, durationMs: 1, outputTail: "ok" }),
  );
  const packageCheck: DiscoveredCommand[] = [{ command: "npm run verify", workspace: "", source: "package.json (root)" }];
  const harveyFiles = (root: string): string[] => readNamesSafe(root).filter((name) => name.startsWith(".harvey-control-shell-"));

  it("treats a failure the sandbox denied nothing extra as the client's own, as main does, touching no client file", async () => {
    const root = scratch({ "package.json": MANIFEST });
    const { calls, run } = sandboxRunner(root, { denials: noise(100) });
    const baseline = await runBaseline(packageCheck, root, run);
    const control = { control: true, observeDenials: true, manifest: MANIFEST, shell: expect.stringMatching(/^#!\/bin\/sh\necho harvey-control-[0-9a-f-]{36}\nexec node -e 0\n$/) };
    expect(calls).toEqual([{ control: false, observeDenials: true, manifest: MANIFEST }, control, control]);
    // Each control has its own one-time proof.
    expect(calls[1]!.shell).not.toBe(calls[2]!.shell);
    expect(harveyFiles(root)).toEqual([]);
    const ev = await evidence(packageCheck, baseline);
    expect(ev.clientChecks[0]).toMatchObject({ skipped: "pre-existing-failure-on-baseline", sandboxCause: { cause: "client-code" } });
    expect(ev.clientChecks[0]!.outputTail).toContain("the client's code already failed it, so it is not held against the fix");
    expect(ev.clientChecks[0]).not.toHaveProperty("denials");
    expect(JSON.stringify(ev)).not.toMatch(/harvey-control-[0-9a-f]/);
    expect(ev.green).toBe(true);
  });

  // 424-S1-1, 424-R1-2: the control used to swap the script in package.json through whatever link the client committed,
  // with Harvey's own file access, so a link to a file outside the clone had that file rewritten during the control runs.
  it("changes no file a committed link leads to, whether the manifest or the workspace folder is the link", async () => {
    const outside = scratch({ "operator.json": MANIFEST, "ws/package.json": MANIFEST });
    const manifestLink = scratch({});
    symlinkSync(join(outside, "operator.json"), join(manifestLink, "package.json"));
    const folderLink = scratch({});
    symlinkSync(join(outside, "ws"), join(folderLink, "ws"));
    for (const [root, commands, watched] of [
      [manifestLink, packageCheck, join(outside, "operator.json")],
      [folderLink, [{ command: "npm run verify", workspace: "ws", source: "package.json (ws)" }], join(outside, "ws", "package.json")],
    ] as const) {
      const { calls, run } = sandboxRunner(root, { denials: noise(100) }, undefined, watched);
      await runBaseline([...commands], root, run);
      expect(calls.map((call) => call.manifest), root).toEqual([MANIFEST, MANIFEST, MANIFEST]);
      expect(readFileSync(watched, "utf8")).toBe(MANIFEST);
    }
  });

  it("holds back a failure the sandbox denied something the controls were not denied, naming it", async () => {
    const root = scratch({ "package.json": MANIFEST });
    const { run } = sandboxRunner(root, { denials: [...noise(100), denial("node", 102, "network-bind", "local:*:0")] });
    const ev = await evidence(packageCheck, await runBaseline(packageCheck, root, run));
    expect(ev.clientChecks[0]).toMatchObject({ skipped: "not-verified-in-sandbox", sandboxCause: { cause: "sandbox-denial", denied: ["network-bind (a network address)"] } });
    expect(ev.clientChecks[0]!.outputTail).toContain("was not denied: network-bind (a network address). The check was not run on the fix");
    expect(ev.green).toBe(false);
  });

  // 424-S1-2: a denial's target is a path the denied process named: the operator's home, Harvey's temporary folder, or text
  // the client's code chose. Neither reaches the evidence line nor the cause the reject reason is built from.
  it("names no machine-local path and no credential-shaped text from a denial", async () => {
    const credential = `ghp_${"A1b2C3d4E5f6".repeat(3)}`;
    const root = scratch({ "package.json": MANIFEST });
    const inside = join(realpathSync(root), "secrets", credential);
    const { run } = sandboxRunner(root, { denials: [...noise(100), denial("node", 102, "file-read-data", join(homedir(), ".gitconfig")), denial("node", 102, "file-read-data", inside), denial("node", 102, "file-read-data", `/tmp/${credential}`)] });
    const ev = await evidence(packageCheck, await runBaseline(packageCheck, root, run));
    const check = ev.clientChecks[0]!;
    const shown = `${check.outputTail}\n${JSON.stringify(check.sandboxCause)}`;
    for (const raw of [homedir(), credential, realpathSync(root), tmpdir()]) expect(shown, raw).not.toContain(raw);
    expect(check.sandboxCause).toMatchObject({ cause: "sandbox-denial" });
    expect(shown).toContain("file-read-data (a path outside the checkout)");
    expect(shown).toContain("file-read-data secrets/");
  });

  it("keeps the strict outcome, saying why, when there is no deterministic signal", async () => {
    // The report stream did not attach for the check.
    const unattached = scratch({ "package.json": MANIFEST });
    let ev = await evidence(packageCheck, await runBaseline(packageCheck, unattached, sandboxRunner(unattached, { unobserved: "the sandbox's report stream (log stream) printed no header within 10 s" }).run));
    expect(ev.clientChecks[0]).toMatchObject({ skipped: "not-verified-in-sandbox", sandboxCause: { cause: "unknown" } });
    expect(ev.clientChecks[0]!.outputTail).toContain("Harvey has no deterministic signal of whether the sandbox caused the failure (the sandbox's report stream (log stream) printed no header within 10 s)");
    expect(ev.green).toBe(false);
    // A workflow step that is a shell program has no control run.
    for (const command of [{ command: "make test", workspace: "", source: "ci-workflow (ci.yml)" }, { command: "npm ci && npm test", workspace: "", source: "ci-workflow (ci.yml)" }]) {
      const ci = scratch({ "package.json": MANIFEST });
      const ciRunner = sandboxRunner(ci, { denials: noise(100) });
      ev = await evidence([command], await runBaseline([command], ci, ciRunner.run));
      expect(ciRunner.calls, command.command).toHaveLength(1);
      expect(ev.clientChecks[0]!.outputTail).toContain("no deterministic signal of whether the sandbox caused the failure (the check is not an npm, pnpm or yarn package script");
      expect(ev.green).toBe(false);
    }
    // A run the runner did not watch at all.
    const unwatched = scratch({ "package.json": MANIFEST });
    ev = await evidence(packageCheck, await runBaseline(packageCheck, unwatched, sandboxRunner(unwatched, undefined).run));
    expect(ev.clientChecks[0]!.outputTail).toContain("(the run was not watched for what the sandbox denied it)");
    expect(ev.green).toBe(false);
  });

  // 424-R2-1: MEASURED by the round-2 review, pnpm 11.1.3 with `shellEmulator: true` ran the client's script instead of the
  // control shell, so the "control" was the check again: red controls read as "even a no-op failed", and passing ones
  // could have read as the client's own failure. A control without its shell's proof is no control.
  it("keeps the strict outcome when a control's output lacks its shell's proof, whether the control failed or passed", async () => {
    for (const exitCode of [1, 0]) {
      const root = scratch({ "package.json": MANIFEST });
      const { calls, run } = sandboxRunner(root, { denials: noise(100) }, { exitCode, denials: { denials: noise(1) }, ignoresShell: true });
      const ev = await evidence(packageCheck, await runBaseline(packageCheck, root, run));
      const check = ev.clientChecks[0]!;
      const wording = exitCode === 0 ? "the runner did not start the package script with Harvey's control shell" : "the control run's output does not show that Harvey's control shell ran";
      expect(check, String(exitCode)).toMatchObject({ skipped: "not-verified-in-sandbox", sandboxCause: { cause: "unknown", reason: expect.stringContaining(wording) } });
      expect(check.outputTail).not.toContain("also failed inside the sandbox");
      expect(check.outputTail).not.toMatch(/harvey-control-[0-9a-f]/);
      expect(calls.filter((call) => call.control)).toHaveLength(1);
      expect(ev.green).toBe(false);
    }
  });

  it("holds back a failure whose runner also fails inside the sandbox with a no-op script", async () => {
    const root = scratch({ "package.json": MANIFEST });
    const blocked = { denials: [denial("node", 1, "file-read-data", "/opt/homebrew/etc/npmrc")] };
    const { run } = sandboxRunner(root, blocked, { exitCode: 1, denials: blocked, ranShell: true });
    const ev = await evidence(packageCheck, await runBaseline(packageCheck, root, run));
    expect(ev.clientChecks[0]!.outputTail).toContain("the same runner with a script that does nothing also failed inside the sandbox, which denied it: file-read-data (a path outside the checkout)");
    expect(ev.green).toBe(false);
  });

  // GitLab #2491: a control that failed and printed no proof was not shown to have run anything: the runner can have failed
  // before it started the package script (pnpm's own install denied a write), so "a project setting overrode the shell" is
  // not the only reading. The strict outcome stands, and the control's denials are named.
  it("names a control's denials, without blaming a setting alone, when its runner failed before the package script", async () => {
    const root = scratch({ "package.json": MANIFEST });
    const blocked = { denials: [denial("node", 1, "file-write-create", join(realpathSync(root), "node_modules", ".pnpm-state")), denial("node", 1, "network-outbound", "/private/var/run/mDNSResponder")] };
    const { calls, run } = sandboxRunner(root, { denials: noise(100) }, { exitCode: 1, denials: blocked });
    const ev = await evidence(packageCheck, await runBaseline(packageCheck, root, run));
    const check = ev.clientChecks[0]!;
    expect(check).toMatchObject({ skipped: "not-verified-in-sandbox", sandboxCause: { cause: "unknown" } });
    expect(check.outputTail).toContain("the control run's output does not show that Harvey's control shell ran, either because the runner failed before it started the package script or because a setting of the project's (such as pnpm's shellEmulator) overrode the shell");
    expect(check.outputTail).toContain("the control run was denied: file-write-create node_modules/.pnpm-state, network-outbound (a local socket)");
    expect(calls.filter((call) => call.control)).toHaveLength(1);
    expect(ev.green).toBe(false);
    // With no denial to name, the line names none.
    const quiet = scratch({ "package.json": MANIFEST });
    const bare = sandboxRunner(quiet, { denials: noise(100) }, { exitCode: 1 });
    const bareEv = await evidence(packageCheck, await runBaseline(packageCheck, quiet, bare.run));
    expect(bareEv.clientChecks[0]!.outputTail).toContain("overrode the shell, so nothing compares");
    expect(bareEv.clientChecks[0]!.outputTail).not.toContain("the control run was denied");
  });

  // GitLab #2487: yarn 1 reads the same script-shell variable (MEASURED 2026-12-04), and a package script a workflow step
  // runs is the same script in the same checkout, so both have controls. bun has no setting that names a shell, and a
  // shell program (make, a multi-line step) has no no-op equivalent: those keep the strict outcome, each saying why.
  // Several units share one run, in both orders: a verdict is per check.
  it("gives yarn scripts and workflow package-script steps their controls, and each other check its own reason, several in one run", async () => {
    const pkg = (command: string): DiscoveredCommand => ({ command, workspace: "", source: "package.json (root)" });
    const step = (command: string): DiscoveredCommand => ({ command, workspace: "", source: "ci-workflow (ci.yml)" });
    const units = [pkg("yarn run verify"), step("npm run verify"), step("pnpm test"), step("make test"), pkg("bun run verify"), step("npm ci && npm test")];
    for (const order of [units, [...units].reverse()]) {
      const root = scratch({ "package.json": MANIFEST });
      const { calls, run } = sandboxRunner(root, { denials: noise(100) });
      const baseline = await runBaseline(order, root, run);
      const causes = Object.fromEntries(order.map((unit) => [unit.command, baseline.get(cmdKey(unit))?.sandboxCause]));
      for (const command of ["yarn run verify", "npm run verify", "pnpm test"]) expect(causes[command], command).toMatchObject({ cause: "client-code" });
      expect(causes["make test"]).toMatchObject({ cause: "unknown", reason: expect.stringContaining("not an npm, pnpm or yarn package script") });
      expect(causes["npm ci && npm test"]).toMatchObject({ cause: "unknown", reason: expect.stringContaining("not an npm, pnpm or yarn package script") });
      expect(causes["bun run verify"]).toMatchObject({ cause: "unknown", reason: expect.stringContaining("run by bun, which has no setting that names the shell") });
      // Six checks failed; three of them have two controls each.
      // Three checks have two controls each, and the pnpm one a warm-up (pnpm's install, not a control) before its check.
      expect(calls.filter((call) => call.control)).toHaveLength(6);
      expect(calls).toHaveLength(6 + 6 + 1);
    }
  });

  // GitLab #2489: pnpm's first run in a checkout without installed dependencies runs its own install, which the controls
  // after the check skip. A run with the control shell comes first, so the install is done before the check and the check's
  // own first run is the one judged (446-R1-1: never a later run, which drops a denial only the first run drew).
  describe("a pnpm check in a checkout whose first pnpm run installs (GitLab #2489)", () => {
    const install = [denial("node", 90, "network-outbound", "/private/var/run/mDNSResponder"), denial("node", 90, "system-info", "net.link.addr")];
    const outside = denial("node", 202, "file-read-data", "/etc/outside");
    /**
     * Wraps sandboxRunner. The first run of a pnpm command, whichever it is, draws `install` besides what it draws
     * otherwise (`installs`); the n-th check run draws what `checks[n]` says (the last repeats).
     */
    function pnpmRunner(root: string, checks: { exitCode: number; denials: CommandRun["denials"] }[], installs = true) {
      let nth = 0;
      let installed = !installs;
      const { calls, run } = sandboxRunner(root, { denials: noise(100) });
      const wrapped = async (command: string, cwd: string, copy: string, options?: { observeDenials?: boolean; scriptShell?: string; warmUp?: boolean }): Promise<CommandRun> => {
        const answer = await run(command, cwd, copy, options);
        // The warm-up (446-R2-1) is pnpm's install: it is no check and no control, and it leaves the checkout installed.
        if (options?.warmUp === true) {
          installed = true;
          return answer;
        }
        const first = command.startsWith("pnpm ") && !installed;
        if (command.startsWith("pnpm ")) installed = true;
        const extra = first ? install : [];
        if (options?.scriptShell !== undefined) return options.observeDenials === true ? { ...answer, denials: { denials: [...noise(1), ...extra] } } : answer;
        const next = checks[Math.min(nth++, checks.length - 1)]!;
        return { ...answer, exitCode: next.exitCode, denials: { denials: [...(next.denials && "denials" in next.denials ? next.denials.denials : []), ...extra] } };
      };
      return { calls, run: wrapped };
    }
    const pnpmCheck: DiscoveredCommand[] = [{ command: "pnpm run verify", workspace: "", source: "package.json (root)" }];
    const npmCheck: DiscoveredCommand[] = [{ command: "npm run verify", workspace: "", source: "package.json (root)" }];

    it("is the client's own failure when the only extra denials are the first run's install, which the warm-up already ran", async () => {
      const root = scratch({ "package.json": MANIFEST });
      const { calls, run } = pnpmRunner(root, [{ exitCode: 1, denials: { denials: noise(100) } }]);
      const ev = await evidence(pnpmCheck, await runBaseline(pnpmCheck, root, run));
      // The warm-up (pnpm's install, not watched), the check, then two watched controls.
      expect(calls.map((call) => [call.control, call.observeDenials])).toEqual([[false, undefined], [false, true], [true, true], [true, true]]);
      expect(ev.clientChecks[0]).toMatchObject({ skipped: "pre-existing-failure-on-baseline", sandboxCause: { cause: "client-code" } });
      expect(ev.green).toBe(true);
    });

    it("stays not-verified-in-sandbox, naming it, when the check is denied something the controls were not", async () => {
      const root = scratch({ "package.json": MANIFEST });
      const { run } = pnpmRunner(root, [{ exitCode: 1, denials: { denials: [...noise(100), outside] } }]);
      const ev = await evidence(pnpmCheck, await runBaseline(pnpmCheck, root, run));
      expect(ev.clientChecks[0]).toMatchObject({ skipped: "not-verified-in-sandbox", sandboxCause: { cause: "sandbox-denial", denied: ["file-read-data (a path outside the checkout)"] } });
      expect(ev.green).toBe(false);
    });

    // 446-R1-1: a fixture the check creates in the checkout before a denied read leaves the next run with nothing to be
    // denied. Judging a later run turned this into client-code, a pre-existing failure on the baseline, and a green fix.
    it("stays not-verified-in-sandbox when the check is denied once and a later run fails with no denial, under pnpm and npm", async () => {
      for (const check of [pnpmCheck, npmCheck]) {
        const root = scratch({ "package.json": MANIFEST });
        const { calls, run } = pnpmRunner(root, [{ exitCode: 1, denials: { denials: [...noise(100), outside] } }, { exitCode: 1, denials: { denials: noise(200) } }]);
        const ev = await evidence(check, await runBaseline(check, root, run));
        expect(calls.filter((call) => !call.control && call.observeDenials === true), check[0]!.command).toHaveLength(1);
        expect(ev.clientChecks[0], check[0]!.command).toMatchObject({ skipped: "not-verified-in-sandbox", sandboxCause: { cause: "sandbox-denial" } });
        expect(ev.green, check[0]!.command).toBe(false);
      }
    });

    // 446-R3-1: the fixed run is preceded by the same install, so both sides are judged after `pnpm install`.
    it("runs the same warm-up before the check on the fixed side, for a pnpm package script only", async () => {
      for (const [check, warmed] of [[pnpmCheck, true], [npmCheck, false], [[{ command: "pnpm install && pnpm test", workspace: "", source: "ci-workflow (ci.yml)" }], false]] as const) {
        const seen: { command: string; warmUp: boolean | undefined }[] = [];
        const run = async (command: string, cwd: string, _copy: string, options?: { warmUp?: boolean }): Promise<CommandRun> => {
          seen.push({ command, warmUp: options?.warmUp });
          return { command, cwd, exitCode: 0, durationMs: 1, outputTail: "ok" };
        };
        await buildVerificationEvidence(
          { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: cleanDetector, commands: [...check], baseline: new Map() },
          "/fixed",
          run,
        );
        expect(seen.map((call) => call.command), check[0]!.command).toEqual(warmed ? ["pnpm install", check[0]!.command] : [check[0]!.command]);
        if (warmed) expect(seen[0]!.warmUp).toBe(true);
      }
    });

    it("makes no warm-up for another runner or for a command that is not a package script", async () => {
      for (const command of [npmCheck[0]!, { command: "pnpm install && pnpm test", workspace: "", source: "ci-workflow (ci.yml)" }]) {
        const root = scratch({ "package.json": MANIFEST });
        const { calls, run } = pnpmRunner(root, [{ exitCode: 1, denials: { denials: noise(100) } }]);
        await runBaseline([command], root, run);
        expect(calls[0]!.observeDenials, command.command).toBe(true);
      }
    });
  });

  // 424-S1-3: a run that throws used to leave its `log stream` child running for good. A NUL in the command (a workflow
  // step can carry one) makes runCommand throw after the watch is attached.
  it.runIf(clientSandbox().kind === "seatbelt")("leaves no report stream behind when the run throws", async () => {
    const streams = (): string[] => spawnSync("pgrep", ["-P", String(process.pid), "-f", "log stream"], { encoding: "utf8" }).stdout.split("\n").filter(Boolean);
    const before = streams().length;
    const root = scratch({ "package.json": MANIFEST });
    await expect(runBaseline([{ command: "make\0test", workspace: "", source: "ci-workflow (ci.yml)" }], root)).rejects.toThrow(/NUL/);
    for (let i = 0; i < 40 && streams().length > before; i++) await new Promise((wake) => setTimeout(wake, 50));
    expect(streams()).toHaveLength(before);
  });
});

// GitLab #2487 and #2489, through the real sandbox: a check red for a code reason is the client's own failure, and one that
// fails only because the sandbox denied it a read outside the checkout is not, for a workflow step that runs a package
// script, a yarn script, and a pnpm script in a checkout with no installed dependencies (pnpm's first run installs).
describe("a sandboxed baseline failure of a step, a yarn script and a bare pnpm checkout, in the real sandbox (GitLab #2487, #2489)", () => {
  const available = (bin: string): boolean => spawnSync(bin, ["--version"], { stdio: "ignore", cwd: tmpdir() }).status === 0;
  // A marked row that needs a runner fails by name when the host lacks it: a skipped or unregistered row would let the macOS
  // job pass without running it. Called inside the row, so the probe runs only on a sandbox host that runs the row.
  const requireTool = (bin: string, what: string): void => {
    if (!available(bin)) throw new Error(`${bin} is not on PATH: install it on this host; this row checks ${what} with ${bin}`);
  };
  const cases: { name: string; command: string; source: string; runner: string }[] = [
    { name: "an npm workflow step", command: "npm run test", source: "ci-workflow (ci.yml)", runner: "npm" },
    { name: "a pnpm workflow step", command: "pnpm test", source: "ci-workflow (ci.yml)", runner: "pnpm" },
    { name: "a yarn script", command: "yarn run test", source: "package.json (root)", runner: "yarn" },
    { name: "a pnpm script, no dependencies installed", command: "pnpm run test", source: "package.json (root)", runner: "pnpm" },
  ];
  const verdict = async (command: string, source: string, files: Record<string, string>): Promise<{ exitCode: number; cause: unknown }> => {
    const root = realpathSync(scratch({ "package.json": JSON.stringify({ name: "p", scripts: { test: "node t.js" } }), ...files }));
    const check: DiscoveredCommand = { command, workspace: "", source };
    const run = (await runBaseline([check], root)).get(cmdKey(check))!;
    return { exitCode: run.exitCode, cause: run.sandboxCause };
  };
  const denies = (cause: unknown) => expect(cause).toMatchObject({ cause: "sandbox-denial", denied: expect.arrayContaining(["file-read-data (a path outside the checkout)"]) });
  for (const { name, command, source, runner } of cases) {
    // The red-for-code rows are quarantined (GitLab #2540) in src/fix/verify-harness-quarantine.test.ts: the macOS job fails on a
    // skipped test in this file. Every runner has its row on a sandbox host; a runner the host lacks fails it by name (GitLab #2579).
    it.runIf(clientSandbox().kind === "seatbelt")(`${name}: a denied read is the sandbox's (needs sandbox reports)`, async () => {
      await requireSandboxReports();
      requireTool(runner, "the real sandbox for a denied read");
      const outside = join(realpathSync(scratch({ "outside.txt": "ok" })), "outside.txt");
      denies((await verdict(command, source, { "t.js": `require("node:fs").readFileSync(${JSON.stringify(outside)});console.log("ok")` })).cause);
    });
  }
  // 446-R2-1: pnpm's first-run install runs the project's own `prepare`, so a check that reads what `prepare` writes passes on
  // the baseline as it does on the fixed worktree. A no-op control shell for the install made `prepare` do nothing, and the
  // check read as the client's own failure, skipped on the fix.
  it.runIf(clientSandbox().kind === "seatbelt" && available("pnpm"))("a pnpm check that reads what the project's prepare writes passes on the baseline, no dependencies installed", async () => {
    const result = await verdict("pnpm run test", "package.json (root)", {
      "gen.js": 'require("fs").writeFileSync("gen.txt","ok")',
      "t.js": 'require("fs").readFileSync("gen.txt");console.log("pass")',
      "package.json": JSON.stringify({ name: "p", scripts: { prepare: "node gen.js", test: "node t.js" } }),
    });
    expect(result.exitCode).toBe(0);
    expect(result.cause).toBeUndefined();
  });

  // 446-R3-1: pnpm 10, or `verifyDepsBeforeRun: false`, does not install on its own first run, so the check's first run on the
  // fixed worktree saw a tree the baseline's warm-up had installed and the fixed run's did not. Both are judged after the
  // install: the baseline and the fixed run must agree, and the project's prepare (here a non-idempotent build step that
  // appends to a log) must have run exactly once before the check on each side, never twice and never not at all.
  for (const setting of ["pnpm's default", "verifyDepsBeforeRun: false"]) {
    it.runIf(clientSandbox().kind === "seatbelt" && available("pnpm"))(`a pnpm check judged on the baseline and on the fix reads what prepare wrote, once (${setting})`, async () => {
      const files = (): Record<string, string> => ({
        "gen.js": 'const fs=require("fs");fs.appendFileSync("runs.log","x");fs.writeFileSync("gen.txt","ok")',
        "t.js": 'const fs=require("fs");fs.readFileSync("gen.txt");if(fs.readFileSync("runs.log","utf8")!=="x")throw new Error("prepare ran "+fs.readFileSync("runs.log","utf8").length+" times");console.log("pass")',
        "package.json": JSON.stringify({ name: "p", scripts: { prepare: "node gen.js", test: "node t.js" } }),
        ...(setting === "pnpm's default" ? {} : { "pnpm-workspace.yaml": "verifyDepsBeforeRun: false\n" }),
      });
      const check: DiscoveredCommand = { command: "pnpm run test", workspace: "", source: "package.json (root)" };
      const baselineRoot = realpathSync(scratch(files()));
      const fixedRoot = realpathSync(scratch(files()));
      const baseline = await runBaseline([check], baselineRoot);
      const fixed = await buildVerificationEvidence(
        { findingId: "F", baselineCommit: "b", worktreeCommit: "w", detectorBefore: { detectorId: "d", fired: true, output: "" }, detectorAfter: cleanDetector, commands: [check], baseline: new Map() },
        fixedRoot,
      );
      expect(baseline.get(cmdKey(check))!.exitCode, baseline.get(cmdKey(check))!.outputTail).toBe(0);
      expect(fixed.clientChecks[0]!.exitCode, fixed.clientChecks[0]!.outputTail).toBe(0);
    });
  }

  // 446-R2-1: with no sandbox the script shell is dropped, so a warm-up would run the client's own check once more and the
  // baseline would judge its second run. A test that fails when it has run before must pass here.
  it.runIf(available("pnpm"))("with no sandbox the check runs once on the baseline and passes", async () => {
    const before = process.env.HARVEY_CLIENT_SANDBOX;
    process.env.HARVEY_CLIENT_SANDBOX = "unavailable";
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const result = await verdict("pnpm run test", "package.json (root)", { "t.js": 'require("fs").mkdirSync("out");console.log("pass")' });
      expect(result.exitCode).toBe(0);
    } finally {
      logged.mockRestore();
      if (before === undefined) delete process.env.HARVEY_CLIENT_SANDBOX;
      else process.env.HARVEY_CLIENT_SANDBOX = before;
    }
  });

  // 446-R1-1: the check fills a cache in the checkout from a file outside it, so only its first run is denied. Its verdict
  // is the first run's, for pnpm (which installs before the check) and npm alike.
  for (const [command, source] of [["pnpm run test", "package.json (root)"], ["pnpm test", "ci-workflow (ci.yml)"], ["npm run test", "package.json (root)"]] as const) {
    it.runIf(clientSandbox().kind === "seatbelt")(`${command}: a denied read that leaves a cache behind stays the sandbox's (needs sandbox reports)`, async () => {
      await requireSandboxReports();
      requireTool(command.split(" ")[0]!, "the sandbox's denial of a read that leaves a cache behind");
      const outside = join(realpathSync(scratch({ "fixture.json": "{}" })), "fixture.json");
      const script = `const fs=require("fs");\nif(!fs.existsSync("fixture.cache")){fs.writeFileSync("fixture.cache","");fs.writeFileSync("fixture.cache",fs.readFileSync(${JSON.stringify(outside)}));}\nJSON.parse(fs.readFileSync("fixture.cache","utf8"));console.log("pass");\n`;
      const result = await verdict(command, source, { "t.js": script });
      expect(result.exitCode).toBe(1);
      denies(result.cause);
    });
  }
});

describe("detectRunner — the client's own runner, read off the lockfile (#1272)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });
  const withLockfile = (name?: string) => {
    const d = mkdtempSync(join(tmpdir(), "harvey-runner-"));
    dirs.push(d);
    if (name) writeFileSync(join(d, name), "");
    return d;
  };

  it("reads pnpm / yarn / bun / npm off their lockfiles", () => {
    expect(detectRunner(withLockfile("pnpm-lock.yaml"))).toBe("pnpm");
    expect(detectRunner(withLockfile("yarn.lock"))).toBe("yarn");
    expect(detectRunner(withLockfile("bun.lockb"))).toBe("bun");
    expect(detectRunner(withLockfile("package-lock.json"))).toBe("npm");
  });

  it("falls back to npm when there is no lockfile — pnpm's deps-status check would fail every command", () => {
    expect(detectRunner(withLockfile())).toBe("npm");
  });
});

describe("withBaselineWorktree — the §2.1 step-3 baseline root (#1272)", () => {
  it("hands the caller a real checkout of the PINNED commit, not the target's working tree, and disposes it", async () => {
    const c = materialize({ "a.txt": "baseline\n" });
    try {
      writeFileSync(join(c.dir, "a.txt"), "the operator moved on\n"); // a dirty client checkout
      let seen = "";
      let root = "";
      await withBaselineWorktree(c.dir, c.commit, async (r) => {
        root = r;
        seen = readFileSync(join(r, "a.txt"), "utf8");
      });
      expect(seen).toBe("baseline\n"); // the pinned commit, not the dirty tree
      expect(existsSync(root)).toBe(false); // and it is gone afterwards
    } finally {
      disposeCorpus(c);
    }
  });
});

describe("linkNodeModules — the client's installed tree is linked, never consumed", () => {
  // GitLab #3324: Node's own resolver never returns from this committed pair; the system follows it to the real folder.
  it("finishes on a node_modules committed as a link pair, and links it only where the checks run unsandboxed", () => {
    const c = materialize({ "a.txt": "baseline\n" });
    const worktree = mkdtempSync(join(tmpdir(), "harvey-3324-worktree-"));
    try {
      plantLinkPair(c.dir, join(c.dir, "installed"), "node_modules");
      writeFileSync(join(c.dir, "installed", "node_modules", "keep.txt"), "installed\n");
      finishes(() => linkNodeModules(c.dir, worktree));
      expect(existsSync(join(worktree, "node_modules", "keep.txt"))).toBe(clientSandbox().kind === "none");
    } finally {
      rmSync(worktree, { recursive: true, force: true });
      disposeCorpus(c);
    }
  });

  it("survives the worktree's disposal: `git worktree remove --force` + rmSync take the LINK, not the target", async () => {
    // The destructive risk worth proving rather than assuming: the harness symlinks the client's own
    // node_modules into a disposable worktree, and that worktree is then force-removed. If either
    // removal followed the link, an engagement would end with the client's dependencies deleted.
    const c = materialize({ "a.txt": "baseline\n" });
    try {
      mkdirSync(join(c.dir, "node_modules"), { recursive: true });
      writeFileSync(join(c.dir, "node_modules", "keep.txt"), "installed\n");
      let linked = false;
      await withBaselineWorktree(c.dir, c.commit, async (root) => {
        linked = readFileSync(join(root, "node_modules", "keep.txt"), "utf8") === "installed\n";
      });
      expect(linked).toBe(true); // the commands really could have run against it
      expect(readFileSync(join(c.dir, "node_modules", "keep.txt"), "utf8")).toBe("installed\n");
    } finally {
      disposeCorpus(c);
    }
  });
});

// GitLab #2510 (511-R1-1). The runner is injected: it starts nothing and signals nothing, and says what each run left.
describe("what every run made for a check left running is in that check's record", () => {
  const TAIL = "A process that moved to a process group of its own is not found or ended";
  const ended = (processes: number) => ({ state: "ended", processes }) as const;
  const stuck = { state: "not-stopped", reason: "why" } as const;
  type Ends = Partial<Record<"baseline install" | "baseline" | "control" | "fix install" | "fix", Leftover["end"]>>;
  const check = (name: string): DiscoveredCommand => ({ command: `pnpm run ${name}`, workspace: "", source: "package.json (root)" });

  async function evidenceOf(ends: Ends, options: { baselineFails?: boolean; commands?: DiscoveredCommand[]; scored?: DiscoveredCommand[]; leaves?: string } = {}) {
    const baselineRoot = scratch({});
    const fixedRoot = scratch({});
    const commands = options.commands ?? [check("test")];
    const made: string[] = [];
    let checking = "";
    const run = async (command: string, cwd: string, root: string, o: { scriptShell?: string; warmUp?: boolean } = {}): Promise<CommandRun> => {
      const where = root === baselineRoot ? "baseline" : "fix";
      const which = o.warmUp ? (`${where} install` as const) : o.scriptShell !== undefined ? "control" : where;
      made.push(which);
      if (which === "baseline") checking = command;
      const end = options.leaves === undefined || options.leaves === checking ? ends[which] : undefined;
      const failed = which === "baseline" && options.baselineFails === true;
      const proof = o.scriptShell === undefined ? "" : /echo (\S+)/.exec(readFileSync(o.scriptShell, "utf8"))![1]!;
      return { command, cwd, exitCode: failed ? 1 : 0, durationMs: 0, outputTail: proof, ...(failed ? { sandboxed: true as const, denials: { denied: [], complete: true } as unknown as CommandRun["denials"] } : {}), ...(end === undefined ? {} : { leftovers: [{ run: "this command", end }] }) };
    };
    const baseline = await runBaseline(commands, baselineRoot, run);
    const detector = (fired: boolean): DetectorRun => ({ detectorId: "d", fired, output: "" });
    const evidence = await buildVerificationEvidence({ findingId: "f", baselineCommit: "b", worktreeCommit: "w", detectorBefore: detector(true), detectorAfter: detector(false), commands: options.scored ?? commands, baseline }, fixedRoot, run);
    const finding = { id: "F-1", title: "t", category: "c", severity: "High", confidence: "firm", evidence: "e", impact: "i" } as unknown as Finding;
    const body = renderPrBody({ evidence, plan: { approach: "a", blastRadius: { files: [], createdFiles: [] } } } as unknown as FixResult, finding, "op");
    return { made, evidence, rows: body.split("\n").filter((line) => line.startsWith("| `pnpm")) };
  }

  it("prints what the baseline run and both installs left when the baseline passed and the run on the fix left nothing", async () => {
    const { made, evidence, rows } = await evidenceOf({ "baseline install": ended(1), baseline: ended(2), "fix install": ended(3) });
    expect(made).toEqual(["baseline install", "baseline", "fix install", "fix"]);
    expect(rows).toEqual([`| \`pnpm run test\` | exit 0, 0s. Harvey ended 1 process pnpm's install on the baseline left running; Harvey ended 2 processes the baseline run left running; Harvey ended 3 processes pnpm's install on the fix left running. ${TAIL} |`]);
    expect(evidence.green, "every one of them was ended").toBe(true);
  });

  it("prints what the run on the fix left beside the rest, and nothing when no run left anything", async () => {
    expect((await evidenceOf({ baseline: ended(1), fix: ended(1) })).rows).toEqual([`| \`pnpm run test\` | exit 0, 0s. Harvey ended 1 process the baseline run left running; Harvey ended 1 process the run on the fix left running. ${TAIL} |`]);
    expect((await evidenceOf({})).rows).toEqual(["| `pnpm run test` | exit 0, 0s |"]);
  });

  it("prints what the control runs of a failed baseline left", async () => {
    const { made, rows } = await evidenceOf({ baseline: ended(1), control: ended(1) }, { baselineFails: true });
    expect(made).toEqual(["baseline install", "baseline", "control", "control"]);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toContain(`. Harvey ended 1 process the baseline run left running; Harvey ended 2 processes the control runs on the baseline left running. ${TAIL} |`);
  });

  it.each(["baseline install", "baseline", "fix install", "fix"] as const)("withholds green when a process the %s left could not be ended, although every check passed", async (which) => {
    const { evidence, rows } = await evidenceOf({ [which]: stuck });
    expect(evidence.clientChecks.map((c) => c.exitCode)).toEqual([0]);
    expect(rows[0]).toContain("may still be running (why)");
    expect(evidence.green).toBe(false);
  });

  // A batch shares baseline results by command, so a fix can be scored on the second check alone.
  it("carries a process that could not be ended into the later checks of the same baseline checkout", async () => {
    const [first, second] = [check("lint"), check("test")];
    const { evidence, rows } = await evidenceOf({ baseline: stuck }, { commands: [first, second], scored: [second], leaves: first.command });
    expect(rows).toEqual([`| \`pnpm run test\` | exit 0, 0s. processes an earlier check on the baseline left may still be running (why). ${TAIL} |`]);
    expect(evidence.green).toBe(false);
  });
});

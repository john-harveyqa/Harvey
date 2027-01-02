// GitLab #4362: a folder the client's code ran in is removed under a deadline, and one that stays is named. Each row
// makes the removal's deadline 1 ms, less than the removing process takes to start, so the folder is still there
// afterwards. A removal done in Harvey's own process takes no deadline and leaves no folder, and fails the row.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { removalDeadlineMs, removalFailure, removeWithin } from "./bounded-removal.js";
import { sandboxedClientRun } from "./client-sandbox.js";
import { withBaselineWorktree } from "./fix/verify-harness.js";
import { makeRunFolder, removeRunFolder } from "./mutation-sandbox.js";
import { runMutationWorkspaces } from "./mutation-workspace-runner.js";
import { planMutationWorkspaces } from "./mutation-workspace.js";

const deadline = vi.hoisted(() => ({ passed: false }));
vi.mock("./child-deadline.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./child-deadline.js")>();
  // 300 s is the removal's own limit (src/bounded-removal.ts); every other tool keeps its time.
  return { ...actual, toolDeadlineMs: (seconds: number) => (deadline.passed && seconds === 300 ? 1 : actual.toolDeadlineMs(seconds)) };
});

let root = "";
beforeAll(() => { root = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-4362-"))); });
afterAll(() => { rmSync(root, { recursive: true, force: true }); });
afterEach(() => { deadline.passed = false; vi.unstubAllEnvs(); vi.restoreAllMocks(); });

const tree = (files: Record<string, string>): string => {
  const made = mkdtempSync(join(root, "t-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(made, path)), { recursive: true });
    writeFileSync(join(made, path), text);
  }
  return made;
};
const hearStderr = (): (() => string) => {
  const said = vi.spyOn(console, "error").mockImplementation(() => {});
  return () => said.mock.calls.join("\n");
};

describe("removing a folder a client's code ran in ends at a deadline and names a folder that stayed", () => {
  it("a sandboxed run's own folder", () => {
    vi.stubEnv("TMPDIR", mkdtempSync(join(root, "tmp-")));
    const run = sandboxedClientRun({ kind: "seatbelt", nodeFiles: [] }, { checkout: tree({ "a.js": "" }), checkoutIsRunCopy: false, network: "none" }, "/usr/bin/true", []);
    const runDir = dirname(run.env.HOME!);
    const said = hearStderr();
    deadline.passed = true;
    run.cleanup();
    expect(existsSync(runDir)).toBe(true);
    expect(said()).toContain("a client-code run's folder was not removed yet (ETIMEDOUT)");
  });

  // GitLab #4362: the registry credential is a file Harvey wrote, and goes even when the folder stays.
  const installRun = (): ReturnType<typeof sandboxedClientRun> => {
    vi.stubEnv("TMPDIR", mkdtempSync(join(root, "tmp-")));
    const credential = join(tree({ "credential": "registry=https://registry.example.invalid/\n//registry.example.invalid/:_authToken=made-up-token-4362-not-real\n" }), "credential");
    return sandboxedClientRun({ kind: "seatbelt", nodeFiles: [] }, { checkout: tree({ "a.js": "" }), checkoutIsRunCopy: false, network: "registry", parent: { HARVEY_CLIENT_INSTALL_NPMRC: credential } }, "/usr/bin/true", []);
  };

  it("an install's run folder gives up its registry credential, and is named as possibly holding a copy", () => {
    const run = installRun();
    const npmrc = join(run.env.HOME!, ".npmrc");
    expect(existsSync(npmrc)).toBe(true);
    const said = hearStderr();
    deadline.passed = true;
    vi.useFakeTimers();
    try {
      run.cleanup();
      expect(existsSync(npmrc)).toBe(false);
      expect(said()).toContain(`${dirname(run.env.HOME!)}; it may still hold a copy of the registry credential`);
      vi.advanceTimersByTime(10_000);
      expect(said()).toContain(`was not removed (ETIMEDOUT); delete it once nothing is writing there: ${dirname(run.env.HOME!)}`);
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not remove another folder's .npmrc through a home replaced by a link", () => {
    const run = installRun();
    const other = tree({ ".npmrc": "kept" });
    rmSync(run.env.HOME!, { recursive: true });
    symlinkSync(other, run.env.HOME!);
    hearStderr();
    run.cleanup();
    expect(readFileSync(join(other, ".npmrc"), "utf8")).toBe("kept");
    expect(existsSync(dirname(run.env.HOME!))).toBe(false);
  });

  it("a recorded M8 run folder", () => {
    const made = makeRunFolder(join(root, "m8-run-"));
    const said = hearStderr();
    deadline.passed = true;
    expect(removeRunFolder(made)).toBe(false);
    expect(existsSync(made)).toBe(true);
    expect(said()).toContain(`M8: the run folder was not removed (ETIMEDOUT): ${made}`);
  });

  it("a workspace's M8 run folder, keeping the workspace's result", () => {
    const target = tree({
      "package.json": JSON.stringify({ name: "shop", private: true, workspaces: ["packages/*"] }),
      "packages/a/package.json": JSON.stringify({ name: "a", scripts: { test: "vitest run" }, devDependencies: { vitest: "^3.0.0" } }),
      "packages/a/src/add.ts": "export const add = (a, b) => a + b;\n",
      "packages/a/src/add.test.ts": "import { it } from 'vitest';\nimport { add } from './add';\nit('adds', () => add(1, 2));\n",
      "node_modules/vitest/package.json": JSON.stringify({ name: "vitest", version: "3.0.0", main: "index.js" }),
      "node_modules/vitest/index.js": "",
      "node_modules/vitest/vitest.mjs": "process.exit(1);\n",
    });
    const storage = mkdtempSync(join(root, "m8-"));
    const said = hearStderr();
    deadline.passed = true;
    const artifact = runMutationWorkspaces(planMutationWorkspaces(target), { storage, cliPath: join(target, "unused.mjs") });
    expect((artifact.workspaces as { id: string; state: string }[]).find((w) => w.id === "workspace:packages/a")?.state).toBe("discovery-failed");
    expect(said()).toContain("M8: a workspace's run folder was not removed (ETIMEDOUT)");
  });

  it("fix verification's baseline checkout, keeping what was computed in it", async () => {
    const repo = tree({ "a.js": "export const a = 1;\n" });
    const git = (...args: string[]): void => { execFileSync("git", ["-C", repo, ...args], { stdio: "ignore" }); };
    git("init", "-q");
    git("add", ".");
    git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "one");
    const said = hearStderr();
    let baseline = "";
    try {
      await expect(withBaselineWorktree(repo, "HEAD", async (at) => {
        baseline = at;
        deadline.passed = true;
        return "computed";
      })).resolves.toBe("computed");
      expect(existsSync(baseline)).toBe(true);
      expect(said()).toContain("fix verification's baseline checkout was not removed (ETIMEDOUT)");
    } finally {
      if (baseline) rmSync(baseline, { recursive: true, force: true });
    }
  });

  it("a temporary capture folder, at exit", async () => {
    vi.resetModules();
    const { mkdtempRemovedOnExit } = await import("./capture-dir.js");
    const listeners = new Map<string, () => void>();
    const capture = ((event: string, listener: () => void) => { listeners.set(event, listener); return process; }) as never;
    vi.spyOn(process, "once").mockImplementation(capture);
    vi.spyOn(process, "on").mockImplementation(capture);
    vi.stubEnv("TMPDIR", mkdtempSync(join(root, "tmp-")));
    const made = mkdtempRemovedOnExit("harvey-4362-capture-");
    const said = hearStderr();
    deadline.passed = true;
    listeners.get("exit")!();
    expect(existsSync(made)).toBe(true);
    expect(said()).toContain(`a temporary capture folder was not removed (ETIMEDOUT): ${made}`);
  });

  it("throws, with the reason as the code, for a caller whose own catch reports the folder", () => {
    const made = tree({ "a": "" });
    deadline.passed = true;
    expect(() => removeWithin(made)).toThrow(expect.objectContaining({ code: "ETIMEDOUT" }) as unknown as Error);
    expect(existsSync(made)).toBe(true);
  });

  // The corpus restoration removes whatever stands where an input belongs, a link to nothing included.
  it("removes a link that leads nowhere", () => {
    const link = join(mkdtempSync(join(root, "link-")), "gone");
    symlinkSync(join(root, "never-made"), link);
    expect(removalFailure(link, removalDeadlineMs())).toBeUndefined();
    expect(() => symlinkSync(root, link)).not.toThrow();
  });
});

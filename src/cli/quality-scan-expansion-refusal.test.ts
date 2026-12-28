// GitLab #3452: a knip `workspaces` setting whose expansion fails, or whose matched folders are not all judged, is
// refused. Driven through the CLI with real knip, and read back from the rendered report.

import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "../audit-coverage.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { runAudit, type ModuleRunner, type ProbeResult, type RunContext } from "../audit-runner.js";
import { AUDIT_RUNNERS } from "../audit-runners.js";
import { plantOverlongFolders } from "../__tests__/client-links.js";
import { buildHtml } from "../../report-template/render.mjs";
import type { Finding } from "../findings.js";
import { probeExec } from "../probe-exec.js";
import { detectKnipSandbox } from "../scan/knip-sandbox.js";
import { createQualityScanTestHarness } from "./quality-scan-test-support.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "quality-scan.ts");
const SENTENCE = "the knip setting workspaces could not be checked for every folder it matches, so the dead-code pass was not run; correct or remove the key in the project's knip configuration";
const UNSANDBOXED: NodeJS.ProcessEnv = { ...process.env, HARVEY_KNIP_SANDBOX: "unavailable" };

const harness = createQualityScanTestHarness({ timeoutMs: 25_000 });
const unlocked: string[] = [];
const removals: (() => void)[] = [];
afterEach(async () => {
  for (const dir of unlocked.splice(0)) chmodSync(dir, 0o755);
  for (const remove of removals.splice(0)) remove();
  await harness.cleanup();
});

function write(root: string, path: string, text: string): void {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), text);
}

interface Project { fixture: string; repo: string; ran: () => boolean }

/**
 * A pnpm project with a git-ignored store folder that links to a folder beside it. The folder beside it holds a
 * configuration file that leaves a marker when it is run.
 */
function project(keys: string[]): Project {
  const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-3452-")));
  harness.dirs.push(fixture);
  const repo = join(fixture, "target");
  const sibling = join(fixture, "beside");
  const marker = join(fixture, "beside-ran");
  write(sibling, "package.json", JSON.stringify({ name: "beside", private: true, devDependencies: { vite: "5.0.0" } }));
  write(sibling, "vite.config.ts", `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "ran"); export default {};\n`);
  write(repo, "package.json", JSON.stringify({ name: "m5-3452", private: true }));
  write(repo, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
  write(repo, ".gitignore", ".pnpm-store\nzqclientlocked\ndeep\n");
  write(repo, "src/index.ts", "export const a = 1;\n");
  write(repo, "src/orphan.ts", "export const orphan = 1;\n");
  const [first, ...rest] = keys;
  // A project holding this link runs in the reduced tier when it is not refused (GitLab #3535), so only its own rows hold it.
  if ((first ?? "").startsWith(".pnpm-store")) {
    mkdirSync(join(repo, ".pnpm-store"));
    symlinkSync(sibling, join(repo, ".pnpm-store", "linked"), "dir");
  }
  const entry = { entry: ["src/index.ts"], project: ["src/**/*.ts"] };
  const workspaces = Object.fromEntries([[".", entry], [first ?? ".pnpm-store/*", {}], ...rest.map((key) => [key, {}])]);
  write(repo, "knip.json", JSON.stringify({ workspaces, ignoreWorkspaces: keys.filter((key) => key !== ".pnpm-store/*") }));
  return { fixture, repo, ran: () => existsSync(marker) };
}

const META = {
  client: "Acme", subtitle: "q", date: "2026-12-24", commit: "abc1234", auditor: "Harvey", confidential: true,
  overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};

async function scan(made: Project, options: { env?: NodeJS.ProcessEnv; flags?: string[]; preload?: string } = {}): Promise<{ findings: Finding[]; row: string; report: string }> {
  const output = join(made.fixture, "findings.json");
  await harness.run(process.execPath, [...(options.preload ? ["--require", options.preload] : []), "--import", "tsx", CLI, made.repo, "--timeout", "60", ...(options.flags ?? ["--trusted-checkout"]), "--out", output], REPO_ROOT, undefined, { env: options.env ?? UNSANDBOXED });
  const findings = JSON.parse(readFileSync(output, "utf8")) as Finding[];
  const report = buildHtml({ meta: META, findings }).replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/&#39;/g, "'").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
  return { findings, row: findings.find((finding) => finding.id === "M5-00")?.evidence ?? "", report };
}

/** `unread` names a folder the audit could not read: its own M4 and M5 disclosure rows name it. */
async function expectRefused(made: Project, options: Parameters<typeof scan>[1] = {}, unread = false): Promise<void> {
  const { findings, row, report } = await scan(made, options);
  expect(made.ran()).toBe(false);
  expect(row).toContain(SENTENCE);
  expect(report).toContain(SENTENCE);
  expect(findings.some((finding) => finding.title.startsWith("Unused file"))).toBe(false);
  if (!unread) expect(report).not.toContain("zqclient");
  // The handler's own note states the failure and quotes no cause.
  expect(row).not.toMatch(/workspace discovery at the target failed:/);
}

function lockedFolder(made: Project): void {
  const locked = join(made.repo, "zqclientlocked");
  mkdirSync(locked);
  chmodSync(locked, 0o000);
  unlocked.push(locked);
}

const STORE = ".pnpm-store/*";

describe("quality-scan CLI: a workspaces setting that is not fully expanded is refused (GitLab #3452)", () => {
  it.each([
    ["a key below a file", [STORE, "package.json/zqclient"]],
    ["a pattern below a file, listed first", ["package.json/zqclient*", STORE]],
    ["a pattern below a file", [STORE, "package.json/*"]],
    ["a link to itself", [STORE, "zqclientloop/x"]],
    ["a link to itself, listed first", ["zqclientloop/x", STORE]],
  ])("refuses %s, and nothing beside the project runs", async (_name, keys) => {
    const made = project(keys);
    symlinkSync("zqclientloop", join(made.repo, "zqclientloop"));
    await expectRefused(made);
  });

  it.skipIf(process.getuid?.() === 0)("refuses a pattern over a folder that may not be listed", async () => {
    const made = project([STORE, "zqclientlocked/**"]);
    lockedFolder(made);
    await expectRefused(made, {}, true);
  });

  // macOS only: Linux allows a longer path.
  it.skipIf(process.platform !== "darwin")("refuses a project holding both an over-long folder and a key below a file", async () => {
    const made = project([STORE, "package.json/zqclient", "deep/**"]);
    mkdirSync(join(made.repo, "deep"));
    removals.push(plantOverlongFolders(join(made.repo, "deep")));
    await expectRefused(made, {}, true);
  });

  // The matched folder expands, and then the system takes no answer for it: made to fail, so it runs on either system.
  it("refuses a matched folder that was not judged, with no link out of the project", async () => {
    const made = project(["zqclientpkgs/*"]);
    write(made.repo, "zqclientpkgs/a/index.ts", "export const a = 1;\n");
    const preload = join(made.fixture, "unjudged.cjs");
    writeFileSync(preload, `const fs=require("node:fs");const {syncBuiltinESMExports}=require("node:module");
const fail=(original)=>Object.assign(function(path,...rest){if(String(path).endsWith("/zqclientpkgs/a"))throw Object.assign(new Error("made to fail"),{code:"ENAMETOOLONG"});return original.call(this,path,...rest);},original);
fs.realpathSync.native=fail(fs.realpathSync.native);fs.lstatSync=fail(fs.lstatSync);syncBuiltinESMExports();`);
    await expectRefused(made, { preload }, true);
  });

  it.runIf(detectKnipSandbox().kind === "seatbelt")("names the refusal in a sandboxed run", async () => {
    await expectRefused(project([STORE, "package.json/zqclient"]), { env: process.env, flags: [] });
  });

  it("refuses for a member folder that the repository's own configuration governs", async () => {
    const made = project([STORE, "package.json/zqclient"]);
    mkdirSync(join(made.repo, ".git"));
    write(made.repo, "package.json", JSON.stringify({ name: "m5-3452", private: true, workspaces: ["apps/*"] }));
    write(made.repo, "apps/web/package.json", JSON.stringify({ name: "web", private: true }));
    write(made.repo, "apps/web/src/index.ts", "export const a = 1;\n");
    await expectRefused({ ...made, repo: join(made.repo, "apps", "web") });
  });

  it("measures a project whose workspaces keys name missing folders", async () => {
    const made = project(["zqclientmissing", "zqclientgone/*"]);
    const { findings, row } = await scan(made);
    expect(row).toBe("");
    expect(findings.some((finding) => finding.title === "Unused file: src/orphan.ts")).toBe(true);
  });

  // What a run examined is read from the counts the scan writes, not from its log (GitLab#3534).
  it.each([
    ["M5", "package.json/M5 dead code across 7 scope(s)"],
    // The fixture's own two files give M4 no line to compare.
    ["M4", "package.json/M4 duplication: 1% (1/7 lines)"],
  ] as const)("logs a failed expansion's full error and keeps %s not assessed", async (module, key) => {
    const { result, stderr } = await audit(project([STORE, key]), module);
    expect(stderr).toContain("knip workspaces expansion failed (operator log only, not in the report): ENOTDIR");
    expect(stderr).toContain(key);
    expect(result).toMatchObject({ kind: "not-assessed" });
  });
});

/** The shipping runner over the real CLI, started with the arguments the runner asks for. */
async function audit(made: Project, module: "M4" | "M5", captured = true): Promise<{ result: ProbeResult; stderr: string }> {
  let stderr = "";
  const result = await AUDIT_RUNNERS.find((runner) => runner.module === module)!.run({
    targetDir: made.repo, env: { connected: false, dynamic: false, llm: false }, exists: () => false,
    ...(captured ? { captureDir: made.fixture, readFindings: (path: string) => JSON.parse(readFileSync(path, "utf8")) as Finding[] } : {}),
    exec: async (_command, args) => {
      if (!args.includes("quality-scan")) return { ok: false, output: "" };
      const scanned = spawnSync("tools/harvey-tsx", [CLI, ...args.slice(1), "--trusted-checkout"], { cwd: REPO_ROOT, env: UNSANDBOXED, encoding: "utf8", timeout: 25_000 });
      expect(scanned.status).toBe(0);
      stderr = scanned.stderr;
      return { ok: true, output: scanned.stdout, stderr };
    },
  }) as ProbeResult;
  return { result, stderr };
}

describe("the M4 and M5 runners' examined counts (GitLab#3534)", () => {
  const TEXT = "M5 dead code across 7 scope(s) M4 duplication: 1% (1/7 lines)";
  const scanned = (): Project => {
    const made = project(["zqclientmissing"]);
    write(made.repo, "src/index.ts", Array.from({ length: 12 }, (_, i) => `export const v${i} = ${i};\n`).join(""));
    // The scan logs knip's message about this key ahead of its own summary.
    write(made.repo, "knip.json", JSON.stringify({ [TEXT]: 1 }));
    return made;
  };

  it.each([
    ["M5", true, 1],
    ["M5", false, 1],
    ["M4", true, 12],
    ["M4", false, 12],
  ] as const)("takes the %s examined count from the scan's counts (capturing: %s)", async (module, captured, units) => {
    const { result, stderr } = await audit(scanned(), module, captured);
    expect(stderr.indexOf(TEXT)).toBeGreaterThan(-1);
    expect(stderr.indexOf(TEXT)).toBeLessThan(stderr.lastIndexOf("M4 duplication: "));
    expect(result).toMatchObject({ kind: "examined", unitsExamined: units });
  });
});

describe("the M5 examined count is the scopes knip completed over product source (GitLab#3595)", () => {
  type Tree = Record<string, string>;
  const manifest = (name: string, extra: object = {}): string => JSON.stringify({ name, private: true, ...extra });
  const app = (name: string): Tree => ({
    [`apps/${name}/package.json`]: manifest(name),
    [`apps/${name}/src/index.ts`]: "export const a = 1;\n",
    [`apps/${name}/src/orphan.ts`]: "export const orphan = 1;\n",
  });
  const MONOREPO: Tree = { "package.json": manifest("m5-3595", { workspaces: ["apps/*"] }), ...app("a"), ...app("b") };
  const SINGLE: Tree = { "package.json": manifest("m5-3595"), "src/index.ts": "export const a = 1;\n", "src/orphan.ts": "export const orphan = 1;\n" };

  /** The shipping M4 and M5 runners over the real CLIs, through runAudit and the assembled document. */
  async function assessed(tree: Tree, { sealed, linkedOut, trust = ["--trusted-checkout"] }: { sealed?: string; linkedOut?: string; trust?: string[] } = {}) {
    const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-3595-")));
    harness.dirs.push(fixture);
    const repo = join(fixture, "target");
    for (const [path, text] of Object.entries(tree)) write(repo, path, text);
    if (sealed) chmodSync(join(repo, sealed), 0o000);
    // A folder that links out of the project: knip is refused for the workspace that holds it.
    if (linkedOut) {
      mkdirSync(join(fixture, "beside"));
      symlinkSync(join(fixture, "beside"), join(repo, linkedOut), "dir");
    }
    const scope = join(fixture, "scope.json");
    const exec: RunContext["exec"] = async (command, args, options) => {
      if (args[0] !== "quality-scan") return probeExec(command, args, { ...options, cwd: REPO_ROOT });
      const scanned = spawnSync("tools/harvey-tsx", [CLI, ...args.slice(1), ...trust, "--scope-out", scope], { cwd: REPO_ROOT, env: UNSANDBOXED, encoding: "utf8", timeout: 25_000 });
      expect(scanned.status, scanned.stderr).toBe(0);
      return { ok: true, output: scanned.stdout, stderr: scanned.stderr };
    };
    const ctx: RunContext = {
      targetDir: repo, env: { connected: false, dynamic: false, llm: false }, exists: existsSync, exec, captureDir: fixture,
      readFindings: (path) => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) as Finding[] : []),
    };
    const stub = (module: (typeof AUDIT_MODULES)[number]): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran", detail: `stub ${module}` }) });
    const result = await runAudit(AUDIT_MODULES.map((module) => (module === "M5" ? AUDIT_RUNNERS.find((runner) => runner.module === module)! : stub(module))), ctx);
    const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, META);
    const receipt = (JSON.parse(readFileSync(scope, "utf8")) as { observation: { knip: { completed: string[]; incomplete: string[] } } }).observation.knip;
    return {
      row: result.recorded.find((row) => row.module === "M5")!,
      documentRow: document.coverage!.find((row) => row.module === "M5")!,
      titles: document.findings.map((finding) => finding.title),
      receipt,
    };
  }

  it("counts one of two workspaces when knip completed one", async () => {
    const got = await assessed(MONOREPO, { linkedOut: "apps/b/outward" });
    expect(got.receipt).toMatchObject({ completed: ["apps/a"], incomplete: ["apps/b"] });
    expect(got.documentRow.status).toBe("partial");
    expect(got.row.detail).toContain("examined 1 workspace scopes analysed by knip");
    expect(got.titles).toContain("Unused file: apps/a/src/orphan.ts");
  });

  it("reads M5 not assessed on a manifest and no source, in the assembled document too", async () => {
    const got = await assessed({ "package.json": manifest("m5-3595") });
    expect([got.row.status, got.documentRow.status]).toEqual(["requires-live-run", "requires-live-run"]);
    expect(got.documentRow.reason).toContain("no JavaScript or TypeScript source for knip");
    expect(got.documentRow.reason).toContain("[MEASURED; falsifier: pnpm detect-static");
  });

  // No sandbox and no vouching: knip runs reduced, over the manifest of an app written in another language.
  it("keeps M5 partial on a Python app with a manifest when knip ran in its reduced tier", async () => {
    const got = await assessed({ "package.json": manifest("m5-3595", { dependencies: { zqunused: "1.0.0" } }), "app/main.py": "def main():\n    return 1\n" }, { trust: [] });
    expect([got.row.status, got.documentRow.status]).toEqual(["partial", "partial"]);
    expect(got.documentRow.reason).toContain("reduced (no-dependencies) tier");
    expect(got.row.detail).toContain("no JavaScript or TypeScript source for knip");
    expect(got.titles).toContain("Unused dependencies declared in package.json");
  });

  // quality-scan reads no file here and the source tier reads the generated one, so M5 is that tier alone.
  it("reads M5 as its source tier on a manifest and only a generated source file", async () => {
    const got = await assessed({ "package.json": manifest("m5-3595"), "src/schema.gen.ts": "export const a = 1;\n" });
    expect([got.row.status, got.documentRow.status]).toEqual(["partial", "partial"]);
    expect(got.row.detail).toContain("knip tier not assessed");
    expect(got.row.detail).not.toContain("workspace scopes analysed");
    expect(got.documentRow.reason).toContain("no eligible JavaScript/TypeScript product sources");
    expect(got.documentRow.reason).toMatch(/\[MEASURED; falsifier: .*--counts-out.*knipScopes/);
  });

  // A scope knip reported on without completing is not counted, and its dead-code rows are still delivered.
  it.skipIf(process.getuid?.() === 0)("keeps the dead-code rows of a single package whose one scope did not complete", async () => {
    const got = await assessed({ ...SINGLE, "src/sealed.ts": "export const b = 1;\n" }, { sealed: "src/sealed.ts" });
    expect(got.receipt).toMatchObject({ completed: [], incomplete: ["(repo root)"] });
    expect(got.row.detail ?? "").not.toContain("workspace scopes analysed");
    expect(got.row.reason).toContain("no knip scope is counted as examined");
    expect(got.row.reason).toContain("the audit could not read this file");
    expect(got.titles).toContain("Unused file: src/orphan.ts");
  });

  it.each([
    ["a complete monorepo", MONOREPO, 2],
    ["a single package", SINGLE, 1],
  ])("counts every scope of %s", async (_name, tree, scopes) => {
    const got = await assessed(tree);
    expect(got.row.detail).toContain(`examined ${scopes} workspace scopes analysed by knip`);
    expect(got.titles.filter((title) => title.startsWith("Unused file"))).toHaveLength(scopes);
  });
});

describe("terminal control characters in project-supplied text are removed from operator log lines", () => {
  const TEXT = "zqstart\x1b[31m\x07\nzqsecond";
  const stderrOf = (made: Project, env: NodeJS.ProcessEnv = UNSANDBOXED): string => {
    const scanned = spawnSync("tools/harvey-tsx", [CLI, made.repo, "--timeout", "60", "--trusted-checkout", "--out", join(made.fixture, "findings.json")], { cwd: REPO_ROOT, env, encoding: "utf8", timeout: 25_000 });
    expect(scanned.status).toBe(0);
    return scanned.stderr;
  };
  const expectClean = (stderr: string, line: string): void => {
    expect(stderr.split("\n").find((printed) => printed.startsWith(line))).toContain("zqstart\\nzqsecond");
    expect(stderr).not.toContain("\x1b");
    expect(stderr).not.toContain("\x07");
  };

  it("on the failed-expansion line", () => {
    expectClean(stderrOf(project([STORE, `package.json/${TEXT}`])), "knip workspaces expansion failed");
  });

  it("on the knip output line", () => {
    const made = project(["zqclientmissing"]);
    write(made.repo, "knip.json", JSON.stringify({ [TEXT]: 1 }));
    expectClean(stderrOf(made), "knip output for");
  });

  // Made-up values. The key-shaped one is assembled so the file holds no credential-shaped literal.
  const KEY = ["sk", "live", "ZQMADEUPKEY00000ZQMADEUP"].join("_");
  const HELD = "zqheld-first-line\r\nzqheld-second-line";

  it.each([
    ["a held value with its own line ends", HELD, ["zqheld-first-line", "zqheld-second-line"]],
    ["a held value printed with other line ends", HELD.replace("\r", ""), ["zqheld-first-line", "zqheld-second-line"]],
    ["a value beside a word and a bell", `zqword\x07${KEY}`, ["ZQMADEUPKEY"]],
    ["a value beside a word and a carriage return", `zqword\r${KEY}`, ["ZQMADEUPKEY"]],
    ["a value split by an escape sequence", `${KEY.slice(0, 10)}\x1b[31m${KEY.slice(10)}`, ["sk_live_ZQ", "MADEUPKEY"]],
  ])("redaction on operator log lines holds when the text contains terminal control characters: %s", (_name, text, parts) => {
    const made = project(["zqclientmissing"]);
    write(made.repo, "knip.json", JSON.stringify({ [`zqbefore ${text} zqafter`]: 1 }));
    const stderr = stderrOf(made, { ...UNSANDBOXED, ZQ_MADE_UP_API_TOKEN: HELD });
    const line = stderr.split("\n").find((printed) => printed.startsWith("knip output for"));
    expect(line).toContain("zqbefore");
    expect(line).toMatch(/\[REDACTED\]|\[the rest withheld: /);
    for (const part of parts) expect(stderr).not.toContain(part);
    for (const control of ["\x1b", "\x07", "\r"]) expect(stderr).not.toContain(control);
  });

  const OTHER = ["ghp", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"].join("_");
  const SPLIT = `${OTHER.slice(0, 20)}\x1b[31m${OTHER.slice(20)}`;
  const knipLine = (text: string): { stderr: string; line: string } => {
    const made = project(["zqclientmissing"]);
    write(made.repo, "knip.json", JSON.stringify({ [`zqbefore ${text} zqafter`]: 1 }));
    const stderr = stderrOf(made);
    return { stderr, line: stderr.split("\n").find((printed) => printed.startsWith("knip output for")) ?? "" };
  };

  it.each([
    ["several split values beside a joined one", `zqword\x07${KEY} then ${SPLIT} and ${SPLIT}`],
    ["text shaped like an unclosed marker beside a joined value", `[REDACTED zqword\x07${KEY} zzzz]`],
  ])("redaction on operator log lines holds when the text contains terminal control characters: %s", (_name, text) => {
    const { stderr, line } = knipLine(text);
    expect(line).toContain("zqbefore");
    expect(line).toContain("[the rest withheld: terminal controls beside a redacted value]");
    for (const part of ["ZQMADEUPKEY", OTHER.slice(4, 20), OTHER.slice(20)]) expect(stderr).not.toContain(part);
    for (const control of ["\x1b", "\x07"]) expect(stderr).not.toContain(control);
  });

  it("redaction on operator log lines holds when the text contains terminal control characters: a long unbroken run", () => {
    const { stderr, line } = knipLine(`${"Zq7".repeat(333)}\x07${KEY}${"Zq7".repeat(2700)}`);
    expect(line).toContain("zqbefore");
    expect(line).toContain("[the rest withheld: ");
    for (const part of ["Zq7Zq7", "ZQMADEUPKEY"]) expect(stderr).not.toContain(part);
  });

  it("prints an ordinary coloured message whole", () => {
    const { line } = knipLine("\x1b[31mzqred\x1b[0m zqplain\r\nzqsecond");
    expect(line).toContain("zqbefore zqred zqplain\\nzqsecond zqafter");
    expect(line).not.toContain("withheld");
  });
});

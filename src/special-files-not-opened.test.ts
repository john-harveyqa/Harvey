// GitLab #4000: one named pipe called build/p.mts in a target that is not a git repository hung a whole run-audit, in the
// M8 workspace planner's blocking read. The rows here run the real steps over a tree that holds such entries at source and
// settings names, with a preload that records every blocking open of one and throws there instead of waiting, so a read
// added later on any walked path or named file is reported by name. A read Node makes natively (its own package.json
// reader) is not seen by the preload: the child's deadline is what catches that one.

import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { isSpecialFile, manifestUnder, readRegularFileText, RefusedTargetFileError, specialManifestOnLookup } from "./fs-walk.js";
import { planMutationWorkspaces } from "./mutation-workspace.js";

const REPO = fileURLToPath(new URL("..", import.meta.url));
// Under the suite's per-test budget, so a child that waits on a pipe fails on its own status.
const CHILD_DEADLINE_MS = 25_000;

const TRAP = `
const fs = require("node:fs"), Module = require("node:module");
const statSync = fs.statSync, append = fs.appendFileSync, NONBLOCK = fs.constants.O_NONBLOCK;
function guard(name, path, flags) {
  if (name.startsWith("open") && typeof flags === "number" && (flags & NONBLOCK)) return;
  if (name.startsWith("open") && typeof flags === "string" && /^[wa]/.test(flags)) return;
  if (typeof path !== "string" && !Buffer.isBuffer(path) && !(path instanceof URL)) return;
  let stat;
  try { stat = statSync(path); } catch { return; }
  if (stat.isFile() || stat.isDirectory() || String(path) === "/dev/null") return;
  append(process.env.SPECIAL_OPEN_LOG, name + " " + String(path) + "\\n" + new Error().stack + "\\n");
  throw new Error("blocking open of an entry that is not a regular file");
}
for (const [api, names] of [[fs, ["openSync", "readFileSync", "open", "readFile", "createReadStream", "copyFileSync", "cpSync", "copyFile", "cp"]], [fs.promises, ["open", "readFile", "copyFile", "cp"]]]) {
  for (const name of names) {
    const real = api[name];
    api[name] = function (path, ...rest) { guard(name, path, rest[0]); return real.call(this, path, ...rest); };
  }
}
Module.syncBuiltinESMExports();
`;

// Under source, test, settings and workflow names, at the places the steps below look for them.
const PIPES = [
  "build/p.mts", "src/pipe.ts", "src/pipe.test.ts", "src/pipe.sql", "src/pipe.prisma", "e2e/pipe.spec.ts",
  ".github/workflows/pipe.yml", "knip.json", ".jscpd.json", "vitest.config.ts", "playwright.config.ts", "tsconfig.json",
  "stryker.config.json", "prisma/schema.prisma",
];
// The second tree: the settings files a step opens by name before it walks, the manifest included.
const ROOT_PIPES = ["package.json", "package-lock.json", "pnpm-workspace.yaml", "knip.json", "vitest.config.ts", "src/pipe.ts"];

let work: string;
let tree: string;
let rootTree: string;
let socket: Server;

function plant(root: string, files: Record<string, string>, pipes: readonly string[]): void {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  for (const path of pipes) mkdirSync(dirname(join(root, path)), { recursive: true });
  if (pipes.length) execFileSync("mkfifo", pipes.map((path) => join(root, path)), { timeout: 10_000 });
}

beforeAll(async () => {
  work = mkdtempSync(join(tmpdir(), "h4000-"));
  writeFileSync(join(work, "trap.cjs"), TRAP);
  tree = join(work, "t");
  plant(tree, {
    "package.json": JSON.stringify({ name: "x", version: "1.0.0", scripts: { test: "vitest run", e2e: "playwright test" }, devDependencies: { vitest: "1.0.0", "@playwright/test": "1.0.0" } }),
    "src/a.ts": "export const a = 1;\n",
    "e2e/home.spec.ts": "import { test } from '@playwright/test';\ntest('home', async ({ page }) => { await page.goto('/'); });\n",
  }, PIPES);
  symlinkSync("/dev/zero", join(tree, "src", "zero.ts"));
  socket = createServer();
  await new Promise<void>((done) => socket.listen(join(tree, "src", "s.ts"), done));
  rootTree = join(work, "r");
  // A test file takes M8 on to Stryker's TypeScript lookup, the read Node makes natively.
  plant(rootTree, { "stryker.config.json": "{\"testRunner\":\"vitest\",\"mutate\":[\"src/a.ts\"]}\n", "src/a.ts": "export const a = 1;\n", "src/a.test.ts": "import { a } from './a';\ntest('a', () => { expect(a).toBe(1); });\n" }, ROOT_PIPES);
});

afterAll(() => {
  socket.close();
  rmSync(work, { recursive: true, force: true });
});

/** Runs one step in a child with the preload; returns what it wrote and the blocking opens it tried. */
function step(args: string[], env: Record<string, string> = {}): { status: number | null; stdout: string; stderr: string; opens: string } {
  const log = join(mkdtempSync(join(work, "log-")), "opens");
  const run = spawnSync(process.execPath, ["--require", join(work, "trap.cjs"), "--import", "tsx", ...args], {
    cwd: REPO, encoding: "utf8", timeout: CHILD_DEADLINE_MS, killSignal: "SIGKILL", maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, ...env, SPECIAL_OPEN_LOG: log },
  });
  return { status: run.status, stdout: run.stdout, stderr: run.stderr, opens: existsSync(log) ? readFileSync(log, "utf8") : "" };
}

interface Row { id: string; title: string; evidence: string }
function scan(cli: "mutation-scan" | "quality-scan", target: string): { findings: Row[]; moduleRecord?: { status: string; note: string } } {
  const out = join(mkdtempSync(join(work, "out-")), "out.json");
  const run = step([`src/cli/${cli}.ts`, target, "--out", out]);
  expect(run.opens).toBe("");
  expect(run.status, run.stderr.slice(-2000)).toBe(0);
  const parsed: unknown = JSON.parse(readFileSync(out, "utf8"));
  return Array.isArray(parsed) ? { findings: parsed as Row[] } : parsed as { findings: Row[] };
}

describe("an entry that is not a regular file is never opened blocking (GitLab #4000)", () => {
  it("M8's mutation step finishes and names them in M8-SPECIAL-00", () => {
    const output = scan("mutation-scan", tree);
    const row = output.findings.find((finding) => finding.id === "M8-SPECIAL-00");
    expect(row?.title).toContain(`${PIPES.length + 2} files`);
    expect(row?.evidence).toContain("not regular files");
    expect(row?.evidence).toContain("build/p.mts");
    expect(output.moduleRecord?.status).toBe("partial");
    expect(output.moduleRecord?.note).toContain("M8-SPECIAL-00");
  });

  it("the M4/M5 quality step finishes and names them in M4-SPECIAL-00", () => {
    const row = scan("quality-scan", tree).findings.find((finding) => finding.id === "M4-SPECIAL-00");
    // Every pipe, the socket and the device link: a row names ten paths and counts the rest.
    expect(row?.title).toContain(`${PIPES.length + 2} files`);
    expect(row?.evidence).toContain("build/p.mts");
  });

  it("M8's step finishes when the manifest and settings files themselves are pipes", () => {
    expect(scan("mutation-scan", rootTree).findings.find((finding) => finding.id === "M8-SPECIAL-00")?.evidence).toContain("package.json");
  });

  it("the quality step finishes when the manifest and settings files themselves are pipes", () => {
    expect(scan("quality-scan", rootTree).findings.find((finding) => finding.id === "M4-SPECIAL-00")?.evidence).toContain("src/pipe.ts");
  });

  it("journey discovery and the readiness plan finish and name what they did not read", () => {
    const script = `
      import { discoverJourneyInventory } from "./src/journey-discovery.ts";
      import { discoverReadinessPlan } from "./src/audit-readiness.ts";
      const inventory = discoverJourneyInventory(${JSON.stringify(tree)});
      const plan = discoverReadinessPlan(${JSON.stringify(tree)});
      process.stdout.write(JSON.stringify({ observations: inventory.observations, stages: plan.stages }));
    `;
    const run = step(["--input-type=module", "-e", script]);
    expect(run.opens).toBe("");
    expect(run.status, run.stderr.slice(-2000)).toBe(0);
    const output = JSON.parse(run.stdout) as { observations: { reason?: string; scope: string; provenance: { path: string }[] }[]; stages: { reason?: string }[] };
    const special = output.observations.find((row) => row.reason === "special-file");
    expect(special?.provenance.map((evidence) => evidence.path)).toEqual(expect.arrayContaining(["e2e/pipe.spec.ts", ".github/workflows/pipe.yml", "playwright.config.ts"]));
    expect(output.stages.map((stage) => stage.reason ?? "").join("\n")).toContain("could not be read: vitest.config.ts");
  });

  it("the shared reader refuses a socket, a pipe and a device link without waiting", () => {
    for (const path of ["src/s.ts", "src/pipe.ts", "src/zero.ts"]) {
      expect(isSpecialFile(join(tree, path))).toBe(true);
      expect(() => readRegularFileText(join(tree, path))).toThrow(RefusedTargetFileError);
    }
    expect(isSpecialFile(join(tree, "src", "a.ts"))).toBe(false);
  });
});

// The review of the first round: each of these was reached by a second read, a native read or a printed name.
describe("the other ways to such an entry, and its name in print (GitLab #4000)", () => {
  const manifest = (name: string, extra: Record<string, unknown> = {}): string => JSON.stringify({ name, version: "1.0.0", ...extra });
  const config = "{\"testRunner\":\"vitest\",\"mutate\":[\"src/a.ts\"]}\n";
  const member = (dir: string): Record<string, string> => ({
    [`${dir}/package.json`]: manifest(dir.replace("/", "-"), { scripts: { test: "vitest run" }, devDependencies: { vitest: "1.0.0" } }),
    [`${dir}/stryker.config.json`]: config,
    [`${dir}/src/a.ts`]: "export const a = 1;\n",
    [`${dir}/src/a.test.ts`]: "import { a } from './a';\ntest('a', () => { expect(a).toBe(1); });\n",
  });
  const workspace = { "package.json": manifest("w", { workspaces: ["packages/*"] }), ...member("packages/one"), ...member("packages/two") };

  it("a catalog that is a pipe is reported as not compared, before any module", () => {
    const target = join(work, "brief");
    plant(target, { "package.json": manifest("b") }, ["docs/runbooks/anti-patterns.md"]);
    // The seam that ends run-audit after the brief check, before any module (status 3).
    const run = step(["src/cli/run-audit.ts", target], { HARVEY_STOP_AFTER: "brief-check" });
    expect(run.opens).toBe("");
    expect(run.stdout).toContain("was not read: it is not a regular file");
    expect(run.stdout).toContain("not compared");
    expect(run.status, run.stderr.slice(-2000)).toBe(3);
  });

  it.each(["@stryker-mutator/core", "typescript"])("M8 does not ask Node to resolve past a %s manifest that is a pipe", (name) => {
    const target = mkdtempSync(join(work, "native-"));
    const pipe = `node_modules/${name}/package.json`;
    plant(target, { "package.json": manifest("n"), "stryker.config.json": config, "src/a.ts": "export const a = 1;\n", "src/a.test.ts": "import { a } from './a';\ntest('a', () => { expect(a).toBe(1); });\n", ...(name === "typescript" ? { "node_modules/@stryker-mutator/core/package.json": manifest(name, { main: "i.js" }), "node_modules/@stryker-mutator/core/i.js": "" } : {}) }, [pipe]);
    expect(scan("mutation-scan", target).findings.find((finding) => finding.id === "M8-SPECIAL-00")?.evidence).toContain(pipe);
  });

  it("M8 refuses a manifest that is a long link, says why, and does not ask Node to resolve past it (GitLab#4079)", () => {
    const target = mkdtempSync(join(work, "long-"));
    const manifestPath = "node_modules/@stryker-mutator/core/package.json";
    plant(target, { "package.json": manifest("n"), "stryker.config.json": config, "src/a.ts": "export const a = 1;\n", "src/a.test.ts": "import { a } from './a';\ntest('a', () => { expect(a).toBe(1); });\n" }, ["pipe"]);
    mkdirSync(join(target, dirname(manifestPath)), { recursive: true });
    symlinkSync(`${"./".repeat(300)}../../../pipe`, join(target, manifestPath));
    const output = scan("mutation-scan", target);
    const evidence = output.findings.find((finding) => finding.id === "M8-SPECIAL-00")?.evidence;
    expect(evidence).toContain(manifestPath);
    expect(evidence).toContain("longer than 256 path steps");
    expect(output.moduleRecord?.note).toContain("too long to follow");
  });

  it("the journey run plan counts a manifest that is a long link as not installed, and its falsifier agrees (GitLab#4079)", () => {
    const target = mkdtempSync(join(work, "long-journey-"));
    plant(target, { "package.json": manifest("j", { scripts: { e2e: "playwright test" }, devDependencies: { "@playwright/test": "1.0.0" } }), "e2e/home.spec.ts": "import { test } from '@playwright/test';\ntest('home', async ({ page }) => { await page.goto('/'); });\n", "store.json": manifest("@playwright/test") }, []);
    mkdirSync(join(target, "node_modules/@playwright/test"), { recursive: true });
    symlinkSync(`${"./".repeat(300)}../../../store.json`, join(target, "node_modules/@playwright/test/package.json"));
    const script = `
      import { discoverJourneyInventory } from "./src/journey-discovery.ts";
      import { planJourneyRun } from "./src/journey-run-plan.ts";
      import { spawnSync } from "node:child_process";
      const root = ${JSON.stringify(target)};
      const plan = planJourneyRun(discoverJourneyInventory(root), { root, repeatEach: 1 });
      process.stdout.write(JSON.stringify(plan.tasks.map(({ dependencies }) => [dependencies.status, spawnSync("sh", ["-c", dependencies.falsifier], { cwd: root }).status])));
    `;
    const run = step(["--input-type=module", "-e", script]);
    expect(run.status, run.stderr.slice(-2000)).toBe(0);
    expect(run.stdout).toBe('[["missing",1]]');
  });

  it("the workspace runner names such a manifest and states that the tooling was not resolved", () => {
    const target = join(work, "ws-native");
    plant(target, workspace, ["node_modules/vitest/package.json"]);
    const output = scan("mutation-scan", target);
    expect(output.findings.find((finding) => finding.id === "M8-SPECIAL-00")?.evidence).toContain("node_modules/vitest/package.json");
    expect(output.moduleRecord?.note).toContain("the tooling was not resolved");
  });

  it("an oversize settings file elsewhere in a workspace is hashed, and the planner still finishes", () => {
    const target = join(work, "ws-big");
    plant(target, { ...workspace, "fixtures/pnpm-workspace.yaml": `packages: []\n#${"x".repeat(1_100_000)}\n` }, ["src-pipe.ts"]);
    const out = join(mkdtempSync(join(work, "out-")), "out.json");
    const run = step(["src/cli/mutation-scan.ts", target, "--plan", "--out", out]);
    expect(run.status, run.stderr.slice(-2000)).toBe(0);
    expect(readFileSync(out, "utf8")).toContain("M8-SPECIAL-00");
  });

  it("the planner states one gap for any number of pipes, and quotes none of their names", () => {
    const target = mkdtempSync(join(work, "many-"));
    const names = ["a; touch PWNED;.ts", ...Array.from({ length: 30 }, (_, index) => `p${index}.ts`)];
    plant(target, { "package.json": manifest("m") }, names);
    const gaps = planMutationWorkspaces(target).gaps.filter((gap) => gap.includes("regular file"));
    expect(gaps).toEqual([expect.stringContaining(`${names.length} entries that are not regular files`)]);
    expect(gaps[0]).not.toContain("PWNED");
    expect(gaps[0]!.length).toBeLessThan(200);
  });

  it("a credential-shaped name is redacted in every row and scope that lists it", () => {
    const value = `ghp_${"a1B2".repeat(9)}`;
    const target = mkdtempSync(join(work, "named-"));
    plant(target, { "package.json": manifest("c") }, [`src/${value}.ts`]);
    for (const [cli, id] of [["mutation-scan", "M8-SPECIAL-00"], ["quality-scan", "M4-SPECIAL-00"]] as const) {
      const row = scan(cli, target).findings.find((finding) => finding.id === id);
      expect(row?.evidence).toContain("src/");
      expect(row?.evidence).not.toContain(value);
    }
    const script = `
      import { discoverJourneyInventory } from "./src/journey-discovery.ts";
      process.stdout.write(JSON.stringify(discoverJourneyInventory(${JSON.stringify(target)}).observations.filter((row) => row.reason === "special-file")));
    `;
    const run = step(["--input-type=module", "-e", script]);
    expect(run.status, run.stderr.slice(-2000)).toBe(0);
    expect(run.stdout).toContain("src/");
    expect(run.stdout).not.toContain(value);
  });

  it("the journey run plan counts a manifest that is a pipe as not installed", () => {
    const target = mkdtempSync(join(work, "journey-"));
    plant(target, { "package.json": manifest("j", { scripts: { e2e: "playwright test" }, devDependencies: { "@playwright/test": "1.0.0" } }), "e2e/home.spec.ts": "import { test } from '@playwright/test';\ntest('home', async ({ page }) => { await page.goto('/'); });\n" }, ["node_modules/@playwright/test/package.json"]);
    const script = `
      import { discoverJourneyInventory } from "./src/journey-discovery.ts";
      import { planJourneyRun } from "./src/journey-run-plan.ts";
      const root = ${JSON.stringify(target)};
      const plan = planJourneyRun(discoverJourneyInventory(root), { root, repeatEach: 1 });
      process.stdout.write(JSON.stringify(plan.tasks.map((task) => task.dependencies.status)));
    `;
    const run = step(["--input-type=module", "-e", script]);
    expect(run.opens).toBe("");
    expect(run.status, run.stderr.slice(-2000)).toBe(0);
    expect(run.stdout).toBe('["missing"]');
  });
});

// The second round: Node goes on past a nearer manifest that gives it no package, and answers with real paths.
describe("a manifest Node reaches past a nearer one (GitLab #4000)", () => {
  const manifest = (extra: Record<string, unknown> = {}): string => JSON.stringify({ name: "p", version: "1.0.0", ...extra });
  const config = "{\"testRunner\":\"vitest\",\"mutate\":[\"src/a.ts\"]}\n";
  const sources = { "src/a.ts": "export const a = 1;\n", "src/a.test.ts": "import { a } from './a';\ntest('a', () => { expect(a).toBe(1); });\n" };

  it("the workspace runner does not resolve past a nearer folder called package.json to a pipe", () => {
    const target = join(work, "ws-folder");
    const member = (dir: string): Record<string, string> => Object.fromEntries(Object.entries({ "package.json": JSON.stringify({ name: dir.replace("/", "-"), scripts: { test: "vitest run" }, devDependencies: { vitest: "1.0.0" } }), "stryker.config.json": config, ...sources }).map(([path, text]) => [`${dir}/${path}`, text]));
    mkdirSync(join(target, "packages/one/node_modules/vitest/package.json"), { recursive: true });
    plant(target, { "package.json": JSON.stringify({ name: "w", workspaces: ["packages/*"] }), ...member("packages/one"), ...member("packages/two") }, ["node_modules/vitest/package.json"]);
    const output = scan("mutation-scan", target);
    expect(output.findings.find((finding) => finding.id === "M8-SPECIAL-00")?.evidence).toContain("node_modules/vitest/package.json");
  });

  it("a nearer package with no entry point does not end the lookup, and one above the target is stated apart", () => {
    const outer = mkdtempSync(join(work, "above-"));
    const target = join(outer, "member");
    plant(outer, { "member/package.json": manifest(), "member/stryker.config.json": config, "member/src/a.ts": sources["src/a.ts"], "member/src/a.test.ts": sources["src/a.test.ts"], "member/node_modules/@stryker-mutator/core/package.json": "{}" }, ["node_modules/@stryker-mutator/core/package.json"]);
    const output = scan("mutation-scan", target);
    const row = output.findings.find((finding) => finding.id === "M8-SPECIAL-00");
    expect(row?.evidence).toContain("Above the target: a folder over it holds `node_modules/@stryker-mutator/core/package.json`");
    expect(row?.evidence).not.toContain("%20");
    expect(row?.evidence).not.toContain(outer);
    expect(row?.title).toContain("above the target");
    expect(output.moduleRecord?.note).toContain("1 entry that is not a regular file");
  });

  it("names a manifest inside the target when the target is reached through a link", () => {
    const real = mkdtempSync(join(work, "real-"));
    mkdirSync(join(real, "node_modules/typescript"), { recursive: true });
    writeFileSync(join(real, "node_modules/typescript/package.json"), "{}");
    const link = join(mkdtempSync(join(work, "link-")), "target");
    symlinkSync(real, link);
    expect(manifestUnder(link, join(real, "node_modules/typescript/package.json"), "typescript")).toEqual({ path: "node_modules/typescript/package.json", above: false });
    expect(manifestUnder(link, join(work, "node_modules/typescript/package.json"), "typescript")).toEqual({ path: "node_modules/typescript/package.json", above: true });
  });
});

// The helper against Node's own resolver, asked from <root>/a/b. Where Node waits, the helper must name an entry.
describe("the manifest check covers every lookup Node waits on (GitLab #4000)", () => {
  const good = JSON.stringify({ name: "p", main: "i.js" });
  // `long` links are chains over the limit Harvey follows (GitLab#4079), each to a path under the root or to a device that
  // is already there; `named` says the check must refuse, whether or not Node waits.
  interface Layout { files?: Record<string, string>; pipes?: string[]; dirs?: string[]; links?: Record<string, string>; long?: Record<string, string>; name?: string; named?: true }
  const OUTER = "node_modules/p/package.json";
  const near = "a/node_modules/p";
  const LAYOUTS: Record<string, Layout> = {
    "only an outer pipe": { pipes: [OUTER] },
    "a linked package folder": { pipes: ["store/p/package.json"], links: { [near]: "store/p" } },
    "a linked manifest": { pipes: ["pipe"], links: { [`${near}/package.json`]: "pipe" } },
    "a scoped package": { pipes: ["node_modules/@s/p/package.json"], name: "@s/p" },
    "a self reference": { files: { "a/package.json": JSON.stringify({ name: "p", exports: { ".": "./i.js", "./package.json": "./package.json" } }), "a/i.js": "" }, pipes: [OUTER] },
    "a nearer exports-only package": { files: { [`${near}/package.json`]: JSON.stringify({ exports: { ".": "./i.js", "./package.json": "./package.json" } }), [`${near}/i.js`]: "" }, pipes: [OUTER] },
    "a nearer main that is missing": { files: { [`${near}/package.json`]: JSON.stringify({ main: "gone.js" }) }, pipes: [OUTER] },
    "a nearer manifest that is not JSON": { files: { [`${near}/package.json`]: "{" }, pipes: [OUTER] },
    "a nearer folder with no manifest": { files: { [`${near}/index.js`]: "" }, pipes: [OUTER] },
    "a nearer folder called package.json": { dirs: [`${near}/package.json`], pipes: [OUTER] },
    "a nearer manifest with no entry point": { files: { [`${near}/package.json`]: "{}" }, pipes: [OUTER] },
    "a pipe inside a folder called package.json": { pipes: [`${near}/package.json/package.json`] },
    "a folder for the nearer scope manifest": { dirs: ["a/b/package.json"], pipes: ["package.json"] },
    "a nearer file where the package folder goes": { files: { [near]: "" }, pipes: [OUTER] },
    "a nearer whole package": { files: { [`${near}/package.json`]: good, [`${near}/i.js`]: "" }, pipes: [OUTER] },
    "no pipe at all": { files: { [OUTER]: good, "node_modules/p/i.js": "" } },
    "a long link to a pipe": { pipes: ["pipe"], long: { [`${near}/package.json`]: "pipe" }, named: true },
    // The null device, not the zero device: Node would read the zero device without end.
    "a long link to a device": { long: { [`${near}/package.json`]: "/dev/null" }, named: true },
    "a long link as the folder's own manifest": { pipes: ["pipe"], long: { "a/b/package.json": "pipe" }, named: true },
    "a long link to a regular file": { files: { "store.json": good }, long: { [`${near}/package.json`]: "store.json" }, named: true },
  };

  it.each(Object.entries(LAYOUTS))("%s", (title, layout) => {
    const root = mkdtempSync(join(work, "layout-"));
    mkdirSync(join(root, "a/b"), { recursive: true });
    for (const dir of layout.dirs ?? []) mkdirSync(join(root, dir), { recursive: true });
    plant(root, layout.files ?? {}, []);
    if (layout.pipes) plant(root, {}, layout.pipes);
    for (const [path, to] of Object.entries(layout.links ?? {})) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      symlinkSync(join(root, to), join(root, path));
    }
    for (const [path, to] of Object.entries(layout.long ?? {})) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      symlinkSync(`/${"./".repeat(300)}${resolve(root, to).slice(1)}`, join(root, path));
    }
    const name = layout.name ?? "p";
    const waits = [name, `${name}/package.json`].some((request) =>
      spawnSync(process.execPath, ["-e", "try { require('node:module').createRequire(process.argv[1]).resolve(process.argv[2]) } catch {}", join(root, "a/b/x.js"), request], { timeout: 4_000, killSignal: "SIGKILL" }).status === null);
    const named = specialManifestOnLookup(join(root, "a/b"), name);
    expect(waits && named === undefined, `Node waits: ${waits}; the check names: ${named}`).toBe(false);
    if (layout.named) expect(named).toBeDefined();
    // Recorded so a change to Node's lookup shows: the check may refuse more than Node waits on, never less.
    console.log(`layout|${title}|waits=${waits}|named=${named !== undefined}`);
  });
});

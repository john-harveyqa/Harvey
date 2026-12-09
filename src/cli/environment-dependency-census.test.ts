import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gzipSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const CLI = join(ROOT, "src/cli/environment-dependency-census.ts");
const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function prepare() {
  const dir = mkdtempSync(join(tmpdir(), "harvey-env-census-cli-")); dirs.push(dir);
  const root = join(dir, "repo"); mkdirSync(root);
  const git = (args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8" });
  git(["init", "--quiet"]);
  mkdirSync(join(root, "unrelated"));
  writeFileSync(join(root, "unrelated/ordinary.ts"), "export const x = 71;\n");
  writeFileSync(join(root, "original-output"), '{"recordedAt":"2026-09-13","result":71}\n');
  git(["add", "."]);
  git(["-c", "user.name=Census control", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Seed CLI controls"]);
  return { root, dir, git, inventory: join(dir, "inventory.json"), head: git(["rev-parse", "HEAD"]).trim() };
}

function runNode(args: string[], extra: Record<string, string> = {}): Promise<{ status: number; output: string }> {
  // A merge-request pipeline carries CI_MERGE_REQUEST_DIFF_BASE_SHA, and `pnpm verify:changed` a
  // selection base; neither resolves inside a fixture repository, so the CLI under test sees none.
  // CI itself is cleared too: without a base the CLI fails closed under CI, which a test sets on purpose.
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith("CI_") || key.startsWith("HARVEY_TEST_SELECTION")) delete env[key];
  delete env.CI;
  // GitLab #2722: a GitHub Actions run carries its event payload, which the CLI reads as its own run's base.
  for (const key of Object.keys(env)) if (key.startsWith("GITHUB_")) delete env[key];
  Object.assign(env, extra);
  return new Promise((done, reject) => {
    const child = spawn(process.execPath, args, { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"], env });
    let output = "";
    child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
    child.stdout.on("data", (text: string) => { output += text; });
    child.stderr.on("data", (text: string) => { output += text; });
    child.once("error", reject);
    child.once("close", (status) => done({ status: status ?? 1, output }));
  });
}

const run = (args: string[], extra: Record<string, string> = {}) => runNode(["--import", "tsx", CLI, ...args], extra);

function registryControl(source: string, siblings: Record<string, string | Uint8Array> = {}) {
  const p = prepare();
  // GitLab #1120: the registry the census interprets is src/scan/calibration/registry.ts; sibling
  // paths are relative to that directory.
  mkdirSync(join(p.root, "src/scan/calibration"), { recursive: true });
  writeFileSync(join(p.root, "package.json"), '{"type":"module"}\n');
  writeFileSync(join(p.root, "src/scan/calibration/registry.ts"), source);
  for (const [path, text] of Object.entries(siblings)) {
    const file = join(p.root, "src/scan/calibration", path); mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, text);
  }
  p.git(["add", "."]);
  p.git(["-c", "user.name=Census control", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Add registry evaluation control"]);
  return p;
}

describe("environment dependency shipping CLI (#1906)", () => {
  it.each([
    ["function declaration", "function make(this: void, tier: string) { return [{ ...BASE, expectedTier: tier ?? 'review' }]; } export const CORPUS = make('local');"],
    ["overload implementation", "function make(this: void, tier: string): unknown[]; function make(this: void, tier: string) { return [{ ...BASE, expectedTier: tier ?? 'review' }]; } export const CORPUS = make('local');"],
    ["function expression", "const make = function(this: void, tier: string) { return [{ ...BASE, expectedTier: tier ?? 'review' }]; }; export const CORPUS = make('local');"],
    ["destructured runtime parameter", "function make(this: void, { tier }: { tier: string }) { return [{ ...BASE, expectedTier: tier }]; } export const CORPUS = make({ tier: 'local' });"],
    ["extra runtime arguments", "function make(this: void, tier: string) { return [{ ...BASE, expectedTier: tier ?? 'review' }]; } export const CORPUS = make('local', 'review');"],
    ["missing runtime argument", "function make(this: void, tier?: string) { return [{ ...BASE, expectedTier: tier ?? 'review' }]; } export const CORPUS = make();"],
    ["map callback positions", "export const CORPUS = ['local'].map(function(this: void, tier, index, input) { return { ...BASE, id: index === 0 && input[0] === tier ? 'OWNED' : 'OTHER', expectedTier: tier }; });"],
    ["flatMap callback positions", "export const CORPUS = ['local'].flatMap(function(this: void, tier, index) { return [{ ...BASE, id: index === 0 ? 'OWNED' : 'OTHER', expectedTier: tier }]; });"],
    ["filter callback positions", "const tiers = ['local'].filter(function(this: void, tier) { return tier === 'local'; }); export const CORPUS = [{ ...BASE, expectedTier: tiers[0] ?? 'review' }];"],
    ["some callback positions", "function make() { const rows = []; ['local', 'review'].some(function(this: void, tier, index) { rows.push({ ...BASE, id: index === 0 ? 'OWNED' : 'OTHER', expectedTier: tier }); return true; }); return rows; } export const CORPUS = make();"],
  ])("preserves runtime argument positions after this erasure for %s", async (_, source) => {
    const p = registryControl(`const BASE = { id: 'OWNED', kind: 'positive', location: 'fixture' };
export function mechanicalCorpus(corpus) { return corpus.filter((e) => e.module === undefined); }
${source}\n`, {
      "constants.ts": "export const LIVE_TIERS = ['local', 'connected', 'hosted'];\n",
      "../../cli/validate-calibration.ts": "import { CORPUS, mechanicalCorpus } from '../scan/calibration.ts'; const scoredCorpus = mechanicalCorpus(CORPUS);\n",
    });
    const oracle = await runNode(["--import", "tsx", "--input-type=module", "--eval", `const { CORPUS } = await import(${JSON.stringify(pathToFileURL(join(p.root, "src/scan/calibration/registry.ts")).href)}); const { mechanicalCorpus, buildCoverageMatrix } = await import(${JSON.stringify(pathToFileURL(join(ROOT, "src/scan/calibration.ts")).href)}); console.log(JSON.stringify({ members: CORPUS.map(row => row.id), scored: buildCoverageMatrix([], mechanicalCorpus(CORPUS)).rows.filter(row => !row.notScored).map(row => row.id) }));`]);
    expect(oracle.status, oracle.output).toBe(0);
    const actual = JSON.parse(oracle.output) as { members: string[]; scored: string[] };
    expect(actual.members).toEqual(["OWNED"]);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(0);
    const inventory = JSON.parse(readFileSync(p.inventory, "utf8")) as { rows: { id: string; evidence: { anchor: string }; assertionVenue: unknown }[] };
    const rows = inventory.rows.filter(row => row.id.includes("#CORPUS/"));
    expect(rows.map(row => row.evidence.anchor.replace("CORPUS/", ""))).toEqual(actual.members);
    expect(rows.filter(row => row.assertionVenue).map(row => row.evidence.anchor.replace("CORPUS/", ""))).toEqual(actual.scored);
  });

  it.each([
    ["runtime default", "function make(this: void, tier = 'local') { return [BASE]; } export const CORPUS = make();", 0, "factory rest/default parameters are not modeled"],
    ["runtime rest", "function make(this: void, ...tiers: string[]) { return [BASE]; } export const CORPUS = make('local');", 0, "factory rest/default parameters are not modeled"],
    ["duplicate runtime names", "function make(this: void, tier, tier) { return [BASE]; } export const CORPUS = make();", 1, "duplicate lexical binding tier"],
    ["misplaced erased parameter", "function make(tier: string, this: void) { return [BASE]; } export const CORPUS = make('local');", 0, "erased this parameter shape is not modeled"],
    ["arrow erased parameter", "const make = (this: void, tier: string) => [BASE]; export const CORPUS = make('local');", 1, "erased this parameter shape is not modeled"],
    ["defaulted erased parameter", "function make(this: void = undefined, tier: string) { return [BASE]; } export const CORPUS = make('local');", 1, "registry source has unresolved parser diagnostics"],
  ])("keeps this erasure within the supported grammar for %s", async (_, source, nativeExit, error) => {
    const p = registryControl(`const BASE = { id: 'OWNED', kind: 'positive', location: 'fixture' }; ${source}\n`);
    const oracle = await runNode(["--import", "tsx", "--input-type=module", "--eval", `await import(${JSON.stringify(pathToFileURL(join(p.root, "src/scan/calibration/registry.ts")).href)});`]);
    expect(oracle.status, oracle.output).toBe(nativeExit);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain(error);
  });

  it.each([
    ["module constants", "const tier = 'local'; const \\u0074ier = 'review'; export const CORPUS = [BASE];", 1],
    ["class and constant", "class tier {} const \\u0074ier = 'review'; export const CORPUS = [BASE];", 1],
    ["function declarations", "function tier() { return 'local'; } function \\u0074ier() { return 'review'; } export const CORPUS = [BASE];", 1],
    ["function and constant", "function tier() { return 'local'; } const \\u0074ier = 'review'; export const CORPUS = [BASE];", 1],
    ["value import and constant", "import { tier } from './dep.ts'; const \\u0074ier = 'review'; export const CORPUS = [{ ...BASE, expectedTier: tier }];", 0],
    ["called factory parameters", "function make(tier, \\u0074ier) { return [BASE]; } export const CORPUS = make('local', 'review');", 1],
    ["unused factory parameters", "function unused(tier, \\u0074ier) { return tier; } export const CORPUS = [BASE];", 1],
    ["destructured parameters", "function make({ a: tier }, { b: \\u0074ier }) { return [BASE]; } export const CORPUS = make({ a: 1 }, { b: 2 });", 1],
    ["local destructuring", "function make() { const { a: tier, b: \\u0074ier } = { a: 1, b: 2 }; return [BASE]; } export const CORPUS = make();", 1],
    ["parameter and local", "function make(tier) { const \\u0074ier = 'review'; return [BASE]; } export const CORPUS = make('local');", 1],
  ])("rejects canonical binding collisions between %s", async (_, source, nativeExit) => {
    const p = registryControl(`const BASE = { id: 'OWNED', kind: 'positive', location: 'fixture' }; ${source}\n`, { "dep.ts": "export const tier = 'local';\n" });
    const oracle = await runNode(["--import", "tsx", "--input-type=module", "--eval", `const { CORPUS } = await import(${JSON.stringify(pathToFileURL(join(p.root, "src/scan/calibration/registry.ts")).href)}); console.log(JSON.stringify(CORPUS));`]);
    expect(oracle.status, oracle.output).toBe(nativeExit);
    if (nativeExit) expect(oracle.output).toMatch(/already been declared|cannot be bound multiple times/);
    else expect(JSON.parse(oracle.output)[0]).toMatchObject({ expectedTier: "review" });
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("duplicate lexical binding tier");
  });

  it.each([
    ["duplicate object keys", "export const CORPUS = [{ ...BASE, id: 'OLD', '\\u0069d': 'OWNED' }];"],
    ["duplicate canonical numeric keys", "const keys = { 16: 'OLD', 0x10: 'OWNED' }; export const CORPUS = [{ ...BASE, id: keys[16] }];"],
    ["separate factory scopes", "function make() { const id = 'OWNED'; return { ...BASE, id }; } function other() { const id = 'OTHER'; return id; } export const CORPUS = [make()];"],
    ["distinct destructuring names for one key", "function make({ id: first, id: second }) { return [{ ...BASE, id: first === second ? first : 'OTHER' }]; } export const CORPUS = make({ id: 'OWNED' });"],
    ["erased type and value names", "interface id { value: string } const id = 'OWNED'; export const CORPUS = [{ ...BASE, id }];"],
    ["erased import and value names", "import type { id } from './types.ts'; const id = 'OWNED'; export const CORPUS = [{ ...BASE, id }];"],
    ["erased function overloads", "function make(value: string): unknown[]; function make(value: number): unknown[]; function make(value: unknown) { return [BASE]; } export const CORPUS = make(1);"],
  ])("preserves valid canonical binding scopes for %s", async (_, source) => {
    const p = registryControl(`const BASE = { id: 'OWNED', kind: 'positive', location: 'fixture' }; ${source}\n`, { "types.ts": "export interface id { value: string }\n" });
    const oracle = await runNode(["--import", "tsx", "--input-type=module", "--eval", `const { CORPUS } = await import(${JSON.stringify(pathToFileURL(join(p.root, "src/scan/calibration/registry.ts")).href)}); console.log(JSON.stringify(CORPUS.map(row => row.id)));`]);
    expect(oracle.status, oracle.output).toBe(0);
    expect(JSON.parse(oracle.output)).toEqual(["OWNED"]);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(0);
    const inventory = JSON.parse(readFileSync(p.inventory, "utf8")) as { reconciliations: { registry: string; members: { key: string }[] }[] };
    expect(inventory.reconciliations.find(row => row.registry === "CORPUS imported/spread entries")?.members.map(member => member.key)).toEqual(["OWNED"]);
  });

  it.each([
    ["Unicode string tier", "", "'\\u0065xpectedTier': 'local'"],
    ["Unicode string module", "", "'\\u006dodule': 'M6'"],
    ["hexadecimal string module", "", "'\\x6dodule': 'M6'"],
    ["code-point string module", "", "'\\u{6d}odule': 'M6'"],
    ["escaped identifier module", "", "\\u006dodule: 'M6'"],
    ["escaped shorthand binding", "const \\u006dodule = 'M6';", "\\u006dodule"],
    ["escaped destructuring property", "function make() { const { '\\u006dodule': tag } = { module: 'M6' }; return tag; }", "module: make()"],
    ["escaped destructuring shorthand", "function make() { const { \\u006dodule } = { module: 'M6' }; return module; }", "module: make()"],
    ["numeric destructuring property", "function make() { const { 0x10: tag } = { 16: 'M6' }; return tag; }", "module: make()"],
    ["hexadecimal numeric key", "", "module: { 0x10: 'M6' }[16]"],
    ["exponent numeric key", "", "module: { 1e2: 'M6' }[100]"],
    ["separator numeric key", "", "module: { 1_000: 'M6' }[1000]"],
    ["escaped numeric-looking string key", "", "module: { '\\x31e2': 'M6' }['1e2']"],
    ["allowed prototype-like key", "", "module: { '\\u0063onstructorValue': 'M6' }.constructorValue"],
  ])("decodes record keys for %s before assigning scorer ownership", async (_, declarations, properties) => {
    const p = registryControl(`export function mechanicalCorpus(corpus) { return corpus.filter((e) => e.module === undefined); }
${declarations}
export const CORPUS = [{ id: 'OWNED', kind: 'positive', location: 'fixture', ${properties} }];\n`, {
      "constants.ts": "export const LIVE_TIERS = ['local', 'connected', 'hosted'];\n",
      "../../cli/validate-calibration.ts": "import { CORPUS, mechanicalCorpus } from '../scan/calibration.ts'; const scoredCorpus = mechanicalCorpus(CORPUS);\n",
    });
    const oracle = await runNode(["--import", "tsx", "--input-type=module", "--eval", `const { CORPUS } = await import(${JSON.stringify(pathToFileURL(join(p.root, "src/scan/calibration/registry.ts")).href)}); const { mechanicalCorpus, buildCoverageMatrix } = await import(${JSON.stringify(pathToFileURL(join(ROOT, "src/scan/calibration.ts")).href)}); console.log(JSON.stringify({ members: CORPUS.map(entry => entry.id), scored: buildCoverageMatrix([], mechanicalCorpus(CORPUS)).rows.filter(row => !row.notScored).map(row => row.id) }));`]);
    expect(oracle.status, oracle.output).toBe(0);
    expect(JSON.parse(oracle.output)).toEqual({ members: ["OWNED"], scored: [] });
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(0);
    const inventory = JSON.parse(readFileSync(p.inventory, "utf8")) as { rows: { id: string; assertionVenue: unknown }[] };
    const members = inventory.rows.filter(row => row.id.includes("#CORPUS/"));
    expect(members).toHaveLength(1);
    expect(members[0]).toMatchObject({ assertionVenue: null });
  });

  it.each([
    ["escaped prototype setter", "", "'\\u005f_proto__': {}"],
    ["escaped constructor", "", "'\\u0063onstructor': {}"],
    ["escaped prototype name", "", "\\u0070rototype: {}"],
    ["escaped prototype shorthand", "const __proto__ = {};", "\\u005f_proto__"],
    ["escaped binding prototype access", "function make() { const { '\\u0063onstructor': value } = {}; return value ? 'SIDE' : 'OWNED'; }", "id: make()"],
    ["unmodeled computed property", "", "['module']: 'M6'"],
    ["unmodeled bigint property", "", "1n: 'M6'"],
  ])("rejects unsafe or unsupported record keys: %s", async (_, declarations, properties) => {
    const p = registryControl(`${declarations} export const CORPUS = [{ id: 'OWNED', kind: 'positive', location: 'fixture', ${properties} }];\n`);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toMatch(/prototype (property|access)|property name .* is not modeled|computed property is not modeled/);
  });

  it.each([
    ["forward module constant", "export const CORPUS = rows; const rows = [BASE];", {}],
    ["factory called before module constant", "function make() { return rows; } export const CORPUS = make(); const rows = [BASE];", {}],
    ["cached later constant", "const early = make(); const later = [BASE]; function make() { return later; } export const CORPUS = later.length ? early : later;", {}],
    ["cached admission guard input", "if (later) { throw new Error('invalid'); } const later = false; export const CORPUS = later ? [] : [BASE];", {}],
    ["same-statement constant order", "const early = later, later = [BASE]; export const CORPUS = later.length ? early : later;", {}],
    ["local forward shadow", "const rows = [BASE]; function make() { const early = rows; const rows = [SIDE]; return early; } export const CORPUS = make();", {}],
    ["local self shadow", "const rows = [BASE]; function make() { const rows = rows; return rows; } export const CORPUS = make();", {}],
    ["local shadow after return", "const rows = [BASE]; function make() { return rows; const rows = [SIDE]; } export const CORPUS = make();", {}],
    ["local closure called before shadow initialization", "const rows = [BASE]; function make() { const read = () => rows; const early = read(); const rows = [SIDE]; return early; } export const CORPUS = make();", {}],
    ["for-of input shadow", "const rows = [[BASE]]; function make() { for (const rows of rows) { return rows; } } export const CORPUS = make();", {}],
    ["imported forward initializer", "import { make } from './dep.ts'; export const CORPUS = make();", { "dep.ts": "const rows = later; const later = [{ id: 'BASE', kind: 'positive', location: 'fixture' }]; export function make() { return rows; }" }],
    ["eager cyclic import", "import { make } from './dep.ts'; export const rows = [BASE]; export const CORPUS = make();", { "dep.ts": "import { rows } from './registry.ts'; const early = rows; export function make() { return early; }" }],
  ])("enforces lexical readiness for %s", async (_, source, siblings) => {
    const p = registryControl(`const BASE = { id: 'BASE', kind: 'positive', location: 'fixture' }; const SIDE = { ...BASE, id: 'SIDE' }; ${source}\n`, siblings);
    const oracle = await runNode(["--input-type=module", "--eval", `await import(${JSON.stringify(pathToFileURL(join(p.root, "src/scan/calibration/registry.ts")).href)});`]);
    expect(oracle.status, oracle.output).toBe(1);
    expect(oracle.output).toContain("ReferenceError");
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("before initialization");
  });

  it.each([
    ["hoisted function", "export const CORPUS = make(); function make() { return [BASE]; }", {}],
    ["earlier same-statement constant", "const earlier = [BASE], later = earlier; export const CORPUS = later;", {}],
    ["deferred local closure", "function make() { const read = () => rows; const rows = [BASE]; return read(); } export const CORPUS = make();", {}],
    ["for-of body shadow", "function make() { for (const rows of [[SIDE]]) { const rows = [BASE]; return rows; } } export const CORPUS = make();", {}],
    ["initialized dependency factory", "import { make } from './dep.ts'; export const CORPUS = make();", { "dep.ts": "export function make() { return rows; } const rows = [{ id: 'BASE', kind: 'positive', location: 'fixture' }];" }],
    ["deferred cyclic import", "import { make } from './dep.ts'; export const rows = [BASE]; export const CORPUS = make();", { "dep.ts": "import { rows } from './registry.ts'; export function make() { return rows; }" }],
  ])("preserves lexical readiness for %s", async (_, source, siblings) => {
    const p = registryControl(`const BASE = { id: 'BASE', kind: 'positive', location: 'fixture' }; const SIDE = { ...BASE, id: 'SIDE' }; ${source}\n`, siblings);
    const oracle = await runNode(["--input-type=module", "--eval", `const { CORPUS } = await import(${JSON.stringify(pathToFileURL(join(p.root, "src/scan/calibration/registry.ts")).href)}); console.log(JSON.stringify(CORPUS.map(entry => entry.id).sort()));`]);
    expect(oracle.status, oracle.output).toBe(0);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(0);
    const inventory = JSON.parse(readFileSync(p.inventory, "utf8")) as { reconciliations: { registry: string; members: { key: string }[] }[] };
    expect(inventory.reconciliations.find(row => row.registry === "CORPUS imported/spread entries")?.members.map(member => member.key)).toEqual(JSON.parse(oracle.output));
  });

  it.each([
    ["some short circuit", "const out = [BASE]; [ONE, TWO].some(entry => { out.push(entry); return true; }); return out;"],
    ["some exhaustion", "const out = [BASE]; [ONE, TWO].some(entry => { out.push(entry); return false; }); return out;"],
    ["flatMap immediate flattening", "const shared = []; return [BASE, ONE].flatMap(entry => { const prior = shared.length; shared.push(entry); return prior ? [] : shared; });"],
    ["map length snapshot", "const input = [BASE]; return input.map(entry => { input.push(ONE); return entry; });"],
    ["filter length snapshot", "const input = [BASE]; return input.filter(() => { input.push(ONE); return true; });"],
    ["replace substitution", "return [{ ...BASE, id: BASE.id.replace(/^BASE/, '$&-EXACT') }];"],
    ["replace dollar and suffix", "return [{ ...BASE, id: 'BASE-tail'.replace(/^BASE/, \"$$$&$'\") }];"],
    ["Set size branch", "return seen.size ? [ONE] : [BASE];"],
  ])("matches native module membership for %s", async (_, body) => {
    const p = registryControl(`const BASE = { id: 'BASE', kind: 'positive', location: 'fixture' };
const ONE = { ...BASE, id: 'ONE' }; const TWO = { ...BASE, id: 'TWO' }; const seen = new Set(['one']);
function make() { ${body} }
export const CORPUS = make();\n`);
    // Only this test's newly authored fixture is executed; census input remains unevaluated by the CLI.
    const oracle = await runNode(["--input-type=module", "--eval", `const { CORPUS } = await import(${JSON.stringify(pathToFileURL(join(p.root, "src/scan/calibration/registry.ts")).href)}); console.log(JSON.stringify(CORPUS.map(entry => entry.id).sort()));`]);
    expect(oracle.status, oracle.output).toBe(0);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(0);
    const inventory = JSON.parse(readFileSync(p.inventory, "utf8")) as { reconciliations: { registry: string; members: { key: string }[] }[] };
    expect(inventory.reconciliations.find(row => row.registry === "CORPUS imported/spread entries")?.members.map(member => member.key)).toEqual(JSON.parse(oracle.output));
  });

  it.each([
    ["every remains unsupported", "const ignored = [BASE].every(entry => { return false; });", "method every is not modeled"],
    ["empty array invalid callback", "const ignored = [].map(undefined);", "array callback must be a source-local function"],
    ["truthy Set size guard", "const seen = new Set(['one']); if (seen.size) { throw new Error('invalid population'); }", "registry admission guard rejected"],
    ["unmodeled inherited property", "const seen = new Set(['one']); const ignored = seen.has;", "property has is not modeled"],
  ])("refuses to publish when %s", async (_, prefix, error) => {
    const p = registryControl(`const BASE = { id: 'BASE', kind: 'positive', location: 'fixture' };\n${prefix}\nexport const CORPUS = [BASE];\n`);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain(error);
  });

  it("admits unused value-import modules before publishing registry membership", async () => {
    const p = registryControl("import { BASE } from './data.ts'; import { effect } from './effect.ts'; export function unused() { return effect; } export const CORPUS = BASE;\n", {
      "data.ts": "export const BASE = [{ id: 'BASE', kind: 'positive', location: 'fixture' }];\n",
      "effect.ts": "import { BASE } from './data.ts'; BASE.push({ id: 'SIDE', kind: 'positive', location: 'fixture' }); export const effect = true;\n",
    });
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("top-level effects are outside the registry grammar");
  });

  it.each([
    ["unused initializer mutation", "import { BASE } from './data.ts'; const ignored = BASE.push({ id: 'SIDE', kind: 'positive', location: 'fixture' }); export const effect = true;", "unused initializer may mutate registry data"],
    ["shadowed undefined initializer", "import { BASE } from './data.ts'; const undefined = BASE.push({ id: 'SIDE', kind: 'positive', location: 'fixture' }); export const effect = true;", "unused initializer may mutate registry data"],
    ["transitive namespace import", "import * as nested from './nested.ts'; export function effect() { return nested; }", "top-level effects are outside the registry grammar"],
    ["transitive side-effect import", "import './nested.ts'; export const effect = true;", "top-level effects are outside the registry grammar"],
    ["unknown imported semantic value", "import { metadata } from 'unresolved-package'; const ignored = metadata ? 1 : 0; export const effect = true;", "unknown semantic value"],
    ["opaque path admission condition", "import { resolve } from 'node:path'; import { fileURLToPath } from 'node:url'; const root = resolve(fileURLToPath(import.meta.url), '..'); if (root) { throw new Error('unknown'); } export const effect = true;", "unknown semantic value"],
    ["unknown initialization call", "import { mystery } from 'unresolved-package'; const ignored = mystery(); export const effect = true;", "is not demonstrably inert"],
    ["opaque Set membership", "import { metadata } from 'unresolved-package'; const seen = new Set([metadata]); if (seen.size) { throw new Error('unknown'); } export const effect = true;", "unknown semantic Set membership"],
    ["class parameter decorator", "function decorate() { return true; } class Metadata { constructor(@decorate value) {} } export const effect = true;", "top-level effects are outside the registry grammar"],
    ["missing named value export", "const effect = true;", "unresolved value import effect"],
    ["derived opaque URL base", "import { fileURLToPath } from 'node:url'; const base = fileURLToPath(import.meta.url); const ignored = new URL('./input.json', base); export const effect = true;", "inert constructor arguments are not modeled"],
  ])("rejects %s anywhere in the value-import graph", async (_, imported, error) => {
    const p = registryControl("import { BASE } from './data.ts'; import { effect } from './effect.ts'; export function unused() { return effect; } export const CORPUS = BASE;\n", {
      "data.ts": "export const BASE = [{ id: 'BASE', kind: 'positive', location: 'fixture' }];\n",
      "effect.ts": `${imported}\n`,
      "nested.ts": "import { BASE } from './data.ts'; BASE.push({ id: 'SIDE', kind: 'positive', location: 'fixture' });\n",
    });
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain(error);
  });

  it("refuses imported native metadata as a registry membership selector", async () => {
    const p = registryControl("import { ROOT } from './effect.ts'; const BASE = { id: 'BASE', kind: 'positive', location: 'fixture' }; export const CORPUS = ROOT ? [BASE] : [{ ...BASE, id: 'SIDE' }];\n", {
      "effect.ts": "import { resolve } from 'node:path'; import { fileURLToPath } from 'node:url'; export const ROOT = resolve(fileURLToPath(import.meta.url), '..');\n",
    });
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("native metadata cannot determine registry membership");
  });

  it.each([
    ["opaque field", "unknown"],
    ["opaque nested array/object", "[{ nested: { value: unknown } }]"],
    ["closure", "() => unknown"],
    ["Set", "new Set(['one'])"],
    ["RegExp", "/ready/"],
    ["undefined", "undefined"],
    ["nonfinite number", "1e309"],
    ["cyclic array", "cycle()"],
  ])("rejects selected record data containing %s before adapter consumption", async (_, expression) => {
    const p = registryControl(`import { unknown } from 'unresolved-package';
function cycle() { const values = []; values.push(values); return values; }
export const CORPUS = [{ id: 'BASE', kind: 'positive', location: 'fixture', metadata: ${expression} }];\n`);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("selected registry data CORPUS[0].metadata");
  });

  it("preserves shared acyclic selected-record data", async () => {
    const p = registryControl("const shared = { checks: ['ready'] }; export const CORPUS = [{ id: 'BASE', kind: 'positive', location: 'fixture', metadata: { first: shared, second: shared } }];\n");
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(0);
  });

  it.each([
    ["consumed module initializer", "const source = [BASE]; const earlier = source.map(entry => entry); const later = source.push(SIDE); export const CORPUS = later ? earlier : source;"],
    ["escaped factory array", "function seed() { return [BASE]; } const source = seed(); const earlier = source.map(entry => entry); const later = source.push(SIDE); export const CORPUS = later ? earlier : source;"],
    ["lazy module factory result", "function seed() { return [BASE]; } const source = seed(); function make() { source.push(SIDE); return source; } export const CORPUS = make();"],
    ["captured mutable factory state", "function seed() { const source = [BASE]; return () => { source.push(SIDE); return source; }; } const next = seed(); export const CORPUS = next();"],
  ])("rejects reordered mutations through %s", async (_, source) => {
    const p = registryControl(`const BASE = { id: 'BASE', kind: 'positive', location: 'fixture' }; const SIDE = { ...BASE, id: 'SIDE' }; ${source}\n`);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("array mutation must stay inside its active factory construction");
  });

  it("preserves nested factory-local array mutation in source order", async () => {
    const p = registryControl("const BASE = { id: 'BASE', kind: 'positive', location: 'fixture' }; function seed() { return [BASE]; } function make() { const local = seed(); local.push({ ...BASE, id: 'SIDE' }); return local; } export const CORPUS = make();\n");
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(0);
    const inventory = JSON.parse(readFileSync(p.inventory, "utf8")) as { reconciliations: { registry: string; members: { key: string }[] }[] };
    expect(inventory.reconciliations.find(row => row.registry === "CORPUS imported/spread entries")?.members.map(member => member.key)).toEqual(["BASE", "SIDE"]);
  });

  it.each(["export default function effect() { return true; }", "export default class effect {}"])("does not admit a named import from %s", async (source) => {
    const p = registryControl("import { effect } from './effect.ts'; export function unused() { return effect; } export const CORPUS = [{ id: 'BASE', kind: 'positive', location: 'fixture' }];\n", { "effect.ts": source });
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("unresolved value import effect");
  });

  it.each([
    ["valid committed JSON", '{"version":1}', 0, ""],
    ["missing committed JSON", null, 1, "must resolve to retained text bytes"],
    ["non-data committed input", "export const sideEffect = 1;", 1, "Unexpected token"],
    ["gzip bytes rather than decoded JSON", gzipSync('{"version":1}'), 1, "Unexpected token"],
    ["false data admission", '{"version":2}', 1, "registry admission guard rejected"],
  ])("proves unused initialization only from %s", async (_, input, status, error) => {
    const p = registryControl("import { effect } from './effect.ts'; export function unused() { return effect; } export const CORPUS = [{ id: 'BASE', kind: 'positive', location: 'fixture' }];\n", {
      "effect.ts": "import { readFileSync } from 'node:fs'; const data = JSON.parse(readFileSync(new URL('./input.json', import.meta.url), 'utf8')); if (data.version !== 1) { throw new Error('invalid input'); } export function effect() { return data; }\n",
      ...(input === null ? {} : { "input.json": input }),
    });
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(status);
    if (status) expect(result.output).toContain(error);
    else {
      const inventory = JSON.parse(readFileSync(p.inventory, "utf8")) as { rows: { dependency: string; observedIdentity: unknown; declaredIdentity: unknown; state: string; assertionVenue: unknown }[] };
      expect(inventory.rows.find(row => row.dependency === "node:fs")).toMatchObject({ observedIdentity: null, declaredIdentity: "node:fs", state: "wholly-unbound", assertionVenue: null });
      // This control retains a host-only file while requiring the missing committed input to reject.
      p.git(["rm", "src/scan/calibration/input.json"]);
      p.git(["-c", "user.name=Census control", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Remove snapshot input"]);
      writeFileSync(join(p.root, "src/scan/calibration/input.json"), '{"version":1}');
      const absent = await run(["--root", p.root, "--out", p.inventory]);
      expect(absent.status, absent.output).toBe(1);
      expect(absent.output).toContain("must resolve to retained text bytes");
    }
  });

  // GitLab #1688: nothing generated is committed. `--check` generates from the working tree into
  // .harvey-verify/, and compares against `--base` (or the pipeline's diff base) as disclosure.
  // Fixture trees are not the Harvey tree, so these runs skip the repository population contract
  // explicitly; the verify script never does (pinned below).
  const CHECK = ["--check", "--without-population-contract"];

  it("generates exact immutable normalized output; check mode writes the same inventory under .harvey-verify and reports no base", async () => {
    const p = prepare();
    const first = await run(["--root", p.root, "--ref", p.head, "--out", p.inventory]);
    expect(first.status, first.output).toBe(0);
    const bytes = readFileSync(p.inventory, "utf8");
    const printed = await run(["--root", p.root, "--ref", p.head]);
    expect(printed.status, printed.output).toBe(0);
    expect(printed.output).toBe(bytes);
    const result = await run(["--root", p.root, ...CHECK]);
    expect(result.status, result.output).toBe(0);
    expect(result.output).toContain("Inventory written to .harvey-verify/environment-dependency-inventory.json");
    expect(result.output).toContain("Population contract SKIPPED");
    expect(result.output).toContain("No comparison base");
    expect(result.output).toContain("unresolved");
    expect(readFileSync(join(p.root, ".harvey-verify/environment-dependency-inventory.json"), "utf8")).toBe(bytes);
    const same = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(same.status, same.output).toBe(0);
    expect(same.output).toContain(`compared with ${p.head} (--base): 0 differing venue(s)/row(s)`);
    expect(same.output).toContain("Census gate: no added or changed dependency row since the base.");
    // The base is generated by a process of its own and kept as a file: byte-identical to --out --ref.
    expect(readFileSync(join(p.root, ".harvey-verify/environment-dependency-inventory.base.json"), "utf8")).toBe(bytes);
  });

  // GitLab #1688 census gate (operator ruling 2026-11-01): an added or changed dependency row fails
  // --check until a commit in <base>..HEAD carries a `Census-Ack: <row id or glob>` trailer for it;
  // venue changes and removals are disclosure. Each check with a base launches the CLI twice (the
  // base is generated by a process of its own), so every test below runs at most two.
  const DIFF = ".harvey-verify/environment-dependency-census-diff.txt";
  const DATA_ROW = "unexpected.data#whole-content:unresolved:unclassified-content";
  const seed = (p: ReturnType<typeof prepare>) => {
    writeFileSync(join(p.root, "unexpected.data"), "ordinary committed measurement = 1\n");
    mkdirSync(join(p.root, "src"), { recursive: true });
    writeFileSync(join(p.root, "src/seed.test.ts"), "const value = process.env.HARVEY_SEED_VALUE;\nexport const seeded = value;\n");
  };
  const commit = (p: ReturnType<typeof prepare>, message: string) => p.git(["-c", "user.name=Census control", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "--allow-empty", "-m", message]);

  it("gate: a new file and a new test file exit 1 through their own rows, the env read keyed by name among them", async () => {
    const p = prepare(); seed(p);
    const result = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("unregistered-venue: unexpected.data");
    expect(result.output).toContain(`unregistered-dependency: ${DATA_ROW}`);
    expect(result.output).toContain("unregistered-dependency: src/seed.test.ts#env-read:runtime:HARVEY_SEED_VALUE");
    expect(result.output).toMatch(/Census gate: \d+ added or changed dependency row\(s\) since .* are not acknowledged/);
    expect(result.output).toContain(`  Census-Ack: ${DATA_ROW}`);
    expect(result.output).toContain("  Census-Ack: src/seed.test.ts#env-read:runtime:HARVEY_SEED_VALUE");
    expect(readFileSync(join(p.root, DIFF), "utf8")).toContain(`unregistered-dependency: ${DATA_ROW}`);
  });

  // The verifier's case (2026-11-01): a read added to an EXISTING file used to surface only as a venue
  // change. Now the read's own row is new, so the gate fails until the name is acknowledged.
  it("gate: a new env-var read and a new file read added to an existing file are new rows, keyed by what is read", async () => {
    const p = prepare();
    writeFileSync(join(p.root, "unrelated/ordinary.ts"), 'import { readFileSync } from "node:fs";\nexport const x = 71;\nexport const y = process.env.ORDINARY_NEW_VARIABLE;\nexport const z = readFileSync("original-output", "utf8");\n');
    const result = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("changed-venue: unrelated/ordinary.ts");
    expect(result.output).toContain("  Census-Ack: unrelated/ordinary.ts#env-read:runtime:ORDINARY_NEW_VARIABLE");
    expect(result.output).toContain("  Census-Ack: unrelated/ordinary.ts#file-read:unresolved:original-output");
    p.git(["add", "."]);
    commit(p, "Read a variable and a file\n\nCensus-Ack: unrelated/ordinary.ts#*");
    const acked = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(acked.status, acked.output).toBe(0);
    // Three rows: the two reads plus the `runtime` content hint the `node:fs` import adds.
    expect(acked.output).toMatch(/Census gate: 3 added or changed dependency row\(s\) acknowledged/);
  });

  it("gate: a bare `*` or a prefix-less pattern is refused in code and acknowledges nothing", async () => {
    const p = prepare(); seed(p); p.git(["add", "."]);
    commit(p, "Seed\n\nCensus-Ack: *\nCensus-Ack: src*\nCensus-Ack: unexpected.data#*");
    const result = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("Census gate: refused Census-Ack pattern `*` has no literal path prefix");
    expect(result.output).toContain("Census gate: refused Census-Ack pattern `src*` has no literal path prefix");
    expect(result.output).toContain("  Census-Ack: src/seed.test.ts#env-read:runtime:HARVEY_SEED_VALUE");
    expect(result.output).not.toContain(`  Census-Ack: ${DATA_ROW}`);
  });

  it("gate: Census-Ack trailers in <base>..HEAD acknowledge rows by id or glob, and the rows stay in the diff report", async () => {
    const p = prepare(); seed(p); p.git(["add", "."]);
    commit(p, `Seed an env read and a data file\n\nCensus-Ack: ${DATA_ROW}\nCensus-Ack: src/seed.test.ts*`);
    const acked = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(acked.status, acked.output).toBe(0);
    expect(acked.output).toMatch(/Census gate: \d+ added or changed dependency row\(s\) acknowledged by Census-Ack trailers/);
    expect(acked.output).toContain(`unregistered-dependency: ${DATA_ROW}`);
    expect(readFileSync(join(p.root, DIFF), "utf8")).toMatch(/unregistered-dependency: src\/seed\.test\.ts#/);
  });

  it("gate: a trailer that misses a row leaves that row standing; a later commit can acknowledge the rest", async () => {
    const p = prepare(); seed(p); p.git(["add", "."]);
    commit(p, "Seed\n\nCensus-Ack: src/seed.test.ts*");
    const partial = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(partial.status, partial.output).toBe(1);
    expect(partial.output).toContain(`  Census-Ack: ${DATA_ROW}`);
    expect(partial.output).not.toMatch(/ {2}Census-Ack: src\/seed\.test\.ts/);
    commit(p, "Acknowledge the data file\n\nCensus-Ack: unexpected.data#*");
    const whole = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(whole.status, whole.output).toBe(0);
  });

  it("removed venues are disclosed, not gated", async () => {
    const p = prepare();
    rmSync(join(p.root, "original-output"));
    const removed = await run(["--root", p.root, ...CHECK, "--base", p.head]);
    expect(removed.status, removed.output).toBe(0);
    expect(removed.output).toContain("removed-venue: original-output");
    expect(removed.output).toContain("Census gate: no added or changed dependency row since the base.");
  });

  it("gate: without a base, CI fails closed and a local run says the inventory stands alone", async () => {
    const p = prepare();
    const ci = await run(["--root", p.root, ...CHECK], { CI: "true", CI_COMMIT_BRANCH: "feature/x", CI_DEFAULT_BRANCH: "main" });
    expect(ci.status, ci.output).toBe(1);
    expect(ci.output).toContain("Census gate: no comparison base in CI (a CI pipeline with no merge-request diff base and not on the default branch)");
    const local = await run(["--root", p.root, ...CHECK]);
    expect(local.status, local.output).toBe(0);
    expect(local.output).toContain("No comparison base (origin/main does not resolve and HEAD has no parent commit)");
  });

  it("gate on the default branch: a direct push's rows are gated against the parent commit, a merge commit's rows are disclosed", async () => {
    const p = prepare();
    const main = { CI: "true", CI_COMMIT_BRANCH: "main", CI_DEFAULT_BRANCH: "main" };
    const branch = p.git(["rev-parse", "--abbrev-ref", "HEAD"]).trim();
    writeFileSync(join(p.root, "unexpected.data"), "ordinary committed measurement = 1\n");
    p.git(["add", "."]); commit(p, "Direct push");
    const pushed = await run(["--root", p.root, ...CHECK], main);
    expect(pushed.status, pushed.output).toBe(1);
    expect(pushed.output).toContain("(the parent commit (pipeline on the default branch main))");
    expect(pushed.output).toContain(`  Census-Ack: ${DATA_ROW}`);
    p.git(["checkout", "--quiet", "-b", "topic"]);
    writeFileSync(join(p.root, "second.data"), "another committed measurement = 2\n");
    // No trailer on the topic commit: a squash would have dropped it anyway, and the merge commit is what main sees.
    p.git(["add", "."]); commit(p, "Topic");
    p.git(["checkout", "--quiet", branch]);
    p.git(["-c", "user.name=Census control", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "merge", "--quiet", "--no-ff", "-m", "Merge topic", "topic"]);
    const merged = await run(["--root", p.root, ...CHECK], main);
    expect(merged.status, merged.output).toBe(0);
    expect(merged.output).toContain("HEAD is a merge commit, so they were gated on the merge-request pipeline");
    expect(merged.output).toContain("unregistered-dependency: second.data#");
  });

  // GitLab #2722: on GitHub the base comes from the run's event payload, which GitHub writes to GITHUB_EVENT_PATH.
  describe("GitHub runs (GitLab #2722)", () => {
    const github = (p: ReturnType<typeof prepare>, event: string, ref: string, payload: unknown): Record<string, string> => {
      const path = join(p.dir, `${event}-event.json`);
      writeFileSync(path, JSON.stringify(payload));
      return { CI: "true", GITHUB_ACTIONS: "true", GITHUB_EVENT_NAME: event, GITHUB_REF: ref, GITHUB_EVENT_PATH: path };
    };
    const repository = { default_branch: "main" };

    it("a pull request compares with its base from the payload and gates the rows since it", async () => {
      const p = prepare(); seed(p); p.git(["add", "."]); commit(p, "Pull request change");
      const result = await run(["--root", p.root, ...CHECK], github(p, "pull_request", "refs/pull/7/merge", { repository, pull_request: { base: { sha: p.head } } }));
      expect(result.status, result.output).toBe(1);
      expect(result.output).toContain(`Census of the working tree compared with ${p.head} (the pull request's base)`);
      expect(result.output).toContain(`  Census-Ack: ${DATA_ROW}`);
    });

    it("fails closed in CI when the payload names no base, and a branch push compares with its merge base with the default branch", async () => {
      const p = prepare();
      const none = await run(["--root", p.root, ...CHECK], github(p, "pull_request", "refs/pull/7/merge", { repository, pull_request: {} }));
      expect(none.status, none.output).toBe(1);
      expect(none.output).toContain("Census gate: no comparison base in CI (a GitHub pull_request run with no pull-request base and not on the default branch)");
      const unreadable = await run(["--root", p.root, ...CHECK], { ...github(p, "pull_request", "refs/pull/7/merge", {}), GITHUB_EVENT_PATH: join(p.dir, "absent.json") });
      expect(unreadable.status, unreadable.output).toBe(1);
      expect(unreadable.output).toContain("Census gate: no comparison base in CI");
      p.git(["update-ref", "refs/remotes/origin/main", p.head]);
      seed(p); p.git(["add", "."]); commit(p, "Probe branch change");
      const probe = await run(["--root", p.root, ...CHECK], github(p, "push", "refs/heads/gh-ci/x", { repository }));
      expect(probe.status, probe.output).toBe(1);
      expect(probe.output).toContain(`Census of the working tree compared with ${p.head} (the merge base with origin/main (GitHub push run of gh-ci/x, no pull request))`);
      expect(probe.output).toContain(`  Census-Ack: ${DATA_ROW}`);
    });

    it("a push of the default branch compares with the parent commit", async () => {
      const p = prepare(); seed(p); p.git(["add", "."]); commit(p, "Direct push");
      const pushed = await run(["--root", p.root, ...CHECK], github(p, "push", "refs/heads/main", { repository }));
      expect(pushed.status, pushed.output).toBe(1);
      expect(pushed.output).toContain(`compared with ${p.head} (the parent commit (pipeline on the default branch main))`);
    });
  });

  it("gate: a supported-class direction is a gated row, and an unknown class is still rejected", async () => {
    const p = prepare();
    const args = ["--root", p.root, ...CHECK, "--base", p.head];
    writeFileSync(join(p.root, "unrelated/ordinary.ts"), "export const x = 71;\n// measured CPU model is unresolved\n");
    const hardware = await run(args);
    expect(hardware.status, hardware.output).toBe(1);
    expect(hardware.output).toContain("unregistered-dependency: unrelated/ordinary.ts#content-hint:hardware");
    expect(hardware.output).toContain("  Census-Ack: unrelated/ordinary.ts#content-hint:hardware");
    p.git(["restore", "unrelated/ordinary.ts"]);
    // A generation rejection is still a failure, in check mode as in generation.
    writeFileSync(join(p.root, "unregistered-venue"), '{"environmentDependencyClass":"unknown-env-class"}\n');
    const rejected = await run(args);
    expect(rejected.status, rejected.output).toBe(1);
    expect(rejected.output).toContain("unregistered environment dependency class unknown-env-class");
  });

  it("the population contract fails a tree that is not this repository, and the verify script never skips it", async () => {
    const p = prepare();
    const result = await run(["--root", p.root, "--check"]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("Census population contract failed");
    expect(result.output).toContain("CORPUS imported/spread entries differ from CORPUS");
    const scripts = (JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> }).scripts;
    expect(scripts["validate:env-census"]).toBe("tools/harvey-tsx src/cli/environment-dependency-census.ts --check");
    expect(scripts["verify:steps"]).toContain("pnpm validate:env-census");
  });

  it("rejects an unknown declared environment class even during generation", async () => {
    const p = prepare();
    writeFileSync(join(p.root, "unregistered-venue"), '{"environmentDependencyClass":"unknown-env-class"}\n');
    p.git(["add", "."]);
    p.git(["-c", "user.name=Census control", "-c", "user.email=census@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "Add unknown class control"]);
    const result = await run(["--root", p.root, "--out", p.inventory]);
    expect(result.status, result.output).toBe(1);
    expect(result.output).toContain("unregistered environment dependency class unknown-env-class");
  });

  it("refuses contradictory arguments: check mode takes no --out or --ref", async () => {
    const p = prepare(); writeFileSync(p.inventory, '{"schemaVersion":99}\n');
    const ambiguous = await run(["--root", p.root, "--check", "--out", p.inventory]);
    expect(ambiguous.status, ambiguous.output).toBe(1);
    expect(ambiguous.output).toContain("--check reads the working tree");
    expect(readFileSync(p.inventory, "utf8")).toBe('{"schemaVersion":99}\n');
    const archival = await run(["--root", p.root, "--check", "--ref", p.head]);
    expect(archival.status, archival.output).toBe(1);
  });

  it("refuses contradictory arguments: --base needs check mode, and an option needs a value", async () => {
    const p = prepare();
    const baseOnly = await run(["--root", p.root, "--base", p.head, "--out", p.inventory]);
    expect(baseOnly.status, baseOnly.output).toBe(1);
    expect(baseOnly.output).toContain("only valid with --check");
    const optionRef = await run(["--root", p.root, "--ref", "--help"]);
    expect(optionRef.status, optionRef.output).toBe(1);
  });
});

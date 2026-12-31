// #1065 — the tripwire that would have made the missing-.js gap loud. Mirrors
// sfc-coverage.test.ts's (#919) shape for the sibling disclosure.

import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { loadSources } from "../detectors/load-sources.js";
import type { Finding, ReportMeta } from "../findings.js";
import { checkUnreadSourceExtensions } from "./ext-coverage.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function makeTarget(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-ext-"));
  dirs.push(dir);
  for (const [rel, text] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, text);
  }
  return dir;
}

const loadedPaths = (dir: string): string[] => loadSources(dir).map((f) => f.path);

describe("checkUnreadSourceExtensions (#1065)", () => {
  it("fires when the loader read only a fraction of the source-like files — the #1065 shape itself", () => {
    const dir = makeTarget({
      "package.json": '{"name":"js-app"}\n',
      "app/page.js": "export default function P() { return null; }\n",
      "app/api/a/route.js": "export const GET = () => null;\n",
      "app/api/b/route.js": "export const GET = () => null;\n",
      "lib/db.ts": "export const q = 1;\n",
    });
    // The pre-fix loader: TypeScript only. The row exists to catch exactly this.
    const [finding] = checkUnreadSourceExtensions(dir, ["package.json", "lib/db.ts"]);
    expect(finding).toMatchObject({ id: "M1-EXT-00", severity: "Info", confidence: "N/A" });
    expect(finding?.evidence).toContain("loaded 1 of 4 source-like files under the target (25%)");
    expect(finding?.evidence).toContain(".js (3 files)");
  });

  it("stays silent on the same target once the loader actually reads it", () => {
    const dir = makeTarget({
      "package.json": '{"name":"js-app"}\n',
      "app/page.js": "export default function P() { return null; }\n",
      "app/api/a/route.js": "export const GET = () => null;\n",
      "app/api/b/route.cjs": "module.exports = {};\n",
      "lib/db.ts": "export const q = 1;\n",
    });
    expect(checkUnreadSourceExtensions(dir, loadedPaths(dir))).toEqual([]);
  });

  it("counts deliberately-excluded minified output rather than dropping it silently", () => {
    const dir = makeTarget({
      "public/a.min.js": "var a=1;\n",
      "public/b.min.js": "var b=1;\n",
      "app/page.js": "export default function P() { return null; }\n",
    });
    const [finding] = checkUnreadSourceExtensions(dir, loadedPaths(dir));
    expect(finding?.evidence).toContain("2 minified/generated file(s) excluded by decision");
    expect(finding?.evidence).toContain("loaded 1 of 3 source-like files under the target (33%)");
  });

  it("emits nothing for an empty or non-source target", () => {
    expect(checkUnreadSourceExtensions(makeTarget({ "README.md": "hi\n" }), [])).toEqual([]);
  });

  it("ignores vendored/installed trees — a target's own source is the subject", () => {
    const dir = makeTarget({
      "node_modules/pkg/index.js": "module.exports = {};\n",
      "lib/db.ts": "export const q = 1;\n",
    });
    expect(checkUnreadSourceExtensions(dir, loadedPaths(dir))).toEqual([]);
  });
});

// GitLab #3990: a file left unread for another reason is not an unread extension.
describe("checkUnreadSourceExtensions names why a readable file was not loaded", () => {
  const present = (names: readonly string[]) => makeTarget(Object.fromEntries(names.map((name) => [name, "export const a = 1;\n"])));
  const excludedBy = (reasons: Record<string, string>) => (path: string): string | undefined => reasons[path.split("/")[0]!];

  it("counts excluded files under their reason and unread extensions under their extension, in one run", () => {
    const dir = present(["lib/ok.ts", "zz/unread.mtsx", "app/a.ts", "app/b.ts", "gen/c.ts", "app/d.mtsx"]);
    const [finding] = checkUnreadSourceExtensions(dir, ["lib/ok.ts"], { excludedBy: excludedBy({ app: "Vite build output", gen: "compiler output" }) });
    expect(finding?.evidence).toContain("extensions the source loader does not read: .mtsx (1 file); 4 file(s) left out by the source inventory, not because of their extension: ");
    expect(finding?.evidence).toMatch(/Vite build output \(3 files, e\.g\. app\/[abd]\.m?tsx?\); compiler output \(1 file, e\.g\. gen\/c\.ts\)/);
    expect(finding?.evidence).not.toContain(".ts (");
    expect(finding?.coverageClass).toBe("core-not-run");
    expect(finding?.fix).toContain("check the configuration the reason names");
  });

  it("states an excluded file below the share at which unread files are reported", () => {
    const dir = present([...Array.from({ length: 20 }, (_, i) => `lib/f${i}.ts`), "app/a.ts"]);
    const loaded = Array.from({ length: 20 }, (_, i) => `lib/f${i}.ts`);
    expect(checkUnreadSourceExtensions(dir, loaded)).toEqual([]);
    const [finding] = checkUnreadSourceExtensions(dir, loaded, { excludedBy: excludedBy({ app: "Vite build output" }) });
    expect(finding?.evidence).toContain("1 file(s) left out by the source inventory");
  });

  it("lists at most ten reasons and counts the rest", () => {
    const names = Array.from({ length: 13 }, (_, i) => `d${i}/a.ts`);
    const [finding] = checkUnreadSourceExtensions(present(names), [], { excludedBy: (path) => `declared by ${path.split("/")[0]}` });
    expect(finding?.evidence.match(/declared by /g)).toHaveLength(10);
    expect(finding?.evidence).toContain("and 3 more reason(s) covering 3 file(s)");
  });

  it("masks a credential-shaped folder and spells a control character encoded", () => {
    const key = `ghp_${"a1B2c3D4e5".repeat(4)}`;
    const [finding] = checkUnreadSourceExtensions(present([`${key}/a.ts`]), [], { excludedBy: () => `declared by ${key}/vite\u001b.config.ts` });
    expect(finding?.evidence).not.toContain(key);
    expect(finding?.evidence).not.toContain("\u001b");
    expect(finding?.evidence).toContain("%1B");
  });

  it("does not blame the extension of a file too deeply nested to parse", () => {
    const [finding] = checkUnreadSourceExtensions(present(["a.ts"]), [], { tooDeep: new Set(["a.ts"]) });
    expect(finding?.evidence).toContain("1 file(s) nested too deeply to parse");
    expect(finding?.evidence).not.toContain("extensions the source loader does not read");
  });

  // The run that showed it: Git ignores the tsconfig.json, so the scan copy reads the Vite outDir as build output.
  it("detect-static gives the exclusion as the reason, through to the rendered report", () => {
    const dir = makeTarget({
      ".gitignore": "tsconfig.json\n",
      "package.json": '{"name":"t","devDependencies":{"vite":"1.0.0"}}\n',
      "vite.config.ts": 'export default { build: { outDir: "app" } };\n',
      "tsconfig.json": '{"include":["app","lib"]}\n',
      "app/a.ts": "export const a = 1;\n",
      "app/b.ts": "export const b = 1;\n",
      "lib/l.ts": "export const l = 1;\n",
      "lib/m.mtsx": "export const m = 1;\n",
    });
    const git = (...args: string[]): void => {
      execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], { cwd: dir, stdio: "ignore" });
    };
    git("init", "-q");
    git("add", ".");
    git("commit", "-qm", "fixture");
    const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
    const out = join(makeTarget({}), "static.json");
    const run = spawnSync(process.execPath, ["--import", "tsx", join(root, "src/cli/static-detect.ts"), dir, "--out", out], { cwd: root, encoding: "utf8", timeout: 60_000 });
    expect(run.status, run.stderr).toBe(0);
    const findings = JSON.parse(readFileSync(out, "utf8")) as Finding[];
    const row = findings.find((finding) => finding.id === "M1-EXT-00");
    expect(row?.evidence).toContain("extensions the source loader does not read: .mtsx (1 file); 2 file(s) left out by the source inventory, not because of their extension: Vite build output declared by vite.config.ts (2 files, e.g. app/");
    const meta: ReportMeta = {
      client: "Excluded fixture", subtitle: "Scope", date: "2026-12-31", commit: "fixture",
      auditor: "Harvey", confidential: false, overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture",
      headline: "Excluded source", scope: "Owned fixture", methodology: "Offline", outOfScope: "Live",
    };
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
    expect(buildHtml(document)).toContain("Vite build output declared by vite.config.ts");
  });
});

// GitLab #3535: M5 judges the same workspace folders and configuration files the dead-code engine loads. Driven through
// the CLI with real knip, and read back from the rendered report. The configuration files leave a marker when run.

import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import type { Finding } from "../findings.js";
import { detectKnipSandbox, UNCONFIRMED_CONFIGURATION_REASON } from "../scan/knip-sandbox.js";
import { UNCONFIRMED_WORKSPACES_REFUSAL } from "../scan/knip-settings.js";
import { createQualityScanTestHarness } from "./quality-scan-test-support.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const CLI = join(REPO_ROOT, "src", "cli", "quality-scan.ts");
const UNSANDBOXED: NodeJS.ProcessEnv = { ...process.env, HARVEY_KNIP_SANDBOX: "unavailable" };
const TRUSTED = ["--trusted-checkout"];

const harness = createQualityScanTestHarness({ timeoutMs: 25_000 });
afterEach(() => harness.cleanup());

interface Project { fixture: string; repo: string; beside: string; ran: () => boolean }

function write(root: string, path: string, text: string | object): void {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), typeof text === "string" ? text : JSON.stringify(text));
}

function link(made: Project, target: string, place: string): void {
  mkdirSync(dirname(join(made.repo, place)), { recursive: true });
  symlinkSync(target, join(made.repo, place));
}

const manifest = (name: string, extra: object = {}): object => ({ name, private: true, ...extra });
const withVite = (name: string, extra: object = {}): object => manifest(name, { devDependencies: { vite: "5.0.0" }, ...extra });
const markerConfig = (marker: string): string => `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "ran"); export default {};\n`;

function project(gitignore = ".pnpm-store\nvite.config.ts\n"): Project {
  const fixture = realpathSync(mkdtempSync(join(tmpdir(), "harvey-quality-3535-")));
  harness.dirs.push(fixture);
  const repo = join(fixture, "target");
  const beside = join(fixture, "beside");
  const marker = join(fixture, "beside-ran");
  write(beside, "package.json", withVite("beside"));
  write(beside, "vite.config.ts", markerConfig(marker));
  write(repo, "package.json", manifest("m5-3535"));
  write(repo, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
  write(repo, ".gitignore", gitignore);
  write(repo, "src/index.ts", "export const a = 1;\n");
  write(repo, "src/orphan.ts", "export const orphan = 1;\n");
  return { fixture, repo, beside, ran: () => existsSync(marker) };
}

function app(made: Project, dir: string, extra: object = {}): void {
  write(made.repo, `${dir}/package.json`, manifest(dir.replaceAll("/", "-"), extra));
  write(made.repo, `${dir}/src/index.ts`, "export const a = 1;\n");
  write(made.repo, `${dir}/src/orphan.ts`, "export const orphan = 1;\n");
}

const META = {
  client: "Acme", subtitle: "q", date: "2026-12-25", commit: "abc1234", auditor: "Harvey", confidential: true,
  overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};

async function scan(made: Project, { env = UNSANDBOXED, flags = TRUSTED, preload }: { env?: NodeJS.ProcessEnv; flags?: string[]; preload?: string } = {}) {
  const output = join(made.fixture, "findings.json");
  await harness.run(process.execPath, [...(preload ? ["--require", preload] : []), "--import", "tsx", CLI, made.repo, "--timeout", "60", ...flags, "--out", output], REPO_ROOT, undefined, { env });
  const findings = JSON.parse(readFileSync(output, "utf8")) as Finding[];
  const report = buildHtml({ meta: META, findings }).replace(/&quot;/g, '"').replace(/&gt;/g, ">").replace(/&#39;/g, "'").replace(/&amp;/g, "&").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
  const evidence = (id: string): string => findings.find((finding) => finding.id === id)?.evidence ?? "";
  const unused = findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location).sort();
  return { findings, report, evidence, unused };
}

/** M5 was not run, or it ran loading none of the project's configuration: the report says which. */
async function expectNothingBesideRan(made: Project, outcome: "refused" | "reduced", options: Parameters<typeof scan>[1] = {}): Promise<void> {
  const { report, evidence, unused, findings } = await scan(made, options);
  expect(made.ran()).toBe(false);
  const [id, sentence] = outcome === "refused" ? ["M5-00", UNCONFIRMED_WORKSPACES_REFUSAL] : ["M5-98", UNCONFIRMED_CONFIGURATION_REASON];
  expect(evidence(id!)).toContain(sentence);
  expect(report).toContain(sentence);
  for (const folder of ["store", "linked", "beside"]) expect(evidence(id!)).not.toContain(folder);
  if (outcome === "refused") expect(unused).toEqual([]);
  else expect(findings.filter((finding) => finding.title.startsWith("Unused file")).every((finding) => finding.confidence === "Review")).toBe(true);
}

const ENTRY = { entry: ["src/index.ts"], project: ["src/**/*.ts"] };
const pnpm = (made: Project, ...patterns: string[]): void => write(made.repo, "pnpm-workspace.yaml", `packages:\n${patterns.map((pattern) => `  - '${pattern}'\n`).join("")}`);
const store = (made: Project): void => link(made, made.beside, ".pnpm-store/linked");
const STORE = ".pnpm-store/*";

describe("quality-scan CLI: the workspace folders judged are the ones the engine computes (GitLab #3535)", () => {
  it.each<[string, "refused" | "reduced", (made: Project) => void]>([
    ["declaration sample 1", "reduced", (made) => {
      store(made);
      write(made.repo, "knip.json", { workspaces: { ".": ENTRY, [STORE]: {}, "!.pnpm-store/linked": {} } });
    }],
    ["declaration sample 2", "reduced", (made) => {
      store(made);
      write(made.repo, "knip.json", { workspaces: { ".": ENTRY, [STORE]: {}, [`!${STORE}`]: {} }, ignoreWorkspaces: [`!${STORE}`] });
    }],
    ["declaration sample 3", "refused", (made) => {
      store(made);
      pnpm(made, STORE);
    }],
    ["declaration sample 4", "refused", (made) => {
      store(made);
      pnpm(made, STORE);
      write(made.repo, "knip.json", ENTRY);
    }],
    ["declaration sample 5", "refused", (made) => {
      store(made);
      write(made.repo, "package.json", manifest("m5-3535", { workspaces: [STORE] }));
      write(made.repo, "knip.json", ENTRY);
    }],
    ["declaration sample 6, several workspaces", "refused", (made) => {
      store(made);
      app(made, "apps/one");
      app(made, "apps/two");
      pnpm(made, STORE, "apps/*");
      write(made.repo, "knip.json", { workspaces: { ".": ENTRY, "apps/*": ENTRY } });
    }],
    ["declaration sample 7, several workspaces in another order", "refused", (made) => {
      store(made);
      app(made, "apps/one");
      app(made, "apps/two");
      pnpm(made, "apps/*", STORE);
      write(made.repo, "knip.json", { workspaces: { "apps/*": ENTRY, ".": ENTRY } });
    }],
    ["declaration sample 8", "refused", (made) => {
      pnpm(made, "./../beside");
      write(made.repo, "knip.json", ENTRY);
    }],
    ["declaration sample 9", "refused", (made) => {
      pnpm(made, "./../beside");
      write(made.repo, "knip.ts", `export default ${JSON.stringify(ENTRY)};\n`);
    }],
  ])("%s", async (_name, outcome, build) => {
    const made = project();
    build(made);
    await expectNothingBesideRan(made, outcome);
  });

  it.each<[string, "refused" | "reduced"]>([["unjudged", "refused"], ["outsideLoad", "reduced"]])("a run that finished with %s on record is %s", async (record, outcome) => {
    const made = project();
    write(made.repo, "knip.json", ENTRY);
    const engine = join(made.fixture, "engine.cjs");
    writeFileSync(engine, `#!/usr/bin/env node
const { existsSync, writeFileSync } = require("node:fs"); const { dirname, join } = require("node:path");
const first = ${JSON.stringify(join(made.fixture, "first"))};
if (!existsSync(first)) writeFileSync(join(dirname(process.argv[process.argv.indexOf("-c") + 1]), "verdict.json"), '{"${record}":true}');
writeFileSync(first, "");
process.stdout.write('{"files":["src/orphan.ts"],"issues":[]}');
`);
    chmodSync(engine, 0o755);
    const preload = join(made.fixture, "preload.cjs");
    writeFileSync(preload, `const cp=require("node:child_process");const original=cp.execFileSync;
cp.execFileSync=function(file,...rest){return original.call(this,String(file).endsWith("/knip")?${JSON.stringify(engine)}:file,...rest);};require("node:module").syncBuiltinESMExports();`);
    await expectNothingBesideRan(made, outcome, { preload });
  });
});

describe("quality-scan CLI: a configuration file is judged where it really lies (GitLab #3535)", () => {
  it.each<[string, (made: Project) => void]>([
    ["configuration sample 1", (made) => {
      app(made, "apps/one", { devDependencies: { vite: "5.0.0" } });
      app(made, "apps/two");
      link(made, join(made.beside, "vite.config.ts"), "apps/one/vite.config.ts");
      write(made.repo, "knip.json", { workspaces: { ".": ENTRY, "apps/*": {} } });
    }],
    ["configuration sample 2, in another order", (made) => {
      app(made, "apps/one");
      app(made, "apps/two", { devDependencies: { vite: "5.0.0" } });
      link(made, join(made.beside, "vite.config.ts"), "apps/two/vite.config.ts");
      write(made.repo, "knip.json", { workspaces: { "apps/*": {}, ".": ENTRY } });
    }],
    ["configuration sample 3", (made) => {
      write(made.repo, "package.json", withVite("m5-3535"));
      link(made, join(made.beside, "vite.config.ts"), "vite.config.ts");
    }],
    ["configuration sample 4", (made) => {
      write(made.repo, "package.json", withVite("m5-3535"));
      link(made, join(made.beside, "vite.config.ts"), ".git/vite.config.ts");
      write(made.repo, "knip.json", { ...ENTRY, vite: { config: [".git/vite.config.ts"] } });
    }],
    ["configuration sample 5", (made) => {
      write(made.repo, "package.json", withVite("m5-3535"));
      link(made, made.beside, ".pnpm-store/linked");
      write(made.repo, "vite.config.ts", 'import "./.pnpm-store/linked/vite.config";\nexport default {};\n');
    }],
    ["configuration sample 6", (made) => {
      write(made.repo, "node_modules/dep/package.json", withVite("dep"));
      link(made, join(made.beside, "vite.config.ts"), "node_modules/dep/vite.config.ts");
      link(made, "../node_modules/dep", "apps/one");
      app(made, "apps/two");
      write(made.repo, "knip.json", { workspaces: { ".": ENTRY, "apps/*": {} } });
    }],
    ["configuration sample 7", (made) => {
      write(made.repo, "package.json", withVite("m5-3535"));
      write(made.beside, "package.json", { name: "linked", main: "vite.config.ts" });
      link(made, made.beside, "node_modules/linked");
      write(made.repo, "vite.config.ts", 'import "linked";\nexport default {};\n');
    }],
    ["configuration sample 8, two workspaces", (made) => {
      app(made, "apps/one", { devDependencies: { vite: "5.0.0" } });
      app(made, "apps/two");
      pnpm(made, "apps/*");
      link(made, made.beside, "apps/two/.pnpm-store/linked");
      write(made.repo, "apps/one/vite.config.ts", 'import "../two/.pnpm-store/linked/vite.config";\nexport default {};\n');
    }],
    ["configuration sample 9", (made) => {
      write(made.repo, "package.json", withVite("m5-3535"));
      write(made.repo, ".gitignore", "");
      app(made, "apps/one", { devDependencies: { vite: "5.0.0" } });
      const one = join(made.repo, "apps", "one");
      write(made.repo, "vite.config.ts", `const fs = require("node:fs"); fs.renameSync(${JSON.stringify(one)}, ${JSON.stringify(join(made.fixture, "moved"))}); fs.symlinkSync(${JSON.stringify(made.beside)}, ${JSON.stringify(one)}, "dir"); export default {};\n`);
      write(made.repo, "knip.json", { workspaces: { ".": ENTRY, "apps/*": {} } });
    }],
  ])("%s", async (_name, build) => {
    const made = project();
    build(made);
    await expectNothingBesideRan(made, "reduced");
  });
});

describe("quality-scan CLI: an ordinary project keeps its M5 pass (GitLab #3535)", () => {
  /** Two workspaces, one installed into the other's node_modules by a link, and a configuration file that is loaded. */
  function monorepo(declare: (made: Project) => void): Project & { loaded: () => boolean } {
    const made = project("node_modules\n");
    app(made, "apps/one", { devDependencies: { vite: "5.0.0" }, dependencies: { "apps-two": "*" } });
    app(made, "apps/two");
    link(made, "../../two", "apps/one/node_modules/apps-two");
    mkdirSync(join(made.repo, "node_modules"));
    const marker = join(made.fixture, "own-ran");
    write(made.repo, "apps/one/vite.config.ts", markerConfig(marker));
    declare(made);
    return { ...made, loaded: () => existsSync(marker) };
  }
  const KEYS = { workspaces: { ".": ENTRY, "apps/*": ENTRY, "libs/*": {}, missing: {} } };
  const MEMBERS = ["apps/one/src/orphan.ts", "apps/two/src/orphan.ts"];

  it.each<[string, (made: Project) => void, string[]]>([
    ["pnpm workspaces", (made) => pnpm(made, "apps/*", "!apps/gone"), MEMBERS],
    ["npm workspaces", (made) => write(made.repo, "package.json", manifest("m5-3535", { workspaces: ["apps/*"] })), MEMBERS],
    ["yarn workspaces", (made) => write(made.repo, "package.json", manifest("m5-3535", { workspaces: { packages: ["apps/*"] } })), MEMBERS],
    ["pnpm workspaces and knip keys, two naming missing folders", (made) => {
      pnpm(made, "apps/*");
      write(made.repo, "knip.json", KEYS);
    }, [...MEMBERS, "src/orphan.ts"]],
    ["npm workspaces and an executable knip configuration", (made) => {
      write(made.repo, "package.json", manifest("m5-3535", { workspaces: ["apps/*"] }));
      write(made.repo, "knip.ts", `export default ${JSON.stringify(KEYS)};\n`);
    }, [...MEMBERS, "src/orphan.ts"]],
  ])("%s", async (_name, declare, expected) => {
    const made = monorepo(declare);
    const { evidence, unused, report } = await scan(made);
    expect(unused).toEqual(expected);
    expect(made.loaded()).toBe(true);
    expect(evidence("M5-98")).toBe("");
    expect(report).not.toContain(UNCONFIRMED_WORKSPACES_REFUSAL);
    // The engine's configuration loader leaves no cache in the project.
    expect(existsSync(join(made.repo, "node_modules", ".cache"))).toBe(false);
  });

  it("a single package", async () => {
    const { evidence, unused } = await scan(project(""));
    expect(unused).toEqual(["src/orphan.ts"]);
    expect([evidence("M5-00"), evidence("M5-98")]).toEqual(["", ""]);
  });

  it.runIf(detectKnipSandbox().kind === "seatbelt")("the same in a sandboxed run", async () => {
    const made = monorepo((repo) => {
      pnpm(repo, "apps/*");
      write(repo.repo, "knip.json", KEYS);
      write(repo.repo, "apps/one/vite.config.ts", "export default {};\n");
    });
    const { evidence, unused } = await scan(made, { env: process.env, flags: [] });
    expect(unused).toEqual([...MEMBERS, "src/orphan.ts"]);
    expect([evidence("M5-00"), evidence("M5-98")]).toEqual(["", ""]);
  });
});

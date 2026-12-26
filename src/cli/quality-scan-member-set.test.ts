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
const unlisted: string[] = [];
afterEach(async () => {
  for (const dir of unlisted.splice(0)) chmodSync(dir, 0o755);
  await harness.cleanup();
});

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

async function scan(made: Project, { env = UNSANDBOXED, flags = TRUSTED, preload, target = made.repo }: { env?: NodeJS.ProcessEnv; flags?: string[]; preload?: string; target?: string } = {}) {
  const output = join(made.fixture, "findings.json");
  const stderr = await harness.run(process.execPath, [...(preload ? ["--require", preload] : []), "--import", "tsx", CLI, target, "--timeout", "60", ...flags, "--out", output], REPO_ROOT, undefined, { env });
  const findings = JSON.parse(readFileSync(output, "utf8")) as Finding[];
  const report = buildHtml({ meta: META, findings }).replace(/&quot;/g, '"').replace(/&gt;/g, ">").replace(/&#39;/g, "'").replace(/&amp;/g, "&").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
  const evidence = (id: string): string => findings.find((finding) => finding.id === id)?.evidence ?? "";
  const unused = findings.filter((finding) => finding.title.startsWith("Unused file")).map((finding) => finding.location).sort();
  return { findings, report, evidence, unused, stderr };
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
const MODULE = (made: Project): string => `require("node:fs").writeFileSync(${JSON.stringify(join(made.fixture, "beside-ran"))}, "ran");\n`;
/** A root configuration file that runs `statement`. */
const loads = (made: Project, statement: string): void => {
  write(made.repo, "package.json", withVite("m5-3535"));
  write(made.repo, "vite.config.ts", `${statement}\nexport default {};\n`);
};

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
    ["module sample 1", (made) => {
      link(made, join(made.beside, "module"), "helper");
      loads(made, 'import "./helper";');
    }],
    ["module sample 2", (made) => {
      link(made, join(made.beside, "module"), "helper.txt");
      loads(made, 'import "./helper.txt";');
    }],
    ["module sample 3", (made) => {
      write(made.repo, "node_modules/dep/package.json", { name: "dep", main: "bin/run" });
      link(made, join(made.beside, "module"), "node_modules/dep/bin/run");
      loads(made, 'import "dep";');
    }],
    ["module sample 4", (made) => {
      write(made.fixture, "node_modules/dep/package.json", { name: "dep", main: "run.js" });
      write(made.fixture, "node_modules/dep/run.js", MODULE(made));
      loads(made, 'const { createRequire } = require("node:module"); createRequire(__filename)("dep");');
    }],
    ["module sample 5", (made) => {
      write(made.fixture, "node_modules/dep/package.json", { name: "dep", type: "module", exports: "./run.js" });
      write(made.fixture, "node_modules/dep/run.js", `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(join(made.fixture, "beside-ran"))}, "ran");\n`);
      loads(made, 'await import("dep");');
    }],
    ["module sample 6", (made) => loads(made, 'import "../beside/vite.config";')],
    ["module sample 7", (made) => {
      link(made, join(made.beside, "module"), "helper");
      write(made.repo, "knip.ts", `import "./helper";\nexport default ${JSON.stringify(ENTRY)};\n`);
    }],
    ["module sample 8, two workspaces", (made) => {
      for (const dir of ["apps/one", "apps/two"]) app(made, dir, { devDependencies: { vite: "5.0.0" } });
      write(made.repo, "apps/one/vite.config.ts", "export default {};\n");
      link(made, join(made.beside, "module"), "apps/two/helper");
      write(made.repo, "apps/two/vite.config.ts", 'import "./helper";\nexport default {};\n');
      write(made.repo, "knip.json", { workspaces: { ".": ENTRY, "apps/*": {} } });
    }],
    ["module sample 9, two workspaces in another order", (made) => {
      for (const dir of ["apps/one", "apps/two"]) app(made, dir, { devDependencies: { vite: "5.0.0" } });
      write(made.repo, "apps/two/vite.config.ts", "export default {};\n");
      link(made, join(made.beside, "module"), "apps/one/helper");
      write(made.repo, "apps/one/vite.config.ts", 'import "./helper";\nexport default {};\n');
      write(made.repo, "knip.json", { workspaces: { "apps/*": {}, ".": ENTRY } });
    }],
    ["module sample 10", (made) => {
      link(made, join(made.beside, "module"), "helper.node");
      loads(made, 'require("./helper.node");');
    }],
    ["module sample 11", (made) => {
      link(made, join(made.beside, "module"), "helper.part");
      write(made.repo, "register.cjs", 'require.extensions[".part"] = (module, file) => module._compile(require("node:fs").readFileSync(file, "utf8"), file);\n');
      loads(made, 'const load = require("node:module").createRequire(__filename); load("./register.cjs"); load("./helper.part");');
    }],
  ])("%s", async (_name, build) => {
    const made = project();
    write(made.beside, "module", MODULE(made));
    build(made);
    await expectNothingBesideRan(made, "reduced");
  });

  // knip stops on a folder it may not list; as root, which lists every folder, the run is reduced instead.
  it("folder sample 1", async () => {
    const made = project("held\n");
    link(made, join(made.beside, "vite.config.ts"), "held/file.ts");
    loads(made, 'import "./held/file";');
    chmodSync(join(made.repo, "held"), 0o311);
    unlisted.push(join(made.repo, "held"));
    const { evidence } = await scan(made);
    expect(made.ran()).toBe(false);
    expect(evidence("M5-00") + evidence("M5-98")).toMatch(/the dead-code engine stopped with an error|not every file the dead-code engine/);
  });
});

describe("quality-scan CLI: a configuration path is judged by the file it resolves to (GitLab #3535)", () => {
  const PRESET = (preset: string) => (made: Project): void => {
    write(made.repo, "package.json", manifest("m5-3535", { workspaces: ["apps/*"], devDependencies: { jest: "29.0.0" } }));
    app(made, "apps/one", { devDependencies: { jest: "29.0.0" } });
    write(made.repo, "apps/one/jest.config.js", `module.exports = { preset: ${JSON.stringify(preset)} };\n`);
    write(made.repo, "jest.preset.js", "module.exports = {};\n");
    write(made.repo, "knip.json", { workspaces: { ".": ENTRY, "apps/*": ENTRY } });
  };
  const CASES: [string, (made: Project) => void, string[]][] = [
    ["a jest preset", PRESET("../../jest.preset"), ["apps/one/src/orphan.ts", "src/orphan.ts"]],
    ["a ladle viteConfig", (made) => {
      write(made.repo, "package.json", manifest("m5-3535", { devDependencies: { "@ladle/react": "4.0.0" } }));
      write(made.repo, ".ladle/config.mjs", 'export default { viteConfig: "./settings/vite.app" };\n');
      write(made.repo, "settings/vite.app.ts", "export default {};\n");
      write(made.repo, "knip.json", ENTRY);
    }, ["src/orphan.ts"]],
    ["a cypress reporter file", (made) => {
      write(made.repo, "package.json", manifest("m5-3535", { devDependencies: { cypress: "13.0.0", "cypress-multi-reporters": "1.0.0" } }));
      write(made.repo, "cypress.config.ts", 'export default { reporter: "cypress-multi-reporters", reporterOptions: { configFile: "settings/reporters.all" } };\n');
      write(made.repo, "settings/reporters.all.js", 'module.exports = { reporterEnabled: "spec" };\n');
      write(made.repo, "knip.json", ENTRY);
    }, ["src/orphan.ts"]],
  ];
  async function expectFull(build: (made: Project) => void, expected: string[], options: Parameters<typeof scan>[1]): Promise<void> {
    const made = project("");
    build(made);
    const { evidence, unused, findings } = await scan(made, options);
    expect(evidence("M5-98")).toBe("");
    expect(unused).toEqual(expected);
    expect(findings.filter((finding) => finding.title.startsWith("Unused file")).every((finding) => finding.confidence === "Confirmed")).toBe(true);
  }

  it.each(CASES)("%s written without its extension keeps the full result", async (_name, build, expected) => {
    await expectFull(build, expected, {});
  });

  it.runIf(detectKnipSandbox().kind === "seatbelt").each(CASES)("%s written without its extension keeps the full result in a sandboxed run", async (_name, build, expected) => {
    await expectFull(build, expected, { env: process.env, flags: [] });
  });

  it("a path that names no file is a load failure", async () => {
    const made = project("");
    PRESET("../../absent.preset")(made);
    const { evidence } = await scan(made);
    expect(evidence("M5-98")).toContain("so the dead-code engine could not load it");
    expect(evidence("M5-98")).not.toContain(UNCONFIRMED_CONFIGURATION_REASON);
  });
});

describe("quality-scan CLI: a workspace member audited by itself (GitLab #3535)", () => {
  const member = (made: Project): string => {
    write(made.repo, "node_modules/dep/package.json", { name: "dep", main: "run.js" });
    write(made.repo, "node_modules/dep/run.js", "module.exports = {};\n");
    app(made, "apps/one", { devDependencies: { vite: "5.0.0", dep: "1.0.0" } });
    write(made.repo, "apps/one/knip.json", ENTRY);
    write(made.repo, "apps/one/vite.config.ts", 'import "dep";\nexport default {};\n');
    return join(made.repo, "apps/one");
  };

  it("keeps the full result when the checkout that holds its packages is named", async () => {
    const made = project();
    const { evidence, unused, findings } = await scan(made, { target: member(made), flags: [...TRUSTED, "--checkout-root", made.repo] });
    expect(evidence("M5-98")).toBe("");
    expect(unused).toEqual(["src/orphan.ts"]);
    expect(findings.find((finding) => finding.location === "src/orphan.ts")?.confidence).toBe("Confirmed");
  });

  it("gets the reduced result, and says why, when no checkout is named", async () => {
    const made = project();
    const { evidence } = await scan(made, { target: member(made) });
    expect(evidence("M5-98")).toContain(UNCONFIRMED_CONFIGURATION_REASON);
  });
});

describe("quality-scan CLI: an operator log line stays one line (GitLab #3535)", () => {
  // knip stops on the second name: it does not parse as one of knip's own ignore patterns.
  it.each([
    ["reduced", "apps/one\nzqsecond", "⚠ not every configuration file of "],
    ["failed", "apps/one\nzqsecond [b", "⚠ knip failed on "],
  ])("when the scope is %s", async (_outcome, dir, start) => {
    const made = project();
    app(made, dir);
    pnpm(made, "apps/*");
    link(made, made.beside, ".pnpm-store/linked");
    const { stderr } = await scan(made);
    const lines = stderr.split("\n");
    expect(lines.some((line) => line.startsWith("zqsecond"))).toBe(false);
    expect(lines.some((line) => line.startsWith(start) && line.includes("apps/one\\nzqsecond"))).toBe(true);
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

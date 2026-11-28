// GitLab #2324: a client's knip configuration may not take Harvey's M5 dead-code pass outside the target. MEASURED on main
// (knip 5.88.1): a `project` glob of "../knip-sibling/**/*.ts" made quality-scan report
// "M5-01 | Unused file: ../knip-sibling/operator-secret.ts", and a plugin `config` glob naming a file outside the target
// made knip load and run it. These tests hold the check to knip's own schema and to what real knip reads.

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  KNIP_HARVEY_VALUES,
  KNIP_ROOT_SETTINGS,
  KNIP_WORKSPACE_SETTINGS,
  KnipConfigRefusal,
  knipSettingsNotApplied,
  refuseKnipReportOutside,
  refuseUnusableKnipSettings,
} from "./knip-settings.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const KNIP_DIR = realpathSync(join(REPO_ROOT, "node_modules", "knip"));
const knipRequire = createRequire(join(KNIP_DIR, "package.json"));
const MARKER = "fakeOperatorValueK9";

const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

type Shape = { _zod: { def: { shape?: Record<string, unknown>; options?: Array<{ _zod: { def: { shape?: Record<string, unknown> } } }> } } };
const shapeKeys = (schema: unknown): string[] => Object.keys((schema as Shape)._zod.def.shape ?? {});

describe("knip settings table (#2324)", () => {
  // Read from knip's own schema at run time, so a knip upgrade that reads a new setting fails here first.
  it("classifies every setting knip 5.88.1 declares, at the root and in a workspace", () => {
    const schema = knipRequire("./dist/schema/configuration.js") as Record<string, unknown>;
    const plugins = knipRequire("./dist/schema/plugins.js") as Record<string, unknown>;
    const { pluginNames } = knipRequire("./dist/types/PluginNames.js") as { pluginNames: string[] };
    expect(JSON.parse(readFileSync(join(KNIP_DIR, "package.json"), "utf8")).version).toBe("5.88.1");
    expect(shapeKeys(schema.knipConfigurationSchema).filter((key) => !pluginNames.includes(key)).sort()).toEqual(Object.keys(KNIP_ROOT_SETTINGS).sort());
    expect(shapeKeys(schema.workspaceConfigurationSchema).filter((key) => !pluginNames.includes(key)).sort()).toEqual(Object.keys(KNIP_WORKSPACE_SETTINGS).sort());
    // Every plugin is checked as a boolean, a config glob or an object of config, entry and project globs.
    expect(shapeKeys(plugins.pluginsSchema).sort()).toEqual([...pluginNames].sort());
    const objectForm = (plugins.pluginSchema as Shape)._zod.def.options!.map((option) => Object.keys(option._zod.def.shape ?? {})).filter((keys) => keys.length > 0);
    expect(objectForm).toEqual([["config", "entry", "project"]]);
    for (const key of Object.keys(KNIP_HARVEY_VALUES)) expect(KNIP_ROOT_SETTINGS[key]).toBe("harvey-value");
  });

  it("names a treatConfigHintsAsErrors the client set, and not one equal to Harvey's own value", () => {
    expect(knipSettingsNotApplied({ treatConfigHintsAsErrors: true, project: ["src/**"] })).toEqual(["treatConfigHintsAsErrors"]);
    expect(knipSettingsNotApplied({ treatConfigHintsAsErrors: false })).toEqual([]);
    expect(knipSettingsNotApplied({ project: ["src/**"] })).toEqual([]);
  });
});

function layout(): { root: string; target: string; sibling: string } {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-knip-2324-")));
  dirs.push(root);
  const target = join(root, "target");
  const sibling = join(root, "knip-sibling");
  mkdirSync(join(target, "src"), { recursive: true });
  mkdirSync(sibling, { recursive: true });
  writeFileSync(join(sibling, "operator-secret.ts"), `export const ${MARKER} = "made-up";\n`);
  writeFileSync(join(sibling, "vite.config.ts"), `require("node:fs").writeFileSync(${JSON.stringify(join(root, "sibling-config-ran"))}, "marker"); export default {};\n`);
  writeFileSync(join(target, "src", "index.ts"), 'import { used } from "./used";\nconsole.log(used);\n');
  writeFileSync(join(target, "src", "used.ts"), "export const used = 1;\n");
  writeFileSync(join(target, "src", "alias.ts"), `import { ${MARKER} } from "@s/operator-secret";\nconsole.log(${MARKER});\n`);
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "knip-2324", private: true, devDependencies: { vite: "5.0.0" } }));
  return { root, target, sibling };
}

const quoted = (value: string): string => {
  const text = JSON.stringify(value);
  return text.length <= 60 ? text : `${text.slice(0, 56)}..."`;
};
const sentence = (label: string, value: string, why: string): string =>
  `the knip setting ${label} ${quoted(value)} ${why}, so the dead-code pass was not run; write it inside the project, or remove it, in the project's knip configuration`;
const PARENT = 'holds "..", which this scan does not apply';
const OUTSIDE = "reaches outside the scanned folder once the dead-code engine expands it";
const ABSOLUTE = "is an absolute path outside the project, which this scan does not apply";

function refusal(config: Record<string, unknown>, root: string): string | undefined {
  try {
    refuseUnusableKnipSettings(config, root);
    return undefined;
  } catch (err) {
    expect(err).toBeInstanceOf(KnipConfigRefusal);
    return (err as Error).message;
  }
}

describe("refuseUnusableKnipSettings (#2324)", () => {
  // [label, config builder, the setting's label, the refused value, why]. Every row names a location outside the target.
  const escaping: Array<[string, (paths: { sibling: string }) => Record<string, unknown>, string, (paths: { sibling: string }) => string, string]> = [
    ["a project glob with a parent step", () => ({ project: ["src/**/*.ts", "../knip-sibling/**/*.ts"] }), "project", () => "../knip-sibling/**/*.ts", PARENT],
    ["an entry naming a file outside", () => ({ entry: "../knip-sibling/operator-secret.ts" }), "entry", () => "../knip-sibling/operator-secret.ts", PARENT],
    ["a parent step knip's own join leaves in place", () => ({ project: ["src/../../knip-sibling/**/*.ts"] }), "project", () => "src/../../knip-sibling/**/*.ts", PARENT],
    ["an absolute project glob", ({ sibling }) => ({ project: [`${sibling}/**/*.ts`] }), "project", ({ sibling }) => `${sibling}/**/*.ts`, ABSOLUTE],
    // fast-glob 3.3.3's micromatch.braces strips quote marks once a brace pair is present: this reads "../knip-sibling".
    ["quotes inside a brace list", () => ({ project: ["{src,.'.'/knip-sibling}/**/*.ts"] }), "project", () => "{src,.'.'/knip-sibling}/**/*.ts", OUTSIDE],
    ["double quotes before an empty brace list", () => ({ project: ['"."./knip-sibling/**/*{,}'] }), "project", () => '"."./knip-sibling/**/*{,}', OUTSIDE],
    // A brace list can build a leading "/": fast-glob reads "/<sibling>/**" as an absolute path.
    ["a brace list that builds an absolute path", ({ sibling }) => ({ project: [`{/,}${sibling.slice(1)}/**/*.ts`] }), "project", ({ sibling }) => `{/,}${sibling.slice(1)}/**/*.ts`, OUTSIDE],
    ["a backslash", () => ({ project: ["..\\knip-sibling\\**"] }), "project", () => "..\\knip-sibling\\**", "holds a backslash, which this scan does not apply"],
    ["a production-mode entry outside", () => ({ entry: ["../knip-sibling/operator-secret.ts!"] }), "entry", () => "../knip-sibling/operator-secret.ts!", PARENT],
    ["a plugin config file outside", () => ({ vite: { config: ["../knip-sibling/vite.config.ts"] } }), "vite.config", () => "../knip-sibling/vite.config.ts", PARENT],
    ["a plugin config given as a string", () => ({ vite: "../knip-sibling/vite.config.ts" }), "vite.config", () => "../knip-sibling/vite.config.ts", PARENT],
    ["a plugin entry outside", () => ({ vitest: { entry: ["../knip-sibling/operator-secret.ts"] } }), "vitest.entry", () => "../knip-sibling/operator-secret.ts", PARENT],
    // No ".." in the text: the brace list builds it.
    ["a plugin project outside", () => ({ vitest: { project: ["{.,x}./knip-sibling/**"] } }), "vitest.project", () => "{.,x}./knip-sibling/**", OUTSIDE],
    ["a paths prefix outside", () => ({ paths: { "@s/*": ["../knip-sibling/*"] } }), "paths", () => "../knip-sibling/*", OUTSIDE],
    ["an absolute paths prefix", ({ sibling }) => ({ paths: { "@s/*": [`${sibling}/*`] } }), "paths", ({ sibling }) => `${sibling}/*`, ABSOLUTE],
    ["a workspaces key outside", () => ({ workspaces: { "../knip-sibling": {} } }), "workspaces", () => "../knip-sibling", OUTSIDE],
    ["a workspaces glob key outside", () => ({ workspaces: { "../knip-*": {} } }), "workspaces", () => "../knip-*", PARENT],
    ["a workspaces glob key with quotes", () => ({ workspaces: { "{packages,.'.'}/*": {} } }), "workspaces", () => "{packages,.'.'}/*", OUTSIDE],
    ["an entry under the root workspace key", () => ({ workspaces: { ".": { entry: ["../knip-sibling/operator-secret.ts"] } } }), 'workspaces["."].entry', () => "../knip-sibling/operator-secret.ts", PARENT],
    ["an entry stepping above a literal workspace", () => ({ workspaces: { "packages/a": { entry: ["../../../knip-sibling/x.ts"] } } }), 'workspaces["packages/a"].entry', () => "../../../knip-sibling/x.ts", PARENT],
    ["any parent step under a glob workspace key", () => ({ workspaces: { "packages/*": { project: ["../shared/**"] } } }), 'workspaces["packages/*"].project', () => "../shared/**", PARENT],
    ["a plugin config under a workspace", () => ({ workspaces: { "packages/a": { vite: { config: "../../../knip-sibling/vite.config.ts" } } } }), 'workspaces["packages/a"].vite.config', () => "../../../knip-sibling/vite.config.ts", PARENT],
    ["a paths prefix above a literal workspace", () => ({ workspaces: { "packages/a": { paths: { "@s/*": ["../../../knip-sibling/*"] } } } }), 'workspaces["packages/a"].paths', () => "../../../knip-sibling/*", OUTSIDE],
    // braces skips U+00A0 while parsing, so this is the range {1..9} to it.
    ["a brace range hidden by a no-break space", () => ({ project: ["src/{1.\u00a0.9}.ts"] }), "project", () => "src/{1.\u00a0.9}.ts", PARENT],
  ];

  it.each(escaping)("refuses %s with its sentence", (_label, config, label, value, why) => {
    const { target, sibling } = layout();
    expect(refusal(config({ sibling }), target)).toBe(sentence(label, value({ sibling }), why));
  });

  it("bounds a glob by length and spellings before knip's fast-glob expands it", () => {
    const { target } = layout();
    const fastGlob = knipRequire("fast-glob") as { generateTasks: (...args: unknown[]) => unknown };
    const spy = vi.spyOn(fastGlob, "generateTasks");
    const long = `src/${"a".repeat(600)}/**`;
    expect(refusal({ project: [long] }, target)).toBe(sentence("project", long, "is 607 characters long, over the 512-character limit this scan applies"));
    const wide = "src/{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}/*.ts";
    expect(refusal({ project: [wide] }, target)).toBe(`the knip setting project ${quoted(wide)} can expand to more than 256 spellings, the most this scan checks, so the dead-code pass was not run; use fewer or shorter brace lists in the project's knip configuration`);
    // The bracket shape that undercounted a product bound in GitLab !363 keeps the comma bound here too.
    expect(refusal({ project: ["{[}],a,b,c,d,e,f,g}".repeat(3)] }, target)).toContain("can expand to more than 256 spellings");
    expect(spy).not.toHaveBeenCalled();
    // A twenty-extension list is twenty spellings and is checked by knip's own fast-glob.
    expect(refusal({ project: ["**/*.{a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t}"] }, target)).toBeUndefined();
    expect(spy).toHaveBeenCalledTimes(1);
  });

  // Real configurations, transcribed from public repositories on 2026-11-28 (knip's own knip.json, Nuxt's, TanStack
  // Table's, and the shapes of Astro's knip.js), plus spellings that knip resolves inside the project.
  const contained: Array<[string, Record<string, unknown>]> = [
    ["knip's own monorepo configuration", {
      $schema: "https://unpkg.com/knip@6/schema.json",
      workspaces: {
        ".": { project: ["!templates"] },
        "packages/knip": { entry: ["test/**/*.ts"], project: ["src/**/*.ts!", "!src/util/empty.ts", "!**/_template"], ignoreDependencies: ["prettier"] },
        "packages/docs": { entry: ["{plugins,scripts}/*.ts"] },
        "packages/mcp-server": { project: ["**!", "!scripts/**!", "!test/fixtures"] },
        "packages/vscode-knip": { entry: ["src/index.js!", "scripts/*.js", "test/*.mjs"], project: ["**!", "!test/fixtures"], ignoreBinaries: ["vsce", "ovsx"] },
      },
    }],
    ["Nuxt's configuration, with paths under a glob workspace key", {
      rules: { duplicates: "off" }, ignoreExportsUsedInFile: true, tags: ["-knipignore"],
      ignore: ["**/.nuxt-*/**", "packages/*/dist/**"],
      ignoreIssues: { "**/.nuxt/**": ["unlisted", "unresolved"], "packages/{nuxt,rspack,vite,webpack}/package.json": ["subpaths"] },
      workspaces: {
        ".": { entry: ["scripts/*", "bench/**/*.{ts,mjs}", "test/*.ts", "test/runtime/app/**/*.ts"] },
        "test/fixtures/*": { entry: ["**/*.{js,ts,tsx,mjs,mts,vue}!"], paths: { "~~/*": ["./*"], "~/*": ["./*"], "#shared/*": ["./shared/*"] } },
      },
    }],
    ["TanStack Table's configuration", {
      ignoreWorkspaces: ["examples/**"], ignore: ["**/*benchmark*", "**/benchmarks/**", "tests/e2e/**"],
      workspaces: { "packages/table-core": { ignore: ["**/tests/**"] }, "packages/ember-table": { entry: ["src/index.ts!", "babel.publish.config.cjs", "testem.cjs"] } },
    }],
    ["Astro's configuration shapes", {
      tags: ["-lintignore"],
      ignoreWorkspaces: ["examples/**", "**/{test,e2e}/**/{fixtures,_temp-fixtures}/**", "packages/language-tools/**/*"],
      workspaces: { ".": { ignoreDependencies: ["@astrojs/check"] }, "packages/*": { entry: ["src/**/*.{js,ts,cts}!", "*.d.ts!", "test/**/*.test.{js,ts}"], project: ["**/*!", "!test/**!"] } },
    }],
    ["a parent step knip's own join resolves inside the project", { project: ["src/../lib/**/*.ts"] }],
    ["an entry beside a literal workspace", { workspaces: { "packages/a": { entry: ["../shared/index.ts"] } } }],
    ["plugin switches and a plugin config inside", { next: true, eslint: false, vite: { config: ["vite.config.{ts,mjs}"], entry: ["src/main.ts"] } }],
    ["negated entries, which only remove files", { project: ["src/**", "!../knip-sibling/**"] }],
  ];

  it.each(contained)("accepts %s", (_label, config) => {
    const { target } = layout();
    expect(refusal(config, target)).toBeUndefined();
  });

  it("accepts an absolute glob inside the project, as an executable configuration writes one", () => {
    const { target } = layout();
    expect(refusal({ project: [`${target}/src/**/*.ts`], paths: { "@/*": [`${target}/src/*`] } }, target)).toBeUndefined();
  });
});

describe("refuseKnipReportOutside (#2324)", () => {
  it("refuses a report naming a file outside the folder knip ran in, without naming it", () => {
    const { target } = layout();
    for (const report of [
      { files: ["../knip-sibling/operator-secret.ts"], issues: [] },
      { files: [], issues: [{ file: "../knip-sibling/operator-secret.ts" }] },
      { files: ["/elsewhere/operator-secret.ts"], issues: [] },
    ]) {
      expect(() => refuseKnipReportOutside(report, target)).toThrow(new KnipConfigRefusal("the knip dead-code engine reported a file outside the scanned folder, so its result was not used and the dead-code pass is not assessed"));
    }
    // A name that merely starts with two dots is inside.
    expect(() => refuseKnipReportOutside({ files: ["..hidden.ts", "src/used.ts"], issues: [{ file: "package.json" }] }, target)).not.toThrow();
  });
});

// Real knip 5.88.1 behind a wrapper that logs every file-system call inside the sibling folder: each refused setting does
// make real knip read (or, for a plugin config, run) the sibling when it is given the setting, and each accepted shape
// reads nothing there. So the check is held to what knip reads, not only to what reaches a report.
describe("what real knip reads for the settings the check decides (#2324)", () => {
  const WATCH = `const fs = require("node:fs"); const path = require("node:path"); const { syncBuiltinESMExports } = require("node:module");
const watch = process.env.HARVEY_KNIP_WATCH_DIR; const log = process.env.HARVEY_KNIP_WATCH_LOG;
const note = (target) => { if (typeof target !== "string") return; const at = path.resolve(target); if (at === watch || at.startsWith(watch + path.sep)) fs.appendFileSync(log, at + "\\n"); };
for (const name of ["readFileSync", "readdirSync", "lstatSync", "statSync", "opendirSync", "realpathSync", "existsSync", "accessSync", "openSync", "readFile", "readdir", "lstat", "stat", "opendir", "realpath", "access", "open"]) {
  const original = fs[name]; if (typeof original !== "function") continue;
  fs[name] = Object.assign(function (target, ...rest) { note(target); return original.call(this, target, ...rest); }, original);
}
for (const name of ["readFile", "readdir", "lstat", "stat", "opendir", "realpath", "access", "open"]) {
  const original = fs.promises[name]; fs.promises[name] = function (target, ...rest) { note(target); return original.call(this, target, ...rest); };
}
syncBuiltinESMExports();
`;

  function knipReads(config: Record<string, unknown>): { siblingReads: string[]; siblingConfigRan: boolean; report: string; refused?: string } {
    const { root, target, sibling } = layout();
    writeFileSync(join(target, "knip.json"), JSON.stringify(config));
    const refused = refusal(config, target);
    const watch = join(root, "watch.cjs");
    const log = join(root, "reads.log");
    writeFileSync(watch, WATCH);
    const report = execFileSync(process.execPath, ["--require", watch, join(KNIP_DIR, "bin", "knip.js"), "--reporter", "json", "--no-exit-code"], {
      // Under the light suite's one 30 s test budget (vitest.config.ts, #1715), so a stalled knip fails with its own error.
      cwd: target, stdio: ["ignore", "pipe", "pipe"], timeout: 25_000,
      env: { ...process.env, HARVEY_KNIP_WATCH_DIR: sibling, HARVEY_KNIP_WATCH_LOG: log },
    }).toString("utf8");
    const siblingReads = existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : [];
    return { siblingReads, siblingConfigRan: existsSync(join(root, "sibling-config-ran")), report, ...(refused ? { refused } : {}) };
  }

  it.each([
    ["project", { entry: ["src/index.ts"], project: ["src/**/*.ts", "../knip-sibling/**/*.ts"] }],
    ["quoted brace project", { entry: ["src/index.ts"], project: ["{src,.'.'/knip-sibling}/**/*.ts"] }],
    ["entry", { entry: ["src/index.ts", "../knip-sibling/operator-secret.ts"], project: ["src/**/*.ts"] }],
    ["paths", { entry: ["src/index.ts", "src/alias.ts"], project: ["src/**/*.ts"], paths: { "@s/*": ["../knip-sibling/*"] } }],
    ["workspaces key", { workspaces: { ".": { entry: ["src/index.ts"] }, "../knip-sibling": {} } }],
  ])("a %s setting the check refuses makes real knip read the sibling", (_label, config) => {
    const result = knipReads(config);
    expect(result.refused).toBeDefined();
    expect(result.siblingReads.length).toBeGreaterThan(0);
  });

  it("a plugin config the check refuses makes real knip run the sibling's file", () => {
    const result = knipReads({ entry: ["src/index.ts"], project: ["src/**/*.ts"], vite: { config: ["../knip-sibling/vite.config.ts"] } });
    expect(result.refused).toBeDefined();
    expect(result.siblingConfigRan).toBe(true);
  });

  it.each([
    ["plain globs", { entry: ["src/index.ts"], project: ["src/**/*.{ts,tsx}"] }],
    ["a negated entry naming the sibling", { entry: ["src/index.ts"], project: ["src/**/*.ts", "!../knip-sibling/**"], ignore: ["../knip-sibling/**"] }],
    ["a parent step knip resolves inside", { entry: ["src/index.ts"], project: ["src/../src/**/*.ts"], vite: { config: ["vite.config.ts"] } }],
  ])("accepted %s read nothing of the sibling in real knip", (_label, config) => {
    const result = knipReads(config);
    expect(result.refused).toBeUndefined();
    expect(result.siblingReads).toEqual([]);
    expect(result.report).not.toContain(MARKER);
    expect(result.report).toContain("\"files\"");
  });
});

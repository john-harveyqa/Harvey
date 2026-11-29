// GitLab #2324: a client's knip configuration may not take Harvey's M5 dead-code pass outside the target. MEASURED on main
// (knip 5.88.1): a `project` glob of "../knip-sibling/**/*.ts" made quality-scan report
// "M5-01 | Unused file: ../knip-sibling/operator-secret.ts", and a plugin `config` glob naming a file outside the target
// made knip load and run it. These tests hold the check to knip's own schema and to what real knip reads.

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  childNotApplied,
  childRefusalSentence,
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

/**
 * A target with a sibling folder next to it holding made-up content, a package.json and a vite.config.ts that writes a
 * marker file when it runs. `linked` adds target/linked, a link to the sibling (367-S1-4), only where a test needs it:
 * knip follows it when nothing excludes it.
 */
function layout(options: { linked?: boolean } = {}): { root: string; target: string; sibling: string } {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-knip-2324-")));
  dirs.push(root);
  const target = join(root, "target");
  const sibling = join(root, "knip-sibling");
  for (const dir of ["src", "src/(group)", "src/v1", "apps/web/src", "packages/ui/src", "scripts"]) mkdirSync(join(target, dir), { recursive: true });
  mkdirSync(sibling, { recursive: true });
  writeFileSync(join(sibling, "operator-secret.ts"), `export const ${MARKER} = "made-up";\n`);
  writeFileSync(join(sibling, "package.json"), JSON.stringify({ name: "knip-sibling", private: true, devDependencies: { vite: "5.0.0" } }));
  writeFileSync(join(sibling, "vite.config.ts"), `require("node:fs").writeFileSync(${JSON.stringify(join(root, "sibling-config-ran"))}, "marker"); export default {};\n`);
  writeFileSync(join(target, "src", "index.ts"), 'import { used } from "./used";\nconsole.log(used);\n');
  writeFileSync(join(target, "src", "used.ts"), "export const used = 1;\n");
  writeFileSync(join(target, "src", "alias.ts"), `import { ${MARKER} } from "@s/operator-secret";\nconsole.log(${MARKER});\n`);
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "knip-2324", private: true, devDependencies: { vite: "5.0.0" } }));
  if (options.linked) symlinkSync(sibling, join(target, "linked"), "dir");
  return { root, target, sibling };
}

const ADVICE = "so the dead-code pass was not run; write it inside the project, or remove it, in the project's knip configuration";
const quoted = (value: string): string => {
  const text = JSON.stringify(value);
  return text.length <= 60 ? text : `${text.slice(0, 56)}..."`;
};
/** A refusal that quotes the client's value: relative text with no ".." step and no brace. */
const quotedSentence = (label: string, value: string, why: string): string => `the knip setting ${label} ${quoted(value)} ${why}, ${ADVICE}`;
/** A refusal that names the setting and the entry's position, never the value (367-S1-2). */
const placeSentence = (label: string, why: string, position?: number): string =>
  `the knip setting ${label}${position === undefined ? "" : ` (entry ${position})`} ${why}, ${ADVICE}`;
const OUTSIDE = "reaches outside the project once the dead-code engine expands it";
const LEADS = "leads outside the project";
const BRACE_PARENT = 'holds ".." inside a brace expression, which this scan does not apply';

function refusal(config: Record<string, unknown>, runDir: string, boundary: string = runDir): string | undefined {
  try {
    refuseUnusableKnipSettings(config, runDir, boundary);
    return undefined;
  } catch (err) {
    expect(err).toBeInstanceOf(KnipConfigRefusal);
    return (err as Error).message;
  }
}

/** No folder of the operator's: the fixture root's unique name, the temp folder or the home folder (367-S1-2). */
function namesNoOperatorFolder(text: string, root: string): void {
  for (const folder of [basename(root), realpathSync(tmpdir()), tmpdir(), homedir()]) expect(text).not.toContain(folder);
}

describe("refuseUnusableKnipSettings (#2324)", () => {
  type Paths = { root: string; target: string; sibling: string };
  // [label, layout options, config, expected sentence]. Every row names a location outside the target.
  const escaping: Array<[string, { linked?: boolean }, (paths: Paths) => Record<string, unknown>, string]> = [
    ["a project glob with a parent step", {}, () => ({ project: ["src/**/*.ts", "../knip-sibling/**/*.ts"] }), placeSentence("project", OUTSIDE, 2)],
    ["an entry naming a file outside", {}, () => ({ entry: "../knip-sibling/operator-secret.ts" }), placeSentence("entry", OUTSIDE)],
    ["a parent step knip's own join leaves in place", {}, () => ({ project: ["src/../../knip-sibling/**/*.ts"] }), placeSentence("project", OUTSIDE, 1)],
    ["an absolute project glob", {}, ({ sibling }) => ({ project: [`${sibling}/**/*.ts`] }), placeSentence("project", OUTSIDE, 1)],
    // fast-glob 3.3.3's micromatch.braces strips quote marks once a brace pair is present: this reads "../knip-sibling".
    ["quotes inside a brace list", {}, () => ({ project: ["{src,.'.'/knip-sibling}/**/*.ts"] }), placeSentence("project", OUTSIDE, 1)],
    ["double quotes before an empty brace list", {}, () => ({ project: ['"."./knip-sibling/**/*{,}'] }), placeSentence("project", OUTSIDE, 1)],
    // A brace list can build a leading "/": fast-glob reads "/<sibling>/**" as an absolute path.
    ["a brace list that builds an absolute path", {}, ({ sibling }) => ({ project: [`{/,}${sibling.slice(1)}/**/*.ts`] }), placeSentence("project", OUTSIDE, 1)],
    ["a production-mode entry outside", {}, () => ({ entry: ["../knip-sibling/operator-secret.ts!"] }), placeSentence("entry", OUTSIDE, 1)],
    ["a plugin config file outside", {}, () => ({ vite: { config: ["../knip-sibling/vite.config.ts"] } }), placeSentence("vite.config", OUTSIDE, 1)],
    ["a plugin config given as a string", {}, () => ({ vite: "../knip-sibling/vite.config.ts" }), placeSentence("vite.config", OUTSIDE)],
    ["a plugin entry outside", {}, () => ({ vitest: { entry: ["../knip-sibling/operator-secret.ts"] } }), placeSentence("vitest.entry", OUTSIDE, 1)],
    // No ".." in the text: the brace list builds it.
    ["a plugin project outside", {}, () => ({ vitest: { project: ["{.,x}./knip-sibling/**"] } }), placeSentence("vitest.project", OUTSIDE, 1)],
    ["a paths prefix outside", {}, () => ({ paths: { "@s/*": ["../knip-sibling/*"] } }), placeSentence("paths", LEADS, 1)],
    ["an absolute paths prefix", {}, ({ sibling }) => ({ paths: { "@s/*": [`${sibling}/*`] } }), placeSentence("paths", LEADS, 1)],
    ["a workspaces key outside", {}, () => ({ workspaces: { "../knip-sibling": {} } }), placeSentence("workspaces", OUTSIDE)],
    ["a workspaces glob key outside", {}, () => ({ workspaces: { "../knip-*": {} } }), placeSentence("workspaces", OUTSIDE)],
    ["a workspaces glob key with quotes", {}, () => ({ workspaces: { "{packages,.'.'}/*": {} } }), placeSentence("workspaces", OUTSIDE)],
    // !367 367-S1-1: knip's mapWorkspaces globs every key as join(key, "package.json"), so a literal key is brace-expanded.
    ["a literal workspaces key with quotes in a brace list", {}, () => ({ workspaces: { "{.'.',x}/knip-sibling": {} } }), placeSentence("workspaces", OUTSIDE)],
    ["a literal workspaces key a brace list makes absolute", {}, ({ sibling }) => ({ workspaces: { [`{/,}${sibling.slice(1)}`]: {} } }), placeSentence("workspaces", OUTSIDE)],
    ["an entry under the root workspace key", {}, () => ({ workspaces: { ".": { entry: ["../knip-sibling/operator-secret.ts"] } } }), placeSentence('workspaces["."].entry', OUTSIDE, 1)],
    ["an entry stepping above a literal workspace", {}, () => ({ workspaces: { "packages/a": { entry: ["../../../knip-sibling/x.ts"] } } }), placeSentence('workspaces["packages/a"].entry', OUTSIDE, 1)],
    ["a parent step under a glob workspace key that leaves", {}, () => ({ workspaces: { "packages/*": { project: ["../../../x/**"] } } }), placeSentence('workspaces["packages/*"].project', OUTSIDE, 1)],
    ["a plugin config under a workspace", {}, () => ({ workspaces: { "packages/a": { vite: { config: "../../../knip-sibling/vite.config.ts" } } } }), placeSentence('workspaces["packages/a"].vite.config', OUTSIDE)],
    ["a paths prefix above a literal workspace", {}, () => ({ workspaces: { "packages/a": { paths: { "@s/*": ["../../../knip-sibling/*"] } } } }), placeSentence('workspaces["packages/a"].paths', LEADS, 1)],
    // braces skips U+00A0 while parsing, so this is the range {1..9} to it.
    ["a brace range hidden by a no-break space", {}, () => ({ project: ["src/{1.\u00a0.9}.ts"] }), placeSentence("project", BRACE_PARENT, 1)],
    // 367-S1-4: a link inside the target to the sibling. The static base resolves outside through it.
    ["a workspaces key through a link out", { linked: true }, () => ({ workspaces: { linked: {} } }), quotedSentence("workspaces", "linked", OUTSIDE)],
    ["a plugin config through a link out", { linked: true }, () => ({ vite: { config: ["linked/vite.config.ts"] } }), quotedSentence("vite.config", "linked/vite.config.ts", OUTSIDE)],
    ["a paths prefix through a link out", { linked: true }, () => ({ paths: { "@s/*": ["linked/*"] } }), quotedSentence("paths", "linked/*", LEADS)],
  ];

  it.each(escaping)("refuses %s with its sentence, naming no folder of the operator's", (_label, options, config, expected) => {
    const paths = layout(options);
    const message = refusal(config(paths), paths.target);
    expect(message).toBe(expected);
    namesNoOperatorFolder(message!, paths.root);
  });

  // !367 367-S1-2: an executable configuration computes absolute values on the operator's machine; the sentence names the
  // setting and its position, never the path, whether the value is absolute, climbs with "..", or is built by a brace.
  it.each([
    ["an absolute path outside", ({ root }: Paths) => join(root, "shared", "**", "*.ts")],
    ["a relative path climbing out", ({ root }: Paths) => `../../../../..${root}/shared/**/*.ts`],
    ["a brace list building the absolute path", ({ root }: Paths) => `{/,}${root.slice(1)}/shared/**/*.ts`],
  ])("names %s computed by an executable configuration by its place only", (_label, value) => {
    const paths = layout();
    const message = refusal({ project: ["src/**/*.ts", value(paths)] }, paths.target);
    expect(message).toBe(placeSentence("project", OUTSIDE, 2));
    namesNoOperatorFolder(message!, paths.root);
  });

  it("bounds a glob by length and spellings before knip's fast-glob expands it", () => {
    const { target } = layout();
    const fastGlob = knipRequire("fast-glob") as { generateTasks: (...args: unknown[]) => unknown };
    const spy = vi.spyOn(fastGlob, "generateTasks");
    const long = `src/${"a".repeat(600)}/**`;
    expect(refusal({ project: [long] }, target)).toBe(quotedSentence("project", long, "is 607 characters long, over the 512-character limit this scan applies"));
    const wide = "src/{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}/*.ts";
    expect(refusal({ project: [wide] }, target)).toBe("the knip setting project (entry 1) can expand to more than 256 spellings, the most this scan checks, so the dead-code pass was not run; use fewer or shorter brace lists in the project's knip configuration");
    // The bracket shape that undercounted a product bound in GitLab !363 keeps the comma bound here too.
    expect(refusal({ project: ["{[}],a,b,c,d,e,f,g}".repeat(3)] }, target)).toContain("can expand to more than 256 spellings");
    expect(refusal({ workspaces: { ["{[}],a,b,c,d,e,f,g}".repeat(3)]: {} } }, target)).toContain("can expand to more than 256 spellings");
    expect(spy).not.toHaveBeenCalled();
    // A twenty-extension list is twenty spellings and is checked by knip's own fast-glob.
    expect(refusal({ project: ["**/*.{a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t}"] }, target)).toBeUndefined();
    expect(spy).toHaveBeenCalledTimes(1);
  });

  // Real configurations, transcribed from public repositories on 2026-11-28 (knip's own knip.json, Nuxt's, TanStack
  // Table's, rallly's apps/web/knip.json from the pinned corpus, and the shapes of Astro's knip.js), plus spellings that
  // knip resolves inside the project.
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
    ["rallly's apps/web configuration", { $schema: "https://unpkg.com/knip@5/schema.json", tags: ["-lintignore"], entry: ["i18next-scanner.config.js"] }],
    ["Astro's configuration shapes", {
      tags: ["-lintignore"],
      ignoreWorkspaces: ["examples/**", "**/{test,e2e}/**/{fixtures,_temp-fixtures}/**", "packages/language-tools/**/*"],
      workspaces: { ".": { ignoreDependencies: ["@astrojs/check"] }, "packages/*": { entry: ["src/**/*.{js,ts,cts}!", "*.d.ts!", "test/**/*.test.{js,ts}"], project: ["**/*!", "!test/**!"] } },
    }],
    ["a parent step knip's own join resolves inside the project", { project: ["src/../lib/**/*.ts"] }],
    ["an entry beside a literal workspace", { workspaces: { "packages/a": { entry: ["../shared/index.ts"] } } }],
    // !367 367-R1-2: a "*" segment matches at least one folder, so "../../" from "apps/*" stays inside.
    ["a root graph whose glob-keyed workspace entry climbs back inside", { workspaces: { ".": { entry: ["scripts/*.ts"] }, "apps/*": { entry: ["src/main.ts", "../../scripts/seed.ts"], project: ["src/**/*.ts"] } } }],
    ["a parent step under a glob workspace key that stays inside", { workspaces: { "packages/*": { project: ["../shared/**"] } } }],
    ["plugin switches and a plugin config inside", { next: true, eslint: false, vite: { config: ["vite.config.{ts,mjs}"], entry: ["src/main.ts"] } }],
    ["negated entries, which only remove files", { project: ["src/**", "!../knip-sibling/**"] }],
    // A backslash is not a separator here: this names one oddly spelled folder inside the target.
    ["backslashes, which are not separators on the scanning machine", { project: ["..\\knip-sibling\\**"] }],
  ];

  it.each(contained)("accepts %s", (_label, config) => {
    const { target } = layout();
    expect(refusal(config, target)).toBeUndefined();
  });

  it("accepts an absolute glob inside the project, as an executable configuration writes one", () => {
    const { target } = layout();
    expect(refusal({ project: [`${target}/src/**/*.ts`], paths: { "@/*": [`${target}/src/*`] } }, target)).toBeUndefined();
  });

  // !367 367-S2-1: a configuration above the audit target (quote: false) has its sentence name settings only, never a
  // value or a workspace key, even ones the in-target rule would quote.
  it.each([
    ["a quotable value", { project: ["linked/other-client-zeta/**/*.ts"] },
      placeSentence("project", OUTSIDE, 1), quotedSentence("project", "linked/other-client-zeta/**/*.ts", OUTSIDE)],
    ["a workspace key and its entry", { workspaces: { "other-client-zeta": { entry: ["../../x.ts"] } } },
      placeSentence("workspaces[a key].entry", OUTSIDE, 1), placeSentence('workspaces["other-client-zeta"].entry', OUTSIDE, 1)],
    ["a workspaces key", { workspaces: { "../other-client-zeta": {} } }, placeSentence("workspaces", OUTSIDE), placeSentence("workspaces", OUTSIDE)],
  ])("names %s of a configuration above the target by its place only", (_label, config, above, inside) => {
    const { root, target } = layout({ linked: true });
    const messageFor = (quote: boolean): string | undefined => {
      try {
        refuseUnusableKnipSettings(config, target, target, { quote });
        return undefined;
      } catch (err) {
        return (err as Error).message;
      }
    };
    expect(messageFor(false)).toBe(above);
    expect(messageFor(false)).not.toContain("other-client");
    namesNoOperatorFolder(messageFor(false)!, root);
    // The same configuration inside the target keeps the round-1 sentence.
    expect(messageFor(true)).toBe(inside);
  });

  // !367 367-R1-1: knip runs once per package-manager member when the root has no knip configuration. A member's setting
  // may reach a sibling member inside the target, which is the boundary, and nothing beyond it.
  it("bounds a member's knip run by the audit target, not by the member folder", () => {
    const { target, root } = layout();
    const web = join(target, "apps", "web");
    expect(refusal({ paths: { "@ui/*": ["../../packages/ui/src/*"] }, entry: ["../../packages/ui/src/index.ts"] }, web, target)).toBeUndefined();
    const message = refusal({ paths: { "@x/*": ["../../../knip-sibling/*"] } }, web, target);
    expect(message).toBe(placeSentence("paths", LEADS, 1));
    namesNoOperatorFolder(message!, root);
    // The member folder alone as the boundary refuses the sibling member: the defect this pins.
    expect(refusal({ paths: { "@ui/*": ["../../packages/ui/src/*"] } }, web, web)).toBe(placeSentence("paths", LEADS, 1));
  });
});

describe("refuseKnipReportOutside (#2324)", () => {
  const BACKSTOP = "the knip dead-code engine reported a file outside the project, so its result was not used and the dead-code pass is not assessed";

  it("refuses a report naming a file outside the boundary, as written or through a link, without naming it", () => {
    const { target, sibling } = layout({ linked: true });
    for (const report of [
      { files: ["../knip-sibling/operator-secret.ts"], issues: [] },
      { files: [], issues: [{ file: "../knip-sibling/operator-secret.ts" }] },
      { files: [`${sibling}/operator-secret.ts`], issues: [] },
      { files: ["linked/operator-secret.ts"], issues: [] },
    ]) {
      expect(() => refuseKnipReportOutside(report, target)).toThrow(new KnipConfigRefusal(BACKSTOP));
    }
    // A name that merely starts with two dots is inside.
    expect(() => refuseKnipReportOutside({ files: ["..hidden.ts", "src/used.ts"], issues: [{ file: "package.json" }] }, target)).not.toThrow();
  });

  it("accepts a member run's report naming a sibling member inside the audit target (367-R1-1)", () => {
    const { target } = layout();
    const web = join(target, "apps", "web");
    expect(() => refuseKnipReportOutside({ files: ["../../packages/ui/src/dead.ts"], issues: [] }, web, target)).not.toThrow();
    expect(() => refuseKnipReportOutside({ files: ["../../../knip-sibling/operator-secret.ts"], issues: [] }, web, target)).toThrow(new KnipConfigRefusal(BACKSTOP));
  });
});

// Real knip 5.88.1 behind a wrapper that logs every file-system call inside the sibling folder: each refused setting does
// make real knip read (or, for a plugin config, run) the sibling when it is given the setting, and each accepted shape
// reads nothing there. So the check is held to what knip reads, not only to what reaches a report.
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

function knipReads(config: Record<string, unknown>, options: { linked?: boolean } = {}): { siblingReads: string[]; siblingConfigRan: boolean; report: string; refused?: string } {
  const { root, target, sibling } = layout(options);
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

describe("what real knip reads for the settings the check decides (#2324)", () => {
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

  it.each([
    ["a plugin config", { entry: ["src/index.ts"], project: ["src/**/*.ts"], vite: { config: ["../knip-sibling/vite.config.ts"] } }, {}],
    // !367 367-S1-1: the literal key the round-1 check accepted.
    ["a literal workspaces key with quotes in a brace list", { workspaces: { ".": { entry: ["src/index.ts"] }, "{.'.',x}/knip-sibling": {} } }, {}],
    // 367-S1-4: a link inside the target, named by a setting.
    ["a workspaces key through a link out", { workspaces: { ".": { entry: ["src/index.ts"], project: ["src/**/*.ts"] }, linked: {} } }, { linked: true }],
    ["a plugin config through a link out", { entry: ["src/index.ts"], project: ["src/**/*.ts"], vite: { config: ["linked/vite.config.ts"] } }, { linked: true }],
  ])("%s the check refuses makes real knip run the sibling's file", (_label, config, options) => {
    const result = knipReads(config, options);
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

// !367 367-S1-1: each glob syntax knip's matcher honours, written once to leave the target and once to stay, as a
// `project` glob and as a `workspaces` key, decided by the check and then given to real knip as written. MEASURED
// 2026-11-28 with Harvey's knip 5.88.1: only quotes inside a brace list and a plain "../" make knip read the sibling (and,
// as a workspaces key, run its vite.config.ts); fast-glob matches an extglob or a character class against folder names,
// which never hold "..", and reads nothing for an escaped, brace-listed or ranged "..". The invariant pinned for every
// row: an accepted setting reads nothing outside. A refused one that knip would not have read is refused more cautiously
// than knip reads (the escaped "..", a ".." in a brace list, and every brace range, which the spelling bound does not count).
describe("every glob syntax knip honours, leaving and staying (#2324, 367-S1-1)", () => {
  type Row = [string, string, "refused" | "accepted", "reads" | "reads nothing"];
  const rows: Row[] = [
    ["a brace list holding a parent step", "{..,x}/knip-sibling", "refused", "reads nothing"],
    ["a brace list inside", "{src,lib}", "accepted", "reads nothing"],
    ["quotes in a brace list that build a parent step", "{.'.',x}/knip-sibling", "refused", "reads"],
    ["quotes in a brace list inside", "{'src',lib}", "accepted", "reads nothing"],
    ["an escaped parent step", "\\.\\./knip-sibling", "refused", "reads nothing"],
    ["escaped parentheses inside", "src/\\(group\\)", "accepted", "reads nothing"],
    ["an extglob spelling of a parent step", "@(..)/knip-sibling", "accepted", "reads nothing"],
    ["an extglob inside", "+(src|lib)", "accepted", "reads nothing"],
    ["a character class spelling of a parent step", "[.][.]/knip-sibling", "accepted", "reads nothing"],
    ["a character class inside", "[s]rc", "accepted", "reads nothing"],
    ["a brace range spelling of a parent step", "{.0..1}/knip-sibling", "refused", "reads nothing"],
    ["a brace range inside", "src/v{1..3}", "refused", "reads nothing"],
    ["a plain parent step", "../knip-sibling", "refused", "reads"],
  ];
  const forms: Array<[string, (pattern: string) => Record<string, unknown>]> = [
    ["project glob", (pattern) => ({ entry: ["src/index.ts"], project: [`${pattern}/**/*.ts`] })],
    ["workspaces key", (pattern) => ({ workspaces: { ".": { entry: ["src/index.ts"], project: ["src/**/*.ts"] }, [pattern]: {} } })],
  ];
  for (const [form, config] of forms) {
    it.each(rows)(`${form}: %s (%s) is %s, and real knip %s of the sibling`, (_label, pattern, decision, reads) => {
      const result = knipReads(config(pattern));
      expect(result.refused === undefined ? "accepted" : "refused").toBe(decision);
      if (decision === "accepted") {
        expect(result.siblingReads).toEqual([]);
        expect(result.siblingConfigRan).toBe(false);
      }
      expect(result.siblingReads.length > 0 ? "reads" : "reads nothing").toBe(reads);
    });
  }
});

// GitLab #2349, 373-S1-2: the verdict of an executable configuration comes back from inside the knip child, whose file the
// client's code can rewrite, so only this module's own refusal sentences (built with quote: false) reach the client.
describe("childRefusalSentence and childNotApplied (373-S1-2)", () => {
  const UNCHECKED = "the project's executable knip configuration resolved to a setting this scan does not apply, so the dead-code pass was not run; check the location-bearing settings it returns";
  function refusalOf(config: Record<string, unknown>): string {
    const target = realpathSync(mkdtempSync(join(tmpdir(), "harvey-knip-child-refusal-")));
    dirs.push(target);
    try {
      refuseUnusableKnipSettings(config, target, target, { quote: false });
    } catch (error) {
      if (error instanceof KnipConfigRefusal) return error.message;
      throw error;
    }
    throw new Error("the configuration was not refused");
  }

  it.each([
    { project: ["src/**/*.ts", "../sibling/**/*.ts"] },
    { vite: { config: ["../sibling/vite.config.ts"] } },
    { paths: { "@s/*": ["../sibling/*"] } },
    { workspaces: { "../sibling": {} } },
    { workspaces: { "apps/*": { entry: ["../../../outside.ts"] } } },
    { entry: ["{a,b/..}/x.ts"] },
    { entry: ["x".repeat(600)] },
  ])("passes a sentence this module builds unchanged (%#)", (config) => {
    const sentence = refusalOf(config);
    expect(childRefusalSentence(sentence)).toBe(sentence);
  });

  it.each([
    ["a sentence carrying another process's command line", "the knip setting project ZQLEAK pid 4242 argv: /Users/op/clients/zq/run.sh reaches outside the project once the dead-code engine expands it, so the dead-code pass was not run; write it inside the project, or remove it, in the project's knip configuration"],
    ["a quoted client value", 'the knip setting project "src/zq-secret" reaches outside the project once the dead-code engine expands it, so the dead-code pass was not run; write it inside the project, or remove it, in the project\'s knip configuration'],
    ["an unknown plugin name", "the knip setting zqleak.config reaches outside the project once the dead-code engine expands it, so the dead-code pass was not run; write it inside the project, or remove it, in the project's knip configuration"],
    ["free text", "ZQLEAK /Users/op"],
    ["a non-string", { refusal: "x" }],
  ])("replaces %s with the fixed sentence", (_label, text) => {
    expect(childRefusalSentence(text)).toBe(UNCHECKED);
  });

  it("keeps only the setting names Harvey writes over", () => {
    expect(childNotApplied(["treatConfigHintsAsErrors", "ZQLEAK /Users/op", 4, "entry"])).toEqual(["treatConfigHintsAsErrors"]);
    expect(childNotApplied("treatConfigHintsAsErrors")).toEqual([]);
  });
});

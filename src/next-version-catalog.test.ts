import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readWorkspaceYaml } from "./client-workspace-yaml.js";
import { loadSources, loadSourcesScreened, NPMRC_PNPMFILE, PNPM_ROOT_MANIFEST_MAX_BYTES, PNPM_WORKSPACE_MAX_BYTES, PNPM_WORKSPACES_MAX_TOTAL_BYTES } from "./detectors/load-sources.js";
import { detectPerfCodeFindings } from "./detectors/perf-code.js";
import type { Finding } from "./findings.js";
import { rerunDetector } from "./fix/detector-rerun.js";
import { AST_ENGINES } from "./fix/rerun-engines.js";
import { productSourceInventoryForTarget } from "./source-inventory.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab#3305: a `next` or `react` version stated as a pnpm catalog reference, a bare major or a range is read, and
// wherever the files do not settle it the barrel-import check stays withheld and disclosed.

vi.mock("./client-workspace-yaml.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./client-workspace-yaml.js")>();
  return { ...real, readWorkspaceYaml: vi.fn(real.readWorkspaceYaml) };
});

const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-next-catalog-"));
  made.push(root);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  }
  return root;
}

const PAGE = 'import { debounce } from "lodash-es";\nexport default function P() { return <div>{typeof debounce}</div>; }\n';
const pkg = (next: unknown, rest: Record<string, unknown> = {}) => JSON.stringify({ dependencies: { next }, ...rest });
const WORKSPACE = "pnpm-workspace.yaml";
const summary = (rows: Finding[]) =>
  rows
    .filter((f) => /barrel/i.test(f.taxonomy))
    .map((f) => (f.id.startsWith("M7C-00") ? `${f.coverageClass} ${f.location}` : f.title.replace(/^.*on Next (\S+).*$/, "finding $1")))
    .sort();
const scan = (root: string) => summary(detectPerfCodeFindings(loadSources(root), "next"));
const app = (next: unknown, workspace?: string, rest?: Record<string, unknown>) =>
  scan(tree({ "package.json": pkg(next, rest), "app/page.tsx": PAGE, ...(workspace === undefined ? {} : { [WORKSPACE]: workspace }) }));
const WITHHELD = ["core-not-run package.json"];

describe("a bare major or a range states which side of 13.5 it is on", () => {
  it.each([
    ["12", "12.0"], ["^12", "12.0"], ["12.x", "12.0"], ["~12", "12.0"], [" 12 ", "12.0"], ["=11.X", "11.0"],
  ])("runs the check on %j", (value, version) => {
    expect(app(value)).toEqual([`finding ${version}`]);
  });

  it.each(["^14 || ^15", ">=14 <16", "14 - 15", "15.X", "v14.1.0", " 14 ", ">= 13.5.0", "^13.5 || 14.0.0-canary.1"])("is silent on %j, at or above 13.5", (value) => {
    expect(app(value)).toEqual([]);
  });

  it.each([">=12", ">12", "<=12", "13", "^13", "13.x", "14 || 12", "12 || 14", "^14.0.0 || ^12.0.0", ">=13 <15", "13 - 15", "15 - x", "<15", ">13", "latest", `${"^14 || ".repeat(40)}^14`])(
    "withholds and discloses %j",
    (value) => {
      expect(app(value)).toEqual(WITHHELD);
    },
  );
});

describe("a catalog reference is read from pnpm-workspace.yaml", () => {
  it.each([
    ["catalog:", 'catalog:\n  next: "12.3.4"\n', ["finding 12.3"]],
    ["catalog:default", 'catalogs:\n  default:\n    next: ^13.4.0\n', ["finding 13.4"]],
    ["catalog:", "catalog:\n  next: ^12\n", ["finding 12.0"]],
    ["catalog:legacy", "catalog:\n  next: 15.0.0\ncatalogs:\n  legacy:\n    next: 12.3.4\n", ["finding 12.3"]],
    ["catalog:", "catalog:\n  next: 14.2.0\n", []],
    ["catalog:", "catalog:\n  next: 12.3.4\noverrides:\n  'next>postcss': 8.0.0\n", ["finding 12.3"]],
  ])("%s resolves", (ref, workspace, expected) => {
    expect(app(ref, workspace)).toEqual(expected);
  });

  it.each([
    ["no workspace file", "catalog:", undefined],
    ["a catalog name the file does not hold", "catalog:legacy", "catalog:\n  next: 12.3.4\n"],
    ["next absent from the catalog", "catalog:", "catalog:\n  react: 18.0.0\n"],
    ["a named catalog only, default asked", "catalog:", "catalogs:\n  legacy:\n    next: 12.3.4\n"],
    ["two default catalogs", "catalog:", "catalog:\n  next: 12.3.4\ncatalogs:\n  default:\n    next: 12.3.4\n"],
    ["a tag in the catalog", "catalog:", "catalog:\n  next: latest\n"],
    ["a number in the catalog", "catalog:", "catalog:\n  next: 12\n"],
    ["a catalog pointing at a catalog", "catalog:", "catalog:\n  next: 'catalog:'\n"],
    ["invalid YAML", "catalog:", "catalog:\n  next: [\n"],
    ["a duplicate key", "catalog:", "catalog:\n  next: 12.3.4\n  next: 14.0.0\n"],
    ["a YAML alias", "catalog:", "x: &v 12.3.4\ncatalog:\n  next: *v\n"],
    ["an override of next", "catalog:", "catalog:\n  next: 12.3.4\noverrides:\n  next@>=12: 15.0.0\n"],
    ["a file over the size bound", "catalog:", `catalog:\n  next: 12.3.4\n#${"x".repeat(PNPM_WORKSPACE_MAX_BYTES)}\n`],
  ])("withholds and discloses on %s", (_name, ref, workspace) => {
    expect(app(ref, workspace)).toEqual(WITHHELD);
  });

  it.each([
    ["a yarn packageManager", { packageManager: "yarn@4.10.0" }],
    ["a bun-style workspaces catalog", { workspaces: { packages: ["apps/*"], catalog: { next: "15.0.0" } } }],
  ])("does not trust a pnpm catalog beside %s", (_name, rest) => {
    expect(app("catalog:", "catalog:\n  next: 12.3.4\n", rest)).toEqual(WITHHELD);
  });

  it("reads each member from its own nearest workspace file, in either order of the manifests", () => {
    const sources = loadSources(
      tree({
        [WORKSPACE]: "catalog:\n  next: 12.3.4\n",
        "apps/a/package.json": pkg("catalog:"),
        "apps/b/package.json": pkg("catalog:"),
        "apps/a/app/page.tsx": PAGE,
        "apps/own/package.json": pkg("catalog:"),
        "apps/own/pnpm-workspace.yaml": "catalog:\n  next: 11.1.0\n",
      }),
    );
    for (const order of [sources, [...sources].reverse()]) expect(summary(detectPerfCodeFindings(order, "next"))).toEqual(["finding 11.1"]);
  });

  it("never falls back past a nearer workspace file it did not read", () => {
    const outside = join(tree({ "elsewhere.yaml": "catalog:\n  next: 14.0.0\n" }), "elsewhere.yaml");
    const root = tree({ [WORKSPACE]: "catalog:\n  next: 12.3.4\n", "linked/package.json": pkg("catalog:"), "folder/package.json": pkg("catalog:"), "folder/pnpm-workspace.yaml/x.txt": "x", "app/page.tsx": PAGE });
    symlinkSync(outside, join(root, "linked", WORKSPACE));
    expect(scan(root)).toEqual(["core-not-run folder/package.json, linked/package.json"]);
  });

  it("counts a workspace file a scan copy does not hold as standing in the way", () => {
    const root = tree({ [WORKSPACE]: "catalog:\n  next: 12.3.4\n", "apps/a/package.json": pkg("catalog:"), "app/page.tsx": PAGE });
    const scope = { root, inventory: productSourceInventoryForTarget(root), unheldPaths: new Set([`apps/a/${WORKSPACE}`]) };
    expect(summary(detectPerfCodeFindings(loadSourcesScreened(root, scope).sources, "next"))).toEqual(["core-not-run apps/a/package.json"]);
    expect(scan(root)).toEqual(["finding 12.3"]);
  });

  it("does not add the workspace file to the loaded population", () => {
    const root = tree({ [WORKSPACE]: "catalog:\n  next: 12.3.4\n", "package.json": pkg("catalog:"), "app/page.tsx": PAGE });
    expect(loadSources(root).map((f) => f.path).sort()).toEqual(["app/page.tsx", "package.json"]);
  });

  it("the registered M7 engine and fix replay see the same catalog version", async () => {
    const root = tree({ [WORKSPACE]: "catalog:\n  next: 12.3.4\n", "package.json": pkg("catalog:"), "app/page.tsx": PAGE });
    const engine = AST_ENGINES.find((e) => e.id === "perf-code")!;
    const finding = engine.run(loadSources(root), root).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;
    expect(finding.title).toContain("on Next 12.3");
    expect((await rerunDetector(finding, root)).fired).toBe(true);
  });
});

describe("what pnpm applies over a catalog leaves it unresolved", () => {
  const CATALOG = (next: string) => `catalog:\n  next: ${next}\n  react: ^17.0.0\n`;

  it.each([
    ["pnpm.overrides", { pnpm: { overrides: { next: "12.3.4" } } }],
    ["a ranged pnpm.overrides key", { pnpm: { overrides: { "next@>=13": "12.3.4" } } }],
    ["a parent selector", { pnpm: { overrides: { "foo>next": "12.3.4" } } }],
    ["resolutions", { resolutions: { next: "12.3.4" } }],
    ["a globbed resolution", { resolutions: { "**/next": "12.3.4" } }],
    ["a scoped resolution", { resolutions: { "foo/next": "12.3.4" } }],
  ])("%s in the root manifest, for a root or a member reference", (_name, rest) => {
    for (const catalog of ["15.0.0", "12.3.4"]) {
      expect(app("catalog:", CATALOG(catalog), rest)).toEqual(WITHHELD);
      const member = tree({ [WORKSPACE]: CATALOG(catalog), "package.json": JSON.stringify(rest), "apps/a/package.json": pkg("catalog:"), "apps/a/app/page.tsx": PAGE });
      expect(scan(member)).toEqual(["core-not-run apps/a/package.json"]);
    }
  });

  it("leaves a catalog alone when the root overrides something else", () => {
    expect(app("catalog:", CATALOG("12.3.4"), { pnpm: { overrides: { "next-auth": "5.0.0", "next>postcss": "8.0.0" } } })).toEqual(["finding 12.3"]);
  });

  it.each([
    ["a .yarnrc.yml", { ".yarnrc.yml": "nodeLinker: node-modules\n" }, ""],
    ["a yarn.lock and no pnpm lockfile", { "yarn.lock": "" }, ""],
    ["a bun.lock and no pnpm lockfile", { "bun.lock": "" }, ""],
    ["a .pnpmfile.cjs", { ".pnpmfile.cjs": "module.exports = {}" }, ""],
    ["a .pnpmfile.mjs", { ".pnpmfile.mjs": "export const hooks = {}" }, ""],
    ["a pnpmfile setting", {}, "pnpmfile: hooks.cjs\n"],
    ["configDependencies", {}, "configDependencies:\n  x: 1.0.0\n"],
  ])("%s beside the workspace file", (_name, files, extra) => {
    expect(scan(tree({ [WORKSPACE]: CATALOG("12.3.4") + extra, "package.json": pkg("catalog:"), "app/page.tsx": PAGE, ...files }))).toEqual(WITHHELD);
  });

  it("keeps reading a catalog where a pnpm lockfile sits beside another one", () => {
    expect(scan(tree({ [WORKSPACE]: CATALOG("12.3.4"), "package.json": pkg("catalog:"), "app/page.tsx": PAGE, "pnpm-lock.yaml": "", "yarn.lock": "" }))).toEqual(["finding 12.3"]);
  });

  it("a root manifest too large or not JSON", () => {
    for (const root of [`{"name":"${"x".repeat(PNPM_ROOT_MANIFEST_MAX_BYTES)}"}`, "{"]) {
      expect(scan(tree({ [WORKSPACE]: CATALOG("12.3.4"), "package.json": root, "apps/a/package.json": pkg("catalog:"), "apps/a/app/page.tsx": PAGE }))).toEqual(["core-not-run apps/a/package.json"]);
    }
  });
});

describe("settings pnpm reads from other root files leave a catalog unresolved", () => {
  const CATALOG = (next: string) => `catalog:\n  next: ${next}\n`;
  const member = (files: Record<string, string>, next: string) =>
    scan(tree({ [WORKSPACE]: CATALOG(next), "apps/a/package.json": pkg("catalog:"), "apps/a/app/page.tsx": PAGE, ...files }));

  it.each([
    ["pnpm.configDependencies in the root manifest", { "package.json": JSON.stringify({ pnpm: { configDependencies: { "pnpm-plugin-x": "1.0.0" } } }) }],
    ["a package.yaml root manifest", { "package.yaml": "pnpm:\n  overrides:\n    next: 12.3.4\n" }],
    ["a package.json5 root manifest", { "package.json5": "{ pnpm: { overrides: { next: '12.3.4' } } }" }],
    ["a pnpmfile named in .npmrc", { ".npmrc": "registry=https://example.invalid/\npnpmfile=hooks.cjs\n" }],
    ["a global pnpmfile named in .npmrc", { ".npmrc": "global-pnpmfile = hooks.cjs\n" }],
  ])("%s", (_name, files) => {
    for (const next of ["15.0.0", "12.3.4"]) expect(member(files, next)).toEqual(["core-not-run apps/a/package.json"]);
  });

  it("reads a catalog beside an .npmrc that names no pnpmfile", () => {
    expect(member({ ".npmrc": "registry=https://example.invalid/\n" }, "12.3.4")).toEqual(["finding 12.3"]);
  });
});

describe("a devDependencies value does not hide the version pnpm installs", () => {
  it.each(["^14 || ^15", ">=14 <16", "15.X", "v15.1.0", "catalog:", "^14", "14.0.0"])("devDependencies %j beside dependencies 12.3.4", (dev) => {
    expect(app("12.3.4", "catalog:\n  next: 15.0.0\n", { devDependencies: { next: dev } })).toEqual(["finding 12.3"]);
  });
});

describe("the cost of workspace files is bounded per load", () => {
  const BIG = (i: number) => `catalog:\n  next: 12.3.4\n  react: 18.0.0\n#${String(i).padEnd(60_000, "x")}\n`;
  const member = JSON.stringify({ dependencies: { next: "catalog:", react: "catalog:" } });

  it("shares one workspace object among its members and parses it once for both packages", () => {
    const files: Record<string, string> = { "app/page.tsx": PAGE };
    for (const ws of ["a", "b", "c"]) {
      files[`${ws}/pnpm-workspace.yaml`] = BIG(ws.charCodeAt(0));
      for (const m of ["1", "2", "3"]) files[`${ws}/${m}/package.json`] = member;
    }
    const sources = loadSources(tree(files));
    const attached = sources.flatMap((f) => (f.pnpmWorkspace ? [f.pnpmWorkspace] : []));
    expect(attached).toHaveLength(9);
    expect(new Set(attached).size).toBe(3);
    vi.mocked(readWorkspaceYaml).mockClear();
    for (const order of [sources, [...sources].reverse()]) expect(summary(detectPerfCodeFindings(order, "next"))).toEqual(["finding 12.3"]);
    expect(readWorkspaceYaml).toHaveBeenCalledTimes(3);
  });

  it("leaves references past the total unresolved and disclosed", () => {
    const files: Record<string, string> = { "app/page.tsx": PAGE };
    for (let i = 10; i < 30; i++) {
      files[`w${i}/pnpm-workspace.yaml`] = BIG(i);
      files[`w${i}/package.json`] = member;
    }
    const sources = loadSources(tree(files));
    const held = sources.flatMap((f) => (f.pnpmWorkspace ? [f.pnpmWorkspace.text.length + (f.pnpmWorkspace.rootManifest?.length ?? 0)] : []));
    expect(held.reduce((a, b) => a + b, 0)).toBeLessThanOrEqual(PNPM_WORKSPACES_MAX_TOTAL_BYTES);
    expect(held.length).toBeGreaterThan(0);
    expect(held.length).toBeLessThan(20);
    const rows = detectPerfCodeFindings(sources, "next").filter((f) => f.id.startsWith("M7C-00"));
    expect(rows.map((f) => f.id)).toEqual(["M7C-00-OVR"]);
    expect(rows[0]!.title).toContain(`${20 - held.length} package.json files`);
  });
});

describe("the .npmrc beside a workspace file", () => {
  const WS = "catalog:\n  next: 12.3.4\n";
  const withNpmrc = (npmrc: string) => scan(tree({ [WORKSPACE]: WS, ".npmrc": npmrc, "package.json": pkg("catalog:"), "app/page.tsx": PAGE }));

  it("is matched one line at a time", () => {
    for (const blank of ["\n", "\r\n", "\r", " \n", "\u2028"]) {
      const text = `${blank.repeat(3)}  pnpmfile=hooks.cjs`;
      const match = NPMRC_PNPMFILE.exec(text)!;
      expect(match[0]).toBe("  pnpmfile");
    }
  });

  it.each(["\n", "\r\n"])("of 64 KiB of blank lines ending %j is read", (end) => {
    expect(withNpmrc(end.repeat(PNPM_WORKSPACE_MAX_BYTES / end.length))).toEqual(["finding 12.3"]);
  });

  it.each(["a=1\r\n \t pnpmfile=hooks.cjs\r\n", "\n\n  global-pnpmfile=hooks.cjs\n"])("withholds on %j", (npmrc) => {
    expect(withNpmrc(npmrc)).toEqual(WITHHELD);
  });

  it("reads past a commented line", () => {
    expect(withNpmrc("# pnpmfile=hooks.cjs\r\n ; global-pnpmfile=hooks.cjs\n")).toEqual(["finding 12.3"]);
  });

  it.each([["names no pnpmfile", ""], ["names one", "\npnpmfile=hooks.cjs"]])("counts towards the per-load total when it %s", (_name, tail) => {
    // z is walked last and needs more than is left once the .npmrc files are counted.
    const files: Record<string, string> = { "z/pnpm-workspace.yaml": `${WS}#${"x".repeat(60_000)}`, "z/package.json": pkg("catalog:") };
    for (let i = 10; i < 30; i++) {
      files[`w${i}/pnpm-workspace.yaml`] = WS;
      files[`w${i}/.npmrc`] = "\n".repeat(60_000) + tail;
      files[`w${i}/package.json`] = pkg("catalog:");
    }
    const read = loadSources(tree(files)).filter((f) => f.pnpmWorkspace).map((f) => f.path);
    expect(read).toHaveLength(tail ? 0 : Math.floor(PNPM_WORKSPACES_MAX_TOTAL_BYTES / 60_000));
    expect(read).not.toContain("z/package.json");
  });
});

describe("the state-sprawl text and a react version that was not read", () => {
  const PANEL = `'use client';\nimport { useState } from "react";\nexport function Panel() { ${[1, 2, 3, 4, 5, 6, 7, 8].map((i) => `const [s${i}] = useState(${i});`).join(" ")} return <div>{s1}</div>; }\n`;
  const sprawl = (react: unknown, workspace?: string) => {
    const root = tree({ "package.json": JSON.stringify({ dependencies: react === undefined ? {} : { react } }), "app/panel.tsx": PANEL, ...(workspace === undefined ? {} : { [WORKSPACE]: workspace }) });
    const rows = detectPerfCodeFindings(loadSources(root), "next").filter((f) => f.taxonomy === "M7 — State sprawl");
    expect(rows).toHaveLength(1);
    return rows[0]!;
  };

  it.each([["latest", undefined], ["workspace:*", undefined], ["catalog:", undefined], ["catalog:react18", undefined], ["catalog:", "catalog:\n  react: canary\n"]])(
    "says %j is declared and unread",
    (react, workspace) => {
      const evidence = sprawl(react, workspace).evidence;
      expect(evidence).toContain("a manifest in the scanned tree declares react, but no major version was read from it, so the modern default is assumed");
      expect(evidence).not.toContain("no manifest in the scanned tree declares a react version");
    },
  );

  it("keeps the undeclared sentence when nothing declares react", () => {
    expect(sprawl(undefined).evidence).toContain("no manifest in the scanned tree declares a react version");
  });

  it("reads a react catalog reference as that version", () => {
    const row = sprawl("catalog:", "catalog:\n  react: ^17.0.2\n");
    expect(row.severity).toBe("Low");
    expect(row.evidence).toContain("this project declares react 17");
  });
});

describe("an override of a directly written version withholds the checks that read it (GitLab #3357)", () => {
  const PANEL = `'use client';\nimport { useState } from "react";\nexport function Panel() { ${[1, 2, 3, 4, 5, 6, 7, 8].map((i) => `const [s${i}] = useState(${i});`).join(" ")} return <div>{s1}</div>; }\n`;
  const rows = (files: Record<string, string>) => {
    const found = detectPerfCodeFindings(loadSources(tree(files)), "next");
    const react = found.filter((f) => f.taxonomy === "M7 — State sprawl").map((f) => `${f.severity} ${/declares react \d+|no major version was read/.exec(f.evidence)?.[0]}`);
    return { next: summary(found), react };
  };
  const manifest = (version: { next: string; react: string }, rest: Record<string, unknown> = {}) => JSON.stringify({ dependencies: version, ...rest });
  const OLD = { next: "12.3.4", react: "17.0.2" };
  const NEW = { next: "14.2.0", react: "18.2.0" };
  const SOURCES = { "app/page.tsx": PAGE, "app/panel.tsx": PANEL };
  const UNREAD = { next: WITHHELD, react: ["Info no major version was read"] };

  it.each<[string, (to: Record<string, string>) => { rest?: Record<string, unknown>; workspace?: string }]>([
    ["pnpm.overrides", (to) => ({ rest: { pnpm: { overrides: to } } })],
    ["resolutions", (to) => ({ rest: { resolutions: to } })],
    ["npm overrides", (to) => ({ rest: { overrides: to } })],
    ["overrides in pnpm-workspace.yaml", (to) => ({ workspace: `overrides:\n${Object.entries(to).map(([k, v]) => `  "${k}": "${v}"\n`).join("")}` })],
  ])("%s, over a version below and above the floor", (_name, form) => {
    for (const [declared, to] of [[OLD, NEW], [NEW, OLD]] as const) {
      const { rest, workspace } = form(to);
      expect(rows({ "package.json": manifest(declared, rest), ...SOURCES, ...(workspace ? { [WORKSPACE]: workspace } : {}) })).toEqual(UNREAD);
    }
  });

  it.each(["^14.0.0", "$next", "npm:next-fork@14.2.0", "workspace:*", "catalog:", "-"])("withholds on an override written %j", (value) => {
    expect(app("12.3.4", undefined, { overrides: { next: value } })).toEqual(WITHHELD);
  });

  it.each<[string, Record<string, unknown>]>([
    ["a versioned key", { pnpm: { overrides: { "next@14": "14.2.0" } } }],
    ["a parent selector", { pnpm: { overrides: { "parent>next": "14.2.0" } } }],
    ["a yarn path", { resolutions: { "**/next": "14.2.0" } }],
    ["a scoped parent", { resolutions: { "@acme/app/next": "14.2.0" } }],
    ["an npm parent object", { overrides: { parent: { next: "14.2.0" } } }],
    ["an npm \".\" entry", { overrides: { next: { ".": "14.2.0" } } }],
  ])("reads %s as naming next", (_name, rest) => {
    expect(app("12.3.4", undefined, rest)).toEqual(WITHHELD);
  });

  it("keeps both checks where the overrides name other packages", () => {
    const other = {
      pnpm: { overrides: { "next>postcss": "8.0.0", "next-auth": "5.0.0", "@types/react": "18.0.0" } },
      resolutions: { "@acme/next": "1.0.0", "next/postcss": "8.0.0", "react-dom": "18.0.0" },
      overrides: { next: { postcss: "8.0.0" }, "@acme/react": "1.0.0" },
    };
    for (const workspace of ["", "# settings only\n", "packages:\n  - apps/*\noverrides:\n  postcss: 8.0.0\n"]) {
      expect(rows({ "package.json": manifest(OLD, other), ...SOURCES, [WORKSPACE]: workspace })).toEqual({ next: ["finding 12.3"], react: ["Low declares react 17"] });
    }
  });

  it.each(["next@12>postcss", "next@>=12 <13>postcss", "next@>=13>postcss", "next@npm:12.3.4/postcss", "@acme/app@1>next-auth", "react@17>loose-envify", "react@npm:17.0.2/loose-envify"])(
    "keeps both checks where the versioned parent selector %j targets another package",
    (key) => {
      const selector = { [key]: "1.0.0" };
      const workspace = `overrides:\n  "${key}": 1.0.0\n`;
      const judged = { next: ["finding 12.3"], react: ["Low declares react 17"] };
      for (const rest of [{ pnpm: { overrides: selector } }, { resolutions: selector }]) {
        expect(rows({ "package.json": manifest(OLD, rest), ...SOURCES })).toEqual(judged);
      }
      expect(rows({ "package.json": manifest(OLD), ...SOURCES, [WORKSPACE]: workspace })).toEqual(judged);
      const catalog = "catalog:\n  next: 12.3.4\n  react: 17.0.2\n";
      const referenced = { next: "catalog:", react: "catalog:" };
      expect(rows({ "package.json": manifest(referenced, { pnpm: { overrides: selector } }), ...SOURCES, [WORKSPACE]: catalog })).toEqual(judged);
      expect(rows({ "package.json": manifest(referenced), ...SOURCES, [WORKSPACE]: catalog + workspace })).toEqual(judged);
    },
  );

  it.each(["next@14", "parent>next", "parent@1>next", "@a/b@1>next", "foo@>=1>next", "foo@>=1 <2>next", "next@>=12 <13", "next@^13 || >=15", "next@npm:12.3.4", "parent@npm:1.0.0/next", "next@file:../fork", "next@vercel/next.js", "next@npm:@acme/next-fork@14", "parent@file:./x>next"])(
    "withholds on the key %j",
    (key) => {
      expect(app("12.3.4", undefined, { pnpm: { overrides: { [key]: "14.2.0" } } })).toEqual(WITHHELD);
    },
  );

  it("states no React 18 where another project's version was not read", () => {
    const sprawl = (web: Record<string, unknown>, docs: string) =>
      rows({ "web/package.json": JSON.stringify(web), "web/app/panel.tsx": PANEL, "docs/package.json": JSON.stringify({ dependencies: { react: docs } }) }).react;
    const pinned = { dependencies: { react: "17.0.2" }, resolutions: { react: "17.0.2" } };
    for (const web of [pinned, { dependencies: { react: "catalog:" } }, { dependencies: { react: "canary" } }]) {
      expect(sprawl(web, "18.2.0")).toEqual(["Info no major version was read"]);
    }
    expect(sprawl(pinned, "17.0.2")).toEqual(["Low declares react 17"]);
    expect(sprawl({ dependencies: { react: "18.2.0" } }, "18.2.0")).toEqual(["Info declares react 18"]);
  });

  const rowsOf = (found: Finding[]) =>
    found.filter((f) => f.id.startsWith("M7C-00")).map(({ id, title, evidence, impact, fix, location }) => ({ id, title, evidence, impact, fix, location }));
  const coverage = (files: Record<string, string>) => rowsOf(detectPerfCodeFindings(loadSources(tree(files)), "next"));

  // The row text as approved, spelled out apart from the detector's own strings.
  const BY_HAND = "check by hand that the installed Next is 13.5 or newer";
  const TEXT = {
    "M7C-00": {
      why: "no value under `dependencies` or `devDependencies` there reads as a version (major.minor).",
      falsifier: (path: string) => `set \`next\` in ${path} to a version such as "14.2.0" and rerun.`,
      fix: `State the installed Next version as a version or version range under \`dependencies\` and rerun, or ${BY_HAND}.`,
    },
    "M7C-00-OVR": {
      why: "the version installed may differ from the one written there: an override or resolution names `next`, or `pnpm-workspace.yaml` could not be read. The written value was not used.",
      falsifier: () => "remove the override or resolution that names `next` and rerun.",
      fix: "Check by hand that the installed Next is 13.5 or newer, or remove the override or resolution that names `next` and rerun.",
    },
    "M7C-00-ROOT": {
      why: "the workspace root manifest is a `package.json5` or `package.yaml` file, which was not read and may override it. The written value was not used.",
      falsifier: () => "state the root manifest as `package.json` and rerun.",
      fix: "Check by hand that the installed Next is 13.5 or newer, or state the root manifest as `package.json` and rerun.",
    },
    "M7C-00-OPT": {
      why: "the value under `optionalDependencies`, which replaces `dependencies`, does not read as a version (major.minor).",
      falsifier: (path: string) => `set \`next\` under \`optionalDependencies\` in ${path} to a version such as "14.2.0" and rerun.`,
      fix: `State the installed Next version as a version or version range under \`optionalDependencies\` and rerun, or ${BY_HAND}.`,
    },
  };
  const row = (id: keyof typeof TEXT, paths: string[], checkedOn?: string) => {
    const one = paths.length === 1;
    const count = `${paths.length} package.json file${one ? "" : "s"}`;
    const superseded = id === "M7C-00-OVR" || id === "M7C-00-ROOT";
    const ran = checkedOn
      ? `The check ran on the lowest version read elsewhere, Next ${checkedOn}, which is below 13.5, so this is a limit of the method and the module stays assessed.`
      : "The barrel-import check applies below Next 13.5 and no version below that was read from another manifest, so it was not run and the module reads partial.";
    const title = checkedOn
      ? `Barrel-import check ran on Next ${checkedOn}; ${superseded ? "installed version not settled for" : "no version read from"} ${count}`
      : `Barrel imports not assessed: ${superseded ? "installed Next version not settled for" : "no Next version read from"} ${count}`;
    const impact = !checkedOn
      ? "Named imports from barrel packages that this Next version may not optimize are NOT assessed."
      : `The Next version cited by barrel-import findings is the lowest one read; ${superseded ? "a manifest listed here may install" : "an unread manifest may name"} an older one.`;
    return {
      id,
      title,
      evidence: `${paths.join(", ")} ${one ? "declares" : "declare"} \`next\`, and ${TEXT[id].why} ${ran} Provenance: MEASURED from this scan's own read of ${one ? "that manifest" : "those manifests"}. Falsifier: ${TEXT[id].falsifier(paths[0]!)}`,
      impact,
      fix: TEXT[id].fix,
      location: paths.join(", "),
    };
  };

  it("states the override as the cause, for an override and for an unread workspace file", () => {
    expect(coverage({ "package.json": manifest(OLD, { resolutions: { next: "15.0.0" } }) })).toEqual([row("M7C-00-OVR", ["package.json"])]);
    expect(coverage({ "package.json": manifest(OLD), [WORKSPACE]: "overrides:\n  next: [\n" })).toEqual([row("M7C-00-OVR", ["package.json"])]);
    const two = { "a/package.json": manifest(OLD, { overrides: { next: "15.0.0" } }), "b/package.json": manifest(OLD, { overrides: { next: "15.0.0" } }) };
    expect(coverage(two)).toEqual([row("M7C-00-OVR", ["a/package.json", "b/package.json"])]);
  });

  it.each(["package.yaml", "package.json5"])("states an unread %s root manifest as the cause, whatever the member writes", (rootManifest) => {
    for (const next of ["12.3.4", "14.2.0", "latest"]) {
      const files = { [WORKSPACE]: "", [rootManifest]: "", "apps/a/package.json": pkg(next), "apps/a/app/page.tsx": PAGE };
      expect(coverage(files)).toEqual([row("M7C-00-ROOT", ["apps/a/package.json"])]);
      expect(scan(tree(files))).toEqual(["core-not-run apps/a/package.json"]);
    }
  });

  it("names the override where the workspace file beside an unread root manifest states one", () => {
    const files = { [WORKSPACE]: "overrides:\n  next: 15.0.0\n", "package.yaml": "", "apps/a/package.json": manifest(OLD) };
    expect(coverage(files)).toEqual([row("M7C-00-OVR", ["apps/a/package.json"])]);
  });

  it.each<[string, Record<string, unknown>]>([
    ["no other value", {}],
    ["a readable dependencies value", { dependencies: { next: "12.3.4" } }],
    ["a dependencies value at 14", { dependencies: { next: "14.2.0" } }],
    ["a readable devDependencies value above the floor", { devDependencies: { next: "14.2.0" } }],
  ])("names optionalDependencies where its value is not a version, beside %s", (_name, rest) => {
    expect(coverage({ "package.json": JSON.stringify({ optionalDependencies: { next: "latest" }, ...rest }) })).toEqual([row("M7C-00-OPT", ["package.json"])]);
  });

  it("cites a devDependencies version below the floor beside an unread optionalDependencies value", () => {
    const text = JSON.stringify({ optionalDependencies: { next: "latest" }, devDependencies: { next: "12.3.4" } });
    expect(coverage({ "package.json": text })).toEqual([row("M7C-00-OPT", ["package.json"], "12.3")]);
  });

  it("gives each of the four causes its own row, each manifest once, in either order", () => {
    const sources = loadSources(
      tree({
        "value/package.json": pkg("latest"),
        "override/package.json": manifest(OLD, { overrides: { next: "15.0.0" } }),
        "root/pnpm-workspace.yaml": "",
        "root/package.yaml": "",
        "root/apps/a/package.json": manifest(OLD),
        "optional/package.json": JSON.stringify({ dependencies: { next: "14.2.0" }, optionalDependencies: { next: "latest" } }),
        "old/package.json": pkg("12.3.4"),
        "old/app/page.tsx": PAGE,
      }),
    );
    for (const order of [sources, [...sources].reverse()]) {
      const found = detectPerfCodeFindings(order, "next");
      expect(rowsOf(found)).toEqual([
        row("M7C-00", ["value/package.json"], "12.3"),
        row("M7C-00-OVR", ["override/package.json"], "12.3"),
        row("M7C-00-ROOT", ["root/apps/a/package.json"], "12.3"),
        row("M7C-00-OPT", ["optional/package.json"], "12.3"),
      ]);
      const unreadRows = found.filter((f) => f.id.startsWith("M7C-00"));
      expect(new Set(unreadRows.map((f) => `${f.category} ${f.taxonomy} ${f.coverageClass}`))).toEqual(new Set(["Coverage M7 — Barrel-import check next version unread method-limit"]));
      expect(new Set(found.map((f) => f.id)).size).toBe(found.length);
    }
  });

  it("reads each new row as a check that did not run when a fix is replayed", async () => {
    const before = tree({ "package.json": pkg("12.3.4"), "app/page.tsx": PAGE });
    const engine = AST_ENGINES.find((e) => e.id === "perf-code")!;
    const finding = engine.run(loadSources(before), before).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;
    const afters: [string, Record<string, string>][] = [
      ["M7C-00-OVR", { "package.json": pkg("12.3.4", { resolutions: { next: "15.0.0" } }) }],
      ["M7C-00-ROOT", { [WORKSPACE]: "", "package.yaml": "", "apps/a/package.json": pkg("12.3.4") }],
      ["M7C-00-OPT", { "package.json": pkg("12.3.4", { optionalDependencies: { next: "latest" } }) }],
    ];
    for (const [id, files] of afters) {
      const replay = await rerunDetector(finding, tree({ "app/page.tsx": PAGE, ...files }));
      expect(JSON.stringify(replay)).toContain(`${id}: Barrel imports not assessed`);
    }
  });

  it("applies a root override to each member, and a member override to nothing outside it", () => {
    const member = { "apps/a/package.json": manifest(OLD), "apps/a/app/page.tsx": PAGE };
    const workspace = { [WORKSPACE]: "overrides:\n  next: 15.0.0\n" };
    for (const root of [{ "package.json": JSON.stringify({ resolutions: { next: "15.0.0" } }) }, workspace]) {
      expect(scan(tree({ ...root, ...member }))).toEqual(["core-not-run apps/a/package.json"]);
    }
    const sibling = { "apps/b/package.json": JSON.stringify({ overrides: { next: "15.0.0" }, dependencies: { next: "13.4.0" } }) };
    const sources = loadSources(tree({ ...member, ...sibling }));
    for (const order of [sources, [...sources].reverse()]) expect(summary(detectPerfCodeFindings(order, "next"))).toEqual(["finding 12.3", "method-limit apps/b/package.json"]);
  });

  it.each<[string, Record<string, string>]>([
    ["is not YAML", { [WORKSPACE]: "overrides:\n  next: [\n" }],
    ["uses an alias", { [WORKSPACE]: "a: &v 1\nb: *v\n" }],
    ["is over the size bound", { [WORKSPACE]: `#${"x".repeat(PNPM_WORKSPACE_MAX_BYTES)}\n` }],
    ["sits beside a package.yaml root manifest", { [WORKSPACE]: "", "package.yaml": "pnpm: {}\n" }],
  ])("withholds where pnpm-workspace.yaml %s", (_name, files) => {
    expect(scan(tree({ ...files, "apps/a/package.json": manifest(OLD), "apps/a/app/page.tsx": PAGE }))).toEqual(["core-not-run apps/a/package.json"]);
  });

  it("reads overrides beside a pnpmfile and beside another package manager's files", () => {
    for (const beside of [".pnpmfile.cjs", "yarn.lock", ".yarnrc.yml"]) {
      expect(scan(tree({ "package.json": pkg("12.3.4"), "app/page.tsx": PAGE, [WORKSPACE]: "overrides:\n  next: 15.0.0\n", [beside]: "" }))).toEqual(WITHHELD);
    }
  });

  it("judges optionalDependencies, which replaces dependencies", () => {
    const optional = (declared: typeof OLD, installed: typeof OLD) => rows({ "package.json": manifest(declared, { optionalDependencies: installed }), ...SOURCES });
    expect(optional(NEW, OLD)).toEqual({ next: ["finding 12.3"], react: ["Low declares react 17"] });
    expect(optional(OLD, NEW)).toEqual({ next: [], react: ["Info declares react 18"] });
    expect(scan(tree({ "package.json": JSON.stringify({ optionalDependencies: { next: "12.3.4" } }), "app/page.tsx": PAGE }))).toEqual(["finding 12.3"]);
  });
});

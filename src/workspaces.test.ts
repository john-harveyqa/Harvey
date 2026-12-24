// Intent (#1231/#1232): the workspace member set must come from the DECLARED globs. The failure
// this guards is not "we found too few manifests" but the opposite — the naive alternative, a
// filesystem sweep for every package.json outside node_modules, pulls in examples/ and standalone
// fixture roots and reports their deliberately-pinned vulnerable dependencies as the application's
// own. Every assertion below is about which manifests are IN, and which stay out.
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const directoryOrder = vi.hoisted(() => ({ reverse: false }));
vi.mock("./fs-walk.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./fs-walk.js")>();
  return {
    ...actual,
    readEntriesSafe(path: string) {
      const result = actual.readEntriesSafe(path);
      return directoryOrder.reverse ? { ...result, entries: [...result.entries].reverse() } : result;
    },
  };
});

import { collectWorkspaceManifests, discoverWorkspaceInventory, workspacePackages } from "./workspaces.js";
import { discoverTargets } from "./pentest/targets.js";

describe("collectWorkspaceManifests", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-workspaces-"));
  });
  afterEach(() => {
    directoryOrder.reverse = false;
    rmSync(dir, { recursive: true, force: true });
  });

  const manifest = (rel: string, body: object): void => {
    mkdirSync(join(dir, rel), { recursive: true });
    writeFileSync(join(dir, rel, "package.json"), JSON.stringify(body));
  };
  const root = (body: object): void => writeFileSync(join(dir, "package.json"), JSON.stringify(body));

  it("reads only the root manifest for a single-package repo", () => {
    root({ name: "app", dependencies: { react: "^18.2.0" } });
    const scope = collectWorkspaceManifests(dir);
    expect(scope.manifests.map((m) => m.label)).toEqual(["package.json"]);
    expect(scope.source).toBe("no workspace globs declared");
  });

  it("resolves pnpm-workspace.yaml globs, including a nested ** member", () => {
    root({ name: "monorepo" });
    writeFileSync(join(dir, "pnpm-workspace.yaml"), "packages:\n  - 'apps/*'\n  - 'packages/**'\n");
    manifest("apps/web", { name: "web", dependencies: { next: "^14.2.5" } });
    manifest("packages/features/auth", { name: "auth", dependencies: { zod: "^3.22.0" } });
    const scope = collectWorkspaceManifests(dir);
    expect(scope.manifests.map((m) => m.label).sort()).toEqual([
      "apps/web/package.json",
      "packages/features/auth/package.json",
      "package.json",
    ].sort());
    expect(scope.source).toBe("pnpm-workspace.yaml");
  });

  it("resolves package.json#workspaces in both the array and the { packages } shape", () => {
    root({ name: "monorepo", workspaces: { packages: ["apps/*"] } });
    manifest("apps/api", { name: "api" });
    expect(collectWorkspaceManifests(dir).manifests).toHaveLength(2);
    expect(discoverWorkspaceInventory(dir).packages[1]?.discoveredBy[0]?.sourceField).toBe("workspaces.packages");
    root({ name: "monorepo", workspaces: ["apps/*"] });
    const scope = collectWorkspaceManifests(dir);
    expect(scope.manifests).toHaveLength(2);
    expect(scope.source).toBe("package.json#workspaces");
    expect(discoverWorkspaceInventory(dir).packages[1]?.discoveredBy[0]?.sourceField).toBe("workspaces");
  });

  it.each([
    ["packages/{app,lib}", ["packages/app/package.json", "packages/lib/package.json"]],
    ["packages/a*", ["packages/app/package.json"]],
    ["packages/?pp", ["packages/app/package.json"]],
    ["packages/[al]*", ["packages/app/package.json", "packages/lib/package.json"]],
  ])("resolves package-manager segment glob syntax: %s", (workspaceGlob, expected) => {
    root({ name: "monorepo", workspaces: [workspaceGlob] });
    manifest("packages/app", { name: "app" });
    manifest("packages/lib", { name: "lib" });
    manifest("packages/tool", { name: "tool" });

    const inventory = discoverWorkspaceInventory(dir);
    expect(inventory.applicationWorkspaceIds).toEqual(expected.map((path) => `workspace:${path.replace("/package.json", "")}`));
    expect(collectWorkspaceManifests(dir).manifests.map((entry) => entry.label)).toEqual(["package.json", ...expected]);
    expect(inventory.observations.some((row) => row.kind === "unresolved-glob")).toBe(false);
  });

  it("reads an inline pnpm packages array without silently falling back to the root", () => {
    root({ name: "monorepo" });
    writeFileSync(join(dir, "pnpm-workspace.yaml"), "packages: ['packages/*']\n");
    manifest("packages/app", { name: "app" });
    manifest("packages/lib", { name: "lib" });

    const inventory = discoverWorkspaceInventory(dir);
    expect(inventory.declarationSource).toBe("pnpm-workspace.yaml");
    expect(inventory.applicationWorkspaceIds).toEqual(["workspace:packages/app", "workspace:packages/lib"]);
    expect(inventory.applicationWorkspaceIds).not.toContain("workspace:root");
    expect(inventory.packages.slice(1).every((entry) => entry.discoveredBy[0]?.glob === "packages/*")).toBe(true);
  });

  it("keeps a malformed pnpm packages declaration visible instead of treating it as a single-package repo", () => {
    root({ name: "monorepo" });
    writeFileSync(join(dir, "pnpm-workspace.yaml"), "packages: packages/*\n");

    const inventory = discoverWorkspaceInventory(dir);
    expect(inventory.declarationSource).toBe("pnpm-workspace.yaml");
    expect(inventory.applicationWorkspaceIds).toEqual([]);
    expect(inventory.observations).toContainEqual(expect.objectContaining({
      kind: "invalid-glob",
      sourcePath: "pnpm-workspace.yaml",
      reason: expect.stringContaining("string array"),
    }));
  });

  // THE trap this module exists to avoid. `examples/` and a standalone fixture root are not
  // workspace members, and their manifests pin versions chosen to be wrong.
  it("leaves an unlisted examples/ or fixture manifest out of the member set", () => {
    root({ name: "monorepo", workspaces: ["apps/*"] });
    manifest("apps/web", { name: "web" });
    manifest("examples/demo", { name: "demo", dependencies: { minimist: "1.2.5" } });
    manifest("fixtures/legacy-app", { name: "legacy", dependencies: { "flatmap-stream": "0.1.1" } });
    const labels = collectWorkspaceManifests(dir).manifests.map((m) => m.label);
    expect(labels).toHaveLength(2);
    expect(labels.join(" ")).not.toContain("examples");
    expect(labels.join(" ")).not.toContain("fixtures");
  });

  // expandGlob has no notion of "!", so a negated entry would otherwise be walked as a literal
  // directory named "!examples" — a silent no-op that keeps the excluded member in scope.
  it("honours a negated glob rather than walking it as a literal directory", () => {
    root({ name: "monorepo" });
    writeFileSync(join(dir, "pnpm-workspace.yaml"), "packages:\n  - 'packages/*'\n  - '!packages/{scratch,temp}'\n");
    manifest("packages/ui", { name: "ui" });
    manifest("packages/scratch", { name: "scratch" });
    manifest("packages/temp", { name: "temp" });
    const inventory = discoverWorkspaceInventory(dir);
    const labels = collectWorkspaceManifests(dir).manifests.map((m) => m.label);
    expect(labels).toContain("packages/ui/package.json");
    expect(labels).not.toContain("packages/scratch/package.json");
    expect(labels).not.toContain("packages/temp/package.json");
    expect(inventory.applicationWorkspaceIds).toEqual(["workspace:packages/ui"]);
    expect(discoverTargets(dir).apps.map((app) => app.name)).toEqual(["packages/ui"]);
    expect(inventory.observations).toEqual(expect.arrayContaining([
      expect.objectContaining({ kind: "excluded", path: "packages/scratch/package.json" }),
      expect.objectContaining({ kind: "excluded", path: "packages/temp/package.json" }),
    ]));
  });

  it("names a glob that matched nothing instead of degrading silently to the root", () => {
    root({ name: "monorepo", workspaces: ["apps/*", "services/*"] });
    manifest("apps/web", { name: "web" });
    const scope = collectWorkspaceManifests(dir);
    expect(scope.unresolvedGlobs).toEqual(["services/*"]);
  });

  it("counts a manifest it could not parse rather than treating it as dependency-free", () => {
    root({ name: "monorepo", workspaces: ["apps/*"] });
    mkdirSync(join(dir, "apps", "broken"), { recursive: true });
    writeFileSync(join(dir, "apps", "broken", "package.json"), "{ not json");
    const scope = collectWorkspaceManifests(dir);
    expect(scope.manifests.map((m) => m.label)).toEqual(["package.json"]);
    expect(scope.unreadable).toEqual(["apps/broken/package.json"]);
  });

  it.each([
    "apps/*",
    "./apps//*/.",
    ".\\apps\\*\\.",
  ])("canonicalizes an equivalent in-root workspace spelling: %s", (workspaceGlob) => {
    root({ name: "monorepo", workspaces: [workspaceGlob] });
    manifest("apps/zeta", { name: "zeta" });
    manifest("apps/alpha", { name: "alpha" });
    expect(collectWorkspaceManifests(dir).manifests.map((entry) => entry.label)).toEqual([
      "package.json",
      "apps/alpha/package.json",
      "apps/zeta/package.json",
    ]);
  });

  it("keeps declared-glob order semantic while making members within each glob deterministic", () => {
    root({ name: "monorepo", workspaces: ["z/*", "a/*"] });
    manifest("z/zeta", { name: "zeta" });
    manifest("z/alpha", { name: "alpha-z" });
    manifest("a/zeta", { name: "zeta-a" });
    manifest("a/alpha", { name: "alpha" });

    const native = collectWorkspaceManifests(dir).manifests.map((entry) => entry.label);
    directoryOrder.reverse = true;
    const shuffled = collectWorkspaceManifests(dir).manifests.map((entry) => entry.label);
    expect(native).toEqual([
      "package.json",
      "z/alpha/package.json",
      "z/zeta/package.json",
      "a/alpha/package.json",
      "a/zeta/package.json",
    ]);
    expect(shuffled).toEqual(native);
  });

  it("rejects parent escapes and external directory symlinks without losing in-root members", () => {
    const repo = join(dir, "repo");
    const outside = join(dir, "outside");
    mkdirSync(join(repo, "packages", "inside"), { recursive: true });
    mkdirSync(join(outside, "nested"), { recursive: true });
    writeFileSync(join(repo, "package.json"), JSON.stringify({
      name: "root",
      workspaces: ["../outside", "..\\outside", "linked", "packages/*"],
    }));
    writeFileSync(join(repo, "packages", "inside", "package.json"), JSON.stringify({ name: "inside" }));
    writeFileSync(join(outside, "package.json"), JSON.stringify({ name: "escaped-parent" }));
    writeFileSync(join(outside, "nested", "package.json"), JSON.stringify({ name: "escaped-link" }));
    symlinkSync(outside, join(repo, "linked"), "dir");
    symlinkSync(join(outside, "nested"), join(repo, "packages", "escaped"), "dir");

    const scope = collectWorkspaceManifests(repo);
    expect(scope.manifests.map(({ label, name }) => ({ label, name }))).toEqual([
      { label: "package.json", name: "root" },
      { label: "packages/inside/package.json", name: "inside" },
    ]);
    expect(scope.unresolvedGlobs).toEqual(["../outside", "..\\outside", "linked"]);
    expect(scope.manifests.map((entry) => entry.label).join("\n")).not.toContain("..");
  });

  it("preserves case-distinct in-root workspace members on case-sensitive filesystems", () => {
    root({ name: "monorepo", workspaces: ["apps/*"] });
    manifest("apps/A", { name: "upper" });
    manifest("apps/a", { name: "lower" });
    const upper = lstatSync(join(dir, "apps", "A"));
    const lower = lstatSync(join(dir, "apps", "a"));
    const caseDistinct = upper.dev !== lower.dev || upper.ino !== lower.ino;
    expect(collectWorkspaceManifests(dir).manifests.map(({ label, name }) => [label, name])).toEqual(caseDistinct
      ? [
          ["package.json", "monorepo"],
          ["apps/A/package.json", "upper"],
          ["apps/a/package.json", "lower"],
        ]
      : [
          ["package.json", "monorepo"],
          ["apps/A/package.json", "lower"],
        ]);
  });
});

describe("discoverWorkspaceInventoryV1", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-workspace-inventory-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const manifest = (rel: string, body: object | string): void => {
    mkdirSync(join(dir, rel), { recursive: true });
    writeFileSync(join(dir, rel, "package.json"), typeof body === "string" ? body : JSON.stringify(body));
  };

  it("records the root once, deduplicates overlapping members, and retains stable script evidence", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["apps/*", "apps/**"] }));
    manifest("apps/web", { name: "web", scripts: { test: "vitest --run", e2e: "playwright test && echo $TOKEN" } });

    const inventory = discoverWorkspaceInventory(dir);
    expect(inventory.schemaVersion).toBe(1);
    expect(inventory.packages.map(({ id, dir: workspaceDir }) => ({ id, dir: workspaceDir }))).toEqual([
      { id: "workspace:root", dir: "." },
      { id: "workspace:apps/web", dir: "apps/web" },
    ]);
    expect(inventory.applicationWorkspaceIds).toEqual(["workspace:apps/web"]);
    expect(inventory.packages[1]?.discoveredBy.map((source) => source.glob)).toEqual(["apps/*", "apps/**"]);
    expect(inventory.packages[1]?.scripts).toEqual([
      { name: "e2e", body: "playwright test && echo $TOKEN", source: { path: "apps/web/package.json", pointer: "/scripts/e2e" } },
      { name: "test", body: "vitest --run", source: { path: "apps/web/package.json", pointer: "/scripts/test" } },
    ]);
  });

  it("retains negative, unresolved, invalid, and unreadable observations in stable order", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({
      name: "root",
      workspaces: ["packages/*", "services/*", "../escape", "!packages/generated", "!examples/*"],
    }));
    manifest("packages/app", { name: "app" });
    manifest("packages/generated", { name: "generated" });
    manifest("packages/broken", "{not json");
    manifest("examples/demo", { name: "demo" });

    const inventory = discoverWorkspaceInventory(dir);
    expect(inventory.packages.map((entry) => entry.id)).toEqual([
      "workspace:root",
      "workspace:packages/app",
      "workspace:packages/broken",
    ]);
    expect(inventory.applicationWorkspaceIds).toEqual(["workspace:packages/app", "workspace:packages/broken"]);
    expect(inventory.packages.find((entry) => entry.id === "workspace:packages/broken")?.scripts).toEqual([]);
    expect(inventory.observations).toEqual(expect.arrayContaining([
      expect.objectContaining({ kind: "excluded", path: "packages/generated/package.json", glob: "!packages/generated" }),
      expect.objectContaining({ kind: "excluded", path: "examples/demo/package.json", glob: "!examples/*" }),
      expect.objectContaining({ kind: "unreadable-manifest", path: "packages/broken/package.json" }),
      expect.objectContaining({ kind: "unresolved-glob", glob: "services/*" }),
      expect.objectContaining({ kind: "invalid-glob", glob: "../escape" }),
    ]));
    expect(discoverWorkspaceInventory(dir)).toEqual(inventory);
  });

  it("uses the physical in-repository path as identity so a symlink alias cannot duplicate a member", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*", "aliases/*"] }));
    manifest("packages/app", { name: "app" });
    mkdirSync(join(dir, "aliases"), { recursive: true });
    symlinkSync(join(dir, "packages", "app"), join(dir, "aliases", "app"), "dir");

    const inventory = discoverWorkspaceInventory(dir);
    expect(inventory.packages.map((entry) => entry.id)).toEqual(["workspace:root", "workspace:packages/app"]);
    expect(inventory.packages[1]?.discoveredBy.map((source) => source.glob)).toEqual(["aliases/*", "packages/*"]);
  });

  it("does not infer generated/vendor/fixture packages through ** but honours an explicit declaration", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["**"] }));
    manifest("apps/web", { name: "web" });
    manifest("generated/sdk", { name: "sdk" });
    manifest("vendor/tool", { name: "tool" });
    manifest("fixtures/case", { name: "fixture" });
    const broad = discoverWorkspaceInventory(dir);
    expect(broad.packages.map((entry) => entry.id)).toEqual(["workspace:root", "workspace:apps/web"]);
    expect(broad.observations).toEqual(expect.arrayContaining([
      expect.objectContaining({ kind: "excluded", path: "fixtures/case/package.json", glob: "**", reason: "implicit-directory-policy" }),
      expect.objectContaining({ kind: "excluded", path: "generated/sdk/package.json", glob: "**", reason: "implicit-directory-policy" }),
      expect.objectContaining({ kind: "excluded", path: "vendor/tool/package.json", glob: "**", reason: "implicit-directory-policy" }),
    ]));
    expect(broad.observations.filter((row) => row.kind === "excluded")).toHaveLength(3);

    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", workspaces: ["fixtures/*"] }));
    expect(discoverWorkspaceInventory(dir).packages.map((entry) => entry.id)).toEqual(["workspace:root", "workspace:fixtures/case"]);
  });
});

// #1353: the import graph answers "is this specifier a workspace member?" from an in-memory
// SourceInput[] rather than the filesystem, because M7/M9 reachability never sees a repo root.
// Two implementations of "what is a member" is exactly how the supply-chain scope and the import
// graph would come to disagree, so this pins them to the same answer on a real tree.
describe("workspacePackages (the import-graph view of the same members)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-wspkg-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const write = (rel: string, body: object): void => {
    mkdirSync(join(dir, rel), { recursive: true });
    writeFileSync(join(dir, rel, "package.json"), JSON.stringify(body));
  };

  it("names the same members collectWorkspaceManifests finds on the same tree", () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "monorepo", workspaces: ["apps/*", "packages/*"] }));
    write("apps/web", { name: "@acme/web" });
    write("packages/utils", { name: "@acme/utils", main: "./src/index.ts" });

    const fromDisk = collectWorkspaceManifests(dir);
    const inMemory = workspacePackages(
      fromDisk.manifests.map((m) => ({ path: m.label.split(sep).join("/"), text: readFileSync(join(dir, m.label), "utf8") })),
    );
    expect(inMemory.map((p) => p.name).sort()).toEqual(fromDisk.manifests.map((m) => m.name).sort());
    expect(inMemory.find((p) => p.name === "@acme/utils")?.dir).toBe("packages/utils");
  });

  it("takes the entry from main/exports and always keeps the src/index convention as a fallback", () => {
    const pkgs = workspacePackages([
      { path: "packages/a/package.json", text: JSON.stringify({ name: "a", main: "./dist/index.js" }) },
      { path: "packages/b/package.json", text: JSON.stringify({ name: "b", exports: { ".": { import: "./src/entry.ts" } } }) },
      { path: "packages/c/package.json", text: JSON.stringify({ name: "c" }) },
    ]);
    // The declared entry is kept extension-free so an on-disk .ts wins over a built .js that a
    // source-only view of the tree does not contain.
    expect(pkgs[0]?.entryBases).toContain("packages/a/dist/index");
    expect(pkgs[0]?.entryBases).toContain("packages/a/src/index");
    expect(pkgs[1]?.entryBases[0]).toBe("packages/b/src/entry");
    expect(pkgs[2]?.entryBases).toEqual(["packages/c/src/index", "packages/c/index", "packages/c/src/main"]);
  });

  it("skips an unparsable or unnamed manifest instead of inventing a member", () => {
    expect(
      workspacePackages([
        { path: "packages/broken/package.json", text: "{ not json" },
        { path: "packages/anon/package.json", text: JSON.stringify({ private: true }) },
      ]),
    ).toEqual([]);
  });
});

describe("workspace patterns are the audited repository's text (GitLab#3372)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });
  function repo(workspaces: string[], folders: readonly string[]): string {
    const root = mkdtempSync(join(tmpdir(), "harvey-glob-"));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), JSON.stringify({ workspaces }));
    for (const folder of folders) {
      mkdirSync(join(root, folder), { recursive: true });
      writeFileSync(join(root, folder, "package.json"), "{}");
    }
    return root;
  }
  const members = (root: string): string[] => discoverWorkspaceInventory(root).packages.map((p) => p.dir).filter((dir) => dir !== ".").sort();

  it.each([
    ["a/*", ["a/ab", "a/b", "a/ba", "a/bb"]],
    ["a/?b", ["a/ab", "a/bb"]],
    ["a/[a]*", ["a/ab"]],
    ["a/[!a]*", ["a/b", "a/ba", "a/bb"]],
    ["a/{ab,b?}", ["a/ab", "a/ba", "a/bb"]],
    ["a/{b}", []],
    ["a/*b*", ["a/ab", "a/b", "a/ba", "a/bb"]],
    ["a/b*b", ["a/bb"]],
    ["**/**/ba", ["a/ba"]],
  ])("expands %s", (glob, expected) => {
    expect(members(repo([glob], ["a/ab", "a/b", "a/ba", "a/bb"]))).toEqual(expected);
  });

  // A backtracking expression takes seconds on this shape (five stars, 200 characters), and far longer with each star added.
  it("matches repeated stars against a long folder name without backtracking", () => {
    const root = repo([`a/${"*a".repeat(4)}*b`], [`a/${"a".repeat(200)}`]);
    const started = performance.now();
    expect(members(root)).toEqual([]);
    expect(performance.now() - started).toBeLessThan(2_000);
  });

  it("stops at the work limit and records the patterns it did not finish", () => {
    const globs = Array.from({ length: 40 }, (_unused, i) => `a/*${"a".repeat(480)}${i}`);
    const root = repo(globs, Array.from({ length: 60 }, (_unused, i) => `a/${"a".repeat(195)}${i}`));
    const reasons = discoverWorkspaceInventory(root).observations.flatMap((row) => row.kind === "invalid-glob" ? [row.reason] : []);
    expect(reasons).toContain("expanding the workspace patterns reached the work limit");
  });
});

describe("a pnpm-workspace.yaml that declares no packages (GitLab#3384)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });
  function repo(yaml: string): string {
    const root = mkdtempSync(join(tmpdir(), "harvey-settings-"));
    dirs.push(root);
    writeFileSync(join(root, "package.json"), JSON.stringify({ workspaces: ["apps/*"] }));
    writeFileSync(join(root, "pnpm-workspace.yaml"), yaml);
    for (const app of ["apps/api", "apps/web"]) {
      mkdirSync(join(root, app), { recursive: true });
      writeFileSync(join(root, app, "package.json"), "{}");
    }
    return root;
  }

  it.each(["onlyBuiltDependencies:\n  - esbuild\n", "# settings\n"])("falls back to package.json#workspaces for %j", (yaml) => {
    const root = repo(yaml);
    expect(discoverTargets(root).apps.map((a) => a.name)).toEqual(["apps/api", "apps/web"]);
    expect(discoverWorkspaceInventory(root).declarationSource).toBe("package.json#workspaces");
  });

  it.each(["packages: apps/*\n", "packages:\n", "- apps/*\n"])("still reports the declaration error for %j", (yaml) => {
    expect(discoverWorkspaceInventory(repo(yaml)).observations).toContainEqual(expect.objectContaining({ kind: "invalid-glob", reason: "pnpm-workspace.yaml#packages must be a string array" }));
  });
});

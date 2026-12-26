import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { assembleEngagementDocument } from "../audit-report.js";
import { SETTINGS_FILE_BYTE_LIMIT } from "../fs-walk.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { checkUnassessedAliases } from "./path-identity-coverage.js";
import { resolveScanScope } from "./scan-scope.js";

// GitLab #3669: the scan's copy holds nothing under node_modules, so a workspace member linked into it was never read by
// the dependency checks and no row named it.
let base: string;
let dir: string;
beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), "harvey-linked-member-"));
  dir = join(base, "repo");
  mkdirSync(dir);
});
afterEach(() => rmSync(base, { recursive: true, force: true }));

const put = (path: string, value: unknown, root = dir): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), typeof value === "string" ? value : JSON.stringify(value));
};
const link = (path: string, target: string): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  symlinkSync(target, join(dir, path), "dir");
};
const git = (...args: string[]): void => {
  execFileSync("git", ["-C", dir, "-c", "user.email=a@example.test", "-c", "user.name=a", ...args], { stdio: "ignore" });
};

const member = { name: "linked", scripts: { postinstall: "node setup.js" }, dependencies: { lodash: "*" } };
const MANIFEST = "node_modules/linked/package.json";
// Where the declaration reaches the member, which is where a lockfile records it and where the copy holds it.
const DECLARED = "apps/linked/package.json";

function layout(declaration: string): void {
  put("package.json", { name: "root", private: true });
  put("pnpm-workspace.yaml", declaration);
  put(MANIFEST, member);
  link("apps/linked", "../node_modules/linked");
}

const scope = () => resolveScanScope(dir, { skipUnreadable: true, leaveOutWideDirectories: true });

async function dependencyRun() {
  const { scanDir, cleanup, unassessedAliases, unreadablePaths } = scope();
  try {
    const context = new MechanicalScanContext(scanDir, { unassessedAliases, unreadablePaths });
    const input = { context, pkg: JSON.parse(readFileSync(join(scanDir, "package.json"), "utf8")), osv: { failure: "offline fixture" }, skipNetworkChecks: true };
    const early = await runRegisteredDependencyDetectors(input, "early");
    const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
    return { manifests: context.workspace.manifests.map((manifest) => manifest.label), findings: [...early.findings, ...supply.findings] };
  } finally {
    cleanup();
  }
}

const META = {
  client: "Fixture", subtitle: "Audit", date: "2026-12-25", commit: "fixture", auditor: "Harvey", confidential: true,
  overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Linked member", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
};

describe("a workspace member linked into node_modules (GitLab #3669)", () => {
  for (const { label, declaration, tracked } of [
    { label: "a readable declaration, plain folder", declaration: "packages:\n  - apps/*\n", tracked: false },
    { label: "a readable declaration, git repository with node_modules untracked", declaration: "packages:\n  - apps/*\n", tracked: true },
    { label: "a declaration too large to read", declaration: `packages:\n  - apps/*\n#${"x".repeat(SETTINGS_FILE_BYTE_LIMIT)}\n`, tracked: false },
  ]) {
    it(`${label}: the dependency checks read it and their rows reach the page`, async () => {
      layout(declaration);
      if (tracked) {
        put(".gitignore", "node_modules\n");
        git("init", "-q");
        git("add", "-A");
        git("commit", "-qm", "fixture");
      }
      const { manifests, findings } = await dependencyRun();
      expect(manifests).toEqual(["package.json", DECLARED]);
      const rows = ["SUP-UNPINNED", "SUP-INSTALL-SCRIPT"].map((id) => findings.find((finding) => finding.id === id));
      for (const row of rows) expect(row?.evidence).toContain(DECLARED);
      const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META);
      const html = buildHtml(document);
      expect(renderFidelityBreaches(document, html)).toEqual([]);
      for (const row of rows) expect(html).toContain(esc(row!.evidence));
    });
  }

  it("is left alone when the link is not tracked by the repository", () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put(".gitignore", "node_modules\napps\n");
    git("init", "-q");
    git("add", "-A");
    git("commit", "-qm", "fixture");
    put(MANIFEST, member);
    link("apps/linked", "../node_modules/linked");
    const { scanDir, cleanup } = scope();
    try {
      expect(existsSync(join(scanDir, DECLARED))).toBe(false);
    } finally {
      cleanup();
    }
  });

  for (const lockfile of ["pnpm-lock.yaml", "package-lock.json"] as const) {
    it(`draws the rows a member in a plain folder draws, with ${lockfile}`, async () => {
      const locked = { name: "linked", dependencies: { next: "12.3.4", lodash: "^4.17.20" }, scripts: { postinstall: "node setup.js" } };
      const lock = lockfile === "package-lock.json"
        ? JSON.stringify({ name: "root", lockfileVersion: 3, packages: { "": { name: "root", workspaces: ["apps/*"] }, "apps/linked": locked, "node_modules/linked": { resolved: "apps/linked", link: true }, "node_modules/next": { version: "12.3.4" }, "node_modules/lodash": { version: "4.17.21" } } })
        : ["lockfileVersion: '9.0'", "", "importers:", "  .: {}", "  apps/linked:", "    dependencies:", "      next:", "        specifier: 12.3.4", "        version: 12.3.4", "      lodash:", "        specifier: ^4.17.20", "        version: 4.17.21", "", "packages:", "", "  next@12.3.4:", "    resolution: {integrity: sha512-AAAA}", "  lodash@4.17.21:", "    resolution: {integrity: sha512-AAAA}", "", "snapshots:", "", "  next@12.3.4: {}", "  lodash@4.17.21: {}", ""].join("\n");
      const write = (): void => {
        put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
        if (lockfile === "pnpm-lock.yaml") put("pnpm-workspace.yaml", "packages:\n  - apps/*\n");
        put(lockfile, lock);
      };
      const rows = async () => (await dependencyRun()).findings.map(({ id, location, evidence }) => ({ id, location, evidence }));
      write();
      put(DECLARED, locked);
      const plain = await rows();
      rmSync(dir, { recursive: true, force: true });
      write();
      put(MANIFEST, locked);
      link("apps/linked", "../node_modules/linked");
      expect(plain.map((row) => row.id)).toContain("DEP-NEXT-EOL#apps/linked/package.json");
      expect(await rows()).toEqual(plain);
    });
  }

  it("reads the members below a linked folder of members", async () => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    put("node_modules/group/linked/package.json", member);
    link("apps", "node_modules/group");
    const { manifests } = await dependencyRun();
    expect(manifests).toEqual(["package.json", DECLARED]);
  });

  it("reads a member that a nested root declares", async () => {
    put("package.json", { name: "outer", private: true });
    put("sub/package.json", { name: "sub", private: true, workspaces: ["apps/*"] });
    put("sub/package-lock.json", { name: "sub", lockfileVersion: 3, packages: { "": { name: "sub" } } });
    put(`sub/${MANIFEST}`, member);
    link("sub/apps/linked", "../node_modules/linked");
    const { findings } = await dependencyRun();
    expect(findings.find((finding) => finding.id === "SUP-INSTALL-SCRIPT#sub/package.json")?.evidence).toContain(`sub/${DECLARED}`);
  });

  it("leaves a linked member inside a folder the scan leaves out", () => {
    layout("packages:\n  - apps/*\n  - dist/*\n");
    put("tsconfig.json", { compilerOptions: { outDir: "dist" }, include: ["apps"] });
    put("node_modules/built/package.json", { name: "built" });
    link("dist/built", "../node_modules/built");
    const { scanDir, cleanup } = scope();
    try {
      expect(existsSync(join(scanDir, DECLARED))).toBe(true);
      expect(existsSync(join(scanDir, "dist"))).toBe(false);
    } finally {
      cleanup();
    }
  });

  const commit = (): void => {
    git("init", "-q");
    git("add", "-A");
    git("commit", "-qm", "fixture");
  };

  it("copies nothing but a package.json through a manifest that is a link to an ignored file", async () => {
    const marker = "ZEBRAQUARTZ-made-up-marker";
    layout("packages:\n  - apps/*\n");
    put("local-notes.txt", `${marker}\n`);
    rmSync(join(dir, MANIFEST));
    symlinkSync("../../local-notes.txt", join(dir, MANIFEST));
    put(".gitignore", "node_modules\nlocal-notes.txt\n");
    commit();
    const { scanDir, cleanup, unassessedAliases } = scope();
    try {
      expect(existsSync(join(scanDir, DECLARED))).toBe(false);
      expect(unassessedAliases.map((alias) => alias.path)).toEqual([DECLARED]);
    } finally {
      cleanup();
    }
    const { findings } = await dependencyRun();
    const all = [...findings, ...checkUnassessedAliases(unassessedAliases)];
    const html = buildHtml(assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, all, META));
    expect(JSON.stringify(all)).not.toContain(marker.slice(0, 10));
    expect(html).not.toContain(marker.slice(0, 10));
    expect(html).toContain(DECLARED);
  });

  it("copies a manifest that is a link to a tracked file of the repository", async () => {
    layout("packages:\n  - apps/*\n");
    put("manifests/linked.json", member);
    rmSync(join(dir, MANIFEST));
    symlinkSync("../../manifests/linked.json", join(dir, MANIFEST));
    put(".gitignore", "node_modules\n");
    commit();
    expect((await dependencyRun()).manifests).toEqual(["package.json", DECLARED]);
  });

  for (const { label, folder, declaration } of [
    { label: "a recursive pattern", folder: ".claude/worktrees/x", declaration: "packages:\n  - '**'\n" },
    { label: "a declaration too large to read", folder: "old-worktree", declaration: `packages:\n  - apps/*\n#${"x".repeat(SETTINGS_FILE_BYTE_LIMIT)}\n` },
  ]) {
    it(`leaves a linked member under a worktrees folder of a plain folder target out, with ${label}`, () => {
      layout(declaration);
      put(`${folder}/node_modules/stale/package.json`, { name: "stale" });
      link(`${folder}/apps/stale`, "../node_modules/stale");
      const { scanDir, cleanup } = scope();
      try {
        expect(existsSync(join(scanDir, DECLARED))).toBe(true);
        expect(existsSync(join(scanDir, folder))).toBe(false);
      } finally {
        cleanup();
      }
    });
  }

  for (const { label, expected, write } of [
    {
      label: "the first of two links to one package is not tracked",
      expected: "apps/b/package.json",
      write: () => {
        put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
        put(".gitignore", "node_modules\napps/a\n");
        link("apps/a", "../node_modules/linked");
        link("apps/b", "../node_modules/linked");
        put("apps/plain/package.json", { name: "plain" });
        commit();
      },
    },
    {
      label: "the first of two links to one package is in a folder the scan leaves out",
      expected: "apps/b/package.json",
      write: () => {
        put("package.json", { name: "root", private: true, workspaces: ["dist/*", "apps/*"] });
        put("tsconfig.json", { compilerOptions: { outDir: "dist" }, include: ["apps"] });
        link("dist/a", "../node_modules/linked");
        link("apps/b", "../node_modules/linked");
        put("apps/plain/package.json", { name: "plain" });
      },
    },
    {
      label: "the members folder is itself a link inside the tree",
      expected: "code/apps/linked/package.json",
      write: () => {
        put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
        put("code/apps/plain/package.json", { name: "plain" });
        link("code/apps/linked", "../../node_modules/linked");
        link("apps", "code/apps");
        put(".gitignore", "node_modules\n");
        commit();
      },
    },
    {
      label: "the members folder links to a scope folder of links, as pnpm installs",
      expected: "apps/linked/package.json",
      write: () => {
        put("package.json", { name: "root", private: true, workspaces: ["apps/*", "libs/*"] });
        put("libs/plain/package.json", { name: "plain" });
        put("node_modules/@acme/beside/package.json", { name: "@acme/beside" });
        put("node_modules/.pnpm/linked@1.0.0/node_modules/@acme/linked/package.json", member);
        link("node_modules/@acme/linked", "../.pnpm/linked@1.0.0/node_modules/@acme/linked");
        link("apps", "node_modules/@acme");
        put(".gitignore", "node_modules\n");
        commit();
      },
    },
  ]) {
    it(`reads the member when ${label}`, async () => {
      put(MANIFEST, member);
      write();
      const { manifests, findings } = await dependencyRun();
      expect(manifests).toContain(expected);
      expect(findings.find((finding) => finding.id === "SUP-INSTALL-SCRIPT")?.evidence).toContain(expected);
    });
  }

  it("names a link to a member when no path the declaration was read by is in scope", () => {
    put("package.json", { name: "root", private: true, workspaces: ["*/*"] });
    put("node_modules/group/linked/package.json", member);
    put(".gitignore", "node_modules\nfirst\n");
    link("first", "node_modules/group");
    link("second", "node_modules/group");
    commit();
    const { cleanup, unassessedAliases } = scope();
    cleanup();
    expect(unassessedAliases.map((alias) => alias.path)).toEqual(["second"]);
  });

  it("names the link when two folder links lead to a scope folder and only the unread one is in scope", () => {
    put("package.json", { name: "root", private: true, workspaces: ["*/*"] });
    put("node_modules/.pnpm/linked@1.0.0/node_modules/@acme/linked/package.json", member);
    link("node_modules/@acme/linked", "../.pnpm/linked@1.0.0/node_modules/@acme/linked");
    put(".gitignore", "node_modules\nfirst\n");
    link("first", "node_modules/@acme");
    link("second", "node_modules/@acme");
    commit();
    const { cleanup, unassessedAliases } = scope();
    cleanup();
    expect(unassessedAliases.map((alias) => alias.path)).toEqual(["second"]);
  });

  it("takes no member through a folder link the scan leaves out", () => {
    put("package.json", { name: "root", private: true, workspaces: ["dist/*"] });
    put("tsconfig.json", { compilerOptions: { outDir: "dist" }, include: ["code"] });
    put(MANIFEST, member);
    link("code/apps/linked", "../../node_modules/linked");
    link("dist", "code/apps");
    const { scanDir, cleanup } = scope();
    try {
      expect(existsSync(join(scanDir, "code/apps/linked/package.json"))).toBe(false);
      expect(existsSync(join(scanDir, "dist/linked/package.json"))).toBe(false);
    } finally {
      cleanup();
    }
  });

  it("carries one manifest for a declared member and nothing for any other link into node_modules", () => {
    layout("packages:\n  - apps/*\n");
    put("node_modules/linked/index.js", "module.exports = 1;\n");
    put("node_modules/installed/package.json", { name: "installed", dependencies: { lodash: "*" } });
    link("shortcuts/installed", "../node_modules/installed");
    const { scanDir, cleanup, unassessedAliases } = scope();
    try {
      expect(existsSync(join(scanDir, DECLARED))).toBe(true);
      expect(existsSync(join(scanDir, "apps/linked/index.js"))).toBe(false);
      expect(existsSync(join(scanDir, "node_modules"))).toBe(false);
      expect(existsSync(join(scanDir, "shortcuts/installed"))).toBe(false);
      expect(unassessedAliases).toEqual([]);
    } finally {
      cleanup();
    }
  });

  for (const tracked of [false, true]) {
    it(`does not read a manifest that resolves outside the audited root, and names it once (${tracked ? "git repository" : "plain folder"})`, async () => {
      layout("packages:\n  - apps/*\n");
      put("outside.json", member, base);
      rmSync(join(dir, MANIFEST));
      symlinkSync(join(base, "outside.json"), join(dir, MANIFEST));
      if (tracked) {
        put(".gitignore", "node_modules\n");
        git("init", "-q");
        git("add", "-A");
        git("commit", "-qm", "fixture");
      }
      const { scanDir, cleanup, unassessedAliases } = scope();
      try {
        expect(existsSync(join(scanDir, DECLARED))).toBe(false);
        expect(unassessedAliases.map((alias) => alias.path)).toEqual([DECLARED]);
      } finally {
        cleanup();
      }
      const { manifests, findings } = await dependencyRun();
      expect(manifests).toEqual(["package.json"]);
      expect(findings.some((finding) => finding.id === "SUP-INSTALL-SCRIPT")).toBe(false);
    });
  }

  for (const [label, make] of [
    ["the member link itself", () => link("apps/linked", "../../outside")],
    ["the folder under node_modules it goes through", () => { link("node_modules/linked", "../../outside"); link("apps/linked", "../node_modules/linked"); }],
  ] as const) {
    it(`copies nothing through a link and names it when ${label} leaves the audited root`, () => {
      put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
      put("outside/package.json", member, base);
      make();
      const { scanDir, cleanup, unassessedAliases } = scope();
      try {
        expect(existsSync(join(scanDir, "apps/linked"))).toBe(false);
        expect(existsSync(join(scanDir, "node_modules"))).toBe(false);
        expect(unassessedAliases.map((alias) => alias.path)).toContain("apps/linked");
      } finally {
        cleanup();
      }
    });
  }

  it.skipIf(process.getuid?.() === 0)("names a manifest the process may not read", () => {
    layout("packages:\n  - apps/*\n");
    chmodSync(join(dir, MANIFEST), 0);
    const { cleanup, unreadablePaths } = scope();
    cleanup();
    expect(unreadablePaths).toEqual([DECLARED]);
  });
});

// GitLab #3908, 504-R1-1: the inventory has one row for a link that is not followed, at one of its names. Each reader here
// looks for a path of its own, so it has to find the link by a name that another link gives it. Every row goes through
// the scope and the context a scan builds, because the link is lost between them and the inventory, not in the reader.

import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadSourcesScreened } from "../detectors/load-sources.js";
import type { Finding } from "../findings.js";
import { gapsInTarget } from "../quality-scan.js";
import { productSourceInventory, productSourceInventoryForTarget } from "../source-inventory.js";
import { writeShape, type TreeShape } from "../source-inventory-shapes.js";
import { checkComposeFiles } from "./compose-config.js";
import { checkUnreadWorkflows } from "./gha-permissions.js";
import { checkUnanalysedLanguages } from "./language-coverage.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { countLeftOut } from "./path-identity-coverage.js";
import { resolveScanScope, unheldByCopy } from "./scan-scope.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function write(shape: TreeShape, git = false): string {
  const base = mkdtempSync(join(tmpdir(), "harvey-link-names-"));
  dirs.push(base);
  const { root } = writeShape(base, { ...shape, files: { "package.json": "{}", "src/a.ts": "export const a = 1;\n", ...shape.files } });
  if (git) {
    execFileSync("git", ["-C", root, "init", "-q"]);
    execFileSync("git", ["-C", root, "add", "-A"]);
  }
  return root;
}

function scan<T>(root: string, read: (context: MechanicalScanContext, scope: ReturnType<typeof resolveScanScope>) => T): T {
  const scope = resolveScanScope(root, { skipUnreadable: true, leaveOutWideDirectories: true });
  try {
    return read(new MechanicalScanContext(scope.scanDir, scope), scope);
  } finally {
    scope.cleanup();
  }
}

const workflow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: []\n";

describe("M11's row for a workflow that was found and not read", () => {
  const reached: Array<[string, string, TreeShape]> = [
    ["a workflow file out of the tree, in a folder .github/workflows links to", ".github/workflows/release.yml", {
      files: { "ci/wf/build.yml": `permissions: read-all\n${workflow}`, "../outside/release.yml": workflow },
      links: [[".github/workflows", "../ci/wf"], ["ci/wf/release.yml", "../../../outside/release.yml"]],
    }],
    ["a workflows folder out of the tree, in a folder .github links to", ".github/workflows", {
      files: { "shared/gh/CODEOWNERS": "x\n", "../outside/release.yml": workflow },
      links: [[".github", "shared/gh"], ["shared/gh/workflows", "../../../outside"]],
    }],
  ];
  const unread = (root: string): string[] => scan(root, (context) => checkUnreadWorkflows(context).filter((row) => row.id === "M11-WORKFLOW-UNREAD-00").map((row) => row.evidence));

  it.each(reached)("names %s", (_name, path, shape) => {
    expect(unread(write(shape))).toEqual([expect.stringContaining(`did not read them: ${path} (a link or special file`)]);
  });

  // GitLab #4042: in a repository each link on the name is tracked at its own path, and no name through a link is.
  it.each(reached)("names it in a Git checkout too: %s", (_name, path, shape) => {
    expect(unread(write(shape, true))).toEqual([expect.stringContaining(`did not read them: ${path} (a link or special file`)]);
  });

  it("says nothing of a link the repository does not track", () => {
    const [, , shape] = reached[0]!;
    const root = write({ ...shape, files: { ...shape.files, ".gitignore": "release.yml\n" } }, true);

    expect(unread(root)).toEqual([]);
  });
});

describe("the reason M1 gives for an included Compose file it did not read", () => {
  const compose = (links: TreeShape["links"]): string => {
    const root = write({
      files: { "docker-compose.yml": "include:\n  - near/away/extra.yml\nservices:\n  db:\n    image: postgres\n", "web/a.ts": "export const a = 1;\n", "../outside/extra.yml": "services: {}\n" },
      links,
    });
    return scan(root, (context) => checkComposeFiles(context).map((row) => row.evidence).join("\n"));
  };

  it("is that a link leads out of the audited folder, by the name the file is included by", () => {
    const said = compose([["near", "web"], ["web/away", "../../outside"]]);

    expect(said).toContain("a link that leads out of the audited folder");
    expect(said).not.toContain("no such file is there");
  });

  it("is still that no such file is there, where nothing leads out", () => {
    expect(compose([["near", "web"]])).toContain("no such file is there");
  });
});

describe("the count of what a reader could have read and the scan left out", () => {
  const python = { selects: (name: string) => name.endsWith(".py"), skips: (name: string) => name === "build" };
  const outside = { "../outside/x.py": "print(1)\n" };
  const count = (shape: TreeShape): number => scan(write(shape), (context) => countLeftOut(context, python));

  it("has a link whose own path is in a skipped folder and another name is not", () => {
    const shape: TreeShape = { files: { ...outside, "build/gen/k.ts": "" }, links: [["src/gen", "../build/gen"], ["build/gen/away", "../../../outside"]] };

    expect(count(shape)).toBe(1);
    expect(scan(write(shape), (context, scope) => scope.unassessedAliases.length)).toBe(1);
  });

  it("has a link once, whatever its names, and not one that only a skipped folder leads to", () => {
    expect(count({ files: { ...outside, "web/a.ts": "" }, links: [["near", "web"], ["far", "web"], ["web/away", "../../outside"]] })).toBe(1);
    expect(count({ files: { ...outside, "build/a.ts": "" }, links: [["build/away", "../../outside"]] })).toBe(0);
  });

  it("has the links of a loop between folders, which are cut at some name", () => {
    // No copy is made of a loop, so the context is given the links as a scope would.
    const inventory = productSourceInventory(write({ files: { "a/x.ts": "", "b/y.ts": "" }, links: [["a/toB", "../b"], ["b/toA", "../a"]] }));

    expect(countLeftOut({ unadmittedPaths: [], unreadablePaths: [], wideDirectories: [], unassessedAliases: [], unfollowedLinks: inventory.unfollowedLinks }, python)).toBe(2);
  });

  it("reaches the row that says which languages were not analysed", () => {
    const files = { ...outside, "build/gen/k.ts": "", "src/b.py": "print(1)\n" };
    const evidence = (links: TreeShape["links"]) => scan(write({ files, links }), (context) => checkUnanalysedLanguages(context).map((row) => row.evidence).join("\n"));

    expect(evidence([["src/gen", "../build/gen"], ["src/away", "../../outside"]])).toContain("These counts are of the files this run read: 1 path");
  });
});

describe("the pnpm catalog a linked package is read against", () => {
  const files = {
    "pnpm-workspace.yaml": "packages: ['web']\ncatalog:\n  react: 1.0.0\n",
    "web/package.json": JSON.stringify({ name: "web", dependencies: { react: "catalog:" } }),
    "../outside/ws.yaml": "catalog:\n  react: 9.0.0\n",
  };
  const catalogs = (links: TreeShape["links"]): Record<string, string | undefined> => {
    const root = write({ files, links });
    return scan(root, (_, scope) => Object.fromEntries(
      loadSourcesScreened(scope.scanDir, { root: scope.scanDir, inventory: productSourceInventoryForTarget(scope.scanDir), unheldPaths: unheldByCopy(scope) }).sources
        .filter((source) => source.path.endsWith("/package.json")).map((source) => [source.path, source.pnpmWorkspace?.text]),
    ));
  };

  it("is not the root's, under either name, where the package's own is a link out of the tree", () => {
    expect(catalogs([["near", "web"], ["web/pnpm-workspace.yaml", "../../outside/ws.yaml"]])).toEqual({ "web/package.json": undefined, "near/package.json": undefined });
  });

  it("is the root's where the package has none", () => {
    const root = files["pnpm-workspace.yaml"];

    expect(catalogs([["near", "web"]])).toEqual({ "web/package.json": root, "near/package.json": root });
  });
});

describe("a lockfile whose settings file is a link out of the tree", () => {
  // The member's lockfile entry is empty, so what is said of its declared dependency depends on whether a hook may apply.
  const member = (at: string) => ({
    [`${at}/package.json`]: JSON.stringify({ name: "root", private: true }),
    [`${at}/pnpm-workspace.yaml`]: "packages: ['apps/*']\n",
    [`${at}/apps/a/package.json`]: JSON.stringify({ name: "a", dependencies: { ms: "^2.1.3" } }),
    [`${at}/pnpm-lock.yaml`]: "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  apps/a: {}\n\npackages:\n\n  ms@2.1.3:\n    resolution: {integrity: sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA==}\n\nsnapshots:\n\n  ms@2.1.3: {}\n",
  });
  const rows = (links: TreeShape["links"]): Promise<string[]> => {
    const root = write({ files: { ...member("web"), "../outside/npmrc": "" }, links });
    const scope = resolveScanScope(root, { skipUnreadable: true, leaveOutWideDirectories: true });
    return runRegisteredDependencyDetectors({ context: new MechanicalScanContext(scope.scanDir, scope), pkg: {}, osv: { failure: "offline fixture" }, skipNetworkChecks: true }, "supply")
      .then((all) => (["lockfile-sync", "lockfile-presence"] as const).flatMap((id): Finding[] => all.findingsByDetector[id] ?? []).map((row) => row.id).sort())
      .finally(scope.cleanup);
  };

  it("may name a pnpm hook under every name of its folder", async () => {
    const plain = await rows([["near", "web"]]);
    const linked = await rows([["near", "web"], ["web/.npmrc", "../../outside/npmrc"]]);

    expect(plain).toEqual(["SUP-LOCKFILE-DRIFT-near/apps/a/package.json#ms", "SUP-LOCKFILE-DRIFT-web/apps/a/package.json#ms"]);
    expect(linked.filter((id) => id.startsWith("SUP-LOCKFILE-DRIFT"))).toEqual([]);
  });
});

describe("what an inventory of a folder above the target could not resolve", () => {
  const shape: TreeShape = { files: { "libs/ui/a.ts": "", "apps/web/b.ts": "", "../outside/lib.ts": "" }, links: [["libs/ui/away", "../../../outside"], ["libs/other", "../../outside"]] };
  const split = (links: TreeShape["links"]) => {
    const { named, elsewhere } = gapsInTarget(productSourceInventory(write({ ...shape, links: [...shape.links!, ...links!] })), "apps/web/");
    return { named: named.map((gap) => gap.path), elsewhere: elsewhere.map((gap) => gap.path) };
  };

  it("names a link the target leads to at its name in the target, and counts the rest", () => {
    expect(split([["apps/web/ui", "../../libs/ui"]])).toEqual({ named: ["apps/web/ui/away"], elsewhere: ["libs/other"] });
  });

  it("counts them all where the target leads to none", () => {
    expect(split([])).toEqual({ named: [], elsewhere: ["libs/other", "libs/ui/away"] });
  });
});

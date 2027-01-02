// #1451 — the regression suite for the dangling-symlink walk crash, plus the gate that stops the
// next one. `statSync(p).isDirectory()` follows the link and throws; #944 fixed one site, #1044
// reintroduced it in another the next day, and #1455 fixed two more. The per-site table below is
// what makes "fixed the class" a measurement rather than a claim: every walker Harvey can hand a
// client directory to is called against a tree containing the exact shapes found in the wild.

import { execFileSync } from "node:child_process";
import { Dir, lstatSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { DIRECTORY_ENTRY_LIMIT, isDirectorySafe, omitUndecodableNames, readEntriesLstatSafe, readEntriesSafe, readNamesBounded, readNamesSafe, readNamesVolatile, readRecursiveSafe, statSafe, WalkedFolders } from "./fs-walk.js";
import { mirrorNodeModules } from "./stub-worktree.js";
import { productSourceInventoryForTarget } from "./source-inventory.js";
import { BANNED, GUARD_MODULE, UNBANNED, discoverSourceFiles, findBannedStatSites, findNonNativeRealpathSites, populationDrift, readSourceFiles, unbannedPopulations } from "./fs-walk-guard.js";
import { buildResidualScopeInventory } from "./residual-scope.js";
import { planMutationWorkspaces } from "./mutation-workspace.js";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget } from "./disposable-target.js";
import { copyFilteredSourceTreeVerified } from "./source-copy.js";
import { walkSourceFiles } from "./scan/common.js";
import { measureCodebaseSize } from "./scan/codebase-size.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { checkWebExtensionManifest } from "./scan/webext-manifest.js";
import { checkUnreadSourceExtensions } from "./scan/ext-coverage.js";
import { checkInfrastructureScope } from "./scan/infra-scope.js";
import { checkUnanalysedLanguages } from "./scan/language-coverage.js";
import { checkUnassessedSfcFiles } from "./scan/sfc-coverage.js";
import { resolveScanScope } from "./scan/scan-scope.js";
import { isGitRepoRoot } from "./scan/secrets.js";
import { checkMigrationPolicySemantics, checkMigrationRlsStatic, checkMigrationStorageBuckets, checkUnreadSqlSurfaces, inferAuthMethodsFromSource } from "./scan/supabase-static.js";
import { checkWorkflowPermissions } from "./scan/gha-permissions.js";
import { parseViteBundleStats } from "./detectors/bundle-stats.js";
import { loadSources } from "./detectors/load-sources.js";
import { scanAssetWeight } from "./detectors/asset-weight.js";

const REPO_ROOT = new URL("../", import.meta.url).pathname;
const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

// The three shapes a committed link fails to resolve as, all three MEASURED against real repos or
// node itself: a link to a missing path (liam's `frontend/apps/app/.env`, dub's EE `LICENSE.md`,
// cal-diy's `packages/prisma/.env` — the three that crashed the 2026-07-28 breadth sweep), a link
// THROUGH a non-directory, and a link cycle. A `.ts` link is in the set deliberately: a walker that
// merely stops treating the link as a directory would then hit readFileSync on it and throw anyway.
function plantTarget(): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-dangling-"));
  dirs.push(dir);
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { next: "14.0.0" } }));
  writeFileSync(join(dir, "src", "real.ts"), "export const handler = async () => ({ ok: true });\n");
  writeFileSync(join(dir, "real.js"), "module.exports = {};\n");
  symlinkSync("../.env.local", join(dir, "src", "missing.env"));
  symlinkSync("./nowhere.ts", join(dir, "src", "missing.ts"));
  // Through src/real.ts, a regular file beside the link: ENOTDIR. (`real.js/child` would resolve against src/, where no
  // real.js exists, and be a second ENOENT; GitLab #1439 measured it.)
  symlinkSync("real.ts/child", join(dir, "src", "through-a-file"));
  symlinkSync("cycle-b", join(dir, "src", "cycle-a"));
  symlinkSync("cycle-a", join(dir, "src", "cycle-b"));
  // The mechanical context inventories ordered migration history, so include that surface rather
  // than letting its walker row pass on a tree it never read.
  mkdirSync(join(dir, "supabase", "migrations"), { recursive: true });
  writeFileSync(join(dir, "supabase", "migrations", "001_init.sql"), "create table t (id uuid, org_id uuid);\n");
  symlinkSync("../../nowhere.sql", join(dir, "supabase", "migrations", "002_missing.sql"));
  // The SECOND shape, which contains no stat at all: a names-only walk keeps the unresolvable link
  // (it is not a directory) and the readFileSync after it throws. MEASURED 2026-07-28 — six live
  // sites, none of which a `statSync` ban alone would have seen.
  mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
  writeFileSync(join(dir, ".github", "workflows", "ci.yml"), "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n");
  symlinkSync("./nowhere.yml", join(dir, ".github", "workflows", "broken.yml"));
  mkdirSync(join(dir, "dist", "assets"), { recursive: true });
  writeFileSync(join(dir, "dist", "assets", "app.js"), "console.log(1);\n");
  symlinkSync("./nowhere.js", join(dir, "dist", "assets", "broken.js"));
  return dir;
}

describe("statSafe / readEntriesSafe (#1451)", () => {
  it("returns undefined for every way a committed link fails to resolve, and a Stats for one that does", () => {
    const dir = plantTarget();
    expect(statSafe(join(dir, "src", "missing.env"))).toBeUndefined(); // ENOENT
    expect(statSafe(join(dir, "src", "through-a-file"))).toBeUndefined(); // ENOTDIR
    expect(statSafe(join(dir, "src", "cycle-a"))).toBeUndefined(); // ELOOP — NOT covered by throwIfNoEntry
    expect(statSafe(join(dir, "src", "real.ts"))?.isFile()).toBe(true);
    expect(isDirectorySafe(join(dir, "src"))).toBe(true);
    expect(isDirectorySafe(join(dir, "src", "missing.ts"))).toBe(false);
  });

  it("omits unresolvable links from entries and names them in dangling, so a caller cannot forget the guard", () => {
    const dir = plantTarget();
    const { entries, dangling } = readEntriesSafe(join(dir, "src"));
    expect(entries.map((e) => e.name)).toEqual(["real.ts"]);
    expect([...dangling].sort()).toEqual(["cycle-a", "cycle-b", "missing.env", "missing.ts", "through-a-file"]);
  });

  it("still classifies a symlink that DOES resolve to a directory as one", () => {
    const dir = plantTarget();
    symlinkSync("src", join(dir, "linked"));
    const { entries } = readEntriesSafe(dir);
    expect(entries.find((e) => e.name === "linked")?.isDirectory).toBe(true);
  });
});

// GitLab #2470. The lister returns every entry it always did: most callers only list a folder and must see each of its
// links, and pnpm writes links back into the tree on purpose (`"app": "link:."` gives node_modules/app -> ..). Only a WALK
// repeats itself, so only a walk asks WalkedFolders before it descends. The exponential case is two such links, which
// the quality-scan CLI test in src/cli/quality-scan.test.ts runs under a deadline. A mesh of folders that link to each
// other is not bounded by this rule (it is no worse than before); see the follow-up named in the merge request.
// GitLab #3740. A name that is not valid UTF-8 reads with U+FFFD for each bad byte. That string names no entry, or names a
// sibling that really holds U+FFFD, so a caller that opens it throws or reads the wrong file.
describe("a lister handed a list for names that are not valid UTF-8 keeps them out of its result (GitLab #3740)", () => {
  const tree = (): string | undefined => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-undecodable-"));
    dirs.push(dir);
    writeFileSync(join(dir, "plain.js"), "x\n");
    writeFileSync(join(dir, "real\ufffd.js"), "x\n");
    try {
      writeFileSync(Buffer.concat([Buffer.from(`${dir}/real`), Buffer.from([0xff]), Buffer.from(".js")]), "x\n");
      mkdirSync(Buffer.concat([Buffer.from(`${dir}/d`), Buffer.from([0xfe])]));
    } catch {
      return undefined; // a file system that refuses such a name cannot hold the defect
    }
    return dir;
  };

  it.each([
    ["readEntriesLstatSafe", (dir: string, list?: Parameters<typeof readEntriesLstatSafe>[1]) => readEntriesLstatSafe(dir, list).map((entry) => entry.name)],
    ["readEntriesSafe", (dir: string, list?: Parameters<typeof readEntriesSafe>[1]) => readEntriesSafe(dir, list).entries.map((entry) => entry.name)],
  ] as const)("%s", (_name, names) => {
    const dir = tree();
    if (!dir) return;
    const list: NonNullable<Parameters<typeof readEntriesSafe>[1]> = [];
    expect(names(dir, list).sort()).toEqual(["plain.js", "real\ufffd.js"]);
    expect(list.map(({ name, isDirectory }) => ({ name, isDirectory })).sort((a, b) => a.name.localeCompare(b.name))).toEqual([{ name: "d\ufffd", isDirectory: true }, { name: "real\ufffd.js", isDirectory: false }]);
  });

  it("without the list, a lister that does not stat returns each name as it reads, as it did before", () => {
    const dir = tree();
    if (!dir) return;
    expect(readEntriesSafe(dir).entries.map((entry) => entry.name).sort()).toEqual(["d\ufffd", "plain.js", "real\ufffd.js", "real\ufffd.js"]);
  });
});

describe("a walk declines only a link back to a folder it is inside of; the lister lists every link (#2470)", () => {
  function loopTree(): string {
    const dir = mkdtempSync(join(tmpdir(), "harvey-loop-"));
    dirs.push(dir);
    mkdirSync(join(dir, "a"));
    mkdirSync(join(dir, "b"));
    mkdirSync(join(dir, "c"));
    writeFileSync(join(dir, "a", "one.ts"), "export const one = 1;\n");
    writeFileSync(join(dir, "b", "two.ts"), "export const two = 2;\n");
    writeFileSync(join(dir, "c", "three.ts"), "export const three = 3;\n");
    symlinkSync(".", join(dir, "a", "self"));
    symlinkSync("..", join(dir, "a", "up"));
    // A two-step loop: a/x leads to b, and b/y leads back to a.
    symlinkSync("../b", join(dir, "a", "x"));
    symlinkSync("../a", join(dir, "b", "y"));
    symlinkSync("../c", join(dir, "a", "to-c"));
    return dir;
  }

  it("lists every link in a folder, flagging a link to a folder, so a caller that only lists loses nothing", () => {
    const dir = loopTree();
    const { entries, dangling } = readEntriesSafe(join(dir, "a"));
    expect(dangling).toEqual([]);
    expect(entries.map((e) => e.name).sort()).toEqual(["one.ts", "self", "to-c", "up", "x"]);
    expect(entries.filter((e) => e.isLink).map((e) => e.name).sort()).toEqual(["self", "to-c", "up", "x"]);
    expect(entries.find((e) => e.name === "one.ts")).toEqual({ name: "one.ts", path: join(dir, "a", "one.ts"), isDirectory: false });
  });

  it("mirrors a node_modules whose links lead back into the project, as pnpm writes them (x -> .., root -> ../../..)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-nm-"));
    dirs.push(dir);
    const copy = mkdtempSync(join(tmpdir(), "harvey-nm-copy-"));
    dirs.push(copy);
    mkdirSync(join(dir, "packages", "m", "node_modules"), { recursive: true });
    mkdirSync(join(dir, "node_modules", ".pnpm"), { recursive: true });
    symlinkSync("..", join(dir, "node_modules", "x"));
    mkdirSync(join(dir, "node_modules", "@s"));
    symlinkSync("../..", join(dir, "node_modules", "@s", "root"));
    expect(readNamesSafe(join(dir, "node_modules")).sort()).toEqual([".pnpm", "@s", "x"]);
    expect(readNamesSafe(join(dir, "node_modules", "@s"))).toEqual(["root"]);
    mirrorNodeModules(dir, copy);
    expect(lstatSync(join(copy, "node_modules", "x")).isSymbolicLink()).toBe(true);
    expect(lstatSync(join(copy, "node_modules", "@s", "root")).isSymbolicLink()).toBe(true);
  });

  // The walk declines a link only when its folder is one the walk is already inside of, so the answer does not depend on
  // the order the disk lists names in (APFS sorts them, other file systems do not): every assertion below holds for any order.
  it("ends on every loop shape, reaches every real file, and names each link back to a folder it is inside of", () => {
    const dir = loopTree();
    const walked = new WalkedFolders(dir);
    const found = readRecursiveSafe(dir, undefined, walked);
    for (const file of ["a/one.ts", "b/two.ts", "c/three.ts"]) expect(found).toContain(file);
    // b/y leads to a from b, a folder that walk is not inside of, so it is descended; the links inside it that lead
    // back to b/y, to b and to the root are the loops.
    expect([...found].sort()).toEqual([
      "a", "a/one.ts", "a/self", "a/to-c", "a/to-c/three.ts", "a/up", "a/x", "a/x/two.ts", "a/x/y",
      "b", "b/two.ts", "b/y", "b/y/one.ts", "b/y/self", "b/y/to-c", "b/y/to-c/three.ts", "b/y/up", "b/y/x",
      "c", "c/three.ts",
    ]);
    expect([...walked.aliases].sort()).toEqual(["a/self", "a/up", "a/x/y", "b/y/self", "b/y/up", "b/y/x"]);
  });

  it.each([["a", "z"], ["z", "a"]])("walks a second link to a folder walked elsewhere, as ever (folder %s, link inside %s)", (real, holder) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-twice-"));
    dirs.push(dir);
    mkdirSync(join(dir, real));
    mkdirSync(join(dir, holder));
    writeFileSync(join(dir, real, "real.ts"), "export {};\n");
    symlinkSync(`../${real}`, join(dir, holder, "again"));
    const walked = new WalkedFolders(dir);
    expect([...readRecursiveSafe(dir, undefined, walked)].sort()).toEqual([holder, `${holder}/again`, `${holder}/again/real.ts`, real, `${real}/real.ts`].sort());
    expect(walked.aliases).toEqual([]);
  });

  it("returns what the walk returned before for a tree with no link back to a folder it is inside of", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-chain-"));
    dirs.push(dir);
    for (let i = 0; i < 6; i++) {
      mkdirSync(join(dir, `d${i}`));
      writeFileSync(join(dir, `d${i}`, "f.ts"), "export {};\n");
    }
    for (let i = 0; i < 5; i++) symlinkSync(`../d${i + 1}`, join(dir, `d${i}`, "next"));
    // Each link leads down the chain, never back to a folder the walk is in: d0 holds d1..d5 through links, d1 holds
    // d2..d5, and so on, as on main (6 folders, 6 files, 5 links, then 15 more files and links and folders below them).
    const found = readRecursiveSafe(dir);
    expect(found).toContain("d0/next/next/next/next/next/f.ts");
    expect(found.filter((path) => path.endsWith("/f.ts") || path === "d0/f.ts").length).toBe(6 + 5 + 4 + 3 + 2 + 1);
  });

  // A client could otherwise move product code out of the product population: real code under `__tests__` (not product),
  // reached from `src/app` by a link. Main reads it under both paths whatever order they sort in, so product counts it.
  it.each([["__tests__", "src"], ["zz-real", "src"]])("keeps product code reachable through a link to a folder elsewhere (real folder %s)", (holder, linkIn) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-hidden-"));
    dirs.push(dir);
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "hidden-fixture", version: "1.0.0" }));
    mkdirSync(join(dir, holder, "app"), { recursive: true });
    mkdirSync(join(dir, linkIn));
    writeFileSync(join(dir, holder, "app", "handler.ts"), "export const handler = () => 1;\n");
    symlinkSync(`../${holder}/app`, join(dir, linkIn, "app"));
    expect(loadSources(dir).map((file) => file.path)).toContain("src/app/handler.ts");
    expect(productSourceInventoryForTarget(dir).unresolvedConfigurations.filter((gap) => gap.kind === "source-alias")).toEqual([]);
  });

  it("does not report a link to a folder elsewhere in the project as a source alias (M8 stops on one)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-assets-"));
    dirs.push(dir);
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "assets-fixture", version: "1.0.0" }));
    mkdirSync(join(dir, "assets"));
    mkdirSync(join(dir, "public"));
    writeFileSync(join(dir, "assets", "logo.ts"), "export const logo = 1;\n");
    symlinkSync("../assets", join(dir, "public", "assets"));
    expect(productSourceInventoryForTarget(dir).unresolvedConfigurations.filter((gap) => gap.kind === "source-alias")).toEqual([]);
    // A link back to a folder it is in is one, and is named.
    symlinkSync("..", join(dir, "public", "up"));
    expect(productSourceInventoryForTarget(dir).unresolvedConfigurations.filter((gap) => gap.kind === "source-alias").map((gap) => gap.path)).toEqual(["public/up"]);
  });
});

// Each row is one fixed site. A bare `statSync(...).isDirectory()` in any of these throws ENOENT on
// the planted tree — verified by reverting the source files and watching every row below fail.
const WALKERS: [name: string, run: (dir: string) => unknown][] = [
  ["scan/common.ts walkSourceFiles — M1 AST tier (21 detectors), M7 prisma-app-perf, migration drift (fixed #1455; standing regression)", (d) => walkSourceFiles(d)],
  ["scan/mechanical-context.ts MechanicalScanContext — shared M1/M6 detector inventory", (d) => new MechanicalScanContext(d).dispose()],
  ["scan/codebase-size.ts measureCodebaseSize — quick-scan pricing + the run-audit orchestrator (fixed #1455; standing regression)", (d) => measureCodebaseSize(d)],
  ["detectors/load-sources.ts loadSources — the shared loader for M5/M6/M7/M8/M9 and the M1 AST tier", (d) => loadSources(d)],
  ["detectors/asset-weight.ts scanAssetWeight — M7", (d) => scanAssetWeight(d)],
  ["scan/scan-scope.ts resolveScanScope — every module's scratch copy, non-git (zip-export) target", (d) => resolveScanScope(d).cleanup()],
  ["scan/webext-manifest.ts checkWebExtensionManifest — M1", (d) => checkWebExtensionManifest(d)],
  ["scan/ext-coverage.ts checkUnreadSourceExtensions — M1-EXT-00", (d) => checkUnreadSourceExtensions(d, [])],
  ["scan/infra-scope.ts checkInfrastructureScope — INFRA-SCOPE-00", (d) => checkInfrastructureScope(d)],
  ["scan/language-coverage.ts checkUnanalysedLanguages — M1-LANG-00", (d) => checkUnanalysedLanguages(d)],
  ["scan/sfc-coverage.ts checkUnassessedSfcFiles — M1-SFC-00", (d) => checkUnassessedSfcFiles(d)],
  ["scan/supabase-static.ts inferAuthMethodsFromSource — M1 (names-only shape, no stat)", (d) => inferAuthMethodsFromSource(d)],
  ["scan/supabase-static.ts checkMigrationRlsStatic — M1 (names-only shape)", (d) => checkMigrationRlsStatic(d)],
  ["scan/supabase-static.ts checkMigrationPolicySemantics — M1 (names-only shape)", (d) => checkMigrationPolicySemantics(d)],
  ["scan/supabase-static.ts checkMigrationStorageBuckets — M1 (names-only shape)", (d) => checkMigrationStorageBuckets(d)],
  ["scan/supabase-static.ts checkUnreadSqlSurfaces — M1-SQL-SCOPE-00 (#1323)", (d) => checkUnreadSqlSurfaces(d)],
  ["scan/gha-permissions.ts checkWorkflowPermissions — M1 GITHUB_TOKEN scope (names-only shape)", (d) => checkWorkflowPermissions(d)],
  ["detectors/bundle-stats.ts parseViteBundleStats — M7 (names-only shape)", (d) => parseViteBundleStats(join(d, "dist"))],
  ["scan/secrets.ts isGitRepoRoot — M1 git-history secret pass (already safe via its own catch; routed through the guard so the ban has no exception)", (d) => isGitRepoRoot(d)],
];

describe("every walker survives a committed dangling symlink (#1451)", () => {
  for (const [name, run] of WALKERS) {
    it(name, () => {
      const dir = plantTarget();
      expect(() => run(dir)).not.toThrow();
    });
  }

  // The one MEASURED-reachable site with no importable entry point: simplify-scan is a top-level
  // script, and it is handed the ORIGINAL target directory (M6), so this crash was live.
  it("cli/simplify-scan.ts — M6, invoked on the original target dir", () => {
    const dir = plantTarget();
    expect(() =>
      execFileSync("./node_modules/.bin/tsx", ["src/cli/simplify-scan.ts", dir], { cwd: REPO_ROOT, encoding: "utf8", stdio: "pipe" }),
    ).not.toThrow();
  });
});

// The realpathSync row of UNBANNED rests on these: the walkers that call realpathSync on what a
// listing handed them guard the throw. This is that row's FALSIFIER target in src/fs-walk-guard.ts.
const REALPATH_WALKERS: [name: string, run: (dir: string) => unknown][] = [
  ["residual-scope.ts buildResidualScopeInventory", (d) => buildResidualScopeInventory(d, { revision: "fixture", generatedAt: "2026-10-20T00:00:00.000Z" })],
  ["mutation-workspace.ts planMutationWorkspaces", (d) => planMutationWorkspaces(d)],
  ["journey-discovery.ts discoverJourneyInventory", (d) => discoverJourneyInventory(d)],
];

describe("realpathSync walkers survive a committed dangling symlink (#1418)", () => {
  for (const [name, run] of REALPATH_WALKERS) {
    it(name, () => {
      const dir = plantTarget();
      expect(() => run(dir)).not.toThrow();
    });
  }
});

// The realpath row of UNBANNED rests on this: the readiness boundary neither crashes on a committed dangling link nor
// refuses the whole tier for one (GitLab #1439, operator ruling 2026-12-10, option b). It leaves each such link out of
// the disposable copy under its own named reason, and a link that does resolve outside the source is still refused.
describe("realpath boundary omits and discloses a committed dangling symlink, and still refuses an escaping one (#1418, GitLab #1439)", () => {
  it("createDisposableTarget copies the tree and names every unresolvable link with the way it fails to resolve", async () => {
    const dir = plantTarget();
    const scratch = mkdtempSync(join(tmpdir(), "harvey-dangling-scratch-"));
    dirs.push(scratch);
    const result = await createDisposableTarget(dir, { tempParent: scratch });
    if (result.status !== "ready") throw new Error(`refused: ${result.reasonCode}: ${result.reason}`);
    const links = result.target.copy.excluded.flatMap((row) => row.reasonCode === "unresolvable-source-link" ? [row] : []);
    const cause = (path: string): string | undefined => /\((ENOENT|ENOTDIR|ELOOP)\)/.exec(links.find((row) => row.path === path)?.reason ?? "")?.[1];
    expect(links.map((row) => row.path).sort()).toEqual([
      ".github/workflows/broken.yml", "src/cycle-a", "src/cycle-b", "src/missing.env", "src/missing.ts", "src/through-a-file", "supabase/migrations/002_missing.sql",
    ]);
    expect([cause("src/missing.env"), cause("src/through-a-file"), cause("src/cycle-a")]).toEqual(["ENOENT", "ENOTDIR", "ELOOP"]);
    for (const row of links) {
      expect(row.reason).toContain(row.path);
      expect(row.falsifier).toContain(row.path);
    }
    expect(readNamesBounded(join(result.target.targetRoot, "src"), DIRECTORY_ENTRY_LIMIT, () => new Error("too wide"))).toEqual(["real.ts"]);
    await cleanupDisposableTarget(result.target);
  });

  it("still refuses a link that resolves outside the source", async () => {
    const dir = plantTarget();
    const outside = mkdtempSync(join(tmpdir(), "harvey-dangling-outside-"));
    dirs.push(outside);
    writeFileSync(join(outside, "secret.txt"), "outside\n");
    symlinkSync(join(outside, "secret.txt"), join(dir, "src", "escape.txt"));
    const scratch = mkdtempSync(join(tmpdir(), "harvey-dangling-scratch-"));
    dirs.push(scratch);
    expect(await createDisposableTarget(dir, { tempParent: scratch })).toMatchObject({ status: "not-assessed", reasonCode: "source-link-escape" });
  });
});

describe("readNamesBounded — the per-directory enumeration bound (#1375)", () => {
  afterEach(() => vi.restoreAllMocks());
  // Directory CREATION is the cost, not enumeration or the bound: MEASURED 2026-10-28 (darwin, idle host)
  // 5,000 empty files took 249 ms to create, 2 ms to enumerate, 159 ms to remove; 100,000 took 7,092 /
  // 126 / 5,831 ms. Every create is a synchronous syscall, so under host load (GitLab #1531: one
  // window blocked 1,149 s) the population size is the multiplier. The bound is injected (LIMIT), so
  // WIDTH only has to exceed it: 3x is enough to separate "stopped at limit+1" from "read everything"
  // and the directory is built once and shared, since every consumer only reads it.
  const LIMIT = 100;
  const WIDTH = LIMIT * 3;
  let shared: string | undefined;
  const wide = (): string => {
    if (shared) return shared;
    const dir = mkdtempSync(join(tmpdir(), "harvey-wide-"));
    dirs.push(dir);
    for (let i = 0; i < WIDTH; i++) writeFileSync(join(dir, `f${i}`), "");
    shared = dir;
    return dir;
  };

  it("builds the wide fixture once and keeps it near the injected bound (#1531)", () => {
    const first = wide();
    expect(wide()).toBe(first);
    const reads = vi.spyOn(Dir.prototype, "readSync");
    expect(readNamesBounded(first, WIDTH + 1, () => new Error("too wide"))).toHaveLength(WIDTH);
    // WIDTH names plus the end-of-stream read. A fixture grown back to 5,000 files fails here.
    expect(reads).toHaveBeenCalledTimes(WIDTH + 1);
    expect(WIDTH).toBeLessThanOrEqual(LIMIT * 5);
  });

  it("stops reading at limit+1 names: the bound lands before the listing exists", () => {
    const dir = wide();
    const reads = vi.spyOn(Dir.prototype, "readSync");
    expect(() => readNamesBounded(dir, LIMIT, () => new Error("too wide"))).toThrow("too wide");
    // Exactly limit+1 entries pulled. Removing the bound reads all WIDTH (+1 end-of-stream); a
    // materialise-then-check rewrite (readdirSync, then .length) pulls zero through Dir — both fail.
    expect(reads).toHaveBeenCalledTimes(LIMIT + 1);
  });

  it("returns the whole population, in readdirSync's byte order, when it fits", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-order-"));
    dirs.push(dir);
    const names = ["zeta", "Alpha", "beta", "éclair", "10", "9", "_x", "\u{1F600}", "Ａ"];
    for (const n of names) writeFileSync(join(dir, n), "");
    // Byte order puts U+FF21 before U+1F600; UTF-16 code-unit order (a bare .sort()) does not.
    expect(readNamesBounded(dir, names.length, () => new Error("too wide"))).toEqual(["10", "9", "Alpha", "_x", "beta", "zeta", "éclair", "Ａ", "\u{1F600}"]);
  });

  // #1807: CI's light:verify saw `ENOENT: lstat '/proc/49222'` thrown from the opendir batch read when a
  // process exited mid-walk. The same throw is injected on a real directory. MEASURED here: the opendir
  // path rejects, readNamesVolatile returns every name and never touches the opendir read.
  it("readNamesVolatile lists names without the per-entry lstat that vanishing entries break (#1807)", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-volatile-"));
    dirs.push(dir);
    const names = ["100", "200", "300", "self"];
    for (const n of names) writeFileSync(join(dir, n), "");
    const vanished = Object.assign(new Error("ENOENT: no such file or directory, lstat '/proc/200'"), { code: "ENOENT" });
    const reads = vi.spyOn(Dir.prototype, "readSync").mockImplementation(() => { throw vanished; });
    expect(() => readNamesBounded(dir, 10, () => new Error("too wide"))).toThrow("ENOENT");
    expect(readNamesVolatile(dir, 10, () => new Error("too wide"))).toEqual(names);
    expect(reads).toHaveBeenCalledTimes(1);
    expect(() => readNamesVolatile(dir, names.length - 1, () => new Error("too wide"))).toThrow("too wide");
  });

  it("keeps dangling links as names and follows nothing", () => {
    const dir = plantTarget();
    expect(readNamesBounded(join(dir, "src"), DIRECTORY_ENTRY_LIMIT, () => new Error("too wide"))).toEqual(
      ["cycle-a", "cycle-b", "missing.env", "missing.ts", "real.ts", "through-a-file"],
    );
  });

  it("refuses a wide directory at the source-sentinel and source-copy plan boundaries, with each boundary's reason (the other sites: see src/disposable-target.test.ts #1441)", async () => {
    const dir = wide();
    await expect(captureSourceSentinel(dir, { maxDirectoryEntries: LIMIT })).rejects.toMatchObject({ code: "source-limit" });
    const scratch = mkdtempSync(join(tmpdir(), "harvey-wide-dest-"));
    dirs.push(scratch);
    expect(() => copyFilteredSourceTreeVerified(dir, scratch, () => true, undefined, { maxDirectoryEntries: LIMIT })).toThrow(/per-directory enumeration limit/);
    // The ordinary shape still passes under the same small bound.
    const narrow = mkdtempSync(join(tmpdir(), "harvey-narrow-"));
    dirs.push(narrow);
    writeFileSync(join(narrow, "a.ts"), "export const a = 1;\n");
    await expect(captureSourceSentinel(narrow, { maxDirectoryEntries: LIMIT })).resolves.toMatchObject({ entries: 2 });
    const dest = mkdtempSync(join(tmpdir(), "harvey-narrow-dest-"));
    dirs.push(dest);
    expect(copyFilteredSourceTreeVerified(narrow, dest, () => true, undefined, { maxDirectoryEntries: LIMIT }).fileCount).toBe(1);
  });
});

describe("M1-EXT-00 counts the links every walk now skips (#1451 residual)", () => {
  it("names a source-extension dangling link rather than letting it vanish between present and loaded", () => {
    const dir = plantTarget();
    const [finding] = checkUnreadSourceExtensions(dir, []);
    expect(finding?.evidence).toContain("committed symlink(s) with a source extension whose target does not resolve");
  });

  it("says nothing when the unresolvable links are not source-like", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-dangling-"));
    dirs.push(dir);
    writeFileSync(join(dir, "a.ts"), "export const a = 1;\n");
    symlinkSync("../nowhere", join(dir, ".env"));
    expect(checkUnreadSourceExtensions(dir, ["a.ts"])).toEqual([]);
  });
});

describe("the gate (#1451)", () => {
  it("reports every raw statSync call and points at the guard module", () => {
    const planted = [
      { path: "src/scan/new-detector.ts", text: "for (const e of readdirSync(d)) if (statSync(join(d, e)).isDirectory()) walk(e);\n" },
      { path: "src/scan/namespaced.ts", text: "if (fs.statSync(p).isFile()) read(p);\n" },
      // The shape with no statSync in it at all: names-only walk, then a read that throws.
      { path: "src/scan/names-only.ts", text: "for (const f of readdirSync(d)) if (f.endsWith('.sql')) readFileSync(join(d, f));\n" },
    ];
    const hits = findBannedStatSites(planted);
    expect(hits.map((h) => h.file)).toEqual([
      "src/scan/new-detector.ts", // readdirSync AND statSync on one line
      "src/scan/new-detector.ts",
      "src/scan/namespaced.ts",
      "src/scan/names-only.ts",
    ]);
  });

  // #1418: the shapes that were outside the ban while its comment said none existed.
  it("reports every async/enumerator shape newly in the ban, including a renamed import", () => {
    const planted = [
      { path: "src/a.ts", text: "import { readdir } from \"node:fs/promises\";\nconst n = (await readdir(d)).sort();\n" },
      { path: "src/b.ts", text: "import fs from \"node:fs\";\nfs.readdir(d, cb); await fs.promises.readdir(d);\n" },
      { path: "src/c.ts", text: "import { opendirSync, opendir } from \"node:fs\";\nopendirSync(d); await opendir(d);\n" },
      { path: "src/d.ts", text: "import { stat } from \"node:fs/promises\";\nif ((await stat(p)).isDirectory()) walk(p);\n" },
      { path: "src/e.ts", text: "import * as fsp from \"node:fs/promises\";\nawait fsp.stat(p); await fsp.readdir(d);\n" },
      { path: "src/f.ts", text: "import { readdir as list } from \"node:fs/promises\";\nawait list(d);\n" },
      // The callback form of the link-following stat, on a default and on a namespace import of node:fs (#1442).
      { path: "src/g.ts", text: "import fs from \"node:fs\";\nfs.stat(p, (err, info) => walk(info));\n" },
      { path: "src/h.ts", text: "import * as nfs from \"node:fs\";\nnfs.stat(p, cb);\n" },
    ];
    expect(findBannedStatSites(planted).map((h) => `${h.file}:${h.line}`)).toEqual([
      "src/a.ts:2", "src/b.ts:2", "src/b.ts:2", "src/c.ts:2", "src/c.ts:2", "src/d.ts:2", "src/e.ts:2", "src/e.ts:2", "src/f.ts:2", "src/g.ts:2", "src/h.ts:2",
    ]);
  });

  it("does not fire on lstatSync, on a mention in a comment, on an open FileHandle's stat, or on the guard module itself", () => {
    const benign = [
      { path: "src/scan/a.ts", text: "if (lstatSync(p).isSymbolicLink()) skip(p);\n" },
      { path: "src/scan/b.ts", text: "// a bare statSync(p).isDirectory() throws on a dangling link\nconst s = \"statSync(x)\";\n" },
      { path: "src/scan/c.ts", text: "const handle = await open(p, O_NOFOLLOW); const info = await handle.stat();\n" },
      // A stat on something that is not the fs module, even when fs is imported in the same file.
      { path: "src/scan/d.ts", text: "import fs from \"node:fs\";\nconst info = await handle.stat(); cache.stat(p); fs.lstat(p, cb);\n" },
      { path: GUARD_MODULE, text: "export const s = statSync(p, { throwIfNoEntry: false });\nopendirSync(d);\n" },
    ];
    expect(findBannedStatSites(benign)).toEqual([]);
  });

  it("holds over the real tree, and the tree it swept is not empty", () => {
    const paths = discoverSourceFiles(REPO_ROOT);
    expect(paths.length).toBeGreaterThan(100);
    expect(paths).toContain(GUARD_MODULE);
    expect(findBannedStatSites(readSourceFiles(REPO_ROOT, paths))).toEqual([]);
  });

  // GitLab #3378: Harvey uses one real-path call everywhere.
  it("reports every spelling of a real-path call that is not the native one", () => {
    const planted = [
      { path: "src/a.ts", text: "import { realpathSync } from \"node:fs\";\nrealpathSync(p);\n" },
      { path: "src/b.ts", text: "import { realpathSync as real } from \"node:fs\";\n[p].map(real);\n" },
      { path: "src/c.mjs", text: "import fs from \"node:fs\";\nfs.realpathSync(p);\n" },
      { path: "src/d.ts", text: "import { realpath } from \"node:fs\";\nrealpath(p, done);\n" },
      { path: "src/e.ts", text: "import * as fs from \"node:fs\";\nfs.realpath(p, done);\n" },
      { path: "src/f.ts", text: "const script = `\nconst x = fs.realpathSync(p);\n`;\n" },
    ];
    expect(findNonNativeRealpathSites(planted).map((site) => site.file)).toEqual(["src/a.ts", "src/b.ts", "src/c.mjs", "src/d.ts", "src/e.ts", "src/f.ts"]);
    const native = [{ path: "src/g.ts", text: "import { realpathSync } from \"node:fs\";\nimport { realpath } from \"node:fs/promises\";\nrealpathSync.native(p); await realpath(p); // realpathSync(p)\n" }];
    expect(findNonNativeRealpathSites(native)).toEqual([]);
  });

  it("finds no real-path call over the real tree that is not the native one", () => {
    expect(findNonNativeRealpathSites(readSourceFiles(REPO_ROOT, discoverSourceFiles(REPO_ROOT).filter((path) => !/\.test\.[cm]?[jt]sx?$|(^|\/)__tests__\//.test(path))))).toEqual([]);
  });

  it("bans the tokens it says it bans, and not lstatSync", () => {
    expect([...BANNED]).toEqual(["statSync", "stat", "readdirSync", "readdir", "opendirSync", "opendir"]);
  });

  // The check that replaces the prose population that decayed: every UNBANNED row's claim is
  // re-derived from the tree on every run.
  it("every UNBANNED row's claimed population matches the real tree", () => {
    const files = readSourceFiles(REPO_ROOT, discoverSourceFiles(REPO_ROOT));
    expect(populationDrift(files)).toEqual([]);
  });

  it("population drift fires in both directions", () => {
    const zeroGained = [{ path: "src/x.ts", text: "import { statfsSync } from \"node:fs\";\nstatfsSync(p);\nrealpathSync(p); await realpath(p); await statfs(p);\n" }];
    expect(populationDrift(zeroGained).map((row) => row.token)).toEqual(["statfsSync"]);
    const nonzeroLost = [{ path: "src/x.ts", text: "export const a = 1;\n" }];
    expect(populationDrift(nonzeroLost).map((row) => row.token)).toEqual(["statfs", "realpathSync", "realpath"]);
    // realpathSync.native counts as realpathSync.
    const native = [{ path: "src/x.ts", text: "realpathSync.native(p); await realpath(p); await statfs(p);\n" }];
    expect(populationDrift(native)).toEqual([]);
    expect(unbannedPopulations(native).map((row) => [row.token, row.measured])).toEqual(UNBANNED.map((row) => [row.token, row.token.startsWith("realpath") || row.token === "statfs" ? 1 : 0]));
  });
});

// GitLab #4294: Linux keeps any byte but `/` and NUL in a name; APFS takes only UTF-8 names.
describe.skipIf(process.platform !== "linux")("omitUndecodableNames (GitLab #4294)", () => {
  it("leaves such an entry out of every listing below the folder and hands it over, and lists it again nowhere else", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-fs-walk-name-"));
    mkdirSync(join(root, "in"));
    mkdirSync(join(root, "beside"));
    for (const folder of ["in", "beside"]) writeFileSync(Buffer.concat([Buffer.from(`${join(root, folder)}/n`), Buffer.from([0xff])]), "x");
    const seen: string[] = [];
    omitUndecodableNames(join(root, "in"), (path) => seen.push(path));
    expect(readEntriesSafe(join(root, "in")).entries).toEqual([]);
    expect(readEntriesSafe(join(root, "beside")).entries.map((entry) => entry.name)).toEqual(["n\ufffd"]);
    expect(seen).toEqual([join(root, "in", "n\ufffd")]);
    rmSync(root, { recursive: true, force: true });
  });
});

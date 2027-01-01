// GitLab#4079: a repository under 1 MB held a scan for minutes, because every walk followed each of its links through a
// chain of targets thousands of path steps long. The rows count the calls that follow a link, not the time they take.

import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

// Every node:fs call is seen, by any spelling of the path: whether it goes through one of the over-long links a row made is
// judged by walking the path's own steps and knowing each such link by its inode. lstat, readlink and removal act on the
// last name itself, so for those only the steps before it count.
const calls = vi.hoisted(() => ({ on: false, follow: [] as string[], lstats: [] as string[], read: 0, costly: new Set<string>() }));
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const identity = (path: string): { id: string; link: boolean } | undefined => {
    try {
      const own = actual.lstatSync(path, { bigint: true });
      return { id: `${own.dev}:${own.ino}`, link: own.isSymbolicLink() };
    } catch {
      return undefined;
    }
  };
  const throughCostly = (path: string, last: boolean): boolean => {
    for (let slash = path.indexOf("/", 1); ; slash = path.indexOf("/", slash + 1)) {
      if (slash === -1 && !last) return false;
      const own = identity(slash === -1 ? path : path.slice(0, slash));
      // Nothing is followed past a step that is not there.
      if (!own) return false;
      if (own.link && calls.costly.has(own.id)) return true;
      if (slash === -1) return false;
    }
  };
  const acting = new Set(["lstatSync", "readlinkSync", "unlinkSync", "rmSync", "renameSync"]);
  const seen = <F extends (...args: never[]) => unknown>(name: string, real: F): F =>
    ((...args: Parameters<F>) => {
      const [first] = args as unknown as [unknown];
      if (calls.on && (typeof first === "string" || Buffer.isBuffer(first))) {
        const path = String(first);
        if (name === "lstatSync" || name === "readlinkSync") calls.read++;
        // Copied: a slice would keep the whole of a long path.
        if (name === "lstatSync") calls.lstats.push(Buffer.from(path.slice(0, 400)).toString());
        if (calls.costly.size > 0 && throughCostly(path, !acting.has(name))) calls.follow.push(`${name} ${path.slice(0, 400)}`);
      }
      return real(...args);
    }) as F;
  const mocked: Record<string, unknown> = { ...actual };
  for (const [name, value] of Object.entries(actual)) {
    // symlinkSync's first argument is the target it writes, not a path it follows.
    if (name.endsWith("Sync") && name !== "symlinkSync" && typeof value === "function") mocked[name] = seen(name, value as (...args: never[]) => unknown);
  }
  mocked.realpathSync = Object.assign(seen("realpathSync", actual.realpathSync), { native: seen("realpathSync.native", actual.realpathSync.native) });
  return { ...mocked, default: mocked };
});

const { isCostlyLink, LINK_STEP_LIMIT, listingSpeller, readBytesInside, readEntriesSafe, readRecursiveSafe, statSafe } = await import("./fs-walk.js");
const { resolveScanScope, unheldByCopy } = await import("./scan/scan-scope.js");
const { checkUnreadWorkflows } = await import("./scan/gha-permissions.js");
const { discoverWorkspaceInventory } = await import("./workspaces.js");
const { gapsInTarget } = await import("./quality-scan.js");
const { checkUnassessedAliases } = await import("./scan/path-identity-coverage.js");
const { productSourceInventoryForTarget } = await import("./source-inventory.js");
const { outwardKnipLinks, costlyLinkRefusal } = await import("./scan/knip-sandbox.js");
const { lonePackageTree } = await import("./sbom.js");
const { redactHeldKeepingNames } = await import("./audit-runners.js");
const { realPathOf } = await import("./client-sandbox.js");
const { createAuditReplayBinding } = await import("./audit-replay.js");
const { prepareVitalsRun } = await import("./vitals-history.js");
const { runJscpd } = await import("./scan/duplication.js");
const { detectCustomAuth } = await import("./pentest/custom-auth.js");
const { detectAppEnvKeys } = await import("./pentest/live-standup.js");
const { clientSurfaceFindings, surveyClientSurface } = await import("./pentest/client-surface.js");
const { discoverProfile } = await import("./pentest/discovery.js");
const { discoverSchemaFiles, readRepoLayout } = await import("./dynamic-validate.js");
const { discoverJourneyInventory } = await import("./journey-discovery.js");

const made: string[] = [];
const temporary = (): string => {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-link-chain-")));
  made.push(dir);
  return dir;
};
afterAll(() => {
  for (const dir of made) rmSync(dir, { recursive: true, force: true });
});

// `./` costs a step and reaches nowhere, so a target is as long as a row needs and still resolves.
const padded = (steps: number, to: string): string => "./".repeat(steps) + to;
/** Marks a link a row made as one no call may follow. */
const costly = (path: string): void => {
  const own = lstatSync(path, { bigint: true });
  calls.costly.add(`${own.dev}:${own.ino}`);
};
const longLink = (target: string, path: string): void => {
  symlinkSync(target, path);
  costly(path);
};

/** `count` folder links into a chain of three links of 150 steps each, so no one target is over the limit. */
function hostileTarget(count: number): string {
  const root = temporary();
  for (const folder of ["src/real", "chain", "links"]) mkdirSync(join(root, folder), { recursive: true });
  writeFileSync(join(root, "package.json"), '{"name":"x"}\n');
  writeFileSync(join(root, "src/real/a.ts"), "export const a = 1;\n");
  longLink(padded(150, "l1"), join(root, "chain/l0"));
  longLink(padded(150, "l2"), join(root, "chain/l1"));
  // 151 steps of its own, so it is followed like any link.
  symlinkSync(padded(150, "../src/real"), join(root, "chain/l2"));
  for (let i = 0; i < count; i++) longLink("../chain/l0", join(root, `links/k${i}`));
  return root;
}

const counted = <T>(run: () => T): { result: T; follow: string[]; read: number; lstats: string[] } => {
  calls.follow.length = 0;
  calls.lstats.length = 0;
  calls.read = 0;
  calls.on = true;
  try {
    const result = run();
    return { result, follow: [...calls.follow], read: calls.read, lstats: [...calls.lstats] };
  } finally {
    calls.on = false;
  }
};

describe("a link is judged by the steps its whole chain takes (GitLab#4079)", () => {
  const at = (make: (root: string) => string): boolean => {
    const root = temporary();
    mkdirSync(join(root, "d/e"), { recursive: true });
    writeFileSync(join(root, "d/e/f.ts"), "");
    return isCostlyLink(join(root, make(root)));
  };
  const link = (root: string, name: string, target: string): string => {
    symlinkSync(target, join(root, name));
    return name;
  };

  it("counts every step of every target on the way", () => {
    expect(at((root) => link(root, "one", padded(LINK_STEP_LIMIT, "d")))).toBe(true);
    expect(at((root) => link(root, "one", padded(LINK_STEP_LIMIT - 1, "d")))).toBe(false);
    expect(at((root) => (link(root, "two", padded(200, "d")), link(root, "one", padded(100, "two"))))).toBe(true);
    // A link inside a target, not at its end.
    expect(at((root) => (link(root, "mid", padded(250, "d")), link(root, "one", "mid/e/f.ts")))).toBe(false);
    expect(at((root) => (link(root, "mid", padded(250, "d")), link(root, "one", padded(10, "mid/e/f.ts"))))).toBe(true);
    // An absolute target starts again at the top.
    expect(at((root) => link(root, "one", join(root, "d", "e", "f.ts")))).toBe(false);
  });

  it("leaves `..` from the real folder, not from the spelling the link was reached by", () => {
    const root = temporary();
    mkdirSync(join(root, "deep/er/holder"), { recursive: true });
    writeFileSync(join(root, "deep/er/x"), "");
    symlinkSync("deep/er/holder", join(root, "alias"));
    symlinkSync(padded(250, "x"), join(root, "deep/er/long"));
    // Read from `alias`'s own folder, `../long` names nothing; the system follows it from `deep/er/holder`.
    symlinkSync("../long", join(root, "deep/er/holder/up"));
    symlinkSync(padded(5, "../long"), join(root, "deep/er/holder/far"));
    expect(isCostlyLink(join(root, "alias/far"))).toBe(true);
    expect(isCostlyLink(join(root, "alias/up"))).toBe(false);
  });

  it("is not asked of what is not a link, and leaves a loop or a missing target to the system", () => {
    expect(at(() => "d")).toBe(false);
    expect(at(() => "absent")).toBe(false);
    expect(at((root) => link(root, "self", "self"))).toBe(false);
    expect(at((root) => link(root, "gone", "nowhere/at/all"))).toBe(false);
    const root = temporary();
    symlinkSync("b", join(root, "a"));
    symlinkSync("a", join(root, "b"));
    expect(statSafe(join(root, "a"))).toBeUndefined();
  });
});

describe("no walk follows a link whose chain is too long (GitLab#4079)", () => {
  let root = "";
  beforeAll(() => {
    root = hostileTarget(12);
  });
  const names = (count: number): string[] => Array.from({ length: count }, (_, i) => `k${i}`).sort();

  it("lists the links as not followed, with no call that follows one", () => {
    const { result, follow } = counted(() => readEntriesSafe(join(root, "links")));
    expect(result.entries).toEqual([]);
    expect([...result.costly].sort()).toEqual(names(12));
    expect([...result.dangling].sort()).toEqual(names(12));
    expect(follow).toEqual([]);
  });

  it("reads each link a fixed number of times, so the work grows with the links and no faster", () => {
    const read = (count: number): number => {
      const tree = hostileTarget(count);
      return counted(() => readRecursiveSafe(tree)).read;
    };
    const [small, large] = [read(20), read(80)];
    expect(small).toBeGreaterThan(0);
    expect(large - small).toBe(((small - read(10)) / 10) * 60);
  });

  // 522-R4-1: a name the inventory leaves out is still a link TypeScript's own listing would follow.
  it("keeps TypeScript's own listing off such links, whatever they are named", () => {
    const { sys } = createRequire(import.meta.url)("typescript") as typeof import("typescript");
    for (const name of [".pnpm", "node_modules"]) {
      // The chain is among installed packages, which no walk lists, so the named links are the only ones it meets.
      const tree = temporary();
      for (const folder of ["src/real", "node_modules/chain"]) mkdirSync(join(tree, folder), { recursive: true });
      writeFileSync(join(tree, "package.json"), '{"name":"x"}\n');
      writeFileSync(join(tree, "src/real/a.ts"), "export const a = 1;\n");
      writeFileSync(join(tree, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
      longLink(padded(150, "l1"), join(tree, "node_modules/chain/l0"));
      longLink(padded(150, "../../src/real"), join(tree, "node_modules/chain/l1"));
      for (let i = 0; i < 3; i++) {
        mkdirSync(join(tree, `d${i}`));
        longLink("../node_modules/chain/l0", join(tree, `d${i}/${name}`));
      }
      writeFileSync(join(tree, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "out" }, include: ["src/**/*", ...[0, 1, 2].map((i) => `d${i}/${name}/**/*`)] }));
      const compiler = vi.spyOn(sys, "readDirectory");
      try {
        const { follow } = counted(() => productSourceInventoryForTarget(tree));
        expect(follow, name).toEqual([]);
        expect(compiler, name).not.toHaveBeenCalled();
      } finally {
        compiler.mockRestore();
      }
    }
  });

  it("still follows a short link", () => {
    const tree = hostileTarget(1);
    symlinkSync("../src/real", join(tree, "links/short"));
    expect(readRecursiveSafe(tree)).toContain("links/short/a.ts");
  });

  it("leaves them out of the scratch copy and the inventory, and names each with the reason in M1-ALIAS-00", () => {
    for (const tracked of [false, true]) {
      const tree = hostileTarget(3);
      if (tracked) {
        execFileSync("git", ["init", "-q"], { cwd: tree });
        execFileSync("git", ["add", "-A"], { cwd: tree });
      }
      const { result: scope, follow } = counted(() => resolveScanScope(tree));
      try {
        expect(follow).toEqual([]);
        expect(scope.unassessedAliases.map((alias) => alias.path).filter((path) => path.startsWith("links/")).sort()).toEqual(["links/k0", "links/k1", "links/k2"]);
        const [row] = checkUnassessedAliases(scope.unassessedAliases);
        expect(row!.id).toBe("M1-ALIAS-00");
        expect(row!.evidence).toContain(`links/k0 (`);
        expect(row!.evidence).toContain(`longer than ${LINK_STEP_LIMIT} path steps`);
        expect(productSourceInventoryForTarget(tree).excludedDirectoryFor("links/k0/a.ts")).toBeDefined();
      } finally {
        scope.cleanup();
      }
    }
  });

  it("keeps an output folder such a link leads into as source, for a folder link and for a file link", () => {
    for (const [from, to, file] of [["src/gen", "../out/gen", "out/gen/handler.ts"], ["src/gen.ts", "../out/gen.ts", "out/gen.ts"]] as const) {
      const tree = temporary();
      mkdirSync(join(tree, "src"), { recursive: true });
      mkdirSync(join(tree, "out/gen"), { recursive: true });
      writeFileSync(join(tree, "package.json"), '{"name":"x"}\n');
      writeFileSync(join(tree, "src/a.ts"), "export const a = 1;\n");
      writeFileSync(join(tree, file), "export const handler = 1;\n");
      writeFileSync(join(tree, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "out" }, include: ["src/**/*"] }));
      // Without the link the file is taken for compiler output.
      expect(productSourceInventoryForTarget(tree).excludedDirectoryFor(file)).toBeDefined();
      longLink(padded(300, to), join(tree, from));
      expect(productSourceInventoryForTarget(tree).excludedDirectoryFor(file), from).toBeUndefined();
    }
  });

  it("does not let a tsconfig's include patterns walk into them", () => {
    const tree = hostileTarget(3);
    writeFileSync(join(tree, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "out" }, include: ["**/*"] }));
    const { follow } = counted(() => productSourceInventoryForTarget(tree));
    expect(follow).toEqual([]);
  });

  it("does not let them list through a link that leads outside, once a costly link is in the tree (GitLab#4094)", () => {
    const tree = hostileTarget(1);
    const outside = temporary();
    writeFileSync(join(outside, "b.ts"), "export const b = 1;\n");
    symlinkSync(outside, join(tree, "links/away"));
    writeFileSync(join(tree, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "out" }, include: ["**/*"] }));
    const { follow } = counted(() => productSourceInventoryForTarget(tree));
    expect(follow.filter((call) => /^(readdir|opendir)Sync /.test(call))).toEqual([]);
  });

  it("does not follow one to spell a path, or to read a file", () => {
    const spelled = counted(() => listingSpeller(root)("links/k0/a.ts"));
    expect(spelled.result).toBe("links/k0/a.ts");
    expect(spelled.follow).toEqual([]);
    const read = counted(() => {
      expect(() => readBytesInside(root, join(root, "links/k0"))).toThrow(/link chain is longer than/);
      // And where the link is a folder on the way to the file.
      expect(() => readBytesInside(root, join(root, "links/k0/a.ts"))).toThrow(/link chain is longer than/);
    });
    expect(read.follow).toEqual([]);
  });

  it("does not ask what one leads to when proving a lone package, and counts one among installed packages as a folder", () => {
    const tree = hostileTarget(3);
    const lone = counted(() => lonePackageTree(tree));
    expect(lone).toMatchObject({ result: true, follow: [] });
    mkdirSync(join(tree, "node_modules"));
    symlinkSync("../links/k0", join(tree, "node_modules/p"));
    longLink(padded(300, "../src/real/a.ts"), join(tree, "node_modules/q"));
    expect(lonePackageTree(tree)).toBe(false);
  });

  it("does not follow one that a text cites, when a held value makes the redactor look the citations up", () => {
    const tree = hostileTarget(3);
    const held = ["postgresqlprobe"];
    writeFileSync(join(tree, "src/real/postgresqlprobe.ts"), "export const postgresqlprobeClient = 1;\n");
    longLink(padded(300, "../src/real/a.ts"), join(tree, "links/postgresqlprobe.ts"));
    const cited = Array.from({ length: 40 }, (_, i) => {
      longLink(padded(300, "../src/real/a.ts"), join(tree, `links/f${i}.ts`));
      return `Source alias links/f${i}.ts was not followed, nor links/k0/a.ts`;
    }).join("\n");
    // An ordinary cited file still vouches for the identifier it holds, and keeps its own name.
    const ordinary = "see src/real/postgresqlprobe.ts for postgresqlprobeClient";
    expect(redactHeldKeepingNames(ordinary, tree, held)).toBe(ordinary);
    const { result, follow } = counted(() => redactHeldKeepingNames(`${cited}\n${ordinary}\nlinks/postgresqlprobe.ts`, tree, held));
    expect(follow).toEqual([]);
    expect(result).toContain(`${cited}\n${ordinary}\n`);
    // Where an over-long link leads is not asked, so the held word in its name is hidden.
    expect(result.split("\n").at(-1)).not.toContain("postgresqlprobe");
  });

  it("asks no real path of one in the shared resolver, the replay snapshot or the Vitals copy", () => {
    const tree = hostileTarget(3);
    expect(counted(() => realPathOf(join(tree, "links/k0")))).toMatchObject({ result: undefined, follow: [] });
    const replay = counted(() => {
      expect(() => createAuditReplayBinding(tree, {})).toThrow(/link chain is longer than/);
    });
    expect(replay.follow).toEqual([]);
    for (const tracked of [false, true]) {
      const target = hostileTarget(3);
      if (tracked) {
        const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: target, stdio: "ignore" });
        git("init", "-q");
        git("add", "-A");
        git("commit", "-qm", "fixture");
      }
      const { result, follow } = counted(() => prepareVitalsRun({ targetDir: target, cacheRoot: temporary(), toolVersion: "0.2.0" }));
      try {
        expect(follow).toEqual([]);
        expect(JSON.stringify(result), `tracked ${tracked}`).toContain(`longer than ${LINK_STEP_LIMIT} path steps`);
      } finally {
        result.cleanup();
      }
    }
  });

  it("lists one that is a credential-named file as before, without asking where it leads", () => {
    const tree = temporary();
    for (const folder of ["lib", "config", "links"]) mkdirSync(join(tree, folder));
    const keys = Array.from({ length: 12 }, (_, i) => `export const k${i} = "Qm7vRt9xKp${i}";`).join("\n");
    writeFileSync(join(tree, "lib/a.ts"), `// one\nexport const lead = 1;\n${keys}\n`);
    writeFileSync(join(tree, "lib/b.ts"), `// two\n${keys}\n`);
    writeFileSync(join(tree, "links/target.ts"), "export const one = 1;\n");
    longLink(padded(300, "../links/target.ts"), join(tree, "config/secrets.ts"));
    const { result, follow } = counted(() => runJscpd(tree, { timeoutMs: 60_000, sourceFileCount: () => 3 }));
    expect(result.credentialFilesInTarget).toEqual(["config/secrets.ts"]);
    expect(follow.filter((call) => call.includes("config/secrets.ts"))).toEqual([]);
  });

  it("counts them as links knip must not be run over", () => {
    const { result, follow } = counted(() => outwardKnipLinks(root, root));
    expect(result.filter((path) => path.startsWith(`links${sep}`))).toHaveLength(12);
    expect(follow).toEqual([]);
    expect(costlyLinkRefusal(result)).toContain(`longer than ${LINK_STEP_LIMIT} path steps`);
  });
});

describe("one long link costs one judgement, whatever names it (GitLab#4079)", () => {
  const HELD = "postgresqlprobe";

  // A seeded generator, so a failing tree is the same tree every run.
  const random = (seed: number) => (below: number): number => {
    seed = (seed * 48_271) % 2_147_483_647;
    return seed % below;
  };

  it("never follows one, and looks at no more than the entries and the text call for, in one redaction and one discovery", () => {
    for (const seed of [7, 1009]) {
      const pick = random(seed);
      const tree = hostileTarget(20 + pick(10));
      let entries = 30 + 2 * (20 + 10);
      // A deep real folder.
      const deep = `src/${"d/".repeat(120 + pick(40))}`;
      mkdirSync(join(tree, deep), { recursive: true });
      writeFileSync(join(tree, deep, `${HELD}.ts`), `export const ${HELD}Client = 1;\n`);
      entries += deep.split("/").length;
      // A link just under the limit, met under as many names as there are short links to its folder.
      mkdirSync(join(tree, "hub/d"), { recursive: true });
      mkdirSync(join(tree, "alias"));
      symlinkSync(`${"d/../".repeat(LINK_STEP_LIMIT / 2 - 4)}../src/real/a.ts`, join(tree, "hub/near.ts"));
      const aliases = 180 + pick(40);
      for (let i = 0; i < aliases; i++) symlinkSync("../hub", join(tree, `alias/a${i}`));
      entries += aliases;
      writeFileSync(join(tree, "package.json"), JSON.stringify({ name: "x", workspaces: ["links/*", "links/k0", "links/k1/inner", "alias/a0", `links/${"x/".repeat(200)}y`] }));

      const text = [
        ...Array.from({ length: 5 }, (_, i) => `src/gone${i}-${pick(1000)}/${"x/".repeat(10_000)}${HELD}.ts`),
        ...Array.from({ length: 200 }, () => `${deep}${HELD}.ts`),
        ...Array.from({ length: aliases }, (_, i) => `alias/a${i}/near.ts`),
        ...Array.from({ length: 20 }, () => `links/k${pick(20)}/a.ts`),
        ...Array.from({ length: 20 }, () => `links/k${pick(20)}`),
        `chain/l0/${HELD}.ts`,
      ].join("\n");
      const redaction = counted(() => redactHeldKeepingNames(text, tree, [HELD]));
      const discovery = counted(() => discoverWorkspaceInventory(tree));
      expect(redaction.follow).toEqual([]);
      expect(discovery.follow).toEqual([]);
      // A look per step past one that is absent, or a link judged again under each name, would pass this many times over.
      expect(redaction.read + discovery.read).toBeLessThanOrEqual(text.length / 50 + 20 * entries);
    }
  });

  it("looks at a long absent path as far as its first step that is not there", () => {
    const tree = hostileTarget(1);
    const { lstats } = counted(() => redactHeldKeepingNames(`src/gone/${"x/".repeat(10_000)}a.ts`, tree, [HELD]));
    expect(lstats.filter((path) => path.startsWith(join(tree, "src/gone"))).length).toBeLessThanOrEqual(3);
  });

  it("answers for one by every name its folder has, so a workflow behind a short link is still named", () => {
    const tree = temporary();
    mkdirSync(join(tree, "ci/workflows"), { recursive: true });
    writeFileSync(join(tree, "package.json"), '{"name":"x"}\n');
    writeFileSync(join(tree, "ci/real.yml"), "on: push\n");
    longLink(padded(300, "../real.yml"), join(tree, "ci/workflows/bad.yml"));
    symlinkSync("ci", join(tree, ".github"));
    const { result: scope, follow } = counted(() => resolveScanScope(tree));
    try {
      expect(follow).toEqual([]);
      const rows = checkUnreadWorkflows({ paths: [], readAdmittedText: () => undefined, admittedFileSize: () => undefined, unadmittedPaths: [], ...scope });
      expect(rows.map((row) => row.id)).toEqual(["M11-WORKFLOW-UNREAD-00"]);
      expect(rows[0]!.evidence).toContain(".github/workflows/bad.yml");
      expect(scope.unfollowedLinks.at(".github/workflows/bad.yml")?.reason).toContain(`longer than ${LINK_STEP_LIMIT} path steps`);
      // Listing every name of what is left out looks at the alias too, and does not follow it.
      const listing = counted(() => productSourceInventoryForTarget(tree).exclusionsByName());
      expect(listing.follow).toEqual([]);
      expect(listing.result.map((exclusion) => exclusion.path)).toContain(".github/workflows/bad.yml");
    } finally {
      scope.cleanup();
    }
  });

  it("does so from a workspace member too", () => {
    const tree = temporary();
    for (const folder of ["shared", "apps/a"]) mkdirSync(join(tree, folder), { recursive: true });
    writeFileSync(join(tree, "package.json"), '{"name":"x","workspaces":["apps/*"]}\n');
    writeFileSync(join(tree, "apps/a/package.json"), '{"name":"a"}\n');
    writeFileSync(join(tree, "shared/real.ts"), "export const a = 1;\n");
    for (const name of ["x.ts", "y", "tsconfig.json"]) longLink(padded(300, "real.ts"), join(tree, "shared", name));
    symlinkSync("../../shared", join(tree, "apps/a/vendor"));
    const { result: scope, follow } = counted(() => resolveScanScope(tree));
    try {
      expect(follow).toEqual([]);
      expect(unheldByCopy(scope).has("apps/a/vendor/x.ts")).toBe(true);
      const named = gapsInTarget(productSourceInventoryForTarget(tree), "apps/a/").named.map((gap) => gap.path);
      expect(named).toEqual(expect.arrayContaining(["apps/a/vendor/x.ts", "apps/a/vendor/y", "apps/a/vendor/tsconfig.json"]));
    } finally {
      scope.cleanup();
    }
  });

  it("names an over-long file link in the Vitals copy of a target that is not a git checkout", () => {
    const tree = temporary();
    const stand = temporary();
    mkdirSync(join(tree, "src"));
    writeFileSync(join(tree, "src/real.ts"), "export const a = 1;\n");
    writeFileSync(join(stand, "git_analysis.py"), "def is_source_file(path):\n    return path.endswith('.ts')\n");
    longLink(padded(300, "real.ts"), join(tree, "src/far.ts"));
    const { result, follow } = counted(() => prepareVitalsRun({ targetDir: tree, cacheRoot: temporary(), toolVersion: "0.2.0", vitalsScriptPath: join(stand, "vitals_cli.py") }));
    try {
      expect(follow).toEqual([]);
      expect(result.declinedLinks.map((link) => link.path)).toEqual(["src/far.ts"]);
    } finally {
      result.cleanup();
    }
  });

  it("asks no real path of a workspace folder a declaration names through one", () => {
    const tree = hostileTarget(300);
    writeFileSync(join(tree, "package.json"), JSON.stringify({ name: "x", workspaces: Array.from({ length: 300 }, (_, i) => `links/k${i}`) }));
    const { result, follow } = counted(() => discoverWorkspaceInventory(tree));
    expect(follow).toEqual([]);
    expect(result.packages.map((found) => found.dir)).toEqual(["."]);
  });

  it("writes the reason into an alias sentence in one place", () => {
    const source = readRecursiveSafe(join(process.cwd(), "src")).filter((path) => path.endsWith(".ts") && !path.endsWith(".test.ts"));
    const spelled = source.flatMap((path) => readFileSync(join(process.cwd(), "src", path), "utf8").split("\n")
      .filter((line) => line.includes("COSTLY_LINK_REASON") && /Source (directory )?alias /.test(line)).map(() => path));
    expect(spelled).toEqual(["source-links.ts"]);
  });

  // 522-S4-1: three readers sorted a refusal by its words, and none knew the new one. They ask `error.kind`.
  it("lets no reader of a refused file sort it by the words of its message", () => {
    const readers = ["src", "tools"].flatMap((root) => readRecursiveSafe(join(process.cwd(), root))
      .filter((path) => /\.(ts|mjs|js)$/.test(path) && !/\.test\.|node_modules/.test(path))
      .map((path) => ({ path: `${root}/${path}`, source: readFileSync(join(process.cwd(), root, path), "utf8") }))
      .filter((file) => file.source.includes("RefusedTargetFileError")));
    expect(readers.length).toBeGreaterThan(10);
    const tested = /\.(test|exec)\([^)]*message|message\??\.(includes|match|startsWith|endsWith|search|indexOf)\(|message\s*[!=]==/;
    // The words a refusal is written in.
    const refusal = /regular file|outside|larger than|link chain|too long|not read|not written/i;
    expect(readers.flatMap((file) => file.source.split("\n").filter((line) => tested.test(line) && refusal.test(line)).map((line) => `${file.path}: ${line.trim()}`))).toEqual([]);
  });
});

// A walk that takes only the entries it was given drops such a link without a word; these readers named or refused it before.
describe("each reader that names what it did not read names a link too long to follow (GitLab#4079)", () => {
  const ddl = (table: string): string => `CREATE TABLE public.${table} (\n id uuid PRIMARY KEY\n);\n`;
  const why = "its link chain is longer than 256 path steps";
  let tree = "";
  beforeAll(() => {
    const root = temporary();
    tree = join(root, "tree");
    const write = (path: string, text: string): void => {
      mkdirSync(join(root, path, ".."), { recursive: true });
      writeFileSync(join(root, path), text);
    };
    const linked = (path: string, to: string): void => {
      mkdirSync(join(tree, path, ".."), { recursive: true });
      symlinkSync(padded(300, `${"../".repeat(path.split("/").length)}${to}`), join(tree, path));
    };
    write("tree/package.json", '{"name":"x"}');
    write("tree/supabase/migrations/001.sql", ddl("aaa"));
    write("tree/app/api/items/route.ts", "export async function GET() {}\n");
    write("tree/lib/own.ts", "export const a = 1;\n");
    write("tree/ext/manifest.json", '{"name":"e"}');
    write("outside/002.sql", ddl("bbb"));
    write("outside/auth.ts", "export const a = 1;\n");
    write("outside/folder/route.ts", "export async function GET() {}\n");
    linked("supabase/migrations/002.sql", "outside/002.sql");
    linked("lib/auth_link.ts", "outside/auth.ts");
    linked("lib/folder_link", "outside/folder");
    linked("app/api/routes_link", "outside/folder");
    linked("ext/folder_link", "outside/folder");
  });

  it("in the pen test's auth, environment, route and client-surface readers", () => {
    const auth = detectCustomAuth(tree);
    expect(auth.reason).toContain("3 link(s) in the target were not followed");
    expect(auth.reason).toContain(`${why}, the most Harvey follows, so nothing was read through it): app/api/routes_link, lib/auth_link.ts, lib/folder_link`);
    const refused: { path: string; why: string }[] = [];
    detectAppEnvKeys(tree, tree, refused as never);
    expect(refused.map((one) => `${one.path.slice(tree.length + 1)} ${one.why.includes(why)}`).sort()).toEqual(["app/api/routes_link true", "lib/auth_link.ts true", "lib/folder_link true"]);
    expect(discoverProfile([join(tree, "app")], [], undefined, undefined, tree).unreadable).toEqual([expect.stringContaining(`app/api/routes_link (${why}`)]);
    const surface = surveyClientSurface({ name: "ext", path: join(tree, "ext") } as never, tree);
    expect(surface.longLinks).toEqual(["ext/folder_link"]);
    expect(surface.outsideLinks).toEqual([]);
    expect(clientSurfaceFindings(surface).map((finding) => finding.evidence).join()).toContain(why);
  });

  it("in the stand-up's layout, which does not apply a migrations folder that holds one", () => {
    const layout = readRepoLayout(tree);
    expect(layout.migrationDirs).toEqual([]);
    const said = (layout.refusedSources ?? []).join("\n");
    expect(said).toContain("supabase/migrations/002.sql (present, not read");
    expect(said).toContain("so supabase/migrations/ was not applied");
    for (const name of ["app/api/routes_link", "lib/folder_link", "ext/folder_link"]) expect(said).toContain(`${name} (present, not read: ${why}`);
    const refused: { text: string }[] = [];
    discoverSchemaFiles(tree, 3, { tree, refused: refused as never });
    expect(refused.map((one) => one.text).join("\n")).toContain(`lib/folder_link (present, not read: ${why}`);
  });

  it("in journey discovery", () => {
    const rows = discoverJourneyInventory(tree).observations.filter((row) => row.status === "not-assessed" && row.reason === "unfollowed-link");
    expect(rows.map((row) => row.scope)).toEqual(["app/api/routes_link, ext/folder_link, lib/auth_link.ts, lib/folder_link, supabase/migrations/002.sql"]);
  });
});

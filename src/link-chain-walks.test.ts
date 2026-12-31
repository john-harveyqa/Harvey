// GitLab#4079: a repository under 1 MB held a scan for minutes, because every walk followed each of its links through a
// chain of targets thousands of path steps long. The rows count the calls that follow a link, not the time they take.

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

// Every call naming a path under the target's `links/` folder or one of its two over-long chain links: the ones that
// follow a link, and the two
// that only read the link itself. `chain/l2` is 151 steps, so it is followed like any link.
const calls = vi.hoisted(() => ({ follow: [] as string[], read: 0 }));
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const hostile = (path: unknown): boolean => /[\\/](links[\\/]|chain[\\/]l[01]$|config[\\/]secrets\.ts$)/.test(String(path));
  const following = <F extends (...args: never[]) => unknown>(name: string, real: F): F =>
    ((...args: Parameters<F>) => {
      if (hostile(args[0])) calls.follow.push(`${name} ${String(args[0])}`);
      return real(...args);
    }) as F;
  const reading = <F extends (...args: never[]) => unknown>(real: F): F =>
    ((...args: Parameters<F>) => {
      if (hostile(args[0])) calls.read++;
      return real(...args);
    }) as F;
  const mocked = {
    ...actual,
    statSync: following("statSync", actual.statSync),
    openSync: following("openSync", actual.openSync),
    readdirSync: following("readdirSync", actual.readdirSync),
    opendirSync: following("opendirSync", actual.opendirSync),
    realpathSync: Object.assign(following("realpathSync", actual.realpathSync), { native: following("realpathSync.native", actual.realpathSync.native) }),
    lstatSync: reading(actual.lstatSync),
    readlinkSync: reading(actual.readlinkSync),
  };
  return { ...mocked, default: mocked };
});

const { isCostlyLink, LINK_STEP_LIMIT, listingSpeller, readBytesInside, readEntriesSafe, readRecursiveSafe, statSafe } = await import("./fs-walk.js");
const { resolveScanScope } = await import("./scan/scan-scope.js");
const { checkUnassessedAliases } = await import("./scan/path-identity-coverage.js");
const { productSourceInventoryForTarget } = await import("./source-inventory.js");
const { outwardKnipLinks, costlyLinkRefusal } = await import("./scan/knip-sandbox.js");
const { lonePackageTree } = await import("./sbom.js");
const { redactHeldKeepingNames } = await import("./audit-runners.js");
const { realPathOf } = await import("./client-sandbox.js");
const { createAuditReplayBinding } = await import("./audit-replay.js");
const { prepareVitalsRun } = await import("./vitals-history.js");
const { runJscpd } = await import("./scan/duplication.js");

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

/** `count` folder links into a chain of three links of 150 steps each, so no one target is over the limit. */
function hostileTarget(count: number): string {
  const root = temporary();
  for (const folder of ["src/real", "chain", "links"]) mkdirSync(join(root, folder), { recursive: true });
  writeFileSync(join(root, "package.json"), '{"name":"x"}\n');
  writeFileSync(join(root, "src/real/a.ts"), "export const a = 1;\n");
  symlinkSync(padded(150, "l1"), join(root, "chain/l0"));
  symlinkSync(padded(150, "l2"), join(root, "chain/l1"));
  symlinkSync(padded(150, "../src/real"), join(root, "chain/l2"));
  for (let i = 0; i < count; i++) symlinkSync("../chain/l0", join(root, `links/k${i}`));
  return root;
}

const counted = <T>(run: () => T): { result: T; follow: string[]; read: number } => {
  calls.follow.length = 0;
  calls.read = 0;
  const result = run();
  return { result, follow: [...calls.follow], read: calls.read };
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
      symlinkSync(padded(300, to), join(tree, from));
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
    });
    expect(read.follow).toEqual([]);
  });

  it("does not ask what one leads to when proving a lone package, and counts one among installed packages as a folder", () => {
    const tree = hostileTarget(3);
    const lone = counted(() => lonePackageTree(tree));
    expect(lone).toMatchObject({ result: true, follow: [] });
    mkdirSync(join(tree, "node_modules"));
    symlinkSync("../links/k0", join(tree, "node_modules/p"));
    symlinkSync(padded(300, "../src/real/a.ts"), join(tree, "node_modules/q"));
    expect(lonePackageTree(tree)).toBe(false);
  });

  it("does not follow one that a text cites, when a held value makes the redactor look the citations up", () => {
    const tree = hostileTarget(3);
    const held = ["postgresqlprobe"];
    writeFileSync(join(tree, "src/real/postgresqlprobe.ts"), "export const postgresqlprobeClient = 1;\n");
    symlinkSync(padded(300, "../src/real/a.ts"), join(tree, "links/postgresqlprobe.ts"));
    const cited = Array.from({ length: 40 }, (_, i) => {
      symlinkSync(padded(300, "../src/real/a.ts"), join(tree, `links/f${i}.ts`));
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
        // The scratch clone's own links are removed, so a later stat of where one stood finds nothing to follow.
        expect(follow.filter((call) => !(call.startsWith("statSync ") && call.includes("harvey-vitals-")))).toEqual([]);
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
    symlinkSync(padded(300, "../links/target.ts"), join(tree, "config/secrets.ts"));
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

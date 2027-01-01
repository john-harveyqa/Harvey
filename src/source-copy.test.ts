import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, constants, Dir, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync, type BigIntStats, type Stats } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { inspect } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readNamesSafe } from "./fs-walk.js";
import { assertVerifiedSourceProjection, copyFilteredSourceTree, copyFilteredSourceTreeVerified, type FolderLinkReplacement, SourceCopyError } from "./source-copy.js";
import { raceOnListing } from "./directory-race-test-support.js";

const hooks = vi.hoisted(() => ({
  beforeOpen: undefined as ((path: string, flags: string | number) => void) | undefined,
  afterRead: undefined as (() => void) | undefined,
  coarseFileTimestamps: false,
  unchangedMetadata: new Map<string, BigIntStats>(),
}));
vi.mock("node:fs", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs")>();
  const openSync: typeof original.openSync = (path, flags, mode) => {
    hooks.beforeOpen?.(String(path), flags);
    return original.openSync(path, flags, mode);
  };
  const readSync: typeof original.readSync = (...args: unknown[]) => {
    const count = Reflect.apply(original.readSync, original, args) as number;
    hooks.afterRead?.();
    return count;
  };
  const coarsen = <T extends Stats | BigIntStats>(info: T): T => {
    if (hooks.coarseFileTimestamps && info.isFile() && "mtimeNs" in info) {
      info.mtimeNs = 0n; info.ctimeNs = 0n;
    }
    return info;
  };
  const lstatSync: typeof original.lstatSync = (...args: unknown[]) => {
    const info = coarsen(Reflect.apply(original.lstatSync, original, args));
    return "mtimeNs" in info ? hooks.unchangedMetadata.get(String(args[0])) ?? info : info;
  };
  const fstatSync: typeof original.fstatSync = (...args: unknown[]) => coarsen(Reflect.apply(original.fstatSync, original, args));
  return { ...original, openSync, readSync, lstatSync, fstatSync };
});

const dirs: string[] = [];
const temp = () => { const dir = realpathSync(mkdtempSync(join(tmpdir(), "harvey-source-copy-"))); dirs.push(dir); return dir; };
afterEach(() => {
  vi.restoreAllMocks();
  hooks.beforeOpen = undefined; hooks.afterRead = undefined; hooks.coarseFileTimestamps = false;
  hooks.unchangedMetadata.clear();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("filtered source copies", () => {
  // GitLab #1800. Root reads mode-000 files, so this case is skipped there.
  it.skipIf(process.getuid?.() === 0)("skips an unreadable file only for a caller that reports it, and still fails loud for one that does not", () => {
    const root = temp(), dest = temp(), other = temp();
    writeFileSync(join(root, "ok.ts"), "ok");
    writeFileSync(join(root, "locked.sql"), "secret");
    chmodSync(join(root, "locked.sql"), 0);
    const seen: string[] = [];
    copyFilteredSourceTree(root, dest, () => true, undefined, (path) => seen.push(path));
    expect(seen).toEqual(["locked.sql"]);
    expect(readFileSync(join(dest, "ok.ts"), "utf8")).toBe("ok");
    expect(existsSync(join(dest, "locked.sql"))).toBe(false);
    expect(() => copyFilteredSourceTree(root, other, () => true)).toThrow(/EACCES/);
  });

  it.each([false, true])("rebases internal directory and file aliases without exposing excluded files (absolute %s)", (absolute) => {
    const root = temp(), dest = temp();
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src/live.ts"), "original");
    writeFileSync(join(root, "src/generated.js"), "generated");
    symlinkSync(absolute ? join(root, "src") : "src", join(root, "alias"));
    symlinkSync(absolute ? join(root, "src/live.ts") : "src/live.ts", join(root, "file.ts"));
    copyFilteredSourceTree(root, dest, (path) => path !== "src/generated.js");
    expect(existsSync(join(dest, "alias/generated.js"))).toBe(false);
    expect(realpathSync(join(dest, "alias/live.ts"))).toBe(realpathSync(join(dest, "src/live.ts")));
    expect(realpathSync(join(dest, "file.ts"))).toBe(realpathSync(join(dest, "src/live.ts")));
    writeFileSync(join(dest, "alias/live.ts"), "mutated");
    expect(readFileSync(join(dest, "file.ts"), "utf8")).toBe("mutated");
    expect(readFileSync(join(root, "src/live.ts"), "utf8")).toBe("original");
  });

  it("materializes an alias when its own exact exclusions differ from its target", () => {
    const root = temp(), dest = temp();
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src/live.ts"), "live");
    writeFileSync(join(root, "src/other.ts"), "other");
    symlinkSync("src", join(root, "alias"));
    copyFilteredSourceTree(root, dest, (path) => path !== "alias/other.ts");
    expect(lstatSync(join(dest, "alias")).isDirectory()).toBe(true);
    expect(existsSync(join(dest, "alias/other.ts"))).toBe(false);
    expect(readFileSync(join(dest, "alias/live.ts"), "utf8")).toBe("live");
    expect(readFileSync(join(dest, "src/other.ts"), "utf8")).toBe("other");
  });

  it("rejects external source aliases while leaving excluded dependency links to their separate mirror", () => {
    const root = temp(), dest = temp(), external = temp();
    writeFileSync(join(external, "live.ts"), "external");
    symlinkSync(external, join(root, "external"));
    symlinkSync(external, join(root, "node_modules"));
    expect(() => copyFilteredSourceTree(root, dest, (path) => path !== "node_modules")).toThrow(/source alias external.*outside/);
    expect(existsSync(join(dest, "external"))).toBe(false);
    expect(readFileSync(join(external, "live.ts"), "utf8")).toBe("external");
  });

  it("omits dangling and file-cycle aliases and rejects directory cycles before linking", () => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "live.ts"), "live");
    symlinkSync("missing.ts", join(root, "dangling.ts"));
    symlinkSync("cycle-b", join(root, "cycle-a"));
    symlinkSync("cycle-a", join(root, "cycle-b"));
    copyFilteredSourceTree(root, dest, () => true);
    expect(readFileSync(join(dest, "live.ts"), "utf8")).toBe("live");
    expect(existsSync(join(dest, "dangling.ts"))).toBe(false);
    expect(existsSync(join(dest, "cycle-a"))).toBe(false);
    symlinkSync(".", join(root, "cycle-dir"));
    expect(() => copyFilteredSourceTree(root, temp(), () => true)).toThrow(/cyclic source directory alias/);
  });

  // GitLab #2617: the refusal stays a refusal with the same message, and now names every staged link on a loop, so quick-scan
  // can disclose the loop instead of exiting with no output. Fails on main, whose error carries no links.
  describe("a directory-link loop is refused with every looping link named (#2617)", () => {
    const refusal = (build: (root: string) => void, tracked?: readonly string[], include: (path: string) => boolean = () => true): SourceCopyError & { loopLinks: readonly string[] } => {
      const root = temp();
      build(root);
      try {
        copyFilteredSourceTree(root, temp(), include, tracked);
      } catch (error) {
        if (error instanceof SourceCopyError && error.loopLinks !== undefined) return error as SourceCopyError & { loopLinks: readonly string[] };
        throw error;
      }
      throw new Error("the copy staged a tree that holds a directory-link loop");
    };
    const folders = (root: string, ...paths: string[]): void => { for (const path of paths) mkdirSync(join(root, path), { recursive: true }); };

    it("names both legs of the issue's two-step loop and the self link, with main's message", () => {
      const error = refusal((root) => {
        folders(root, "ignored", "linked");
        writeFileSync(join(root, "linked", "b.ts"), "b");
        symlinkSync(".", join(root, "ignored", "self"));
        symlinkSync("../linked", join(root, "ignored", "loop"));
        symlinkSync("../ignored", join(root, "linked", "back"));
      });
      expect(error).toBeInstanceOf(SourceCopyError);
      expect(error.message).toBe("Cannot stage cyclic source directory alias ignored/loop");
      expect(error.loopLinks).toEqual(["ignored/loop", "ignored/self", "linked/back"]);
    });

    // GitLab #2656: on a disk that folds letter case `src/l1 -> ../SRC` is `src` itself. The copy resolved it with JS realpath,
    // which keeps the spelling, so its link graph held a folder `SRC` and the cycle check compared strings that differ. Where
    // the disk does not fold case, `../SRC` names another folder, so there is no second spelling to resolve.
    const caseInsensitiveDisk = (() => {
      const probe = mkdtempSync(join(tmpdir(), "harvey-case-probe-"));
      try {
        writeFileSync(join(probe, "probe"), "");
        return existsSync(join(probe, "PROBE"));
      } finally {
        rmSync(probe, { recursive: true, force: true });
      }
    })();
    it.runIf(caseInsensitiveDisk)("names each link to src spelled in another letter case as on a loop (a case-insensitive disk only)", () => {
      const error = refusal((root) => {
        folders(root, "src");
        writeFileSync(join(root, "src", "a.ts"), "a");
        for (const [index, spelling] of ["SRC", "Src", "sRc", "srC"].entries()) symlinkSync(`../${spelling}`, join(root, "src", `l${index + 1}`));
      });
      expect(error.message).toBe("Cannot stage cyclic source directory alias src/l1");
      expect(error.loopLinks).toEqual(["src/l1", "src/l2", "src/l3", "src/l4"]);
    });
    // The same identity rule for Unicode normalization (GitLab #2656 criterion 4): a link spelled in NFC to a folder whose
    // name is stored in NFD, on a disk that matches the two forms (APFS does).
    const normalizationInsensitiveDisk = (() => {
      const probe = mkdtempSync(join(tmpdir(), "harvey-nfd-probe-"));
      try {
        writeFileSync(join(probe, "café"), "");
        return existsSync(join(probe, "café"));
      } finally {
        rmSync(probe, { recursive: true, force: true });
      }
    })();
    it("masks a value a loop link's name assigns (GitLab #2800)", () => {
      const value = "hunter2Zq9Xw7Lm4Tr6";
      const error = refusal((root) => {
        folders(root, "src");
        writeFileSync(join(root, "src", "a.ts"), "a");
        symlinkSync("../src", join(root, "src", `password=${value}`));
      });
      expect(error.loopLinks).toHaveLength(1);
      expect(error.loopLinks.join()).not.toContain(value);
    });
    it.runIf(normalizationInsensitiveDisk)("names a link to its own folder spelled in another Unicode normal form as on a loop (a normalization-insensitive disk only)", () => {
      const error = refusal((root) => {
        folders(root, "café");
        writeFileSync(join(root, "café", "a.ts"), "a");
        symlinkSync("../café", join(root, "café", "l1"));
      });
      expect(error.loopLinks).toEqual(["cafe%CC%81/l1"]);
    });

    it("names the links on the loop and not the product link that leads into it (the three-link shape)", () => {
      const error = refusal((root) => {
        folders(root, "src", "__fixtures__/p", "__fixtures__/q");
        writeFileSync(join(root, "__fixtures__", "p", "client.ts"), "client");
        symlinkSync("../__fixtures__/p", join(root, "src", "p"));
        symlinkSync("../q", join(root, "__fixtures__", "p", "lib"));
        symlinkSync("../p", join(root, "__fixtures__", "q", "z"));
      });
      expect(error.loopLinks).toEqual(["__fixtures__/p/lib", "__fixtures__/q/z"]);
    });

    // Several loops in one run, met in two orders: a loop met second, or entered first through a decoy, is still named.
    it.each([
      ["loops first", ["a/x:../b", "b/y:../a", "m/x:../n", "n/y:../m", "z/decoy:../n", "z/other:../q"]],
      ["decoy into the second loop first", ["0/in:../m", "0/other:../q", "m/x:../n", "n/y:../m", "s/x:../t", "t/y:../s"]],
    ])("names every loop of a tree with several, %s, and no decoy", (_order, links) => {
      const error = refusal((root) => {
        for (const spec of links) {
          const [path, target] = spec.split(":") as [string, string];
          folders(root, path.split("/")[0]!, target.replace("../", ""));
          symlinkSync(target, join(root, path));
        }
      });
      const looping = links.map((spec) => spec.split(":")[0]!).filter((path) => !/^(?:0|z)\//.test(path)).sort();
      expect(error.loopLinks).toEqual(looping);
    });

    it("names the spelling the copy meets a loop at while staging a link file by file", () => {
      const error = refusal((root) => {
        folders(root, "src");
        writeFileSync(join(root, "src", "live.ts"), "live");
        writeFileSync(join(root, "src", "other.ts"), "other");
        symlinkSync("..", join(root, "src", "up"));
        symlinkSync("src", join(root, "alias"));
      }, undefined, (path) => path !== "src/up" && path !== "alias/other.ts");
      expect(error.message).toBe("Cannot stage cyclic source directory alias alias/up/alias");
      expect(error.loopLinks).toEqual(["alias/up/alias"]);
    });

    it("adds no property to any other refusal, so no other caller sees a changed error", () => {
      const root = temp(), external = temp();
      symlinkSync(external, join(root, "external"));
      let refused: unknown;
      try { copyFilteredSourceTree(root, temp(), () => true); } catch (error) { refused = error; }
      expect(refused).toBeInstanceOf(SourceCopyError);
      expect(Object.keys(refused as object)).toEqual([]);
    });

    // GitLab !481 481-S1-1: an uncaught refusal is printed by Node's default inspection, and run-audit quotes that stderr
    // into client rows. The list is encoded and not enumerable, so no print carries a raw client-chosen name; the message
    // is main's, unchanged. Fails at 09671ac37, whose enumerable list held the raw names.
    it("keeps every looping link name out of any print of the refusal, and holds the names encoded", () => {
      const hostile = ["esc\u001b[31mred", "new\nline", "bidi‮evil", "iso⁦late", "<img src=x onerror=alert(1)>"];
      const error = refusal((root) => {
        folders(root, "a", "b");
        for (const name of hostile) symlinkSync("../b", join(root, "a", name));
        symlinkSync("../a", join(root, "b", "back"));
      });
      expect(error.message).toMatch(/^Cannot stage cyclic source directory alias a\//);
      expect(Object.keys(error)).toEqual([]);
      expect(error.loopLinks).toEqual(expect.arrayContaining(hostile.map((name) => `a/${encodeURIComponent(name)}`)));
      expect(error.loopLinks).toContain("b/back");
      const printed = [inspect(error), String(error), error.stack ?? ""].map((text) => text.split(error.message).join(""));
      for (const text of printed) for (const name of hostile) expect(text, JSON.stringify(name)).not.toContain(name);
    });

    it("stages, as before, a tracked link whose loop closes only through an untracked one", () => {
      const root = temp(), dest = temp();
      folders(root, "a", "zdir");
      writeFileSync(join(root, "zdir", "z.ts"), "z");
      symlinkSync("../zdir", join(root, "a", "back"));
      symlinkSync("../a", join(root, "zdir", "loop"));
      copyFilteredSourceTree(root, dest, () => true, ["a/back", "zdir/z.ts"]);
      expect(lstatSync(join(dest, "a", "back")).isSymbolicLink()).toBe(true);
      expect(existsSync(join(dest, "zdir", "loop"))).toBe(false);
    });

    it("names all 100 links of 50 loops among 50 decoy links", () => {
      const error = refusal((root) => {
        for (let index = 0; index < 50; index++) {
          folders(root, `l${index}`, `m${index}`, `d${index}`, `e${index}`);
          symlinkSync(`../m${index}`, join(root, `l${index}`, "fwd"));
          symlinkSync(`../l${index}`, join(root, `m${index}`, "back"));
          symlinkSync(`../e${index}`, join(root, `d${index}`, "decoy"));
        }
      });
      expect(error.loopLinks).toHaveLength(100);
      expect(error.loopLinks.some((path) => path.endsWith("/decoy"))).toBe(false);
    });
  });

  it("keeps tracked selection when a tracked alias points at an untracked target", () => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "live.ts"), "tracked");
    writeFileSync(join(root, "untracked.ts"), "untracked");
    symlinkSync(join(root, "untracked.ts"), join(root, "alias.ts"));
    copyFilteredSourceTree(root, dest, () => true, ["live.ts", "alias.ts"]);
    expect(readFileSync(join(dest, "live.ts"), "utf8")).toBe("tracked");
    expect(existsSync(join(dest, "alias.ts"))).toBe(false);
  });
});

// GitLab #1440 (operator ruling 2026-12-10): the legacy copy reads each directory no further than the per-directory
// bound the verified boundaries use. A wider directory is left out and handed to the caller to disclose, or, for a caller
// that passes no handler, refuses the copy. The bound is injected, so WIDTH only has to exceed it (3x, as in
// src/fs-walk.test.ts #1531). Two wide directories share one copy with narrow ones between them, in both orders, so one
// a verdict that leaked into a sibling would show.
describe("the legacy copy's per-directory bound (GitLab #1440)", () => {
  const LIMIT = 20;
  const WIDTH = LIMIT * 3;
  const REASON = `it holds more than ${LIMIT} entries, the per-directory enumeration bound; Harvey stopped reading it at the bound and left it out of the scratch copy, so no file beneath it was examined`;
  const fill = (dir: string, count: number): void => {
    mkdirSync(dir, { recursive: true });
    for (let i = 0; i < count; i++) writeFileSync(join(dir, `f${i}.ts`), "");
  };

  it.each([
    [["aa-wide", "mm-narrow", "zz-wide"]],
    [["aa-narrow", "mm-wide", "zz-narrow"]],
  ])("leaves out each directory wider than the bound, names it with its reason, and copies its siblings (%j)", (names) => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "a.ts"), "a");
    for (const name of names) fill(join(root, "nested", name), name.endsWith("-wide") ? WIDTH : 3);
    fill(join(root, "exact"), LIMIT);
    const wide: [string, string][] = [];
    copyFilteredSourceTree(root, dest, () => true, undefined, undefined, undefined, (path, reason) => wide.push([path, reason]), LIMIT);
    expect(wide).toEqual(names.filter((name) => name.endsWith("-wide")).map((name) => [`nested/${name}/`, REASON]));
    for (const name of names) expect(existsSync(join(dest, "nested", name))).toBe(!name.endsWith("-wide"));
    expect(readFileSync(join(dest, "a.ts"), "utf8")).toBe("a");
    // A directory holding exactly the bound is copied whole.
    expect(existsSync(join(dest, "exact", `f${LIMIT - 1}.ts`))).toBe(true);
  });

  it("names the target root as ./ when it is the wide directory, and copies nothing", () => {
    const root = temp(), dest = temp();
    fill(root, WIDTH);
    const wide: string[] = [];
    copyFilteredSourceTree(root, dest, () => true, undefined, undefined, undefined, (path) => wide.push(path), LIMIT);
    expect(wide).toEqual(["./"]);
    expect(existsSync(join(dest, "f0.ts"))).toBe(false);
  });

  it("refuses the copy, naming the directory, for a caller that passes no handler, so nothing is left out unreported", () => {
    const root = temp();
    writeFileSync(join(root, "a.ts"), "a");
    fill(join(root, "big"), WIDTH);
    expect(() => copyFilteredSourceTree(root, temp(), () => true, undefined, undefined, undefined, undefined, LIMIT))
      .toThrow(new SourceCopyError(`Cannot stage source directory big/: ${REASON}`));
  });

  it("stops reading a wide directory at limit+1 names instead of listing all of it", () => {
    const root = temp();
    fill(join(root, "big"), WIDTH);
    const reads = vi.spyOn(Dir.prototype, "readSync");
    copyFilteredSourceTree(root, temp(), () => true, undefined, undefined, undefined, () => undefined, LIMIT);
    // The root's one name plus its end-of-stream read, then big's limit+1 names: never all WIDTH of them.
    expect(reads).toHaveBeenCalledTimes(2 + LIMIT + 1);
  });
});

describe("verified source projections", () => {
  it("binds every physical entry and byte in a frozen, content-free, independently verifiable receipt", () => {
    const root = temp(), dest = temp();
    mkdirSync(join(root, "empty"));
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src/live.ts"), "source-byte-canary");
    writeFileSync(join(root, "notes.txt"), "outside-typed-context-canary");
    const receipt = copyFilteredSourceTreeVerified(root, dest, () => true);
    expect(receipt).toMatchObject({ schemaVersion: 1, digestDomain: "harvey-source-projection-tree-v1", fileCount: 2, byteCount: 46 });
    expect(receipt.sourceRoot.realPath).toBe(realpathSync(root));
    expect(receipt.destinationRoot.realPath).toBe(realpathSync(dest));
    expect(receipt.directories).toEqual(["", "empty", "src"]);
    expect(receipt.files.find((file) => file.path === "src/live.ts")).toEqual({
      path: "src/live.ts", originPath: "src/live.ts", materializedFrom: null, bytes: 18,
      sha256: createHash("sha256").update("source-byte-canary").digest("hex"),
    });
    expect(Object.isFrozen(receipt)).toBe(true);
    expect(receipt.limits).toEqual({ maxEntries: 200_000, maxDepth: 128, maxFileBytes: 64 * 1024 * 1024, maxTotalBytes: 2 * 1024 * 1024 * 1024, maxDirectoryEntries: 100_000 });
    expect(Object.isFrozen(receipt.limits)).toBe(true);
    expect(Object.isFrozen(receipt.files[0])).toBe(true);
    expect(Object.isFrozen(receipt.selection.decisions)).toBe(true);
    expect(JSON.stringify(receipt)).not.toContain("source-byte-canary");
    expect(JSON.stringify(receipt)).not.toContain("outside-typed-context-canary");
    expect(lstatSync(join(dest, "src/live.ts")).ino).not.toBe(lstatSync(join(root, "src/live.ts")).ino);
    expect(lstatSync(join(dest, "src/live.ts")).nlink).toBe(1);
    assertVerifiedSourceProjection(receipt);
    writeFileSync(join(dest, "notes.txt"), "outside-typed-context-CANARY");
    expect(() => assertVerifiedSourceProjection(receipt)).toThrow(/population or content changed/);
    expect(readFileSync(join(root, "notes.txt"), "utf8")).toBe("outside-typed-context-canary");
  });

  it.each([false, true])("preserves confined file/directory aliases and exact tracked population (absolute %s)", (absolute) => {
    const root = temp(), dest = temp();
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src/live.ts"), "live");
    writeFileSync(join(root, "src/untracked.ts"), "not selected");
    symlinkSync(absolute ? join(root, "src") : "src", join(root, "alias"));
    symlinkSync(absolute ? join(root, "src/live.ts") : "src/live.ts", join(root, "file.ts"));
    const receipt = copyFilteredSourceTreeVerified(root, dest, () => true, ["src/live.ts", "alias", "file.ts"]);
    expect(receipt.files.map((file) => file.path)).toEqual(["src/live.ts"]);
    expect(receipt.aliases).toEqual([
      { path: "alias", originPath: "src", kind: "directory", disposition: "rebased", linkTarget: "src" },
      { path: "file.ts", originPath: "src/live.ts", kind: "file", disposition: "rebased", linkTarget: "src/live.ts" },
    ]);
    expect(lstatSync(join(dest, "alias")).isSymbolicLink()).toBe(true);
    expect(existsSync(join(dest, "alias/untracked.ts"))).toBe(false);
    expect(realpathSync(join(dest, "file.ts"))).toBe(realpathSync(join(dest, "src/live.ts")));
    assertVerifiedSourceProjection(receipt);
  });

  it("materializes alias-specific exclusions using only admitted tracked origins", () => {
    const root = temp(), dest = temp();
    mkdirSync(join(root, "src"));
    for (const path of ["live.ts", "hidden.ts", "untracked.ts"]) writeFileSync(join(root, "src", path), path);
    symlinkSync("src", join(root, "alias"));
    const receipt = copyFilteredSourceTreeVerified(root, dest, (path) => path !== "alias/hidden.ts", ["src/live.ts", "src/hidden.ts", "alias"]);
    expect(lstatSync(join(dest, "alias")).isDirectory()).toBe(true);
    expect(receipt.aliases).toEqual([{ path: "alias", originPath: "src", kind: "directory", disposition: "materialized", linkTarget: null }]);
    expect(receipt.files.find((file) => file.path === "alias/live.ts")).toMatchObject({ originPath: "src/live.ts", materializedFrom: "alias" });
    expect(receipt.selection.excludedPaths).toContainEqual({ path: "alias/hidden.ts", excludedBy: "alias/hidden.ts" });
    expect(existsSync(join(dest, "alias/hidden.ts"))).toBe(false);
    expect(existsSync(join(dest, "alias/untracked.ts"))).toBe(false);
    expect(readFileSync(join(dest, "src/hidden.ts"), "utf8")).toBe("hidden.ts");
    assertVerifiedSourceProjection(receipt);
  });

  it.each([false, true])("resolves symlinks before parent components with the actual admitted target (tracked %s)", (tracked) => {
    const root = temp(), dest = temp();
    mkdirSync(join(root, "real/deep"), { recursive: true });
    writeFileSync(join(root, "live.txt"), "WRONG");
    writeFileSync(join(root, "real/live.txt"), "RIGHT");
    writeFileSync(join(root, "real/deep/member.txt"), "tracked directory member");
    symlinkSync("real/deep", join(root, "hop"));
    symlinkSync("hop/../live.txt", join(root, "alias.txt"));
    expect(realpathSync.native(join(root, "alias.txt"))).toBe(join(root, "real/live.txt"));
    expect(readFileSync(join(root, "alias.txt"), "utf8")).toBe("RIGHT");
    const receipt = copyFilteredSourceTreeVerified(root, dest, () => true,
      tracked ? ["alias.txt", "hop", "live.txt", "real/live.txt", "real/deep/member.txt"] : undefined);
    expect(readFileSync(join(dest, "alias.txt"), "utf8")).toBe("RIGHT");
    expect(receipt.aliases.find((alias) => alias.path === "alias.txt")).toMatchObject({ originPath: "real/live.txt", linkTarget: "real/live.txt" });
    expect(receipt.sourceAliases).toContainEqual({ path: "alias.txt", linkTarget: "hop/../live.txt", originPath: "real/live.txt" });
    assertVerifiedSourceProjection(receipt);
  });

  it.each(["untracked-hop", "excluded-hop", "untracked-target", "excluded-target", "untracked-directory", "excluded-directory"])(
    "refuses a parent-component alias whose traversed population is %s", (kind) => {
      const root = temp(), dest = temp();
      mkdirSync(join(root, "real/deep"), { recursive: true });
      writeFileSync(join(root, "live.txt"), "WRONG"); writeFileSync(join(root, "real/live.txt"), "RIGHT");
      writeFileSync(join(root, "real/deep/member.txt"), "directory member");
      symlinkSync("real/deep", join(root, "hop")); symlinkSync("hop/../live.txt", join(root, "alias.txt"));
      const tracked = ["alias.txt", "hop", "live.txt", "real/live.txt", "real/deep/member.txt"].filter((path) =>
        !(kind === "untracked-hop" && path === "hop") && !(kind === "untracked-target" && path === "real/live.txt")
        && !(kind === "untracked-directory" && path === "real/deep/member.txt"));
      const excluded = kind === "excluded-hop" ? "hop" : kind === "excluded-target" ? "real/live.txt" : kind === "excluded-directory" ? "real/deep" : null;
      expect(() => copyFilteredSourceTreeVerified(root, dest, (path) => path !== excluded, tracked)).toThrow(/excluded|untracked|not admitted/);
    },
  );

  it.each(["missing/../live.txt", "regular.txt/../live.txt", "hop/../live.txt"])("does not heal broken filesystem traversal in %s", (target) => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "live.txt"), "must not substitute"); writeFileSync(join(root, "regular.txt"), "not a directory");
    symlinkSync("regular.txt", join(root, "hop")); symlinkSync(target, join(root, "alias.txt"));
    expect(() => realpathSync(join(root, "alias.txt"))).toThrow();
    expect(() => copyFilteredSourceTreeVerified(root, dest, () => true)).toThrow(/ENOENT|non-directory ancestor/);
  });

  it.each(["missing", "file-cycle", "directory-cycle", "external", "untracked", "excluded", "untracked-hop"])("refuses a %s alias without a complete receipt", (kind) => {
    const root = temp(), dest = temp(), external = temp();
    writeFileSync(join(root, "real.ts"), "real");
    writeFileSync(join(external, "outside.ts"), "external");
    if (kind === "file-cycle") { symlinkSync("alias", join(root, "other")); symlinkSync("other", join(root, "alias")); }
    else if (kind === "untracked-hop") { symlinkSync("real.ts", join(root, "hop")); symlinkSync("hop", join(root, "alias")); }
    else symlinkSync(kind === "missing" ? "missing.ts" : kind === "directory-cycle" ? "." : kind === "external" ? join(external, "outside.ts") : "real.ts", join(root, "alias"));
    const tracked = kind === "untracked" ? ["alias"] : kind === "untracked-hop" ? ["alias", "real.ts"] : undefined;
    const reason = kind === "missing" ? /ENOENT/ : kind === "file-cycle" ? /cyclic source alias/
      : kind === "directory-cycle" ? /cyclic source directory alias/ : kind === "external" ? /outside/
        : kind === "untracked-hop" ? /untracked alias/ : /excluded, untracked or not admitted/;
    expect(() => copyFilteredSourceTreeVerified(root, dest, (path) => kind !== "excluded" || path !== "real.ts", tracked)).toThrow(reason);
    expect(readFileSync(join(external, "outside.ts"), "utf8")).toBe("external");
  });

  it.each(["../escape.ts", "./live.ts", "src//live.ts", "/absolute", "src\\live.ts"])("rejects noncanonical tracked path %s", (path) => {
    expect(() => copyFilteredSourceTreeVerified(temp(), temp(), () => true, [path])).toThrow(/selected source path/);
  });

  it("refuses missing selected entries, special files, duplicate membership and explicit finite bounds", () => {
    const root = temp();
    writeFileSync(join(root, "live.ts"), "12345");
    expect(() => copyFilteredSourceTreeVerified(root, temp(), () => true, ["missing.ts"])).toThrow();
    expect(() => copyFilteredSourceTreeVerified(root, temp(), () => true, ["live.ts", "live.ts"])).toThrow(/membership/);
    expect(() => copyFilteredSourceTreeVerified(root, temp(), () => true, undefined, { maxFileBytes: 4 })).toThrow(/byte limit/);
    expect(() => copyFilteredSourceTreeVerified(root, temp(), () => true, undefined, { maxTotalBytes: 4 })).toThrow(/byte limit/);
    expect(() => copyFilteredSourceTreeVerified(root, temp(), () => true, undefined, { maxEntries: 1 })).toThrow(/limit/);
    expect(() => copyFilteredSourceTreeVerified(root, temp(), () => true, undefined, { maxDepth: Number.NaN })).toThrow(/limit/);
    execFileSync("mkfifo", [join(root, "pipe")]);
    expect(() => copyFilteredSourceTreeVerified(root, temp(), () => true)).toThrow(/special-file/);
  });

  it("records excluded population while rejecting a changing selector", () => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "live.ts"), "live");
    writeFileSync(join(root, "ignored.log"), "excluded");
    const receipt = copyFilteredSourceTreeVerified(root, dest, (path) => path !== "ignored.log");
    expect(receipt.selection.excludedPaths).toEqual([{ path: "ignored.log", excludedBy: "ignored.log" }]);
    let observations = 0;
    expect(() => copyFilteredSourceTreeVerified(root, temp(), (path) => path !== "ignored.log" || ++observations > 1)).toThrow(/membership, exclusions or alias graph changed/);
  });

  it("opens source descriptors without following a leaf replacement and never reads the foreign bytes", () => {
    const root = temp(), dest = temp(), external = temp();
    const file = join(root, "live.ts"), outside = join(external, "outside.ts");
    writeFileSync(file, "source"); writeFileSync(outside, "foreign");
    let flagsSeen: string | number | undefined, read = false;
    hooks.beforeOpen = (path, flags) => {
      if (path !== file) return;
      hooks.beforeOpen = undefined; flagsSeen = flags;
      unlinkSync(file); symlinkSync(outside, file);
    };
    hooks.afterRead = () => { read = true; };
    expect(() => copyFilteredSourceTreeVerified(root, dest, () => true)).toThrow();
    expect(Number(flagsSeen) & constants.O_NOFOLLOW).toBe(constants.O_NOFOLLOW);
    expect(read).toBe(false);
    expect(readFileSync(outside, "utf8")).toBe("foreign");
  });

  it("does not silently omit an unreadable selected file", () => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "live.ts"), "selected");
    hooks.beforeOpen = (path) => {
      if (path === join(root, "live.ts")) throw Object.assign(new Error("EACCES selected file unreadable"), { code: "EACCES" });
    };
    // GitLab #2152: the projection refuses with a reason a client can read, never a bare EACCES.
    expect(() => copyFilteredSourceTreeVerified(root, dest, () => true)).toThrow(/^Selected source is not readable by the audit process \(the operating system refused read access\), so no verified projection was made: .*live\.ts$/);
    expect(existsSync(join(dest, "live.ts"))).toBe(false);
  });

  it("detects an ancestor replacement even when the file descriptor opens the original inode", () => {
    const root = temp(), dest = temp(), external = temp();
    mkdirSync(join(root, "src"));
    const file = join(root, "src/live.ts");
    writeFileSync(file, "same inode"); linkSync(file, join(external, "live.ts"));
    let read = false;
    hooks.beforeOpen = (path) => {
      if (path !== file) return;
      hooks.beforeOpen = undefined;
      renameSync(join(root, "src"), join(root, "saved-src")); symlinkSync(external, join(root, "src"));
    };
    hooks.afterRead = () => { read = true; };
    expect(() => copyFilteredSourceTreeVerified(root, dest, () => true)).toThrow(/ancestor changed/);
    expect(read).toBe(false);
  });

  it.each(["membership", "prior-file", "alias"])("refuses a changing %s after earlier source bytes have been copied", (kind) => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "a.ts"), "old"); writeFileSync(join(root, "z.ts"), "last");
    if (kind === "alias") symlinkSync("a.ts", join(root, "link"));
    hooks.beforeOpen = (path) => {
      if (path !== join(root, "z.ts")) return;
      hooks.beforeOpen = undefined;
      if (kind === "membership") writeFileSync(join(root, "new.ts"), "added");
      else if (kind === "prior-file") writeFileSync(join(root, "a.ts"), "new");
      else { unlinkSync(join(root, "link")); symlinkSync("z.ts", join(root, "link")); }
    };
    expect(() => copyFilteredSourceTreeVerified(root, dest, () => true)).toThrow(/changed/);
  });

  it.each([false, true])("refuses earlier source content changed with equal timestamps (tracked %s)", (tracked) => {
    const root = temp(), unchanged = temp(), dest = temp();
    writeFileSync(join(root, "a.ts"), "old"); writeFileSync(join(root, "z.ts"), "last");
    hooks.coarseFileTimestamps = true;
    const selected = tracked ? ["a.ts", "z.ts"] : undefined;
    const receipt = copyFilteredSourceTreeVerified(root, unchanged, () => true, selected);
    expect(receipt.files.map(({ path, sha256 }) => [path, sha256])).toEqual([
      ["a.ts", createHash("sha256").update("old").digest("hex")],
      ["z.ts", createHash("sha256").update("last").digest("hex")],
    ]);
    const before = lstatSync(join(root, "a.ts"), { bigint: true });
    hooks.beforeOpen = (path) => {
      if (path !== join(root, "z.ts")) return;
      hooks.beforeOpen = undefined; writeFileSync(join(root, "a.ts"), "new");
    };
    expect(() => copyFilteredSourceTreeVerified(root, dest, () => true, selected)).toThrow(/source content changed during copy/);
    expect(readFileSync(join(root, "a.ts"), "utf8")).toBe("new");
    expect(readFileSync(join(dest, "a.ts"), "utf8")).toBe("old");
    const after = lstatSync(join(root, "a.ts"), { bigint: true });
    expect([after.ino, after.size, after.mtimeNs, after.ctimeNs]).toEqual([before.ino, before.size, before.mtimeNs, before.ctimeNs]);
  });

  it("compares every materialized copy when one source origin changes with equal timestamps", () => {
    const root = temp(), unchanged = temp(), dest = temp();
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src/live.ts"), "old"); writeFileSync(join(root, "src/other.ts"), "other");
    symlinkSync("src", join(root, "alias"));
    hooks.coarseFileTimestamps = true;
    const include = (path: string) => path !== "alias/other.ts";
    const receipt = copyFilteredSourceTreeVerified(root, unchanged, include);
    expect(receipt.files.filter(({ originPath }) => originPath === "src/live.ts").map(({ path, sha256 }) => [path, sha256])).toEqual([
      ["alias/live.ts", createHash("sha256").update("old").digest("hex")],
      ["src/live.ts", createHash("sha256").update("old").digest("hex")],
    ]);
    const before = lstatSync(join(root, "src/live.ts"), { bigint: true });
    let opens = 0;
    hooks.beforeOpen = (path) => {
      if (path !== join(root, "src/live.ts") || ++opens !== 2) return;
      hooks.beforeOpen = undefined; writeFileSync(path, "new");
    };
    expect(() => copyFilteredSourceTreeVerified(root, dest, include)).toThrow(/source content changed during copy: alias\/live.ts/);
    expect(readFileSync(join(dest, "alias/live.ts"), "utf8")).toBe("old");
    expect(readFileSync(join(dest, "src/live.ts"), "utf8")).toBe("new");
    const after = lstatSync(join(root, "src/live.ts"), { bigint: true });
    expect([after.ino, after.size, after.mtimeNs, after.ctimeNs]).toEqual([before.ino, before.size, before.mtimeNs, before.ctimeNs]);
  });

  it("uses exclusive destination creation and preserves a planted foreign alias", () => {
    const root = temp(), dest = temp(), external = temp();
    writeFileSync(join(root, "live.ts"), "source"); writeFileSync(join(external, "foreign.ts"), "foreign");
    let flagsSeen: string | number | undefined;
    hooks.beforeOpen = (path, flags) => {
      if (path !== join(dest, "live.ts")) return;
      hooks.beforeOpen = undefined; flagsSeen = flags;
      symlinkSync(join(external, "foreign.ts"), path);
    };
    expect(() => copyFilteredSourceTreeVerified(root, dest, () => true)).toThrow();
    expect(Number(flagsSeen) & (constants.O_EXCL | constants.O_NOFOLLOW)).toBe(constants.O_EXCL | constants.O_NOFOLLOW);
    expect(readFileSync(join(external, "foreign.ts"), "utf8")).toBe("foreign");
  });

  it("refuses a destination root swapped at open before writing source bytes into it", () => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "live.ts"), "source-byte-canary");
    hooks.beforeOpen = (path) => {
      if (path !== join(dest, "live.ts")) return;
      hooks.beforeOpen = undefined;
      renameSync(dest, `${dest}-owned`); dirs.push(`${dest}-owned`); mkdirSync(dest);
      writeFileSync(join(dest, "foreign.txt"), "preserve");
    };
    expect(() => copyFilteredSourceTreeVerified(root, dest, () => true)).toThrow(/root identity changed/);
    expect(readFileSync(join(dest, "foreign.txt"), "utf8")).toBe("preserve");
    expect(readFileSync(join(dest, "live.ts"), "utf8")).toBe("");
  });

  it.each(["extra", "missing", "link", "hardlink", "root"])("invalidates a projection after a %s population change", (kind) => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "a.ts"), "source"); writeFileSync(join(root, "z.ts"), "source");
    const receipt = copyFilteredSourceTreeVerified(root, dest, () => true);
    if (kind === "extra") writeFileSync(join(dest, "new.txt"), "new");
    else if (kind === "root") { renameSync(dest, `${dest}-old`); dirs.push(`${dest}-old`); mkdirSync(dest); }
    else {
      unlinkSync(join(dest, "a.ts"));
      if (kind === "link") symlinkSync(join(root, "a.ts"), join(dest, "a.ts"));
      if (kind === "hardlink") linkSync(join(dest, "z.ts"), join(dest, "a.ts"));
    }
    expect(() => assertVerifiedSourceProjection(receipt)).toThrow();
  });

  it.each([false, true])("detects modification of an already checked file during whole-projection validation (coarse timestamps %s)", (coarse) => {
    const root = temp(), dest = temp();
    writeFileSync(join(root, "a.ts"), "old"); writeFileSync(join(root, "z.ts"), "last");
    hooks.coarseFileTimestamps = coarse;
    const receipt = copyFilteredSourceTreeVerified(root, dest, () => true);
    expect(() => assertVerifiedSourceProjection(receipt)).not.toThrow();
    const before = lstatSync(join(dest, "a.ts"), { bigint: true });
    hooks.beforeOpen = (path) => {
      if (path !== join(dest, "z.ts")) return;
      hooks.beforeOpen = undefined; writeFileSync(join(dest, "a.ts"), "new");
    };
    expect(() => assertVerifiedSourceProjection(receipt)).toThrow(/changed during validation/);
    expect(readFileSync(join(dest, "a.ts"), "utf8")).toBe("new");
    if (coarse) {
      const after = lstatSync(join(dest, "a.ts"), { bigint: true });
      expect([after.size, after.mtimeNs, after.ctimeNs]).toEqual([before.size, before.mtimeNs, before.ctimeNs]);
    }
  });

  it("final revalidation reads no further than the admitted population when a directory is widened mid-validation (#1441)", () => {
    const root = temp(), dest = temp();
    mkdirSync(join(root, "a-dir"));
    writeFileSync(join(root, "a-dir/member.ts"), "member");
    const receipt = copyFilteredSourceTreeVerified(root, dest, () => true);
    const directory = join(dest, "a-dir");
    hooks.unchangedMetadata.set(directory, lstatSync(directory, { bigint: true }));
    // Listing 1 admits one name; listing 2 is the final revalidation, which a racing writer widens by 2,000.
    const race = raceOnListing(directory, 2, 2_000);
    expect(() => assertVerifiedSourceProjection(receipt)).toThrow(/directory population changed during validation: a-dir/);
    expect(race.injected()).toBe(true);
    // One name plus end-of-stream, then the first name past it. Without the bound the revalidation pulls all 2,001.
    expect(race.listings).toEqual([2, 2]);
  });

  it.each(["added", "renamed"])("rechecks directory child names after a %s entry with modeled unchanged metadata", (kind) => {
    const root = temp(), dest = temp();
    mkdirSync(join(root, "a-dir"));
    writeFileSync(join(root, "a-dir/member.ts"), "member"); writeFileSync(join(root, "z.ts"), "last");
    const receipt = copyFilteredSourceTreeVerified(root, dest, () => true);
    const directory = join(dest, "a-dir");
    const before = lstatSync(directory, { bigint: true });
    // This models equal size/link counts/timestamps, not an OS claim; child names remain real.
    hooks.unchangedMetadata.set(directory, before);
    expect(() => assertVerifiedSourceProjection(receipt)).not.toThrow();
    hooks.beforeOpen = (path) => {
      if (path !== join(dest, "z.ts")) return;
      hooks.beforeOpen = undefined;
      if (kind === "added") writeFileSync(join(directory, "extra.ts"), "extra");
      else renameSync(join(directory, "member.ts"), join(directory, "renamed.ts"));
    };
    expect(() => assertVerifiedSourceProjection(receipt)).toThrow(/directory population changed during validation: a-dir/);
    expect(readFileSync(join(directory, kind === "added" ? "extra.ts" : "renamed.ts"), "utf8")).toBe(kind === "added" ? "extra" : "member");
    expect(lstatSync(directory, { bigint: true })).toBe(before);
  });

  it.each(["retargeted", "resolved-outside"])("rechecks a %s alias after its first visit with modeled unchanged metadata", (kind) => {
    const root = temp(), dest = temp(), external = temp();
    writeFileSync(join(root, "b.ts"), "one"); writeFileSync(join(root, "c.ts"), "two"); writeFileSync(join(root, "z.ts"), "last");
    writeFileSync(join(external, "foreign.ts"), "foreign"); symlinkSync("b.ts", join(root, "a-link"));
    const receipt = copyFilteredSourceTreeVerified(root, dest, () => true);
    // Replacement normally changes identity. Freeze only stat observations to test link semantics
    // independently; the actual symlink contents and realpath resolution are never mocked.
    for (const path of [dest, join(dest, "a-link"), join(dest, "b.ts")]) {
      hooks.unchangedMetadata.set(path, lstatSync(path, { bigint: true }));
    }
    expect(() => assertVerifiedSourceProjection(receipt)).not.toThrow();
    hooks.beforeOpen = (path) => {
      if (path !== join(dest, "z.ts")) return;
      hooks.beforeOpen = undefined;
      const replaced = join(dest, kind === "retargeted" ? "a-link" : "b.ts");
      unlinkSync(replaced);
      symlinkSync(kind === "retargeted" ? "c.ts" : join(external, "foreign.ts"), replaced);
    };
    expect(() => assertVerifiedSourceProjection(receipt)).toThrow(/alias changed during validation: a-link/);
    expect(readlinkSync(join(dest, "a-link"))).toBe(kind === "retargeted" ? "c.ts" : "b.ts");
    expect(realpathSync(join(dest, "a-link"))).toBe(kind === "retargeted" ? join(dest, "c.ts") : join(external, "foreign.ts"));
    expect(readFileSync(join(external, "foreign.ts"), "utf8")).toBe("foreign");
  });
});

// GitLab #4259: Stryker copies a folder link as a file and stops with EISDIR, so the copy it runs from holds none.
describe("a copy that replaces folder links", () => {
  const write = (root: string, path: string, text = path) => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), text);
  };
  const link = (root: string, path: string, target: string) => {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    symlinkSync(target, join(root, path));
  };
  const replace = (root: string, dest: string, over: Partial<FolderLinkReplacement> = {}) => {
    const left: string[] = [];
    copyFilteredSourceTree(root, dest, () => true, undefined, undefined, undefined, undefined, undefined, undefined,
      { applies: () => true, mutates: () => false, leftOut: (path) => left.push(path), ...over });
    return left.sort();
  };
  const foldersAndFiles = (folder: string): number => readNamesSafe(folder).reduce((count, name) =>
    count + 1 + (lstatSync(join(folder, name)).isDirectory() ? foldersAndFiles(join(folder, name)) : 0), 0);

  it("makes each accepted folder link a real folder, in one copy holding several, and keeps a file link", () => {
    const root = temp(), dest = temp();
    write(root, "shared/a.md");
    write(root, "lib/b.ts");
    link(root, "shared/inner", "../lib");
    link(root, "docs/s", "../shared");
    link(root, "web/kept", "../lib");
    link(root, "file.md", "shared/a.md");
    expect(replace(root, dest, { applies: (path) => path !== "web/kept" })).toEqual([]);
    for (const folder of ["docs/s", "docs/s/inner", "shared/inner"]) expect(lstatSync(join(dest, folder)).isDirectory(), folder).toBe(true);
    expect(readFileSync(join(dest, "docs/s/inner/b.ts"), "utf8")).toBe("lib/b.ts");
    expect(lstatSync(join(dest, "web/kept")).isSymbolicLink()).toBe(true);
    expect(lstatSync(join(dest, "file.md")).isSymbolicLink()).toBe(true);
  });

  it("leaves out, and names, a link holding a source the program changes, directly or through a second link", () => {
    const root = temp(), dest = temp();
    write(root, "src/a.ts");
    write(root, "notes/n.md");
    write(root, "wrap/early.md");
    link(root, "wrap/through", "../src");
    link(root, "docs/direct", "../src");
    link(root, "docs/wrapped", "../wrap");
    link(root, "docs/notes", "../notes");
    expect(replace(root, dest, { mutates: (path) => path === "src/a.ts" })).toEqual(["docs/direct", "docs/wrapped", "wrap/through"]);
    for (const gone of ["docs/direct", "docs/wrapped", "wrap/through"]) expect(existsSync(join(dest, gone)), gone).toBe(false);
    expect(readFileSync(join(dest, "src/a.ts"), "utf8")).toBe("src/a.ts");
    expect(readFileSync(join(dest, "docs/notes/n.md"), "utf8")).toBe("notes/n.md");
  });

  it("refuses the copy, naming the link, past the bound on what folder links multiply into", () => {
    const root = temp(), dest = temp();
    // 2^20 copies of `leaf.txt` if every route were followed.
    for (let depth = 0; depth < 20; depth++) for (const name of ["x", "y"]) link(root, `d${depth}/${name}`, `../d${depth + 1}`);
    write(root, "d20/leaf.txt");
    const left: string[] = [];
    expect(() => replace(root, dest, { maxEntries: 50, leftOut: (path) => left.push(path) })).toThrow(/Cannot replace the folder link d\d+\/[xy] with a copy/);
    expect(left).toHaveLength(1);
    // The 21 real folders and their one file, and at most one listing per entry the bound admits.
    expect(foldersAndFiles(dest)).toBeLessThanOrEqual(22 + 50);
  });

  it("admits a tree at the bound and refuses one entry past it", () => {
    const root = temp();
    for (const name of ["a", "b", "c"]) write(root, `shared/${name}`);
    link(root, "one", "shared");
    expect(replace(root, temp(), { maxEntries: 3 })).toEqual([]);
    expect(() => replace(root, temp(), { maxEntries: 2 })).toThrow(SourceCopyError);
  });

  it("still refuses a folder link that leads out of the tree, and copies nothing through it", () => {
    const root = temp(), dest = temp(), outside = temp();
    write(outside, "payroll.txt");
    link(root, "out", outside);
    expect(() => replace(root, dest)).toThrow(/outside the selected source tree/);
    expect(existsSync(join(dest, "out"))).toBe(false);
  });
});

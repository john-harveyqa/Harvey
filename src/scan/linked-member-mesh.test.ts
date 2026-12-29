import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resolveScanScope } from "./scan-scope.js";

// GitLab #3669: folders under node_modules that link to each other have paths without a practical end. The search is
// synchronous, so this file counts the path resolutions and refuses them past a cap rather than rely on a test timeout.
const resolutions = vi.hoisted(() => ({ count: 0 }));
const CAP = 20_000;
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const native = (path: string): string => {
    if (++resolutions.count > CAP) throw Object.assign(new Error("resolution cap"), { code: "ELOOP" });
    return actual.realpathSync.native(path);
  };
  return { ...actual, realpathSync: Object.assign((path: string) => actual.realpathSync(path), { native }) };
});

// Each read of a listed entry's name, so a pass over a folder's listing shows up as a count.
const names = vi.hoisted(() => ({ reads: 0 }));
// Declarations parsed, and what a parse does to an injected clock.
const yaml = vi.hoisted(() => ({ parses: 0, onParse: (): void => {} }));
vi.mock("yaml", async (importOriginal) => {
  const actual = await importOriginal<typeof import("yaml")>();
  const parse = (text: string, options?: object): unknown => {
    yaml.parses += 1;
    yaml.onParse();
    return actual.parse(text, options) as unknown;
  };
  return { ...actual, parse };
});
vi.mock("../fs-walk.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../fs-walk.js")>();
  const readEntriesSafe: typeof actual.readEntriesSafe = (...args) => {
    const listing = actual.readEntriesSafe(...args);
    return { ...listing, entries: listing.entries.map((entry) => ({ ...entry, get name() { names.reads += 1; return entry.name; } })) };
  };
  return { ...actual, readEntriesSafe };
});

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "harvey-linked-mesh-"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const put = (path: string, value: unknown): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  writeFileSync(join(dir, path), JSON.stringify(value));
};
const link = (path: string, target: string): void => {
  mkdirSync(dirname(join(dir, path)), { recursive: true });
  symlinkSync(relative(dirname(join(dir, path)), join(dir, target)), join(dir, path), "dir");
};

describe("a linked member among folders that link to each other (GitLab #3669)", () => {
  // Six folders inside one package take the source inventory seconds on their own (GitLab #2611), so that shape stops at five.
  for (const { size, inside } of [{ size: 3, inside: true }, { size: 5, inside: true }, { size: 3, inside: false }, { size: 6, inside: false }]) {
    for (const pattern of ["apps/*", "**"]) {
      const shape = inside ? "folders inside the linked package" : "packages beside each other under node_modules";
      it(`${size} ${shape}, pattern ${pattern}: the member is staged after a bounded search`, () => {
        const nodes = Array.from({ length: size }, (_, index) => (inside ? `node_modules/linked/l${index}` : `node_modules/p${index}`));
        const member = inside ? "node_modules/linked" : "node_modules/p0";
        put("package.json", { name: "root", private: true, workspaces: [pattern] });
        put(`${member}/package.json`, { name: "linked" });
        for (const node of nodes) mkdirSync(join(dir, node), { recursive: true });
        for (const from of nodes) for (const to of nodes) if (from !== to) link(`${from}/to-${to.slice(to.lastIndexOf("/") + 1)}`, to);
        link("apps/linked", member);
        resolutions.count = 0;
        const { scanDir, cleanup, unassessedAliases } = resolveScanScope(dir, { skipUnreadable: true });
        try {
          expect(resolutions.count).toBeLessThan(CAP);
          expect(existsSync(join(scanDir, "apps/linked/package.json"))).toBe(true);
          expect(unassessedAliases.map((alias) => alias.path)).not.toContain("apps/linked");
        } finally {
          cleanup();
        }
      });
    }
  }
});

describe("the search for linked members has one work limit (GitLab #3669)", () => {
  const run = (linkedMemberWork?: number) => {
    resolutions.count = 0;
    names.reads = 0;
    const { scanDir, cleanup, unassessedAliases } = resolveScanScope(dir, { skipUnreadable: true, linkedMemberWork });
    const staged = (path: string): boolean => existsSync(join(scanDir, path));
    return { staged, cleanup, rows: unassessedAliases };
  };
  const linkedMember = (): void => {
    put("node_modules/linked/package.json", { name: "linked" });
    link("apps/linked", "node_modules/linked");
  };
  const aliasRow = { path: "apps/linked", reason: "Source alias apps/linked resolves outside the selected source tree; its external population is not assessed" };

  it("shares it between nested declarations that expand the same folders, and names the link when it runs out", () => {
    linkedMember();
    put("package.json", { name: "root", private: true, workspaces: ["apps/*"] });
    let nest = "n";
    for (let depth = 0; depth < 30; depth += 1, nest += "/n") put(`${nest}/package.json`, { name: `n${depth}`, workspaces: ["**"] });
    for (let index = 0; index < 40; index += 1) put(`${nest}/f${index}/package.json`, { name: `f${index}` });
    const { staged, cleanup, rows } = run(100_000);
    try {
      expect(resolutions.count).toBeLessThan(2_000);
      expect(staged("apps/linked/package.json")).toBe(false);
      expect(rows).toContainEqual(aliasRow);
    } finally {
      cleanup();
    }
  });

  const wide = (): void => {
    put("package.json", {
      name: "root",
      private: true,
      workspaces: Array.from({ length: 100 }, (_, index) => `apps/linked/${[...(index + 128).toString(2).slice(1)].map((bit) => (bit === "0" ? "a" : "b")).join("/")}`),
    });
    linkedMember();
    for (const name of ["a", "b"]) symlinkSync(".", join(dir, "node_modules/linked", name), "dir");
    for (let index = 0; index < 200; index += 1) writeFileSync(join(dir, `node_modules/linked/file${index}`), "");
  };

  it("reads a wide linked folder once, however many declared paths pass through it", () => {
    wide();
    const { staged, cleanup } = run();
    try {
      expect(names.reads).toBeLessThan(2_000);
      expect(staged("apps/linked/a/a/a/a/a/a/a/package.json")).toBe(true);
    } finally {
      cleanup();
    }
  });

  it("charges the steps along declared paths, stages nothing and names the link when they use up the limit", () => {
    wide();
    // Above what reading the declaration costs and below what following its paths adds.
    const { staged, cleanup, rows } = run(190_000);
    try {
      expect(staged("apps/linked/a/a/a/a/a/a/a/package.json")).toBe(false);
      expect(rows).toContainEqual(aliasRow);
    } finally {
      cleanup();
    }
  });

  it("names the link when a nested declaration holds a pattern that is not expanded", () => {
    put("node_modules/linked/package.json", { name: "linked" });
    link("nested/apps/linked", "node_modules/linked");
    put("package.json", { name: "root", private: true, workspaces: ["nested"] });
    put("nested/package.json", { name: "nested", workspaces: [`apps/${"*".repeat(600)}`] });
    const { cleanup, rows } = run();
    try {
      expect(rows.map((row) => row.path)).toContain("nested/apps/linked");
    } finally {
      cleanup();
    }
  });
});

describe("what a declaration costs the search is bounded (GitLab #3669)", () => {
  const LEVELS = 12;
  const levels = Array.from({ length: LEVELS }, (_, index) => Array<string>(index + 1).fill("n").join("/"));
  const aliasRow = { path: "apps/linked", reason: "Source alias apps/linked resolves outside the selected source tree; its external population is not assessed" };
  const run = (options: { linkedMemberWork?: number; linkedMemberNow?: () => number } = {}) => {
    yaml.parses = 0;
    const { scanDir, cleanup, unassessedAliases } = resolveScanScope(dir, { skipUnreadable: true, ...options });
    const staged = existsSync(join(scanDir, "apps/linked/package.json"));
    cleanup();
    return { staged, rows: unassessedAliases };
  };
  const workspace = (declaring: string[] = []): void => {
    put("package.json", { name: "root", private: true, workspaces: ["apps/*", ...declaring] });
    put("node_modules/linked/package.json", { name: "linked" });
    link("apps/linked", "node_modules/linked");
  };
  // One large declaration in the deepest folder, which every folder above it declares with through a link.
  const chain = (): void => {
    workspace();
    const shared = join(dir, levels.at(-1)!, "shared.yaml");
    for (const level of levels) put(`${level}/package.json`, { name: level });
    writeFileSync(shared, `settings: 1\n${"# padding\n".repeat(5_000)}`);
    for (const level of levels) symlinkSync(relative(join(dir, level), shared), join(dir, level, "pnpm-workspace.yaml"));
  };
  afterEach(() => {
    yaml.onParse = () => {};
  });

  it("charges a declaration by its length before parsing it, and parses nothing more once the work is spent", () => {
    chain();
    const { staged, rows } = run({ linkedMemberWork: 120_000 });
    expect(yaml.parses).toBeLessThan(4);
    expect(staged).toBe(false);
    expect(rows).toContainEqual(aliasRow);
  });

  it("charges a refused pattern", () => {
    workspace(["nested"]);
    put("nested/package.json", { name: "nested" });
    writeFileSync(join(dir, "nested/pnpm-workspace.yaml"), `packages:\n${"- ../a\n".repeat(5_000)}`);
    const { staged, rows } = run({ linkedMemberWork: 200_000 });
    expect(staged).toBe(false);
    expect(rows).toContainEqual(aliasRow);
  });

  it("stops at its deadline when time goes on work it does not charge, stages nothing and names the link", () => {
    chain();
    expect(run()).toEqual({ staged: true, rows: [] });
    expect(yaml.parses).toBe(LEVELS);
    let clock = 0;
    yaml.onParse = () => {
      clock += 61_000;
    };
    const { staged, rows } = run({ linkedMemberNow: () => clock });
    expect(yaml.parses).toBe(1);
    expect(staged).toBe(false);
    expect(rows).toContainEqual(aliasRow);
  });

  // A nested root that would declare the member, were its declaration one the search reads.
  const nestedRoot = (file: string, text: string): void => {
    put("package.json", { name: "root", private: true, workspaces: ["nested"] });
    put("nested/package.json", { name: "nested" });
    writeFileSync(join(dir, "nested", file), text);
    put("nested/node_modules/linked/package.json", { name: "linked" });
    link("nested/apps/linked", "nested/node_modules/linked");
  };
  const declaration = "packages:\n- apps/*\n";
  for (const [label, file, text] of [
    ["longer than the bound", "pnpm-workspace.yaml", `${declaration}#${"x".repeat(64 * 1024)}\n`],
    ["with an alias", "pnpm-workspace.yaml", `${declaration}a: &a 1\nb: *a\n`],
    ["with a syntax error", "pnpm-workspace.yaml", `${declaration}a: [\n`],
    ["of two documents", "pnpm-workspace.yaml", `${declaration}---\n${declaration}`],
    ["whose packages are not a list of strings", "pnpm-workspace.yaml", "packages: 1\n"],
    ["in a package.json that does not parse", "package.json", "{ \"workspaces\": [\"apps/*\"],"],
  ] as const) {
    it(`names the link under a nested declaration ${label}`, () => {
      nestedRoot(file, text);
      const { rows } = run();
      expect(rows.map((row) => row.path)).toContain("nested/apps/linked");
    });
  }

  it("reads the root declaration whatever its length and aliases", () => {
    put("package.json", { name: "root", private: true });
    writeFileSync(join(dir, "pnpm-workspace.yaml"), `${declaration}a: &a 1\nb: *a\n#${"x".repeat(64 * 1024)}\n`);
    put("node_modules/linked/package.json", { name: "linked" });
    link("apps/linked", "node_modules/linked");
    expect(run()).toEqual({ staged: true, rows: [] });
  });

  it("reads a nested declaration that repeats a key", () => {
    put("package.json", { name: "root", private: true, workspaces: ["nested"] });
    put("nested/package.json", { name: "nested" });
    writeFileSync(join(dir, "nested/pnpm-workspace.yaml"), "packages:\n- apps/*\nx: 1\nx: 2\n");
    put("nested/node_modules/linked/package.json", { name: "linked" });
    link("nested/apps/linked", "nested/node_modules/linked");
    const { scanDir, cleanup } = resolveScanScope(dir, { skipUnreadable: true });
    try {
      expect(existsSync(join(scanDir, "nested/apps/linked/package.json"))).toBe(true);
    } finally {
      cleanup();
    }
  });
});

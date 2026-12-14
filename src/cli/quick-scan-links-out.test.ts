// GitLab #2618: a directory link out of the client's tree to a folder holding an entry the audit may not read ended
// quick-scan with `EACCES: permission denied, scandir '<target>/linkout/locked'` and no output (MEASURED on 93d96a209:
// exit 1, at src/scan/codebase-size.ts, the first walk past the mechanical scan that descends a folder link). Two walks
// do that, the size measure and the source loader; neither may list a folder whose real path is outside the target.
// The seam rows run those two walks on each link shape; the real-CLI row, to the rendered free report, is in quick-scan-inventory-boundary.test.ts.
// Failing direction: with the size measure's check reverted, the unreadable-entry row and the link-chain row throw EACCES
// (src/scan/codebase-size.ts). The readable-folder, file-link, look-alike and stays-inside rows also pass on main: they
// guard the boundary against over-skipping and against a later regression. The loader's check in load-sources.ts is
// defensive: main's loader already skips these links through the inventory exclusion, so no row here pins that line.
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { classifySchema } from "./quick-scan.js";
import { loadSources } from "../detectors/load-sources.js";
import { productSourceInventoryForTarget } from "../source-inventory.js";
import { measureCodebaseSize } from "../scan/codebase-size.js";
import { pathLeavesTarget } from "../scan/folder-link-outside-target.js";

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const undo of cleanups.splice(0)) undo();
});

const fn = (name: string) => `export function ${name}(a: number): number {\n  return a + 1;\n}\n`;
const IS_ROOT = process.getuid?.() === 0;

interface Fixture { parent: string; target: string }

// `<parent>/app` is the target, with two source files of its own and a package.json. Everything else under `parent` is
// outside it, the look-alike `app-evil` included.
function fixture(): Fixture {
  const parent = realpathSync(mkdtempSync(join(tmpdir(), "harvey-links-out-")));
  cleanups.push(() => {
    chmodSync(join(parent, "outside", "locked"), 0o755);
    rmSync(parent, { recursive: true, force: true });
  });
  const target = join(parent, "app");
  const put = (path: string, text: string) => {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  };
  put(join(target, "package.json"), JSON.stringify({ name: "x", version: "1.0.0" }));
  put(join(target, "src", "main.ts"), fn("main"));
  put(join(target, "lib", "shared.ts"), fn("shared"));
  put(join(parent, "outside", "readable", "canary.ts"), fn("canaryOutside"));
  put(join(parent, "outside", "canary-file.ts"), fn("canaryFile"));
  put(join(parent, "outside", "locked", "hidden.ts"), fn("hiddenOutside"));
  put(join(parent, "app-evil", "evil.ts"), fn("evilOutside"));
  chmodSync(join(parent, "outside", "locked"), 0);
  return { parent, target };
}

const linkShapes: Array<[string, (f: Fixture) => string]> = [
  ["a folder link to a readable outside folder", (f) => { symlinkSync(join(f.parent, "outside", "readable"), join(f.target, "src", "out")); return "src/out"; }],
  ["a folder link to an outside folder holding an unreadable entry", (f) => { symlinkSync(join(f.parent, "outside"), join(f.target, "src", "out")); return "src/out"; }],
  ["a file link to an outside file", (f) => { symlinkSync(join(f.parent, "outside", "canary-file.ts"), join(f.target, "src", "out.ts")); return "src/out.ts"; }],
  ["a link chain that ends outside (an in-target link to a link to the outside folder)", (f) => {
    symlinkSync(join(f.parent, "outside"), join(f.target, "hop"));
    symlinkSync("../hop", join(f.target, "src", "out"));
    return "src/out";
  }],
  ["a relative link to the look-alike sibling folder app-evil", (f) => { symlinkSync("../../app-evil", join(f.target, "src", "out")); return "src/out"; }],
];

describe.skipIf(IS_ROOT)("free-scan walks past a link out of the target (#2618)", () => {
  it.each(linkShapes)("the size measure and the source loader leave out %s and open nothing beyond it", (_label, make) => {
    const f = fixture();
    const link = make(f);
    const size = measureCodebaseSize(f.target);
    // main.ts and shared.ts only: no canary, no evil file, and no EACCES from outside/locked.
    expect(size).toMatchObject({ files: 2, loc: 6 });
    const paths = loadSources(f.target).map((source) => source.path).sort();
    expect(paths).toEqual(["lib/shared.ts", "package.json", "src/main.ts"]);
    expect(paths.some((path) => path.startsWith(link))).toBe(false);
  });

  // The schema reader's two placements (quick-scan.ts readSchemaSql): supabase/migrations itself a link out, or below one.
  it("judges supabase/migrations by its real path: a link out, a path below it and a look-alike sibling are outside; an in-tree link is not", () => {
    const f = fixture();
    mkdirSync(join(f.target, "supabase"), { recursive: true });
    symlinkSync(join(f.parent, "outside"), join(f.target, "supabase", "migrations"));
    expect(pathLeavesTarget(f.target, join(f.target, "supabase", "migrations"))).toBe(true);
    expect(pathLeavesTarget(f.target, join(f.target, "supabase", "migrations", "readable"))).toBe(true);
    symlinkSync(join(f.parent, "app-evil"), join(f.target, "evil"));
    expect(pathLeavesTarget(f.target, join(f.target, "evil"))).toBe(true);
    symlinkSync("../lib", join(f.target, "src", "inside"));
    expect(pathLeavesTarget(f.target, join(f.target, "src", "inside"))).toBe(false);
    expect(pathLeavesTarget(f.target, join(f.target, "src"))).toBe(false);
  });

  it("still reads a link that stays inside the target, once under its own path", () => {
    const f = fixture();
    symlinkSync("../lib", join(f.target, "src", "inside"));
    expect(loadSources(f.target).map((source) => source.path).sort()).toEqual(["lib/shared.ts", "package.json", "src/inside/shared.ts", "src/main.ts"]);
    expect(measureCodebaseSize(f.target)).toMatchObject({ files: 3, loc: 9 });
  });

  // GitLab #2618, 120-R2-1 and GitLab#2953: quick-scan's own schema reader. Each row asserts the SQL it read and the M10
  // sentence a client reads: a refused link is named there, and "none found" stays for a tree with no migrations at all.
  describe("classifySchema on a link out of the scanned tree", () => {
    const sql = (table: string) => `create table public.${table} (\n  id uuid primary key,\n  email text\n);\n`;
    const put = (path: string, text: string) => {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, text);
    };
    const gapOf = (target: string) => {
      const result = classifySchema(target, new Set());
      return "gap" in result ? result.gap : undefined;
    };
    const tablesOf = (target: string) => {
      const result = classifySchema(target, new Set());
      return "tables" in result ? result.tableBands.map((band) => band.table).sort() : undefined;
    };
    const ONE = " leaves the scanned tree, so the audit did not follow it (M1-ALIAS-00 names it), and no other readable SQL migration under supabase/migrations or prisma/schema.prisma was found, so there was no schema to classify.";

    it("names supabase/migrations when the folder itself is the link out, and reads none of its SQL", () => {
      const f = fixture();
      put(join(f.parent, "outside", "sql", "o.sql"), sql("accounts"));
      mkdirSync(join(f.target, "supabase"), { recursive: true });
      symlinkSync(join(f.parent, "outside", "sql"), join(f.target, "supabase", "migrations"));
      expect(gapOf(f.target)).toBe(`supabase/migrations is a link that${ONE}`);
    });

    it("names supabase when supabase itself is the link out", () => {
      const f = fixture();
      put(join(f.parent, "outside", "sup", "migrations", "o.sql"), sql("accounts"));
      symlinkSync(join(f.parent, "outside", "sup"), join(f.target, "supabase"));
      expect(gapOf(f.target)).toBe(`supabase is a link that${ONE}`);
    });

    it("names a link below migrations when every .sql file sits behind it", () => {
      const f = fixture();
      put(join(f.parent, "outside", "o.sql"), sql("accounts"));
      mkdirSync(join(f.target, "supabase", "migrations"), { recursive: true });
      // The link points at the folder that also holds the mode-000 entry (GitLab#2953): listing it would end the scan with EACCES.
      symlinkSync(join(f.parent, "outside"), join(f.target, "supabase", "migrations", "linked"));
      expect(gapOf(f.target)).toBe(`supabase/migrations/linked is a link that${ONE}`);
    });

    it("names the migrations folder, not supabase, when an in-tree supabase link leads to a migrations folder that links out", () => {
      const f = fixture();
      put(join(f.parent, "outside", "sql", "o.sql"), sql("accounts"));
      mkdirSync(join(f.target, "packages", "db", "supabase"), { recursive: true });
      symlinkSync(join(f.parent, "outside", "sql"), join(f.target, "packages", "db", "supabase", "migrations"));
      symlinkSync("packages/db/supabase", join(f.target, "supabase"));
      const gap = gapOf(f.target);
      expect(gap).toBe(`supabase/migrations is a link that${ONE}`);
      // supabase itself stays inside the tree, so it is not the path named; the inventory names the link out beneath it.
      const aliases = productSourceInventoryForTarget(f.target).unresolvedConfigurations.filter((gapRow) => gapRow.kind === "source-alias").map((gapRow) => gapRow.path);
      expect(aliases.some((path) => path.endsWith("supabase/migrations"))).toBe(true);
      expect(aliases).not.toContain("supabase");
    });

    it("keeps the plain sentence for a directory named x.sql, which is not a link", () => {
      const f = fixture();
      mkdirSync(join(f.target, "supabase", "migrations", "x.sql"), { recursive: true });
      expect(gapOf(f.target)).toBe("No SQL migrations under supabase/migrations and no prisma/schema.prisma were found, so there was no schema to classify.");
    });

    it.skipIf(process.platform === "win32")("keeps the plain sentence for a FIFO named x.sql, which is not a link and is never opened", () => {
      const f = fixture();
      mkdirSync(join(f.target, "supabase", "migrations"), { recursive: true });
      execFileSync("mkfifo", [join(f.target, "supabase", "migrations", "x.sql")]);
      expect(gapOf(f.target)).toBe("No SQL migrations under supabase/migrations and no prisma/schema.prisma were found, so there was no schema to classify.");
    });

    it("names a .sql file link out when it is the only migration", () => {
      const f = fixture();
      put(join(f.parent, "outside", "o.sql"), sql("accounts"));
      mkdirSync(join(f.target, "supabase", "migrations"), { recursive: true });
      symlinkSync(join(f.parent, "outside", "o.sql"), join(f.target, "supabase", "migrations", "ext.sql"));
      expect(gapOf(f.target)).toBe(`supabase/migrations/ext.sql is a link that${ONE}`);
    });

    it("reads the migrations beside a link out, and none of what the link points to", () => {
      const f = fixture();
      put(join(f.parent, "outside", "sql", "o.sql"), sql("accounts"));
      put(join(f.target, "supabase", "migrations", "001.sql"), sql("users"));
      symlinkSync(join(f.parent, "outside", "sql"), join(f.target, "supabase", "migrations", "linked"));
      expect(tablesOf(f.target)).toEqual(["users"]);
    });

    it("keeps the plain none-found sentence when nothing was refused", () => {
      const f = fixture();
      expect(gapOf(f.target)).toBe("No SQL migrations under supabase/migrations and no prisma/schema.prisma were found, so there was no schema to classify.");
    });

    // GitLab #2961: a migration folder the audit may not read is neither a link out nor absent. The paths passed as
    // `disclosed` are the spellings the scan's M1-UNREAD-00 row carries (a folder with a trailing `/`, or the files a Git
    // target's scope copy named beneath it); the sentence must name those and point at that row.
    describe.skipIf(IS_ROOT)("an unreadable migration folder (GitLab #2961)", () => {
      const lock = (path: string) => {
        chmodSync(path, 0);
        cleanups.unshift(() => chmodSync(path, 0o755));
      };
      const gapWith = (target: string, disclosed: string[]) => {
        const result = classifySchema(target, new Set(disclosed));
        return "gap" in result ? result.gap : undefined;
      };
      const TAIL = ", and no other readable SQL migration under supabase/migrations or prisma/schema.prisma was found, so there was no schema to classify.";

      it("says the migrations are present but not readable, naming the folder and M1-UNREAD-00, not 'none found'", () => {
        const f = fixture();
        put(join(f.target, "supabase", "migrations", "locked", "001.sql"), sql("users"));
        lock(join(f.target, "supabase", "migrations", "locked"));
        expect(gapWith(f.target, ["supabase/migrations/locked/"])).toBe(`supabase/migrations/locked/ is present but the audit was not permitted to read it (M1-UNREAD-00 names it)${TAIL}`);
      });

      it("names the files the scan disclosed beneath the folder when it named those (a Git target), the same paths its row lists", () => {
        const f = fixture();
        put(join(f.target, "supabase", "migrations", "locked", "001.sql"), sql("users"));
        put(join(f.target, "supabase", "migrations", "locked", "002.sql"), sql("orders"));
        lock(join(f.target, "supabase", "migrations", "locked"));
        const disclosed = ["supabase/migrations/locked/001.sql", "supabase/migrations/locked/002.sql", "supabase/", "supabase/migrations/", "supabase/migrations/locked/"];
        expect(gapWith(f.target, disclosed)).toBe(`supabase/migrations/locked/001.sql, supabase/migrations/locked/002.sql are present but the audit was not permitted to read them (M1-UNREAD-00 names them)${TAIL}`);
      });

      it("names an unreadable .sql file the same way", () => {
        const f = fixture();
        put(join(f.target, "supabase", "migrations", "001.sql"), sql("users"));
        lock(join(f.target, "supabase", "migrations", "001.sql"));
        expect(gapWith(f.target, ["supabase/migrations/001.sql"])).toBe(`supabase/migrations/001.sql is present but the audit was not permitted to read it (M1-UNREAD-00 names it)${TAIL}`);
      });

      it("names supabase/migrations itself when that folder is the unreadable one", () => {
        const f = fixture();
        put(join(f.target, "supabase", "migrations", "001.sql"), sql("users"));
        lock(join(f.target, "supabase", "migrations"));
        expect(gapWith(f.target, ["supabase/migrations/"])).toBe(`supabase/migrations/ is present but the audit was not permitted to read it (M1-UNREAD-00 names it)${TAIL}`);
      });

      it("gives each cause its own words and row when a link out and an unreadable folder are both present", () => {
        const f = fixture();
        put(join(f.parent, "outside", "sql", "o.sql"), sql("accounts"));
        put(join(f.target, "supabase", "migrations", "locked", "001.sql"), sql("users"));
        symlinkSync(join(f.parent, "outside", "sql"), join(f.target, "supabase", "migrations", "linked"));
        lock(join(f.target, "supabase", "migrations", "locked"));
        expect(gapWith(f.target, ["supabase/migrations/locked/"])).toBe(
          `supabase/migrations/linked is a link that leaves the scanned tree, so the audit did not follow it (M1-ALIAS-00 names it); supabase/migrations/locked/ is present but the audit was not permitted to read it (M1-UNREAD-00 names it)${TAIL}`,
        );
      });

      it("still reads the readable migrations beside an unreadable folder, with no gap", () => {
        const f = fixture();
        put(join(f.target, "supabase", "migrations", "001.sql"), sql("users"));
        put(join(f.target, "supabase", "migrations", "locked", "002.sql"), sql("orders"));
        lock(join(f.target, "supabase", "migrations", "locked"));
        const result = classifySchema(f.target, new Set(["supabase/migrations/locked/"]));
        expect("tables" in result && result.tableBands.map((band) => band.table)).toEqual(["users"]);
      });
    });

    it("reads a link that stays inside the target once, under its own path", () => {
      const f = fixture();
      put(join(f.target, "supabase", "migrations", "001.sql"), sql("users"));
      put(join(f.target, "shared-sql", "b.sql"), sql("customers"));
      symlinkSync("../../shared-sql", join(f.target, "supabase", "migrations", "inner"));
      expect(tablesOf(f.target)).toEqual(["customers", "users"]);
    });
  });
});

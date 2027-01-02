import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildDegradedKnipConfig, buildInferredKnipConfig, mayHoldSupabase, supabaseSigns, detectOrm, detectTargetFramework, detectWorkspaceFrameworks, nonNextWorkspaces, rawSqlDriver } from "./framework-detect.js";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import { productSourceInventoryForScope,productSourceInventoryForTarget } from "../source-inventory.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

vi.mock("../source-inventory.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../source-inventory.js")>();
  return {
    ...actual,
    productSourceInventoryForScope: vi.fn(actual.productSourceInventoryForScope),
    productSourceInventoryForTarget: vi.fn(actual.productSourceInventoryForTarget),
  };
});

// Each case writes a throwaway target tree (the probe is disk-based — it must see vite.config /
// index.html that the in-memory detector source set never carries) and asserts the coarse shape.
const dirs: string[] = [];
afterEach(() => {
  vi.mocked(productSourceInventoryForScope).mockClear();
  vi.mocked(productSourceInventoryForTarget).mockClear();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function makeTarget(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-fw-"));
  dirs.push(dir);
  for (const [rel, text] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(join(full, ".."), { recursive: true });
    writeFileSync(full, text);
  }
  return dir;
}

describe("detectTargetFramework (#573)", () => {
  it("uses the current scope inventory without starting another compiler inventory", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "client" }),
      "tsconfig.json": JSON.stringify({ compilerOptions: { noEmit: true } }),
      "index.html": "<html></html>",
      "src/main.ts": "export const mode = import.meta.env.MODE;\n",
    });
    const scope = { root: dir, inventory: productSourceInventoryForTarget(dir) };
    vi.mocked(productSourceInventoryForTarget).mockClear();
    expect(detectTargetFramework(dir, scope)).toBe("vite");
    expect(productSourceInventoryForTarget).not.toHaveBeenCalled();
    expect(detectTargetFramework(dir)).toBe("vite");
    expect(productSourceInventoryForTarget).toHaveBeenCalledTimes(1);
  });

  it("refreshes standalone detection after source, compiler config and package changes", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "client" }),
      "tsconfig.json": JSON.stringify({ compilerOptions: { outDir: "build" }, files: ["main.ts"] }),
      "index.html": "<html></html>",
      "main.ts": "export const value = 1;\n",
      "build/client.ts": "export const mode = import.meta.env.MODE;\n",
    });
    expect(detectTargetFramework(dir)).toBe("other");
    writeFileSync(join(dir, "main.ts"), "export const mode = import.meta.env.MODE;\n");
    expect(detectTargetFramework(dir)).toBe("vite");
    writeFileSync(join(dir, "main.ts"), "export const value = 1;\n");
    writeFileSync(join(dir, "tsconfig.json"), JSON.stringify({ compilerOptions: { noEmit: true }, files: ["main.ts"] }));
    expect(detectTargetFramework(dir)).toBe("vite");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { next: "1" } }));
    expect(detectTargetFramework(dir)).toBe("next");
  });

  it("refreshes compiler-live framework inputs after an external child prepares a dependency", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "client" }),
      "tsconfig.json": JSON.stringify({ compilerOptions: { outDir: "build", moduleResolution: "node" }, files: ["main.ts"] }),
      "index.html": "<html></html>\n",
      "main.ts": 'import "prepared";\n',
      "build/authored.ts": "export interface Value { value: number }\nexport const mode = import.meta.env.MODE;\n",
    });
    expect(detectTargetFramework(dir)).toBe("other");
    execFileSync(process.execPath, ["-e", `
      const fs = require("node:fs");
      const path = require("node:path");
      const dependency = path.join(process.argv[1], "node_modules/prepared");
      fs.mkdirSync(dependency, { recursive: true });
      fs.writeFileSync(path.join(dependency, "index.d.ts"), 'export type Value = import("../../build/authored").Value;\\n');
    `, dir]);
    expect(detectTargetFramework(dir)).toBe("vite");
  });

  it("detects Vite from a vite.config + index.html + import.meta.env SPA export", () => {
    const dir = makeTarget({
      "vite.config.ts": `import { defineConfig } from "vite";\nexport default defineConfig({});\n`,
      "index.html": `<!doctype html><html><body><div id="root"></div><script type="module" src="/src/main.tsx"></script></body></html>`,
      "package.json": JSON.stringify({ name: "spa", devDependencies: { vite: "^5.0.0" } }),
      "src/lib/supabaseClient.ts": `const url = import.meta.env.VITE_SUPABASE_URL;\nexport const x = url;\n`,
    });
    expect(detectTargetFramework(dir)).toBe("vite");
  });

  it("detects Vite from index.html + import.meta.env even with no vite.config or vite dep", () => {
    const dir = makeTarget({
      "index.html": `<!doctype html><div id="root"></div>`,
      "package.json": JSON.stringify({ name: "spa", dependencies: { react: "^18.0.0" } }),
      "src/main.tsx": `const key = import.meta.env.VITE_OPENAI_API_KEY;\nexport default key;\n`,
    });
    expect(detectTargetFramework(dir)).toBe("vite");
  });

  it("detects Next from a `next` dependency in package.json", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "app", dependencies: { next: "14.2.0", react: "^18.0.0" } }),
      "app/page.tsx": `export default function Page() {\n  return <div />;\n}\n`,
    });
    expect(detectTargetFramework(dir)).toBe("next");
  });

  it("detects Next from a next.config file with no explicit dep entry", () => {
    const dir = makeTarget({
      "next.config.mjs": `export default {};\n`,
      "package.json": JSON.stringify({ name: "app" }),
      "app/page.tsx": `export default function Page() {\n  return <div />;\n}\n`,
    });
    expect(detectTargetFramework(dir)).toBe("next");
  });

  it("prefers Next when both Next and Vite signals are present (never suppress a real Next app)", () => {
    const dir = makeTarget({
      "next.config.js": `module.exports = {};\n`,
      "vite.config.ts": `export default {};\n`,
      "package.json": JSON.stringify({ name: "hybrid", dependencies: { next: "14.0.0" }, devDependencies: { vite: "^5.0.0" } }),
    });
    expect(detectTargetFramework(dir)).toBe("next");
  });

  it("returns `other` for a plain library with neither framework's shape", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "lib", dependencies: { lodash: "^4.0.0" } }),
      "src/index.ts": `export const add = (a: number, b: number) => a + b;\n`,
    });
    expect(detectTargetFramework(dir)).toBe("other");
  });

  // #872: these all used to land in `other` (or in `vite`, since they build on it) — the bucket
  // with no compensating behaviour, where M9's Next-shaped checks ran and nothing was disclosed.
  it("names each recognised non-Next framework instead of collapsing it into `other`/`vite`", () => {
    const cases: [Record<string, string>, string][] = [
      [{ "@remix-run/react": "^2.0.0" }, "remix"],
      [{ "@react-router/dev": "^7.0.0" }, "react-router"],
      [{ "@tanstack/react-start": "^1.0.0" }, "tanstack-start"],
      [{ astro: "^4.0.0" }, "astro"],
      [{ "@sveltejs/kit": "^2.0.0" }, "sveltekit"],
      [{ nuxt: "^3.0.0" }, "nuxt"],
    ];
    for (const [deps, expected] of cases) {
      // Each of these ships Vite; the framework must win over the bundler it happens to use.
      const dir = makeTarget({ "package.json": JSON.stringify({ name: "app", dependencies: { ...deps, vite: "^5.0.0" } }) });
      expect(detectTargetFramework(dir), expected).toBe(expected);
    }
  });

  it("detects a framework from its config file when the deps live in a parent manifest", () => {
    const dir = makeTarget({ "astro.config.mjs": `export default {};\n`, "package.json": JSON.stringify({ name: "site" }) });
    expect(detectTargetFramework(dir)).toBe("astro");
  });

  it("still prefers Next over a recognised framework's signature (never suppress a real Next app)", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "app", dependencies: { next: "14.2.0", astro: "^4.0.0" } }),
    });
    expect(detectTargetFramework(dir)).toBe("next");
  });

  it("treats a malformed package.json as no dependency signal (no crash)", () => {
    const dir = makeTarget({
      "package.json": `{ not valid json`,
      "vite.config.js": `export default {};\n`,
    });
    expect(detectTargetFramework(dir)).toBe("vite");
  });
});

// #757 (part of #756): ORM/architecture detection — decides whether the Supabase-specific RLS
// detectors have a surface to analyze. Supabase must win when both signatures are present so a real
// RLS surface is never suppressed just because Prisma is also a dependency.
describe("supabaseSigns manifest size limit (GitLab#3276)", () => {
  it("counts a manifest over 1 MiB as unread instead of reading it", () => {
    const padded = (bytes: number): string => makeTarget({ "package.json": "{}", "apps/api/requirements.txt": "#".repeat(bytes) });
    expect(mayHoldSupabase(padded(1024 * 1024))).toBe(false);
    expect(supabaseSigns(padded(1024 * 1024 + 1))).toEqual([{ path: "apps/api/requirements.txt", signPhrase: "apps/api/requirements.txt could not be read, so what it declares is not known", followed: false }]);
  });
});

describe("detectOrm (#757)", () => {
  it("uses a current inventory for ORM detection and refreshes standalone calls after a child changes the manifest", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ dependencies: { "@prisma/client": "1" } }),
      "source.ts": "export const live = true;\n",
    });
    const scope = { root: dir, inventory: productSourceInventoryForTarget(dir) };
    vi.mocked(productSourceInventoryForTarget).mockClear();
    expect(detectOrm(dir, scope)).toBe("prisma");
    expect(productSourceInventoryForTarget).not.toHaveBeenCalled();
    expect(detectOrm(dir)).toBe("prisma");
    execFileSync(process.execPath, ["-e", 'require("node:fs").writeFileSync(process.argv[1], JSON.stringify({dependencies:{"@supabase/supabase-js":"1"}}))', join(dir, "package.json")]);
    expect(detectOrm(dir)).toBe("supabase");
    expect(productSourceInventoryForTarget).toHaveBeenCalledTimes(2);
  });

  it("detects Prisma from a prisma/schema.prisma + @prisma/client dep (Next+Prisma, no Supabase)", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "app", dependencies: { next: "14.2.5", "@prisma/client": "^5.18.0" } }),
      "prisma/schema.prisma": `datasource db {\n  provider = "postgresql"\n  url = env("DATABASE_URL")\n}\nmodel Note { id String @id }\n`,
    });
    expect(detectOrm(dir)).toBe("prisma");
  });

  it("detects Prisma from a root schema.prisma with no dep entry", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "app" }),
      "schema.prisma": `model User { id String @id }\n`,
    });
    expect(detectOrm(dir)).toBe("prisma");
  });

  it("detects Supabase from a supabase/migrations directory", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "app", dependencies: { next: "14.2.5" } }),
      "supabase/migrations/0001_init.sql": `create table public.notes (id uuid primary key);`,
    });
    expect(detectOrm(dir)).toBe("supabase");
  });

  it("prefers Supabase when both signatures appear (never suppress a real RLS surface)", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "app", dependencies: { "@supabase/supabase-js": "^2.45.0", "@prisma/client": "^5.18.0" } }),
      "prisma/schema.prisma": `model Note { id String @id }\n`,
      "supabase/migrations/0001_init.sql": `create table public.notes (id uuid primary key);`,
    });
    expect(detectOrm(dir)).toBe("supabase");
  });

  it("returns `unknown` for a target with neither ORM's signature", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "lib", dependencies: { lodash: "^4.0.0" } }),
    });
    expect(detectOrm(dir)).toBe("unknown");
  });

  // #869: everything non-Supabase/non-Prisma used to collapse into `unknown`, which M1 read as
  // "nothing recognised" and reported nothing about. Each recognised layer now names itself so the
  // scan can disclose that its tenant-scope shapes were not assessed.
  it("names each recognised-but-unsupported ORM instead of collapsing it into `unknown`", () => {
    const cases: [string, string][] = [
      ["drizzle-orm", "drizzle"],
      ["kysely", "kysely"],
      ["typeorm", "typeorm"],
      ["sequelize", "sequelize"],
      ["knex", "knex"],
      ["mongoose", "mongoose"],
    ];
    for (const [dep, expected] of cases) {
      const dir = makeTarget({ "package.json": JSON.stringify({ name: "app", dependencies: { [dep]: "^1.0.0" } }) });
      expect(detectOrm(dir), dep).toBe(expected);
    }
  });

  it("names an ORM ahead of the raw driver it sits on (Drizzle over `pg`)", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "app", dependencies: { "drizzle-orm": "^0.30.0", pg: "^8.12.0" } }),
    });
    expect(detectOrm(dir)).toBe("drizzle");
  });

  it("resolves a bare Postgres driver to `raw-sql` (#861)", () => {
    const dir = makeTarget({ "package.json": JSON.stringify({ name: "app", dependencies: { pg: "^8.12.0" } }) });
    expect(detectOrm(dir)).toBe("raw-sql");
  });

  it("keeps Supabase winning over a recognised ORM in the same manifest", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "app", dependencies: { "@supabase/supabase-js": "^2.45.0", "drizzle-orm": "^0.30.0" } }),
    });
    expect(detectOrm(dir)).toBe("supabase");
  });
});

// #861: the positive raw-SQL signal — a declared driver dependency — that tells a `pg`/postgres.js
// target apart from a genuinely DB-less app, so the M9 data-layer disclosure can name the driver.
describe("rawSqlDriver (#861)", () => {
  it("names the declared driver for each supported raw-SQL client", () => {
    expect(rawSqlDriver(`{"dependencies":{"pg":"^8.12.0"}}`)).toBe("pg");
    expect(rawSqlDriver(`{"dependencies":{"postgres":"^3.4.0"}}`)).toBe("postgres");
    expect(rawSqlDriver(`{"dependencies":{"@neondatabase/serverless":"^0.9.0"}}`)).toBe("@neondatabase/serverless");
  });

  it("returns undefined for an app that declares no database driver", () => {
    expect(rawSqlDriver(`{"dependencies":{"next":"14.2.5","react":"^18.0.0"}}`)).toBeUndefined();
    expect(rawSqlDriver(undefined)).toBeUndefined();
  });
});

// #696: the knip config Harvey generates for a config-less scope. The universal entry set (test
// files above all) is the measured lever; installed framework plugins retain ownership of routes.
describe("buildInferredKnipConfig (#696)", () => {
  it("always declares the universal test/script/config entry globs (the dominant lever)", () => {
    for (const fw of ["next", "vite", "other"] as const) {
      const entry = buildInferredKnipConfig(fw).entry as string[];
      expect(entry).toContain("**/*.{test,spec}.{ts,tsx,js,jsx}");
      expect(entry).toContain("load-tests/**/*.{ts,js}");
      expect(entry).toContain("scripts/**/*.{ts,js,mjs}");
    }
  });

  it("does not shadow installed Next plugin route discovery with degraded guesses", () => {
    const entry = buildInferredKnipConfig("next").entry as string[];
    expect(entry.some((g) => g.startsWith("app/**/") && g.includes("page"))).toBe(false);
    expect(entry).not.toContain("next.config.{js,mjs,cjs,ts}");
  });

  it("does not shadow installed Vite plugin entry discovery with degraded guesses", () => {
    const entry = buildInferredKnipConfig("vite").entry as string[];
    expect(entry).not.toContain("index.html");
    expect(entry).not.toContain("vite.config.{ts,js,mjs,cjs}");
  });

  it("adds no framework globs for an `other` scope (universal set only)", () => {
    const entry = buildInferredKnipConfig("other").entry as string[];
    expect(entry.some((g) => g.includes("app/**") || g.includes("index.html"))).toBe(false);
  });

  it("carries the #695 ignoreExportsUsedInFile default", () => {
    expect(buildInferredKnipConfig("next").ignoreExportsUsedInFile).toEqual({ interface: true, type: true });
  });
});

describe("buildDegradedKnipConfig (#810)", () => {
  it("disables every named plugin so knip loads no target config file, while keeping the inferred entries", () => {
    const config = buildDegradedKnipConfig("vite", ["vite", "vitest", "storybook"]);
    // no plugin's config file is loaded — the whole point, so a missing-node_modules target's
    // vite.config/next.config imports never need to resolve.
    expect(config.vite).toBe(false);
    expect(config.vitest).toBe(false);
    expect(config.storybook).toBe(false);
    // still the inferred entry graph + #695 default, so real entries stand in for what the disabled
    // plugins would have contributed.
    expect((config.entry as string[])).toContain("index.html");
    expect((config.entry as string[])).toContain("**/*.{test,spec}.{ts,tsx,js,jsx}");
    expect(config.ignoreExportsUsedInFile).toEqual({ interface: true, type: true });
  });

  it("adds bounded framework-contract entries only to the degraded shape", () => {
    expect(buildDegradedKnipConfig("next", []).entry).toContain("next.config.{js,mjs,cjs,ts}");
    expect(buildInferredKnipConfig("next").entry).not.toContain("next.config.{js,mjs,cjs,ts}");
  });

  it.each(["remix", "react-router"] as const)(
    "preserves %s framework-contract routes when plugins/config cannot load",
    (framework) => {
      const config = buildDegradedKnipConfig(framework, ["remix", "react-router"]);
      expect(config.remix).toBe(false);
      expect(config["react-router"]).toBe(false);
      expect(config.entry).toEqual(expect.arrayContaining([
        "app/root.{ts,tsx,js,jsx}",
        "app/routes.{ts,tsx,js,jsx}",
        "app/routes/*/route.{ts,tsx,js,jsx}",
      ]));
      expect(config.entry).not.toContain("app/routes/**/*.{ts,tsx,js,jsx}");
    },
  );
});

// #597: a monorepo ROOT has no vite.config/next.config of its own — they live in the workspace app
// dirs — so `detectTargetFramework(root)` returns `other`. The per-workspace resolution walks the
// workspace globs (via discoverTargets) and detects a framework for each app, so the M9 gate can
// suppress the SSR family per Vite app instead of false-firing across the whole tree.
describe("monorepo-aware framework resolution (#597)", () => {
  function monorepo(): string {
    return makeTarget({
      "package.json": JSON.stringify({ name: "root", private: true }),
      "pnpm-workspace.yaml": `packages:\n  - "apps/*"\n`,
      "apps/web/package.json": JSON.stringify({ name: "web", devDependencies: { vite: "^5.0.0" } }),
      "apps/web/vite.config.ts": `import { defineConfig } from "vite";\nexport default defineConfig({});\n`,
      "apps/web/src/App.tsx": `export default function App() {\n  return <div>{window.innerWidth}</div>;\n}\n`,
      "apps/api/package.json": JSON.stringify({ name: "api", dependencies: { next: "14.2.0" } }),
      "apps/api/app/page.tsx": `export default function Page() {\n  return <div />;\n}\n`,
    });
  }

  it("returns `other` at the root (documents the #575 regression premise)", () => {
    expect(detectTargetFramework(monorepo())).toBe("other");
  });

  it("resolves a framework per workspace", () => {
    const byRel = new Map(detectWorkspaceFrameworks(monorepo()).map((w) => [w.rel, w.framework]));
    expect(byRel.get("apps/web")).toBe("vite");
    expect(byRel.get("apps/api")).toBe("next");
  });

  it("rebases one root inventory across members, retaining parent exclusions and canonical aliases", () => {
    const root = makeTarget({
      "package.json": JSON.stringify({ private: true, workspaces: ["apps/*"] }),
      "tsconfig.json": JSON.stringify({ files: ["entry.ts"], compilerOptions: { outDir: "apps/archive" } }),
      "entry.ts": "export const live = true;\n",
      "apps/archive/package.json": JSON.stringify({ dependencies: { next: "1" } }),
      "apps/archive/page.tsx": "export default function Page() { return null; }\n",
      "apps/api/package.json": JSON.stringify({ dependencies: { next: "1" } }),
      "apps/client/package.json": JSON.stringify({ name: "client" }),
      "apps/client/index.html": "<html></html>\n",
      "apps/client/main.ts": "export const mode = import.meta.env.MODE;\n",
    });
    const expected = detectWorkspaceFrameworks(root);
    expect(expected).toEqual([
      { rel: "apps/api", framework: "next" },
      { rel: "apps/archive", framework: "other" },
      { rel: "apps/client", framework: "vite" },
    ]);
    const scope = { root: realpathSync(root), inventory: productSourceInventoryForTarget(root) };
    const alias = `${root}-alias`;
    symlinkSync(root, alias);
    dirs.push(alias);
    vi.mocked(productSourceInventoryForTarget).mockClear();
    expect(detectWorkspaceFrameworks(root, scope)).toEqual(expected);
    expect(detectWorkspaceFrameworks(alias, scope)).toEqual(expected);
    expect(nonNextWorkspaces(alias, scope)).toEqual([{ rel: "apps/client", framework: "vite" }]);
    expect(productSourceInventoryForTarget).not.toHaveBeenCalled();

    writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ files: ["entry.ts"], compilerOptions: { noEmit: true } }));
    expect(detectWorkspaceFrameworks(root).find((member) => member.rel === "apps/archive")?.framework).toBe("next");
    expect(productSourceInventoryForTarget).toHaveBeenCalled();
  });

  it("rejects another target's supplied inventory for every framework and ORM reader", () => {
    const root = monorepo();
    const other = makeTarget({ "package.json": "{}\n" });
    const scope = { root: other, inventory: productSourceInventoryForTarget(other) };
    for (const read of [detectTargetFramework, detectOrm, detectWorkspaceFrameworks, nonNextWorkspaces]) {
      expect(() => read(root, scope)).toThrow("different scope");
    }
  });

  it("runs the actual static CLI with one original inventory and one shared scratch inventory", async () => {
    const root = makeTarget({
      "package.json": JSON.stringify({ private: true, workspaces: ["apps/*"], dependencies: { pg: "1" } }),
      "tsconfig.json": JSON.stringify({ compilerOptions: { noEmit: true } }),
      "apps/api/package.json": JSON.stringify({ dependencies: { next: "1" } }),
      "apps/api/app/page.tsx": "export const value = input as any;\n",
      "apps/client/package.json": JSON.stringify({ name: "client" }),
      "apps/client/index.html": "<html></html>\n",
      "apps/client/main.ts": "export const mode = import.meta.env.MODE;\n",
      "test_example.py": "def test_example():\n    assert True\n",
    });
    execFileSync("git", ["init", "-q", root]);
    execFileSync("git", ["-C", root, "add", "."]);
    const output = makeTarget({});
    const findingsPath = join(output, "findings.json");
    const scopePath = join(output, "scope.json");
    const argv = process.argv;
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    vi.mocked(productSourceInventoryForTarget).mockClear();
    process.argv = [process.execPath, "static-detect.ts", root, "--out", findingsPath, "--scope-out", scopePath];
    try {
      await import("../cli/static-detect.js");
      const calls = vi.mocked(productSourceInventoryForTarget).mock.calls;
      expect(calls).toHaveLength(2);
      expect(calls[0]?.[0]).toBe(root);
      expect(calls[1]?.[0]).not.toBe(root);
      expect(calls[1]?.[0]).toContain("harvey-scan-scope-");
      const scratchInventory = vi.mocked(productSourceInventoryForTarget).mock.results[1]?.value;
      expect(productSourceInventoryForScope).toHaveBeenCalledTimes(2);
      for (const [scopeRoot, , inventory] of vi.mocked(productSourceInventoryForScope).mock.calls) {
        expect(scopeRoot).toBe(calls[1]?.[0]);
        expect(inventory, "workspace rebase must reuse the scratch root inventory").toBe(scratchInventory);
      }
      const findings = JSON.parse(readFileSync(findingsPath, "utf8")) as { taxonomy: string }[];
      expect(findings.map((finding) => finding.taxonomy)).toEqual(expect.arrayContaining([
        "M5 — Type escape (`as any`)", "M8 — Production-independent assertion",
      ]));
      expect(JSON.parse(readFileSync(scopePath, "utf8"))).toMatchObject({ scanner: "detect-static", unitsExamined: 6 });
    } finally {
      process.argv = argv;
      log.mockRestore();
    }
  });

  // #1682 through the real CLI entry: a Remix ROOT app must still discover its TanStack Start workspace.
  // Reverting static-detect's `isVite ? [] : nonNextWorkspaces(...)` loses the workspace's own leak.
  it("static-detect on a Remix root runs the TanStack workspace's adapter over its files (#1682)", async () => {
    const fixture = (rel: string) => readFileSync(new URL(`../detectors/__fixtures__/${rel}`, import.meta.url), "utf8");
    const root = makeTarget({
      "package.json": JSON.stringify({ name: "root", dependencies: { "@remix-run/react": "^2.0.0" }, workspaces: ["apps/*"] }),
      "app/routes/dashboard.tsx": fixture("remix/leak/positive/app/routes/dashboard.tsx.txt"),
      "apps/t/package.json": JSON.stringify({ name: "t", dependencies: { "@tanstack/react-start": "^1.0.0" } }),
      "apps/t/app/user.tsx": fixture("tanstack/leak/positive/app/user.tsx.txt"),
    });
    execFileSync("git", ["init", "-q", root]);
    execFileSync("git", ["-C", root, "add", "."]);
    const output = makeTarget({});
    const findingsPath = join(output, "findings.json");
    const argv = process.argv;
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    process.argv = [process.execPath, "static-detect.ts", root, "--out", findingsPath, "--scope-out", join(output, "scope.json")];
    try {
      vi.resetModules();
      await import("../cli/static-detect.js");
      const findings = JSON.parse(readFileSync(findingsPath, "utf8")) as { taxonomy: string; location: string }[];
      const leaks = findings.filter((f) => f.taxonomy === "M9 — Server→client data leak").map((f) => f.location.split("/")[0]!).sort();
      expect(leaks).toEqual(["app", "apps"]);
    } finally {
      process.argv = argv;
      log.mockRestore();
    }
  });

  it("lists only the non-Next workspaces, with their framework (workspace-relative, POSIX-separated)", () => {
    expect(nonNextWorkspaces(monorepo())).toEqual([{ rel: "apps/web", framework: "vite" }]);
  });

  // #872: a SvelteKit/Astro/Nuxt workspace used to resolve as `vite` (they all declare it) and was
  // suppressed on that basis. Now that it has its own value it must STILL be listed here, or M9's
  // Next-shaped pass would start running over it.
  it("lists a recognised non-Next SSR workspace too, not just Vite SPAs", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "root", private: true }),
      "pnpm-workspace.yaml": `packages:\n  - "apps/*"\n`,
      "apps/site/package.json": JSON.stringify({ name: "site", devDependencies: { "@sveltejs/kit": "^2.0.0", vite: "^5.0.0" } }),
      "apps/api/package.json": JSON.stringify({ name: "api", dependencies: { next: "14.2.0" } }),
    });
    expect(nonNextWorkspaces(dir)).toEqual([{ rel: "apps/site", framework: "sveltekit" }]);
  });

  // #1577 production seam: real workspace discovery on disk feeds the M9 workspace dispatch, so a
  // Remix / RR7 / TanStack Start workspace reaches its adapter and Astro is disclosed, not skipped.
  it("examines Remix/RR7/TanStack workspaces and discloses the adapter-less one (#1577)", () => {
    const fixture = (rel: string) => readFileSync(new URL(`../detectors/__fixtures__/${rel}`, import.meta.url), "utf8");
    const remixLoader = fixture("remix/leak/positive/app/routes/dashboard.tsx.txt");
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "root", private: true }),
      "pnpm-workspace.yaml": `packages:\n  - "apps/*"\n`,
      "apps/remix/package.json": JSON.stringify({ name: "remix", dependencies: { "@remix-run/react": "^2.0.0" } }),
      "apps/remix/app/routes/dashboard.tsx": remixLoader,
      "apps/rr7/package.json": JSON.stringify({ name: "rr7", devDependencies: { "@react-router/dev": "^7.0.0" } }),
      "apps/rr7/app/routes/dashboard.tsx": remixLoader,
      "apps/tan/package.json": JSON.stringify({ name: "tan", dependencies: { "@tanstack/react-start": "^1.0.0" } }),
      "apps/tan/app/user.tsx": fixture("tanstack/leak/positive/app/user.tsx.txt"),
      "apps/site/package.json": JSON.stringify({ name: "site", devDependencies: { astro: "^4.0.0" } }),
      "apps/site/src/page.tsx": remixLoader,
      "apps/api/package.json": JSON.stringify({ name: "api", dependencies: { next: "14.2.0" } }),
    });
    const ws = nonNextWorkspaces(dir);
    expect(ws.map((w) => `${w.rel}:${w.framework}`).sort()).toEqual(["apps/remix:remix", "apps/rr7:react-router", "apps/site:astro", "apps/tan:tanstack-start"]);
    const sources = ["apps/remix/app/routes/dashboard.tsx", "apps/rr7/app/routes/dashboard.tsx", "apps/tan/app/user.tsx", "apps/site/src/page.tsx"].map((path) => ({
      path,
      text: readFileSync(join(dir, path), "utf8"),
    }));
    const findings = detectAppRouterFindings(sources, detectTargetFramework(dir), ws);
    const leaks = findings.filter((f) => f.taxonomy === "M9 — Server→client data leak").map((f) => f.location.split("/").slice(0, 2).join("/"));
    expect(leaks.sort()).toEqual(["apps/remix", "apps/rr7", "apps/tan"]);
    const unsupported = findings.filter((f) => f.taxonomy === "M9 — Not assessed (framework unsupported)");
    expect(unsupported.map((f) => f.location)).toEqual(["apps/site"]);
  });

  // #1682 production seam: real workspace discovery of NESTED workspaces and of a Remix ROOT app
  // that has workspaces of its own, carried through to the delivered M9 findings.
  it("reports one finding per defect for nested workspaces, and runs a Remix root's workspace adapter (#1682)", () => {
    const fixture = (rel: string) => readFileSync(new URL(`../detectors/__fixtures__/${rel}`, import.meta.url), "utf8");
    const remixLoader = fixture("remix/leak/positive/app/routes/dashboard.tsx.txt");
    const nestedDir = makeTarget({
      "package.json": JSON.stringify({ name: "root", private: true }),
      "pnpm-workspace.yaml": `packages:\n  - "libs/*"\n  - "libs/*/*"\n`,
      "libs/a/package.json": JSON.stringify({ name: "a", dependencies: { "@remix-run/react": "^2.0.0" } }),
      "libs/a/app/routes/dashboard.tsx": remixLoader,
      "libs/a/b/package.json": JSON.stringify({ name: "b", devDependencies: { "@react-router/dev": "^7.0.0" }, dependencies: { "@prisma/client": "^5.0.0" } }),
      "libs/a/b/app/routes/dashboard.tsx": remixLoader,
    });
    const nested = nonNextWorkspaces(nestedDir);
    expect(nested.map((w) => `${w.rel}:${w.framework}:${w.orm ?? "none"}`).sort()).toEqual(["libs/a/b:react-router:prisma", "libs/a:remix:none"]);
    const sourcesOf = (dir: string, paths: string[]) => paths.map((path) => ({ path, text: readFileSync(join(dir, path), "utf8") }));
    const nestedFindings = detectAppRouterFindings(
      sourcesOf(nestedDir, ["libs/a/app/routes/dashboard.tsx", "libs/a/b/app/routes/dashboard.tsx"]),
      detectTargetFramework(nestedDir),
      nested,
      detectOrm(nestedDir),
    );
    const leakLocations = nestedFindings.filter((f) => f.taxonomy === "M9 — Server→client data leak").map((f) => f.location);
    // libs/a is Remix with no ORM: it leaks once. libs/a/b declares Prisma: its leak check is
    // disclosed as not assessed under ITS data layer, not run with the root's (Supabase-shaped) one.
    expect(leakLocations).toEqual(["libs/a/app/routes/dashboard.tsx:7"]);
    expect(nestedFindings.filter((f) => f.taxonomy === "M9 — Server→client data leak — not assessed" && f.title.includes("Prisma"))).toHaveLength(1);

    const rootDir = makeTarget({
      "package.json": JSON.stringify({ name: "root", dependencies: { "@remix-run/react": "^2.0.0" }, workspaces: ["apps/*"] }),
      "app/routes/dashboard.tsx": remixLoader,
      "apps/t/package.json": JSON.stringify({ name: "t", dependencies: { "@tanstack/react-start": "^1.0.0" } }),
      "apps/t/app/user.tsx": fixture("tanstack/leak/positive/app/user.tsx.txt"),
    });
    expect(detectTargetFramework(rootDir)).toBe("remix");
    const rootWorkspaces = nonNextWorkspaces(rootDir);
    expect(rootWorkspaces.map((w) => `${w.rel}:${w.framework}`)).toEqual(["apps/t:tanstack-start"]);
    const rootFindings = detectAppRouterFindings(sourcesOf(rootDir, ["app/routes/dashboard.tsx", "apps/t/app/user.tsx"]), "remix", rootWorkspaces);
    expect(rootFindings.filter((f) => f.taxonomy === "M9 — Server→client data leak").map((f) => f.location.split("/")[0]).sort()).toEqual(["app", "apps"]);
  });

  // #1825: a Next workspace under a Vite-tooling root is dispatched too; under any other root it is not.
  it("lists a Next workspace only when the root is a Vite-tooling app", () => {
    const workspaces = {
      "apps/web/package.json": JSON.stringify({ name: "web", dependencies: { next: "14.2.0" } }),
    };
    const remixRoot = makeTarget({
      "package.json": JSON.stringify({ name: "root", dependencies: { "@remix-run/react": "^2.0.0" }, workspaces: ["apps/*"] }),
      ...workspaces,
    });
    expect(nonNextWorkspaces(remixRoot).map((w) => `${w.rel}:${w.framework}`)).toEqual(["apps/web:next"]);
    const plainRoot = makeTarget({
      "package.json": JSON.stringify({ name: "root", private: true, workspaces: ["apps/*"] }),
      ...workspaces,
    });
    expect(nonNextWorkspaces(plainRoot)).toEqual([]);
  });

  it("returns [] for a single-app repo (root verdict handles it, no workspace prefixes)", () => {
    const dir = makeTarget({
      "package.json": JSON.stringify({ name: "spa", devDependencies: { vite: "^5.0.0" } }),
      "vite.config.ts": `export default {};\n`,
    });
    expect(nonNextWorkspaces(dir)).toEqual([]);
  });
});

// GitLab #3310: an AST engine that says its check did not run must not have its silence scored as a fix.

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import { detectPerfCodeFindings } from "../detectors/perf-code.js";
import type { Finding } from "../findings.js";
import { runGate, type GateStatus } from "./gate.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tree(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-unchecked-"));
  created.push(dir);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

const sources = (files: Record<string, string>) => Object.entries(files).map(([path, text]) => ({ path, text }));
const pkg = (dependencies: Record<string, string>): string => JSON.stringify({ dependencies });

function finding(taxonomy: string, file: string): Finding {
  return {
    id: "F-01", title: "t", severity: "Low", confidence: "Likely", category: "Performance", taxonomy,
    location: `${file}:1`, status: "Open", evidence: "planted", impact: "i", fix: "f", value: 3, ease: 3, safety: 3,
  };
}

async function gate(f: Finding, files: Record<string, string>, delivered: Finding[] = []): Promise<{ status: GateStatus; detail: string }> {
  const report = await runGate([f, ...delivered], tree(files));
  return report.results[0]!;
}

const clean = "export default function P() { return null }\n";

describe("M7 barrel imports through the gate", () => {
  const page = 'import { Camera } from "lucide-react";\nexport default function P() { return <Camera /> }\n';
  const at = (next: string) => ({ "package.json": pkg({ next }), "app/page.tsx": page });
  const barrel = () => detectPerfCodeFindings(sources(at("13.4.0"))).find((f) => f.taxonomy === "M7 — Unoptimized barrel import")!;

  it("stays open on the version it was raised on and closes on a real upgrade", async () => {
    expect((await gate(barrel(), at("13.4.0"))).status).toBe("persistent");
    expect((await gate(barrel(), at("14.2.0"))).status).toBe("resolved");
  });

  it.each(["latest", "catalog:", "^13"])("is unverifiable when next is %s, because the check did not run", async (next) => {
    const result = await gate(barrel(), at(next));
    expect(result.status).toBe("unverifiable");
    expect(result.detail).toContain("Barrel imports not assessed");
  });

  it("closes when the row is only a method note: another manifest was read below 13.5", async () => {
    const files = { "package.json": pkg({ next: "13.4.0" }), "apps/b/package.json": pkg({ next: "latest" }), "app/page.tsx": clean };
    expect((await gate(barrel(), files)).status).toBe("resolved");
  });

  it("does not withhold the engine's other checks", async () => {
    const files = { "package.json": pkg({ next: "latest" }), "app/page.tsx": clean };
    expect((await gate(finding("M7 — JSON deep-clone", "app/page.tsx"), files)).status).toBe("resolved");
  });

  it.each([
    ["turned off", "false"],
    ["set from a variable", "process.env.RC"],
  ])("is unverifiable for a compiler-only check when React Compiler is %s", async (_label, flag) => {
    const files = { "package.json": pkg({ next: "14.2.0" }), "next.config.js": `module.exports = { reactCompiler: ${flag} }\n`, "app/page.tsx": clean };
    expect((await gate(finding("M7 — Inline literal prop", "app/page.tsx"), files)).status).toBe("unverifiable");
  });

  it("closes a compiler-only check with the compiler still on", async () => {
    const files = { "package.json": pkg({ next: "14.2.0" }), "next.config.js": "module.exports = { reactCompiler: true }\n", "app/page.tsx": clean };
    expect((await gate(finding("M7 — Inline literal prop", "app/page.tsx"), files)).status).toBe("resolved");
  });
});

describe("M9 not-assessed rows through the gate", () => {
  const supabase = pkg({ next: "14.2.0", "@supabase/supabase-js": "2.0.0" });
  const prisma = pkg({ next: "14.2.0", "@prisma/client": "5.0.0" });
  const app = (manifest: string, extra: Record<string, string> = {}) => ({ "package.json": manifest, "app/page.tsx": clean, ...extra });
  const rows = (files: Record<string, string>, framework: "next" | "astro", orm: "prisma" | "supabase" = "supabase") =>
    detectAppRouterFindings(sources(files), framework, [], orm);

  it.each(["M9 — Server→client data leak", "M9 — Unsafe/missing cache config", "M9 — Data-fetching waterfall"])(
    "%s is unverifiable once the data layer is one the check does not read",
    async (taxonomy) => {
      expect((await gate(finding(taxonomy, "app/page.tsx"), app(supabase))).status).toBe("resolved");
      expect((await gate(finding(taxonomy, "app/page.tsx"), app(prisma))).status).toBe("unverifiable");
    },
  );

  it("closes a return-value leak raised on a Prisma target, whose report already carried the data-layer row", async () => {
    const delivered = rows(app(prisma), "next", "prisma");
    expect(delivered.map((f) => f.taxonomy)).toContain("M9 — Server→client data leak — not assessed");
    expect((await gate(finding("M9 — Server→client data leak", "app/page.tsx"), app(prisma), delivered)).status).toBe("resolved");
  });

  it.each(["astro", "@remix-run/react"])("is unverifiable for a route segment config finding once the app moves to %s", async (dependency) => {
    const moved = pkg({ [dependency]: "4.0.0" });
    expect((await gate(finding("M9 — Unsafe route segment config", "app/page.tsx"), app(moved))).status).toBe("unverifiable");
  });

  it("closes on a Remix app a check Remix does implement", async () => {
    const moved = pkg({ "@remix-run/react": "2.0.0" });
    expect((await gate(finding("M9 — Data-fetching waterfall", "app/page.tsx"), app(moved))).status).toBe("resolved");
  });

  it("still closes the root error boundary finding on a Vite app, which runs that check", async () => {
    const vite = app(JSON.stringify({ devDependencies: { vite: "5.0.0" } }));
    expect((await gate(finding("M9 — SPA missing root error boundary", "app/page.tsx"), vite)).status).toBe("resolved");
    expect((await gate(finding("M9 — Missing Suspense boundary", "app/page.tsx"), vite)).status).toBe("unverifiable");
  });

  const opaque = 'import { unstable_cache } from "next/cache";\nimport { load } from "./load";\nexport const get = unstable_cache(load, ["k"]);\n';
  const leak = `export const mine = unstable_cache(async () => {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  return supabase.from("notes").select("id").eq("user_id", user.id);
}, ["notes"]);
`;
  const imports = 'import { unstable_cache } from "next/cache";\nimport { load } from "./load";\nimport { createClient } from "./db";\n';
  const beside = 'export const other = unstable_cache(load, ["o"]);\n';

  // A finding the engine really raised, with the report that carried it.
  function raised(files: Record<string, string>, taxonomy: string): { found: Finding; report: Finding[] } {
    const emitted = rows(files, "next");
    const found = emitted.find((f) => f.taxonomy === taxonomy)!;
    return { found, report: emitted.filter((f) => f !== found) };
  }

  it("closes a fixed cache leak beside an undecided call the report already listed in the same file", async () => {
    const { found, report } = raised(app(supabase, { "app/data.ts": imports + leak + beside }), "M9 — Cross-user cache bleed");
    expect(report.map((f) => f.taxonomy)).toContain("M9 — Cross-user cache bleed — not assessed");
    expect((await gate(found, app(supabase, { "app/data.ts": imports + leak + beside }), report)).status).toBe("persistent");
    expect((await gate(found, app(supabase, { "app/data.ts": imports + beside }), report)).status).toBe("resolved");
  });

  it("is unverifiable for cache bleed when the finding's own cached work became an imported callback", async () => {
    const { found, report } = raised(app(supabase, { "app/data.ts": imports + leak + beside }), "M9 — Cross-user cache bleed");
    const moved = app(supabase, { "app/data.ts": imports + 'export const mine = unstable_cache(load, ["notes"]);\n' + beside });
    expect((await gate(found, moved, report)).status).toBe("unverifiable");
  });

  it("closes cache bleed when the only undecided call is in another file", async () => {
    const files = app(supabase, { "app/other.ts": opaque, "app/data.ts": "export const a = 1;\n" });
    expect((await gate(finding("M9 — Cross-user cache bleed", "app/data.ts"), files, rows(files, "next"))).status).toBe("resolved");
  });

  const route = "app/api/a/route.ts";
  const handler = (loop: string, extra = "") => `import { ids } from "./ids";
export async function POST() {
  ${extra}
  ${loop} {
    try { return await fetch("https://a.example"); } catch {}
  }
}
`;
  const fanOut = "await Promise.all(ids.map((id) => fetch(id)));";
  const library = 'import retry from "p-retry";\nexport async function POST() { return retry(() => fetch("https://a.example")) }\n';

  it("closes a capped retry loop beside a fan-out the report already counted", async () => {
    const before = app(supabase, { [route]: handler("while (true)", fanOut) });
    const { found, report } = raised(before, "M9 — Uncapped retry/fan-out");
    expect(report.find((f) => f.taxonomy === "M9 — Uncapped retry/fan-out — scope")?.coverageClass).toBe("core-not-run");
    expect((await gate(found, before, report)).status).toBe("persistent");
    expect((await gate(found, app(supabase, { [route]: handler("for (let i = 0; i < 3; i++)", fanOut) }), report)).status).toBe("resolved");
  });

  it("is unverifiable for uncapped retry when a report with no gap gets a retry library in the finding's handler", async () => {
    const { found, report } = raised(app(supabase, { [route]: handler("while (true)") }), "M9 — Uncapped retry/fan-out");
    expect((await gate(found, app(supabase, { [route]: library }), report)).status).toBe("unverifiable");
  });

  it("closes uncapped retry when the new undecided handler is a different file", async () => {
    const { found, report } = raised(app(supabase, { [route]: handler("while (true)") }), "M9 — Uncapped retry/fan-out");
    const after = app(supabase, { [route]: handler("for (let i = 0; i < 3; i++)"), "app/api/b/route.ts": library });
    expect((await gate(found, after, report)).status).toBe("resolved");
  });
});

describe("M9 rows of one scope in a monorepo (245-R1-1)", () => {
  const next = JSON.stringify({ name: "web", dependencies: { next: "14.2.0", "@supabase/supabase-js": "2.0.0" } });
  const page = (dynamic: string) => `import { cookies } from "next/headers";
export const dynamic = "${dynamic}";
export default function Page() { return <p>{cookies().get("a")?.value}</p> }
`;
  const roots: [string, Record<string, string>][] = [["vite", { vite: "5.0.0" }], ["remix", { "@remix-run/react": "2.0.0" }], ["astro", { astro: "4.0.0" }]];
  const repo = (dependencies: Record<string, string>, dynamic: string) => ({
    "package.json": JSON.stringify({ name: "root", workspaces: ["apps/*"], devDependencies: dependencies }),
    "apps/web/package.json": next,
    "apps/web/app/page.tsx": page(dynamic),
    "src/main.tsx": clean,
  });
  const taxonomy = "M9 — Unsafe route segment config";

  it.each(roots)("closes a real fix in a Next workspace under a %s root, and still withholds a root file", async (_name, dependencies) => {
    const found = detectAppRouterFindings(sources({ "app/page.tsx": page("force-static") }), "next").find((f) => f.taxonomy === taxonomy)!;
    const inWeb = { ...found, location: `apps/web/${found.location}` };
    expect((await gate(inWeb, repo(dependencies, "force-static"))).status).toBe("persistent");
    expect((await gate(inWeb, repo(dependencies, "force-dynamic"))).status).toBe("resolved");
    expect((await gate(finding(taxonomy, "src/main.tsx"), repo(dependencies, "force-dynamic"))).status).toBe("unverifiable");
  });
});

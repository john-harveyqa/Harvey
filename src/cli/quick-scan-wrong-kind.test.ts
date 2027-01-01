// GitLab #4142: a committed file named `supabase/migrations` ended quick-scan with ENOTDIR, so M1 and M11 were not
// assessed for the whole target. A file at `public` and a folder at `supabase/config.toml` ended it the same way. The scan
// now finishes, and M1-KIND-00 and the scorecard's rows name each fixed location that holds the wrong kind of entry.
// Failing direction: on main the first CLI row's `run` throws (exit 1), as do the three reader rows that name a crash.
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import type { HealthDimension } from "../health-scorecard.js";
import { checkEdgeFunctionVerifyJwt, checkMigrationRlsStatic, checkOpenSignupConfig } from "../scan/supabase-static.js";
import { checkWorkflowPermissions } from "../scan/gha-permissions.js";
import { checkPublicDirSensitive } from "../scan/semgrep.js";
import { checkWrongKindEntries, wrongKindInPaths, wrongKindOnDisk } from "../scan/path-identity-coverage.js";
import { CLI, createQuickScanTestHarness, QUICK_SCAN_TEST_TIMEOUT_MS } from "./quick-scan-test-support.js";
import { classifySchema } from "./quick-scan.js";

const { run, cleanup } = createQuickScanTestHarness();
const dirs: string[] = [];
afterEach(async () => {
  await cleanup();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// Each entry is a file holding that text; a path ending in "/" is an empty folder.
function target(entries: Record<string, string>): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-wrong-kind-")));
  dirs.push(root);
  const all = { "package.json": JSON.stringify({ name: "x", version: "1.0.0" }), "src/main.ts": "export const main = (a: number): number => a + 1;\n", ...entries };
  for (const [path, text] of Object.entries(all)) {
    if (path.endsWith("/")) mkdirSync(join(root, path), { recursive: true });
    else {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
    }
  }
  return root;
}

const LOCATIONS = [
  "supabase", "supabase/migrations", "supabase/functions", "supabase/config.toml", "prisma",
  "prisma/schema.prisma", "public", ".github", ".github/workflows", ".github/actions",
];
const wrongEntry = (location: string): Record<string, string> => (/\.(toml|prisma)$/.test(location) ? { [`${location}/`]: "" } : { [location]: "x\n" });

describe("a fixed location holding the wrong kind of entry (GitLab #4142)", () => {
  it.each(LOCATIONS)("names %s, and no other location", (location) => {
    expect(wrongKindOnDisk(target(wrongEntry(location)))).toEqual([location]);
  });

  it("names each of several in one target", () => {
    const root = target({ "supabase/migrations": "x\n", public: "x\n", ".github/workflows": "x\n", "prisma/schema.prisma/": "" });
    expect(wrongKindOnDisk(root)).toEqual(["supabase/migrations", "prisma/schema.prisma", "public", ".github/workflows"]);
  });

  it("names nothing on a target whose folders are folders and files are files", () => {
    const root = target({ "supabase/migrations/1.sql": "select 1;\n", "supabase/functions/f/index.ts": "export {};\n", "supabase/config.toml": "", "prisma/schema.prisma": "", "public/a.txt": "x", ".github/workflows/a.yml": "", ".github/actions/": "" });
    expect(wrongKindOnDisk(root)).toEqual([]);
  });

  it("names a link to a file inside the target, and leaves a dangling or outward link to M1-ALIAS-00", () => {
    const root = target({});
    symlinkSync(join(root, "src", "main.ts"), join(root, "public"));
    symlinkSync(join(root, "nothing"), join(root, "prisma"));
    symlinkSync(join(target({ "f.txt": "x" }), "f.txt"), join(root, ".github"));
    expect(wrongKindOnDisk(root)).toEqual(["public"]);
  });

  it("reads the scan's inventory, which lists folders as well as files", () => {
    const paths = ["supabase", "supabase/migrations", "public", "supabase/config.toml/inner"];
    const files = new Set(["supabase/migrations", "supabase/config.toml/inner"]);
    expect(wrongKindInPaths(paths, (path) => files.has(path))).toEqual(["supabase/migrations", "supabase/config.toml"]);
  });

  it("writes one row that is not assessed, with its provenance and falsifier, and none for nothing", () => {
    expect(checkWrongKindEntries([])).toEqual([]);
    const [row, ...rest] = checkWrongKindEntries(["supabase/migrations"]);
    expect(rest).toEqual([]);
    expect(row).toMatchObject({ id: "M1-KIND-00", confidence: "N/A", coverageClass: "core-not-run" });
    expect(row!.title).toContain("supabase/migrations");
    for (const part of ["Provenance:", "Falsifier:"]) expect(row!.evidence).toContain(part);
    expect(row!.impact).toContain("not assessed, not clean");
  });

  it("keeps each reader of a fixed folder from ending on a file there", () => {
    const root = target({ "supabase/migrations": "x\n", public: "x\n", ".github/workflows": "x\n" });
    expect(() => checkMigrationRlsStatic(root)).not.toThrow();
    expect(() => checkPublicDirSensitive(root)).not.toThrow();
    expect(() => checkWorkflowPermissions(root)).not.toThrow();
    expect(classifySchema(root, new Set())).toEqual({ gap: expect.stringContaining("supabase/migrations is not the kind of entry the audit reads there") });
  });

  it("keeps the config readers from ending on a folder at supabase/config.toml", () => {
    const root = target({ "supabase/config.toml/inner": "x\n" });
    expect(() => checkEdgeFunctionVerifyJwt(root)).not.toThrow();
    expect(() => checkOpenSignupConfig(root)).not.toThrow();
  });
});

async function quickScan(root: string): Promise<{ findings: Finding[]; dimensions: Map<string, HealthDimension> }> {
  const findingsOut = join(target({}), "findings.json");
  const { stdout } = await run([CLI, "--dir", root, "--json", "--findings-out", findingsOut]);
  const report = JSON.parse(stdout) as { scorecard: { dimensions: HealthDimension[] } };
  return { findings: JSON.parse(readFileSync(findingsOut, "utf8")) as Finding[], dimensions: new Map(report.scorecard.dimensions.map((d) => [d.module, d])) };
}
const kindRows = (findings: Finding[]) => findings.filter((f) => f.id === "M1-KIND-00");
const text = (d: HealthDimension | undefined): string => `${d?.reason ?? ""}\n${d?.scope ?? ""}`;

describe("quick-scan on a target with the wrong kind of entry at a fixed location (GitLab #4142)", () => {
  it("finishes, assesses M1 and M11 on the rest, and names the locations on the rows they affect", async () => {
    const root = target({ "supabase/migrations": "x\n", public: "x\n", ".github/actions": "x\n", "supabase/config.toml/inner": "x\n", ".github/workflows/ci.yml": "on: push\njobs: {}\n" });
    const { findings, dimensions } = await quickScan(root);
    const [row, ...rest] = kindRows(findings);
    expect(rest).toEqual([]);
    for (const location of ["supabase/migrations", "supabase/config.toml", "public", ".github/actions"]) expect(row!.title).toContain(location);
    expect(dimensions.get("M1")!.status).toBe("graded");
    expect(dimensions.get("M1")!.reason).toContain(row!.title);
    expect(text(dimensions.get("M1"))).toContain("supabase/migrations, supabase/config.toml, public are not the kind of entry");
    expect(dimensions.get("M10")!.status).toBe("not-assessed");
    expect(dimensions.get("M10")!.reason).toContain("supabase/migrations is not the kind of entry the audit reads there");
    expect(dimensions.get("M11")!.status).toBe("indicator-only");
    expect(text(dimensions.get("M11"))).toContain(".github/actions is not the kind of entry");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("does not report a file at supabase or .github as no migrations and no workflows alone", async () => {
    const { findings, dimensions } = await quickScan(target({ supabase: "x\n", ".github": "x\n" }));
    expect(kindRows(findings).map((f) => f.title)).toEqual([expect.stringContaining("supabase, .github")]);
    expect(dimensions.get("M10")!.reason).toContain("supabase is not the kind of entry the audit reads there");
    expect(dimensions.get("M11")!.status).toBe("not-assessed");
    expect(dimensions.get("M11")!.reason).toContain(".github is not the kind of entry the audit reads there");
  }, QUICK_SCAN_TEST_TIMEOUT_MS);

  it("writes no such row when the folders are folders", async () => {
    const { findings } = await quickScan(target({ "supabase/migrations/1.sql": "select 1;\n", "public/a.txt": "x", ".github/workflows/ci.yml": "on: push\njobs: {}\n" }));
    expect(kindRows(findings)).toEqual([]);
  }, QUICK_SCAN_TEST_TIMEOUT_MS);
});

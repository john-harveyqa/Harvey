// GitLab #2954: dynamic validation found migration folders by walking into folder links and read each .sql with a plain
// read, so a client tree whose `supabase/migrations`, `supabase` folder or project folder is a link OUT of the audited tree
// had the outside schema read, applied to the local stack, used to build the seed and described in the M2 rows. These run
// at the stand-up seam the CLI calls (readRepoLayout, then runMultiProjectDynamicValidation with a recording runner): what
// the runner is asked to apply, and what the M2 row reads. `outside` stands for a folder of the operator's machine.

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { assessStandUpAbility, type ProvisioningPlan, readRepoLayout, readSchemaSql, runMultiProjectDynamicValidation, type StandUpRunner } from "./dynamic-validate.js";
import type { Finding } from "./findings.js";

const OUTSIDE_TABLE = "outside_canary_rows";
const OUTSIDE_SQL = `create table tenants (\n  id uuid primary key\n);\ncreate table ${OUTSIDE_TABLE} (\n  id uuid primary key,\n  tenant_id uuid not null\n);\n`;
const LINK_OUT = "present, a link that leaves the audited tree, not read";
const NOT_REGULAR = "present, not a regular file (a FIFO, socket or device), not read";
const MISSING_ONE = "so supabase/migrations/ was not applied: a schema missing one of its migrations is not the project's";
const NOTE = "folders or files found and not read, so nothing behind them was applied to the local stack, seeded or probed: ";
const CLIENT_TOOL = "present, uses client-tool commands the audit does not run (a line starting with a backslash), not applied";

let base: string;
let outside: string;

function put(path: string, text: string): void {
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, text);
}

function repo(name: string): string {
  const dir = join(base, name);
  put(join(dir, "package.json"), JSON.stringify({ scripts: { build: "next build" } }));
  return dir;
}

const insideSql = (table: string): string => `create table tenants (\n  id uuid primary key\n);\ncreate table ${table} (\n  id uuid primary key,\n  tenant_id uuid not null\n);\n`;

beforeAll(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-2954-")));
  outside = join(base, "outside");
  put(join(outside, "migrations", "0001_outside.sql"), OUTSIDE_SQL);
  put(join(outside, "supabase", "migrations", "0001_outside.sql"), OUTSIDE_SQL);
  put(join(outside, "project", "package.json"), "{}");
  put(join(outside, "project", "supabase", "migrations", "0001_outside.sql"), OUTSIDE_SQL);
  put(join(outside, "one.sql"), OUTSIDE_SQL);
  put(join(outside, "schema.sql"), OUTSIDE_SQL);
});

afterAll(() => rmSync(base, { recursive: true, force: true }));

interface Run {
  applied: ProvisioningPlan[];
  record?: string;
  summary?: string;
  findings: Finding[];
  limitations: string[];
}

// The stand-up seam: the layout the CLI reads, held to `tree`, and the orchestrator with a runner that records each plan
// it is asked to apply. What reaches the M2 row is read back from the record or pass it wrote.
function standUp(target: string, tree = target): Run {
  const artifacts = mkdtempSync(join(base, "artifacts-"));
  const applied: ProvisioningPlan[] = [];
  const runner = (): StandUpRunner => ({
    standUpDb: (_dir, plan) => {
      applied.push(plan);
      return { ok: true, output: "" };
    },
    runApp: () => ({ ok: true, output: "" }),
    pentest: () => ({ ok: true, findings: [], output: "" }),
  });
  const result = runMultiProjectDynamicValidation({
    targetDir: target,
    layout: readRepoLayout(target, tree),
    tree,
    artifactsDir: artifacts,
    now: () => new Date().toISOString(),
    makeProject: () => ({ runner: runner(), stop: () => {} }),
  });
  const record = result.notAssessedPath ? (JSON.parse(readFileSync(result.notAssessedPath, "utf8")) as { reason: string }).reason : undefined;
  const summary = result.artifactPath ? (JSON.parse(readFileSync(result.artifactPath, "utf8")) as { summary: string }).summary : undefined;
  return { applied, record, summary, findings: result.findings, limitations: result.limitations };
}

const clientText = (run: Run): string => [run.record ?? "", run.summary ?? "", ...run.findings.map((f) => f.evidence)].join("\n");

function expectNothingFromOutside(run: Run): void {
  for (const plan of run.applied) {
    expect(plan.migrationDirs.every((dir) => !realpathSync(dir).startsWith(outside))).toBe(true);
    expect(plan.seed.tablesSpec).not.toContain(OUTSIDE_TABLE);
  }
  const text = clientText(run);
  expect(text).not.toContain(OUTSIDE_TABLE);
  expect(text).not.toContain(outside);
  expect(text).not.toContain("../");
}

describe("a migrations source that is a link out of the audited tree is refused, named and not applied", () => {
  const cases: [string, () => string, string][] = [
    ["the migrations folder itself", () => {
      const dir = repo("migrations-link");
      mkdirSync(join(dir, "supabase"));
      symlinkSync(join(outside, "migrations"), join(dir, "supabase", "migrations"));
      return dir;
    }, `supabase/migrations/ (${LINK_OUT})`],
    ["its parent, the supabase folder", () => {
      const dir = repo("supabase-link");
      symlinkSync(join(outside, "supabase"), join(dir, "supabase"));
      return dir;
    }, `supabase/ (${LINK_OUT})`],
    ["a monorepo project folder above it", () => {
      const dir = repo("project-link");
      mkdirSync(join(dir, "apps"));
      symlinkSync(join(outside, "project"), join(dir, "apps", "web"));
      return dir;
    }, `apps/web/ (${LINK_OUT})`],
    ["a migration file below it", () => {
      const dir = repo("file-link");
      put(join(dir, "supabase", "migrations", "0001_inside.sql"), insideSql("inside_docs"));
      symlinkSync(join(outside, "one.sql"), join(dir, "supabase", "migrations", "0002_out.sql"));
      return dir;
    }, `supabase/migrations/0002_out.sql (${LINK_OUT}, ${MISSING_ONE})`],
  ];

  it.each(cases)("%s: nothing is applied, and the M2 row says it was present and not read", (_name, build, refusal) => {
    const target = build();
    const run = standUp(target);
    expect(run.applied).toEqual([]);
    expect(run.record).toContain(`${NOTE}${refusal}.`);
    expect(run.record).toContain("The project's schema and its RLS surface are NOT ASSESSED; this is not a finding that the project has no migrations");
    expect(run.record).not.toContain("no schema to apply");
    expectNothingFromOutside(run);
  });

  it("names a refused folder relative to the tree and encoded, so a newline, escape or list separator in it stays inert", () => {
    const dir = repo("encoded-name");
    mkdirSync(join(dir, "apps"));
    symlinkSync(join(outside, "project"), join(dir, "apps", "web, x\n\u001b[31m"));
    const run = standUp(dir);
    expect(run.applied).toEqual([]);
    expect(run.record).toContain(`${NOTE}apps/web%2C%20x%0A%1B%5B31m/ (${LINK_OUT}).`);
    expect(run.record).not.toContain("\u001b");
    expectNothingFromOutside(run);
  });

  // 127-R1-2: psql would run a line starting with a backslash as a client-tool command; the file is refused and named, never
  // applied, and the M2 row is NOT ASSESSED with that reason rather than "migrations do not apply".
  it("a schema file with a line starting with a backslash is refused, named, and nothing is applied", () => {
    const dir = repo("schema-backslash");
    put(join(dir, "schema.sql"), `${insideSql("schema_docs")}\\ir child.sql\n`);
    put(join(dir, "child.sql"), "select 1;\n");
    const run = standUp(dir);
    expect(run.applied).toEqual([]);
    expect(run.record).toContain(`${NOTE}schema.sql (${CLIENT_TOOL}).`);
    expect(run.record).not.toContain("do not apply");
  });

  // 127-R1-3: a folder at a schema path is no schema file, as on main, never "a FIFO, socket or device"; a package.json that is
  // a folder is named as a folder; a folder named *.sql inside a migrations folder is not read as a migration.
  it("treats a folder at a schema path as no schema file, not as a special file", () => {
    const dir = repo("schema-folder");
    mkdirSync(join(dir, "db", "schema.sql"), { recursive: true });
    const layout = readRepoLayout(dir);
    expect(layout.refusedSources).toBeUndefined();
    expect(assessStandUpAbility(layout).reason).toMatch(/^no schema to apply to a local stack/);
  });

  it("names a package.json that is a folder as a folder", () => {
    const dir = join(base, "manifest-folder");
    mkdirSync(join(dir, "package.json"), { recursive: true });
    put(join(dir, "supabase", "migrations", "0001_init.sql"), insideSql("inside_docs"));
    expect(readRepoLayout(dir).manifestNote).toBe("package.json is present, a folder, not a file, not read, so its dev/build/start scripts and dependencies were not read");
  });

  it("skips a folder named *.sql inside a migrations folder, as discovery does", () => {
    const dir = repo("migration-folder-entry");
    put(join(dir, "supabase", "migrations", "0001_init.sql"), insideSql("inside_docs"));
    mkdirSync(join(dir, "supabase", "migrations", "0002_dir.sql"));
    const run = standUp(dir);
    expect(run.applied).toHaveLength(1);
    expect(run.applied[0]!.seed.tablesSpec).toContain("inside_docs");
  });

  it("a standalone schema file is not applied in place of a refused migrations folder", () => {
    const dir = repo("migrations-link-with-schema");
    mkdirSync(join(dir, "supabase"));
    symlinkSync(join(outside, "migrations"), join(dir, "supabase", "migrations"));
    put(join(dir, "schema.sql"), insideSql("schema_docs"));
    const layout = readRepoLayout(dir);
    expect({ migrationDirs: layout.migrationDirs, schemaFiles: layout.schemaFiles }).toEqual({ migrationDirs: [], schemaFiles: [] });
    expect(assessStandUpAbility(layout).canStandUp).toBe(false);
  });

  it("a migration that is not a regular file is named as that, not as a link out, and its folder is not applied", () => {
    const dir = repo("fifo");
    put(join(dir, "supabase", "migrations", "0001_inside.sql"), insideSql("inside_docs"));
    expect(spawnSync("mkfifo", [join(dir, "supabase", "migrations", "0002_pipe.sql")]).status).toBe(0);
    const run = standUp(dir);
    expect(run.applied).toEqual([]);
    expect(run.record).toContain(`${NOTE}supabase/migrations/0002_pipe.sql (${NOT_REGULAR}, ${MISSING_ONE}).`);
    expect(run.record).not.toContain(LINK_OUT);
  });

  it("a schema file that is a link out is refused and named, and the target is not stood up from it", () => {
    const dir = repo("schema-link");
    symlinkSync(join(outside, "schema.sql"), join(dir, "schema.sql"));
    const run = standUp(dir);
    expect(run.applied).toEqual([]);
    expect(run.record).toContain(`${NOTE}schema.sql (${LINK_OUT}).`);
    expectNothingFromOutside(run);
  });

  it("a monorepo with one project inside and one linked out stands up the inside one and names the other on the M2 row", () => {
    const dir = repo("mixed");
    put(join(dir, "apps", "a", "supabase", "migrations", "0001_init.sql"), insideSql("inside_a_docs"));
    symlinkSync(join(outside, "project"), join(dir, "apps", "b"));
    const run = standUp(dir);
    expect(run.applied.map((plan) => plan.migrationDirs)).toEqual([[join(dir, "apps", "a", "supabase", "migrations")]]);
    expect(run.applied[0]!.seed.tablesSpec).toContain("inside_a_docs");
    expect(run.summary).toContain(`${NOTE}apps/b/ (${LINK_OUT})`);
    const scope = run.findings.find((f) => f.id.startsWith("M2-SCOPE-RECONSTRUCTION"));
    expect(scope?.evidence).toContain(`[not probed] folders or files found and not read — ${NOTE}apps/b/ (${LINK_OUT})`);
    expect(run.limitations).toContain(`${NOTE}apps/b/ (${LINK_OUT})`);
    expectNothingFromOutside(run);
  });
});

describe("a link that stays inside the audited tree is still read, once", () => {
  it("a project folder's migrations linked to a folder elsewhere in the repository are read when the tree is the repository", () => {
    const dir = repo("in-repo");
    put(join(dir, "db", "migrations", "0001_shared.sql"), insideSql("shared_docs"));
    mkdirSync(join(dir, "apps", "web", "supabase"), { recursive: true });
    put(join(dir, "apps", "web", "package.json"), JSON.stringify({ scripts: { build: "next build" } }));
    symlinkSync(join(dir, "db", "migrations"), join(dir, "apps", "web", "supabase", "migrations"));
    const project = join(dir, "apps", "web");
    const run = standUp(project, dir);
    expect(run.applied).toHaveLength(1);
    expect(run.applied[0]!.seed.tablesSpec).toContain("shared_docs");
    expect(readSchemaSql(readRepoLayout(project, dir), dir).split("create table shared_docs")).toHaveLength(2);
    expect(run.summary).not.toContain(NOTE);
  });

  // 127-R1-1: apps that share one schema folder through links are different projects (each app is built, booted and probed
  // from its own folder), so each is stood up, as on main; only a second path to the SAME project is stood up once, and named.
  it("two apps that share one schema folder through links are each stood up with their own app folder", () => {
    const dir = repo("in-repo-alias");
    put(join(dir, "packages", "db", "supabase", "migrations", "0001_shared.sql"), insideSql("shared_docs"));
    for (const app of ["admin", "web"]) {
      mkdirSync(join(dir, "apps", app), { recursive: true });
      symlinkSync(join(dir, "packages", "db", "supabase"), join(dir, "apps", app, "supabase"));
    }
    const run = standUp(dir);
    expect(run.applied.map((plan) => plan.projectRoot)).toEqual([join(dir, "apps", "admin"), join(dir, "apps", "web"), join(dir, "packages", "db")]);
    for (const plan of run.applied) expect(plan.seed.tablesSpec).toContain("shared_docs");
    expect(run.summary).not.toContain("folders stood up once");
  });

  it("a second path to the same project is stood up once and named on the M2 row", () => {
    const dir = repo("same-project-alias");
    put(join(dir, "apps", "web", "supabase", "migrations", "0001_init.sql"), insideSql("web_docs"));
    symlinkSync(join(dir, "apps", "web"), join(dir, "apps", "web2"));
    const run = standUp(dir);
    // One project left, so it is stood up as main stands up any repository with one Supabase project (splitLayoutByProject).
    expect(run.applied.map((plan) => plan.migrationDirs)).toEqual([[join(dir, "apps", "web", "supabase", "migrations")]]);
    expect(run.summary).toContain("folders stood up once under another path to the same project: apps/web2/supabase/migrations/ (a second path to the project at apps/web/, stood up once there)");
  });

  it("a link loop back into the tree does not stand the same migrations up again", () => {
    const dir = repo("loop");
    put(join(dir, "supabase", "migrations", "0001_init.sql"), insideSql("loop_docs"));
    mkdirSync(join(dir, "apps"));
    symlinkSync(dir, join(dir, "apps", "loop"));
    const run = standUp(dir);
    expect(run.applied).toHaveLength(1);
    expect(run.applied[0]!.migrationDirs).toEqual([join(dir, "supabase", "migrations")]);
    expect(run.summary).not.toContain(NOTE);
  });
});

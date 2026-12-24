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
import { assessStandUpAbility, type ProvisioningPlan, readRepoLayout, readSchemaSql, runMultiProjectDynamicValidation, schemaFileRefusal, type StandUpRunner } from "./dynamic-validate.js";
import type { Finding } from "./findings.js";

const OUTSIDE_TABLE = "outside_canary_rows";
const OUTSIDE_SQL = `create table tenants (\n  id uuid primary key\n);\ncreate table ${OUTSIDE_TABLE} (\n  id uuid primary key,\n  tenant_id uuid not null\n);\n`;
const LINK_OUT = "present, a link that leaves the audited tree, not read";
const NOT_REGULAR = "present, not a regular file (a FIFO, socket or device), not read";
const MISSING_ONE = "so supabase/migrations/ was not applied: a schema missing one of its migrations is not the project's";
const NOTE = "folders or files found and not read, so nothing behind them was applied to the local stack, seeded or probed: ";
const BACKSLASH = "uses a backslash, which the database client can read as one of its own commands; the audit applies a standalone schema file only when it holds none (the two pg_dump marker lines apart)";
const CLIENT_TOOL = `present, ${BACKSLASH}, not applied`;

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
    expect(assessStandUpAbility(layout, "/repo").reason).toMatch(/^no schema to apply to a local stack/);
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
    expect(assessStandUpAbility(layout, "/repo").canStandUp).toBe(false);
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

// 127-S3-1: how psql reads a backslash depends on its lexer and on server state the file itself can change, so the check needs
// no lexing: a standalone schema file is applied only when its bytes hold no backslash outside pg_dump's two exact marker
// lines, and no NUL. These rows go through readRepoLayout (discovery); the stand-up's check on the same bytes is in
// src/pentest/live-standup.test.ts. Every reviewer shape below was accepted by the lexing scanner this replaced.
const DUMP_SCHEMA = [
  "--",
  "-- PostgreSQL database dump",
  "--",
  "",
  "\\restrict 3xYzAbC123KeyFromPgDump",
  "",
  "SET statement_timeout = 0;",
  "SET client_encoding = 'UTF8';",
  "SET standard_conforming_strings = on;",
  "SELECT pg_catalog.set_config('search_path', '', false);",
  "",
  "CREATE TABLE public.notes (",
  "    id uuid NOT NULL,",
  "    tenant_id uuid NOT NULL,",
  "    body text DEFAULT 'caf\u00e9'::text",
  ");",
  "",
  "--",
  "-- PostgreSQL database dump complete",
  "--",
  "",
  "\\unrestrict 3xYzAbC123KeyFromPgDump",
  "",
].join("\n");
const COPY_BLOCK = "COPY public.notes (id, tenant_id, body) FROM stdin;\n00000000-0000-0000-0000-000000000001\t00000000-0000-0000-0000-000000000002\t\\N\n\\.\n\n";
const TABLE = "create table t (id uuid primary key, tenant_id uuid not null);\n";
const crlf = (text: string): string => text.replace(/\n/g, "\r\n");
const TAG = "t".repeat(300);

describe("a standalone schema file is applied only when its bytes hold no backslash outside pg_dump's marker lines (127-S3-1)", () => {
  const verdict = (name: string, text: string | Buffer): { applied: boolean; refused?: string } => {
    const dir = repo(`bytes-${name}`);
    writeFileSync(join(dir, "schema.sql"), text);
    const layout = readRepoLayout(dir);
    return { applied: layout.schemaFiles.length === 1, refused: layout.refusedSources?.find((r) => r.startsWith("schema.sql ")) };
  };
  const applied: [string, string | Buffer][] = [
    ["a schema-only pg_dump with both marker lines", DUMP_SCHEMA],
    ["a CRLF schema-only pg_dump with both marker lines", crlf(DUMP_SCHEMA)],
    ["a Latin-1 comment with no backslash", Buffer.concat([Buffer.from(`${TABLE}-- caf`), Buffer.from([0xe9]), Buffer.from(" au lait\n")])],
  ];
  it.each(applied)("applies %s", (name, text) => {
    expect(verdict(name.replace(/\W+/g, "-"), text)).toEqual({ applied: true, refused: undefined });
  });

  const refused: [string, string | Buffer][] = [
    ["a pg_dump with COPY data holding a null marker and the end line", DUMP_SCHEMA + COPY_BLOCK],
    ["a backslash in a single-quoted string", `${TABLE}select 'a\\b';\n`],
    ["a backslash in a dollar-quoted body", `${TABLE}create function f() returns text language sql as $b$ select 'x\\y' $b$;\n`],
    ["a backslash in a comment", `${TABLE}-- see C:\\data\n`],
    ["a dollar tag after a digit", `${TABLE}select 1$a$ ' $a$;\n\\! touch pwned\n';\n`],
    ["a dollar tag after a parameter", `${TABLE}prepare p as select $1$a$ ' $a$;\n\\! touch pwned\n';\n`],
    ["a dollar tag directly after a closed dollar quote", `${TABLE}select $$x$$$a$ ' $a$;\n\\! touch pwned\n';\n`],
    ["a number followed by e and a quote", `${TABLE}select 1e'\\'' \\! touch pwned '';\n`],
    ["a dollar tag over 255 characters", `${TABLE}select $${TAG}$ ' $${TAG}$;\n\\! touch pwned\n';\n`],
    ["a COPY to stdout whose text says from stdin", `${TABLE}copy (select 'from stdin') to stdout;\n\\! touch pwned\n\\.\n`],
    ["a table named stdin", `${TABLE}copy "from stdin" to stdout;\n\\! touch pwned\n\\.\n`],
    ["the string-escape setting turned off through a function call with a concatenated name", `${TABLE}select set_config('standard_' || 'conforming_strings', 'off', false);\nselect '\\'' \\! touch pwned '';\n`],
    ["the string-escape setting turned off through a unicode-escaped identifier", `${TABLE}set U&"standard\\005fconforming_strings" = off;\nselect '\\'' \\! touch pwned '';\n`],
    ["the string-escape setting turned off from inside a DO block", `${TABLE}do $x$ begin perform set_config('standard_conforming_strings','off',false); end $x$;\nselect '\\'' \\! touch pwned '';\n`],
    ["a client-encoding switch followed by bytes that hide a backslash", Buffer.concat([Buffer.from(`${TABLE}set client_encoding = 'SJIS';\nselect E'`), Buffer.from([0xc3, 0x81]), Buffer.from("\\'; \\! touch pwned\n';\n")])],
    ["a COPY inside a BEGIN ATOMIC body", `${TABLE}create function f() returns void language sql begin atomic select 1;\ncopy t from stdin;\n\\! touch pwned\n\\.\nend;\n`],
    ["a marker line with an extra token", `\\restrict Key123 extra\n${TABLE}`],
    ["a marker line with a trailing space", `\\restrict Key123 \n${TABLE}`],
    ["a marker line with a leading space", ` \\restrict Key123\n${TABLE}`],
    ["a marker line after a byte-order mark", `\ufeff\\restrict Key123\n${TABLE}`],
    ["a marker line in mixed case", `\\Restrict Key123\n${TABLE}`],
    ["a marker line with a tab", `\\restrict\tKey123\n${TABLE}`],
    ["a marker line with a symbol in its key", `\\restrict Key-123\n${TABLE}`],
    ["a marker line with a lone CR before a command", `\\restrict Key123\r\\! touch pwned\n${TABLE}`],
  ];
  it.each(refused)("refuses %s, names why, and applies nothing", (name, text) => {
    expect(verdict(name.replace(/\W+/g, "-").slice(0, 60), text)).toEqual({ applied: false, refused: `schema.sql (${CLIENT_TOOL})` });
  });

  it("refuses a file with a NUL byte", () => {
    expect(verdict("nul", Buffer.from(`${TABLE}select 1;\0\n`))).toEqual({ applied: false, refused: "schema.sql (present, holds a NUL byte, so it is not schema text the audit applies, not applied)" });
  });

  // A few hundred generated byte strings, built from lines whose kind is known: plain lines of random bytes (no backslash,
  // LF or NUL), exact marker lines (LF or CRLF), lines carrying a backslash elsewhere, and a NUL. Applied if and only if
  // there is no backslash outside an exact marker line and no NUL.
  it("applies a generated file if and only if it holds no backslash outside exact marker lines and no NUL", () => {
    let seed = 2954;
    const random = (n: number): number => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return (seed >>> 16) % n;
    };
    const plainByte = (): number => {
      const b = 1 + random(255);
      return b === 0x5c || b === 0x0a ? 0x41 : b;
    };
    const plain = (): Buffer => Buffer.from(Array.from({ length: random(40) }, plainByte));
    const marker = (): Buffer => Buffer.from(`\\${random(2) ? "restrict" : "unrestrict"} Key${random(100000)}${random(2) ? "\r" : ""}`);
    const unsafe = (): Buffer => {
      const shapes = [
        () => Buffer.concat([plain(), Buffer.from("\\"), plain()]),
        () => Buffer.concat([marker(), Buffer.from(" x")]),
        () => Buffer.concat([Buffer.from(" "), marker()]),
        () => Buffer.from(`\\restrict Key${random(100)}!`),
      ];
      return shapes[random(shapes.length)]!();
    };
    const wrong: string[] = [];
    let expectedRefusals = 0;
    for (let k = 0; k < 400; k++) {
      const lines: Buffer[] = [Buffer.from("create table t (id uuid);")];
      let bad = false;
      for (let n = random(8); n > 0; n--) {
        const kind = random(10);
        if (kind < 5) lines.push(plain());
        else if (kind < 8) lines.push(marker());
        else if (kind < 9) { lines.push(unsafe()); bad = true; }
        else { lines.push(Buffer.concat([plain(), Buffer.from([0]), plain()])); bad = true; }
      }
      if (bad) expectedRefusals++;
      const file = Buffer.concat(lines.flatMap((line) => [line, Buffer.from("\n")]));
      if ((schemaFileRefusal(file) === undefined) === bad) wrong.push(file.toString("hex"));
    }
    expect(wrong).toEqual([]);
    expect(expectedRefusals).toBeGreaterThan(50);
    expect(expectedRefusals).toBeLessThan(350);
  });
});

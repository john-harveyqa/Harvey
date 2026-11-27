// GitLab #2266, review round 2: the BYPASSRLS finding's role name reaches its id, title, evidence and fix command. The
// fix command is SQL a client's DBA pastes, so it must name the role as Postgres resolves it and nothing else; and the
// plain-name reader must stop where Postgres's identifier does.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { bypassRlsRoles, quoteIdentifier } from "./supabase-sql-statements.js";
import { checkMigrationRlsBypass } from "./supabase-static.js";

const cleanups: string[] = [];
afterEach(() => {
  while (cleanups.length) rmSync(cleanups.pop()!, { recursive: true, force: true });
});

function bypassFinding(sql: string) {
  const root = mkdtempSync(join(tmpdir(), "harvey-role-name-"));
  cleanups.push(root);
  mkdirSync(join(root, "supabase", "migrations"), { recursive: true });
  writeFileSync(join(root, "supabase", "migrations", "0001.sql"), sql);
  const found = checkMigrationRlsBypass(root).filter((f) => f.id.startsWith("SB-RLS-BYPASSRLS"));
  expect(found).toHaveLength(1);
  return found[0]!;
}

describe("the role name Postgres resolves, and the plain identifier it reads", () => {
  // MEASURED by the reviewer in pglite 0.5.8: rolbypassrls is false for each of these.
  it.each([
    "create user svc$bypassrls;",
    "create role abçbypassrls;",
    "create user abçbypassrls;",
    "create role a login in role svc$bypassrls;",
  ])("does not read %s as the attribute", (sql) => {
    expect(bypassRlsRoles(sql)).toEqual([]);
  });

  it("reads a plain name holding $ or a non-ASCII letter whole, folds it to lower case, and finds the attribute after it", () => {
    expect(bypassRlsRoles("create user svc$a bypassrls;").map((m) => m.role)).toEqual(["svc$a"]);
    expect(bypassRlsRoles("create role Abç login bypassrls;").map((m) => m.role)).toEqual(["abç"]);
  });

  it.each([
    "alter user mapping for postgres server s options (set user 'bypassrls');",
    "create user mapping for app server s options (user 'x', password 'bypassrls');",
    "ALTER USER MAPPING FOR current_user SERVER s OPTIONS (ADD user 'bypassrls');",
  ])("does not read %s (a foreign-server statement)", (sql) => {
    expect(bypassRlsRoles(sql)).toEqual([]);
  });

  it("still reads a quoted role named mapping", () => {
    expect(bypassRlsRoles('create user "mapping" bypassrls;').map((m) => m.role)).toEqual(["mapping"]);
  });

  it("keeps a quoted name's case and un-escapes its doubled quotes once", () => {
    expect(bypassRlsRoles('create role "Svc" bypassrls;').map((m) => m.role)).toEqual(["Svc"]);
    expect(bypassRlsRoles('create role "a""b" bypassrls;').map((m) => m.role)).toEqual(['a"b']);
  });
});

describe("the BYPASSRLS finding names the role exactly, and its fix command is one statement about that role", () => {
  // statement, role as Postgres resolves it, the identifier the finding writes
  const cases: [string, string, string][] = [
    ["create role svc login bypassrls;", "svc", "svc"],
    ['create role "Svc" bypassrls;', "Svc", '"Svc"'],
    ['create role "a""b" bypassrls;', 'a"b', '"a""b"'],
    ['create role "my svc" bypassrls;', "my svc", '"my svc"'],
    ['create role "svc;alter role anon bypassrls;select 1 as" bypassrls;', "svc;alter role anon bypassrls;select 1 as", '"svc;alter role anon bypassrls;select 1 as"'],
    ['create role "svc\nx" bypassrls;', "svc\nx", 'U&"svc\\000ax"'],
    ['create role "sv`c" bypassrls;', "sv`c", 'U&"sv\\0060c"'],
    ['create role "b\\s`" bypassrls;', "b\\s`", 'U&"b\\\\s\\0060"'],
    ["create user Mixed_Case bypassrls;", "mixed_case", "mixed_case"],
  ];
  it.each(cases)("%j", (sql, role, quoted) => {
    const finding = bypassFinding(sql);
    expect(finding.id).toBe(`SB-RLS-BYPASSRLS-${quoted}`);
    expect(finding.title).toBe(`Role ${quoted} is granted BYPASSRLS, which voids every row-level policy for that role`);
    expect(finding.fix).toContain(`Remove BYPASSRLS from ${quoted} (\`alter role ${quoted} nobypassrls;\`) and reserve`);
    // Nothing raw that a code span or a line could not carry.
    for (const text of [finding.id, finding.title, finding.fix, finding.evidence]) expect(text).not.toMatch(/\p{Cc}/u);
    for (const text of [finding.id, finding.title, finding.evidence]) expect(text).not.toContain("`");
    expect(finding.fix.match(/`/g)).toHaveLength(2);
    // Parsed back by the reader, the identifier the command uses names the same single role.
    expect(bypassRlsRoles(`create role ${quoted} bypassrls;`).map((m) => m.role)).toEqual([role]);
  });

  it("the hostile name gives a fix command that is one alter-role statement on the quoted name", () => {
    const finding = bypassFinding('create role svc; create role "svc;alter role anon bypassrls;select 1 as" bypassrls;');
    const command = /`(alter role [^`]*)`/.exec(finding.fix)![1]!;
    expect(command).toBe('alter role "svc;alter role anon bypassrls;select 1 as" nobypassrls;');
  });

  it("bounds a role name to Postgres's 63 characters and clips a statement that runs on", () => {
    const finding = bypassFinding(`create role ${"a".repeat(5000)} bypassrls;`);
    expect(finding.id).toBe(`SB-RLS-BYPASSRLS-${"a".repeat(63)}`);
    expect([...quoteIdentifier("é".repeat(100))]).toHaveLength(63 + 2);
    const long = bypassFinding(`create role r ${"x ".repeat(2000)} bypassrls;`);
    expect(long.evidence.length).toBeLessThan(600);
  });
});

// GitLab #2266, review round 3: client text must never make the reader throw (a RangeError from an out-of-range
// U&"\+110000" escape stopped every Supabase migration check for the target), and a broken file must not hide a real
// finding in another file.
describe("the role-name reader never throws on client text", () => {
  it.each([
    ["\\+110000", "\\+110000"],
    ["\\+ffffff", "\\+ffffff"],
    ["\\d800", "\\d800"],
    ["\\dfff", "\\dfff"],
    ["\\+000000", "\\+000000"],
    ["\\0000", "\\0000"],
    ["\\+0061", "\\+0061"],
    ["\\00", "\\00"],
    ["a\\0062c", "abc"],
    ["\\+01f600", "\u{1f600}"],
  ])('reads U&"%s" as %j without throwing', (inner, role) => {
    expect(bypassRlsRoles(`create role U&"${inner}" bypassrls;`).map((m) => m.role)).toEqual([role]);
  });

  it("shows a name with a custom UESCAPE character as written", () => {
    expect(bypassRlsRoles(`create role U&"d!0061t" UESCAPE '!' bypassrls;`).map((m) => m.role)).toEqual(["d!0061t"]);
  });

  it("does not throw on 4,000 generated inputs (random text, truncated and oversized escapes, lone surrogates, huge names)", () => {
    let seed = 20263;
    const next = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pieces = ["create role ", "alter user ", 'U&"', '"', '""', "\\", "\\+", "\\+11", "\\+110000", "\\+ffffff", "\\d800", "\\0", "\\00", "\\+0", "\\\\", "\ud800", "\udfff", "\u{1f600}", "é", "$", " ", "\n", ";", "bypassrls", " UESCAPE '", "x".repeat(70_000), "\0", " ", "`"];
    for (let i = 0; i < 4000; i++) {
      let sql = "";
      for (let k = 1 + Math.floor(next() * 14); k > 0; k--) sql += pieces[Math.floor(next() * pieces.length)]!;
      for (const found of bypassRlsRoles(sql)) expect(typeof quoteIdentifier(found.role)).toBe("string");
      expect(typeof quoteIdentifier(sql)).toBe("string");
    }
  });

  it("still reports the real role in one file when another file holds an out-of-range escape", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-role-name-"));
    cleanups.push(root);
    mkdirSync(join(root, "supabase", "migrations"), { recursive: true });
    writeFileSync(join(root, "supabase", "migrations", "0001_roles.sql"), "create role app_worker login bypassrls;\n");
    writeFileSync(join(root, "supabase", "migrations", "0002_broken.sql"), 'create role U&"\\+110000" login;\nalter role U&"\\d800" login;\n');
    expect(checkMigrationRlsBypass(root).filter((f) => f.id.startsWith("SB-RLS-BYPASSRLS")).map((f) => f.id)).toEqual(["SB-RLS-BYPASSRLS-app_worker"]);
  });
});

describe("the BYPASSRLS finding, review round 3 notes", () => {
  it("keeps the BYPASSRLS keyword in the evidence of a statement that runs on", () => {
    const finding = bypassFinding(`create role r ${"x ".repeat(2000)} BYPASSRLS;`);
    expect(finding.evidence).toContain("BYPASSRLS");
    expect(finding.evidence.startsWith("create role r")).toBe(true);
    expect(finding.evidence.length).toBeLessThan(600);
  });

  it.each([
    ["create role Ädmin bypassrls;", '"Ädmin"'],
    ["create user ÉCOLE bypassrls;", '"École"'],
    ["create role ADMIN_1 bypassrls;", "admin_1"],
  ])("names the unquoted %s as Postgres does (ASCII letters fold, others stay)", (sql, quoted) => {
    const finding = bypassFinding(sql);
    expect(finding.id).toBe(`SB-RLS-BYPASSRLS-${quoted}`);
    expect(finding.fix).toContain(`\`alter role ${quoted} nobypassrls;\``);
  });
});

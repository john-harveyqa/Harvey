// GitLab #2266: client migration SQL must be read in one pass. The patterns below cost O(n^2) on a long blank run
// or on a run of repeated heads with no terminator (MEASURED 2026-11-27 for the revoke pattern on
// `revoke execute on function f() from<blanks>x`: 1,144 ms at 40,000 blanks, 4x per doubling). The bound is
// seconds against the old patterns' minutes at 400,000 characters, the convention of
// blank-run-and-special-file.test.ts; the rows under "oracle" pin what must still match and still not match.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readTargetIdentity } from "../lighthouse-provenance.js";
import { stripComments } from "./migration-column-drift.js";
import { blankBlockComments, squeezeBlanks } from "./sql-linear.js";
import { bypassRlsRoles, executeGrantLookup, storageBucketInserts } from "./supabase-sql-statements.js";
import {
  checkMigrationDefinerAnonGrant,
  checkMigrationDefinerAuthz,
  checkMigrationPolicySemantics,
  checkMigrationRlsBypass,
  checkMigrationStorageBuckets,
} from "./supabase-static.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

const N = 400_000;
// A run of repeated heads costs the old patterns heads x text, so the same seconds-against-minutes margin takes more text.
const M = 1_200_000;
const BOUND_MS = 5_000;

// The patterns this change replaced, kept here as the oracle.
const oldRevoked = (sql: string, name: string): boolean => {
  const m = new RegExp(`revoke\\s+execute\\s+on\\s+function\\s+[\\w.]*\\b${name}\\s*\\([^)]*\\)\\s*from\\s+([^;]+);`, "i").exec(sql);
  return m !== null && /\b(anon|authenticated|public)\b/i.test(m[1]!);
};
const oldGranted = (sql: string, name: string): boolean => {
  const m = new RegExp(`grant\\s+execute\\s+on\\s+function\\s+[\\w.]*\\b${name}\\s*\\([^)]*\\)\\s*to\\s+([^;]+);`, "i").exec(sql);
  return m !== null && /\b(anon|public)\b/i.test(m[1]!);
};
const oldBypass = (sql: string) => [...sql.matchAll(/(?:create|alter)\s+role\s+([a-z0-9_"]+)([^;]*?)\bbypassrls\b/gi)].map((m) => ({ role: m[1]!, text: m[0], index: m.index! }));
const oldBuckets = (sql: string) => [...sql.matchAll(/insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values/gi)].map((m) => ({ columns: m[1]!, index: m.index!, end: m.index! + m[0].length }));
const oldScope = (body: string) => [...body.matchAll(/[(,\n]\s*([a-z0-9_]*_id)\s+\w/gi)].map((m) => m[1]);
const oldStrip = (raw: string) => raw.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));

function timed<T>(run: () => T): { value: T; ms: number } {
  const started = performance.now();
  const value = run();
  return { value, ms: performance.now() - started };
}

const cleanups: string[] = [];
afterEach(() => {
  while (cleanups.length) rmSync(cleanups.pop()!, { recursive: true, force: true });
});
function migrations(sql: string): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-sql-bounds-"));
  cleanups.push(root);
  const dir = join(root, "supabase", "migrations");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "0001.sql"), sql);
  return root;
}

const definer = (name: string, body: string, returns = "void") =>
  `create or replace function public.${name}(target uuid)\nreturns ${returns} language sql security definer set search_path = public as $$\n  ${body}\n$$;\n`;

describe("the revoke and grant patterns read a function's statement linearly (GitLab #2266)", () => {
  it("checkMigrationDefinerAuthz finishes on a revoke followed by 400,000 blanks, and still flags the unrevoked write", () => {
    const sql = `${definer("promote", "update public.profiles set role = 'admin' where id = target;")}revoke execute on function public.promote(uuid) from${" ".repeat(N)}x`;
    const { value, ms } = timed(() => checkMigrationDefinerAuthz(migrations(sql)));
    expect(value).toHaveLength(1);
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it("checkMigrationDefinerAnonGrant finishes on a grant followed by 400,000 blanks, and still reports the anon grant when it ends", () => {
    const reader = definer("dump_users", "select * from public.users;", "setof public.users");
    const open = timed(() => checkMigrationDefinerAnonGrant(migrations(`${reader}grant execute on function public.dump_users(uuid) to${" ".repeat(N)}x`)));
    expect(open.value).toEqual([]);
    expect(open.ms).toBeLessThan(BOUND_MS);
    const closed = timed(() => checkMigrationDefinerAnonGrant(migrations(`${reader}grant execute on function public.dump_users(uuid) to${" ".repeat(N)}anon;`)));
    expect(closed.value).toHaveLength(1);
    expect(closed.ms).toBeLessThan(BOUND_MS);
  });

  // GitLab #3860: statements with no `;`, and one statement that lists many functions and many roles.
  it.each([
    ["heads with no end", `${"revoke all on function f(".repeat(Math.ceil(M / 25))}`],
    ["one grant naming many functions to a long role list", `grant execute on function ${"f(), ".repeat(M / 50)}f() to ${"anon, ".repeat(M / 50)}anon;`],
    ["a long word before no bracket", `grant execute on function ${"f".repeat(M / 2)}${" ".repeat(M / 2)}f() to anon;`],
  ])("checkMigrationDefinerAuthz reads %s once", (_, statements) => {
    const sql = `create function public.f() returns void language sql security definer as $$ delete from t $$;\n${statements}`;
    const { value, ms } = timed(() => checkMigrationDefinerAuthz(migrations(sql)));
    expect(value).toHaveLength(1);
    expect(ms).toBeLessThan(BOUND_MS);
  });

  // GitLab #3860: lists whose quote is left open are read again without it, and no list is read to the end of the file.
  it.each([
    ["a quote left open in every list", "p text default 'x,y"],
    ["an escape string continued on the next line in every list", "p text default E'a'\n 'it\\'s, v'"],
    ["an escape string that each list leaves open behind a comment sign", "p text default E'--'\n'"],
    ["a block comment left open in every list", "p text /*"],
  ])("checkMigrationDefinerAuthz reads a file with %s once", (_, list) => {
    const heads = Math.ceil(M / 110);
    const sql = Array.from({ length: heads }, (_, i) => `create function f${i}(${list}) returns void language sql security definer as $$ select 1 $$;\n`).join("") + definer("promote", "update public.profiles set role = 'admin';");
    const { value, ms } = timed(() => checkMigrationDefinerAuthz(migrations(sql)));
    expect(value.map((f) => f.location.split("(")[1])).toEqual(["public.promote"]);
    expect(ms).toBeLessThan(BOUND_MS);
  });

  // GitLab #3860: what is not SQL is passed over once, and a comment left open is not looked for again from each opener.
  it.each([
    ["COPY statements with no end-of-data line", "copy t from stdin;\nimage/*\n"],
    ["COPY blocks", "copy t from stdin;\nimage/*\n\\.\n"],
    ["psql lines", "\\! ls a/*\n"],
    ["comment openers", "/* "],
    ["COPY heads with no end", "copy t from "],
  ])("checkMigrationDefinerAuthz reads a file of %s once", (_, part) => {
    const sql = `${part.repeat(Math.ceil(M / part.length))}\n${definer("promote", "update public.profiles set role = 'admin';")}`;
    const { value, ms } = timed(() => checkMigrationDefinerAuthz(migrations(sql)));
    expect(value).toHaveLength(1);
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it("repeated heads, with no `)` and then with a shared `)`, are read once each", () => {
    const heads = "revoke execute on function f(".repeat(Math.ceil(M / 29));
    const noClose = timed(() => executeGrantLookup(heads, "revoke", "from")("f"));
    expect(noClose.value).toBeUndefined();
    expect(noClose.ms).toBeLessThan(BOUND_MS);
    const sharedClose = timed(() => executeGrantLookup(`${heads}) from anon;`, "revoke", "from")("f"));
    expect(sharedClose.value).toEqual({ client: true, anon: true });
    expect(sharedClose.ms).toBeLessThan(BOUND_MS);
    const noRoleList = timed(() => executeGrantLookup(`${"revoke execute on function f() from ".repeat(Math.ceil(N / 36))};`, "revoke", "from")("f"));
    expect(noRoleList.ms).toBeLessThan(BOUND_MS);
  });

  describe("oracle: the lookup answers as the old per-function pattern did", () => {
    const rows: [string, string, boolean, boolean][] = [
      // sql, function, revoked from a client role, granted to anon or public
      ["revoke execute on function public.f(uuid) from public;", "f", true, false],
      ["revoke execute on function f() from anon, authenticated;", "f", true, false],
      ["revoke execute on function public.f(uuid) from reporting_readonly;", "f", false, false],
      ["revoke execute on function public.f(uuid) from\n  anon\n;", "f", true, false],
      ["revoke execute on function public.f(uuid) from anon", "f", false, false],
      ["revoke execute on function public.f(uuid) from;", "f", false, false],
      ["revoke execute on function public.f(uuid) from ;", "f", false, false],
      ["revoke execute on function public.f(uuid) from  ;", "f", false, false],
      ["REVOKE EXECUTE ON FUNCTION PUBLIC.F(uuid) FROM PUBLIC;", "f", true, false],
      ["revoke execute on function public.other_f(uuid) from public;", "f", false, false],
      ["revoke execute on function public.other(uuid) from public;", "f", false, false],
      ["revoke execute on function public.f(uuid) from reporting_readonly; revoke execute on function public.f(uuid) from public;", "f", false, false],
      ["revoke execute on function public.f(uuid) from public; revoke execute on function public.f(uuid) from reporting_readonly;", "f", true, false],
      ["grant execute on function public.f(uuid) to anon;", "f", false, true],
      ["grant execute on function public.f(uuid) to authenticated;", "f", false, false],
      ["grant execute on function f() to public, service_role;", "f", false, true],
      ["grant execute on function f() to authenticated\n, anon;", "f", false, true],
      ["grant execute on function f() to anon", "f", false, false],
      ["grant execute on function f(a int, b text) to anon;", "f", false, true],
      ["grant execute on function f(a int, b text) to anonymous_role;", "f", false, false],
      ["grant execute on function f() to authenticated; grant execute on function f() to anon;", "f", false, false],
      ["grant execute on function g() to anon; grant execute on function f() to anon;", "f", false, true],
      ["grant execute on function g( grant execute on function f() to anon;", "f", false, true],
    ];
    it.each(rows)("%s (%s)", (sql, name) => {
      const revoked = executeGrantLookup(sql, "revoke", "from")(name)?.client === true;
      const granted = executeGrantLookup(sql, "grant", "to")(name)?.anon === true;
      expect({ revoked, granted }).toEqual({ revoked: oldRevoked(sql, name), granted: oldGranted(sql, name) });
    });

    it("agrees with the old patterns on 4,000 seeded random statements", () => {
      let seed = 2266;
      const next = (): number => {
        seed = (seed + 0x6d2b79f5) | 0;
        let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
      };
      const tokens = ["revoke", "grant", "execute", "on", "function", "public.f", "f", "g", "x.g", "(", "uuid", ")", "(a int)", "from", "to", "anon", "authenticated", "public", "service_role", ";", ",", "execute on function f()", "revoke execute on function f()", "grant execute on function f()"];
      const blanks = [" ", "  ", "\n", "\t \n", "", " "];
      let agree = 0;
      for (let i = 0; i < 4000; i++) {
        let sql = "";
        for (let k = 3 + Math.floor(next() * 22); k > 0; k--) sql += tokens[Math.floor(next() * tokens.length)]! + blanks[Math.floor(next() * blanks.length)]!;
        for (const name of ["f", "g"]) {
          expect({ sql, name, revoked: executeGrantLookup(sql, "revoke", "from")(name)?.client === true }).toEqual({ sql, name, revoked: oldRevoked(sql, name) });
          expect({ sql, name, granted: executeGrantLookup(sql, "grant", "to")(name)?.anon === true }).toEqual({ sql, name, granted: oldGranted(sql, name) });
          agree++;
        }
      }
      expect(agree).toBe(8000);
    });
  });
});

describe("the BYPASSRLS role pattern reads a statement linearly (GitLab #2266)", () => {
  it("checkMigrationRlsBypass finishes on a 400,000-character role name and on 85,000 repeated heads, and still flags a later role", () => {
    const real = "create role app_worker login bypassrls;";
    const longName = timed(() => checkMigrationRlsBypass(migrations(`create role ${"a".repeat(N)};\n${real}`)));
    expect(longName.value.filter((f) => f.id.startsWith("SB-RLS-BYPASSRLS")).map((f) => f.id)).toEqual(["SB-RLS-BYPASSRLS-app_worker"]);
    expect(longName.ms).toBeLessThan(BOUND_MS);
    const repeated = timed(() => checkMigrationRlsBypass(migrations(`${"create role a ".repeat(Math.ceil(M / 14))};\n${real}`)));
    expect(repeated.value.filter((f) => f.id.startsWith("SB-RLS-BYPASSRLS")).map((f) => f.id)).toEqual(["SB-RLS-BYPASSRLS-app_worker"]);
    expect(repeated.ms).toBeLessThan(BOUND_MS);
  });

  const rows = [
    "create role app_worker login bypassrls;",
    "alter role app_worker nobypassrls;",
    "alter role app_worker bypassrls nobypassrls;",
    "create role a; create role b bypassrls;",
    "create role a\n  login\n  bypassrls\n;",
    "create role a bypassrls bypassrls;",
    "create role a create role b bypassrls;",
    "create role bypassrls;",
    "create role a nologin; alter role b bypassrls",
  ];
  it.each(rows)("%s", (sql) => {
    expect(bypassRlsRoles(sql)).toEqual(oldBypass(sql));
  });

  // Postgres lexes a quoted identifier and then the next token with no blank between (MEASURED by the reviewer in
  // pglite: each of these creates a role with rolbypassrls = true), so the keyword written straight after the closing
  // quote is the attribute. The old pattern reported them, under the quoted name; so does the lexed reader.
  const attached = [
    "CREATE ROLE Admin_1 BYPASSRLS", // same statement; the role is now folded to lower case, as Postgres does
    "create role abç bypassrls;", // same statement; the role is now `abç`, the whole plain identifier
    'create role "svc"bypassrls;',
    'CREATE ROLE "svc"BYPASSRLS LOGIN;',
    'alter role "svc"bypassrls;',
    'alter role "svc"BYPASSRLS login;',
    'create role "a""b"bypassrls;',
    'create role "my svc"bypassrls;',
    'create role "svc" with bypassrls;',
    'create role "svc" WITH LOGIN BYPASSRLS;',
    'create role "bypassrls"bypassrls;',
  ];
  it.each(attached)("reports the attached form %s as the old pattern did", (sql) => {
    const found = bypassRlsRoles(sql);
    expect(found).toHaveLength(1);
    expect(found.map((m) => ({ text: m.text, index: m.index }))).toEqual(oldBypass(sql).map((m) => ({ text: m.text, index: m.index })));
  });

  it("checkMigrationRlsBypass reports the attached forms end to end, under the role's name", () => {
    const ids = (sql: string) => checkMigrationRlsBypass(migrations(sql)).filter((f) => f.id.startsWith("SB-RLS-BYPASSRLS")).map((f) => f.id);
    expect(ids('create role "svc"bypassrls login;')).toEqual(["SB-RLS-BYPASSRLS-svc"]);
    expect(ids('CREATE ROLE "svc"BYPASSRLS;')).toEqual(["SB-RLS-BYPASSRLS-svc"]);
    expect(ids('create role "svc3"; alter role "svc3"bypassrls;')).toEqual(["SB-RLS-BYPASSRLS-svc3"]);
  });

  // The statement forms the old pattern did not read at all: CREATE USER and ALTER USER are the same statement.
  it.each(['create user app_user bypassrls;', 'ALTER USER "svc"BYPASSRLS;', 'create user app_user with login bypassrls;'])("also reads %s", (sql) => {
    expect(oldBypass(sql)).toEqual([]);
    expect(bypassRlsRoles(sql)).toHaveLength(1);
  });

  // The two differences from the old pattern: a role whose NAME holds the word is not given the attribute by it, and a
  // quoted name with a blank is one name, not cut at the blank.
  it.each([
    ['create role "bypassrls" login;', ['"']],
    ['create role "my bypassrls team" login;', ['"my']],
    ['alter user "bypassrls" nobypassrls;', undefined],
  ] as [string, string[] | undefined][])("does not read the name of %s as the attribute", (sql, oldRoles) => {
    if (oldRoles) expect(oldBypass(sql).map((m) => m.role)).toEqual(oldRoles);
    expect(bypassRlsRoles(sql)).toEqual([]);
  });

  it("reads the attribute after a quoted name that holds the word, not the word inside it", () => {
    const sql = 'create role "x y bypassrls z"bypassrls;';
    expect(bypassRlsRoles(sql).map((m) => m.text)).toEqual([sql.slice(0, -1)]);
  });

  it("names a quoted role that holds a blank as one name", () => {
    const sql = 'create role "app worker" bypassrls;';
    expect(oldBypass(sql).map((m) => m.role)).toEqual(['"app']);
    expect(bypassRlsRoles(sql).map((m) => m.role)).toEqual(["app worker"]);
  });

  it("reads 85,000 repeated unterminated quoted heads linearly", () => {
    const { value, ms } = timed(() => bypassRlsRoles(`${'create role "'.repeat(Math.ceil(M / 13))}`));
    expect(value).toEqual([]);
    expect(ms).toBeLessThan(BOUND_MS);
  });
});

describe("the storage-bucket insert pattern reads a statement linearly (GitLab #2266)", () => {
  it("checkMigrationStorageBuckets finishes on 40,000 repeated heads with no `)`, and still flags the public bucket before them", () => {
    const real = "insert into storage.buckets (id, name, public) values ('kyc', 'kyc', true);\n";
    const { value, ms } = timed(() => checkMigrationStorageBuckets(migrations(`${real}${"insert into storage.buckets (  ".repeat(Math.ceil(M / 30))}`)));
    expect(value.filter((f) => f.id.startsWith("SB-STORAGE-PUBLIC-BUCKET")).map((f) => f.id)).toEqual(["SB-STORAGE-PUBLIC-BUCKET-kyc"]);
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it("heads that share a `)` with no `values` after it are decided once", () => {
    const { value, ms } = timed(() => storageBucketInserts(`${"insert into storage.buckets (a ".repeat(Math.ceil(M / 31))}) ${" ".repeat(N)}x`));
    expect(value).toEqual([]);
    expect(ms).toBeLessThan(BOUND_MS);
  });

  const rows = [
    "insert into storage.buckets (id, name, public) values ('kyc', 'kyc', true);",
    "INSERT INTO storage.buckets(id,public)VALUES('a',true)",
    "insert into storage.buckets (id, public)\n  values\n('a', true), ('b', false);",
    "insert into storage.buckets (id, public) select 'a', true;",
    "insert into storage.buckets (id insert into storage.buckets (id, public) values ('a', true);",
    "insert into storage.buckets (id, public) values ('a', true); insert into storage.buckets (id) values ('b');",
    "insert into storage.buckets (id)",
    "insert into storage.buckets (id) values",
  ];
  it.each(rows)("%s", (sql) => {
    expect(storageBucketInserts(sql)).toEqual(oldBuckets(sql));
  });
});

describe("the scope-column and tenant-key patterns read a table body linearly (GitLab #2266)", () => {
  it("checkMigrationPolicySemantics finishes on a table body of 400,000 newlines, and still names a scope column elsewhere", () => {
    // The body ends at its first \n\s*); so the table parser reads the run once; the old scope pattern retried it from every newline.
    const sql = `create table public.pages (id uuid primary key,${"\n".repeat(N)});\ncreate policy p_pages on public.pages for all using (id = auth.uid());\ncreate table public.sites (id uuid primary key, site_id uuid not null);\ncreate policy p_sites on public.sites for all using (site_id = current_site());`;
    const { value, ms } = timed(() => checkMigrationPolicySemantics(migrations(sql)).find((f) => f.id === "SB-RLS-TENANCY-MODEL"));
    expect(value!.evidence).toContain("sites (declares site_id)");
    expect(ms).toBeLessThan(BOUND_MS);
  });

  it("still finds a tenant key behind a long blank run", () => {
    const sql = `create table public.notes (id uuid primary key,${" \n ".repeat(1000)}tenant_id uuid not null);\ncreate policy n_all on public.notes for all using (tenant_id = current_tenant());`;
    expect(checkMigrationPolicySemantics(migrations(sql)).find((f) => f.id === "SB-RLS-TENANCY-MODEL")!.evidence).toContain('notes → per-tenant on "tenant_id"');
  });

  const bodies = [
    "(id uuid primary key, tenant_id uuid not null)",
    "(\n  id uuid,\n  site_id uuid not null,\n  title text\n)",
    "(id uuid,   \n\t org_id\n\n uuid)",
    "(id uuid ,site_id uuid, a_id\nbigint)",
    "(id uuid, a_id)",
    "(x_id   \t y)",
    "(\n\n\nlead_id uuid)",
    "(a, b_id\n\n\n)",
    "(id uuid,\n\n  \n  ,   c_id text)",
    "(created_by uuid references auth.users(id), workspace_id uuid)",
  ];
  it.each(bodies)("%j", (body) => {
    expect([...squeezeBlanks(body).matchAll(/[(,\n]\s*([a-z0-9_]*_id)\s+\w/gi)].map((m) => m[1])).toEqual(oldScope(body));
    for (const c of ["tenant_id", "org_id", "site_id"]) {
      const re = new RegExp(`[(,\\n]\\s*${c}\\s+\\w`, "i");
      expect(re.test(squeezeBlanks(body))).toBe(re.test(body));
    }
  });
});

describe("block-comment blanking is one pass (GitLab #2266)", () => {
  it("handles 133,000 unclosed block-comment openers, and keeps the closed comment's newlines", () => {
    const { value, ms } = timed(() => blankBlockComments(`/* a\nb */ x${"/*a".repeat(N / 3)}`));
    expect(value.startsWith("    \n     x/*")).toBe(true);
    expect(ms).toBeLessThan(BOUND_MS);
    const drift = timed(() => stripComments(`create table t (a int);${"/*a".repeat(N / 3)}`));
    expect(drift.ms).toBeLessThan(BOUND_MS);
  });

  it.each(["/* a */ b", "a /* x\ny */ b /* z */", "/*/ a", "/**/", "/* open", "a */ b /* c", "/* a /* b */ c */", "x\n/*\n*/\ny", ""])("%j matches the old replace", (raw) => {
    expect(blankBlockComments(raw)).toBe(oldStrip(raw));
  });
});

describe("readOriginUrl applies its length bound to the url, after the inline comment is stripped (GitLab #2266)", () => {
  function identity(url: string): string | undefined {
    const root = mkdtempSync(join(tmpdir(), "harvey-origin-"));
    cleanups.push(root);
    mkdirSync(join(root, ".git"), { recursive: true });
    writeFileSync(join(root, ".git", "config"), `[remote "origin"]\n\turl = ${url}\n`);
    return readTargetIdentity(root).gitRemote;
  }

  it("reads and redacts a short url followed by a long comment, instead of calling it too long", () => {
    expect(identity(`https://oauth2:SECRET@github.com/acme/app.git ; ${"c".repeat(5000)}`)).toBe("https://github.com/acme/app.git");
    expect(identity(`https://oauth2:SECRET@github.com/acme/app.git # ${"c".repeat(5000)}`)).toBe("https://github.com/acme/app.git");
    expect(identity(`"https://oauth2:SECRET@github.com/acme/app.git" ; ${"c".repeat(5000)}`)).toBe("https://github.com/acme/app.git");
  });

  it("still names a url that is itself longer than the bound as not read, never cut", () => {
    const long = identity(`https://oauth2:SECRET@github.com/${"a".repeat(3000)}.git ; short`);
    expect(long).toBe("[remote url not read: longer than 2048 characters]");
    expect(identity(`https://oauth2:SECRET@github.com/${"a".repeat(3000)}.git`)).toBe(long);
  });

  it("handles a short url followed by a 400,000-blank comment linearly", () => {
    const { value, ms } = timed(() => identity(`https://github.com/acme/app.git${" ".repeat(N)};x`));
    expect(value).toBe("https://github.com/acme/app.git");
    expect(ms).toBeLessThan(BOUND_MS);
  });
});

import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import postgres from "postgres";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runDetectDeeper } from "./cli/detect-deeper.js";

const exec = promisify(execFile);

// #1308: the live detect-deeper grant query against a real disposable cluster. Each table pairs a
// catalog shape with the row count the client role ACTUALLY reads, so the classifier's
// deny-by-default / unrestricted claim is checked against PostgreSQL's own answer.
const SCHEMA = `
  create role anon nologin;
  create role authenticated nologin;
  create role service_role nologin bypassrls;
  grant usage on schema public to anon, authenticated, service_role;

  create table public.denied (id int);
  insert into public.denied values (1), (2);
  alter table public.denied enable row level security;
  grant select on public.denied to authenticated;

  create table public.public_grant (id int);
  insert into public.public_grant values (1);
  alter table public.public_grant enable row level security;
  grant select on public.public_grant to public;

  create table public.owned (id int);
  insert into public.owned values (1), (2), (3);
  alter table public.owned enable row level security;
  alter table public.owned owner to authenticated;

  create table public.owned_forced (id int);
  insert into public.owned_forced values (1);
  alter table public.owned_forced enable row level security;
  alter table public.owned_forced force row level security;
  alter table public.owned_forced owner to authenticated;

  create table public.service_only (id int);
  alter table public.service_only enable row level security;
  grant select on public.service_only to service_role;
  grant truncate on public.service_only to anon;
`;

describe.runIf(process.env.HARVEY_AUTHZ_POSTGRES_TESTS === "1")("detect-deeper grant query against real PostgreSQL (#1308)", () => {
  let root = "";
  let started = false;
  let sql: ReturnType<typeof postgres>;
  const binary = (name: string) => process.env.HARVEY_AUTHZ_PG_BIN ? join(process.env.HARVEY_AUTHZ_PG_BIN, name) : name;

  beforeAll(async () => {
    root = mkdtempSync("/tmp/harvey-grant-test-");
    mkdirSync(join(root, "socket"));
    await exec(binary("initdb"), ["-D", join(root, "data"), "-U", "harvey_fixture", "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8"]);
    await exec(binary("pg_ctl"), ["-D", join(root, "data"), "-l", join(root, "postgres.log"), "-o", `-k ${join(root, "socket")} -c listen_addresses='' -p 55440`, "-w", "start"]);
    started = true;
    sql = postgres({ host: join(root, "socket"), port: 55440, username: "harvey_fixture", database: "postgres", max: 1, onnotice: () => {} });
    await sql.unsafe(SCHEMA);
  });

  afterAll(async () => {
    if (sql) await sql.end();
    if (started) await exec(binary("pg_ctl"), ["-D", join(root, "data"), "-m", "fast", "-w", "stop"]);
    if (root) rmSync(root, { recursive: true, force: true });
  });

  async function rowsAs(role: string, table: string): Promise<number> {
    await sql.unsafe(`set role ${role}`);
    try { return (await sql.unsafe(`select * from public.${table}`)).length; }
    finally { await sql.unsafe("reset role"); }
  }

  it("matches each verdict to the rows the client role really reads", async () => {
    const { grants, findings } = await runDetectDeeper(sql as never, new Set(["public.denied"]));
    const byTable = new Map(grants.map((v) => [v.table, v]));

    expect(await rowsAs("authenticated", "denied")).toBe(0);
    expect(byTable.get("public.denied")).toMatchObject({ verdict: "flag", rlsBypassed: false, queriedByClientCode: true });

    // PUBLIC grant: invisible to information_schema.role_table_grants for anon, still effective.
    expect(await rowsAs("anon", "public_grant")).toBe(0);
    expect(byTable.get("public.public_grant")).toMatchObject({ verdict: "flag", clientSelectGrant: true, rlsBypassed: false });

    expect(await rowsAs("authenticated", "owned")).toBe(3);
    expect(byTable.get("public.owned")).toMatchObject({ verdict: "flag", rlsBypassed: true });

    expect(await rowsAs("authenticated", "owned_forced")).toBe(0);
    expect(byTable.get("public.owned_forced")).toMatchObject({ verdict: "flag", rlsBypassed: false });

    expect(byTable.get("public.service_only")).toMatchObject({ verdict: "ok", overBroadGrants: ["anon: TRUNCATE"] });

    const owned = findings.find((f) => f.location === "public.owned" && f.severity === "High");
    expect(owned?.evidence).toContain("owns the table");
    expect(findings.filter((f) => f.location === "public.denied").map((f) => f.severity)).toEqual(["Medium"]);
  });
});

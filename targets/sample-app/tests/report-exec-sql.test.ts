import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";

vi.mock("../lib/supabaseAdmin", () => ({ admin: { rpc: vi.fn(async () => ({ data: [{ id: "i1", tenant_id: "t1", amount_cents: 100 }] })) } }));

import { admin } from "../lib/supabaseAdmin";
import reportRoute from "../pages/api/report";

const dir = join(__dirname, "..", "supabase", "migrations");
const sql = readdirSync(dir).filter((name) => name.endsWith(".sql")).sort().map((name) => readFileSync(join(dir, name), "utf8")).join("\n");
const defined = /create or replace function public\.exec_sql\(query text\)[^$]*\$\$(?<body>[\s\S]*?)\$\$;/i.exec(sql);

describe("the report route", () => {
  it("sends the request's status, unescaped, inside the SQL text it hands the exec_sql function", async () => {
    let answer: unknown;
    await reportRoute({ query: { status: "x' or '1'='1" } }, { status: () => ({ json: (value: unknown) => { answer = value; } }) });
    expect(admin.rpc).toHaveBeenCalledWith("exec_sql", { query: "select id, tenant_id, amount_cents from invoices where status = 'x' or '1'='1'" });
    expect(answer).toEqual([{ id: "i1", tenant_id: "t1", amount_cents: 100 }]);
  });

  it("queries a table and columns the migrations create", () => {
    expect(sql).toMatch(/create table public\.invoices \([^;]*\btenant_id\b[^;]*\bamount_cents\b[^;]*\bstatus\b/i);
  });
});

describe("the exec_sql function the migrations define", () => {
  it("takes one argument named query, the name the route passes, and runs as its owner", () => {
    expect(defined, "a migration defines public.exec_sql(query text)").not.toBeNull();
    expect(defined![0]).toMatch(/security definer/i);
  });

  it("executes the text it is given, concatenated into its dynamic SQL", () => {
    expect(defined!.groups!.body).toMatch(/execute\s+'(?:[^']|'')*'\s*\|\|\s*query\s*\|\|/i);
  });
});

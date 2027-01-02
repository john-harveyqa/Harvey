import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { NewRow, Row } from "../lib/db/rows";

const root = join(__dirname, "..");
const migrations = readdirSync(join(root, "supabase", "migrations"))
  .filter((name) => name.endsWith(".sql"))
  .map((name) => readFileSync(join(root, "supabase", "migrations", name), "utf8"))
  .join("\n");
const generated = readFileSync(join(root, "lib", "db", "database.types.ts"), "utf8");

describe("generated database types", () => {
  it("has a Row type for every public table the migrations create", () => {
    const tables = [...migrations.matchAll(/create table public\.(\w+)/gi)].map((match) => match[1]);
    expect(tables.length).toBeGreaterThan(0);
    for (const table of tables) expect(generated).toContain(`      ${table}: {`);
    expect(generated.match(/Row: \{/g)).toHaveLength(tables.length);
  });

  it("types a row and an insert from the generated tables", () => {
    const task: Row<"tasks"> = { id: "1", tenant_id: "t", project_id: "p", title: "Ship", status: "open", archived: false, created_at: "2026-08-01" };
    const insert: NewRow<"tasks"> = { tenant_id: "t", project_id: "p", title: "Ship" };
    expect(task.title).toBe(insert.title);
  });
});

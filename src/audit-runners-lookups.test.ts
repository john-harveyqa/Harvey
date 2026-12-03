import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { redactHeldKeepingNames } from "./audit-runners.js";

// 432-R1-2: the kept-name rule asks about every occurrence of a name, and each answer costs file-system lookups. Counted
// at the seams it goes through (realpathSync, and statSafe from src/fs-walk.ts) rather than timed, so the rows do not
// depend on load.
const calls = vi.hoisted(() => ({ realpath: 0, stat: 0 }));
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const realpathSync = Object.assign(
    (path: Parameters<typeof fs.realpathSync>[0], options?: Parameters<typeof fs.realpathSync>[1]) => {
      calls.realpath++;
      return fs.realpathSync(path, options);
    },
    { native: fs.realpathSync.native },
  );
  return { ...fs, realpathSync };
});
vi.mock("./fs-walk.js", async (importOriginal) => {
  const walk = await importOriginal<typeof import("./fs-walk.js")>();
  return {
    ...walk,
    statSafe: (path: string) => {
      calls.stat++;
      return walk.statSafe(path);
    },
  };
});

const LOCAL_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
const made: string[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function target(): string {
  const dir = mkdtempSync(join(tmpdir(), "own-name-lookups-"));
  made.push(dir);
  mkdirSync(join(dir, "src/lib/deep/er/still"), { recursive: true });
  writeFileSync(join(dir, "src/lib/postgres.ts"), "export const postgresClient = 1;\n");
  writeFileSync(join(dir, "src/lib/deep/er/still/postgres-pool.ts"), "export const n = 1;\n");
  return dir;
}
const lookups = (text: string, dir: string): { out: string; lookups: number } => {
  calls.realpath = 0;
  calls.stat = 0;
  const out = redactHeldKeepingNames(text, dir);
  return { out, lookups: calls.realpath + calls.stat };
};

describe("kept-name lookups are made once per name and per cited file in one call (432-R1-2)", () => {
  it.each([
    ["a repeated kept identifier", "src/lib/postgres.ts:12 ", "postgresClient", "postgresClient"],
    ["a repeated deep project path", "", "src/lib/deep/er/still/postgres-pool.ts:3", "src/lib/deep/er/still/postgres-pool.ts:3"],
  ])("%s costs a bounded number of lookups however often it occurs", (_case, head, unit, kept) => {
    vi.stubEnv("SUPABASE_DB_URL", LOCAL_URL);
    const dir = target();
    const once = lookups(`${head}${unit}`, dir);
    const many = lookups(`${head}${Array.from({ length: 2000 }, () => unit).join(" ")}`, dir);
    expect(once.out).toContain(kept);
    expect(many.out).not.toContain("[REDACTED]");
    expect(many.lookups).toBe(once.lookups);
  });

  it("looks a file up once whatever spelling cites it", () => {
    vi.stubEnv("SUPABASE_DB_URL", LOCAL_URL);
    const dir = target();
    const once = lookups("src/lib/postgres.ts:12 postgresClient", dir);
    const spellings = Array.from({ length: 200 }, (_, i) => `src/${"./".repeat(i)}lib/postgres.ts:12`).join(" ");
    const many = lookups(`${spellings} postgresClient`, dir);
    expect(many.out).toContain(" postgresClient");
    expect(many.lookups).toBe(once.lookups);
  });

  it("gives another call and another target their own answers", () => {
    vi.stubEnv("SUPABASE_DB_URL", LOCAL_URL);
    const holds = target();
    const other = target();
    writeFileSync(join(other, "src/lib/postgres.ts"), "export const unrelated = 1;\n");
    expect(redactHeldKeepingNames("src/lib/postgres.ts:12 postgresClient", holds)).toBe("src/lib/postgres.ts:12 postgresClient");
    expect(redactHeldKeepingNames("src/lib/postgres.ts:12 postgresClient", other)).toBe("src/lib/postgres.ts:12 [REDACTED]Client");
    expect(redactHeldKeepingNames("postgresClient", holds)).toBe("[REDACTED]Client");
  });
});

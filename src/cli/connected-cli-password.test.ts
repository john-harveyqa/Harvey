// GitLab #2262 — no connected-tier CLI prints the password of the connection string it is given, on any path.
// MEASURED 2026-11-26 with a sentinel password, before this change: validate-connected printed --db three times
// per run (its banner, and its unreachable-venue reason twice), and detect-deeper printed SUPABASE_DB_URL inside
// Node's rendering of an "Invalid URL" error (`input: '<the string>'`).
//
// Each CLI runs in-process, its real entry point, with everything it writes captured: console, both process
// streams, and Node's own rendering of any error that escapes it. The database driver is the real one for
// parsing (so an unreadable string fails as it does in production) but every query fails with a message that
// quotes the whole connection string, as a driver or server message may, so the CLIs' error paths are the
// ones exercised.
import { inspect } from "node:util";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const PASSWORD = "S3ntinel-2262-pw";

vi.mock("postgres", async (importOriginal) => {
  const actual = await importOriginal<{ default: (url: string, options?: object) => { options: unknown; end: (o?: object) => Promise<void> } }>();
  return {
    ...actual,
    default: (connection: string, options?: object) => {
      const real = actual.default(connection, options);
      void real.end({ timeout: 0 });
      const fail = async () => { throw Object.assign(new Error(`could not connect with ${connection}: password authentication failed`), { code: "28P01" }); };
      const client = { options: real.options, unsafe: fail, begin: fail, end: async () => {} };
      return client;
    },
  };
});

class Exit extends Error {
  constructor(readonly code: number | undefined) { super(`process.exit(${code})`); }
}

const argv = process.argv;
let written: string[] = [];
let exited: (code: number | undefined) => void = () => {};
// validate-connected exits from top-level code, which must stop there; the other two exit last in a promise's catch.
let throwOnExit = true;

beforeEach(() => {
  written = [];
  vi.resetModules();
  const capture = (...args: unknown[]) => { written.push(args.map((a) => (typeof a === "string" ? a : inspect(a))).join(" ")); };
  for (const method of ["log", "error", "warn", "info"] as const) vi.spyOn(console, method).mockImplementation(capture);
  vi.spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => { written.push(String(chunk)); return true; }) as never);
  vi.spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => { written.push(String(chunk)); return true; }) as never);
  vi.spyOn(process, "exit").mockImplementation(((code?: number) => { exited(code); if (throwOnExit) throw new Exit(code); }) as never);
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("fetch failed"); }));
  vi.stubEnv("PGSSLMODE", undefined);
});

afterEach(() => {
  process.argv = argv;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

// Runs a CLI module as its entry point and returns its exit code once it has exited, with any error that escaped
// it rendered into `written` as Node would print it.
async function runCli(file: string, args: string[]): Promise<number | undefined> {
  const path = fileURLToPath(new URL(file, import.meta.url));
  process.argv = ["node", path, ...args];
  throwOnExit = file === "./validate-connected.ts";
  const done = new Promise<number | undefined>((resolve) => { exited = resolve; });
  try {
    await import(file);
  } catch (e) {
    if (e instanceof Exit) return e.code;
    written.push(inspect(e));
    return undefined;
  }
  return Promise.race([done, new Promise<number | undefined>((resolve) => setTimeout(() => resolve(0), 2000))]);
}

const CONNECTIONS = [
  ["a password in the userinfo", `postgresql://harvey_admin:${PASSWORD}@127.0.0.1:1/postgres`],
  ["a password as a query parameter", `postgresql://harvey_admin@127.0.0.1:1/postgres?password=${PASSWORD}`],
  ["a string the driver cannot read", `postgresql://harvey_admin:${PASSWORD}@[zz/postgres`],
  ["a percent-encoded password", `postgresql://harvey_admin:${encodeURIComponent(`${PASSWORD}@/`)}@127.0.0.1:1/postgres`],
] as const;

describe("connected-tier CLIs print no connection password (GitLab #2262)", () => {
  it.each(CONNECTIONS)("validate-connected, --db with %s", async (_label, connection) => {
    expect(await runCli("./validate-connected.ts", ["--db", connection, "--rest-url", "http://127.0.0.1:1"])).toBe(2);
    const out = written.join("\n");
    expect(out).toContain("Live corpus gate (#1428) — db ");
    expect(out).toContain("UNVERIFIABLE");
    expect(out).not.toContain(PASSWORD);
  });

  it("validate-connected names the target by role, host, port and database", async () => {
    await runCli("./validate-connected.ts", ["--db", CONNECTIONS[0][1], "--rest-url", "http://127.0.0.1:1"]);
    expect(written.join("\n")).toContain("db role harvey_admin at 127.0.0.1:1, database postgres, rest http://127.0.0.1:1");
  });

  it.each(CONNECTIONS)("detect-deeper, SUPABASE_DB_URL with %s", async (_label, connection) => {
    vi.stubEnv("SUPABASE_DB_URL", connection);
    expect(await runCli("./detect-deeper.ts", [])).toBe(1);
    const out = written.join("\n");
    expect(out).toContain("M1 detect-deeper failed — ");
    expect(out).not.toContain(PASSWORD);
  });

  it.each(CONNECTIONS)("scan --supabase local, SUPABASE_LOCAL_DB_URL with %s", async (_label, connection) => {
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", connection);
    expect(await runCli("./scan.ts", ["--supabase", "local", "--rest-url", "http://127.0.0.1:1"])).toBe(1);
    expect(written.join("\n")).not.toContain(PASSWORD);
  });
});

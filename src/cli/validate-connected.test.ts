// 262-R1-1 (GitLab #1798) — validate:connected must score the role the product signs in as by default
// (supabase_read_only_user), not only the role its `--db` string names, and fail when the two read the
// stack differently. The CLI runs in-process here with the database driver, the Splinter child and the
// REST probe replaced, so the comparison and the exit status are the shipping code's.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { db } = vi.hoisted(() => ({
  // `shrink`: the read-only role sees one public bucket fewer than postgres. `refuse`: the stack refuses
  // the read-only role's sign-in. `opened`: every connection string a session was opened with. GitLab #2344:
  // openTlsSession first reads the driver's resolution of the string from a client it never connects, so only a client
  // given the session's socket dialler is a session.
  db: { shrink: false, refuse: false, opened: [] as string[] },
}));

// `options` is what the real driver resolves from the string; the scan rebuilds the Splinter child's connection from it (GitLab #2207).
vi.mock("postgres", async (importOriginal) => {
  const actual = await importOriginal<{ default: (url: string) => { options: unknown } }>();
  return {
  default: vi.fn((connection: string, opts?: { socket?: unknown }) => {
    if (typeof opts?.socket === "function") db.opened.push(connection);
    const options = actual.default(connection).options as { user: string };
    const role = options.user;
    const client = {
      options,
      // GitLab #2209: the scan's statements run inside one transaction; here it runs them on the same client.
      begin: vi.fn(async (_mode: string, fn: (tx: unknown) => unknown) => fn(client)),
      savepoint: vi.fn(async (fn: (savepoint: unknown) => unknown) => fn(client)),
      unsafe: vi.fn(async (query: string) => {
        if (db.refuse && role === "supabase_read_only_user") throw Object.assign(new Error("password authentication failed"), { code: "28P01" });
        if (query.includes("current_setting('default_transaction_read_only')")) return [{ defaultReadOnly: "on", readOnly: "on", role }];
        if (query.includes("c.relrowsecurity and")) return []; // GitLab #2260: no read is filtered by row-level security
        if (query.includes("storage.buckets")) {
          const buckets = [{ id: "avatars", name: "avatars", public: true }, { id: "exports", name: "exports", public: true }];
          return db.shrink && role === "supabase_read_only_user" ? buckets.slice(0, 1) : buckets;
        }
        if (query.includes("'cron') as exists")) return [{ exists: false }];
        return [];
      }),
      end: vi.fn(async () => {}),
    };
    return client;
  }),
  };
});

vi.mock("../scan/supabase-splinter.js", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  runSplinter: () => ({ lints: [] }),
}));

// One live row the planted bucket satisfies, so a run whose two roles agree scores 1/1 and passes.
vi.mock("../scan/calibration.js", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  CORPUS: [{ id: "P-STORAGE-PUBLIC", kind: "positive", cls: "Public storage bucket, zero object policies", location: "avatars", match: ["public bucket with no policies"], expectedTier: "local", note: "test row" }],
}));

class Exit extends Error {
  constructor(readonly code: number | undefined) { super(`process.exit(${code})`); }
}

const argv = process.argv;
let printed: string[] = [];

beforeEach(() => {
  db.shrink = false;
  db.refuse = false;
  db.opened = [];
  printed = [];
  vi.resetModules();
  vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => { printed.push(args.join(" ")); });
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(process, "exit").mockImplementation(((code?: number) => { throw new Exit(code); }) as never);
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ code: "PGRST106", hint: "Only the following schemas are exposed: public" }), { status: 406 })));
  vi.stubEnv("SUPABASE_LOCAL_DB_URL", undefined);
});

afterEach(() => {
  process.argv = argv;
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

// The exit code, or 0 when the CLI ran to its end without calling process.exit. With no `dbUrl` the gate runs without --db.
async function runGate(dbUrl?: string): Promise<number | undefined> {
  process.argv = ["node", "validate-connected.ts", ...(dbUrl === undefined ? [] : ["--db", dbUrl]), "--rest-url", "http://docker:54321/rest/v1"];
  try {
    await import("./validate-connected.js");
    return 0;
  } catch (e) {
    if (e instanceof Exit) return e.code;
    throw e;
  }
}

describe("validate:connected scores the product's default role (262-R1-1)", () => {
  it("passes, scoring the default path at --db's host and port, when the read-only role and --db's role read the same", async () => {
    expect(await runGate("postgresql://postgres:postgres@docker:6543/postgres")).toBe(0);

    expect(printed.join("\n")).toContain("ROLE  local      — the product's default path signed in as supabase_read_only_user at docker:6543; --db signed in as postgres; findings identical");
    expect(printed.join("\n")).toContain("GATE PASS");
    // The host and port come from --db, not from the 127.0.0.1:54322 default.
    expect(db.opened.some((c) => c.startsWith("postgresql://supabase_read_only_user:postgres@docker:6543/postgres?"))).toBe(true);
    expect(db.opened.some((c) => c.includes("127.0.0.1"))).toBe(false);
  });

  it("fails, naming the finding, when the read-only role sees one bucket fewer than --db's role", async () => {
    db.shrink = true;
    expect(await runGate("postgresql://postgres:postgres@docker:6543/postgres")).toBe(1);

    const out = printed.join("\n");
    expect(out).toContain("findings DIFFER on 1 id(s)");
    expect(out).toContain("GATE FAIL — the default role supabase_read_only_user and --db's role postgres read the stack differently; the shipped default scan and the --db scan disagree on: SB-BUCKET-exports");
    expect(out).not.toContain("GATE PASS");
  });

  it("fails with the reason when the stack refuses the read-only role's sign-in, instead of scoring as postgres", async () => {
    db.refuse = true;
    expect(await runGate("postgresql://postgres:postgres@docker:6543/postgres")).toBe(1);

    const out = printed.join("\n");
    expect(out).toContain("GATE FAIL — the local scan's default path did not run against docker:6543: the stack refused sign-in as supabase_read_only_user");
    expect(out).toContain("SQLSTATE 28P01");
    // The extensions read and the --db scan, both opened read-only; no fallback scan. (GitLab #2262: the gate also
    // hands --db to the driver to name its target, which opens no connection and carries no `options`.)
    expect(db.opened.filter((c) => c.startsWith("postgresql://postgres:postgres@docker:6543/") && c.includes("options="))).toHaveLength(2);
  });

  // GitLab #2262: the driver reads a string with several hosts, WHATWG does not, and the gate used to end on that
  // TypeError, which Node prints with the whole string (`input`), password included.
  it("fails with a reason, and without printing the password, when --db names several hosts", async () => {
    let thrown: unknown;
    let code: number | undefined;
    try {
      code = await runGate("postgresql://postgres:S3ntinel-2262-pw@docker:6543,docker2:6543/postgres");
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeUndefined();
    expect(code).toBe(1);
    const out = printed.join("\n");
    expect(out).toContain("GATE FAIL — --db (role postgres at docker:6543,docker2:6543, database postgres) is not a single-host URL");
    expect(out).not.toContain("S3ntinel-2262-pw");
  });
});

// GitLab #2272: the connection string, password included, can come from SUPABASE_LOCAL_DB_URL, which `ps` does not show.
describe("validate:connected takes its connection string from SUPABASE_LOCAL_DB_URL (GitLab #2272)", () => {
  const sessions = (prefix: string): string[] => db.opened.filter((c) => c.startsWith(prefix) && c.includes("options="));

  it("with no --db, opens its sessions with the variable's connection string and runs the default path at its host and port", async () => {
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", "postgresql://postgres:Env-2272-pw@docker:6544/postgres");
    expect(await runGate()).toBe(0);
    expect(sessions("postgresql://postgres:Env-2272-pw@docker:6544/postgres?")).toHaveLength(2);
    expect(db.opened.some((c) => c.startsWith("postgresql://supabase_read_only_user:postgres@docker:6544/postgres?"))).toBe(true);
    expect(db.opened.some((c) => c.includes("127.0.0.1"))).toBe(false);
    expect(printed.join("\n")).not.toContain("Env-2272-pw");
  });

  it("control: with neither, the default local stack", async () => {
    await runGate();
    expect(sessions("postgresql://postgres:postgres@127.0.0.1:54322/postgres?")).toHaveLength(2);
  });

  it("--db, when given, wins over the variable", async () => {
    vi.stubEnv("SUPABASE_LOCAL_DB_URL", "postgresql://postgres:Env-2272-pw@docker:6544/postgres");
    expect(await runGate("postgresql://postgres:postgres@docker:6543/postgres")).toBe(0);
    expect(sessions("postgresql://postgres:postgres@docker:6543/postgres?")).toHaveLength(2);
    expect(db.opened.some((c) => c.includes("docker:6544"))).toBe(false);
  });
});

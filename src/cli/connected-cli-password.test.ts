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
import { connectionTarget, redactConnectionText } from "../scan/pg-connection-display.js";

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
  // 352-R1-1 / 352-S1-1: strings the driver accepts but reads two ways, so part of the password lands in what it
  // resolved as the host, port or database. postgres.js builds a multi-host list from the text after the FIRST `@`.
  ["a raw `@` in the password and several hosts", `postgresql://harvey:ab@${PASSWORD}@127.0.0.1:1,127.0.0.2:1/postgres`],
  ["an unencoded `/` after an `@` in the password", `postgresql://harvey:p@ss/${PASSWORD}@127.0.0.1:1/postgres`],
  ["digits then an unencoded `/` in the password", `postgresql://harvey:5432/${PASSWORD}@127.0.0.1:1/postgres`],
  ["a digit then an unencoded `/` in the password", `postgresql://harvey:9/${PASSWORD}@127.0.0.1:1/postgres`],
] as const;

// The percent-encoded twins of the ambiguous rows: one reading only, so the target still prints, correctly.
const ENCODED_TWINS = [
  [`postgresql://harvey:${encodeURIComponent(`ab@${PASSWORD}`)}@127.0.0.1:1,127.0.0.2:1/postgres`, "db role harvey at 127.0.0.1:1,127.0.0.2:1, database postgres, rest"],
  [`postgresql://harvey:${encodeURIComponent(`p@ss/${PASSWORD}`)}@127.0.0.1:1/postgres`, "db role harvey at 127.0.0.1:1, database postgres, rest"],
  [`postgresql://harvey:${encodeURIComponent(`5432/${PASSWORD}`)}@127.0.0.1:1/postgres`, "db role harvey at 127.0.0.1:1, database postgres, rest"],
] as const;

// Generated passwords over the characters that move URL boundaries, single- and multi-host. A substring of the
// password of 4 or more characters must not appear in what is printed, unless the same text is printed for a
// password with none of these characters (`1:1,` is part of `127.0.0.1:1,127.0.0.2:1`).
function* generatedPasswords(count: number): Generator<string> {
  let seed = 2262;
  const next = (): number => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed; };
  const alphabet = "@/:?#%[],0123456789kqzKQZ";
  for (let n = 0; n < count; n++) {
    const length = 6 + (next() % 9);
    let password = "";
    for (let i = 0; i < length; i++) password += alphabet[next() % alphabet.length];
    yield password;
  }
}
const urlFor = (password: string, multiHost: boolean): string => `postgresql://harvey:${password}@127.0.0.1:1${multiHost ? ",127.0.0.2:1" : ""}/postgres`;
function leakedPieces(password: string, printed: string, baseline: string): string[] {
  const pieces = new Set<string>();
  for (let length = 4; length <= password.length; length++) {
    for (let start = 0; start + length <= password.length; start++) {
      const piece = password.slice(start, start + length);
      if (printed.includes(piece) && !baseline.includes(piece)) pieces.add(piece);
    }
  }
  return [...pieces];
}
const GENERATED = [...generatedPasswords(64)].map((password, i) => [password, i % 2 === 1] as const);

// GitLab #2272: validate-connected takes a connection string with a password from SUPABASE_LOCAL_DB_URL only.
const runGate = (connection: string): Promise<number | undefined> => {
  vi.stubEnv("SUPABASE_LOCAL_DB_URL", connection);
  return runCli("./validate-connected.ts", ["--rest-url", "http://127.0.0.1:1"]);
};

describe("connected-tier CLIs print no connection password (GitLab #2262)", () => {
  it.each(CONNECTIONS)("validate-connected, SUPABASE_LOCAL_DB_URL with %s", async (_label, connection) => {
    expect(await runGate(connection)).toBe(2);
    const out = written.join("\n");
    expect(out).toContain("Live corpus gate (#1428) — db ");
    expect(out).toContain("UNVERIFIABLE");
    expect(out).not.toContain(PASSWORD);
  });

  // GitLab #2272: the same strings in --db are refused before the gate reads them, and the refusal prints none of them.
  it.each(CONNECTIONS)("validate-connected, --db with %s: refused with exit 64, printing no password", async (_label, connection) => {
    expect(await runCli("./validate-connected.ts", ["--db", connection, "--rest-url", "http://127.0.0.1:1"])).toBe(64);
    const out = written.join("\n");
    expect(out).toContain("SUPABASE_LOCAL_DB_URL");
    expect(out).not.toContain("Live corpus gate (#1428)");
    expect(out).not.toContain(PASSWORD);
  });

  it("validate-connected names the target by role, host, port and database", async () => {
    await runGate(CONNECTIONS[0][1]);
    expect(written.join("\n")).toContain("db role harvey_admin at 127.0.0.1:1, database postgres, rest http://127.0.0.1:1");
  });

  it.each(ENCODED_TWINS)("validate-connected still names the target of a percent-encoded twin: %s", async (connection, banner) => {
    expect(await runGate(connection)).toBe(2);
    const out = written.join("\n");
    expect(out).toContain(banner);
    expect(out).not.toContain(PASSWORD);
  });

  it("connectionTarget prints no 4-character piece of a generated password, single- or multi-host", () => {
    const baselines = [false, true].map((multi) => connectionTarget(urlFor("kq", multi)));
    const leaks = GENERATED.map(([password, multi]) => ({ password, multi, leaked: leakedPieces(password, connectionTarget(urlFor(password, multi)), baselines[Number(multi)]!) })).filter((r) => r.leaked.length > 0);
    expect(leaks).toEqual([]);
  });

  // 352-S1-1: the driver's own reading of these strings yields a wrong or empty password, so a bare piece of the typed
  // one in an error line (a host or database name the driver derived from it) went unredacted.
  it.each([
    ["postgresql://harvey:1234/abcd@127.0.0.1/postgres", "could not translate host name \"harvey\"; database abcd@127.0.0.1/postgres; port 1234/abcd", ["abcd", "1234/abcd"]],
    ["postgresql://harvey_admin:9/secretpart@127.0.0.1:54322/postgres", "database \"secretpart@127.0.0.1:54322/postgres\" does not exist", ["secretpart"]],
    ["postgresql://harvey:ab@Zq7FAKEsecretPW@127.0.0.1:1,127.0.0.2:1/postgres", "getaddrinfo ENOTFOUND Zq7FAKEsecretPW", ["Zq7FAKEsecretPW"]],
  ] as const)("redactConnectionText hides the typed password's pieces from an error about %s", (connection, message, pieces) => {
    const shown = redactConnectionText(message, connection);
    for (const piece of pieces) expect(shown).not.toContain(piece);
    expect(shown).toContain("[REDACTED]");
  });

  it("validate-connected prints no 4-character piece of a generated password on stdout or stderr", async () => {
    const outputs = async (password: string, multi: boolean): Promise<string> => {
      written = [];
      vi.resetModules();
      await runGate(urlFor(password, multi));
      return written.join("\n");
    };
    const baselines = [await outputs("kq", false), await outputs("kq", true)];
    const leaks: { password: string; multi: boolean; leaked: string[] }[] = [];
    for (const [password, multi] of GENERATED.slice(0, 16)) {
      const leaked = leakedPieces(password, await outputs(password, multi), baselines[Number(multi)]!);
      if (leaked.length > 0) leaks.push({ password, multi, leaked });
    }
    expect(leaks).toEqual([]);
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

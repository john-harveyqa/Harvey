// GitLab #1991 — the operator's psql startup files must not run in the Advisor pass's session, against
// a REAL `supabase start` database. Without -X, a ~/.psqlrc holding `\pset format wrapped` turned the
// calibration stack's 208 lints into 0 with no failure recorded (MEASURED 2026-11-23, psql 18.4): a
// false-clean Advisor pass. The same file's SELECT reached psql's stdout and its `\!` ran a shell
// command on the operator's machine. src/scan/supabase-splinter.test.ts pins the argv and environment
// with a mocked child; this file shows what psql itself does with them.
//
// Needs HARVEY_LOCAL_SCAN_PG_URL naming a `supabase start` database and psql on PATH, e.g.
//   HARVEY_LOCAL_SCAN_PG_URL=postgresql://postgres:postgres@127.0.0.1:54322/postgres pnpm test:pg-controls
// Without the variable the block is skipped.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { splitPgPassword } from "../secret-argv.js";
import { readOnlyLocalConnection } from "./supabase.js";
import { runSplinter, SERVER_STARTED_SQL, type SplinterSession } from "./supabase-splinter.js";

const { seen } = vi.hoisted(() => ({ seen: { stdout: "" } }));
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    execFileSync: (...args: Parameters<typeof actual.execFileSync>) => {
      const out = actual.execFileSync(...args);
      seen.stdout = String(out);
      return out;
    },
  };
});

const url = process.env.HARVEY_LOCAL_SCAN_PG_URL;
const MARKER = "HARVEY_PSQLRC_MARKER_1991";

describe.runIf(url !== undefined && url !== "")("the Advisor pass ignores the operator's psql startup files on a real server (GitLab #1991)", () => {
  // A shell's PGSSLMODE=require would fail the probes' own psql and the child against the stack, which has no TLS
  // (GitLab #2230). Stubbed before the probe in beforeAll, and again for each case after afterEach unstubs.
  const noOperatorTls = (): void => { vi.stubEnv("PGSSLMODE", undefined); vi.stubEnv("PGSSLROOTCERT", undefined); };
  beforeAll(noOperatorTls);
  beforeEach(noOperatorTls);
  // Created in beforeAll, not while the suite is collected: vitest collects a skipped runIf suite but runs none of
  // its hooks, so files made at collection would be left behind on every run without a database (312-R1-3).
  let scratch = "", emptyHome = "", rcHome = "", homeShell = "", envShell = "", psqlrc = "", connection = "";
  // GitLab #1997: the child confirms its session is the read-only one the scan verified, so it is handed
  // the scan's read-only string and that session's server, database and role, read here the same way.
  let session: SplinterSession;
  const startupFile = (shellMarker: string): string => `\\pset format wrapped\nselect '${MARKER}' as marker;\n\\! touch ${shellMarker}\n`;
  beforeAll(() => {
    scratch = mkdtempSync(join(tmpdir(), "harvey-psqlrc-1991-"));
    emptyHome = join(scratch, "empty-home");
    rcHome = join(scratch, "rc-home");
    mkdirSync(emptyHome);
    mkdirSync(rcHome);
    homeShell = join(scratch, "home-shell-ran");
    envShell = join(scratch, "psqlrc-shell-ran");
    writeFileSync(join(rcHome, ".psqlrc"), startupFile(homeShell));
    psqlrc = join(scratch, "psqlrc");
    writeFileSync(psqlrc, startupFile(envShell));
    connection = readOnlyLocalConnection(url!);
    const { conninfo, password } = splitPgPassword(connection);
    const [serverStarted, database, role] = execFileSync("psql", [conninfo, "-X", "-tA", "-F", "\t", "-c", `select ${SERVER_STARTED_SQL}, current_database(), current_user`], {
      encoding: "utf8",
      env: { ...process.env, ...(password !== undefined ? { PGPASSWORD: password } : {}) },
    }).trim().split("\t");
    session = { serverStarted: serverStarted!, database: database!, role: role! };
  });

  const advisorPass = (env: { HOME: string; PSQLRC?: string }) => {
    vi.stubEnv("HOME", env.HOME);
    vi.stubEnv("PSQLRC", env.PSQLRC);
    seen.stdout = "";
    const result = runSplinter(connection, session);
    return { result, stdout: seen.stdout };
  };

  afterEach(() => { vi.unstubAllEnvs(); });
  afterAll(() => { if (scratch) rmSync(scratch, { recursive: true, force: true }); });

  it.each([
    ["a ~/.psqlrc under HOME", () => ({ env: { HOME: rcHome }, shellMarker: homeShell })],
    ["a file PSQLRC names", () => ({ env: { HOME: emptyHome, PSQLRC: psqlrc }, shellMarker: envShell })],
  ] as const)("%s leaves the lints unchanged, and neither its SELECT nor its shell escape runs", (_label, setup) => {
    const { env, shellMarker } = setup();
    const baseline = advisorPass({ HOME: emptyHome });
    expect(baseline.result.failure).toBeUndefined();
    expect(baseline.result.lints.length).toBeGreaterThan(0);
    const withStartupFile = advisorPass(env);
    expect(withStartupFile.result).toEqual(baseline.result);
    expect(withStartupFile.stdout).not.toContain(MARKER);
    expect(existsSync(shellMarker)).toBe(false);
  });

  it("the probe can see a startup file run: psql without -X runs it", () => {
    const { conninfo, password } = splitPgPassword(url!);
    const out = execFileSync("psql", [conninfo, "-tA", "-c", "select 1"], {
      encoding: "utf8",
      env: { ...process.env, HOME: rcHome, ...(password !== undefined ? { PGPASSWORD: password } : {}) },
    });
    expect(out).toContain(MARKER);
    expect(existsSync(homeShell)).toBe(true);
    rmSync(homeShell, { force: true });
  });
});

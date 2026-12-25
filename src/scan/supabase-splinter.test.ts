import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import postgres from "postgres";
import { SecretInArgvError, splitPgPassword } from "../secret-argv.js";
import { readOnlyLocalConnection } from "./supabase.js";
import { parseAdvisorFindings } from "./supabase-advisors.js";
import { parseSplinterOutput, parseSplinterPipeText, psqlPreflightWarning, refusedHosts, runSplinter, sessionTls, splinterConnection, splinterRowsToAdvisorLints } from "./supabase-splinter.js";

// Partial: the scanner's import graph also takes other exports of this module.
vi.mock("node:child_process", async (importOriginal) => ({ ...(await importOriginal<typeof import("node:child_process")>()), execFileSync: vi.fn(() => "") }));

// #54 — recorded `psql <local-db> -t -A -F'|' -f splinter.sql` output from a real connected-tier
// confirmation run (docs/runbooks/dry-run-calibration.md §9, 2026-07-09), against the B8/M7
// calibration fixtures. Includes the leading WARNING/SET/DO noise psql actually emits, so this
// also proves the parser's noise-filtering, not just its happy-path row parsing.
const FIXTURE_PATH = fileURLToPath(new URL("./fixtures/splinter-out.txt", import.meta.url));
const FIXTURE_RAW = readFileSync(FIXTURE_PATH, "utf8");
// What the scan's own session read back, as openReadOnlySession hands it to the child (GitLab #1997).
const SESSION = { serverStarted: "2026-11-23T20:58:25.658000", database: "postgres", role: "supabase_read_only_user" };
// 326-R1-1: an exit-0 run counts only when the session check printed this run's confirmation line. This
// stands in for psql: it prints the line the stdin script asks for (BEGIN/SET/DO/COMMIT tags around it,
// as psql does), then `body`. `confirmation` replaces the line, `after` moves it below the body.
const CONFIRMATION = /select '(HARVEY-SPLINTER-SESSION-CONFIRMED [0-9a-f]+)';/;
const confirmationIn = (input: unknown): string => CONFIRMATION.exec(String(input))?.[1] ?? "(no confirmation requested)";
function psqlConfirming(body = "", opts: { confirmation?: (line: string) => string; after?: boolean } = {}): void {
  vi.mocked(execFileSync).mockImplementation(((_file: string, _argv: string[], options: { input?: string }) => {
    const line = (opts.confirmation ?? ((l: string) => l))(confirmationIn(options.input));
    return opts.after ? `BEGIN\nSET\nDO\n${body}\n${line}\nCOMMIT\n` : `BEGIN\nSET\nDO\n${line}\nCOMMIT\n${body}`;
  }) as unknown as typeof execFileSync);
}

describe("parseSplinterPipeText", () => {
  it("discards psql's WARNING/SET/DO command-tag noise and parses only the 10-column data rows", () => {
    const { rows } = parseSplinterPipeText(FIXTURE_RAW);
    expect(rows).toHaveLength(33);
    expect(rows.every((r) => r.name && r.title && r.level)).toBe(true);
  });

  it("returns nothing for text with no valid 10-column rows", () => {
    expect(parseSplinterPipeText("psql:foo.sql:1: WARNING: bla\nSET\nDO\n\n")).toEqual({ rows: [], unparsedRows: 0 });
  });
});

// #1264. The ten field values below are VERBATIM psql output, not hand-written: captured
// 2026-07-30 from `psql -t -A -F <sep> -f src/scan/rules/splinter.sql` against postgres:16-alpine
// seeded with `create table public."parent|A" (id int primary key)` and
// `create table public."child|B" (…, constraint "fk|pipe" foreign key (pid) references public."parent|A"(id))`
// plus the anon/authenticated/service_role roles splinter.sql requires. Three of the ten columns
// (detail, metadata, cache_key) carry the identifiers' pipes, because splinter.sql `format()`s
// them in — so the same run under `-F '|'` produced SIXTEEN fields and the old `!== 10` guard
// dropped a real lint in silence.
const PIPE_BEARING_FIELDS = [
  "unindexed_foreign_keys",
  "Unindexed foreign keys",
  "INFO",
  "EXTERNAL",
  "{PERFORMANCE}",
  "Identifies foreign key constraints without a covering index, which can impact database performance.",
  "Table \\`public.child|B\\` has a foreign key \\`fk|pipe\\` without a covering index. This can lead to suboptimal query performance.",
  "https://supabase.com/docs/guides/database/database-linter?lint=0001_unindexed_foreign_keys",
  '{"name": "child|B", "type": "table", "schema": "public", "fkey_name": "fk|pipe", "fkey_columns": [2]}',
  "unindexed_foreign_keys_public_child|B_fk|pipe",
];
const PSQL_NOISE = "psql:splinter.sql:18: WARNING:  SET LOCAL can only be used in transaction blocks\nSET\nDO\n";
const UNIT_SEPARATED = PSQL_NOISE + PIPE_BEARING_FIELDS.join("\u001f") + "\n";
const PIPE_SEPARATED = PSQL_NOISE + PIPE_BEARING_FIELDS.join("|") + "\n";

describe("a lint whose identifiers contain the pipe character (#1264)", () => {
  it("survives the parser under the unit separator, with every identifier intact", () => {
    const { rows, unparsedRows } = parseSplinterPipeText(UNIT_SEPARATED);
    expect(unparsedRows).toBe(0);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.detail).toContain("public.child|B");
    expect(rows[0]?.cache_key).toBe("unindexed_foreign_keys_public_child|B_fk|pipe");
  });

  it("reaches a Finding whose id and metadata still carry the piped identifiers", () => {
    const [finding] = parseAdvisorFindings(parseSplinterOutput(UNIT_SEPARATED));
    expect(finding?.id).toBe("SB-ADV-unindexed_foreign_keys_public_child|B_fk|pipe");
    expect(finding?.location).toBe("public.child|B");
  });

  // The negative direction: the SAME row, delimited the pre-#1264 way, is still unparseable —
  // but it is now COUNTED, so scanLocal can disclose it (SB-SPLINTER-00) instead of shipping a
  // silently shorter advisor list. If this ever reads 0 while `rows` is empty, the row went
  // missing without a trace again, which is the whole defect.
  it("is counted, not silently dropped, when the same row arrives pipe-delimited", () => {
    const { rows, unparsedRows } = parseSplinterPipeText(PIPE_SEPARATED);
    expect(rows).toHaveLength(0);
    expect(unparsedRows).toBe(1);
    expect(parseSplinterOutput(PIPE_SEPARATED).unparsedRows).toBe(1);
  });

  it("counts nothing on the recorded all-clean fixture, so the count means what it says", () => {
    expect(parseSplinterOutput(FIXTURE_RAW).unparsedRows).toBe(0);
  });
});

describe("splinterRowsToAdvisorLints", () => {
  it("parses the Postgres array-literal categories field into a string array", () => {
    const [lint] = splinterRowsToAdvisorLints(parseSplinterPipeText(FIXTURE_RAW).rows);
    expect(lint?.categories).toEqual(["PERFORMANCE"]);
  });

  it("parses the JSON metadata field into an object", () => {
    const { rows } = parseSplinterPipeText(FIXTURE_RAW);
    const authUsersRow = rows.find((r) => r.name === "auth_users_exposed")!;
    const [lint] = splinterRowsToAdvisorLints([authUsersRow]);
    expect(lint?.metadata).toEqual({ name: "user_directory", type: "view", schema: "public", exposed_to: ["anon"] });
  });

  it("drops a row with unparseable metadata instead of throwing", () => {
    const [lint] = splinterRowsToAdvisorLints([
      { name: "x", title: "X", level: "INFO", metadata: "{not json" },
    ]);
    expect(lint?.metadata).toBeUndefined();
  });
});

describe("parseSplinterOutput -> parseAdvisorFindings — recorded connected-tier fixture", () => {
  it("surfaces every lint named in the dry-run-calibration.md §9 live confirmation", () => {
    const findings = parseAdvisorFindings(parseSplinterOutput(FIXTURE_RAW));
    const taxonomies = new Set(findings.map((f) => f.taxonomy));
    expect(taxonomies).toEqual(
      new Set([
        "unindexed_foreign_keys",
        "auth_users_exposed",
        "auth_rls_initplan",
        "unused_index",
        "rls_enabled_no_policy",
        "security_definer_view",
        "function_search_path_mutable",
        "rls_disabled_in_public",
        "rls_references_user_metadata",
        "anon_security_definer_function_executable",
        "authenticated_security_definer_function_executable",
      ]),
    );
  });

  it("preserves mechanical observations and marks authorization posture for review", () => {
    const findings = parseAdvisorFindings(parseSplinterOutput(FIXTURE_RAW));
    expect(findings.length).toBeGreaterThan(0);
    expect(findings.every((f) => f.mechanical)).toBe(true);
    expect(findings.filter((f) => ["rls_enabled_no_policy", "security_definer_view", "rls_disabled_in_public", "rls_references_user_metadata"].includes(f.taxonomy)).every((f) => f.precisionTier === "review")).toBe(true);
  });

  it("retains disabled-RLS inventory at the exact table without asserting grants", () => {
    const findings = parseAdvisorFindings(parseSplinterOutput(FIXTURE_RAW));
    const finding = findings.find((f) => f.taxonomy === "rls_disabled_in_public");
    expect(finding?.severity).toBe("Info");
    expect(finding?.location).toBe("public.audit_logs");
  });

  it("emits the 14 unindexed_foreign_keys rows the live confirmation caught", () => {
    const findings = parseAdvisorFindings(parseSplinterOutput(FIXTURE_RAW));
    expect(findings.filter((f) => f.taxonomy === "unindexed_foreign_keys")).toHaveLength(14);
  });
});

describe("runSplinter argv (#1297)", () => {
  afterEach(() => { vi.unstubAllEnvs(); });

  const syntheticKeywordPassword = ["dummy", "pg", "\u0120\u2020é"].join("-");
  const syntheticUriPassword = ["dummy", "pg", "\u00a0\u0120\u2020é"].join("-");

  it.each([
    ["postgresql://app:dummy-pg-first@db1:5432,db2:5433/main?password=dummy-pg-second&password=", "postgresql://app@db1:5432,db2:5433/main", ""],
    ["host=db password=dummy-pg-first password=dummy-pg-second", "host=db", "dummy-pg-second"],
    ["postgresql:///main?host=%2Ftmp%2Fpg-socket&pass%77ord=dummy-pg-second", "postgresql:///main?host=%2Ftmp%2Fpg-socket", "dummy-pg-second"],
    [`host='db\u00a0' password='${syntheticKeywordPassword}'`, "host='db\u00a0'", syntheticKeywordPassword],
    [`postgresql://db/main?password=${syntheticUriPassword}`, "postgresql://db/main", syntheticUriPassword],
  ])("uses password transport at the shipping exec binding (#1778): %s", (input, clean, password) => {
    vi.stubEnv("PGPASSWORD", "dummy-inherited-pg");
    vi.mocked(execFileSync).mockClear();
    psqlConfirming();
    expect(runSplinter(input, SESSION).failure).toBeUndefined();
    const [file, argv, options] = vi.mocked(execFileSync).mock.calls[0] as [string, string[], { env: NodeJS.ProcessEnv }];
    expect(file).toBe("psql");
    expect(argv[0]).toBe(clean);
    expect(options.env.PGPASSWORD).toBe(password);
    expect(argv[argv.indexOf("-v") + 1]).toBe("ON_ERROR_STOP=1");
    expect(argv[argv.lastIndexOf("-f") + 1]).toMatch(/splinter\.sql$/);
    expect(process.env.PGPASSWORD).toBe("dummy-inherited-pg");
  });

  it.each([
    "postgresql://app:dummy-canary@db/main?password=dummy-second&application_name=dummy-canary",
    "host=db password=dummy-canary password='' application_name=dummy-canary",
    "postgresql://db/main?password=dummy-canary%FF",
    "postgresql://db/main?password=dummy-canary%00",
    "host=db password='dummy-canary",
    "host=db oauth_client_secret=dummy-canary",
    "host=db\u00a0password=dummy-canary",
    "host=db\u0120password=dummy-canary",
    "host=db\u2020password=dummy-canary",
    "host=db\\\u00a0password=dummy-canary",
    "host=db\\\u0120password=dummy-canary",
    "host=db\\\u2020password=dummy-canary",
  ])("refuses malformed or still-exposed overridden credentials before exec (#1778): %s", (input) => {
    vi.mocked(execFileSync).mockClear();
    expect(() => runSplinter(input, SESSION)).toThrow(SecretInArgvError);
    expect(() => runSplinter(input, SESSION)).not.toThrow(/dummy-canary/);
    expect(execFileSync).not.toHaveBeenCalled();
  });

  it("keeps the client's database password out of argv and hands it to libpq via PGPASSWORD", () => {
    vi.mocked(execFileSync).mockReturnValue("");
    runSplinter("postgresql://postgres:not-a-real-db-password@db.abcxyz.supabase.co:5432/postgres", SESSION);

    const [file, argv, opts] = vi.mocked(execFileSync).mock.calls.at(-1) as [string, string[], { env: NodeJS.ProcessEnv }];
    expect(file).toBe("psql");
    for (const arg of argv) expect(arg).not.toContain("not-a-real-db-password");
    expect(opts.env["PGPASSWORD"]).toBe("not-a-real-db-password");
    // The rest of the connection still has to reach psql, or the fix silently breaks the scan.
    expect(argv[0]).toContain("db.abcxyz.supabase.co:5432/postgres");
    expect(argv).toContain("-f");
  });

  // GitLab #1991: the operator's psqlrc must not run in the session opened to the client's database.
  it.each([["with a password", "postgresql://postgres:not-a-real-db-password@db/postgres"], ["without one", "postgresql://postgres@db/postgres"]])("passes -X and drops PSQLRC from the child's environment, %s", (_label, input) => {
    vi.stubEnv("PSQLRC", "/operator/home/.psqlrc");
    vi.mocked(execFileSync).mockClear().mockReturnValue("");
    runSplinter(input, SESSION);
    const [, argv, opts] = vi.mocked(execFileSync).mock.calls[0] as [string, string[], { env: NodeJS.ProcessEnv }];
    expect(argv).toContain("-X");
    expect(opts.env).not.toHaveProperty("PSQLRC");
    expect(process.env.PSQLRC).toBe("/operator/home/.psqlrc");
  });

  // #1264 — the parser can only recover a piped identifier if psql was asked for a separator the
  // identifier will not contain. Revert this to "|" and the pipe-bearing lint above goes back to
  // being unparseable on every real local scan.
  it("asks psql for the unit separator, not the pipe", () => {
    vi.mocked(execFileSync).mockReturnValue("");
    runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);

    const [, argv] = vi.mocked(execFileSync).mock.calls.at(-1) as [string, string[]];
    expect(argv[argv.indexOf("-F") + 1]).toBe("\u001f");
  });

  // #1755 — a script error must surface as a non-zero exit, or a fully-failed lint pass reads as
  // "0 advisories, clean". MEASURED 2026-07-31 (psql 18.4 / Postgres 16.14): WITHOUT this flag the
  // same failure exits 0.
  // GitLab #2231: without -w, psql prompts for a password the string does not carry, and with no terminal reads
  // the answer from stdin. The listener run in supabase-local-read-only.pg.test.ts shows what it presents.
  it("passes -w so psql never prompts for a password", () => {
    vi.mocked(execFileSync).mockClear().mockReturnValue("");
    runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    const [, argv] = vi.mocked(execFileSync).mock.calls[0] as [string, string[]];
    expect(argv.slice(1, argv.indexOf("-f"))).toContain("-w");
  });

  // GitLab #2264 item 1: the operator's PGSSLMODE asks for TLS, and the server the scan's session read has it off.
  it.each([
    ["require", "off", true],
    ["verify-full", "off", true],
    ["prefer", "off", false],
    ["require", "on", false],
    ["require", undefined, false],
  ] as const)("with the child at sslmode %s and the server's ssl %s, does not start psql: %s", (sslmode, serverSsl, refused) => {
    vi.mocked(execFileSync).mockClear();
    psqlConfirming();
    const result = runSplinter(`host='127.0.0.1' port='54322' dbname='postgres' user='postgres' sslmode='${sslmode}'`, { ...SESSION, ...(serverSsl === undefined ? {} : { serverSsl }) });
    if (refused) {
      expect(result).toEqual({ lints: [], failure: `the Advisor pass did not start because its PostgreSQL client session must use TLS (sslmode ${sslmode}, from the PGSSLMODE environment variable on the operator machine) and the database server has TLS turned off, so the client would refuse to connect`, failureCause: "tls-unavailable" });
      expect(execFileSync).not.toHaveBeenCalled();
    } else {
      expect(result.failureCause).toBeUndefined();
      expect(execFileSync).toHaveBeenCalledTimes(1);
    }
  });

  // 365-R1-1: libpq ignores sslmode on a Unix socket and a server never offers TLS there, so the child is started.
  it("starts psql for a Unix-socket host whose server reports ssl off, whatever sslmode the child asks for", () => {
    vi.mocked(execFileSync).mockClear();
    psqlConfirming();
    const result = runSplinter("host='/var/run/postgresql' port='54322' dbname='postgres' user='postgres' sslmode='require'", { ...SESSION, serverSsl: "off" });
    expect(result.failureCause).toBeUndefined();
    expect(execFileSync).toHaveBeenCalledTimes(1);
  });

  it("sets ON_ERROR_STOP=1 so a query error in splinter.sql cannot exit 0", () => {
    vi.mocked(execFileSync).mockReturnValue("");
    runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);

    const [, argv] = vi.mocked(execFileSync).mock.calls.at(-1) as [string, string[]];
    expect(argv[argv.indexOf("-v") + 1]).toBe("ON_ERROR_STOP=1");
  });

  // GitLab #1997: the child confirms its own session before splinter.sql, in the same psql process. The
  // check itself runs on a real server in supabase-local-read-only.pg.test.ts; this pins that it is
  // sent, first, with the scan's verified session as its expectation.
  it("runs the session check from stdin before splinter.sql, expecting the session the scan verified", () => {
    vi.mocked(execFileSync).mockClear().mockReturnValue("");
    runSplinter("postgresql://postgres:not-a-real-db-password@localhost:54322/postgres", SESSION);

    const [, argv, opts] = vi.mocked(execFileSync).mock.calls[0] as [string, string[], { input?: string }];
    const files = argv.flatMap((arg, i) => (arg === "-f" ? [argv[i + 1]] : []));
    expect(files).toHaveLength(2);
    expect(files[0]).toBe("-");
    expect(files[1]).toMatch(/splinter\.sql$/);
    const vars = argv.flatMap((arg, i) => (arg === "-v" ? [argv[i + 1]] : []));
    expect(vars).toEqual(expect.arrayContaining([`harvey_server_started=${SESSION.serverStarted}`, `harvey_database=${SESSION.database}`, `harvey_role=${SESSION.role}`]));
    for (const arg of argv) expect(arg).not.toContain("not-a-real-db-password");
    expect(opts.input).toContain("current_setting('transaction_read_only') <> 'on'");
    expect(opts.input).toContain("pg_postmaster_start_time()");
    expect(opts.input).toContain("raise exception 'HARVEY-SPLINTER-SESSION-UNCONFIRMED");
    // 326-R1-1: a confirmation line with a fresh nonce, carried in stdin and in no argv element.
    runSplinter("postgresql://postgres:not-a-real-db-password@localhost:54322/postgres", SESSION);
    const [, secondArgv, second] = vi.mocked(execFileSync).mock.calls[1] as [string, string[], { input?: string }];
    const [firstLine, secondLine] = [confirmationIn(opts.input), confirmationIn(second.input)];
    expect(firstLine).toMatch(/^HARVEY-SPLINTER-SESSION-CONFIRMED [0-9a-f]{32}$/);
    expect(secondLine).toMatch(/^HARVEY-SPLINTER-SESSION-CONFIRMED [0-9a-f]{32}$/);
    expect(secondLine).not.toBe(firstLine);
    for (const [args, line] of [[argv, firstLine], [secondArgv, secondLine]] as const) {
      for (const arg of args) expect(arg).not.toContain(line.split(" ")[1]);
    }
    // 326-R1-2: the pin holds for the whole Advisor session, not only the check's transaction.
    expect(opts.input).toMatch(/^set search_path = pg_catalog;$/m);
    expect(opts.input).not.toContain("set local search_path");
    // GitLab #2229: no RLS policy of the audited database runs in the pass; its real-server effect is in
    // supabase-local-read-only.pg.test.ts.
    expect(opts.input).toMatch(/^set local row_security = off;$/m);
    // 349-S1-1: storage.buckets is locked and its shape checked before splinter.sql reads it.
    expect(opts.input).toContain("lock table storage.buckets in access share mode;");
    expect(opts.input).toContain("raise exception 'HARVEY-SPLINTER-BUCKETS-UNPROVEN: %'");
  });

  // GitLab #2208: the check and splinter.sql share one transaction, so a statement that lifts the
  // read-only default reaches no later statement. A BEGIN or COMMIT in the check would end -1's
  // transaction before splinter.sql. The real-server effect is in supabase-local-read-only.pg.test.ts.
  it("runs the session check and splinter.sql as one transaction (-1), with no transaction control in the check", () => {
    vi.mocked(execFileSync).mockClear().mockReturnValue("");
    runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    const [, argv, opts] = vi.mocked(execFileSync).mock.calls[0] as [string, string[], { input?: string }];
    expect(argv.indexOf("-1")).toBeGreaterThan(0);
    expect(argv.indexOf("-1")).toBeLessThan(argv.indexOf("-f"));
    // A top-level statement ends in `;`; the DO body's own plpgsql `begin` and `end` lines do not.
    expect(opts.input).not.toMatch(/^\s*(begin|commit|rollback|end|start\s+transaction|abort)(\s+(transaction|work))?\s*;/im);
  });

  // GitLab #2207: libpq reads connection defaults from PG* variables the scan's driver ignores, and some
  // redirect the session (PGHOSTADDR, PGSERVICE). The libpq variables below, plus one no libpq release reads,
  // are set; the child gets none of them but the PGPASSWORD runSplinter hands it and a PGPASSFILE that names
  // no file (340-S1-1), so ~/.pgpass supplies no password either.
  const LIBPQ_ENV = [
    "PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE", "PGREQUIREAUTH", "PGCHANNELBINDING",
    "PGSERVICE", "PGSERVICEFILE", "PGOPTIONS", "PGAPPNAME", "PGSSLMODE", "PGREQUIRESSL", "PGSSLNEGOTIATION", "PGSSLCOMPRESSION",
    "PGSSLCERT", "PGSSLKEY", "PGSSLCERTMODE", "PGSSLROOTCERT", "PGSSLCRL", "PGSSLCRLDIR", "PGSSLSNI", "PGREQUIREPEER",
    "PGSSLMINPROTOCOLVERSION", "PGSSLMAXPROTOCOLVERSION", "PGMINPROTOCOLVERSION", "PGMAXPROTOCOLVERSION", "PGGSSENCMODE",
    "PGKRBSRVNAME", "PGGSSLIB", "PGGSSDELEGATION", "PGCONNECT_TIMEOUT", "PGCLIENTENCODING", "PGTARGETSESSIONATTRS",
    "PGLOADBALANCEHOSTS", "PGDATESTYLE", "PGTZ", "PGGEQO", "PGSYSCONFDIR", "PGLOCALEDIR", "PGHARVEY_NOT_YET_DOCUMENTED",
  ];
  it.each([
    ["with a password in the string", "postgresql://scanner:dummy-pg-2207@db/postgres", "dummy-pg-2207"],
    ["without one", "postgresql://scanner@db/postgres", undefined],
  ])("hands the child no PG* variable but the PGPASSWORD it is given and a password file that does not exist, %s", (_label, input, password) => {
    for (const name of LIBPQ_ENV) vi.stubEnv(name, `inherited-${name}`);
    vi.stubEnv("PSQLRC", "/operator/home/.psqlrc");
    vi.stubEnv("HARVEY_UNRELATED_2207", "kept");
    vi.mocked(execFileSync).mockClear().mockReturnValue("");
    runSplinter(input, SESSION);
    const [, , opts] = vi.mocked(execFileSync).mock.calls[0] as [string, string[], { env: NodeJS.ProcessEnv }];
    expect(Object.keys(opts.env).filter((name) => name.startsWith("PG")).sort()).toEqual(password === undefined ? ["PGPASSFILE"] : ["PGPASSFILE", "PGPASSWORD"]);
    expect(opts.env.PGPASSWORD).toBe(password);
    expect(opts.env.PGPASSFILE).toBe("/dev/null/harvey-no-pgpass");
    expect(opts.env).not.toHaveProperty("PSQLRC");
    expect(opts.env.HARVEY_UNRELATED_2207).toBe("kept");
    for (const name of LIBPQ_ENV) expect(process.env[name]).toBe(`inherited-${name}`);
  });
});

// GitLab #2207: the Splinter child signs in with a keyword string rebuilt from what the scan's own driver
// resolved, not with the caller's string, which libpq can read differently.
// GitLab #2359: what the rule matches, in both directions. A legitimate host is never refused; every non-canonical numeric spelling is.
describe("refusedHosts (GitLab #2359)", () => {
  const refused = ["0127.0.0.1", "0177.0.0.1", "010.0.0.1", "127.000.000.001", "00.0.0.0", "127.1", "127.0.1", "1.2.3", "0x7f.0.0.1", "0X7F.0.0.1", "0x7f000001", "017700000001", "2130706433", "4294967295", "0", "256.0.0.1", "1.2.3.4.5", "127.0.0.1.", "08.0.0.1", "0x"];
  const accepted = ["127.0.0.1", "0.0.0.0", "255.255.255.255", "10.0.0.1", "192.168.1.100", "localhost", "", "db1", "10gen.example", "1password.internal", "0x.example.com", "db1.", "localhost.", "a.1", "1.a", "1.2.3.4.example", "::1", "fe80::1", "/var/run/postgresql", "abc.def", "127.0.0.1.nip.io", "x7f.0.0.1", "db.internal.", "/var/run/postgresql", "/tmp", "/tmp/my dir", "/Users/J\u00f6rg/sockets", "[::1]", "%30177.0.0.1", "xn--mnchen-3ya.example", "a_b.example", "db-1"];
  it.each(refused)("refuses %s", (host) => { expect(refusedHosts([host])).toEqual([expect.stringMatching(/^host 1 of 1: /)]); });
  it.each(accepted)("accepts %s", (host) => { expect(refusedHosts([host])).toEqual([]); });

  // 371-S1-1: what the resolver receives, not what was typed. Node maps a host through IDNA before the lookup, so each of
  // these resolves to 177.0.0.1 or the like while the certificate check reads the literal string; none is a socket path.
  const unicode: [string, string][] = [
    ["full-width digits and dots", "０１７７．０．０．１"],
    ["ideographic full stops", "0177。0。0。1"],
    ["half-width ideographic full stop", "0177｡0｡0｡1"],
    ["one ideographic full stop", "0177。0.0.1"],
    ["trailing zero-width space", "0177.0.0.1​"],
    ["trailing soft hyphen", "0177.0.0.1­"],
    ["embedded soft hyphen", "01­77.0.0.1"],
    ["Arabic-Indic digits", "٠١٧٧.0.0.1"],
    ["Devanagari digits", "०१७७.0.0.1"],
    ["circled digits", "①②⑦.0.0.1"],
    ["one-dot leader U+2024", "127․0.0.1"],
    ["small full stop U+FE52", "127﹒0.0.1"],
    ["no-break space", "0177.0.0.1 "],
    ["space", "0177.0.0.1 "],
    ["leading space", " 0177.0.0.1"],
    ["tab", "0177.0.0.1\t"],
    ["newline", "0177.0.0.1\n"],
    ["NUL", "0177.0.0.1\0"],
    ["byte-order mark", "﻿0177.0.0.1"],
    ["combining acute accent", "127.0.0.1́"],
    ["a name with a zero-width space", "db1​"],
    ["a name with a no-break space", "localhost "],
    ["an internationalised name", "münchen.example"],
  ];
  it.each(unicode)("refuses %s", (_label, host) => { expect(refusedHosts([host])).toEqual([expect.stringMatching(/^host 1 of 1: /)]); });
  it("names a refused host by position and reason, never by its text (371-S2-1)", () => {
    const hosts = ["Zq7vXk9@\u00fcber", "localhost", "0177", "\u00e9"];
    const out = refusedHosts(hosts);
    expect(out).toEqual(["host 1 of 4: a space, control or non-ASCII character", "host 3 of 4: a numeric IPv4 address not written as four plain decimal numbers", "host 4 of 4: a space, control or non-ASCII character"]);
    for (const host of hosts.filter((h) => h.length >= 3 && h !== "localhost")) expect(out.join(" ")).not.toContain(host);
  });
  // 371-S2-1, 371-R3-1: the overlap condition is two or more `@` in the authority AND a host LIST in what the driver reads after
  // the first `@` (a `,` once URI-decoded), the shape in which the driver's host list and its password share text. A single
  // host with a raw `@` is read as on main (the host after the last `@`, the whole password). GitLab #2366: an `@` after a
  // `/`, `?` or `#` is refused too ("delimiter"), the query parameter's included: the driver reads that string exactly as
  // it reads a password holding the `/` (`u:Zq7@evil.example/x@real/db` dials evil.example with the password `Zq7`).
  it.each([
    ["u:Zq7vXk9@pwTail@localhost,db2/db", "list"],
    ["u:Zq7vX,k9@pwTail@localhost,db2/db", "list"],
    ["u:Zq7vXk9@pwTail@localhost%2Cdb2/db", "list"],
    ["u:a@b%2C@localhost/db", "list"],
    ["u:Zq7vXk9@pwTail@localhost:54322/db", false],
    ["u:Zq7vXk9@pwTail@localhost/db", false],
    ["user@server:Zq7vXk9@localhost/db", false],
    ["u:a@b@c@localhost/db", false],
    ["u:Zq7vXk9%40pwTail@localhost,db2/db", false],
    ["u:Zq7vXk9@localhost,db2/db", false],
    ["u:Zq7vXk9@localhost/db?application_name=a@b@c,d", "delimiter"],
    ["u:Zq7vXk9@localhost/db?application_name=a%40b%40c,d", false],
    ["u:Zq7vXk9@pwTail@localhost/db?host=a,b", false],
    ["u:Zq7vXk9@pwTail@local%host/db", false],
  ] as const)("readOnlyLocalConnection %s: refused=%s, naming nothing from the string", (rest, refused) => {
    const url = `postgresql://${rest}`;
    if (!refused) return void expect(() => readOnlyLocalConnection(url)).not.toThrow();
    let message = "";
    try { readOnlyLocalConnection(url); } catch (e) { message = (e as Error).message; }
    expect(message).toContain(refused === "list" ? "lists several hosts and holds more than one unencoded `@`" : "holds an unencoded `@` after a `/`, `?` or `#`");
    expect(message).toContain("%40");
    expect(message).not.toContain("Zq7");
    expect(message).not.toContain("localhost");
  });
  it("reads every element of a host list and names only the ones it refuses", () => {
    expect(refusedHosts(["localhost", "127.1", "10.0.0.1", "0177.0.0.1"])).toEqual(["host 2 of 4: a numeric IPv4 address not written as four plain decimal numbers", "host 4 of 4: a numeric IPv4 address not written as four plain decimal numbers"]);
  });
  it("is refused by the Advisor child's own connection builder, so the two sessions cannot disagree", () => {
    const base = { port: [54322], database: "postgres", user: "scanner", ssl: false };
    expect(() => splinterConnection({ ...base, host: ["db.example", "0127.0.0.1"] })).toThrow(/host 2 of 2: a numeric IPv4 address not written as four plain decimal numbers in the host list \(the connection string or PGHOST\)/);
    expect(splinterConnection({ ...base, host: ["db1", "10.0.0.1"] })).toContain("host='db1,10.0.0.1'");
  });
});

describe("splinterConnection", () => {
  // The operator's own TLS variables would otherwise change what these cases expect (GitLab #2230).
  beforeEach(() => { vi.stubEnv("PGSSLMODE", ""); vi.stubEnv("PGSSLROOTCERT", ""); });
  afterEach(() => { vi.unstubAllEnvs(); });
  const base ={ host: ["127.0.0.1"], port: [54322], database: "postgres", user: "scanner", ssl: false, connection: { application_name: "postgres.js", options: "-c default_transaction_read_only=on" } };

  it("quotes every value, so a quote, backslash or space in one starts no other keyword, and libpq's parse gives the password back", () => {
    const conninfo = splinterConnection({ ...base, host: ["db_host"], database: "a'b", user: "u\\v", pass: "p w'x host=evil" });
    expect(conninfo).toBe("host='db_host' port='54322' dbname='a\\'b' user='u\\\\v' sslmode='prefer' options='-c default_transaction_read_only=on' password='p w\\'x host=evil'");
    expect(splitPgPassword(conninfo)).toEqual({
      conninfo: "host='db_host' port='54322' dbname='a\\'b' user='u\\\\v' sslmode='prefer' options='-c default_transaction_read_only=on'",
      password: "p w'x host=evil",
      extractedPasswords: ["p w'x host=evil"],
    });
  });

  it("leaves the password out when the driver signed in without one", () => {
    expect(splinterConnection({ ...base, pass: "" })).not.toContain("password=");
  });

  it.each([
    [false, "prefer"],
    ["prefer", "prefer"],
    ["require", "require"],
    ["allow", "require"],
    ["verify-full", "verify-full"],
    ["verify-ca", "verify-full"],
    [true, "verify-full"],
  ] as const)("asks for at least the TLS the driver used: ssl %s is sslmode %s", (ssl, sslmode) => {
    const conninfo = splinterConnection({ ...base, ssl });
    expect(conninfo).toContain(` sslmode='${sslmode}' `);
    // GitLab #2231: where the driver verified against Node's public CA list, the child verifies against the
    // system's, not ~/.postgresql/root.crt, which a server with a publicly issued certificate needs no copy of.
    expect(conninfo.includes(" sslrootcert='system' ")).toBe(sslmode === "verify-full");
  });

  // GitLab #2230: an operator's PGSSLMODE reached neither client after GitLab #2207 dropped PG* from the child. The child
  // takes the stricter of it and the driver's TLS, never a weaker one; PGSSLROOTCERT names the CA where PGSSLMODE alone
  // asks for certificate checks.
  it.each([
    [false, "require", "require", undefined],
    [false, "verify-ca", "verify-ca", undefined],
    [false, "verify-full", "verify-full", undefined],
    [false, "verify-full", "verify-full", "/operator/ca.pem"],
    ["require", "verify-ca", "verify-ca", "/operator/ca.pem"],
    ["require", "prefer", "require", undefined],
    ["require", "disable", "require", undefined],
    [false, "allow", "prefer", undefined],
    [true, "require", "verify-full", "system"],
    [true, "verify-ca", "verify-full", "system"],
    [false, "", "prefer", undefined],
  ] as const)("with driver ssl %s and PGSSLMODE=%s the child asks for sslmode %s, sslrootcert %s", (ssl, pgsslmode, sslmode, rootcert) => {
    const env = { PGSSLMODE: pgsslmode, PGSSLROOTCERT: rootcert === "/operator/ca.pem" ? rootcert : "" };
    const conninfo = splinterConnection({ ...base, ssl }, env);
    expect(conninfo).toContain(` sslmode='${sslmode}' `);
    if (rootcert === undefined) expect(conninfo).not.toContain("sslrootcert");
    else expect(conninfo).toContain(` sslrootcert='${rootcert}' `);
  });

  // GitLab #2261: the scan's own session is opened at least as strict as PGSSLMODE. What it is given is what the child
  // then asks for, so the two clients do not disagree: the option the floor returns, put back as the driver's ssl, makes
  // the child ask for the same sslmode.
  it.each([
    [false, "require", "require"],
    [false, "verify-ca", "verify-full"],
    [false, "verify-full", "verify-full"],
    [false, "prefer", "prefer"],
    [false, "allow", undefined],
    [false, "disable", undefined],
    [false, "", undefined],
    ["prefer", "require", "require"],
    ["prefer", "prefer", undefined],
    ["require", "require", undefined],
    ["require", "verify-ca", "verify-full"],
    ["require", "prefer", undefined],
    ["verify-full", "require", undefined],
    [true, "verify-full", undefined],
  ] as const)("with driver ssl %s and PGSSLMODE=%s the scan's own session is opened with ssl %s", (ssl, pgsslmode, floor) => {
    expect(sessionTls(ssl, { PGSSLMODE: pgsslmode, HOME: "/nonexistent-2261-home" })?.mode).toBe(floor);
    const opened = floor ?? ssl;
    const child = / sslmode='([a-z-]+)' /.exec(splinterConnection({ ...base, ssl: opened }, { PGSSLMODE: pgsslmode }))![1];
    const rank = ["disable", "allow", "prefer", "require", "verify-ca", "verify-full"];
    expect(rank.indexOf(child!)).toBeGreaterThanOrEqual(rank.indexOf(pgsslmode === "" ? "disable" : pgsslmode));
  });

  // 365-S1-1, 365-R2-2, 365-S2-1: what the session checks the server certificate against follows libpq, as one rule. The
  // wire-level matrix against TLS listeners is in src/cli/scan-session-tls.test.ts; these are the decisions it rests on.
  describe("the trust the scan's own session checks the server certificate against", () => {
    let home: string;
    let ca: string;
    beforeEach(() => {
      home = mkdtempSync(join(tmpdir(), "harvey-2261-home-"));
      ca = join(home, "ca.pem");
      writeFileSync(ca, "not read by this test");
    });
    afterEach(() => rmSync(home, { recursive: true, force: true }));
    const withRootCrt = (): void => { mkdirSync(join(home, ".postgresql")); writeFileSync(join(home, ".postgresql", "root.crt"), "not read by this test"); };
    const file = (source: "PGSSLROOTCERT" | "~/.postgresql/root.crt", path: string) => ({ source, path });

    it("require, from PGSSLMODE or the connection string, checks the chain against a root certificate file when libpq would", () => {
      expect(sessionTls(false, { PGSSLMODE: "require", HOME: home })).toEqual({ mode: "require", trust: "none" });
      withRootCrt();
      const rootCrt = file("~/.postgresql/root.crt", join(home, ".postgresql", "root.crt"));
      expect(sessionTls(false, { PGSSLMODE: "require", HOME: home })).toEqual({ mode: "verify-ca", trust: "file", file: rootCrt });
      expect(sessionTls("require", { HOME: home })).toEqual({ mode: "verify-ca", trust: "file", file: rootCrt });
      expect(sessionTls(false, { PGSSLMODE: "require", HOME: home, PGSSLROOTCERT: ca })).toEqual({ mode: "verify-ca", trust: "file", file: file("PGSSLROOTCERT", ca) });
    });

    it("a PGSSLROOTCERT file that does not exist is ignored under require and refused under verify-*, as libpq", () => {
      const missing = join(home, "missing.pem");
      expect(sessionTls(false, { PGSSLMODE: "require", HOME: home, PGSSLROOTCERT: missing })).toEqual({ mode: "require", trust: "none" });
      expect(sessionTls(false, { PGSSLMODE: "verify-full", HOME: home, PGSSLROOTCERT: missing })).toEqual({ mode: "verify-full", trust: "file", file: file("PGSSLROOTCERT", missing) });
    });

    it("verify-ca and verify-full use the file when there is one, and the public list when there is none", () => {
      expect(sessionTls(false, { PGSSLMODE: "verify-ca", HOME: home, PGSSLROOTCERT: ca })).toEqual({ mode: "verify-ca", trust: "file", file: file("PGSSLROOTCERT", ca) });
      expect(sessionTls(false, { PGSSLMODE: "verify-full", HOME: home, PGSSLROOTCERT: ca })).toEqual({ mode: "verify-full", trust: "file", file: file("PGSSLROOTCERT", ca) });
      expect(sessionTls(false, { PGSSLMODE: "verify-ca", HOME: home })).toEqual({ mode: "verify-full", trust: "public" });
    });

    it("prefer and a mode weaker than the file's need ask for no check", () => {
      expect(sessionTls(false, { PGSSLMODE: "prefer", HOME: home, PGSSLROOTCERT: ca })).toEqual({ mode: "prefer", trust: "none" });
      expect(sessionTls(false, { PGSSLMODE: "", HOME: home, PGSSLROOTCERT: ca })).toBeUndefined();
      expect(sessionTls(false, { PGSSLMODE: "allow", HOME: home, PGSSLROOTCERT: ca })).toBeUndefined();
    });

    // libpq reads PGSSLROOTCERT=system as verify-full against the system store and refuses any weaker sslmode with it.
    it.each(["", "disable", "allow", "prefer", "require", "verify-ca", "verify-full"])("PGSSLROOTCERT=system with PGSSLMODE='%s' is verify-full against the public list, and the child is given that pair", (pgsslmode) => {
      const env = { PGSSLMODE: pgsslmode, HOME: home, PGSSLROOTCERT: "system" };
      expect(sessionTls(false, env)).toEqual({ mode: "verify-full", trust: "system" });
      expect(sessionTls("require", env)).toEqual({ mode: "verify-full", trust: "system" });
      expect(sessionTls("verify-full", env)).toBeUndefined();
      const conninfo = splinterConnection({ ...base, ssl: false }, env);
      expect(conninfo).toContain(" sslmode='verify-full' ");
      expect(conninfo).toContain(" sslrootcert='system' ");
    });

    it("the child is given the operator's PGSSLROOTCERT under require as well as verify-*", () => {
      expect(splinterConnection({ ...base, ssl: false }, { PGSSLMODE: "require", PGSSLROOTCERT: "/operator/ca.pem" })).toContain(" sslrootcert='/operator/ca.pem' ");
    });

    it("refuses a PGSSLMODE libpq would not accept before the scan's own session is opened", () => {
      expect(() => sessionTls(false, { PGSSLMODE: "dummy-2261-strict" })).toThrow("the PGSSLMODE environment variable is not one of disable, allow, prefer, require, verify-ca or verify-full");
    });
  });

  it("reads PGSSLMODE from the process environment by default, and refuses a value libpq would not accept without echoing it", () => {
    vi.stubEnv("PGSSLMODE", "verify-full");
    vi.stubEnv("PGSSLROOTCERT", "");
    expect(splinterConnection({ ...base, ssl: false })).toContain(" sslmode='verify-full' ");
    vi.stubEnv("PGSSLMODE", "dummy-2230-strict");
    expect(() => splinterConnection({ ...base, ssl: false })).toThrow("the PGSSLMODE environment variable is not one of disable, allow, prefer, require, verify-ca or verify-full");
    expect(() => splinterConnection({ ...base, ssl: false })).not.toThrow("dummy-2230-strict");
    vi.unstubAllEnvs();
  });

  it("appends every other startup setting the driver sends to options, after the read-only option, and leaves application_name to psql", () => {
    const conninfo = splinterConnection({ ...base, connection: { application_name: "harvey", options: "-c default_transaction_read_only=on", statement_timeout: "5000", search_path: "a b\\c" } });
    expect(conninfo).toContain("options='-c default_transaction_read_only=on -c statement_timeout=5000 -c search_path=a\\\\ b\\\\\\\\c'");
    expect(conninfo).not.toContain("application_name");
  });

  it("carries every host and port the driver would try, and its target_session_attrs", () => {
    expect(splinterConnection({ ...base, host: ["db1", "db2"], port: [5432, 5433], target_session_attrs: "read-only" })).toBe(
      "host='db1,db2' port='5432,5433' dbname='postgres' user='scanner' sslmode='prefer' options='-c default_transaction_read_only=on' target_session_attrs='read-only'",
    );
  });

  // 340-R1-1, 340-S1-1: the child signs in as what the real driver sends, built from the real driver's options
  // for the string and environment the scan would see. The startup packets themselves are compared on the wire
  // in supabase-local-read-only.pg.test.ts.
  describe("from the real driver's options", () => {
    const fromDriver = (url: string, env: Record<string, string> = {}): string => {
      for (const name of Object.keys(process.env)) if (name.startsWith("PG")) vi.stubEnv(name, undefined);
      for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
      return splinterConnection(postgres(readOnlyLocalConnection(url), { max: 1 }).options as unknown as Parameters<typeof splinterConnection>[0]);
    };
    afterEach(() => { vi.unstubAllEnvs(); });

    it.each([
      ["a role in the query overrides the userinfo role, as the driver's startup packet does", "postgresql://postgres:postgres@127.0.0.1:54322/postgres?user=supabase_read_only_user", {}, "host='127.0.0.1' port='54322' dbname='postgres' user='supabase_read_only_user'"],
      ["a database in the query overrides the path", "postgresql://postgres:postgres@127.0.0.1:54322/postgres?database=other", {}, "host='127.0.0.1' port='54322' dbname='other' user='postgres'"],
      ["an empty host is localhost over TCP, where the driver connects, not libpq's socket directory", "postgresql:///postgres", { PGHOST: "::1", PGPORT: "54322", PGUSER: "scanner" }, "host='localhost' port='54322' dbname='postgres' user='scanner'"],
      ["an empty element of a host list is localhost too", "postgres://,127.0.0.1:54322/postgres", { PGPORT: "54999", PGUSER: "scanner" }, "host='localhost,127.0.0.1' port='54999,54322' dbname='postgres' user='scanner'"],
      ["a socket directory the driver connects to is the child's host, with the driver's port", "postgresql:///postgres", { PGHOST: "/tmp/harvey-sock", PGPORT: "54998", PGUSER: "scanner" }, "host='/tmp/harvey-sock' port='54998' dbname='postgres' user='scanner'"],
      ["the environment's role, database and port reach the child explicitly", "postgresql://127.0.0.1/", { PGUSER: "env_role", PGDATABASE: "env_db", PGPORT: "54321" }, "host='127.0.0.1' port='54321' dbname='env_db' user='env_role'"],
    ])("%s", (_label, url, env, expected) => {
      const conninfo = fromDriver(url, env);
      expect(conninfo.startsWith(`${expected} `)).toBe(true);
      expect(conninfo).not.toMatch(/-c (user|database)=/);
    });

    it("forwards a server setting the driver sends as its own startup parameter, after the read-only option", () => {
      expect(fromDriver("postgresql://scanner@127.0.0.1:54322/postgres?search_path=public")).toContain("options='-c default_transaction_read_only=on -c search_path=public'");
    });

    it.each([
      ["replication=database", "`replication`"],
      ["sslrootcert=system", "`sslrootcert`"],
      ["password=dummy-pg-refused-2207", "`password`"],
      ["hostaddr=10.0.0.9", "`hostaddr`"],
      ["service=harvey", "`service`"],
      ["passfile=%2Ftmp%2Fpgpass", "`passfile`"],
      // GitLab #2231: the secret-valued libpq keywords splitPgPassword refuses, and the deprecated requiressl, were
      // read as "not a keyword" and forwarded as `-c` settings, value and all, into psql's argv.
      ["sslpassword=dummy-pg-2231-sslpassword", "`sslpassword`"],
      ["oauth_client_secret=dummy-pg-2231-oauth", "`oauth_client_secret`"],
      ["scram_client_key=dummy-pg-2231-client-key", "`scram_client_key`"],
      ["scram_server_key=dummy-pg-2231-server-key", "`scram_server_key`"],
      ["requiressl=1", "`requiressl`"],
      ["ssl_min_protocol_version=TLSv1.3", "`ssl_min_protocol_version`"],
      ["_pq_.x=1", "protocol option"],
      ["bad%20name=1", "not a PostgreSQL setting name"],
    ])("refuses, naming the key and never its value, a startup parameter the child would not send the same way: %s", (query, named) => {
      const value = query.split("=")[1]!;
      let message = "";
      try {
        fromDriver(`postgresql://scanner@127.0.0.1:54322/postgres?${query}`);
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).toContain("Refusing to run the local Supabase scan");
      expect(message).toContain(named);
      expect(message).not.toContain(decodeURIComponent(value));
    });

    // GitLab #2231, operator ruling 2026-11-26: the two libpq keywords that are also server session settings pass
    // through as settings, as they did before !340.
    it.each([["client_encoding=LATIN1", "-c client_encoding=LATIN1"], ["tcp_user_timeout=10000", "-c tcp_user_timeout=10000"]])("forwards %s as a server setting", (query, setting) => {
      expect(fromDriver(`postgresql://scanner@127.0.0.1:54322/postgres?${query}`)).toContain(`options='-c default_transaction_read_only=on ${setting}'`);
    });

    // GitLab #2231: the driver names the socket file with the port text as given, libpq with the number.
    it.each([["05432"], ["000005432"], ["70000"]])("refuses a socket port the child would read as another socket file: PGPORT=%s", (port) => {
      expect(() => fromDriver("postgresql:///postgres", { PGHOST: "/tmp/harvey-sock", PGPORT: port, PGUSER: "scanner" })).toThrow("is not written as a plain number from 1 to 65535");
      expect(fromDriver("postgresql:///postgres", { PGHOST: "/tmp/harvey-sock", PGPORT: String(Number(port) % 65536), PGUSER: "scanner" })).toContain(`port='${Number(port) % 65536}'`);
    });

    it("refuses a host libpq would read as a socket when the driver connects over TCP", () => {
      expect(() => splinterConnection({ ...base, host: ["@abstract"], port: [5432] })).toThrow("names a Unix socket the scan's database driver does not connect to");
    });
  });
});

// #1755 — the #1664/#1752 classification (execSemgrep/runOsvScanner) applied to psql: a run that
// did not complete must never be parsed as the advisor set, however plausible its caught stdout
// looks. Each thrown shape mirrors what execFileSync actually raises for that failure mode.
function execError(over: { status?: number | null; signal?: string | null; stdout?: string; stderr?: string; code?: string }): Error {
  const err = new Error("Command failed: psql") as Error & { status: number | null; signal: string | null; stdout: string | undefined; stderr: string | undefined; code?: string };
  err.status = over.status ?? null;
  err.signal = over.signal ?? null;
  err.stdout = over.stdout;
  err.stderr = over.stderr;
  if (over.code) err.code = over.code;
  return err;
}

describe("runSplinter refuses an incomplete run (#1755)", () => {
  it("exit 3 (ON_ERROR_STOP script error) is a failure naming the exit code, even with plausible-looking partial stdout", () => {
    vi.mocked(execFileSync).mockImplementationOnce(() => {
      throw execError({ status: 3, stdout: "SET\nDO\n" });
    });
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failure).toBeDefined();
    expect(response.failure).toContain("exited with code 3");
    expect(response.lints).toEqual([]);
  });

  it("a signal-killed run (lost connection) is a failure naming the signal", () => {
    vi.mocked(execFileSync).mockImplementationOnce(() => {
      throw execError({ signal: "SIGTERM" });
    });
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failure).toContain("killed by signal SIGTERM");
    expect(response.failureCause).toBeUndefined();
    expect(response.lints).toEqual([]);
  });

  it("a missing psql binary is a failure, not an uncaught ENOENT", () => {
    vi.mocked(execFileSync).mockImplementationOnce(() => {
      throw execError({ code: "ENOENT" });
    });
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failure).toBe("psql not found on PATH");
    expect(response.failureCause).toBe("operator-environment");
  });

  it("a psql that is present but not executable (EACCES) is the same operator-environment failure", () => {
    vi.mocked(execFileSync).mockImplementationOnce(() => {
      throw execError({ code: "EACCES" });
    });
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failure).toBe("psql found on PATH but not executable");
    expect(response.failureCause).toBe("operator-environment");
  });

  // GitLab #1997: the session check's refusal is its own cause, carrying what the child's session read.
  it("a session check refusal (exit 3 naming the check) is a session-unconfirmed failure with the check's reason", () => {
    vi.mocked(execFileSync).mockImplementationOnce(() => {
      throw execError({
        status: 3,
        stdout: "BEGIN\nSET\n",
        stderr: "psql:<stdin>:6: ERROR:  HARVEY-SPLINTER-SESSION-UNCONFIRMED: the session is not read-only (default_transaction_read_only is off, transaction_read_only is off)\nCONTEXT:  PL/pgSQL function inline_code_block line 22 at RAISE\n",
      });
    });
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failureCause).toBe("session-unconfirmed");
    expect(response.failure).toBe("the Advisor pass refused to run because its own database session did not match the read-only session the scan verified: the session is not read-only (default_transaction_read_only is off, transaction_read_only is off)");
    expect(response.lints).toEqual([]);
  });

  // GitLab #2229 (349-S1-1): the check's refusal of a storage.buckets that could run the target's code is its own cause.
  it("a storage.buckets refusal (exit 3 naming the buckets check) is a storage-buckets-unproven failure with its reason", () => {
    vi.mocked(execFileSync).mockImplementationOnce(() => {
      throw execError({ status: 3, stderr: "psql:<stdin>:52: ERROR:  HARVEY-SPLINTER-BUCKETS-UNPROVEN: storage.buckets is not a table (relkind v)\nCONTEXT:  PL/pgSQL function inline_code_block line 30 at RAISE\n" });
    });
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failureCause).toBe("storage-buckets-unproven");
    expect(response.failure).toBe("the Advisor pass refused to run because storage.buckets, which its lint query reads, is not shown to run no code from the audited database: storage.buckets is not a table (relkind v)");
    expect(response.lints).toEqual([]);
  });

  // GitLab #2229: the pass runs with row_security off; PostgreSQL's refusal of a read through RLS is its own cause.
  it("a refusal of a read through row-level security (exit 3) is a row-security failure naming the table", () => {
    vi.mocked(execFileSync).mockImplementationOnce(() => {
      throw execError({
        status: 3,
        stderr: "psql:/x/splinter.sql:42: ERROR:  query would be affected by row-level security policy for table \"buckets\"\nCONTEXT:  PL/pgSQL function inline_code_block line 6 at SQL statement\n",
      });
    });
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failureCause).toBe("row-security");
    expect(response.failure).toContain('the Advisor pass stopped at table "buckets", which the scanning role reads through row-level security');
    expect(response.lints).toEqual([]);
  });

  it("an exit 3 from splinter.sql itself keeps the generic cause", () => {
    vi.mocked(execFileSync).mockImplementationOnce(() => {
      throw execError({ status: 3, stderr: "psql:/x/splinter.sql:12: ERROR:  relation \"pg_foo\" does not exist\n" });
    });
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failureCause).toBeUndefined();
    expect(response.failure).toContain("exited with code 3");
  });

  it("a completed run (exit 0) still parses and reports no failure", () => {
    psqlConfirming(FIXTURE_RAW);
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failure).toBeUndefined();
    expect(response.lints.length).toBeGreaterThan(0);
  });

  // 326-R1-1: exit 0 is not proof the session check ran. A psql that skipped stdin runs splinter.sql
  // alone and exits 0 with plausible lint rows and no confirmation.
  it("a completed run (exit 0) with lint rows but no confirmation line from the session check is refused as session-unproven, with no lints", () => {
    vi.mocked(execFileSync).mockReturnValueOnce(FIXTURE_RAW);
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failureCause).toBe("session-unproven");
    expect(response.failure).toContain("without the session check's confirmation for this run");
    expect(response.lints).toEqual([]);
  });

  it.each([
    ["carries another run's nonce", { confirmation: (): string => "HARVEY-SPLINTER-SESSION-CONFIRMED 0123456789abcdef0123456789abcdef" }],
    ["carries no nonce", { confirmation: (): string => "HARVEY-SPLINTER-SESSION-CONFIRMED" }],
    ["follows the first lint row", { after: true }],
  ] as const)("a confirmation line that %s is refused", (_label, opts) => {
    psqlConfirming(`${["rls_disabled_in_public", "RLS Disabled in Public", "ERROR", "EXTERNAL", "{SECURITY}", "d", "x", "r", "{}", "k"].join("\u001f")}\n`, opts);
    const response = runSplinter("postgresql://postgres@localhost:54322/postgres", SESSION);
    expect(response.failureCause).toBe("session-unproven");
    expect(response.lints).toEqual([]);
  });
});

// GitLab #1610 — the operator hears about a missing psql before the scan, not from the deliverable.
describe("psqlPreflightWarning", () => {
  it("is silent when psql exists in any PATH directory", () => {
    expect(psqlPreflightWarning("/nope:/opt/pg/bin", (p) => p === "/opt/pg/bin/psql")).toBeUndefined();
  });

  it("names the operator action and a falsifier when psql is on no PATH directory", () => {
    const warning = psqlPreflightWarning("/nope:/usr/bin", () => false);
    expect(warning).toContain("Install a PostgreSQL client (or fix its permissions) on this operator machine");
    expect(warning).toContain("command -v psql");
    expect(psqlPreflightWarning(undefined, () => false)).toBeDefined();
  });

  // The default probe checks executability on real files: a psql that exists but is not runnable is
  // the same operator-machine failure as a missing one, and a directory named psql is not a binary.
  it("treats a non-executable file and a directory named psql as absent, and an executable file as present", () => {
    const dir = mkdtempSync(join(tmpdir(), "psql-preflight-"));
    try {
      const bin = join(dir, "psql");
      writeFileSync(bin, "#!/bin/sh\n");
      chmodSync(bin, 0o644);
      expect(psqlPreflightWarning(dir)).toContain("fix its permissions");
      chmodSync(bin, 0o755);
      expect(psqlPreflightWarning(dir)).toBeUndefined();
      rmSync(bin);
      mkdirSync(bin);
      expect(psqlPreflightWarning(dir)).toBeDefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

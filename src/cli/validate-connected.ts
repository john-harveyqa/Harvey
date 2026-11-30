// Live scoring gate for the corpus's LIVE-tier rows (#1428).
//
// WHY THIS EXISTS. `expectedTier: "connected"` used to mean "scored by nobody". scoreEntry()
// returned `pass: true` unconditionally for it and `grep -rn 'expectedTier === "connected"'` found
// no consumer anywhere that scored such a row against a live run — so an independent verifier gutted
// all three Supabase live detectors (`return []` as the first statement of checkExposedSchemas,
// checkGraphqlIntrospection and checkRealtimeAuthorization) and `validate-calibration` still exited
// 0 with byte-identical output. The rows locked the answer key; nothing locked the detectors.
//
// This is the consumer that did not exist. It scores every live-tier corpus row against a REAL run
// of a REAL stack, and it fails on a miss like any other scored gate.
//
//   pnpm validate:connected                     # local `supabase start` stack on the default ports
//   SUPABASE_LOCAL_DB_URL=<url> pnpm validate:connected --rest-url <url>
//   pnpm validate:connected --db <url without a password> --rest-url <url>
//
// GitLab #2272 (operator ruling 2026-11-29: refuse): a connection string with a password goes in SUPABASE_LOCAL_DB_URL
// (the variable `scan --supabase local` reads), never in --db: every local user can read a process's arguments through
// `ps`, and shell history and CI job logs keep them. --db carrying a password is refused before anything runs, with
// exit 64, never 2 (2 is UNVERIFIABLE, which the CI stack-down control demands exactly). --db without a password, when
// given, wins over the variable.
//
// THREE VENUES, because the rows need different surfaces (see LiveTier, calibration/types.ts):
//   local     — a Postgres connection to the stack. runSupabaseScan({ local: true }) IS the product
//               scan path, so what this venue scores is the shipped code, not a re-implementation.
//   connected — PostgREST's schema allow-list, which Postgres does not hold (that is exactly why
//               local mode discloses SB-SCOPE-00, #1330). Read here from the running REST surface:
//               ask for a schema no target defines and PostgREST answers PGRST106 with its whole
//               allow-list in the `hint` ("Only the following schemas are exposed: public,
//               graphql_public, internal_ops"). MEASURED 2026-07-28 against the calibration stack —
//               and it needs NO credential: the same reply comes back with no apikey header and with
//               a bogus one, which is itself worth knowing (#1494, which also wired this same probe
//               into the product's own local-mode scan — probeExposedSchemas now lives in
//               src/scan/supabase.ts and this file imports it rather than keeping a second copy).
//               The two live checks that consume it are then called directly, so gutting either one
//               turns this gate red.
//   hosted    — the Management API's GoTrue auth config. No fixture project exists for it, so its
//               four rows report NOT SCORED here rather than being quietly counted (#1098).
//
// FAIL LOUD, NEVER SILENTLY GREEN, and never permanently red either. A venue this run does not have
// is DISCLOSED and COUNTED — the same contract FALSIFIER-TIER's SKIPPED-LIVE carries (#1072), for the
// same reason: failing on a venue nobody has would make the gate red forever and train readers to
// ignore it. What must never happen is a run that reached NOTHING printing PASS, so scoring zero rows
// is exit 2, UNVERIFIABLE. A PASS line always states how many rows it is over.
//
// PROVEN TO FAIL, 2026-07-28, against the live calibration stack (all three, one at a time,
// `return [];` inserted as the first statement of the named check in src/scan/supabase-config.ts):
//   checkRealtimeAuthorization  -> exit 1, "FAIL P-REALTIME-NO-AUTHZ ... NOT caught by any rule"
//   checkExposedSchemas         -> exit 1, "FAIL P-API-SCHEMA-WIDE"
//   checkGraphqlIntrospection   -> exit 1, "FAIL P-GRAPHQL-INTROSPECTION"
// Clean tree: exit 0, 3/3 scored. A gate nobody has watched fail is indistinguishable from a dead one.

import "./sync-stdio.js";
import { arg, assertKnownFlags } from "./args.js";
import { buildCoverageMatrix, CORPUS, isLiveTier, LIVE_TIERS, type LiveTier, type MatrixRow } from "../scan/calibration.js";
import { isSessionTlsRefusal, passwordReadAsHost } from "../scan/session-tls.js";
import { hasPgGraphql, LOCAL_REST_URL, probeExposedSchemas, readLocalExtensions, runSupabaseScan } from "../scan/supabase.js";
import { checkExposedSchemas, checkGraphqlIntrospection, type ExtensionInfo } from "../scan/supabase-config.js";
import { connectionTarget, redactConnectionText } from "../scan/pg-connection-display.js";
import type { Finding } from "../findings.js";

const FLAGS = ["--db", "--rest-url"] as const;

// GitLab #2272: a password in --db, in the userinfo (any `:` followed by text before the last `@` after the scheme) or as
// a `password=` parameter or keyword. Read before assertKnownFlags, which would print a `--db=<string>` token whole as
// an unrecognised flag. A string is never printed: the reason is a fixed sentence.
function carriesPassword(connection: string): boolean {
  const rest = connection.slice(connection.indexOf("://") + 3);
  const at = rest.lastIndexOf("@");
  return (at !== -1 && /:[^@]/.test(rest.slice(0, at))) || /(?:^|[?&\s])password\s*=\s*[^&\s]/i.test(connection);
}
const dbArguments = process.argv.slice(2).flatMap((token, i, all) => (token === "--db" ? [all[i + 1] ?? ""] : token.startsWith("--db=") ? [token.slice("--db=".length)] : []));
if (dbArguments.some(carriesPassword)) {
  console.error(
    "validate-connected refuses a --db connection string that carries a password: every local user can read a running process's arguments (`ps`), and shell history and CI job logs keep them. " +
      "The gate did not run and made no connection. Put the connection string in the SUPABASE_LOCAL_DB_URL environment variable and run without --db " +
      "(SUPABASE_LOCAL_DB_URL='postgresql://<role>:<password>@<host>:<port>/<database>' pnpm validate:connected --rest-url <url>), and clear the command from your shell history (GitLab #2272).",
  );
  process.exit(64);
}
assertKnownFlags(FLAGS);

const DEFAULT_DB = "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
const dbUrl = arg("--db") ?? (process.env.SUPABASE_LOCAL_DB_URL || DEFAULT_DB);
const restUrl = (arg("--rest-url") ?? LOCAL_REST_URL).replace(/\/$/, "");
// GitLab #2262: the connection string can carry a password, so the gate names its target as role, host, port and database, and an
// error about it is printed through redactConnectionText.
const dbTarget = connectionTarget(dbUrl);
const errorText = (e: unknown): string => redactConnectionText(e instanceof Error ? e.message : String(e), dbUrl);

const findings: Finding[] = [];
const venues = new Set<LiveTier>();
const unavailable: { venue: LiveTier; why: string }[] = [];

console.log(`Live corpus gate (#1428) — db ${dbTarget}, rest ${restUrl}\n`);

// 262-R1-1 — the findings that differ between the two local runs, by id: present in one only, or
// present in both with different content.
function findingsDifference(a: Finding[], b: Finding[]): string[] {
  const byId = (list: Finding[]) => new Map(list.map((f) => [f.id, JSON.stringify(f)]));
  const [left, right] = [byId(a), byId(b)];
  const ids = [...new Set([...left.keys(), ...right.keys()])].sort();
  const differing = ids.filter((id) => left.get(id) !== right.get(id));
  return a.length !== left.size || b.length !== right.size ? [...differing, "(duplicate finding ids)"] : differing;
}

let extensions: ExtensionInfo[] = [];
let dbFindings: Finding[] | undefined;
let dbRole = "";
try {
  extensions = await readLocalExtensions(dbUrl);
  // GitLab #887: the product scan dials --db too. It used to dial the default local socket whatever
  // --db said, so against a stack published anywhere else (CI's dind service, a second local stack
  // on other ports) the extensions probe connected and the local venue then scored nothing.
  dbFindings = await runSupabaseScan({ local: true, connectionString: dbUrl, restUrl, onSignedIn: (role) => { dbRole = role; } });
} catch (e) {
  unavailable.push({
    venue: "local",
    // GitLab #2366: refused before any connection (readOnlyLocalConnection), so not a stack that is down.
    why: passwordReadAsHost(dbUrl)
      ? `${dbTarget}: ${errorText(e)}. The gate stopped before any connection and scored nothing against this stack (GitLab #2366)`
      : isSessionTlsRefusal(e) && (e as { stage?: string }).stage === "host-spelling"
      ? `${dbTarget} names a host in a form the scan will not dial (a numeric IPv4 address not in plain dotted-decimal form, or a space, control or non-ASCII character) — ${errorText(e)}. The gate stopped before any connection and scored nothing against this stack: write a numeric address in dotted-decimal form, such as 127.0.0.1, and any other host in ASCII (GitLab #2359)`
      : isSessionTlsRefusal(e)
      ? `${dbTarget} did not give the TLS the session must use (PGSSLMODE or the connection string) — ${errorText(e)}. The gate stopped before any password was sent and scored nothing against this stack: turn TLS on for it, or unset PGSSLMODE for a stack without TLS (GitLab #2261)`
      : `${dbTarget} unreachable — ${errorText(e)}. Bring the stack up: \`cd targets/calibration && supabase start\``,
  });
}
// 365-R1-4: a scan that stopped at its TLS session read nothing, so the venue is not connected and its corpus rows are
// not detector misses.
if (dbFindings?.some((f) => f.id === "SB-SESSION-TLS-00")) {
  unavailable.push({ venue: "local", why: `${dbTarget} stopped the scan's database session before it read a table (the TLS it must use, or a host written in a form the scan will not dial): its SB-SESSION-TLS-00 row names which, and is the cause, not a detector (GitLab #2261, #2359)` });
  dbFindings = undefined;
}

if (dbFindings) {
  // 262-R1-1 — `--db` names a role (postgres in CI), but with no connection string the product signs in
  // as supabase_read_only_user. So the product's default path runs too, against `--db`'s host and port,
  // with no fallback to `postgres`, and the gate scores THAT run and fails when it differs from `--db`'s.
  // The stack is reachable by now (the `--db` run completed), so a refused sign-in or any other failure
  // here is a gate failure, never an unavailable venue.
  // A string the driver reads but WHATWG does not (several hosts) would otherwise end the gate with an error whose
  // rendering carries the whole string (`input`).
  let target: URL;
  try {
    target = new URL(dbUrl);
  } catch {
    console.log(`\nGATE FAIL — --db (${dbTarget}) is not a single-host URL, so the product's default path cannot be run against its host and port`);
    process.exit(1);
  }
  const stack = { host: target.hostname, port: target.port || "5432" };
  let defaultRole = "";
  let defaultFindings: Finding[];
  try {
    defaultFindings = await runSupabaseScan({ local: true, localStack: stack, requireReadOnlyRole: true, restUrl, onSignedIn: (role) => { defaultRole = role; } });
  } catch (e) {
    console.log(`\nGATE FAIL — the local scan's default path did not run against ${stack.host}:${stack.port}: ${errorText(e)}`);
    process.exit(1);
  }
  const differing = findingsDifference(defaultFindings, dbFindings);
  console.log(
    `ROLE  local      — the product's default path signed in as ${defaultRole} at ${stack.host}:${stack.port}; --db signed in as ${dbRole}; ` +
      (differing.length === 0 ? `findings identical (${defaultFindings.length})` : `findings DIFFER on ${differing.length} id(s)`),
  );
  if (differing.length > 0) {
    console.log(`\nGATE FAIL — the default role ${defaultRole} and --db's role ${dbRole} read the stack differently; the shipped default scan and the --db scan disagree on: ${differing.join(", ")}`);
    process.exit(1);
  }
  findings.push(...defaultFindings);
  venues.add("local");
  // The Advisor pass shells out to psql and discloses SB-SPLINTER-FAIL-00 instead of findings when
  // it did not run; say so here, because its 12 corpus rows then read as detector misses (GitLab #887:
  // the first hosted run with no psql on PATH scored 20/24 with 12 failing, and nothing named why).
  const advisorPassFailure = findings.find((f) => f.id === "SB-SPLINTER-FAIL-00");
  console.log(
    `VENUE local      — connected; the product's own scanLocal produced ${findings.length} finding(s)` +
      (advisorPassFailure ? `; ADVISOR PASS DID NOT RUN (${advisorPassFailure.evidence.split(".")[0]}): every advisor-backed row below will miss` : ""),
  );
}

const probe = await probeExposedSchemas(restUrl);
if ("schemas" in probe) {
  const pgGraphql = hasPgGraphql(extensions);
  findings.push(...checkExposedSchemas(probe.schemas), ...checkGraphqlIntrospection(pgGraphql, probe.schemas));
  venues.add("connected");
  console.log(`VENUE connected  — PostgREST exposes [${probe.schemas.join(", ")}]; pg_graphql installed: ${pgGraphql}`);
} else {
  unavailable.push({ venue: "connected", why: probe.unavailable });
}
for (const u of unavailable) console.log(`VENUE ${u.venue.padEnd(10)} — UNAVAILABLE: ${u.why}`);

const liveCorpus = CORPUS.filter((e) => isLiveTier(e.expectedTier));
const matrix = buildCoverageMatrix(findings, liveCorpus, venues);
const byId = new Map(matrix.rows.map((r) => [r.id, r]));

console.log(`\nLIVE-TIER CORPUS — ${liveCorpus.length} row(s) across ${LIVE_TIERS.length} venue(s):`);
const mark = (r: MatrixRow): string => (r.notScored ? "SKIP" : r.pass ? "PASS" : "FAIL");
for (const e of liveCorpus) {
  const r = byId.get(e.id) as MatrixRow;
  console.log(`  ${mark(r)}  ${e.id.padEnd(24)} ${String(e.expectedTier).padEnd(10)} ${e.module ?? "M1"}  ${r.detail}`);
}

const scored = matrix.rows.filter((r) => !r.notScored);
const failures = scored.filter((r) => !r.pass);
const notScored = matrix.rows.filter((r) => r.notScored);
console.log(`\nScored ${scored.length}/${liveCorpus.length}; ${failures.length} failing; ${notScored.length} not scored.`);

// Contract, borrowed from FALSIFIER-TIER's SKIPPED-LIVE (#1072) because the situation is identical:
// a venue this run genuinely does not have is DISCLOSED and COUNTED, not failed — failing it would
// make the gate permanently red and train everyone to ignore it. What must never happen is a run
// that reached NOTHING printing PASS, so scoring zero rows is exit 2, UNVERIFIABLE.
if (scored.length === 0) {
  console.log(
    `\nUNVERIFIABLE (exit 2) — this run scored no live row at all, so it is not a result:` +
      `\n${unavailable.map((u) => `  ${u.venue}: ${u.why}`).join("\n")}` +
      `\nA gate that cannot reach its subject must not print PASS; that is the state #1428 exists to end.`,
  );
  process.exit(2);
}
if (failures.length > 0) {
  console.log(`\nGATE FAIL — live-tier corpus miss: ${failures.map((r) => `${r.id} (${r.detail})`).join("; ")}`);
  process.exit(1);
}
console.log(
  `\nGATE PASS — ${scored.length} live-tier corpus row(s) scored against a real run, all held.` +
    (notScored.length > 0
      ? ` ${notScored.length} row(s) NOT SCORED and listed above: ${notScored.map((r) => r.id).join(", ")}. That is a stated limit of THIS run, not a result — a pass rate here is over the ${scored.length} rows, never over ${liveCorpus.length}.`
      : ""),
);

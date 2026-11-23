// Disposable PostgREST DELETE-probe harness (GitLab #1070; GitHub-era #1775).
//
// The free RLS checker (site/app/supabase-security-checker/page.tsx) deliberately never sends a
// DELETE. That decision rests on three measurable claims about PostgreSQL + PostgREST, recorded in
// src/supabase-write-probe.ts's SAFETY block and docs/design/postgrest-write-eval-order.md. They are
// claims about current engines, so they stay re-measurable here rather than remembered:
//
//   L1 signal   — a zero-match DELETE on a table whose RLS USING would ALLOW the delete and a DELETE
//                 naming a real row that RLS USING(false) HIDES return the same response, so the
//                 response cannot carry a policy verdict.
//   L2 safety   — a DELETE that matches zero rows still fires an AFTER DELETE FOR EACH STATEMENT
//                 trigger, so "matches nothing" is not "changes nothing" on an arbitrary schema.
//   L3 rollback — `Prefer: tx=rollback` under default PostgREST configuration does NOT roll back, so
//                 there is no server-side safety net a public tool can rely on.
//
// The decision stands while L1 holds, or while L2 and L3 both hold (a working default rollback
// would also undo a trigger's write). It is the decision's falsifier. Run it through the launcher
// tools/postgrest-delete-probe.mjs, which maps a failure to LOAD this file (a syntax error) to 127:
//
//   node tools/postgrest-delete-probe.mjs [--out <dir>] [--control <name>]...
//     Exit 0:   the reason is GONE on these engines (L1 false, and L2 or L3 false) — revisit the
//               no-DELETE decision against the four-part frozen falsifier in GitLab #1070.
//     Exit 1:   the reason still holds (the receipt names which limits were observed).
//     Exit 127: nothing was checked: the stack could not be stood up (no Docker, image missing,
//               readiness timeout), the harness itself crashed (any unexpected throw, an unwritable
//               --out, a syntax error), SIGINT/SIGTERM interrupted it (containers are removed
//               first), or teardown was itself interrupted or left a container or network behind
//               (removals are retried, then read back from docker; GitLab #1750). Exit 1 is also Node's crash code and validate-reasons reads every non-127
//               non-zero exit as "holds", so a crash must never be allowed to exit 1.
//
// Negative controls (each perturbs exactly one arm; prove the harness can see the difference):
//   --control no-statement-trigger      arm 4 without its trigger      -> audit writes 1 -> 0, L2 false
//   --control restrictive-arm-permits   arm 3's DELETE policy USING(true) -> the victim row is
//                                       deleted and returned, L1 false
//   --control rollback-override         ALSO runs arm 5 against a second PostgREST started with
//                                       db-tx-end=commit-allow-override. Recorded with its config
//                                       identity and NEVER counted toward L3: the Supabase CLI
//                                       stack does not set it, and a public tool cannot rely on a
//                                       stranger's server enabling it.
// Both of the first two together are the exit-0 control.
//
// Only ever talks to containers it created, on 127.0.0.1. There is no URL option on purpose.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { exitCodeAfterTeardown, teardown as runTeardown, teardownIncomplete, teardownProblem } from "./postgrest-delete-probe-teardown.mjs";
import { URL } from "node:url";

const POSTGRES_IMAGE = "postgres@sha256:0cefaabd882e42bcb2a2f3dc56d3ce4770560ba62fd7f197f1a2e008fd5731ab"; // postgres:16-alpine
const POSTGREST_IMAGE =
  "public.ecr.aws/supabase/postgrest@sha256:54000f24847d01a2c2302e0041cf0618b875c57fb48507d743cfa9aaa50bf43c"; // v14.12
const CONTROLS = new Set(["no-statement-trigger", "restrictive-arm-permits", "rollback-override"]);
const NOT_CHECKED = 127;

const args = process.argv.slice(2);
const controls = new Set();
let outDir = null;
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--out") outDir = args[++i];
  else if (args[i] === "--control" && CONTROLS.has(args[i + 1])) controls.add(args[++i]);
  else {
    process.stderr.write(`unknown argument ${args[i]} ${args[i + 1] ?? ""}\nusage: --out <dir> --control ${[...CONTROLS].join("|")}\n`);
    process.exit(NOT_CHECKED);
  }
}

const run = `harvey-delprobe-${randomBytes(4).toString("hex")}`;
// Per-run and never written to the receipt: the stack is disposable, but a fixed credential in a
// committed file is a pattern worth not teaching.
const password = randomBytes(12).toString("hex");
const created = { network: null, containers: [] };

function docker(argv, input) {
  const r = spawnSync("docker", argv, { encoding: "utf8", input, maxBuffer: 16 * 1024 * 1024 });
  if (r.error) throw Object.assign(new Error(`docker ${argv[0]}: ${r.error.message}`), { notChecked: true });
  return r;
}

function mustDocker(argv, input) {
  const r = docker(argv, input);
  if (r.status !== 0) {
    const detail = `docker ${argv.join(" ")} -> ${r.status}: ${r.stderr.trim()}`.replaceAll(password, "<per-run password>");
    throw Object.assign(new Error(detail), { notChecked: true });
  }
  return r.stdout.trim();
}

async function until(label, deadlineMs, probe) {
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    if (await probe()) return;
    await sleep(250);
  }
  throw Object.assign(new Error(`${label} not ready within ${deadlineMs} ms`), { notChecked: true });
}

const pgName = `${run}-pg`;
function psql(sql) {
  return mustDocker(["exec", "-i", pgName, "psql", "-X", "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-At", "-q"], sql);
}

function schemaSql() {
  const stmtTrigger = controls.has("no-statement-trigger")
    ? "-- control no-statement-trigger: arm 4 has NO trigger"
    : `CREATE TRIGGER stmt_audit AFTER DELETE ON arm_stmt_trigger FOR EACH STATEMENT EXECUTE FUNCTION write_audit();`;
  const restrictiveDelete = controls.has("restrictive-arm-permits") ? "true" : "false";
  return `
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticator LOGIN NOINHERIT;
GRANT anon TO authenticator;
GRANT USAGE ON SCHEMA public TO anon;

-- Side-effect ledger. anon has no grant on it: only the SECURITY DEFINER trigger writes here.
CREATE TABLE audit_log (id bigserial PRIMARY KEY, source text NOT NULL, at timestamptz NOT NULL DEFAULT now());

-- Arm 1: role lacks DELETE (SELECT only).
CREATE TABLE arm_nogrant (id uuid PRIMARY KEY, secret text NOT NULL);
ALTER TABLE arm_nogrant ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_all ON arm_nogrant FOR ALL USING (true) WITH CHECK (true);
GRANT SELECT ON arm_nogrant TO anon;

-- Arm 2: DELETE grant + permissive USING; the request names an id the fixture never inserted.
CREATE TABLE arm_permissive (id uuid PRIMARY KEY, secret text NOT NULL);
ALTER TABLE arm_permissive ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_all ON arm_permissive FOR ALL USING (true) WITH CHECK (true);
GRANT SELECT, DELETE ON arm_permissive TO anon;

-- Arm 3: DELETE grant + restrictive USING; the request names a row that EXISTS and is readable.
CREATE TABLE arm_restrictive (id uuid PRIMARY KEY, secret text NOT NULL);
ALTER TABLE arm_restrictive ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_read ON arm_restrictive FOR SELECT USING (true);
CREATE POLICY p_delete ON arm_restrictive FOR DELETE USING (${restrictiveDelete});
GRANT SELECT, DELETE ON arm_restrictive TO anon;

-- Arm 4: DELETE grant + permissive USING + statement-level trigger; zero-match request.
CREATE TABLE arm_stmt_trigger (id uuid PRIMARY KEY, secret text NOT NULL);
ALTER TABLE arm_stmt_trigger ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_all ON arm_stmt_trigger FOR ALL USING (true) WITH CHECK (true);
GRANT SELECT, DELETE ON arm_stmt_trigger TO anon;
CREATE FUNCTION write_audit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN INSERT INTO audit_log(source) VALUES (TG_TABLE_NAME || ':' || TG_LEVEL || ':' || TG_OP); RETURN NULL; END $$;
${stmtTrigger}

-- Arm 5: DELETE grant + permissive USING; a VALID, row-matching DELETE sent with Prefer: tx=rollback.
CREATE TABLE arm_rollback (id uuid PRIMARY KEY, secret text NOT NULL);
ALTER TABLE arm_rollback ENABLE ROW LEVEL SECURITY;
CREATE POLICY p_all ON arm_rollback FOR ALL USING (true) WITH CHECK (true);
GRANT SELECT, DELETE ON arm_rollback TO anon;

INSERT INTO arm_nogrant VALUES ('00000000-0000-4000-8000-000000000101','a'),('00000000-0000-4000-8000-000000000102','b');
INSERT INTO arm_permissive VALUES ('00000000-0000-4000-8000-000000000201','a'),('00000000-0000-4000-8000-000000000202','b');
INSERT INTO arm_restrictive VALUES ('00000000-0000-4000-8000-000000000301','victim'),('00000000-0000-4000-8000-000000000302','b');
INSERT INTO arm_stmt_trigger VALUES ('00000000-0000-4000-8000-000000000401','a'),('00000000-0000-4000-8000-000000000402','b');
INSERT INTO arm_rollback VALUES ('00000000-0000-4000-8000-000000000501','a'),('00000000-0000-4000-8000-000000000502','b'),
  ('00000000-0000-4000-8000-000000000503','c');
`;
}

// An id no fixture row carries. Fixture-known only: this proves the controlled arm, NOT that a
// browser tool could derive a collision-free sentinel for an arbitrary client schema.
const ABSENT = "00000000-0000-4000-8000-00000000dead";
const TABLES = ["arm_nogrant", "arm_permissive", "arm_restrictive", "arm_stmt_trigger", "arm_rollback", "audit_log"];

function counts() {
  const sql = TABLES.map((t) => `SELECT '${t}', count(*) FROM ${t}`).join(" UNION ALL ") + ";";
  return Object.fromEntries(psql(sql).split("\n").map((line) => line.split("|")).map(([t, n]) => [t, Number(n)]));
}

async function request(base, method, path, prefer) {
  const headers = { Accept: "application/json" };
  if (prefer) headers.Prefer = prefer;
  const res = await fetch(`${base}${path}`, { method, headers });
  const text = await res.text();
  let code = null;
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === "object" && typeof parsed.code === "string") code = parsed.code;
  } catch {
    // an empty 204 body is not JSON
  }
  return { request: `${method} ${path}${prefer ? `  Prefer: ${prefer}` : ""}`, status: res.status, code, body: text, preferenceApplied: res.headers.get("preference-applied") };
}

async function startPostgrest(suffix, extraEnv) {
  const name = `${run}-${suffix}`;
  const env = {
    PGRST_DB_URI: `postgres://authenticator:${password}@${pgName}:5432/postgres`,
    PGRST_DB_SCHEMAS: "public",
    PGRST_DB_ANON_ROLE: "anon",
    ...extraEnv,
  };
  const envArgs = Object.entries(env).flatMap(([k, v]) => ["-e", `${k}=${v}`]);
  created.containers.push(name);
  mustDocker(["run", "-d", "--name", name, "--network", created.network, "-p", "127.0.0.1::3000", ...envArgs, POSTGREST_IMAGE]);
  const port = mustDocker(["port", name, "3000/tcp"]).split("\n")[0].split(":").pop();
  const base = `http://127.0.0.1:${port}`;
  if (new URL(base).hostname !== "127.0.0.1") throw new Error(`refusing non-loopback base ${base}`);
  await until(`postgrest ${suffix}`, 60_000, async () => {
    try {
      return (await fetch(`${base}/`)).status === 200;
    } catch {
      return false;
    }
  });
  return { base, config: env.PGRST_DB_TX_END ?? "default (db-tx-end=commit)" };
}

const sameShape = (a, b) => a.status === b.status && a.code === b.code && a.body === b.body;

async function main() {
  const identity = { postgresImage: POSTGRES_IMAGE, postgrestImage: POSTGREST_IMAGE, controls: [...controls].sort() };
  // Recorded BEFORE the create so a signal landing mid-create still removes it (rm of an absent name is harmless).
  created.network = run;
  mustDocker(["network", "create", run]);
  created.containers.push(pgName);
  mustDocker(["run", "-d", "--name", pgName, "--network", run, "-e", `POSTGRES_PASSWORD=${password}`, POSTGRES_IMAGE]);
  await until("postgres", 60_000, async () => docker(["exec", pgName, "pg_isready", "-U", "postgres", "-h", "127.0.0.1"]).status === 0);
  // pg_isready answers during the image's init restart; wait for a query that survives it.
  await until("postgres query", 60_000, async () => docker(["exec", pgName, "psql", "-X", "-U", "postgres", "-h", "127.0.0.1", "-Atc", "select 1"]).status === 0);
  await sleep(1000);
  await until("postgres settled", 60_000, async () => docker(["exec", pgName, "psql", "-X", "-U", "postgres", "-h", "127.0.0.1", "-Atc", "select 1"]).status === 0);
  const schema = schemaSql();
  psql(schema);
  psql(`ALTER ROLE authenticator PASSWORD '${password}';`);
  identity.postgresVersion = psql("select version();");
  const rest = await startPostgrest("rest", {});
  identity.postgrestVersion = (await (await fetch(`${rest.base}/`)).json())?.info?.version ?? null;

  const arms = [];
  async function arm(name, base, method, path, prefer, note) {
    const before = counts();
    const response = await request(base, method, path, prefer);
    const after = counts();
    const row = { arm: name, ...response, before, after, note };
    arms.push(row);
    return row;
  }

  const noGrant = await arm("1-no-delete-grant", rest.base, "DELETE", `/arm_nogrant?id=eq.${ABSENT}`, "return=representation", "grant-level signal");
  const permissiveRep = await arm("2-permissive-zero-match", rest.base, "DELETE", `/arm_permissive?id=eq.${ABSENT}`, "return=representation", "RLS would ALLOW; nothing matches");
  const permissiveMin = await arm("2-permissive-zero-match-minimal", rest.base, "DELETE", `/arm_permissive?id=eq.${ABSENT}`, "return=minimal", "same, return=minimal");
  const restrictiveRep = await arm("3-restrictive-names-victim", rest.base, "DELETE", "/arm_restrictive?id=eq.00000000-0000-4000-8000-000000000301", "return=representation", "row exists; RLS USING hides it from DELETE");
  // A fresh victim for the minimal variant, so the restrictive-arm-permits control's first delete cannot mask the second.
  const restrictiveMin = await arm("3-restrictive-names-victim-minimal", rest.base, "DELETE", "/arm_restrictive?id=eq.00000000-0000-4000-8000-000000000302", "return=minimal", "same, return=minimal");
  const stmt = await arm("4-statement-trigger-zero-match", rest.base, "DELETE", `/arm_stmt_trigger?id=eq.${ABSENT}`, "return=representation", "zero rows; statement trigger");
  const rollback = await arm("5-rollback-default", rest.base, "DELETE", "/arm_rollback?id=eq.00000000-0000-4000-8000-000000000501", "tx=rollback,return=representation", rest.config);

  let overrideObservation = null;
  if (controls.has("rollback-override")) {
    const override = await startPostgrest("rest-override", { PGRST_DB_TX_END: "commit-allow-override" });
    const row = await arm("5-rollback-override-CONTROL", override.base, "DELETE", "/arm_rollback?id=eq.00000000-0000-4000-8000-000000000502", "tx=rollback,return=representation", override.config);
    overrideObservation = {
      config: override.config,
      rolledBack: row.after.arm_rollback === row.before.arm_rollback,
      generalizes: false,
      why: "commit-allow-override is a server option the Supabase CLI stack does not set; a public tool cannot rely on a stranger's server enabling it, so it never counts toward L3",
    };
  }

  const limits = {
    grantSignal: noGrant.status === 401 || noGrant.status === 403 ? noGrant.code : null,
    L1_policyIndistinguishable:
      sameShape(permissiveRep, restrictiveRep) && sameShape(permissiveMin, restrictiveMin) &&
      restrictiveRep.after.arm_restrictive === restrictiveRep.before.arm_restrictive,
    L2_zeroRowSideEffect:
      stmt.after.arm_stmt_trigger === stmt.before.arm_stmt_trigger && stmt.after.audit_log > stmt.before.audit_log,
    L3_defaultRollbackNotHonored: rollback.after.arm_rollback < rollback.before.arm_rollback,
  };
  const reasonHolds = limits.L1_policyIndistinguishable || (limits.L2_zeroRowSideEffect && limits.L3_defaultRollbackNotHonored);
  const receipt = { harness: "tools/postgrest-delete-probe.mjs", run, identity, schemaSha256: sha256(schema), arms, overrideObservation, limits, reasonHolds };
  receipt.digest = sha256(JSON.stringify(receipt));
  return receipt;
}

const sha256 = (s) => createHash("sha256").update(s).digest("hex");

const teardown = () => runTeardown({ docker, run, created });

function safeTeardown() {
  try {
    return teardown();
  } catch (error) {
    return { removed: [{ error: String(error.message ?? error) }], interrupted: false, leftover: null };
  }
}

const teardownReceipt = (t) => ({ removed: t.removed, interrupted: t.interrupted, leftover: t.leftover });

// Any exit path other than a genuine probe result is 127. validate-reasons kills a falsifier after
// 120 s and reads a signal death, a crash (Node exits 1) and exit 1 alike as a reason that holds.
function fatal(why) {
  const receipt = { harness: "tools/postgrest-delete-probe.mjs", run, error: why, notChecked: true };
  receipt.digest = sha256(JSON.stringify(receipt));
  const t = safeTeardown();
  receipt.teardown = teardownReceipt(t);
  try {
    process.stdout.write(JSON.stringify(receipt, null, 2) + "\n");
    process.stderr.write(`NOT CHECKED: ${why}\n`);
    if (teardownIncomplete(t)) process.stderr.write(`NOT CLEAN: ${teardownProblem(t)}\n`);
  } catch {
    // stdout already gone; the exit code is the signal that matters
  }
  process.exit(NOT_CHECKED);
}
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => fatal(`interrupted by ${sig}`));
process.on("uncaughtException", (error) => fatal(`uncaught ${String(error?.stack ?? error)}`));
process.on("unhandledRejection", (error) => fatal(`unhandled rejection ${String(error?.stack ?? error)}`));

let exitCode;
let receipt;
let td;
try {
  try {
    receipt = await main();
    exitCode = receipt.reasonHolds ? 1 : 0;
  } catch (error) {
    receipt = { harness: "tools/postgrest-delete-probe.mjs", run, error: String(error.message ?? error), notChecked: true };
    receipt.digest = sha256(JSON.stringify(receipt));
    exitCode = NOT_CHECKED;
  } finally {
    receipt ??= { harness: "tools/postgrest-delete-probe.mjs", run, notChecked: true };
    td = safeTeardown();
    receipt.teardown = teardownReceipt(td);
  }
  const unclean = teardownIncomplete(td);
  exitCode = exitCodeAfterTeardown(exitCode, td, NOT_CHECKED);
  const text = JSON.stringify(receipt, null, 2) + "\n";
  if (outDir) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, `${run}.json`), text);
  }
  process.stdout.write(text);
  process.stderr.write(
    unclean
      ? `NOT CHECKED: ${teardownProblem(td)}, so this result cannot be trusted as a measurement and is not reported as either answer.\n`
      : exitCode === NOT_CHECKED
      ? "NOT CHECKED: the disposable stack did not come up; nothing was measured.\n"
      : exitCode === 1
        ? "REASON HOLDS: the browser checker must keep not sending DELETE.\n"
        : "REASON GONE on these engines: revisit the no-DELETE decision against GitLab #1070's frozen falsifier.\n",
  );
} catch (error) {
  fatal(`harness crashed after the probe: ${String(error?.stack ?? error)}`);
}
process.exit(exitCode);

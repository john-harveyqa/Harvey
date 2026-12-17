// M7 capacity evidence (GitLab #1150): query plans for the hot queries an engagement allowlists.
//
// The rule this file keeps: collecting a plan must not be able to change the database it reads.
// No single check is trusted with that; each layer below holds without the others.
//
//   1. The statement is read by a fail-closed classifier before anything is sent. It accepts one
//      SELECT (or WITH ... SELECT) and refuses a second statement, any write keyword, a row-locking
//      clause, and every construct it does not interpret exactly as the server would (comments,
//      dollar quoting, escape strings, placeholders). A refused statement sends nothing at all.
//   2. Every statement goes over the extended query protocol, where the server itself refuses two
//      commands in one message (SQLSTATE 42601).
//   3. Each hot query runs in its own BEGIN TRANSACTION READ ONLY, and the collector reads
//      `transaction_read_only` back from the server. Any answer but `on` stops before EXPLAIN. The
//      transaction carries the contract's statement timeout and a one-second limit on waiting for a
//      lock, so a plan request does not sit in a table's lock queue behind a schema change.
//   4. The collector writes EXPLAIN itself, so the statement's rows are never returned.
//   5. EXPLAIN ANALYZE executes the statement, so it also needs the per-query opt-in, the contract's
//      separate written approval, and a statement that calls nothing outside a short list of built-in
//      functions known to change nothing.
//   6. The transaction always ends in ROLLBACK.
//   7. What is kept is a plan normalized through a key allowlist. Keys that quote the statement's
//      own values (Filter, Index Cond, Output and the like) and keys this file does not know are
//      withheld, with only their names kept. Server error text quotes values too, so a failure
//      keeps its SQLSTATE and nothing else.
//
// What the read-only proof does not cover, said once here: it is the server's transaction-level
// guarantee. A function reached through a view, a policy or a custom operator still runs, and one
// that acts outside the transaction (an advisory lock, a dblink call) is not stopped by it. Layer 5
// keeps such calls out of an executed statement where they are written in the statement itself.
// Planning runs code too: PostgreSQL evaluates a function declared IMMUTABLE over constant arguments
// while it plans, so plain EXPLAIN calls one that the statement names.
import { createHash } from "node:crypto";
import type { Socket } from "node:net";
import type { CapacityDatabaseIdentity, CapacityEvidenceTerms, CapacityHotQuery } from "./capacity-contract.js";
import { capacityNotAssessed, type CapacityNotAssessed } from "./capacity-metrics.js";
import { requiredSessionTls, sessionDialer } from "./scan/session-tls.js";
import { refusedHosts } from "./scan/supabase-splinter.js";

type CapacityPlanTerms = NonNullable<CapacityEvidenceTerms["plans"]>;

/** One dedicated connection. `query` sends exactly one statement over the extended query protocol. */
export interface CapacitySqlSession {
  query(text: string): Promise<readonly Record<string, unknown>[]>;
  close(): Promise<void>;
}

export type CapacityStatementRefusal = "multi-statement" | "mutation" | "data-bearing" | "unsupported";

interface CapacityAcceptedStatement {
  readonly accepted: true;
  readonly sha256: string;
  /** The statement with every literal replaced, for the artifact: `select id from t where note = '?' limit ?`. */
  readonly redactedSql: string;
  /** Calls that keep the statement from being executed under EXPLAIN ANALYZE. Empty when there are none. */
  readonly analyzeBlockers: readonly string[];
}

interface CapacityRefusedStatement {
  readonly accepted: false;
  readonly refusal: CapacityStatementRefusal;
  readonly reason: string;
}

interface Token {
  readonly kind: "word" | "identifier" | "string" | "number" | "placeholder" | "punct";
  readonly text: string;
}

const PUNCTUATION = "()[],.*+-/<>=~!@#%^&|?:";
// Keywords that write, wherever they appear in a statement that begins with SELECT or WITH: a
// data-modifying CTE, SELECT ... INTO, and a RETURNING list. The rest do not occur inside one
// statement, and are refused all the same rather than reasoned about.
const WRITE_WORDS = new Set(["INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "CREATE", "ALTER", "DROP", "GRANT", "REVOKE", "COPY", "INTO", "RETURNING", "VACUUM", "REINDEX", "REFRESH"]);
const OTHER_MUTATING_STATEMENTS = new Set([
  "CALL", "DO", "LOCK", "SET", "RESET", "CLUSTER", "COMMENT", "SECURITY", "NOTIFY", "LISTEN", "UNLISTEN", "DISCARD", "BEGIN", "START", "COMMIT", "END",
  "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "PREPARE", "DEALLOCATE", "DECLARE", "CLOSE", "MOVE", "CHECKPOINT", "LOAD", "IMPORT", "ANALYZE", "ANALYSE", "REASSIGN",
]);
const ROW_RETURNING_STATEMENTS = new Set(["TABLE", "VALUES", "SHOW", "FETCH", "EXECUTE"]);
const LOCKING_AFTER_FOR = new Set(["UPDATE", "SHARE", "NO", "KEY"]);
// Words that take a parenthesis without being a function call.
const SYNTAX_BEFORE_PARENTHESIS = new Set([
  "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "EXISTS", "ANY", "ALL", "SOME", "ON", "AS", "OVER", "FILTER", "VALUES", "BY", "GROUP", "WHEN", "THEN", "ELSE", "CASE",
  "DISTINCT", "UNION", "INTERSECT", "EXCEPT", "HAVING", "LIMIT", "OFFSET", "LATERAL", "JOIN", "USING", "WITH", "MATERIALIZED", "BETWEEN", "LIKE", "ILIKE", "IS", "ARRAY", "ROW",
]);
// PostgreSQL built-ins that read their arguments and nothing else. A call to anything not listed
// here (a user function, a schema-qualified name, a quoted name) keeps the statement out of EXPLAIN
// ANALYZE, because executing it could have an effect a read-only transaction does not stop.
const SIDE_EFFECT_FREE_FUNCTIONS = new Set([
  "count", "sum", "avg", "min", "max", "bool_and", "bool_or", "every", "array_agg", "string_agg", "coalesce", "nullif", "greatest", "least", "cast", "extract",
  "lower", "upper", "length", "char_length", "substring", "trim", "position", "abs", "round", "floor", "ceil", "ceiling", "now", "date_trunc",
  "row_number", "rank", "dense_rank", "lag", "lead", "first_value", "last_value",
]);

function refuse(refusal: CapacityStatementRefusal, reason: string): CapacityRefusedStatement {
  return Object.freeze({ accepted: false, refusal, reason });
}

/** Index of the quote that closes the one at `start` (a doubled quote is an escaped one), or -1. */
function closingQuote(sql: string, start: number): number {
  const quote = sql[start];
  for (let index = start + 1; index < sql.length; index += 1) {
    if (sql[index] !== quote) continue;
    if (sql[index + 1] === quote) index += 1;
    else return index;
  }
  return -1;
}

function lex(sql: string): Token[] | CapacityRefusedStatement {
  const tokens: Token[] = [];
  let index = 0;
  while (index < sql.length) {
    const char = sql[index]!;
    if (char === " " || char === "\t" || char === "\n" || char === "\r") {
      index += 1;
      continue;
    }
    if (char === ";") return refuse("multi-statement", "it holds a semicolon; the collector sends exactly one statement, and a second one is not on the allowlist");
    if (sql.startsWith("--", index) || sql.startsWith("/*", index)) return refuse("unsupported", "it holds a comment, which can hide statement text from whoever approved the allowlist");

    if (char === "'" || char === '"') {
      if (index > 0 && /[A-Za-z0-9_&]/.test(sql[index - 1]!)) return refuse("unsupported", "it holds a prefixed string or identifier (E'', B'', X'', U&''), whose escapes this reader does not interpret");
      const end = closingQuote(sql, index);
      if (end === -1) return refuse("unsupported", "it holds an unterminated string or quoted identifier");
      const text = sql.slice(index, end + 1);
      if (char === "'" && text.includes("\\")) return refuse("unsupported", "it holds a backslash inside a string literal, whose meaning depends on a server setting");
      tokens.push({ kind: char === "'" ? "string" : "identifier", text });
      index = end + 1;
      continue;
    }

    const rest = sql.slice(index);
    const word = /^[A-Za-z_][A-Za-z0-9_$]*/.exec(rest);
    const match = word ?? (char === "$" ? /^\$[0-9]+/.exec(rest) : /^[0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?/.exec(rest));
    if (match !== null) {
      // A number or placeholder that runs straight into a word is refused, so no keyword hides behind
      // one. MEASURED 2026-11-21: PostgreSQL 17.10 answers `select 1into t from u` with "trailing junk
      // after numeric literal". The PostgreSQL 15 release notes say earlier versions read `123abc` as
      // 123 and then the token abc, which would make that statement a SELECT INTO; no server older
      // than 16 was at hand to re-measure it.
      if (word === null && /^[A-Za-z0-9_$]/.test(rest.slice(match[0].length))) return refuse("unsupported", "it holds a number that runs into a word, which server versions read differently");
      tokens.push({ kind: word !== null ? "word" : char === "$" ? "placeholder" : "number", text: match[0] });
      index += match[0].length;
      continue;
    }
    if (char === "$") return refuse("unsupported", "it holds dollar-quoted text, which this reader does not interpret");
    if (!PUNCTUATION.includes(char)) return refuse("unsupported", `it holds a character this reader does not interpret (U+${char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")})`);
    tokens.push({ kind: "punct", text: char });
    index += 1;
  }
  return tokens;
}

function analyzeBlockers(tokens: readonly Token[]): string[] {
  const blockers = new Set<string>();
  tokens.forEach((token, index) => {
    if (token.kind !== "word" && token.kind !== "identifier") return;
    const next = tokens[index + 1];
    if (next?.kind !== "punct" || next.text !== "(") return;
    if (token.kind === "word" && SYNTAX_BEFORE_PARENTHESIS.has(token.text.toUpperCase())) return;

    const qualified = tokens[index - 1]?.kind === "punct" && tokens[index - 1]?.text === ".";
    if (token.kind === "word" && !qualified && SIDE_EFFECT_FREE_FUNCTIONS.has(token.text.toLowerCase())) return;
    blockers.add(qualified ? `${tokens[index - 2]?.text ?? ""}.${token.text}` : token.text);
  });
  return [...blockers].sort();
}

// REASON: A hot query written with $1-style placeholders is refused, because the extended query protocol this collector keeps to has no way to ask for its generic plan: EXPLAIN (GENERIC_PLAN) is answered 08P01 when no value is bound, and binding NULLs makes the planner fold the comparison away.
// KIND: empirical
// PROVENANCE: MEASURED 2026-11-21 — PostgreSQL 18.3 (PGlite 0.5.8), `db.query("explain (generic_plan, format json) select id from orders where note = $1")` raised 08P01 "bind message supplies 0 parameters, but prepared statement requires 1"; the same statement with `[null]` bound returned a `Result` node with `One-Time Filter: false` and cost 0, which is not the generic plan. The simple query protocol does return it, and is not used here because it would let one message carry two statements (layer 2 above).
// FALSIFIER: test -d node_modules/@electric-sql/pglite || exit 127; node -e 'import("@electric-sql/pglite").then(async (m) => { const db = new m.PGlite(); try { await db.query("explain (generic_plan) select 1 where 1 = $1"); process.exit(0); } catch (e) { process.exit(e && e.code === "08P01" ? 1 : 127); } }, () => process.exit(127))'
// TOUCHES: src/capacity-postgres.ts
const PLACEHOLDER_REFUSAL = "it holds a $n placeholder; give the statement with literal values, because this collector keeps to the single-statement protocol, which does not return a generic plan";

/**
 * Decides, from the text alone, whether a statement may be handed to EXPLAIN. Fail closed: a
 * statement this reader does not follow exactly is refused, and a refusal names what it found.
 */
export function classifyCapacityStatement(sql: string): CapacityAcceptedStatement | CapacityRefusedStatement {
  const tokens = lex(sql);
  if (!Array.isArray(tokens)) return tokens;

  const first = tokens[0];
  const opening = first?.kind === "word" ? first.text.toUpperCase() : "";
  if (opening !== "SELECT" && opening !== "WITH") {
    if (WRITE_WORDS.has(opening) || OTHER_MUTATING_STATEMENTS.has(opening)) return refuse("mutation", `it begins with ${opening}; only SELECT, or WITH followed by SELECT, is collected`);
    if (ROW_RETURNING_STATEMENTS.has(opening)) return refuse("data-bearing", `it begins with ${opening}, which returns rows rather than a plan`);
    if (opening === "EXPLAIN") return refuse("unsupported", "it begins with EXPLAIN; the collector writes EXPLAIN itself, so give the statement alone");
    return refuse("unsupported", "it does not begin with SELECT or WITH");
  }

  for (const [index, token] of tokens.entries()) {
    if (token.kind === "placeholder") return refuse("unsupported", PLACEHOLDER_REFUSAL);
    if (token.kind !== "word") continue;
    const word = token.text.toUpperCase();
    if (WRITE_WORDS.has(word)) return refuse("mutation", `it holds the keyword ${word}; quote the name if it is a column or table`);
    const next = tokens[index + 1];
    if (word === "FOR" && next?.kind === "word" && LOCKING_AFTER_FOR.has(next.text.toUpperCase())) return refuse("mutation", "it holds a row-locking clause (FOR UPDATE or FOR SHARE), which takes locks");
  }

  return Object.freeze({
    accepted: true,
    sha256: createHash("sha256").update(sql).digest("hex"),
    redactedSql: tokens.map((token) => (token.kind === "string" ? "'?'" : token.kind === "number" ? "?" : token.text)).join(" "),
    analyzeBlockers: Object.freeze(analyzeBlockers(tokens)),
  });
}

interface CapacityPlanNode {
  readonly [key: string]: string | number | boolean | readonly string[] | readonly CapacityPlanNode[];
}

export interface CapacityPlanCapture {
  /** Digest of the plan as the server returned it, so the withheld original can be matched without being kept. */
  readonly rawSha256: string;
  readonly totalCost: number | null;
  readonly planningMs: number | null;
  readonly executionMs: number | null;
  readonly withheldKeys: readonly string[];
  readonly plan: CapacityPlanNode;
}

// Plan keys that describe the plan's shape, cost and counts. A value is kept only for these.
const STRUCTURAL_PLAN_KEYS = new Set([
  "Node Type", "Parent Relationship", "Parallel Aware", "Async Capable", "Join Type", "Scan Direction", "Strategy", "Partial Mode", "Operation", "Command",
  "Relation Name", "Schema", "Alias", "Index Name", "CTE Name", "Subplan Name", "Function Name", "Startup Cost", "Total Cost", "Plan Rows", "Plan Width",
  "Actual Startup Time", "Actual Total Time", "Actual Rows", "Actual Loops", "Disabled", "Rows Removed by Filter", "Rows Removed by Join Filter",
  "Rows Removed by Index Recheck", "Workers Planned", "Workers Launched", "Sort Method", "Sort Space Used", "Sort Space Type", "Hash Buckets",
  "Original Hash Buckets", "Hash Batches", "Original Hash Batches", "Peak Memory Usage", "Heap Fetches", "Exact Heap Blocks", "Lossy Heap Blocks",
  "Inner Unique", "Single Copy", "Index Searches", "Shared Hit Blocks", "Shared Read Blocks", "Shared Dirtied Blocks", "Shared Written Blocks",
  "Local Hit Blocks", "Local Read Blocks", "Local Dirtied Blocks", "Local Written Blocks", "Temp Read Blocks", "Temp Written Blocks",
]);

class CapacityPlanShapeError extends Error {
  override readonly name = "CapacityPlanShapeError";
}

function planRecord(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new CapacityPlanShapeError("a plan node is not an object");
  return value as Record<string, unknown>;
}

function normalizePlanNode(value: unknown): CapacityPlanNode {
  const node: Record<string, string | number | boolean | readonly string[] | readonly CapacityPlanNode[]> = {};
  const withheld: string[] = [];
  for (const [key, entry] of Object.entries(planRecord(value))) {
    if (key === "Plans" && Array.isArray(entry)) node.Plans = Object.freeze(entry.map(normalizePlanNode));
    else if (STRUCTURAL_PLAN_KEYS.has(key) && (typeof entry === "string" || typeof entry === "number" || typeof entry === "boolean")) node[key] = entry;
    else withheld.push(key);
  }
  if (withheld.length > 0) node["Withheld Keys"] = Object.freeze(withheld.sort());
  return Object.freeze(node);
}

/**
 * Accepts exactly what EXPLAIN (FORMAT JSON) returns: one row, one `QUERY PLAN` column, one plan
 * document. Anything else is rows of something that is not a plan, and is discarded unread.
 */
function capturePlan(rows: readonly Record<string, unknown>[]): CapacityPlanCapture {
  const row = rows[0];
  if (rows.length !== 1 || row === undefined || Object.keys(row).join() !== "QUERY PLAN") throw new CapacityPlanShapeError("the answer is not one QUERY PLAN row");
  let documents: unknown = row["QUERY PLAN"];
  if (typeof documents === "string") {
    try {
      documents = JSON.parse(documents) as unknown;
    } catch {
      throw new CapacityPlanShapeError("the QUERY PLAN column is not JSON");
    }
  }
  if (!Array.isArray(documents) || documents.length !== 1) throw new CapacityPlanShapeError("the QUERY PLAN column is not one plan document");

  const document = planRecord(documents[0]);
  const plan = normalizePlanNode(document.Plan);
  const measured = (key: string): number | null => (typeof document[key] === "number" ? document[key] : null);
  return Object.freeze({
    rawSha256: createHash("sha256").update(JSON.stringify(documents)).digest("hex"),
    totalCost: typeof plan["Total Cost"] === "number" ? plan["Total Cost"] : null,
    planningMs: measured("Planning Time"),
    executionMs: measured("Execution Time"),
    withheldKeys: Object.freeze(Object.keys(document).filter((key) => !["Plan", "Planning Time", "Execution Time"].includes(key)).sort()),
    plan,
  });
}

export type CapacityAnalyzeResult =
  | { readonly status: "not-requested" }
  | { readonly status: "refused"; readonly reason: string }
  | CapacityNotAssessed
  | { readonly status: "collected"; readonly authorization: "recorded"; readonly capture: CapacityPlanCapture };

export type CapacityPlanResult =
  | { readonly id: string; readonly status: "refused"; readonly refusal: CapacityStatementRefusal; readonly reason: string; readonly statementsSent: 0 }
  | (CapacityNotAssessed & { readonly id: string; readonly sqlSha256: string; readonly statements: readonly string[] })
  | {
    readonly id: string;
    readonly status: "collected";
    readonly sqlSha256: string;
    readonly redactedSql: string;
    /** Every statement sent for this query, in order, with the hot query's own text replaced by its digest. */
    readonly statements: readonly string[];
    readonly readOnly: { readonly transactionReadOnly: "on"; readonly statementTimeoutMs: number; readonly ended: "rollback" };
    readonly explain: CapacityPlanCapture;
    readonly analyze: CapacityAnalyzeResult;
  };

const SQLSTATE_MEANING: Readonly<Record<string, string>> = {
  "25006": "the statement tried to write, and the read-only transaction refused it",
  "55P03": "it would have had to wait for a lock, held by a schema change or another session, longer than the collector waits",
  "57014": "the statement timeout the contract sets elapsed",
};
// How long a plan statement waits for a lock before giving up. EXPLAIN locks each table it plans over;
// behind a client's schema change it would otherwise sit in that table's lock queue for the whole
// statement timeout, up to a minute. A bound on Harvey's own conduct in a client's database, not a
// budget, so it is not a contract term. It bounds waiting FOR a lock only: once EXPLAIN ANALYZE is
// running, what queues behind it waits out the contract's statement timeout.
const PLAN_LOCK_WAIT_MS = 1_000;
const RERUN = "Run the allowlisted statement under EXPLAIN, in a read-only transaction on the same database; it must return one plan.";

function statementFailure(error: unknown): CapacityNotAssessed {
  if (error instanceof CapacityPlanShapeError) {
    return capacityNotAssessed("The server's answer was not a single plan document, so it was discarded and nothing from it is kept.", `MEASURED: ${error.message}.`, RERUN, "not-observed");
  }
  const code = (error as { code?: unknown } | null)?.code;
  if (typeof code === "string" && /^[0-9A-Z]{5}$/.test(code)) {
    const meaning = SQLSTATE_MEANING[code];
    return capacityNotAssessed(
      `The server did not return a plan (SQLSTATE ${code}${meaning === undefined ? "" : `: ${meaning}`}).`,
      `MEASURED: the database answered SQLSTATE ${code}. Its message is not kept, because server messages quote statement values.`,
      RERUN,
      "not-observed",
    );
  }
  const kind = typeof code === "string" && /^[A-Z0-9_]+$/.test(code) ? code : error instanceof Error ? error.name : "unknown error";
  return capacityNotAssessed(`The plan statement did not complete (${kind}).`, "MEASURED: the database session failed before a plan came back; the error text is not kept.", RERUN, "not-observed");
}

type Send = (text: string, logged?: string) => Promise<readonly Record<string, unknown>[]>;

/** EXPLAIN ANALYZE executes the statement, so its three gates are checked here, directly above the one line that sends it. */
async function analyzePlan(send: Send, terms: CapacityPlanTerms, query: CapacityHotQuery, statement: CapacityAcceptedStatement, label: string): Promise<CapacityAnalyzeResult> {
  if (query.analyze === null) return Object.freeze({ status: "not-requested" });
  if (terms.analyzeAuthorization === null) {
    return Object.freeze({ status: "refused", reason: "The contract records no separate written approval for EXPLAIN ANALYZE, so the statement was not executed." });
  }
  if (statement.analyzeBlockers.length > 0) {
    return Object.freeze({
      status: "refused",
      reason: `The statement was not executed, because it is not proven read-only: it calls ${statement.analyzeBlockers.join(", ")}, outside the built-in functions known to change nothing.`,
    });
  }
  try {
    return Object.freeze({ status: "collected", authorization: "recorded", capture: capturePlan(await send(`EXPLAIN (ANALYZE, FORMAT JSON) ${query.sql}`, `EXPLAIN (ANALYZE, FORMAT JSON) ${label}`)) });
  } catch (error) {
    return statementFailure(error);
  }
}

async function collectPlan(session: CapacitySqlSession, terms: CapacityPlanTerms, query: CapacityHotQuery): Promise<CapacityPlanResult> {
  const statement = classifyCapacityStatement(query.sql);
  if (!statement.accepted) return Object.freeze({ id: query.id, status: "refused", refusal: statement.refusal, reason: `The statement was not sent: ${statement.reason}.`, statementsSent: 0 });

  const label = `<statement sha256:${statement.sha256.slice(0, 16)}>`;
  const statements: string[] = [];
  const send: Send = (text, logged = text) => {
    statements.push(logged);
    return session.query(text);
  };
  let explain: CapacityPlanCapture | null = null;
  let analyze: CapacityAnalyzeResult = Object.freeze({ status: "not-requested" });
  let failure: CapacityNotAssessed | null = null;
  try {
    await send("BEGIN TRANSACTION READ ONLY");
    try {
      await send(`SET LOCAL statement_timeout = ${terms.statementTimeoutMs}`);
      await send(`SET LOCAL lock_timeout = ${Math.min(terms.statementTimeoutMs, PLAN_LOCK_WAIT_MS)}`);
      const confirmed = await send("SHOW transaction_read_only");
      if (confirmed.length !== 1 || confirmed[0]?.transaction_read_only !== "on") {
        failure = capacityNotAssessed(
          "The server did not confirm a read-only transaction, so no plan statement was sent.",
          "MEASURED: SHOW transaction_read_only, read back after BEGIN TRANSACTION READ ONLY, did not answer `on`.",
          "Connect to the database port directly (a pooler can answer for a different session) and rerun; SHOW transaction_read_only must answer `on`.",
          "not-observed",
        );
      } else {
        explain = capturePlan(await send(`EXPLAIN (FORMAT JSON) ${query.sql}`, `EXPLAIN (FORMAT JSON) ${label}`));
        analyze = await analyzePlan(send, terms, query, statement, label);
      }
    } catch (error) {
      failure = statementFailure(error);
    } finally {
      await send("ROLLBACK");
    }
  } catch (error) {
    // BEGIN or ROLLBACK itself failed: the transaction's end is not confirmed, so nothing from it is reported as collected.
    failure = statementFailure(error);
  }

  if (failure !== null || explain === null) {
    return Object.freeze({ ...(failure ?? statementFailure(null)), id: query.id, sqlSha256: statement.sha256, statements: Object.freeze([...statements]) });
  }
  return Object.freeze({
    id: query.id,
    status: "collected",
    sqlSha256: statement.sha256,
    redactedSql: statement.redactedSql,
    statements: Object.freeze([...statements]),
    readOnly: Object.freeze({ transactionReadOnly: "on", statementTimeoutMs: terms.statementTimeoutMs, ended: "rollback" }),
    explain,
    analyze,
  });
}

/** One result per allowlisted hot query, in contract order: collected, refused before sending, or not assessed with the reason. */
export async function collectCapacityPlans(session: CapacitySqlSession, terms: CapacityPlanTerms): Promise<readonly CapacityPlanResult[]> {
  const results: CapacityPlanResult[] = [];
  for (const query of terms.hotQueries) results.push(await collectPlan(session, terms, query));
  return Object.freeze(results);
}

export class CapacityDatabaseRefusal extends Error {
  override readonly name = "CapacityDatabaseRefusal";
}

const SSL_MODES = ["allow", "prefer", "require", "verify-full"] as const;
type CapacitySslMode = (typeof SSL_MODES)[number];

interface CapacityDatabaseOptions {
  readonly host: string;
  readonly port: number;
  readonly database: string;
  readonly username: string;
  readonly password: string;
  readonly ssl: CapacitySslMode | false;
}

// Every refusal is one of these fixed sentences followed by the CONTRACT's database. Nothing read from
// the connection string is ever put into a message (288-S1-1): the URL parser ends the authority at
// the first `/` or `?`, so a password holding an unencoded `@` followed by either one lands in what
// the parser calls the host, the path or a query parameter's name. A refusal that quoted those to be
// helpful printed most of such a password to stdout, plans.json and evidence.json.
const DATABASE_REFUSALS = {
  notUri: "the connection string is not a URI",
  notPostgres: "the connection string is not a postgres:// or postgresql:// URI",
  parameter: `the connection string carries a query parameter other than sslmode, or an sslmode outside disable, ${SSL_MODES.join(", ")}`,
  encoding: "the connection string is not validly percent-encoded",
  noRole: "the connection string names no role, and the collector does not fall back to an ambient one",
  otherDatabase: "the connection string does not name the host, port and database the contract authorizes",
  serverDisagrees: "the server reports another database than the one the contract authorizes",
  hostNotDialedAsWritten: "the contract's database host holds a colon, comma or slash, which the database driver reads as something other than part of a host",
  hostNotCanonical: "the contract's database host is a numeric IPv4 address not written as four plain decimal numbers, or holds a space, control or non-ASCII character, which the system resolver and a reader of the contract can take for different addresses",
} as const;

function databaseRefusal(kind: keyof typeof DATABASE_REFUSALS, database: CapacityDatabaseIdentity): CapacityDatabaseRefusal {
  return new CapacityDatabaseRefusal(`${DATABASE_REFUSALS[kind]}; the contract authorizes ${database.host}:${database.port}/${database.name}`);
}

/**
 * Reads a connection URI into explicit driver options, and refuses it unless it names the database
 * the contract authorizes. The URI is never handed to the driver: postgres.js lets a URI's query
 * parameters override the session settings passed beside it, which would let
 * `?default_transaction_read_only=off` undo the read-only default set below.
 */
export function capacityDatabaseOptions(connectionString: string, database: CapacityDatabaseIdentity): CapacityDatabaseOptions {
  // postgres.js reads a `:` in a host as the start of a port, a `,` as a list and a `/` as a socket
  // path, so for such a host the check below would pass on one name and the driver dial another
  // (288-S1-2). The contract parser admits none of them; this holds for an identity built elsewhere.
  if (/[:,/]/.test(database.host)) throw databaseRefusal("hostNotDialedAsWritten", database);
  // GitLab #2344 (#2359's host check): a numeric host not written as four plain decimal numbers (0177.0.0.1, 127.1) or
  // one holding a Unicode look-alike is read as a different address by the resolver than by a reader of the contract.
  // The URL comparison below does not catch it: a postgres:// URL's host is not normalised, so it matches as written.
  if (refusedHosts([database.host]).length > 0) throw databaseRefusal("hostNotCanonical", database);

  let url: URL;
  try {
    url = new URL(connectionString);
  } catch {
    throw databaseRefusal("notUri", database);
  }
  if (url.protocol !== "postgres:" && url.protocol !== "postgresql:") throw databaseRefusal("notPostgres", database);

  let ssl: CapacitySslMode | false = false;
  for (const [name, value] of url.searchParams) {
    const mode = SSL_MODES.find((known) => known === value);
    if (name !== "sslmode" || (mode === undefined && value !== "disable")) throw databaseRefusal("parameter", database);
    ssl = mode ?? false;
  }

  let name: string;
  let username: string;
  let password: string;
  try {
    name = decodeURIComponent(url.pathname.slice(1));
    username = decodeURIComponent(url.username);
    password = decodeURIComponent(url.password);
  } catch {
    throw databaseRefusal("encoding", database);
  }
  if (username === "") throw databaseRefusal("noRole", database);

  const port = url.port === "" ? 5432 : Number(url.port);
  if (url.hostname.toLowerCase() !== database.host.toLowerCase() || port !== database.port || name !== database.name) throw databaseRefusal("otherDatabase", database);
  // The driver is given the contract's own host, not the text the connection string spelled it with.
  return Object.freeze({ host: database.host, port, database: name, username, password, ssl });
}

/**
 * A healthy open dials once. Two more allow for a connection dropped during login (a restart or a
 * failover under way); after the third nothing dials again.
 */
const OPEN_ATTEMPT_LIMIT = 3;
const CONNECT_TIMEOUT_SECONDS = 10;
/** Every attempt at its connect timeout. It ends an open the per-attempt limits did not, such as a server that logs in and then stops answering. */
const OPEN_DEADLINE_MS = OPEN_ATTEMPT_LIMIT * CONNECT_TIMEOUT_SECONDS * 1_000;

/** An error whose text is its code: once the connection string is in scope the CLI keeps only the code. */
const coded = (code: string): Error => Object.assign(new Error(code), { code });

/**
 * Opens the one connection the plan collector uses. Refuses (CapacityDatabaseRefusal) before dialing
 * when the URI is not the contract's database, and after connecting when the server reports another.
 * "Before dialing" holds because the host handed to the driver is the contract's own and is one the
 * driver dials as written: capacity-postgres.test.ts reads the driver's parsed host back for that.
 *
 * What it sends to the database host is bounded (288-S2-1): at most OPEN_ATTEMPT_LIMIT connections
 * for the whole session, each given CONNECT_TIMEOUT_SECONDS to connect and again to log in, and
 * `deadlineMs` for the open as a whole. On any failure the driver is torn down at once.
 */
export async function openCapacitySqlSession(connectionString: string, database: CapacityDatabaseIdentity, deadlineMs = OPEN_DEADLINE_MS): Promise<CapacitySqlSession> {
  const options = capacityDatabaseOptions(connectionString, database);
  // GitLab #2344: at least as strict as the operator's PGSSLMODE and PGSSLROOTCERT, by the rule the scan's own sessions
  // follow (requiredSessionTls). An unusable root certificate file (unreadable, empty or unparsable) is refused here,
  // before any socket.
  const dial = sessionDialer(requiredSessionTls(options.ssl));
  const { default: postgres } = await import("postgres");
  let connectionClosed = false;
  // postgres.js 3.4.9 redials with no delay and no limit while its first login is pending: a listener
  // that accepts and then closes took 14,040 connections in 20 s (MEASURED 2026-11-21). The driver
  // asks this function for every connection it opens, so the limit is held where it is counted.
  let attempts = 0;
  // Once the session is given up (any failure, the deadline, or close), nothing may dial and nothing
  // in flight may finish: tearing the driver down does not cancel a socket it is still waiting on, so
  // that dial could connect later, log in after "not assessed" was recorded, and hold the process
  // open (288-S3-1).
  let givenUp = false;
  const pendingDials = new Set<() => void>();
  // A dial that connected and was handed to the driver is destroyed too: the driver may not have
  // sent its login yet when it is told to stop.
  const dialed = new Set<Socket>();
  const giveUp = (): void => {
    givenUp = true;
    for (const cancel of [...pendingDials]) cancel();
    for (const socket of [...dialed]) socket.destroy();
  };
  const dialOnce = (): Promise<Socket> =>
    new Promise((resolve, reject) => {
      if (givenUp) {
        reject(coded("CONNECT_ABANDONED"));
        return;
      }
      if (attempts >= OPEN_ATTEMPT_LIMIT) {
        reject(coded("CONNECT_ATTEMPT_LIMIT"));
        return;
      }
      attempts += 1;
      // GitLab #2344: the socket is dialled by the scan's session dialler, which asks for the TLS the session requires and
      // refuses (SessionTlsRefused) before the startup message, and so before the password, when the server does not give it.
      // The driver's own connect timeout starts once it is handed a socket, so the dial has this one. Abandoning the
      // session aborts a dial still in flight, which destroys its socket.
      const abort = new AbortController();
      const cancel = (): void => abort.abort();
      pendingDials.add(cancel);
      dial({ host: options.host, port: options.port }, CONNECT_TIMEOUT_SECONDS, abort.signal).then(
        (socket) => {
          pendingDials.delete(cancel);
          if (givenUp) {
            socket.destroy();
            reject(coded("CONNECT_ABANDONED"));
            return;
          }
          dialed.add(socket);
          socket.once("close", () => dialed.delete(socket));
          resolve(socket);
        },
        (error: unknown) => {
          pendingDials.delete(cancel);
          reject(error);
        },
      );
    });
  const sql = postgres({
    ...options,
    // The dialled socket already carries the TLS, so the driver negotiates none of its own.
    ssl: false,
    max: 1,
    // `socket` is a postgres.js option its type declarations leave out.
    ...({ socket: dialOnce } as object),
    // Off, so that every statement in flight is one this module awaits. The driver's own pg_type read
    // is a promise it drops: tearing the connection down under it ends the process on an unhandled
    // rejection (MEASURED 2026-11-21: a listener that logs in and then stops answering).
    fetch_types: false,
    onnotice: () => {},
    onclose: () => {
      connectionClosed = true;
    },
    connect_timeout: CONNECT_TIMEOUT_SECONDS,
    // A reconnect resends these, so a dropped connection comes back read-only as well.
    connection: { application_name: "harvey-capacity-scan", default_transaction_read_only: true },
  });

  const open = async (): Promise<CapacitySqlSession> => {
    // `simple: false` selects the extended protocol; postgres.js would otherwise send a parameterless statement as a simple query.
    const extended = { simple: false } as { prepare?: boolean };
    // One statement first, to connect: with `fetch_types` off, postgres.js 3.4.9 never resolves
    // reserve() on a pool that has not connected yet (MEASURED 2026-11-21 against PostgreSQL 17.10).
    await sql.unsafe("select 1", [], extended);
    // A reserved connection is the same server session for every statement, so BEGIN and the EXPLAIN after it always land on the same one.
    const reserved = await sql.reserve();
    const query = async (text: string): Promise<readonly Record<string, unknown>[]> => {
      // postgres.js 3.4.9 writes to a reserved connection's socket after the server has closed it, and
      // that throws outside any promise and ends the process (MEASURED 2026-11-21: pg_terminate_backend
      // on the session, then one more statement). Refusing here keeps the failure a not-assessed plan.
      if (connectionClosed) throw Object.assign(new Error("the database connection closed"), { code: "CONNECTION_CLOSED" });
      return [...(await reserved.unsafe(text, [], extended))] as Record<string, unknown>[];
    };

    // GitLab #2263: named in pg_catalog, so PostgreSQL's own function answers the identity check, never a
    // public.current_database the target defines ahead of it on the search_path.
    const reported = (await query("select pg_catalog.current_database() as name"))[0]?.name;
    if (reported !== database.name) {
      reserved.release();
      throw databaseRefusal("serverDisagrees", database);
    }
    return {
      query,
      close: async () => {
        reserved.release();
        try {
          await sql.end({ timeout: 5 });
        } finally {
          giveUp();
        }
      },
    };
  };

  let deadline: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_resolve, reject) => {
    deadline = setTimeout(() => reject(coded("CONNECT_DEADLINE")), deadlineMs);
  });
  try {
    return await Promise.race([open(), expired]);
  } catch (error) {
    // Whatever failed, the driver has nothing left to finish: it is torn down at once, not drained,
    // and a dial it still has in flight is destroyed.
    giveUp();
    await sql.end({ timeout: 0 });
    throw error;
  } finally {
    clearTimeout(deadline);
  }
}

import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { loadEffectiveAuthorization } from "./scan/supabase-authorization.js";
import type { CoverageClass } from "./findings.js";
import type { ExposureFacts } from "./pii-protection-review.js";
import { PROTECTION_CHECK_IDS, type ProtectionCheck } from "./pii-protection-review-evidence.js";

interface InventoryColumn {
  table_schema: string;
  table_name: string;
  column_name: string;
  data_type: string;
  relation_kind: string;
}
interface SchemaInventory {
  schema: string;
  status: "examined" | "not-selected" | "unavailable";
  relations: number | null;
  columns: number | null;
  reason: string;
}
/**
 * GitLab #2983: the scope the live tier examined, as data, so the coverage ledger reads a verdict and not a
 * phrase. `allowlistSource` is "operator" only when the operator named the product schemas; every other run
 * (no allowlist) is "default". `failedQueries` counts catalog reads that failed or returned an unsupported
 * shape; `apiConfigurationKnown` is false when no exposed-schema list could be read.
 */
interface ProtectionScopeVerdict {
  schemaVersion: 1;
  allowlistSource: "default" | "operator";
  schemas: { schema: string; status: SchemaInventory["status"]; relations: number | null; columns: number | null }[];
  failedQueries: number;
  apiConfigurationKnown: boolean;
  /** GitLab #3099: each protection check's result, when the run gathered them (src/pii-protection-review-evidence.ts). */
  checks?: { id: ProtectionCheck["id"]; state: ProtectionCheck["state"]; examined: number; flagged: number }[];
}
const VERDICT_KEYS = ["allowlistSource", "apiConfigurationKnown", "failedQueries", "schemaVersion", "schemas"];
const VERDICT_KEYS_WITH_CHECKS = ["allowlistSource", "apiConfigurationKnown", "checks", "failedQueries", "schemaVersion", "schemas"];
const SCHEMA_KEYS = ["columns", "relations", "schema", "status"];
const CHECK_KEYS = ["examined", "flagged", "id", "state"];
const CHECK_STATES: readonly string[] = ["examined", "partial", "not-applicable", "not-requested", "not-supplied", "not-run"];

/**
 * The verdict from the structured scope file pii-classify writes (`--scope-out`, written with JSON.stringify, so a
 * client-controlled string in it is data and never frames a record). Anything but exactly this version-1 shape, with
 * no extra key, is undefined: an unreadable verdict is an absent one.
 */
export function readProtectionScopeVerdict(value: unknown): ProtectionScopeVerdict | undefined {
  const exactKeys = (record: object, keys: string[]): boolean => JSON.stringify(Object.keys(record).sort()) === JSON.stringify(keys);
  const nullableCount = (n: unknown): boolean => n === null || (typeof n === "number" && Number.isSafeInteger(n) && n >= 0);
  if (typeof value !== "object" || value === null || Array.isArray(value) || !(exactKeys(value, VERDICT_KEYS) || exactKeys(value, VERDICT_KEYS_WITH_CHECKS))) return undefined;
  const v = value as Record<string, unknown>;
  const checksOk = v.checks === undefined || (Array.isArray(v.checks) && v.checks.length === PROTECTION_CHECK_IDS.length
    && PROTECTION_CHECK_IDS.every((id, i) => {
      const row = (v.checks as unknown[])[i];
      return typeof row === "object" && row !== null && !Array.isArray(row) && exactKeys(row, CHECK_KEYS) && (row as Record<string, unknown>).id === id
        && CHECK_STATES.includes((row as Record<string, unknown>).state as string) && nullableCount((row as Record<string, unknown>).examined) && (row as Record<string, unknown>).examined !== null
        && nullableCount((row as Record<string, unknown>).flagged) && (row as Record<string, unknown>).flagged !== null;
    }));
  const ok = v.schemaVersion === 1 && (v.allowlistSource === "default" || v.allowlistSource === "operator") && typeof v.apiConfigurationKnown === "boolean"
    && typeof v.failedQueries === "number" && Number.isSafeInteger(v.failedQueries) && v.failedQueries >= 0
    && Array.isArray(v.schemas) && v.schemas.length > 0
    && v.schemas.every((row: unknown) => typeof row === "object" && row !== null && !Array.isArray(row) && exactKeys(row, SCHEMA_KEYS)
      && typeof (row as Record<string, unknown>).schema === "string" && ["examined", "not-selected", "unavailable"].includes((row as Record<string, unknown>).status as string)
      && nullableCount((row as Record<string, unknown>).relations) && nullableCount((row as Record<string, unknown>).columns));
  return ok && checksOk ? (v as unknown as ProtectionScopeVerdict) : undefined;
}

/**
 * True only when the verdict shows the whole authorized population was examined: no failed read, a known API
 * configuration, no unavailable schema, every selected schema examined, and, for a DEFAULT allowlist, no column
 * left unexamined (an unknown column count is unexamined). An operator-supplied allowlist scoped the population
 * on purpose, so its unselected schemas do not make the row partial. An absent verdict is not complete.
 */
export function protectionScopeComplete(verdict: ProtectionScopeVerdict | undefined): boolean {
  if (!verdict || verdict.failedQueries > 0 || !verdict.apiConfigurationKnown) return false;
  if (verdict.schemas.some((row) => row.status === "unavailable")) return false;
  if (!verdict.schemas.some((row) => row.status === "examined")) return false;
  return verdict.allowlistSource === "operator" || verdict.schemas.every((row) => row.status === "examined" || row.columns === 0);
}

/**
 * What the protection review does to the M10 row (GitLab #3037), from the verdict the live tier measured. A read that
 * failed or a schema that could not be reached is a population that was not assessed; schemas the operator's allowlist
 * left out are scope this run left out; a review that examined everything it was asked to states its method limits only.
 */
export function protectionScopeClass(verdict: ProtectionScopeVerdict | undefined): { coverageClass: CoverageClass; leftOutSchemas: number } {
  const leftOut = verdict?.schemas.filter((row) => row.status === "not-selected" && row.columns !== 0).length ?? 0;
  if (!protectionScopeComplete(verdict)) return { coverageClass: "core-not-run", leftOutSchemas: leftOut };
  return { coverageClass: verdict!.allowlistSource === "operator" && leftOut > 0 ? "optional-scope" : "method-limit", leftOutSchemas: leftOut };
}

interface ProtectionCatalog {
  verdict: ProtectionScopeVerdict;
  columns: InventoryColumn[];
  schemas: SchemaInventory[];
  facts: ExposureFacts;
  detail: string;
  limitations: string[];
}
type Query = (sql: string, parameters?: string[]) => Promise<Record<string, unknown>[]>;
export interface ProtectionCatalogOptions {
  schemas: string[];
  schemaSource: string;
  /** "operator" only when the operator named the schemas; anything else is read as the default allowlist. */
  allowlistSource?: "default" | "operator";
  exposedSchemas?: string[];
  sourceRoot?: string;
  boundaryManifest?: string;
}

// GitLab #2271 — every function, operator, type and relation below is named in pg_catalog, as the scan's own SQL is
// (GitLab #2229, #2263): the client's database sets the session's search_path (a role or database default), and a
// public.pg_class view, a public.count or a public.= ahead of pg_catalog's would answer in its place, changing the M10
// data map and running the target's code as the scanning role. `IN (...)` is written as `= any (array[...])` so its
// operator can be named. The rule is checked over every statement this file and tools/pii-classify.mjs send
// (src/scan/supabase.test.ts, "the scan's own SQL names nothing through search_path").
const RELATION_KINDS = "c.relkind operator(pg_catalog.=) any (array['r','p','v','m','f']::pg_catalog.\"char\"[])";
const NOT_SYSTEM_SCHEMA = "n.nspname operator(pg_catalog.<>) 'information_schema' AND n.nspname operator(pg_catalog.!~) '^pg_'";
const SCHEMAS = `/* harvey-m10-schemas-v1 */
SELECT n.nspname AS schema, pg_catalog.count(DISTINCT c.oid)::pg_catalog.int4 AS relations,
 pg_catalog.count(a.attnum)::pg_catalog.int4 AS columns
FROM pg_catalog.pg_namespace n
LEFT JOIN pg_catalog.pg_class c ON c.relnamespace operator(pg_catalog.=) n.oid AND ${RELATION_KINDS}
LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid operator(pg_catalog.=) c.oid AND a.attnum operator(pg_catalog.>) 0 AND NOT a.attisdropped
WHERE ${NOT_SYSTEM_SCHEMA}
GROUP BY n.nspname ORDER BY n.nspname`;
// format_type writes a type with its schema when the search_path does not find that type first, so a target's own
// `text` type ahead of pg_catalog turned `text` into `pg_catalog.text`, which the classifier's type checks do not read
// as text (MEASURED 2026-11-29 on PGlite: a free-text column lost its review flag). The pg_catalog prefix is removed,
// which gives the name format_type writes under a default search_path.
const COLUMNS = `/* harvey-m10-columns-v1 */
SELECT n.nspname AS table_schema, c.relname AS table_name, a.attname AS column_name,
 pg_catalog.regexp_replace(pg_catalog.format_type(a.atttypid,a.atttypmod), '^pg_catalog\\.', '') AS data_type, c.relkind AS relation_kind
FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_class c ON c.relnamespace operator(pg_catalog.=) n.oid
JOIN pg_catalog.pg_attribute a ON a.attrelid operator(pg_catalog.=) c.oid AND a.attnum operator(pg_catalog.>) 0 AND NOT a.attisdropped
WHERE n.nspname operator(pg_catalog.=) $1 AND ${RELATION_KINDS}
ORDER BY c.relname,a.attnum`;
const LABELS = `/* harvey-m10-encryption-config-v1 */
SELECT n.nspname AS schema,c.relname AS relation,a.attname AS column,s.provider,
 (s.label operator(pg_catalog.~*) '^ENCRYPT[[:space:]]+WITH[[:space:]]+KEY') AS encryption_configured
FROM pg_catalog.pg_seclabel s JOIN pg_catalog.pg_class c ON s.classoid operator(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass AND s.objoid operator(pg_catalog.=) c.oid
JOIN pg_catalog.pg_namespace n ON c.relnamespace operator(pg_catalog.=) n.oid
JOIN pg_catalog.pg_attribute a ON a.attrelid operator(pg_catalog.=) c.oid AND a.attnum operator(pg_catalog.=) s.objsubid
WHERE s.provider operator(pg_catalog.=) 'pgsodium' AND ${NOT_SYSTEM_SCHEMA}`;
const API_CONFIG = "/* harvey-m10-api-config-v1 */ SELECT pg_catalog.current_setting('pgrst.db_schemas',true) AS schemas";

function failure(label: string): string {
  return `${label} unavailable: query failed or returned an unsupported shape; no absence or clean result is inferred. Falsifier: rerun the named read-only catalog query with complete catalog visibility. Next step: provide its non-secret output and access scope.`;
}
function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}
function isColumn(value: Record<string, unknown>): value is Record<string, unknown> & InventoryColumn {
  return ["table_schema", "table_name", "column_name", "data_type", "relation_kind"].every((field) => typeof value[field] === "string" && value[field] !== "");
}
export function reviewSourceEncryptionBoundaries(options: Pick<ProtectionCatalogOptions, "sourceRoot" | "boundaryManifest">): string {
  const prefix = "Source encryption boundaries";
  if (!options.boundaryManifest) return `${prefix} unassessed: no reviewed source-reference manifest supplied. Falsifier: supply --source-root and --encryption-boundaries with schema/table/column/path/sha256/line references. Next step: review all relevant write, read and decrypt paths using synthetic inputs.`;
  try {
    if (!options.sourceRoot) throw new Error("source root required");
    const root = realpathSync.native(options.sourceRoot);
    const raw: unknown = JSON.parse(readFileSync(options.boundaryManifest, "utf8"));
    if (!Array.isArray(raw) || raw.length === 0 || raw.length > 1000) throw new Error("unsupported manifest");
    const refs = raw.map((item: unknown) => {
      if (typeof item !== "object" || item === null) throw new Error("invalid reference");
      const r = item as Record<string, unknown>;
      if (!["schema", "table", "column", "path", "sha256"].every((key) => typeof r[key] === "string" && r[key] !== "") || !Number.isSafeInteger(r.line) || Number(r.line) < 1) throw new Error("invalid reference");
      const path = r.path as string;
      const digest = r.sha256 as string;
      if (isAbsolute(path) || !/^[a-f0-9]{64}$/.test(digest)) throw new Error("invalid source identity");
      const file = realpathSync.native(resolve(root, path));
      const rel = relative(root, file);
      if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) throw new Error("source escapes root");
      const bytes = readFileSync(file);
      if (createHash("sha256").update(bytes).digest("hex") !== digest || Number(r.line) > bytes.toString("utf8").split(/\r?\n/).length) throw new Error("source reference mismatch");
      return `${r.schema}.${r.table}.${r.column} at ${path}:${r.line} sha256=${digest}`;
    });
    return `${prefix}: ${refs.length} source reference(s) checked against file bytes: ${refs.join("; ")}. This verifies reference integrity, not cryptographic behavior, key management or complete path coverage. Falsifier for unassessed behavior: a reviewed write/read/decrypt trace and paired synthetic runtime controls. Next step: review each referenced path and enumerate bypasses; a declaration or encryption API name alone is insufficient.`;
  } catch {
    return `${prefix} unassessed: supplied references were invalid, unreadable, outside the source root, or did not match file bytes. Falsifier: valid root-contained references with matching SHA-256 and line bounds. Next step: refresh the non-secret source-reference manifest.`;
  }
}

/** Catalog-only inventory. Query failures remain visible, including partial schema failures. */
export async function loadProtectionCatalog(query: Query, options: ProtectionCatalogOptions): Promise<ProtectionCatalog> {
  const selected = [...new Set(options.schemas.map((s) => s.trim()).filter(Boolean))];
  if (!selected.length) throw new Error("M10 requires at least one authorized product schema");
  const limitations: string[] = [];
  let failedQueries = 0;
  const failed = (label: string): string => { failedQueries += 1; return failure(label); };
  const schemas: SchemaInventory[] = [];
  let catalog: Record<string, unknown>[] | undefined;
  try {
    catalog = await query(SCHEMAS);
    if (!Array.isArray(catalog) || catalog.some((r) => typeof r.schema !== "string" || !count(r.relations) || !count(r.columns)) || new Set(catalog.map((r) => r.schema)).size !== catalog.length) throw new Error("invalid schema catalog");
  } catch { catalog = undefined; limitations.push(failed("pg_namespace/pg_class/pg_attribute schema census")); }
  const columns: InventoryColumn[] = [];
  for (const schema of selected) {
    const observed = catalog?.find((r) => r.schema === schema);
    if (catalog && !observed) {
      schemas.push({ schema, status: "unavailable", relations: null, columns: null, reason: "Selected schema was not found in the catalog; no inventory was performed." });
      continue;
    }
    try {
      const rows = await query(COLUMNS, [schema]);
      if (!rows.every(isColumn) || rows.some((r) => r.table_schema !== schema) || (observed && rows.length !== observed.columns) || new Set(rows.map((r) => JSON.stringify([r.table_name, r.column_name]))).size !== rows.length) throw new Error("incomplete column inventory");
      columns.push(...rows);
      schemas.push({ schema, status: "examined", relations: observed ? observed.relations as number : new Set(rows.map((r) => r.table_name)).size, columns: rows.length, reason: "Catalog names/types examined; no relation rows queried." });
    } catch {
      schemas.push({ schema, status: "unavailable", relations: observed ? observed.relations as number : null, columns: observed ? observed.columns as number : null, reason: failed(`Column inventory for ${schema}`) });
    }
  }
  for (const row of catalog ?? []) {
    if (!selected.includes(row.schema as string)) schemas.push({ schema: row.schema as string, status: "not-selected", relations: row.relations as number, columns: row.columns as number, reason: "Outside the configured authorized product-schema allowlist; names/types and protection were not assessed." });
  }
  let exposed = options.exposedSchemas?.map((s) => s.trim()).filter(Boolean);
  let configuration = "operator-supplied --exposed-schemas / PII_EXPOSED_SCHEMAS (not independently verified against the API deployment)";
  if (exposed === undefined) {
    try {
      const rows = await query(API_CONFIG);
      const setting = rows[0]?.schemas;
      if (typeof setting !== "string" || !setting.trim()) throw new Error("unavailable API setting");
      exposed = setting.split(",").map((s) => s.trim()).filter(Boolean);
      configuration = "database current_setting('pgrst.db_schemas',true); external PostgREST configuration/reloads remain unverified";
    } catch { limitations.push("API schema configuration unassessed: no explicit list or readable pgrst.db_schemas setting. Falsifier: supply the deployed API schema list and its provenance. Next step: provide --exposed-schemas or PII_EXPOSED_SCHEMAS from deployment configuration."); }
  }
  const authorization = await loadEffectiveAuthorization((text) => query(text), exposed);
  if (!authorization.tables.length) limitations.push(failed("Effective column authorization"));
  const selectedTables = authorization.tables.filter((t) => selected.includes(t.schema));
  const conditional = selectedTables.flatMap((t) => t.columns).filter((c) => c.principals.some((p) => p.read === "conditional")).length;
  if (conditional) limitations.push(`${conditional} table column(s) have conditional row policies; the caller-dependent policy check below classifies what each predicate reads about the caller, and whether a predicate isolates every row remains a review question. Falsifier: paired allowed/denied synthetic role/context queries. Next step: review policy predicates with the application authorization owner.`);
  const unsupported = columns.filter((c) => !["r", "p"].includes(c.relation_kind));
  if (unsupported.length) limitations.push(`${unsupported.length} column(s) belong to views, materialized views or foreign tables; the view check below reports each view's security mode, owner and client readers, and what a foreign table reads remotely is outside the catalog. Falsifier: traced underlying grants and synthetic caller controls. Next step: review these relation definitions.`);
  let encryption = "";
  try {
    const rows = await query(LABELS);
    if (!rows.every((r) => ["schema", "relation", "column", "provider"].every((key) => typeof r[key] === "string") && typeof r.encryption_configured === "boolean")) throw new Error("unsupported labels");
    const observed = rows.filter((r) => selected.includes(r.schema as string) && r.encryption_configured);
    encryption = `pg_seclabel pgsodium encryption configuration observed for ${observed.length} selected column(s)${observed.length ? `: ${observed.map((r) => `${r.schema}.${r.relation}.${r.column}`).join(", ")}` : ""}. Labels are configuration evidence, not proof of write coverage or safe decrypted views; absence does not establish plaintext.`;
  } catch { encryption = failed("pg_seclabel encryption configuration"); }
  limitations.push(reviewSourceEncryptionBoundaries(options));
  const examined = schemas.filter((s) => s.status === "examined");
  const unexamined = schemas.filter((s) => s.status !== "examined");
  const total = (rows: SchemaInventory[], key: "relations" | "columns") => rows.some((r) => r[key] === null) ? "unknown" : String(rows.reduce((n, r) => n + r[key]!, 0));
  const detail = [
    `Authorized product schemas: ${selected.join(", ")} (${options.schemaSource}).`,
    `Inventory: examined ${examined.length} schema(s), ${total(examined, "relations")} relation(s), ${total(examined, "columns")} column(s); unexamined ${catalog ? unexamined.length : "unknown"} schema(s), ${catalog ? total(unexamined, "relations") : "unknown"} relation(s), ${catalog ? total(unexamined, "columns") : "unknown"} column(s).`,
    ...schemas.map((s) => `${s.schema}: ${s.status}, relations=${s.relations ?? "unknown"}, columns=${s.columns ?? "unknown"}. ${s.reason}`),
    `API schemas: ${exposed?.join(", ") ?? "unknown"}; provenance: ${exposed ? configuration : "unavailable"}.`,
    `Effective access: pg_catalog role membership, schema USAGE, exact column/table SELECT, RLS policies, owners, FORCE and BYPASSRLS; ${selectedTables.length} selected table(s).`,
    encryption,
    ...limitations,
  ].join(" ");
  return {
    verdict: {
      schemaVersion: 1, allowlistSource: options.allowlistSource === "operator" ? "operator" : "default",
      schemas: schemas.map((s) => ({ schema: s.schema, status: s.status, relations: s.relations, columns: s.columns })),
      failedQueries, apiConfigurationKnown: exposed !== undefined,
    },
    columns, schemas, limitations, detail,
    facts: {
      exposedSchemas: exposed ?? [], autoExposedTables: [], apiConfigurationKnown: exposed !== undefined,
      columnAccess: selectedTables.flatMap((t) => t.columns.map((c) => ({ schema: t.schema, table: t.name, column: c.name, principals: c.principals }))),
      provenance: "read-only pg_catalog effective authorization; " + (exposed ? configuration : "API configuration unavailable"),
    },
  };
}

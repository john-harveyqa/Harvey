// Minimal ambient types for pii-classify.mjs's exported surface, so TS callers (e.g.
// src/cli/dry-run.ts) can import it under strict mode without an implicit-any error.
// Keep in sync with the JSDoc in pii-classify.mjs — this file has no runtime effect.

export interface ClassifyResult {
  infotype: string;
  category: "PII" | "SENSITIVE_PII" | "PHI" | "PCI" | "SECRET";
  confidence: "high" | "medium" | "low";
}

export interface ColumnInfo {
  table_schema?: string;
  table_name: string;
  column_name: string;
  data_type?: string;
}

export interface TableDataMapEntry {
  schema?: string;
  table?: string;
  columns: ({ column: string } & ClassifyResult)[];
  infotypes: string[];
  categories: string[];
  severityScore: number;
  severity: "Critical" | "High" | "Medium" | "Low" | "Info";
  phi: boolean;
  pci: boolean;
  secret: boolean;
}

export function classifyColumn(column: string, sqlType?: string, tableName?: string): ClassifyResult | null;
export function buildDataMap(
  columns: ColumnInfo[],
  resolve?: (col: ColumnInfo) => ClassifyResult | null,
): Record<string, TableDataMapEntry>;
export function classifyMigrationSql(sql: string): {
  columns: ColumnInfo[];
  dataMap: Record<string, TableDataMapEntry>;
  unknownType: ColumnInfo[];
};
/** One finding per table that holds a classified column: the free tier's rows and the live tier's. */
export function dataMapToFindings(dataMap: Record<string, TableDataMapEntry>, options: { tier: "schema" | "live" }): import("../src/findings.js").Finding[];
export function classifyPrismaSchema(schema: string): { columns: ColumnInfo[]; dataMap: Record<string, TableDataMapEntry> };
export function gatherProtectionFacts(
  sql: { unsafe: (query: string, parameters?: string[]) => Promise<Record<string, unknown>[]> },
  options?: import("../src/pii-protection-review-catalog.js").ProtectionCatalogOptions,
): ReturnType<typeof import("../src/pii-protection-review-catalog.js").loadProtectionCatalog>;
/** GitLab #3099: the protection checks; `sql` is a postgres.js client (`begin` opens the transaction each check reads in). */
export function gatherProtectionEvidence(
  sql: { begin: <T>(body: (tx: { unsafe: (query: string, parameters?: string[]) => Promise<Record<string, unknown>[]> }) => Promise<T>) => Promise<T> },
  options: Parameters<typeof import("../src/pii-protection-review-evidence.js").loadProtectionEvidence>[1],
): ReturnType<typeof import("../src/pii-protection-review-evidence.js").loadProtectionEvidence>;
/** GitLab #3099: the live run's tail on a signed-in postgres.js-shaped session, reading this process's arguments and environment. */
export function inventoryOnSession(sql: {
  unsafe: (query: string, parameters?: string[]) => Promise<Record<string, unknown>[]>;
  begin: <T>(body: (tx: { unsafe: (query: string, parameters?: string[]) => Promise<Record<string, unknown>[]> }) => Promise<T>) => Promise<T>;
}): Promise<{ complete: boolean }>;
// GitLab #2271: the live run's statements, read by the search_path guard (src/scan/supabase.test.ts).
export const CONNECT_CHECK_SQL: string;
/** `sql` is a postgres.js client: called with a name it is the identifier helper, as a tag it sends the statement. */
export function makeLiveSampler(
  sql: (first: unknown, ...values: unknown[]) => unknown,
  columns: ColumnInfo[],
): (table: string, column: string, cap: number) => Promise<unknown[]>;

// GitLab #3002 — the scope receipt an M2 dynamic pass carries, and the one rule that lets run-audit read M2 as `ran`.
//
// Before this, the recorded M2 pass named no scope: run-audit could not tell a PostgREST-only replay from a run that
// also drove the application's routes, the storage door and every attack suite, so every recorded pass read partial.
// dynamic-validate already builds that enumeration (the scope ledger of src/pentest/scope-ledger.ts, one row per
// surface or identity class with probed / not probed / not applicable). The receipt is that ledger's statuses, written
// into the pass file by Harvey's own CLI under the operator's artifacts folder, never under the audited tree.
//
// run-audit decides from the receipt alone, and fails closed: the receipt must have exactly this shape, every project it
// names must have stood up at full coverage, every surface family below must be present, and no row may be "not probed".
// Anything else keeps the row partial and names each surface that was not probed.

import type { ScopeRow, ScopeRowStatus } from "./pentest/scope-ledger.js";

export type M2ScopeCoverage = "full" | "postgrest-only" | "none";

export interface M2ScopeProject {
  /** The Supabase project (a monorepo has several); a single-project target carries its folder name. */
  label: string;
  coverage: M2ScopeCoverage;
  /** What each row said at the end of the run. The detail is kept for a row that was not probed: it is the reason. */
  rows: { surface: string; status: ScopeRowStatus; detail?: string }[];
}

export interface M2ScopeReceiptV1 {
  version: 1;
  projects: M2ScopeProject[];
}

// Surface families every complete M2 run accounts for. A row is matched on the start of its surface text (the ledger
// words them), so a receipt that leaves one out is incomplete, not complete-by-omission.
export const M2_REQUIRED_SURFACES: readonly { family: string; prefix: string }[] = [
  { family: "unauthenticated identity", prefix: "identity: unauthenticated" },
  { family: "tenant A identity", prefix: "identity: tenant a" },
  { family: "tenant B identity", prefix: "identity: tenant b" },
  { family: "PostgREST door", prefix: "postgrest" },
  { family: "GraphQL door", prefix: "pg_graphql" },
  { family: "Realtime door", prefix: "realtime" },
  { family: "Storage door", prefix: "storage /storage/v1" },
  { family: "application HTTP routes", prefix: "app http routes" },
  { family: "data residue after deletion", prefix: "data residue" },
  { family: "concurrency", prefix: "concurrency" },
  { family: "business-logic abuse", prefix: "business-logic" },
  { family: "file upload", prefix: "file-upload" },
  { family: "webhook replay", prefix: "webhook replay" },
  { family: "active exploitation", prefix: "active exploitation" },
];

const STATUSES: readonly string[] = ["probed", "not probed", "not applicable"];
const COVERAGES: readonly string[] = ["full", "postgrest-only", "none"];
const MAX_TEXT = 4000;

const isPlain = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
const hasExactKeys = (value: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): boolean => {
  const keys = Object.keys(value);
  return required.every((k) => keys.includes(k)) && keys.every((k) => required.includes(k) || optional.includes(k));
};

export function buildM2ScopeProject(label: string, coverage: M2ScopeCoverage, rows: readonly ScopeRow[]): M2ScopeProject {
  return {
    label,
    coverage,
    rows: rows.map((r) => ({ surface: r.surface, status: r.status, ...(r.status === "not probed" ? { detail: r.detail.slice(0, MAX_TEXT) } : {}) })),
  };
}

/** Exact-shape read of a receipt. Anything that is not exactly version 1 with these keys reads as absent. */
export function readM2ScopeReceipt(value: unknown): M2ScopeReceiptV1 | undefined {
  if (!isPlain(value) || !hasExactKeys(value, ["version", "projects"]) || value.version !== 1) return undefined;
  if (!Array.isArray(value.projects) || value.projects.length === 0) return undefined;
  const projects: M2ScopeProject[] = [];
  for (const raw of value.projects) {
    if (!isPlain(raw) || !hasExactKeys(raw, ["label", "coverage", "rows"])) return undefined;
    if (typeof raw.label !== "string" || !raw.label.trim() || raw.label.length > MAX_TEXT) return undefined;
    if (typeof raw.coverage !== "string" || !COVERAGES.includes(raw.coverage)) return undefined;
    if (!Array.isArray(raw.rows)) return undefined;
    const rows: M2ScopeProject["rows"] = [];
    for (const r of raw.rows) {
      if (!isPlain(r) || !hasExactKeys(r, ["surface", "status"], ["detail"])) return undefined;
      if (typeof r.surface !== "string" || !r.surface.trim() || r.surface.length > MAX_TEXT) return undefined;
      if (typeof r.status !== "string" || !STATUSES.includes(r.status)) return undefined;
      if (r.detail !== undefined && (typeof r.detail !== "string" || r.detail.length > MAX_TEXT)) return undefined;
      rows.push({ surface: r.surface, status: r.status as ScopeRowStatus, ...(typeof r.detail === "string" ? { detail: r.detail } : {}) });
    }
    projects.push({ label: raw.label, coverage: raw.coverage as M2ScopeCoverage, rows });
  }
  return { version: 1, projects };
}

export interface M2ScopeVerdict {
  complete: boolean;
  /** Each thing that was not examined, written for the client. Empty exactly when `complete`. */
  gaps: string[];
}

const trimDetail = (detail: string | undefined): string => {
  const text = (detail ?? "no reason recorded").replace(/\s+/g, " ").trim();
  return text.length > 320 ? `${text.slice(0, 317)}...` : text;
};

/** The one rule: complete only when every project stood up in full and every required surface was probed or not applicable. */
export function m2ScopeVerdict(receipt: M2ScopeReceiptV1 | undefined): M2ScopeVerdict {
  if (!receipt) {
    return { complete: false, gaps: ["the recorded pass carries no valid scope receipt, so it does not say which surfaces were exercised"] };
  }
  const gaps: string[] = [];
  const several = receipt.projects.length > 1;
  for (const project of receipt.projects) {
    const where = several ? `Project ${project.label}: ` : "";
    if (project.coverage !== "full") {
      gaps.push(`${where}the stack was stood up at ${project.coverage === "none" ? "no" : "database-only"} coverage, so the application's own routes were not exercised`);
    }
    for (const { family, prefix } of M2_REQUIRED_SURFACES) {
      const matching = project.rows.filter((r) => r.surface.toLowerCase().startsWith(prefix));
      if (matching.length === 0) {
        gaps.push(`${where}${family}: the run recorded nothing for it`);
        continue;
      }
      for (const row of matching) {
        if (row.status === "not probed") gaps.push(`${where}${row.surface}: not probed. ${trimDetail(row.detail)}`);
      }
    }
    // A row outside the required families still counts when it says "not probed": the ledger adds surfaces over time.
    for (const row of project.rows) {
      const required = M2_REQUIRED_SURFACES.some(({ prefix }) => row.surface.toLowerCase().startsWith(prefix));
      if (!required && row.status === "not probed") gaps.push(`${where}${row.surface}: not probed. ${trimDetail(row.detail)}`);
    }
  }
  return { complete: gaps.length === 0, gaps };
}

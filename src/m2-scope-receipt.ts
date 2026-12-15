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

// This module imports nothing: audit-pass-artifact.ts imports its types, and the source-text walk (src/evidence-source-text.test.ts)
// follows every import of a pass writer into the scan code.
type ScopeRowStatus = "probed" | "not probed" | "not applicable";

export type M2ScopeCoverage = "full" | "postgrest-only" | "none";

export interface M2ScopeProject {
  /** The Supabase project (a monorepo has several); a single-project target carries its folder name. */
  label: string;
  coverage: M2ScopeCoverage;
  /** What each row said at the end of the run. Only the surface and its status are kept: the reason is Harvey's own wording, below. */
  rows: { surface: string; status: ScopeRowStatus }[];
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
// A project label is a folder name Harvey wrote; it is printed, so only a plain path-like name is accepted.
const PROJECT_LABEL = /^[A-Za-z0-9][A-Za-z0-9._@/ -]{0,119}$/;

const isPlain = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
const hasExactKeys = (value: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): boolean => {
  const keys = Object.keys(value);
  return required.every((k) => keys.includes(k)) && keys.every((k) => required.includes(k) || optional.includes(k));
};

export function buildM2ScopeProject(label: string, coverage: M2ScopeCoverage, rows: readonly { surface: string; status: ScopeRowStatus }[]): M2ScopeProject {
  return {
    label,
    coverage,
    rows: rows.map((r) => ({ surface: r.surface, status: r.status })),
  };
}

/** Exact-shape read of a receipt. Anything that is not exactly version 1 with these keys reads as absent. */
export function readM2ScopeReceipt(value: unknown): M2ScopeReceiptV1 | undefined {
  if (!isPlain(value) || !hasExactKeys(value, ["version", "projects"]) || value.version !== 1) return undefined;
  if (!Array.isArray(value.projects) || value.projects.length === 0) return undefined;
  const projects: M2ScopeProject[] = [];
  for (const raw of value.projects) {
    if (!isPlain(raw) || !hasExactKeys(raw, ["label", "coverage", "rows"])) return undefined;
    if (typeof raw.label !== "string" || !PROJECT_LABEL.test(raw.label)) return undefined;
    if (typeof raw.coverage !== "string" || !COVERAGES.includes(raw.coverage)) return undefined;
    if (!Array.isArray(raw.rows)) return undefined;
    const rows: M2ScopeProject["rows"] = [];
    for (const r of raw.rows) {
      if (!isPlain(r) || !hasExactKeys(r, ["surface", "status"])) return undefined;
      if (typeof r.surface !== "string" || !r.surface.trim() || r.surface.length > MAX_TEXT) return undefined;
      if (typeof r.status !== "string" || !STATUSES.includes(r.status)) return undefined;
      rows.push({ surface: r.surface, status: r.status as ScopeRowStatus,  });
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

// What a reader of the pass file may put in front of a client is Harvey's own wording, chosen here by surface family, and never
// text the file holds, so a forged or client-written pass gets no sentence of its own into the report. The per-unit reasons are in
// the pass's own M2-*-COVERAGE findings, which the report carries.
const NOT_PROBED = "not probed on this run; the pass's M2-*-COVERAGE findings give the reason for each unit";
const OTHER_SURFACES: readonly { prefix: string; label: string }[] = [
  { prefix: "storage object seeding", label: "storage object seeding (no object landed for the storage probe to read)" },
  { prefix: "identity: service account", label: "service account / API token identity" },
  { prefix: "identity: invitation", label: "invitation-state identity" },
  { prefix: "identity: public share", label: "public share link identity" },
  { prefix: "identity: guest", label: "guest / cross-org collaborator identity" },
  { prefix: "identity: admin", label: "admin identity" },
];
const otherLabel = (surface: string): string => OTHER_SURFACES.find(({ prefix }) => surface.toLowerCase().startsWith(prefix))?.label ?? "an additional surface the run listed";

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
        if (row.status === "not probed") gaps.push(`${where}${family}: ${NOT_PROBED}`);
      }
    }
    // A row outside the required families still counts when it says "not probed": the ledger adds surfaces over time.
    for (const row of project.rows) {
      const required = M2_REQUIRED_SURFACES.some(({ prefix }) => row.surface.toLowerCase().startsWith(prefix));
      if (!required && row.status === "not probed") gaps.push(`${where}${otherLabel(row.surface)}: ${NOT_PROBED}`);
    }
  }
  return { complete: gaps.length === 0, gaps };
}

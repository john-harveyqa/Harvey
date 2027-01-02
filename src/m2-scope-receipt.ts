// GitLab #3002 — the scope receipt an M2 dynamic pass carries, and the one rule that lets run-audit read M2 as `ran`.
//
// Before this, the recorded M2 pass named no scope: run-audit could not tell a PostgREST-only replay from a run that
// also drove the application's routes, the storage door and every attack suite, so every recorded pass read partial.
// The receipt is written by Harvey's own CLI into the pass file under the operator's artifacts folder, never under the
// audited tree. For each surface family it records the ledger status AND the outcome the family's own probe reported
// (assessed, assessed in part, not assessed, failed to run, not applicable), derived where the probe ran (src/pentest/surface-outcomes.ts).
//
// run-audit decides from the receipt alone, and fails closed: the receipt must have exactly this shape, every project it
// names must have stood up at full coverage, every required family must be present, and every family must have been
// probed AND reported an assessed (or not applicable) outcome. A family with no recorded outcome is not assessed.
//
// This module imports nothing: audit-pass-artifact.ts imports its types, and the source-text walk (src/evidence-source-text.test.ts)
// follows every import of a pass writer into the scan code.
type ScopeRowStatus = "probed" | "assessed in part" | "probed, not assessed in full" | "not probed" | "not applicable";

// "partial" is a probe that ran and left at least one unit without a verdict; "not-assessed" is a probe that never ran, was refused, had
// nothing to examine, or has no outcome on record.
export type M2Outcome = "assessed" | "partial" | "not-assessed" | "failed" | "not-applicable";
const OUTCOMES: readonly string[] = ["assessed", "partial", "not-assessed", "failed", "not-applicable"];

// Every surface family a ledger row can belong to. `required` ones must be present in a complete run. The label is Harvey's own
// wording for the client; `prefix` is how Harvey's own ledger words the surface, read only when a pass is WRITTEN (the reader
// never sees surface text, it holds family ids).
// `unit` is what a family counts when its probe reports how many of its units reached a verdict.
const FAMILIES = [
  { id: "identity-anon", label: "unauthenticated identity", required: true, prefix: "identity: unauthenticated", unit: "tables" },
  { id: "identity-tenant-a", label: "tenant A identity", required: true, prefix: "identity: tenant a", unit: "tables" },
  { id: "identity-tenant-b", label: "tenant B identity", required: true, prefix: "identity: tenant b", unit: "tables" },
  { id: "postgrest", label: "PostgREST door", required: true, prefix: "postgrest", unit: "tables" },
  { id: "graphql", label: "GraphQL door", required: true, prefix: "pg_graphql", unit: "tables" },
  { id: "realtime", label: "Realtime door", required: true, prefix: "realtime", unit: "tables and channel classes" },
  { id: "storage", label: "Storage door", required: true, prefix: "storage /storage/v1", unit: "bucket object-authorization checks" },
  { id: "app-routes", label: "application HTTP routes", required: true, prefix: "app http routes", unit: "replay classes and routes" },
  { id: "data-residue", label: "data residue after deletion", required: true, prefix: "data residue", unit: "checks" },
  { id: "auth-attack", label: "authentication attacks and session lifecycle", required: true, prefix: "authentication attacks and session lifecycle", unit: "checks" },
  { id: "concurrency", label: "concurrency", required: true, prefix: "concurrency", unit: "candidates" },
  { id: "business-logic", label: "business-logic abuse", required: true, prefix: "business-logic", unit: "candidates" },
  { id: "file-upload", label: "file upload", required: true, prefix: "file-upload", unit: "candidates" },
  { id: "webhook-replay", label: "webhook replay", required: true, prefix: "webhook replay", unit: "candidates" },
  { id: "active-exploit", label: "active exploitation", required: true, prefix: "active exploitation", unit: "candidates" },
  { id: "storage-seeding", label: "storage object seeding", required: false, prefix: "storage object seeding", unit: "uploads" },
  { id: "identity-admin", label: "admin identity", required: false, prefix: "identity: admin", unit: "tables" },
  { id: "identity-service-account", label: "service account / API token identity", required: false, prefix: "identity: service account", unit: "token stores" },
  { id: "identity-invitation", label: "invitation-state identity", required: false, prefix: "identity: invitation", unit: "invitation surfaces" },
  { id: "identity-share", label: "public share link identity", required: false, prefix: "identity: public share", unit: "share surfaces" },
  { id: "identity-guest", label: "guest / cross-org collaborator identity", required: false, prefix: "identity: guest", unit: "tables" },
  // GitLab #4047: one row for all the tables the seed skipped; `total` is how many.
  { id: "seed-skipped-tables", label: "tables the two-tenant seed skipped", required: false, prefix: "tables harvey's two-tenant seed skipped", unit: "tables" },
  { id: "other", label: "an additional surface the run listed", required: false, prefix: "", unit: "parts" },
] as const;

export type M2Family = (typeof FAMILIES)[number]["id"];
const FAMILY_IDS: readonly string[] = FAMILIES.map((f) => f.id);

/** The family of one of Harvey's own ledger rows; a surface no family claims is "other", never dropped. */
export function m2FamilyOfSurface(surface: string): M2Family {
  const text = surface.toLowerCase();
  return FAMILIES.find((f) => f.prefix !== "" && text.startsWith(f.prefix))?.id ?? "other";
}

interface M2ScopeRow {
  family: M2Family;
  status: ScopeRowStatus;
  /** What the family's own probe reported, recorded where the probe ran. */
  outcome: M2Outcome;
  /** How many of the probe's units reached a verdict, when the probe counted them. Numbers only, never text. */
  units?: { assessed: number; total: number };
  /** GitLab #3016: why a request of this family got no verdict, as ids of Harvey's own wording (UNREAD_PHRASES). */
  unread?: UnreadCause[];
  /** GitLab #3016: the URL paths that gave no answer in time, percent-encoded segment by segment. */
  unanswered?: string[];
}

// The causes a probe can record for a request that was not a verdict on what it sent. Ids only travel in the receipt; the words are here.
const UNREAD_PHRASES = {
  authorization: "the request was refused on authorization",
  missing: "the route, bucket or method does not exist",
  timeout: "no answer came in time",
  transport: "the connection failed",
  "server-error": "the server answered with an error of its own",
  "rate-limit": "the request was rate limited",
  uninspected: "the refusal did not show that the upload was inspected",
  "control-refused": "the comparison upload sent after the refusal was not accepted either",
  unreadable: "the answer could not be read",
} as const;
export type UnreadCause = keyof typeof UNREAD_PHRASES;
const UNREAD_IDS = Object.keys(UNREAD_PHRASES) as UnreadCause[];
const MAX_UNANSWERED = 20;
const ENCODED_PATH = /^\/[A-Za-z0-9\-_.!~*'()%/]*$/;
const encodePath = (path: string): string => path.split("/").map((segment) => encodeURIComponent(safeDecode(segment))).join("/");
const safeDecode = (segment: string): string => {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
};

export interface M2ScopeProject {
  /** The Supabase project (a monorepo has several), as an encoded relative folder name. */
  label: string;
  coverage: "full" | "postgrest-only" | "none";
  rows: M2ScopeRow[];
}

export interface M2ScopeReceiptV1 {
  version: 1;
  projects: M2ScopeProject[];
}

/** One probe's own result for a family, collected by the stand-up that ran it. */
export interface SurfaceOutcome {
  family: M2Family;
  outcome: M2Outcome;
  /** Units that reached a verdict, and units there were, when the probe counted them. */
  assessed?: number;
  total?: number;
  unread?: UnreadCause[];
  unanswered?: string[];
}

const COVERAGES: readonly string[] = ["full", "postgrest-only", "none"];
const STATUSES: readonly string[] = ["probed", "assessed in part", "probed, not assessed in full", "not probed", "not applicable"];
const MAX_LABEL = 400;
const MAX_ROWS = 200;

// A project label is a folder name of the audited tree, so Harvey writes it percent-encoded segment by segment (the encoding
// every other tree-relative name uses, src/scan/target-path-identity.ts, repeated here because this module imports nothing) and
// the reader accepts exactly what that encoding can produce: no empty, "." or ".." segment, and no character it would escape.
const encodeLabel = (name: string): string => name.split("/").map(encodeURIComponent).join("/");
const ENCODED_LABEL = /^[A-Za-z0-9\-_.!~*'()%/]+$/;
const labelProblem = (label: string): boolean =>
  label.length === 0 || label.length > MAX_LABEL || !ENCODED_LABEL.test(label) || label.split("/").some((segment) => segment === "" || segment === "." || segment === "..");

const isPlain = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
const hasExactKeys = (value: Record<string, unknown>, required: readonly string[]): boolean => {
  const keys = Object.keys(value);
  return required.every((k) => keys.includes(k)) && keys.every((k) => required.includes(k));
};

/**
 * One project of the receipt. The label is encoded here and a label the reader would refuse is replaced by a fixed one, so the
 * writer never produces a receipt its own reader rejects. A row whose family reported no outcome is "not-assessed".
 */
export function buildM2ScopeProject(
  label: string,
  coverage: M2ScopeProject["coverage"],
  rows: readonly { surface: string; status: ScopeRowStatus }[],
  outcomes: readonly SurfaceOutcome[],
): M2ScopeProject {
  const encoded = encodeLabel(label);
  return {
    label: labelProblem(encoded) ? "project" : encoded,
    coverage,
    rows: rows.map((r) => {
      const family = m2FamilyOfSurface(r.surface);
      const found = outcomes.find((o) => o.family === family);
      const reported = found?.outcome;
      // A row no family claims names no probe, so its status is all there is to record.
      const outcome: M2Outcome = r.status === "not applicable" ? "not-applicable" : family === "other" ? (r.status === "probed" ? "assessed" : "not-assessed") : reported ?? "not-assessed";
      const counted = found !== undefined && found.assessed !== undefined && found.total !== undefined && outcome === found.outcome;
      const unread = UNREAD_IDS.filter((c) => found?.unread?.includes(c));
      const unanswered = [...new Set((found?.unanswered ?? []).map(encodePath))].filter((p) => p.length <= MAX_LABEL && ENCODED_PATH.test(p)).slice(0, MAX_UNANSWERED);
      return {
        family,
        status: r.status,
        outcome,
        ...(counted ? { units: { assessed: found.assessed!, total: found.total! } } : {}),
        ...(unread.length ? { unread } : {}),
        ...(unanswered.length ? { unanswered } : {}),
      };
    }),
  };
}

const isListOf = (value: unknown, accepts: (item: string) => boolean): boolean =>
  Array.isArray(value) && value.length > 0 && value.length <= MAX_UNANSWERED && value.every((item) => typeof item === "string" && accepts(item));

/** Exact-shape read of a receipt. Anything that is not exactly version 1 with these keys reads as absent. */
export function readM2ScopeReceipt(value: unknown): M2ScopeReceiptV1 | undefined {
  if (!isPlain(value) || !hasExactKeys(value, ["version", "projects"]) || value.version !== 1) return undefined;
  if (!Array.isArray(value.projects) || value.projects.length === 0) return undefined;
  const projects: M2ScopeProject[] = [];
  for (const raw of value.projects) {
    if (!isPlain(raw) || !hasExactKeys(raw, ["label", "coverage", "rows"])) return undefined;
    if (typeof raw.label !== "string" || labelProblem(raw.label)) return undefined;
    if (typeof raw.coverage !== "string" || !COVERAGES.includes(raw.coverage)) return undefined;
    if (!Array.isArray(raw.rows) || raw.rows.length > MAX_ROWS) return undefined;
    const rows: M2ScopeRow[] = [];
    for (const r of raw.rows) {
      if (!isPlain(r) || !hasExactKeys(r, ["family", "status", "outcome", ...["units", "unread", "unanswered"].filter((k) => k in r)])) return undefined;
      const { unread, unanswered } = r;
      if ("unread" in r && !isListOf(unread, (c) => UNREAD_IDS.includes(c as UnreadCause))) return undefined;
      if ("unanswered" in r && !isListOf(unanswered, (p) => p.length <= MAX_LABEL && ENCODED_PATH.test(p))) return undefined;
      let units: M2ScopeRow["units"];
      if ("units" in r) {
        const u = r.units;
        if (!isPlain(u) || !hasExactKeys(u, ["assessed", "total"])) return undefined;
        const { assessed, total } = u;
        if (typeof assessed !== "number" || typeof total !== "number" || !Number.isInteger(assessed) || !Number.isInteger(total) || assessed < 0 || total < assessed || total > 1_000_000) return undefined;
        units = { assessed, total };
      }
      if (typeof r.family !== "string" || !FAMILY_IDS.includes(r.family)) return undefined;
      if (typeof r.status !== "string" || !STATUSES.includes(r.status)) return undefined;
      if (typeof r.outcome !== "string" || !OUTCOMES.includes(r.outcome)) return undefined;
      rows.push({
        family: r.family as M2Family,
        status: r.status as ScopeRowStatus,
        outcome: r.outcome as M2Outcome,
        ...(units ? { units } : {}),
        ...(unread ? { unread: unread as UnreadCause[] } : {}),
        ...(unanswered ? { unanswered: unanswered as string[] } : {}),
      });
    }
    projects.push({ label: raw.label, coverage: raw.coverage as M2ScopeProject["coverage"], rows });
  }
  return { version: 1, projects };
}

// The one rule for what a client reads about a surface, held here so the coverage reason below and the ledger row (scope-ledger.ts)
// stay in step. A surface is in exactly one of these states:
//   assessed        its probe reached a verdict on every unit (no line: the surface is not a gap)
//   in-part         the probe ran and K of its N units reached a verdict, 1 <= K < N
//   none-reached    the probe ran and none of its N units reached a verdict (never worded "assessed in part", never "not probed")
//   unfinished      the probe ran and left part of the surface unassessed, and counted no units
//   not-probed      the probe never ran, was refused, had nothing to examine, or failed to run
type M2State = "assessed" | "in-part" | "none-reached" | "unfinished" | "not-probed" | "failed";

export function m2State(outcome: M2Outcome, status: ScopeRowStatus | undefined, units?: { assessed: number; total: number }): M2State {
  if (outcome === "failed") return "failed";
  // The probe's own outcome says it measured nothing: whatever its ledger row says, the surface did not send anything to read as probed.
  if (outcome === "not-assessed") return "not-probed";
  if (outcome === "partial" || status === "assessed in part" || status === "probed, not assessed in full") {
    if (units === undefined || units.total <= 0 || units.assessed >= units.total) return "unfinished";
    return units.assessed === 0 ? "none-reached" : "in-part";
  }
  if (status === "not probed") return "not-probed";
  return "assessed";
}

/** The client's sentence for a state, the same words in the coverage reason and (after "its probe") in the ledger row. */
export function m2StatePhrase(family: M2Family, state: M2State, units?: { assessed: number; total: number }): string {
  const noun = FAMILIES.find((f) => f.id === family)?.unit ?? "parts";
  switch (state) {
    case "in-part": return `assessed in part on this run (${units!.assessed} of ${units!.total} ${noun} reached a verdict)`;
    case "none-reached": return `probed on this run, but none of its ${units!.total} ${noun} reached a verdict`;
    case "unfinished": return "probed on this run, not assessed in full";
    case "failed": return "not probed on this run (its probe failed to run)";
    case "not-probed": return family === "seed-skipped-tables" && units ? `${units.total} not probed on this run` : "not probed on this run";
    case "assessed": return "assessed";
  }
}

/** The ledger status of a state: "not probed" is only the states in which the probe did not run. */
export function m2StateLedgerStatus(state: M2State): "probed" | "assessed in part" | "probed, not assessed in full" | "not probed" {
  return state === "assessed" ? "probed" : state === "in-part" ? "assessed in part" : state === "none-reached" || state === "unfinished" ? "probed, not assessed in full" : "not probed";
}

interface M2ScopeVerdict {
  complete: boolean;
  /** Each thing that was not examined, written for the client. Empty exactly when `complete`. */
  gaps: string[];
}

// What a reader of the pass file may put in front of a client is Harvey's own wording, chosen here by family and outcome, and
// never text the file holds apart from the encoded folder name, so a forged or client-written pass gets no sentence of its own
// into the report. The one row every family's reason is in is the scope row the same pass carries (M2-SCOPE-RECONSTRUCTION, "What
// was and was not exercised"): each of its rows names the probe row that holds the detail.
const WHERE = "the reason is in the \"What was and was not exercised\" list of the M2-SCOPE-RECONSTRUCTION finding";
// GitLab #4047 — THE OPERATOR'S SWITCH: true, a run whose seed skipped a table reads `partial`; false, it can still read `ran`,
// and the skipped tables stay named in the pass summary and the scope finding.
const SEED_SKIPS_MAKE_M2_PARTIAL = true;

/** The one rule: complete only when every project stood up in full and every family was probed and reported an assessed outcome. */
// GitLab #4085: a folder name and a route are the client's, so `shown` prints each one, decoded from the form the receipt stores.
// The caller passes the report's shared path printer, which this module does not import.
export function m2ScopeVerdict(receipt: M2ScopeReceiptV1 | undefined, shown: (path: string) => string): M2ScopeVerdict {
  const decoded = (encoded: string): string => shown(encoded.split("/").map(safeDecode).join("/"));
  if (!receipt) {
    return { complete: false, gaps: ["the recorded pass carries no valid scope receipt, so it does not say which surfaces were exercised"] };
  }
  const gaps: string[] = [];
  const several = receipt.projects.length > 1;
  for (const project of receipt.projects) {
    const where = several ? `Project ${decoded(project.label)}: ` : "";
    if (project.coverage !== "full") {
      gaps.push(`${where}the stack was stood up at ${project.coverage === "none" ? "no" : "database-only"} coverage, so the application's own routes were not exercised`);
    }
    for (const family of FAMILIES) {
      if (family.id === "seed-skipped-tables" && !SEED_SKIPS_MAKE_M2_PARTIAL) continue;
      const rows = project.rows.filter((r) => r.family === family.id);
      if (rows.length === 0) {
        if (family.required) gaps.push(`${where}${family.label}: the run recorded nothing for it`);
        continue;
      }
      for (const row of rows) {
        const state = m2State(row.outcome, row.status, row.units);
        const why = row.unread ? `; requests without a verdict because ${row.unread.map((c) => UNREAD_PHRASES[c]).join(", ")}` : "";
        const silent = row.unanswered ? `; no answer in time from ${row.unanswered.map(decoded).join(", ")}` : "";
        if (state !== "assessed" && row.outcome !== "not-applicable") gaps.push(`${where}${family.label}: ${m2StatePhrase(family.id, state, row.units)}${why}${silent}; ${WHERE}`);
      }
    }
  }
  return { complete: gaps.length === 0, gaps };
}

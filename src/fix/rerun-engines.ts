// Who may re-run a finding's detector, and what it is allowed to say about the result (GitLab #1482).
//
// A fix-verification run turns "the detector no longer fires" into a ticket CLOSE. That is only
// honest if the engine that produced the "no longer fires" is the engine that could have produced
// the finding. Before #1482 every `M5 —` taxonomy was assigned to the slop detector alone, so a type
// escape, an empty catch or a hardcoded endpoint (all produced elsewhere) came back "clean" from an
// engine that never emits them, and the write-back closed the ticket on an UNFIXED target.
//
// Ownership is therefore explicit and checked in both directions:
//   • AST_ENGINES — the in-process engines that are NOT in the mechanical producer registry. Each
//     declares the exact taxonomies it can emit (src/fix/rerun-engines.test.ts compares them with the
//     taxonomy literals in the implementation file and with what the engine emits over the calibration
//     target), and which of those are disclosure rows.
//   • MECHANICAL_DETECTORS — the discovery-backed producer registry. Its M5/M6/M8 producers are
//     replayed through the shared MechanicalScanContext, exactly as a scan runs them.
// A taxonomy that neither owns, an M1 producer (not replayed here), and a disclosure row are all
// withheld with the producer named — `unverifiable`, never `resolved`.
import type { Finding } from "../findings.js";
import type { SourceInput } from "../detectors/common.js";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import { detectPerfCodeFindings } from "../detectors/perf-code.js";
import { detectSlopFindings } from "../detectors/slop.js";
import { M5_UNUSED_CSS_NOT_ASSESSED_ID, m5UnusedCssUnparseable } from "../detectors/m5-unused-css.js";
import { detectOrm, detectTargetFramework, nonNextWorkspaces } from "../scan/framework-detect.js";
import type { MechanicalScanContext } from "../scan/mechanical-context.js";
import { MECHANICAL_DETECTORS, type MechanicalDetectorDefinition } from "../scan/mechanical-detector-registry.js";

interface AstEngine {
  id: string;
  implementation: { file: string; exportName: string };
  /** Every taxonomy this engine can emit; `*` matches any run of characters. */
  taxonomies: readonly string[];
  /** Subset of `taxonomies` that state a scope/coverage limit rather than a defect a fix can clear. */
  disclosures: readonly string[];
  run: (sources: SourceInput[], targetDir: string) => Finding[];
}

// REASON: AST_ENGINES stay in-process rather than pretending that an async function makes CPU work concurrent.
// KIND: empirical
// PROVENANCE: MEASURED 2026-08-11 (#1792) — a setImmediate scheduled before an M5 rerun was still pending when rerunDetector resolved; the same probe over the execFile-backed semgrep branch fired before resolution. `await` yields only after the synchronous engine returns, so overlap needs a worker thread or subprocess, not another Promise wrapper.
// FALSIFIER: sh -c 'test -f src/fix/detector-rerun.ts || exit 127; pnpm exec tsx -e '\''import { rerunDetector } from "./src/fix/detector-rerun.ts"; void (async()=>{let yielded=false; setImmediate(()=>{yielded=true}); await rerunDetector({taxonomy:"M5 — Unused parameter",location:"x.ts:1"} as never,".",[{path:"x.ts",text:"export async function GET(request: Request) { return new Response() }"}]); process.exit(yielded?0:1)})()'\'''
// TOUCHES: src/fix/rerun-engines.ts, src/fix/detector-rerun.ts, src/detectors/slop.ts, src/detectors/perf-code.ts, src/detectors/app-router.ts
export const AST_ENGINES: readonly AstEngine[] = [
  {
    id: "slop",
    implementation: { file: "src/detectors/slop.ts", exportName: "detectSlopFindings" },
    taxonomies: [
      "M5 — Orphan TODO", "M5 — Narrating comment", "M5 — Rethrow catch", "M5 — Single-call wrapper", "M5 — Placeholder stub",
      "M5 — Elision placeholder", "M5 — AI comment phrasing", "M5 — Redundant boolean", "M5 — Else after return", "M5 — Decorative emoji",
      "M5 — Redundant JSDoc", "M5 — Unused parameter", "M5 — Unused import", "M5 — Single-use helper", "M5 — Unreachable branch",
    ],
    disclosures: [],
    run: (s) => detectSlopFindings(s),
  },
  {
    id: "perf-code",
    implementation: { file: "src/detectors/perf-code.ts", exportName: "detectPerfCodeFindings" },
    taxonomies: [
      "M7 — React Compiler flag unresolvable", "M7 — Context value recreated every render", "M7 — Inline literal prop",
      "M7 — Raw <img> without dimensions or lazy-loading", "M7 — Raw <img> instead of next/image", "M7 — Index used as list key",
      "M7 — Sort in render body", "M7 — State sprawl", "M7 — Await in loop (N+1)", "M7 — Unbounded select", "M7 — Client fetch in useEffect",
      "M7 — Whole-library import", "M7 — Heavy import in client bundle", "M7 — Unoptimized barrel import", "M7 — Manual font stylesheet",
      "M7 — Fetch in middleware hot path", "M7 — Blocking sync I/O in request handler", "M7 — JSON deep-clone", "M7 — Nested-loop join",
      "M7 — Eager import.meta.glob", "M7 — Route not code-split",
    ],
    disclosures: [],
    run: (s, dir) => detectPerfCodeFindings(s, detectTargetFramework(dir)),
  },
  {
    id: "app-router",
    implementation: { file: "src/detectors/app-router.ts", exportName: "detectAppRouterFindings" },
    taxonomies: [
      "M9 — Server→client data leak", "M9 — Missing server-only guard", "M9 — * missing input validation", "M9 — Unsafe/missing cache config",
      "M9 — Cross-user cache bleed", "M9 — Data-fetching waterfall", "M9 — Accidental dynamic rendering", "M9 — SSR-only API misuse",
      "M9 — SPA missing root error boundary", "M9 — Unbounded/self-calling route or edge fn", "M9 — Uncapped retry/fan-out",
      "M9 — Unsafe route segment config", "M9 — Conflicting route segment config", "M9 — Missing Suspense boundary",
      "M9 — * — not assessed", "M9 — * — scope", "M9 — Not applicable (non-Next SPA)", "M9 — Not assessed (framework unsupported)",
    ],
    disclosures: ["M9 — * — not assessed", "M9 — * — scope", "M9 — Not applicable (non-Next SPA)", "M9 — Not assessed (framework unsupported)"],
    run: (s, dir) => detectAppRouterFindings(s, detectTargetFramework(dir), nonNextWorkspaces(dir), detectOrm(dir)),
  },
];

// Registry producers fix-verify replays in process. M1 producers (tenant scope, auth, SSRF …) are
// classified one by one below instead: their findings are ticketed security rows, so each one is
// either replayed (REPLAYED_M1_PRODUCERS) or withheld with what blocks it (M1_WITHHELD_SCOPE).
const REPLAYED_REGISTRY_MODULES: ReadonlySet<string> = new Set(["M5", "M6", "M8"]);

// GitLab #1493. Replaying ssrf-wrapper and express-powered-by through the real CLI scored the
// unfixed copy `persistent` and a genuinely fixed copy `resolved`, a fix made in the wrapper file
// included (the replay runs the whole tree). But a copy whose defect was MOVED to another file (the
// route body split into a second route, the app constructed in server.ts) also scored `resolved`
// with a planned close: the verdict looks only at the finding's own file.
// REASON: no M1 registry producer is replayed by fix-verify, because a file-scoped verdict closes the ticket of a defect that moved to another file, and whether M1 rows must instead compare the whole producer output against the delivered findings is an unmade decision
// KIND: decisional
// PROVENANCE: MEASURED 2026-10-30 (ssrf-wrapper and express-powered-by forced into replay over unfixed, fixed and defect-moved copies; raw log ~/.cache/claude-raw-logs/Harvey/2026-10-30-sweep-1493-m1-replay-attempt.log)
// OWNER: operator
// DECISION: GitLab #1620 (operator ruling for GitLab #1493) — file-scoped verdict (accepting moved-defect closes, as the M5/M6/M8 replay and the harvey-* semgrep replay already do) or a whole-output comparison for M1
export const REPLAYED_M1_PRODUCERS: ReadonlySet<string> = new Set<string>();

const M1_SCOPE_NOTES = {
  "same-file": "declared with no cross-file prerequisite in the producer registry, so its fix normally sits in the reported file, but a defect moved to another file would still read as fixed",
  "import-graph": "decided across files through the shared import graph, so both the fix and a moved defect can sit outside the reported file",
  schema: "decided against the SQL migration and schema inventory, so the fix can be a migration rather than an edit to the reported file",
  "env-schema": "compares env reads with an env schema declared in another file, so the fix can sit outside the reported file",
  "manifest-gate": "gated on the root manifest's data-access wrapper detection, so a manifest change alone can silence it",
  disclosure: "a disclosure-only producer whose rows state a scope limit no code change clears",
} as const;

export const M1_WITHHELD_SCOPE: Readonly<Record<string, keyof typeof M1_SCOPE_NOTES>> = {
  "leftover-auth": "same-file", "counter-race": "same-file", "bola-owner": "same-file", "ssrf-wrapper": "import-graph",
  "pg-idor": "same-file", "pg-response-exposure": "same-file", "prisma-tenant-scope": "manifest-gate", "drizzle-tenant-scope": "same-file",
  "client-supplied-tenant": "same-file", "tenant-guc-scope": "same-file", "cache-tenant-scope": "same-file", "storage-tenant-scope": "same-file",
  "audit-log-tenant": "same-file", "webhook-signature": "same-file", "migration-column-drift": "schema", idempotency: "same-file",
  "stale-quota-read": "same-file", "service-role-literal": "import-graph", "emitter-error": "same-file", "express-powered-by": "same-file",
  "express-security-headers": "same-file", "raw-body-limit": "same-file", "ssr-sanitizer": "same-file", "prop-overshare": "same-file",
  "dedup-unique": "schema", "bola-cross-file": "import-graph", "mw-sole-authz": "import-graph", "job-tenant-scope": "same-file", "path-scope-disclosure": "disclosure",
  "secret-rotation": "same-file", "env-schema": "env-schema", "m1-exception-flow": "same-file", "m1-hardcoded-tenant": "same-file",
};

function m1WithheldReason(producerId: string): string {
  const scope = M1_WITHHELD_SCOPE[producerId];
  if (scope === undefined) return "an M1 producer fix-verify has not classified (src/fix/rerun-engines.ts#M1_WITHHELD_SCOPE), so nothing shows a replay can score it";
  return `M1 producers are not replayed by fix-verify until the operator ruling on GitLab #1620 decides whether a fix is judged by the finding's file or by the whole producer output; this one is ${M1_SCOPE_NOTES[scope]}`;
}

// Disclosure taxonomies of registry producers that are otherwise true-finding producers: rows that
// state a scope or coverage limit, which no code change clears. Declared per producer so withholding
// does not depend on a finding carrying `category: "Coverage"` (a finding rewritten, re-categorised
// or hand-assembled in a findings file must not turn a disclosure into a closable defect).
// src/fix/rerun-engines.test.ts checks this table against the producers' taxonomies and against the
// Coverage rows the real registry emits over the calibration target.
export const PRODUCER_DISCLOSURE_TAXONOMIES: Readonly<Record<string, readonly string[]>> = {
  "m5-hardcoded-deployment": ["M5 — Hardcoded deployment source coverage not-assessed"],
  "m5-unused-css": ["M5 — Unused CSS selector coverage bounded", "M5 — Unused CSS selector not-assessed"],
  "m5-polyglot-quality": ["M5 — Source coverage *"],
};

// Files a producer's applicable set contains but which it did not actually judge on this run, with
// the reason. fix-verify scores "no finding at this file" as fixed only for a file the producer
// examined, so a producer that swallows a per-file failure must say so here. Keyed by producer id;
// a producer with no entry examines every file in its applicable set.
type Unexamined = (context: MechanicalScanContext, selected: readonly SourceInput[], emitted: readonly Finding[]) => ReadonlyMap<string, string>;
export const PRODUCER_UNEXAMINED: Readonly<Record<string, Unexamined>> = {
  "m5-unused-css": (context, selected, emitted) => {
    const gap = emitted.find((f) => f.id === M5_UNUSED_CSS_NOT_ASSESSED_ID);
    if (gap) return new Map(selected.map((f) => [f.path, "the producer admitted it but had no source or markup to judge its selectors against (it emitted its not-assessed row)"]));
    return new Map(m5UnusedCssUnparseable(context.styleSheetFiles).map((f) => [f.path, `the stylesheet could not be parsed (${f.message})`]));
  },
};

export function globMatch(pattern: string, value: string): boolean {
  const source = pattern.split("*").map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*");
  return new RegExp(`^${source}$`).test(value);
}

type RerunOwner =
  | { kind: "engine"; engine: AstEngine }
  | { kind: "producer"; producer: MechanicalDetectorDefinition }
  | { kind: "withheld"; producer: string; why: string }
  | { kind: "unowned" };

const producerName = (p: MechanicalDetectorDefinition): string => `${p.id} (${p.implementation.file}#${p.implementation.exportName})`;

export function rerunOwner(finding: Pick<Finding, "taxonomy" | "category">): RerunOwner {
  const { taxonomy } = finding;
  const engine = AST_ENGINES.find((e) => e.taxonomies.some((p) => globMatch(p, taxonomy)));
  if (engine) {
    const name = `${engine.id} (${engine.implementation.file}#${engine.implementation.exportName})`;
    return engine.disclosures.some((p) => globMatch(p, taxonomy))
      ? { kind: "withheld", producer: name, why: "a scope/coverage disclosure row, not a defect that a code change clears" }
      : { kind: "engine", engine };
  }
  const owners = MECHANICAL_DETECTORS.filter((p) => p.taxonomies.some((t) => globMatch(t, taxonomy)));
  if (owners.length === 0) return { kind: "unowned" };
  const [first] = owners;
  if (owners.length > 1 || first === undefined) {
    return { kind: "withheld", producer: owners.map(producerName).join(" | "), why: "more than one producer claims this taxonomy, so no single re-run can speak for it" };
  }
  const declaredDisclosure = (PRODUCER_DISCLOSURE_TAXONOMIES[first.id] ?? []).some((p) => globMatch(p, taxonomy));
  if (first.populationClass === "disclosure-only" || declaredDisclosure || finding.category === "Coverage") {
    return { kind: "withheld", producer: producerName(first), why: "a scope/coverage disclosure row, not a defect that a code change clears" };
  }
  if (first.module === "M1" && !REPLAYED_M1_PRODUCERS.has(first.id)) {
    return { kind: "withheld", producer: producerName(first), why: m1WithheldReason(first.id) };
  }
  if (first.module !== "M1" && !REPLAYED_REGISTRY_MODULES.has(first.module)) {
    return { kind: "withheld", producer: producerName(first), why: `${first.module} producers are not replayed by fix-verify yet` };
  }
  return { kind: "producer", producer: first };
}

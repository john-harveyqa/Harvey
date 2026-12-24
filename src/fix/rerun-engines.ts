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
//   • MECHANICAL_DETECTORS — the discovery-backed producer registry. Its M5/M6/M8 producers and the
//     M1 producers in REPLAYED_M1_PRODUCERS are replayed through the shared MechanicalScanContext,
//     exactly as a scan runs them.
// A taxonomy that neither owns, an M1 producer not yet classified as replayed, and a disclosure row are all
// withheld with the producer named — `unverifiable`, never `resolved`.
import type { Finding } from "../findings.js";
import type { SourceInput } from "../detectors/common.js";
import { detectAppRouterFindings, isPagesRouterOnly, owningWorkspace } from "../detectors/app-router.js";
import { barrelCheckRan, detectPerfCodeFindings, nextVersionSettled, perfApplicationCodeFiles, perfSyncIoCandidateFiles, reactCompilerEnabled } from "../detectors/perf-code.js";
import { leadingDirective, parse } from "../detectors/common.js";
import { detectHandrolledFindings } from "../detectors/handrolled.js";
import { notAssessedCheckNote, type BoundaryAdapter, type M9Check } from "../detectors/boundary-model.js";
import { fileOfLocation } from "./produce-plan.js";
import { detectSlopFindings } from "../detectors/slop.js";
import { M5_UNUSED_CSS_NOT_ASSESSED_ID, m5UnusedCssUnparseable } from "../detectors/m5-unused-css.js";
import { detectOrm, detectTargetFramework, isViteTooling, nonNextWorkspaces, type TargetFramework } from "../scan/framework-detect.js";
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
  /**
   * GitLab #3310 / #3334: one decision per taxonomy that is not a disclosure. A gate says why this run did
   * not check the finding's file, so its silence there proves nothing; a string says why no gate applies.
   */
  checks: Readonly<Record<string, Gate | string>>;
}

type Gate = (input: UncheckedInput) => readonly string[];

interface UncheckedInput {
  taxonomy: string;
  /** The finding's own evidence text. */
  evidence: string;
  file: string;
  emitted: readonly Finding[];
  sources: SourceInput[];
  targetDir: string;
  /** Empty for a lone re-run, which has no report to compare with. */
  delivered: readonly Pick<Finding, "taxonomy" | "location" | "coverageClass">[];
}

// A `method-limit` row states what a check that ran does not reach; every other class, and no class, is a check that did not run.
const notRunRows = <R extends Pick<Finding, "coverageClass">>(rows: readonly R[]): R[] => rows.filter((f) => f.coverageClass !== "method-limit");
const named = (rows: readonly Finding[]): string[] => rows.map((f) => `${f.id}: ${f.title}`);

// Why a re-run did not check a finding's file. Each states a gate that is off, never that the code is fixed.
const NOT_THIS_FRAMEWORK = "the detected framework is not one this check reports under";
const NOT_THIS_FILE = "this file is not among those this check reads on this run";
const NEXT_UNSETTLED = "the Next version this check depends on could not be settled from the package.json files";
const LIBRARY_UNDECLARED = "no package.json declares a library this check depends on, and it reports only when one does";

const viteNow = (targetDir: string): boolean => isViteTooling(detectTargetFramework(targetDir));

// perf-code emits these only with React Compiler confirmed on; a flag turned off, or set from a variable, silences them.
const compilerGate: Gate = ({ sources }) => (reactCompilerEnabled(sources) ? [] : ["React Compiler is not confirmed on, and this check reports only when it is"]);
const viteOnly: Gate = ({ targetDir }) => (viteNow(targetDir) ? [] : [NOT_THIS_FRAMEWORK]);
const notViteOnly: Gate = ({ targetDir }) => (viteNow(targetDir) ? [NOT_THIS_FRAMEWORK] : []);
const inPopulation = (population: typeof perfApplicationCodeFiles): Gate => ({ file, sources }) =>
  population(sources).some((s) => s.path === file) ? [] : [NOT_THIS_FILE];

// Outside Vite these two read only `'use client'` modules. The file is then read alone with that gate open: a shape
// still there was skipped (by the directive, or as a server-only module), not fixed. `nextShape` is the evidence
// wording the check writes under Next; without it the finding was raised under Vite.
const clientGate = (nextShape: string): Gate => ({ taxonomy, evidence, file, sources, targetDir }) => {
  const own = sources.filter((s) => s.path === file);
  if (!viteNow(targetDir) && !evidence.includes(nextShape) && !own.some((s) => leadingDirective(parse(s.path, s.text)) === "use client")) return [NOT_THIS_FILE];
  return detectPerfCodeFindings(own, "vite").some((f) => f.taxonomy === taxonomy) ? [NOT_THIS_FILE] : [];
};

// An app old enough that every barrel import is reported, whatever the manifests say.
const OLD_NEXT: SourceInput = { path: "package.json", text: '{"dependencies":{"next":"13.0.0"}}' };

const barrelGate: Gate = ({ taxonomy, file, emitted, sources, delivered }) => {
  const rows = named(notRunRows(emitted.filter((f) => f.taxonomy === "M7 — Barrel-import check next version unread")));
  const settled = nextVersionSettled(sources, file);
  // A not-run row withholds whatever the code says: no file was read, so a moved import could not be seen.
  if (rows.length > 0) return settled ? rows : [...rows, NEXT_UNSETTLED];
  // Where the check ran, silence at the file is evidence and possibleMoves sees an import that reappears elsewhere.
  if (settled || barrelCheckRan(sources)) return [];
  // No row and no version below the floor, so the check was silent for every file: read them all as an old app would.
  // An empty delivered list (a lone re-run) lists nothing elsewhere, so a barrel import in any file withholds.
  const code = sources.filter((s) => !/(^|\/)(package\.json|next\.config\.[cm]?[jt]s)$/.test(s.path));
  const listed = new Set(delivered.filter((d) => d.taxonomy === taxonomy).map((d) => fileOfLocation(d.location)));
  listed.delete(file);
  return detectPerfCodeFindings([...code, OLD_NEXT]).some((f) => f.taxonomy === taxonomy && !listed.has(fileOfLocation(f.location))) ? [NEXT_UNSETTLED] : [];
};

const OWN_SOURCE = "it reads only the source files; no framework, project setting or manifest fact decides whether it reports";
const WORDING_ONLY = "the framework or react version changes its severity or wording, not whether it reports";
const FOLLOWS_IMPORTS = "no alias gate: it follows imports through tsconfig/jsconfig paths and workspace package names, so a changed alias is not ruled out as the reason for its silence (GitLab #3389)";

const SLOP_CHECKS: AstEngine["checks"] = {
  "M5 — Orphan TODO": OWN_SOURCE,
  "M5 — Narrating comment": OWN_SOURCE,
  "M5 — Rethrow catch": OWN_SOURCE,
  "M5 — Single-call wrapper": OWN_SOURCE,
  "M5 — Placeholder stub": OWN_SOURCE,
  "M5 — Elision placeholder": OWN_SOURCE,
  "M5 — AI comment phrasing": OWN_SOURCE,
  "M5 — Redundant boolean": OWN_SOURCE,
  "M5 — Else after return": OWN_SOURCE,
  "M5 — Decorative emoji": OWN_SOURCE,
  "M5 — Redundant JSDoc": OWN_SOURCE,
  "M5 — Unused parameter": OWN_SOURCE,
  "M5 — Unused import": OWN_SOURCE,
  "M5 — Single-use helper": FOLLOWS_IMPORTS,
  "M5 — Unreachable branch": OWN_SOURCE,
};

const PERF_CHECKS: AstEngine["checks"] = {
  "M7 — React Compiler flag unresolvable": "it reads the flag itself, and setting the flag to a literal is the fix",
  "M7 — Context value recreated every render": compilerGate,
  "M7 — Inline literal prop": compilerGate,
  "M7 — Index used as list key": compilerGate,
  "M7 — Raw <img> without dimensions or lazy-loading": viteOnly,
  "M7 — Raw <img> instead of next/image": notViteOnly,
  "M7 — Eager import.meta.glob": viteOnly,
  "M7 — Route not code-split": viteOnly,
  "M7 — Client fetch in useEffect": clientGate("'use client' component"),
  "M7 — Heavy import in client bundle": clientGate("this file is a Client Component"),
  "M7 — Await in loop (N+1)": inPopulation(perfApplicationCodeFiles),
  "M7 — Unbounded select": inPopulation(perfApplicationCodeFiles),
  "M7 — Nested-loop join": inPopulation(perfApplicationCodeFiles),
  "M7 — Blocking sync I/O in request handler": inPopulation(perfSyncIoCandidateFiles),
  "M7 — Unoptimized barrel import": barrelGate,
  "M7 — Sort in render body": OWN_SOURCE,
  "M7 — State sprawl": WORDING_ONLY,
  "M7 — Whole-library import": WORDING_ONLY,
  "M7 — Manual font stylesheet": WORDING_ONLY,
  "M7 — Fetch in middleware hot path": OWN_SOURCE,
  "M7 — JSON deep-clone": OWN_SOURCE,
};

// The engine findings each check of a framework without it would have raised. The two without any are M1-only.
const M9_CHECK_TAXONOMIES: Record<M9Check, readonly string[]> = {
  "server-client-leak": ["M9 — Server→client data leak"],
  "server-mutation-authz": [],
  "server-mutation-validation": ["M9 — * missing input validation"],
  "client-owner-id": [],
  "ssr-browser-api": ["M9 — SSR-only API misuse"],
  "data-waterfall": ["M9 — Data-fetching waterfall"],
  "missing-server-only": ["M9 — Missing server-only guard"],
  "accidental-dynamic": ["M9 — Accidental dynamic rendering"],
  "cache-config": ["M9 — Unsafe/missing cache config"],
  "cache-bleed": ["M9 — Cross-user cache bleed"],
  "route-segment-config": ["M9 — Unsafe route segment config", "M9 — Conflicting route segment config"],
  "missing-suspense": ["M9 — Missing Suspense boundary"],
  "unbounded-route": ["M9 — Unbounded/self-calling route or edge fn"],
  "uncapped-retry": ["M9 — Uncapped retry/fan-out"],
};
// A check note's taxonomy ends with the framework's name, so it is matched on the part before it.
const CHECK_NOTE_PREFIXES = (Object.keys(M9_CHECK_TAXONOMIES) as M9Check[]).map((check) =>
  [check, notAssessedCheckNote(() => "", { label: "" } as BoundaryAdapter, check, "").taxonomy.replace(/\(\)$/, "")] as const);

function appRouterRowCovers(row: Finding, taxonomy: string): boolean {
  if (row.taxonomy === "M9 — Not assessed (framework unsupported)") return taxonomy.startsWith("M9 — ");
  // The single-page-app path still runs its own root error boundary check.
  if (row.taxonomy === "M9 — Not applicable (non-Next SPA)") return taxonomy.startsWith("M9 — ") && taxonomy !== "M9 — SPA missing root error boundary";
  const note = CHECK_NOTE_PREFIXES.find(([, prefix]) => row.taxonomy.startsWith(prefix));
  if (note) return M9_CHECK_TAXONOMIES[note[0]].some((p) => globMatch(p, taxonomy));
  return row.taxonomy === `${taxonomy} — not assessed` || row.taxonomy === `${taxonomy} — scope`;
}

function appRouterUnchecked({ taxonomy, file, emitted, sources, targetDir, delivered }: UncheckedInput): readonly string[] {
  return named(notRunRows(emitted).filter((row) => {
    if (!appRouterRowCovers(row, taxonomy)) return false;
    // This row lists the call sites it could not decide. Only a site the report did not already list in this file is a new gap.
    if (row.taxonomy === "M9 — Cross-user cache bleed — not assessed") {
      const here = (rows: typeof delivered): number =>
        rows.filter((r) => r.taxonomy === row.taxonomy).flatMap((r) => r.location.split(", ")).filter((at) => fileOfLocation(at) === file).length;
      return delivered.length > 0 && here([row]) > here(delivered);
    }
    // This row's counts are target-wide, so a new gap shows only where the report counted none and this file alone now has one.
    if (row.taxonomy === "M9 — Uncapped retry/fan-out — scope") {
      if (delivered.length === 0 || notRunRows(delivered).some((d) => d.taxonomy === row.taxonomy)) return false;
      return notRunRows(runAppRouter(sources.filter((s) => s.path === file), targetDir)).some((f) => f.taxonomy === row.taxonomy);
    }
    // Next's return-value leak check runs on every data layer: only a report without this row shows the finding came from the skipped one.
    if (row.taxonomy === "M9 — Server→client data leak — not assessed" && (delivered.length === 0 || delivered.some((d) => d.taxonomy === row.taxonomy && d.location === row.location))) return false;
    // A row's scope is the workspace whose own pass emitted it; "(whole target)" covers only the files no such workspace owns.
    return row.location === (owningWorkspace(nonNextWorkspaces(targetDir), file)?.rel ?? "(whole target)");
  }));
}

const runAppRouter = (sources: SourceInput[], dir: string): Finding[] => detectAppRouterFindings(sources, detectTargetFramework(dir), nonNextWorkspaces(dir), detectOrm(dir));

// Each framework's adapter reads its own markers, so a move to another silences a check with the code unchanged.
const ADAPTER_FRAMEWORKS: readonly TargetFramework[] = ["next", "remix", "tanstack-start"];

// The frameworks the engine runs a pass for: React Router uses the Remix adapter, and "other" (a plain monorepo root) the Next pass.
const ENGINE_PASS: readonly TargetFramework[] = [...ADAPTER_FRAMEWORKS, "react-router", "other"];

const frameworkOf = (targetDir: string, file: string): TargetFramework => owningWorkspace(nonNextWorkspaces(targetDir), file)?.framework ?? detectTargetFramework(targetDir);

const otherReading: Gate = ({ taxonomy, file, sources, targetDir }) => {
  const elsewhere = ADAPTER_FRAMEWORKS.some((framework) =>
    detectAppRouterFindings(sources, framework, [], detectOrm(targetDir)).some((f) => globMatch(taxonomy, f.taxonomy) && fileOfLocation(f.location) === file));
  if (!elsewhere) return [];
  // Where the engine runs a pass the check itself still reports, so only this file dropped out of its reading.
  return [ENGINE_PASS.includes(frameworkOf(targetDir, file)) ? NOT_THIS_FILE : NOT_THIS_FRAMEWORK];
};

const m9Gate = (own: Gate): Gate => (input) => {
  const rows = appRouterUnchecked(input);
  return rows.length > 0 ? rows : own(input);
};

const spaBoundaryGate: Gate = ({ file, targetDir }) => frameworkOf(targetDir, file) === "vite" ? [] : [NOT_THIS_FRAMEWORK];

const serverOnlyGate: Gate = (input) => {
  const spaces = nonNextWorkspaces(input.targetDir);
  const scope = owningWorkspace(spaces, input.file)?.rel;
  return isPagesRouterOnly(input.sources.filter((s) => owningWorkspace(spaces, s.path)?.rel === scope)) ? [NOT_THIS_FILE] : otherReading(input);
};

// The leak, input-validation, server-only, waterfall and SSR checks also follow imports through path aliases;
// their gates here isolate the framework only. GitLab #3389 tracks the alias half.
const APP_ROUTER_CHECKS: AstEngine["checks"] = {
  "M9 — SPA missing root error boundary": m9Gate(spaBoundaryGate),
  "M9 — Missing server-only guard": m9Gate(serverOnlyGate),
  ...Object.fromEntries([
    "M9 — Server→client data leak", "M9 — * missing input validation", "M9 — Unsafe/missing cache config", "M9 — Cross-user cache bleed",
    "M9 — Data-fetching waterfall", "M9 — Accidental dynamic rendering", "M9 — SSR-only API misuse", "M9 — Unbounded/self-calling route or edge fn",
    "M9 — Uncapped retry/fan-out", "M9 — Unsafe route segment config", "M9 — Conflicting route segment config", "M9 — Missing Suspense boundary",
  ].map((taxonomy) => [taxonomy, m9Gate(otherReading)])),
};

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
    checks: SLOP_CHECKS,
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
      "M7 — Eager import.meta.glob", "M7 — Route not code-split", "M7 — Barrel-import check next version unread",
    ],
    disclosures: ["M7 — Barrel-import check next version unread"],
    run: (s, dir) => detectPerfCodeFindings(s, detectTargetFramework(dir)),
    checks: PERF_CHECKS,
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
    run: runAppRouter,
    checks: APP_ROUTER_CHECKS,
  },
];

// Registry producers fix-verify replays in process. M1 producers (tenant scope, auth, SSRF …) are
// classified one by one below instead: their findings are ticketed security rows, so each one is
// either replayed (REPLAYED_M1_PRODUCERS) or withheld with what blocks it (M1_WITHHELD_SCOPE).
const REPLAYED_REGISTRY_MODULES: ReadonlySet<string> = new Set(["M5", "M6", "M8"]);

// GitLab #1493, unblocked by the GitLab #1620 operator ruling (c) of 2026-10-31: an M1 replay is
// judged against the whole producer output (src/fix/detector-rerun.ts possibleMoves), so a defect
// moved to another file, or a file the producer's own disclosure says it did not judge, is
// `unverifiable`, never `resolved`. MEASURED 2026-11-08 over targets/calibration with every M1
// producer forced into replay (src/cli/fix-verify-producers-cli.test.ts holds the pair): the 131 rows
// of the 31 producers below that have a calibration row all scored `persistent` unfixed, and each
// producer's rows scored `resolved` on a copy with the finding's file emptied, except 12 leftover-auth
// rows that stay `persistent` because that producer keys on the route path and an emptied admin route
// is still an unguarded one. env-schema has no calibration row; its pair is a planted schema/read pair
// in the same test, fixed in the schema file.
export const REPLAYED_M1_PRODUCERS: ReadonlySet<string> = new Set<string>([
  "leftover-auth", "counter-race", "bola-owner", "ssrf-wrapper", "pg-idor", "pg-response-exposure", "prisma-tenant-scope",
  "drizzle-tenant-scope", "client-supplied-tenant", "tenant-guc-scope", "cache-tenant-scope", "storage-tenant-scope",
  "audit-log-tenant", "webhook-signature", "migration-column-drift", "idempotency", "stale-quota-read", "service-role-literal",
  "emitter-error", "express-powered-by", "express-security-headers", "raw-body-limit", "ssr-sanitizer", "prop-overshare",
  "dedup-unique", "bola-cross-file", "mw-sole-authz", "job-tenant-scope", "secret-rotation", "env-schema", "m1-exception-flow",
  "m1-hardcoded-tenant",
]);

const M1_SCOPE_NOTES = {
  disclosure: "a disclosure-only producer whose rows state a scope limit no code change clears",
} as const;

export const M1_WITHHELD_SCOPE: Readonly<Record<string, keyof typeof M1_SCOPE_NOTES>> = {
  "path-scope-disclosure": "disclosure",
  "unwalkable-source-disclosure": "disclosure",
};

function m1WithheldReason(producerId: string): string {
  const scope = M1_WITHHELD_SCOPE[producerId];
  if (scope === undefined) return "an M1 producer fix-verify has not classified (src/fix/rerun-engines.ts#M1_WITHHELD_SCOPE), so nothing shows a replay can score it";
  return `this M1 producer is not replayed by fix-verify: it is ${M1_SCOPE_NOTES[scope]}`;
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

const MIDDLEWARE_UNCONFIRMED = "no middleware is confirmed to gate this route on this run, and this check reports only behind one";

// A privileged read with no caller check, in each shape routeShape takes for a route: App Router page and
// handler, Pages Router API handler (the default export) and server-rendered page (getServerSideProps).
const UNGUARDED_ROUTE = `import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);
export default async function Page() { await admin.from("t").select("*"); return null; }
export async function GET() { const { data } = await admin.from("t").select("*"); return Response.json(data); }
export async function getServerSideProps() { const { data } = await admin.from("t").select("*"); return { props: { data } }; }
`;

// GitLab #3334: a replayed producer whose code reads a framework, a manifest or import aliases carries a decision here, as an
// engine taxonomy does: a gate that reads the producer again with that effect isolated, or why none applies.
interface ProducerGateInput {
  selected: readonly SourceInput[];
  finding: Finding;
  file: string;
  /** The producer over other input files, with this run's context. */
  invoke: (files: readonly SourceInput[]) => readonly Finding[];
}
type ProducerGate = (input: ProducerGateInput) => readonly string[];

export const PRODUCER_GATES: Readonly<Record<string, ProducerGate | string>> = {
  "prisma-tenant-scope": `a wrapper dependency withholds its call sites under a disclosure row naming the file, which the re-run already reads; for imports, ${FOLLOWS_IMPORTS}`,
  "bola-cross-file": FOLLOWS_IMPORTS,
  "leftover-auth": FOLLOWS_IMPORTS,
  "service-role-literal": FOLLOWS_IMPORTS,
  "ssrf-wrapper": FOLLOWS_IMPORTS,
  "m5-unused-css": "the framework only words the scope row, not which selectors are reported",
  "env-schema": "no gate, an open gap (GitLab #3389): moving off the Vite family stops import.meta.env reads being counted, so that silence reads as fixed",
  "handrolled-indicators": ({ selected, finding, file }) =>
    detectHandrolledFindings([...selected], { librariesAssumed: true }).some((f) => f.taxonomy === finding.taxonomy && fileOfLocation(f.location) === file)
      ? [LIBRARY_UNDECLARED] : [],
  // The route is replaced by an unguarded one: a gate still confirmed reports it. It also follows imports,
  // and this gate does not isolate a changed alias (GitLab #3389).
  "mw-sole-authz": ({ selected, finding, file, invoke }) =>
    invoke(selected.map((s) => (s.path === file ? { ...s, text: UNGUARDED_ROUTE } : s))).some((f) => f.taxonomy === finding.taxonomy && fileOfLocation(f.location) === file)
      ? [] : [MIDDLEWARE_UNCONFIRMED],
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

// M9 corpus scorer (#1167). The M9 answer key is the largest module-tagged slice of CORPUS and until
// this module it was scored only INSIDE src/scan/calibration.test.ts — five describe blocks that each
// loaded fixtures, ran detectAppRouterFindings and called scoreEntry. That is a real paired-population
// venue (it runs under `pnpm verify`), but a venue that exists only as test code is not consumable by
// anything that reports effectiveness: the effectiveness result (src/effectiveness-result.ts) needs
// the same rows as data, with the same scorer, so M9 is scored by the function below and the test
// asserts on its output instead of re-implementing the loop.
//
// Same shape as src/scan/m6-indicator-corpus.ts: load the detector's OWN committed fixtures, run the
// REAL detector, score with the SAME scoreEntry the rest of the corpus uses. Every M9-tagged row in
// the corpus must belong to exactly one group below; a row no group reads is reported as
// `unassigned` and fails the result, because an answer-key row nothing scores is fixture presence
// wearing a recall number's clothes (#1118).

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { detectAppRouterFindings } from "../detectors/app-router.js";
import type { SourceInput } from "../detectors/common.js";
import type { Finding } from "../findings.js";
import { readEntriesSafe, readNamesSafe } from "../fs-walk.js";
import { CORPUS, scoreEntry, type CorpusEntry, type MatrixRow } from "./calibration.js";
import { b15NextjsAuthzEntries } from "./calibration/b15-nextjs-authz.entries.js";
import { m9AuthzEntries } from "./calibration/m9-authz.entries.js";
import { owaspNextjsEntries } from "./calibration/owasp-nextjs.entries.js";
import { owaspReactEntries } from "./calibration/owasp-react.entries.js";
import type { TargetFramework } from "./framework-detect.js";

const FIXTURES_ROOT = fileURLToPath(new URL("../detectors/__fixtures__/", import.meta.url));
const CALIBRATION_ROOT = fileURLToPath(new URL("../../targets/calibration/", import.meta.url));

interface M9FixtureCheck {
  /** The `m9-corpus/<check>/<kind>` location segment the answer key uses. */
  readonly check: string;
  /** Fixture directory under src/detectors/__fixtures__/. */
  readonly dir: string;
  /** The negative fixture's directory name — a few checks keep a named boundary variant. */
  readonly neg: string;
  readonly framework?: TargetFramework;
}

/**
 * Every non-owner-id M9 check, bound to the detector's committed fixtures (#848; #1047 added the
 * #846/#843 checks and the #1051 cache-bleed check). Several pairs are scored the opposite way round
 * from their #848 siblings: the NEGATIVE carries the shape that used to false-fire, the POSITIVE the
 * near-identical shape that must still fire, so a fix that over-suppresses fails here.
 */
export const M9_CHECK_FIXTURES: readonly M9FixtureCheck[] = [
  { check: "leak", dir: "server-client-leak", neg: "negative" },
  { check: "serveronly", dir: "missing-server-only", neg: "negative" },
  { check: "serveronly-baseurl", dir: "missing-server-only-baseurl", neg: "negative" },
  { check: "action-auth", dir: "server-action-auth", neg: "negative" },
  { check: "action-validation", dir: "server-action-validation", neg: "negative" },
  { check: "cache", dir: "cache-config", neg: "negative" },
  { check: "waterfall", dir: "waterfall", neg: "negative" },
  { check: "dynamic", dir: "dynamic-rendering", neg: "negative" },
  // #1773: the cookies()/headers() branch, with a request-routing page as its boundary negative.
  { check: "dynamic-redirect", dir: "dynamic-redirect", neg: "negative" },
  { check: "ssr", dir: "ssr-browser-api", neg: "negative-typeof" },
  { check: "spa", dir: "spa-error-boundary", neg: "negative-has-boundary", framework: "vite" },
  { check: "segment", dir: "route-segment-config", neg: "negative" },
  { check: "segment-conflict", dir: "route-segment-conflict", neg: "negative" },
  { check: "suspense", dir: "missing-suspense", neg: "negative" },
  { check: "unbounded", dir: "unbounded-route", neg: "negative" },
  // #1484 split the bundled cache-bleed pair (three shapes, one match key) into one dir per shape.
  { check: "cache-bleed-unstable-cache", dir: "cache-bleed-unstable-cache", neg: "negative" },
  { check: "cache-bleed-use-cache", dir: "cache-bleed-use-cache", neg: "negative" },
  { check: "cache-bleed-cache-control", dir: "cache-bleed-cache-control", neg: "negative" },
  // #1263/#1292/#1262 — inverted scoring (see above).
  { check: "action-auth-helper", dir: "server-action-helper-gate", neg: "negative" },
  { check: "action-validation-helper", dir: "server-action-helper-validator", neg: "negative" },
  { check: "waterfall-guard", dir: "waterfall-guard", neg: "negative" },
  // #1484 split the bundled uncapped-retry pair (retry loop + fan-out, one match key) in two.
  { check: "uncapped-retry-loop", dir: "uncapped-retry-loop", neg: "negative" },
  { check: "uncapped-fanout", dir: "uncapped-fanout", neg: "negative" },
  // #1293, inverted scoring: each negative is an FP shape MEASURED on carbon's pinned tree.
  { check: "ssr-client-route", dir: "ssr-client-route", neg: "negative" },
  { check: "ssr-shadowed-global", dir: "ssr-shadowed-global", neg: "negative" },
  { check: "ssr-early-return", dir: "ssr-early-return", neg: "negative" },
  { check: "leak-narrowed-select", dir: "leak-narrowed-select", neg: "negative" },
  // #1276, the family a real TanStack Start target produced and no authored fixture contained.
  { check: "tanstack-client-only", dir: "tanstack-client-only", neg: "negative", framework: "tanstack-start" },
  // #1438/#1441/#1439/#1440 — residuals of the PR that landed the three above; #1484 split the
  // bundled waterfall-escape/action-gate-strength pairs into one dir per shape.
  { check: "waterfall-escape-switch", dir: "waterfall-escape-switch", neg: "negative" },
  { check: "waterfall-escape-loop", dir: "waterfall-escape-loop", neg: "negative" },
  { check: "waterfall-abort", dir: "waterfall-abort", neg: "negative" },
  { check: "action-gate-strength-logger", dir: "action-gate-strength-logger", neg: "negative" },
  { check: "action-gate-strength-discarded", dir: "action-gate-strength-discarded", neg: "negative" },
  { check: "uncapped-retry-while", dir: "uncapped-retry-while", neg: "negative" },
  // GitLab #3097, inverted scoring: each negative is a shape a narrower read of the new detections would report.
  { check: "uncapped-retry-body", dir: "uncapped-retry-body", neg: "negative" },
  { check: "uncapped-retry-recursion", dir: "uncapped-retry-recursion", neg: "negative" },
  { check: "uncapped-fanout-declared", dir: "uncapped-fanout-declared", neg: "negative" },
  // #1462/#1460/#1461 — the three residual FP families #1293/#1276 left open. #1484 criterion 3,
  // second pass: the bundled action-dynamic-gate positive carried four relevant findings and passed
  // on any one of them — split into one dir per shape, each regressing at its own code point.
  { check: "action-dynamic-gate-named", dir: "server-action-dynamic-gate-named", neg: "negative" },
  { check: "action-dynamic-gate-namespace", dir: "server-action-dynamic-gate-namespace", neg: "negative" },
  { check: "action-dynamic-gate-computed", dir: "server-action-dynamic-gate-computed", neg: "negative" },
  { check: "action-dynamic-gate-package", dir: "server-action-dynamic-gate-package", neg: "negative" },
  { check: "ssr-module-helper", dir: "ssr-module-helper", neg: "negative" },
  { check: "waterfall-helper-exit", dir: "waterfall-helper-exit", neg: "negative" },
  // #1434, the last raw-text AUTH_PATTERN test in the pass. #1484 split the bundled
  // owner-id-helper-gate pair (logger + comment shapes) into one dir each.
  { check: "owner-id-helper-gate-logger", dir: "owner-id-helper-gate-logger", neg: "negative" },
  { check: "owner-id-helper-gate-comment", dir: "owner-id-helper-gate-comment", neg: "negative" },
  // #1500, #1462's own residual.
  { check: "action-gate-depth", dir: "server-action-gate-depth", neg: "negative" },
  // #1502, #1460's own residual.
  { check: "ssr-cross-file-helper", dir: "ssr-cross-file-helper", neg: "negative" },
];

/** The boundary-model ports (#916) graded per framework (#917/#918). */
export const M9_PORT_FIXTURES: readonly { readonly fw: string; readonly dir: string; readonly framework: TargetFramework }[] = [
  { fw: "remix", dir: "remix", framework: "remix" },
  { fw: "tanstack", dir: "tanstack", framework: "tanstack-start" },
];
export const M9_PORT_CHECKS: readonly string[] = ["leak", "action-authz", "action-validation"];

// Fixtures are `<name>.txt` so tsc/knip/eslint never compile them; strip the suffix to recover the
// logical source path, then prefix it with the entry's location so every fixture's findings carry a
// globally-unique location the shared matrix can attribute.
export function loadM9Fixture(dir: string, prefix: string): SourceInput[] {
  const root = join(FIXTURES_ROOT, dir);
  const files: SourceInput[] = [];
  const walk = (d: string) => {
    for (const { name, path: full, isDirectory } of readEntriesSafe(d).entries) {
      if (isDirectory) walk(full);
      else if (name.endsWith(".txt")) files.push({ path: `${prefix}/${relative(root, full).replace(/\.txt$/, "").split(sep).join("/")}`, text: readFileSync(full, "utf8") });
    }
  };
  walk(root);
  if (files.length === 0) throw new Error(`M9 corpus: fixture dir ${dir} yielded no source files — a directory the detector never read scores identically to one it read and cleared`);
  return files;
}

// #1679's whole flow, both arms: two server components and the one client child they share. The
// child is not optional decoration — the rule's third condition is a fact about ITS body.
const CLIENT_RENDER_AUTHZ_FLOW = ["app/admin/page.tsx", "app/admin/page-safe.tsx", "components/AdminDashboardClient.jsx"] as const;

function calibrationFiles(paths: readonly string[]): SourceInput[] {
  return paths.map((rel) => ({ path: rel, text: readFileSync(join(CALIBRATION_ROOT, rel), "utf8") }));
}

// Every file under a calibration directory matching `ext`, at its calibration-relative path.
function calibrationTree(rel: string, ext: RegExp): SourceInput[] {
  const files: SourceInput[] = [];
  const walk = (dir: string) => {
    for (const { path: full, isDirectory } of readEntriesSafe(dir).entries) {
      if (isDirectory) walk(full);
      else if (ext.test(full)) files.push({ path: relative(CALIBRATION_ROOT, full).split(sep).join("/"), text: readFileSync(full, "utf8") });
    }
  };
  walk(join(CALIBRATION_ROOT, rel));
  if (files.length === 0) throw new Error(`M9 corpus: calibration directory ${rel} yielded no source files — a directory the detector never read scores identically to one it read and cleared`);
  return files;
}

/** The entries of one scoring call and the findings they were scored against. */
interface M9Pair {
  readonly entries: CorpusEntry[];
  readonly findings: Finding[];
}

interface M9CorpusGroup {
  readonly id: string;
  readonly label: string;
  readonly rows: MatrixRow[];
  /** One pair per detector run, so a consumer can re-derive which finding satisfied which row. */
  readonly pairs: M9Pair[];
}

interface M9CorpusResult {
  rows: MatrixRow[];
  groups: M9CorpusGroup[];
  /** M9-tagged corpus rows that no group scored — fixture presence, not a measurement. */
  unassigned: CorpusEntry[];
  /** sha256 over every fixture path+text the scorer read, so the rows bind to their inputs. */
  inputsSha256: string;
  positivesTotal: number;
  positivesCaught: number;
  negativesTotal: number;
  negativesCleared: number;
  ok: boolean;
}

export function scoreM9Corpus(corpus: readonly CorpusEntry[] = CORPUS): M9CorpusResult {
  const hash = createHash("sha256");
  const read = (files: SourceInput[]): SourceInput[] => {
    for (const f of [...files].sort((a, b) => a.path.localeCompare(b.path))) hash.update(f.path).update("\0").update(f.text).update("\0");
    return files;
  };
  const byId = new Map(corpus.map((e) => [e.id, e]));
  const inCorpus = (entries: readonly CorpusEntry[]): CorpusEntry[] => entries.map((e) => byId.get(e.id)).filter((e): e is CorpusEntry => e !== undefined);
  const scored = new Set<string>();
  const score = (entry: CorpusEntry, findings: ReturnType<typeof detectAppRouterFindings>): MatrixRow => {
    scored.add(entry.id);
    return scoreEntry(entry, findings);
  };

  const groups: M9CorpusGroup[] = [];

  // #848 per-check pairs: one positive + one negative per check, each against its own fixture dir.
  const checkRows: MatrixRow[] = [];
  const checkPairs: M9Pair[] = [];
  for (const { check, dir, neg, framework } of M9_CHECK_FIXTURES) {
    const pos = corpus.find((e) => e.location === `m9-corpus/${check}/positive`);
    const negEntry = corpus.find((e) => e.location === `m9-corpus/${check}/negative`);
    if (!pos || !negEntry) throw new Error(`M9 corpus: check "${check}" has no ${pos ? "negative" : "positive"} row at m9-corpus/${check}/… — the fixture table and the answer key disagree`);
    const posFindings = detectAppRouterFindings(read(loadM9Fixture(`${dir}/positive`, pos.location)), framework);
    const negFindings = detectAppRouterFindings(read(loadM9Fixture(`${dir}/${neg}`, negEntry.location)), framework);
    checkRows.push(score(pos, posFindings), score(negEntry, negFindings));
    checkPairs.push({ entries: [pos], findings: posFindings }, { entries: [negEntry], findings: negFindings });
  }
  groups.push({ id: "per-check", label: "#848 per-check pairs over src/detectors/__fixtures__ (detectAppRouterFindings)", rows: checkRows, pairs: checkPairs });

  // #917/#918 ports: every port × check pair.
  const portRows: MatrixRow[] = [];
  const portPairs: M9Pair[] = [];
  for (const { fw, dir, framework } of M9_PORT_FIXTURES) {
    for (const check of M9_PORT_CHECKS) {
      for (const kind of ["positive", "negative"] as const) {
        const location = `m9-${fw}-corpus/${check}/${kind}`;
        const entry = corpus.find((e) => e.location === location);
        if (!entry) throw new Error(`M9 corpus: port ${fw}/${check} has no ${kind} row at ${location}`);
        const findings = detectAppRouterFindings(read(loadM9Fixture(`${dir}/${check}/${kind}`, location)), framework);
        portRows.push(score(entry, findings));
        portPairs.push({ entries: [entry], findings });
      }
    }
  }
  groups.push({ id: "ports", label: "#917/#918 Remix / TanStack Start port pairs (detectAppRouterFindings with the framework flag)", rows: portRows, pairs: portPairs });

  // #221 client-supplied-owner-id class: the real detector over the committed targets/calibration files.
  const authz = inCorpus(m9AuthzEntries);
  const authzFindings = detectAppRouterFindings(read(calibrationFiles(authz.map((e) => e.location))));
  groups.push({ id: "authz", label: "#221 owner-id authz rows over targets/calibration (detectAppRouterFindings)", rows: authz.map((e) => score(e, authzFindings)), pairs: [{ entries: authz, findings: authzFindings }] });

  // #1238 RSC boundary pair: the whole owasp-react fixture directory.
  const react = inCorpus(owaspReactEntries.filter((e) => e.module === "M9"));
  const reactFiles = read(readNamesSafe(join(CALIBRATION_ROOT, "src/owasp-react")).filter((n) => n.endsWith(".tsx")).sort().map((n) => ({ path: `src/owasp-react/${n}`, text: readFileSync(join(CALIBRATION_ROOT, "src/owasp-react", n), "utf8") })));
  const reactFindings = detectAppRouterFindings(reactFiles);
  groups.push({ id: "rsc-boundary", label: "#1238 OWASP React RSC boundary pair over targets/calibration/src/owasp-react", rows: react.map((e) => score(e, reactFindings)), pairs: [{ entries: react, findings: reactFindings }] });

  // #1883-#1888 OWASP Next.js cache and data-boundary rows: the whole fixture directory, one detector
  // run, so a twin is scored against the same pass that must report its positive.
  const nextjs = inCorpus(owaspNextjsEntries.filter((e) => e.module === "M9"));
  const nextjsFindings = detectAppRouterFindings(read(calibrationTree("src/owasp-nextjs", /\.tsx?$/)));
  groups.push({ id: "owasp-nextjs", label: "#1883-#1888 OWASP Next.js cache and data-boundary rows over targets/calibration/src/owasp-nextjs", rows: nextjs.map((e) => score(e, nextjsFindings)), pairs: [{ entries: nextjs, findings: nextjsFindings }] });

  // #1679 client-render-only authz pair: both server components plus the shared client child.
  const flow = inCorpus(b15NextjsAuthzEntries.filter((e) => e.module === "M9"));
  const flowFindings = detectAppRouterFindings(read(calibrationFiles(CLIENT_RENDER_AUTHZ_FLOW)));
  groups.push({ id: "client-render-authz", label: "#1679 client-render-only authz pair over the app/admin flow", rows: flow.map((e) => score(e, flowFindings)), pairs: [{ entries: flow, findings: flowFindings }] });

  const rows = groups.flatMap((g) => g.rows);
  const unassigned = corpus.filter((e) => e.module === "M9" && !scored.has(e.id));
  const positives = rows.filter((r) => r.kind === "positive");
  const negatives = rows.filter((r) => r.kind === "negative");
  const positivesCaught = positives.filter((r) => r.pass).length;
  const negativesCleared = negatives.filter((r) => r.pass).length;
  return {
    rows,
    groups,
    unassigned,
    inputsSha256: hash.digest("hex"),
    positivesTotal: positives.length,
    positivesCaught,
    negativesTotal: negatives.length,
    negativesCleared,
    ok: unassigned.length === 0 && positivesCaught === positives.length && negativesCleared === negatives.length,
  };
}

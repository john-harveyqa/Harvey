// Free quick-scan tier — the "free diagnosis, gated remediation" freemium model
// (docs/design/quick-scan-tier.md, variant B′). Turns the mechanical scan's Finding[]
// into the free-tier diagnosis: counts, categories, located findings with a plain-English
// risk line, ONE fully-revealed teaser (with its fix), and an A–F grade.
//
// Three invariants this module enforces as real logic, not labels:
//   1. Trust boundary — only ~100%-precision findings (precisionTier "high") reach the
//      free count/grade/list. A single wrong "critical" is credibility-fatal, so heuristic
//      ("review") findings are excluded here, not merely downranked.
//   2. Free/gated split — the free path withholds the fix/remediation for every finding
//      except the single teaser. Location is NEVER gated (anti-shakedown).
//   3. The grade is a HYGIENE grade, never a security verdict (#227). The mechanical tier can
//      only see what it can mechanically verify — dependency and secret hygiene, dangerous
//      config — which is inversely correlated with what actually matters for this audience
//      (tenant isolation, authz). So the headline is two-part: a scope-annotated grade PLUS an
//      explicit risk disclosure naming what was NOT assessed. Source-tier RLS/authz signals ride
//      alongside as non-grading INDICATORS (#220) — the honest teaser, never a verdict.

import { MODULES, moduleOfFinding } from "./audit-coverage.js";
import type { CodebaseSize } from "./scan/codebase-size.js";
import type { MechanicalSourcePopulation } from "./scan/mechanical.js";
import type { DependencyReachability, Finding, Severity } from "./findings.js";
import { SEVERITIES } from "./findings.js";
import { byReachabilityThenSeverity } from "./scan/dep-reachability.js";
import { COMPOSE_CATEGORY } from "./scan/compose-config.js";
import { CI_PIPELINE_CATEGORY, CORS_BARE_WILDCARD_TAXONOMY, POSTMESSAGE_WILDCARD_TAXONOMY } from "./scan/semgrep.js";
import { DOC_CONTEXT_CREDENTIAL_TAXONOMY, NON_SHIPPING_CREDENTIAL_TAXONOMY, UNCONFIRMED_CREDENTIAL_TAXONOMY } from "./scan/secrets.js";
import { printedLocations } from "./scan/evidence-label.js";
import { isDependencyAdvisoryRow, rollUpDependencyAdvisories, type DependencyAdvisoryRollup } from "./quick-scan-dependency-rollup.js";

export type Grade = "A" | "B" | "C" | "D" | "F";

// A diagnosis-only view of a finding: type + location + why-it-matters, no remediation.
// `fix` is present only in the unlocked (paid) report and on the single free teaser.
export interface DiagnosisFinding {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  taxonomy: string;
  location: string;
  risk: string; // plain-English "why it matters" — the Finding's impact line
  fix?: string;
  // #874: for a dependency-CVE row, why it sits where it does in the list. Never gated — the
  // ordering is worthless to a reader who cannot see what it is based on.
  reachability?: DependencyReachability;
  // GitLab #1835: the finding's own evidence, which carries the sentence saying why an informational row
  // was not graded. Set on informational rows only; it is already redacted (#308).
  evidence?: string;
}

// One M6 "looks hand-rolled" indicator class, rolled up for presentation (#267 Phase 2).
// The rollup is the volume rule the operator ruling requires: repeats of the same shape are
// grouped per file rather than listed one row per occurrence, so forty debounces can't bury
// the real signal. `files` is COMPLETE (every file, every location) — the presentation layer
// caps how many it prints, but the report itself never silently truncates.
export interface HandrolledIndicatorClass {
  taxonomy: string; // "M6 — Indicator: cookie parsing"
  shape: string; // the class label shown to the reader — the taxonomy's suffix
  title: string; // the hedged per-finding title (locked vocabulary, shared by the class)
  total: number; // occurrences of this shape across the whole target
  files: { file: string; locations: string[] }[]; // every occurrence, grouped by file
}

export interface QuickScanReport {
  // #1044: the codebase size the pricing page promises is "measured automatically during the free
  // scan". Optional because the pure-transform entry point takes a Finding[] and cannot walk a
  // tree; the CLI measures the target and passes it in, so every real free scan carries it.
  size?: CodebaseSize;
  /** Present on CLI reports; a legacy finding-only transform proves no source population. */
  m1SourcePopulation?: MechanicalSourcePopulation;
  m1AssessmentGap?: string;
  grade?: Grade;
  score?: number;
  gradeScope: string; // the grade annotated with what it does and does not cover (#227)
  riskDisclosure: string; // what this tier could NOT assess — always shown, never softened
  total: number; // GRADED findings only — the count the grade actually reflects
  countsBySeverity: Record<Severity, number>;
  categories: { category: string; count: number }[];
  findings: DiagnosisFinding[];
  informational: DiagnosisFinding[]; // seen, reported, deliberately not graded (#213)
  // #1543: the dependency advisories among them, rolled up per package. They are NOT also in
  // `informational`: each row is in exactly one place, here with its package's other advisories, and
  // every row of every rollup is carried in full (`advisories`). Not graded, like the rest of #213.
  dependencyRollups: DependencyAdvisoryRollup[];
  indicators: DiagnosisFinding[]; // source-tier tenant-isolation/authz signals, not verdicts (#220)
  handrolled: HandrolledIndicatorClass[]; // M6 "looks hand-rolled" indicators, rolled up (#267)
  sample: DiagnosisFinding | null; // the one teaser, always shown with its fix
  reviewTierExcluded: number; // review-tier findings the report shows nowhere else; coverage rows are not findings (GitLab #2637)
  reviewTierRepeats: number; // review-tier rows not counted because they repeat a listed credential (GitLab#3921)
  reviewTierRepeatsOfCounted: number; // review-tier rows not counted because reviewTierExcluded already counts their credential (GitLab#4003)
  dataSent?: string[]; // what the run sent from the scanning machine (GitLab #2898); set by the CLI, which made the run
  locked: boolean;
  gated: string[]; // what the unlock delivers
}

// Grade penalties per verified finding. Weighted so a single verified Critical (leaked
// service-role key, RSC RCE) alone drops the repo out of a passing grade — matching the
// severity these carry for this audience. Flavor, not core payload (design §2).
const SEVERITY_PENALTY: Record<Severity, number> = {
  Critical: 50,
  High: 20,
  Medium: 8,
  Low: 3,
  Perf: 0,
  Info: 0,
  Watch: 0,
};

// What the unlock actually delivers. This is sales copy on the one surface a prospect reads, so
// the fail-loud doctrine applies to it exactly as it applies to a coverage row: EVERY LINE HERE
// MUST NAME A CAPABILITY THAT EXISTS IN THIS REPO TODAY. #866 found it advertising SARIF export,
// PR checks, and monitoring, none of which existed — a commercial-representation risk, not a
// roadmap entry. Each line below is backed by shipped code: remediation text rides on every
// Finding.fix; the deep scan is the LLM pass + src/pentest; the re-scan diff is
// `run-audit --baseline` (src/audit-diff.ts); the PDF is report-template/render.mjs; SARIF is
// src/sarif.ts behind `--sarif-out` (#867); the CycloneDX SBOM is src/sbom.ts behind `--sbom-out`
// (#887). Adding a line for something unbuilt is a defect.
const GATED_CAPABILITIES = [
  "The fix / remediation steps for every finding above",
  "The DEEP scan: LLM semantic review + live RLS/auth pen test",
  "A re-scan diffed against this one — what you resolved, what's still open, what's new",
  "The written report as a PDF, plus SARIF for your own code-scanning / ASPM tooling",
  "A CycloneDX SBOM of your dependency tree, for procurement and security questionnaires",
];

// Categories that are high-precision about the FACT but not about EXPLOITABILITY, so they are
// reported in full and deliberately excluded from the grade (#213/#227). A dependency whose
// version falls in a CVE range is an exact version match, not a proven vulnerability: whether it
// is reachable depends on deployment context (a Vercel-hosted middleware CVE is auto-patched).
// Grading on it produced F's built entirely on unverified version matches while the real
// vulnerability went unmentioned — worse than silence, because a prospect who bumps the version
// believes they cleared their top risk. Keyed on category as the default because every finding
// this category carries TODAY is a version match (crisp or approximate) — but the category isn't
// the actual test. `exploitabilityVerified` (src/findings.ts) is: a finding that earns that flag
// is claiming confirmed exploitability, not just a version overlap, and grades despite its
// category (#260) — the decision travels with the finding that knows its own evidence quality,
// not a category-wide guess.
// "License compliance" (#456) joins the set for the same reason: a copyleft SPDX match or a
// missing-license disclosure is a legal judgment about redistribution terms, not a security
// verdict — surfaced in full, never auto-failing the grade.
// "CI/CD pipeline hygiene" (#996) joins for the same fact-vs-exploitability split: a curl|sh or
// expression-injection in a workflow file is exact about the pattern, but exploitability hinges
// on repository/trigger settings the scan cannot see — and the headline grade presents itself as
// a grade of the APP's code. Reported in full (its own free-report section, never "not
// assessed"), outside the grade.
// GitLab #3102: Compose findings join for the same split. A privileged container or a published database port is
// exact about the file, but whether the file is a production deployment or a developer's local stack is not in it.
const NON_GRADING_CATEGORIES = new Set(["Dependency CVE", "License compliance", CI_PIPELINE_CATEGORY, COMPOSE_CATEGORY]);

// #934: the finding-level version of the same fact-vs-exploitability split, keyed on taxonomy
// because the category ("Secret exposure") still carries real graded Criticals. A credential-FORMAT
// match in docs/example-deployment content (src/scan/secrets.ts isDocExamplePath) is exact about the
// string and near-certainly a shipped placeholder — grading it produced carbon's false F (0/100),
// 14 "Criticals" that were all self-hosting docs and example docker-composes. Reported in full,
// never graded; a TruffleHog live-VERIFIED secret never carries this taxonomy and grades as before.
// #996 adds the two confirm-intent classes measured as grade-level FPs on carbon: a bare wildcard
// CORS header with no credentials signal (the correct shape for a deliberately-public endpoint —
// 7/7 of carbon's graded CORS Highs; wildcard+credentials and reflected-origin still grade), and
// postMessage(data, "*") (a leak only if the data is sensitive — a semantic judgment reserved to
// the paid LLM tier). Both stay fully reported with the reason stated on the finding.
// GitLab #1715 extends the #934 class to test, dev-tooling and marked-placeholder credentials.
const NON_GRADING_TAXONOMIES = new Set([DOC_CONTEXT_CREDENTIAL_TAXONOMY, NON_SHIPPING_CREDENTIAL_TAXONOMY, CORS_BARE_WILDCARD_TAXONOMY, POSTMESSAGE_WILDCARD_TAXONOMY]);

const isNonGrading = (f: Finding): boolean =>
  (NON_GRADING_CATEGORIES.has(f.category) || NON_GRADING_TAXONOMIES.has(f.taxonomy)) && !f.exploitabilityVerified;

// The free tier draws ONLY from the ~100%-precision tier (#25's precisionTier tag).
// Everything else is heuristic and must not enter the free count/grade.
//
// #1301: `precisionTier` is a tag the DETECTOR sets, so this filter alone never asked whether the
// rule behind a finding had ever been validated. What backs the tag now is a BUILD-TIME gate, not a
// runtime one: src/scan/rule-corpus-pairing.test.ts fails `pnpm verify` if any `harvey-*` rule
// lacks a positive corpus entry it caught and a benign twin it stayed silent on.
//
// #1414 — THE BOUND OF THAT GATE, STATED WHERE THE CLAIM IS MADE. This comment used to end "so an
// unvalidated rule never reaches a client's grade, because the build gate stops it reaching `main`",
// full stop. That holds for `harvey-*` SEMGREP RULES and only for them: the gate enumerates
// `src/scan/rules/semgrep/*.yml` and nothing else, while `precisionTier: "high"` is also set by the
// AST detectors, the secret scanners, the dependency and licence checks, and third-party semgrep
// packs — none of which it can see, and none of which has an equivalent pairing gate.
// MEASURED 2026-08-01 by `freeCountCoverage()` over the committed dry-run: of 164 high-tier
// findings, 110 come from an enumerated harvey-* rule and **54 (32.9%) do not** — committed
// credentials, the M1 object-level-authz detector, static-RLS migration checks, dependency/licence
// checks and two third-party packs. Do not quote those figures: `pnpm validate:calibration` prints
// the current split on every run (FREE-COUNT COVERAGE OF THAT GATE), because a bound nobody
// re-measures becomes a belief.
//
// #1676 — THAT SHARE IS NO LONGER UNGATED, AND THE HALVES ARE NO LONGER ONE NUMBER. #1414's reason
// for stopping at a measurement ("none of them is a rule id you can pair against a corpus row") was
// re-tested and is false of the predicate as written: it keys on TAXONOMY, so the same pairing now
// runs over the outside engines too (`freeCountOutsideUnits` + `pairUnits`). MEASURED 2026-08-01:
// 19 outside taxonomies — 8 pair on both halves, 8 have a scoring positive but no benign twin, 3
// have no scoring positive and are DISCLOSED per-unit in UNSCORED_OUTSIDE_UNITS.
//
// And the negative half of the WHOLE gate was smaller than it reported. `stem()` mapped a bare
// dotfile to the empty string and every string starts with "", so `.npmrc` was a benign-twin
// candidate for every rule: MEASURED 2026-08-01, 82 of 114 harvey-* rules were "paired" against it.
// With that fixed, 67 of 114 harvey-* rules and 8 of 19 outside units have NO benign twin, all 75
// enumerated in TWIN_BACKLOG as a ratchet. So read the covered share as a claim about the POSITIVE
// half — "a corpus positive would notice if this stopped firing" — and read the silence half off
// TWIN_BACKLOG, per unit, rather than off one percentage.
//
// AND WHEN YOU RUN IT, THE NUMBER WILL NOT MATCH THIS ONE — the two figures are over DIFFERENT
// POPULATIONS, both correct, so a reader reconciling them is not looking at a drifted bound.
// This comment: the COMMITTED dry-run artifact (`dry-run/findings.json`, the default argument of
// `freeCountCoverage()`) — 164 high-tier, 54 outside (32.9%), MEASURED 2026-08-01. `validate-
// calibration`: THIS RUN's LIVE findings, a larger population by construction and re-measured on
// every run. The artifact is the smaller population by construction: the dry-run harness
// deliberately pins off the inputs that are not deterministic (slopsquat, the licence check's
// live-registry fallback, the built-bundle secret pass), and it is a snapshot besides. The live run
// is the stronger reading of the same bound — an artifact goes stale; a live scan is this run.
//
// The filter is deliberately NOT gated on validation status at runtime. Two separate reasons, and
// #1414 rejected the first one standing alone. (a) PER-FINDING gating would trade a precision risk
// for a silent omission — a client repo can exercise a rule on shapes the corpus has no fixture for
// — and silent omission is the worse of the two. (b) PER-RULE gating, which has neither problem, was
// prototyped and MEASURED rather than argued away: `freeCountCoverage().droppedByPerRuleGate` is the
// set a validation-gated free count would withhold, and it is EMPTY, and empty by construction —
// the build gate above fails `pnpm verify` on an unpaired rule, so one never reaches `main` and
// therefore never reaches a client scan. Wiring a runtime filter over a provably-empty set would ship
// a check with no failing direction. Whether the tag is the intended contract for the free count is an
// open product ruling (#1301/#1414), and this comment is not that ruling.
//
// #1415: the second filter is the COMMERCIAL one. `precisionTier` answers "is this row exact enough
// to show for free"; `MODULES[...].freeTier` answers "is this module's output part of the free
// product at all" — an operator ruling (2026-07-28, recorded on MODULES in src/audit-coverage.ts),
// not an engineering fact, which is why it reads a field rather than re-deriving one from `needs`.
// This is the path that gates what a free-tier client actually receives, so flipping one module's
// `freeTier` changes the free output with no other code change. Verified in quick-scan.test.ts by
// flipping M4 and watching an M4 finding leave the free set.
export function selectFreeFindings(findings: Finding[]): Finding[] {
  return findings.filter((f) => f.precisionTier === "high" && MODULES[moduleOfFinding(f.taxonomy)].freeTier);
}

// Of the free (high-precision) findings, the subset the grade is computed from: the classes that
// are exact at the mechanical layer AND mean what they say (#227). Everything else stays visible
// as informational.
export function selectGradedFindings(findings: Finding[]): Finding[] {
  return selectFreeFindings(findings).filter((f) => !isNonGrading(f));
}

// Source-tier tenant-isolation / authz signals (#220). These are INDICATORS, never verdicts: the
// static tier can see a policy's shape but cannot prove how it behaves against a live database,
// so they are surfaced loudly and never counted in the grade. Deliberately drawn from the review
// tier — this is the one place a review-tier signal is shown in the free output, because staying
// silent about a probable cross-tenant hole to protect a precision claim is the worse failure.
const INDICATOR_CATEGORY = "Multi-tenant security";

export function selectIndicators(findings: Finding[]): Finding[] {
  return findings.filter((f) => f.precisionTier === "review" && f.category === INDICATOR_CATEGORY);
}

// The M5 rows quick-scan hands the scorecard, which counts and lists them in its M5 section. One selector for both
// readers, so what the scorecard shows is never also counted as left out (GitLab #2637).
export function selectScorecardM5Rows(findings: readonly Finding[]): Finding[] {
  return findings.filter((f) => f.taxonomy.startsWith("M5 — "));
}

// M6 "looks hand-rolled" indicators (#267) — the second non-grading indicators section, same
// #227 framing as the RLS/authz one: descriptive, hedged, never a verdict, never in the grade.
// Keyed on the taxonomy prefix the detectors (src/detectors/handrolled.ts) and their language
// lock already guarantee.
const HANDROLLED_TAXONOMY_PREFIX = "M6 — Indicator: ";

function selectHandrolledIndicators(findings: Finding[]): Finding[] {
  return findings.filter((f) => f.taxonomy.startsWith(HANDROLLED_TAXONOMY_PREFIX));
}

// The volume rule (#267 Phase 2, the operator ruling's risk #2): group per class, then per
// file, ordered most-occurrences-first. Nothing is dropped — `files` carries every location;
// only the text renderer caps how many FILES it prints (HANDROLLED_FILES_SHOWN) and it always
// states what it didn't print. Presentation problem, presentation-layer fix: the underlying
// Finding[] (detect-static output, the --json report) stays one row per occurrence.
export const HANDROLLED_FILES_SHOWN = 3;

export function rollupHandrolled(findings: Finding[]): HandrolledIndicatorClass[] {
  const byTaxonomy = new Map<string, Finding[]>();
  for (const f of selectHandrolledIndicators(findings)) {
    const list = byTaxonomy.get(f.taxonomy) ?? [];
    list.push(f);
    byTaxonomy.set(f.taxonomy, list);
  }
  return [...byTaxonomy.entries()]
    .map(([taxonomy, hits]) => {
      const byFile = new Map<string, string[]>();
      for (const h of hits) {
        const file = h.location.replace(/:\d+$/, "");
        const locs = byFile.get(file) ?? [];
        locs.push(h.location);
        byFile.set(file, locs);
      }
      return {
        taxonomy,
        shape: taxonomy.slice(HANDROLLED_TAXONOMY_PREFIX.length),
        title: hits[0]!.title,
        total: hits.length,
        files: [...byFile.entries()]
          .map(([file, locations]) => ({ file, locations }))
          .sort((a, b) => b.locations.length - a.locations.length || a.file.localeCompare(b.file)),
      };
    })
    .sort((a, b) => b.total - a.total || a.taxonomy.localeCompare(b.taxonomy));
}

// Section copy for the free report, exported so the CLI renders exactly these strings and the
// language-lock test can gate them alongside the detector vocabulary: hedged, no replacement
// named, no defect asserted — drifting to "should be replaced" voids the free/paid split.
export const HANDROLLED_SECTION_TITLE = "Looks hand-rolled — may be worth investigating";
export const HANDROLLED_SECTION_BLURB =
  "Recognisable hand-rolled shapes in your source. NOT counted in the grade, and no defect is " +
  "asserted — each may be a deliberate choice. The deep scan triages every one: genuine " +
  "reinvention, or a reasonable decision worth a WHY comment.";

function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) counts[f.severity]++;
  return counts;
}

function categorize(findings: Finding[]): { category: string; count: number }[] {
  const byCategory = new Map<string, number>();
  for (const f of findings) byCategory.set(f.category, (byCategory.get(f.category) ?? 0) + 1);
  return [...byCategory.entries()]
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));
}

// #996 (decision D): the grade penalizes DISTINCT problem classes, not copies. The first
// instance of a class (keyed by taxonomy) carries its full severity penalty; each repeat of the
// SAME class adds this small increment instead — one misconfiguration copy-pasted seven times is
// one problem plus change, not seven (carbon: 7 identical CORS hits were an automatic F, while
// three genuinely different Highs still sum to one). Capped at the severity's own penalty so a
// repeat can never cost more than a first instance (relevant for the zero-penalty severities).
// Repeats are still listed and counted in full — only the arithmetic stops multiplying.
const REPEAT_PENALTY = 3;

// Grades the HYGIENE classes only — the caller passes selectGradedFindings' output. Passing an
// ungraded class here would silently re-create the #213 inversion.
// Pinned promises (#244, consciously re-recorded under #996): 1 Critical → F, 1 High → B, and
// two DISTINCT-class Highs → D. What #996 changed: two SAME-class Highs are now C, not D.
export function computeGrade(findings: Finding[]): { grade: Grade; score: number } {
  const byClass = new Map<string, Finding[]>();
  for (const f of findings) {
    const list = byClass.get(f.taxonomy) ?? [];
    list.push(f);
    byClass.set(f.taxonomy, list);
  }
  let penalty = 0;
  for (const instances of byClass.values()) {
    // Most severe instance charges the class's full penalty, deterministically, whatever order
    // the findings arrived in; the rest are repeats.
    const penalties = instances.map((f) => SEVERITY_PENALTY[f.severity]).sort((a, b) => b - a);
    penalty += (penalties[0] ?? 0) + penalties.slice(1).reduce((sum, p) => sum + Math.min(p, REPEAT_PENALTY), 0);
  }
  const score = Math.max(0, 100 - penalty);
  return { grade: gradeOf(score), score };
}

// The single 0–100 → A–F curve. Exported because the #1305 health scorecard grades four more
// dimensions on their own measures and must land them on THIS curve — two scales in one report
// would make two rows labelled "B" mean different things.
export function gradeOf(score: number): Grade {
  return score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
}

// The grade never travels without its scope (#227) — "B" alone reads as a security verdict, which
// is exactly the claim this tier cannot make.
const RISK_DISCLOSURE =
  "Tenant isolation and authorization were NOT assessed from source — those need the deep scan " +
  "(LLM semantic review + live RLS/auth pen test). This grade covers mechanically-verifiable " +
  "hygiene only; it is not a statement that the app is secure.";

const INDICATOR_DISCLOSURE =
  " Potential tenant-isolation issues were spotted in your source and are listed below as " +
  "indicators — unconfirmed, and confirmed or cleared only in the deep scan.";

function gradeScopeLine(grade: Grade, indicatorCount: number): string {
  const base = `${grade} — hygiene only; tenant isolation and authz not assessed.`;
  return indicatorCount > 0 ? `${base} ${indicatorCount} potential issue${indicatorCount === 1 ? "" : "s"} flagged for the deep scan — see indicators.` : base;
}

const severityRank = (s: Severity): number => SEVERITIES.indexOf(s);

// The teaser: the single finding whose fix is revealed free, chosen as the most severe
// verified finding (deterministic id tiebreak) — the best converter is a complete example
// on the user's own most serious issue.
export function pickSample(findings: Finding[]): Finding | null {
  if (findings.length === 0) return null;
  return [...findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.id.localeCompare(b.id))[0]!;
}

function toDiagnosis(f: Finding, includeFix: boolean, shown: (location: string) => string): DiagnosisFinding {
  const d: DiagnosisFinding = {
    id: f.id,
    title: f.title,
    severity: f.severity,
    category: f.category,
    taxonomy: f.taxonomy,
    location: shown(f.location), // never gated
    risk: f.impact,
  };
  if (includeFix) d.fix = f.fix;
  if (f.reachability) d.reachability = f.reachability;
  return d;
}

// Build the quick-scan report. `unlocked` models the paid boundary as a flag: locked (free)
// withholds every fix except the teaser's; unlocked reveals all fixes. The precision filter
// and the always-shown location apply in both modes.
export function buildQuickScanReport(findings: Finding[], opts: {
  unlocked?: boolean;
  size?: CodebaseSize;
  m1SourcePopulation?: MechanicalSourcePopulation;
  m1AssessmentGap?: string;
} = {}): QuickScanReport {
  const unlocked = opts.unlocked ?? false;
  // GitLab #3970: rows are chosen and counted on the real location; only what the report prints is masked.
  const printed = printedLocations(findings);
  const places = new Map(findings.map((f, i) => [f.location, printed[i]!.location]));
  const shown = (location: string): string => places.get(location)!;
  const free = selectFreeFindings(findings);
  const graded = free.filter((f) => !isNonGrading(f));
  // #874: the CVE list ships ordered — most-reachable first, severity as the tiebreak — so the row
  // a reader should look at first is first. The grade is untouched: these are still non-grading.
  // GitLab #2898: an untested match that is not graded is review tier, and still listed: a real key must not go unseen.
  const unconfirmed = findings.filter((f) => f.taxonomy === UNCONFIRMED_CREDENTIAL_TAXONOMY);
  const nonGrading = [...free.filter(isNonGrading), ...unconfirmed].sort(byReachabilityThenSeverity((f) => severityRank(f.severity)));
  const informational = nonGrading.filter((f) => !isDependencyAdvisoryRow(f));
  const dependencyRollups = rollUpDependencyAdvisories(nonGrading.filter(isDependencyAdvisoryRow), findings, (f) => toDiagnosis(f, unlocked, shown));
  const indicators = selectIndicators(findings);
  const handrolled = rollupHandrolled(printed);
  // GitLab#3470 (operator decision 2026-12-28): a second tool's row for a credential the report already lists is shown
  // elsewhere. The scan marks it where it holds the listed value (repeatsListedRow; Semgrep too since GitLab#3921);
  // an unmarked row is counted. A credential nothing lists is counted once, its later rows marked repeatsCountedRow (GitLab#4003).
  const repeated = findings.filter((f) => f.repeatsListedRow || f.repeatsCountedRow);
  const shownElsewhere = new Set([...indicators, ...selectHandrolledIndicators(findings), ...unconfirmed, ...selectScorecardM5Rows(findings), ...repeated]);
  // Heuristic signals kept out of the grade. A row saying what was not assessed is not a signal, whatever tier it
  // carries (GitLab #2637).
  const signals = findings.filter((f) => f.precisionTier === "review" && f.confidence !== "N/A" && f.category !== "Coverage");
  const { grade, score } = computeGrade(graded);
  const m1AssessmentGap = opts.m1AssessmentGap || (opts.m1SourcePopulation?.productJsTs.files === 0
    ? `No JS/TS product source was inspected by the mechanical scan. ${opts.m1SourcePopulation.provenance} ${opts.m1SourcePopulation.falsifier}`
    : undefined);
  const sample = pickSample(graded);
  return {
    ...(opts.size ? { size: opts.size } : {}),
    ...(opts.m1SourcePopulation ? { m1SourcePopulation: opts.m1SourcePopulation } : {}),
    ...(m1AssessmentGap ? { m1AssessmentGap } : { grade, score }),
    gradeScope: m1AssessmentGap ? `NOT ASSESSED — ${m1AssessmentGap}` : gradeScopeLine(grade, indicators.length),
    riskDisclosure: m1AssessmentGap
      ? "No M1 hygiene grade was assigned because no JS/TS product source was inspected. Mechanical findings and independently assessed module results remain visible; they do not establish that the missing product source is clean."
      : indicators.length > 0 ? RISK_DISCLOSURE + INDICATOR_DISCLOSURE : RISK_DISCLOSURE,
    total: graded.length,
    countsBySeverity: countBySeverity(graded),
    categories: categorize(graded),
    findings: graded.map((f) => toDiagnosis(f, unlocked, shown)),
    informational: informational.map((f) => ({ ...toDiagnosis(f, unlocked, shown), evidence: f.evidence })),
    dependencyRollups,
    indicators: indicators.map((f) => toDiagnosis(f, unlocked, shown)),
    handrolled,
    sample: sample ? toDiagnosis(sample, true, shown) : null,
    // A row the report shows elsewhere (indicators, untested matches and a second tool's row for one, the M5
    // section) is not part of this "excluded" tally.
    reviewTierExcluded: signals.filter((f) => !shownElsewhere.has(f)).length,
    reviewTierRepeats: signals.filter((f) => f.repeatsListedRow).length,
    reviewTierRepeatsOfCounted: signals.filter((f) => f.repeatsCountedRow).length,
    locked: !unlocked,
    gated: unlocked ? [] : GATED_CAPABILITIES,
  };
}

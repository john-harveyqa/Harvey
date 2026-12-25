// The record shapes of the external-repo corpus: what a baseline row, a not-assessed entry, a
// mutation score, a target and a free-tier expectation look like once they are loaded. The values
// are not here. A target's scan definition is in external-corpus.ts, its measured rows and notes are
// in corpus-baselines/<slug>.json (GitLab #1119, #2078), and the policy modules beside this file
// (corpus-module-classification.ts, corpus-scoring.ts, corpus-drift-explanation.ts,
// corpus-free-tier.ts) take these shapes as arguments and import no target data.

import type { M8CorpusConfig } from "./m8-corpus.js";

export interface ModuleBaseline {
  // Findings that count as work: everything the detectors emit at a severity other than "Info".
  // #230 demoted the exhaustive-deps class to Info rather than dropping it, so a raw total would
  // still count 31 style notes as perf work — `counted` is the number the report stands behind.
  counted: number;
  // Every finding the module emits at this commit, Info included. Pinned too: a change in the
  // Info tail is a real behavior change worth seeing, just not a graded one.
  total: number;
  // #1485 — this target/module pair is a FALSE-POSITIVE FLOOR: its job in the corpus is to stay
  // silent, so that a widening rule lights it up and fails the drift run. Until this flag the role
  // was written in prose only, and #1485 found the M7 floor sitting at 0% precision — a negative
  // control that had already saturated could no longer fail in the direction it was built to fail
  // in. `fpFloorViolations` makes the role machine-checked: a declared floor with `counted > 0` is
  // a hard failure, which is what closes the escape hatch the issue names ("do not resolve this by
  // removing the target's graded rows from the baseline"). Raising the baseline to absorb a new
  // graded row is exactly what now fails.
  fpFloor?: true;
  // GitLab #1769: files the module's detector read, on a SCHEDULED_ONLY_MODULES row and no other. A
  // zero count is only evidence together with it: on most pins these detectors read no file at all.
  unitsExamined?: number;
  note: string;
}

// A module that did not execute is recorded with the REASON, never omitted and never zero —
// zero would read as "clean" (CLAUDE.md's coverage guard; the same discipline as moduleRan in
// coverage-scorecard.ts).
//
// #1436 added `falsifier`, and the answer to that issue's "gains the structure or moves to where the
// registry can see it — decide which, and say why" is BOTH, because each half closes a hole the
// other leaves open.
//
// The reasons MOVE: every not-run carries a `REASON:`/`KIND:`/`PROVENANCE:`/`FALSIFIER:` block in a
// comment beside its target's registry entry in external-corpus.ts. `collectReasons` already reads every `.ts` file under `src/`, so
// that alone is what puts these claims inside `pnpm validate-reasons --revalidate` — no new plumbing,
// and the same convention every other recorded reason in the repo uses.
//
// The type ALSO gains the structure, because a comment can be deleted while the object stays, and
// then the module is silently unwatched again — the exact failure mode this issue exists to close.
// A required `falsifier` makes a reason-less not-run fail to compile, and
// external-corpus.test.ts's "#1436" block asserts every one of these strings appears verbatim as the
// `FALSIFIER:` of a parsed block in external-corpus.ts. Deleting the block therefore fails the suite rather
// than quietly un-watching the claim.
export interface ModuleNotRun {
  reason: string;
  /**
   * The command that EXITS 0 WHEN THIS BLOCKER IS GONE — the one-way contract from
   * src/recorded-reasons.ts. Non-zero = still blocked; 127 = could not be verified, which fails the
   * gate rather than passing as "still blocked" (#1426: a bare `grep` exits 2 and a broken pipe
   * exits 1, so every falsifier here ends in an explicit `exit 0` / `exit 1`).
   */
  falsifier: string;
}

// #300: M8 on a target with a REAL suite is measured as a mutation score, not a finding count —
// a distinct shape rather than a reused ModuleBaseline, because `counted: 100` would be read by
// every other scorer here as "100 findings" when it means "100% of mutants killed". The two
// zero-test targets keep their ModuleBaseline: there the #224 finding IS the measurement, and a
// finding count is exactly the right unit for it.
//
// #319: `coveredScope` is REQUIRED, not optional, and that is the whole point. A mutation score is
// only ever measured over the files Stryker's `mutate` glob names (m8-corpus.ts scopes it to the
// files the suite actually covers). proposit's 100% is 100% of ONE file in an otherwise-untested
// repo; boxyhq's 20% is over one file out of a 23k-line tree. A bare percentage reads as a
// repo-level test-quality claim and is a misrepresentation — the corpus's own trust-budget lesson
// (#263) one level up. Making the covered files a required field means no MutationBaseline can be
// constructed, and formatMutationClaim means no score can be printed, without the denominator that
// makes "100% over one file" legible.
export interface MutationBaseline {
  mutationScore: number; // percent, as summarizeMutationReport computes it
  killed: number;
  valid: number; // mutants Stryker could actually judge (excludes Ignored/CompileError)
  // #319: the files the score is measured over — Stryker's `mutate` scope, a subset of the repo,
  // NEVER the whole tree. Always non-empty; this is the denominator that keeps the score honest.
  coveredScope: string[];
  // #432: the ± band on `killed` a Stryker re-run is allowed to land in and still count as a match.
  // Defaults to 0 (exact match) — a target only earns a nonzero tolerance after being MEASURED
  // flaky across multiple runs, never added defensively. See scoreMutationBaseline's header for why
  // exact equality is the right default and what earns an exception.
  tolerance?: number;
  note: string;
}

export function isMutationBaseline(m: ModuleBaseline | ModuleNotRun | MutationBaseline): m is MutationBaseline {
  return "mutationScore" in m;
}

// #413: authorship provenance of a corpus repo, classified by evidence (commit trailers, AI-tool
// files like CLAUDE.md/.cursor/rules, comment style, contributor/release history) — NOT by naming
// prior. This is metadata for the M6 hand-rolled-frequency measurement, which asks whether the
// catalogue's "common in AI code" shapes actually appear more in AI-authored code than in
// professional code. It does not touch the measured per-module drift baselines.
//   - professional : org/maintained product, human contributors, no AI fingerprints
//   - ai-assisted  : AI trailers/CLAUDE.md but a capable-dev population (real team, CI, no slop)
//   - ai-generated : AI-authored MVP (Claude co-author / cursor rules driving the build), the
//                    non-engineer vibe-coding population M6's wedge actually targets
//   - unclear      : ambiguous evidence (recorded honestly, never forced into a tier)
export type Provenance = "professional" | "ai-assisted" | "ai-generated" | "unclear";

/** Operator permission to install one retained mixed-lock input; never a target declaration. */
export interface CorpusInstallationPolicy {
  kind: "operator-selected";
  targetSlug: string;
  targetRevision: string;
  sourceRoot: ".";
  packageManager: "pnpm";
  packageManagerVersion: string;
  lockfile: "pnpm-lock.yaml";
  installConfigurationSha256: string;
  provenance: string;
}

export interface ExternalTarget {
  slug: string; // local clone dir name used by the sweep, and the name of the target's baseline file
  repo: string; // owner/name on GitHub
  commit: string; // pinned — baselines are only meaningful against this tree
  installationPolicy?: CorpusInstallationPolicy;
  license: string;
  // #413: authorship provenance (see Provenance above). Metadata only — the drift baselines
  // are unaffected. `provenanceNote` records the evidence the verdict rests on.
  provenance: Provenance;
  provenanceNote: string;
  // The security verdict from the 2026-07-12 sweep, as filed for responsible disclosure.
  // Kept alongside the quality baselines because #222's operator correction is explicit: this
  // corpus gates the WHOLE audit, not just security.
  securityVerdict: string;
  disclosureIssue?: number;
  // #279: clone-relative path to the target's SQL migrations, for corpus-drift.ts to feed
  // classifyMigrationSql. Undefined means "no schema input this classifier can read". #299 closed
  // the one target this used to name (boxyhq's double-quoted Prisma migration.sql) by extending
  // parseColumns/parseTableNames to read quoted identifiers. tanstack-com (Drizzle TypeScript schema
  // only) names none, and its M10 is a not-assessed entry with the measured reason (#2079).
  schemaPath?: string;
  // #278: quality-scan's knip pass (dead code) and detect-static's slop pass (style) both emitted
  // `M5 —` findings that used to be merged into one scored module, double-counting M5 (subscription-
  // payments read 18 against a measured 8). They measure different things and drift independently,
  // so each gets its own key and its own baseline — moduleMatches (corpus-module-classification.ts) is
  // the real match rule that keeps them apart (a shared "M5 " prefix does not tell them apart).
  // M8 alone may also carry a MutationBaseline (#300): on a target with a real suite it is scored
  // as a mutation percentage by scoreMutationBaseline, not by counting findings.
  // #360: "M4-diverged" is the near-miss security-clone pass (src/diverged-clones.ts) — same
  // split rationale as M5-knip/M5-slop: it shares M4's taxonomy prefix but is a different
  // detector with a different (review-tier, similarity-threshold) drift profile, so it gets its
  // own baseline instead of silently moving M4's.
  // "M8-intent" (#372, split here alongside #252) is detect-static's test-intent pass —
  // assertion-free/tautological/happy-path-only test shapes. It shares M8's taxonomy prefix but
  // is a static detector over test files, a different measurement from the mutation tier that
  // owns the plain "M8" key (MutationBaseline, the #224/#252 suite-absent finding, or not-run).
  // Without the split, a test-intent finding would read as evidence against an M8 MUTATION
  // not-run reason — the false "reason may be stale" alarm the 2026-07-17 drift runs showed on
  // saas-lite.
  // "M6-indicator" (#483) is detect-static's free-tier hand-rolled-shape pass (src/detectors/
  // handrolled.ts, #267) — findings taxonomied "M6 — Indicator: …". Every one is severity "Info"
  // BY DESIGN (#267's non-grading ruling), so `counted` here does not mean "non-Info count" the way
  // it does for every other module: that would score every target's M6-indicator baseline as a
  // permanent 0 and the drift check would never be able to fail, which is the opposite of #483's
  // point. countedFor special-cases this module to count every match regardless of severity —
  // `counted` and `total` are therefore always equal for this key.
  // "M1-boundary" (#1459) is the M9 boundary pass's own authorization output — server-mutation
  // missing-auth and client-supplied-owner-id — which #221 routes to an `M1 —` taxonomy. It shares
  // no prefix with any M9 baseline, so before this key those rows were scored by nothing at all and
  // the detectors producing them could be deleted without moving a number. It is scored on every
  // target for the same reason M5-slop and M6-indicator are: detect-static needs no install, so a
  // zero here is a real FP floor rather than an absent measurement.
  // "M1-bola-owner" and "M1-job-tenant-scope" (GitLab #1769) are the two path-gated mechanical-scan
  // detectors. They are scored on a scheduled run only: SCHEDULED_ONLY_MODULES, corpus-module-classification.ts.
  modules: Partial<Record<"M1-bola-owner" | "M1-job-tenant-scope" | "M4" | "M4-diverged" | "M5-knip" | "M5-slop" | "M6-indicator" | "M7" | "M8-intent" | "M9" | "M10", ModuleBaseline | ModuleNotRun>>
    & { M8: ModuleBaseline | ModuleNotRun | MutationBaseline; "M1-boundary": ModuleBaseline | ModuleNotRun };
  // #300: the vendored Stryker config for targets scored by the M8 workflow. Absent means M8 is
  // either not-run (with a reason) or a zero-test target whose #224 finding is the measurement.
  m8?: M8CorpusConfig;
  // #322: per-module scan roots. A module listed here scans the named clone-relative subtree
  // instead of the repo root (today only M5-knip supports this — knip needs the tree that
  // actually carries the package.json). The cost this buys back is honesty-critical: the scoped
  // module measures a DIFFERENT tree than the whole-repo modules, so scoreExternalBaseline
  // stamps every scored row of such a target with its scanned scope — the disagreement is
  // recorded in the output, and cross-module comparisons on the target are scope-invalid.
  scanRoots?: { "M5-knip"?: string };
  // #1524: clone-relative directories DELETED from the disposable clone before any module scans
  // it — for a target that vendors another project's full source tree inside its own repo (a
  // reference copy, not application code). Without this, every whole-repo module counts the
  // vendored tree's own findings as this target's baseline: MEASURED on effective (this PR),
  // `repos/effect` (a full checkout of the Effect-TS monorepo, 1769 files / ~501k lines) produced
  // 2699 of 2713 static-detect findings (99.5%) and 2682 of 2699 quality-scan findings (99.4%) —
  // a baseline that would be almost entirely about a third-party library's own duplication/test
  // shapes, not this target's ~47-file app. `schemaPath` and `installTargetDeps` are unaffected:
  // both resolve against the clone ROOT, which this never touches.
  vendoredSubtrees?: string[];
}

export function isNotRun(m: ModuleBaseline | ModuleNotRun | MutationBaseline): m is ModuleNotRun {
  return "reason" in m;
}

// #227's free-tier calibration invariant, as data. The product promise in one line: the free tier
// must not cry wolf on a decent repo, and must not stay quiet on a bad one. #244 encoded this over
// SYNTHETIC findings — which can only prove the grading arithmetic, never that the DETECTORS put
// real repos on the right side of it. Scored against a real quick-scan by the Layer 2 job (#261).
//
// "Loud" is deliberately `indicators at a real severity`, not `indicators.length > 0`: every target
// with migrations draws the Info-severity "Tenancy model assumed" disclosure (#220), so counting it
// would let the bad repos pass on a note that says nothing about them. Measured 2026-07-15.
/** Which channel of the free tier has to carry the "we did not stay quiet" promise (#1473). */
export type LoudChannel = "graded" | "indicator" | "either";

export interface FreeTierExpectation {
  slug: string;
  mustNotScoreF: boolean;
  // true  -> at least one non-Info tenant-isolation indicator (the app IS known-vulnerable)
  // false -> no such indicator (a decent repo must not be accused)
  // #934: OPTIONAL — undefined means the target's tenancy posture is NOT ASSESSED (carbon: no M1
  // semantic pass, no dynamic tier), so neither direction can honestly be asserted. An undefined
  // posture still emits an explicit "not asserted" row rather than silently scoring one fewer
  // check — an absent row never shows up in a tally (the coverage-guard rule, applied here).
  mustRaiseLoudIndicator?: boolean;
  // #1473 — the product promise, split off from the CHANNEL it used to be conflated with.
  //
  // `mustRaiseLoudIndicator` scores one presentation section: `report.indicators`, which by
  // construction (selectIndicators, #220) holds only REVIEW-tier "Multi-tenant security" rows. That
  // is a narrow claim, and it silently stood in for the wide one — "the free tier does not stay
  // quiet on a known-vulnerable repo" — for as long as every corpus member happened to satisfy both.
  //
  // launch-mvp separates them, MEASURED 2026-07-28 against ShenSeanChen/launch-mvp-stripe-nextjs-
  // supabase @ 513a8f0: `grade F 51`, `indicators: 0`, graded set 4 High + 1 Low, three of the Highs
  // being the unauthenticated service-role account-deletion route of #774 — Confirmed, category
  // "Broken access control", so they land in the GRADED set and never reach the indicator channel.
  // All three available values of `mustRaiseLoudIndicator` therefore produce a FALSE statement about
  // that repo: true fails with "STAYED QUIET" on a repo graded F; false asserts "must not accuse a
  // sound repo" about two unauthenticated Criticals; undefined emits "tenancy posture is NOT
  // ASSESSED" about a repo assessed twice (#168, #774). An invariant whose every value states
  // something false is not an invariant, so the target sat outside the gate entirely (PR #1472).
  //
  // `mustBeLoud` asserts the promise itself and names the channel that has to carry it:
  //   "graded"    — the free GRADE must be loud: a Critical or High in the graded set, or an F.
  //   "indicator" — the review-tier tenancy indicator channel must fire (same signal as
  //                 mustRaiseLoudIndicator: true, expressed as a channel).
  //   "either"    — loud SOMEWHERE. The right value when the target is known-bad but which channel
  //                 surfaces it is an implementation detail nobody should pin.
  // Both fields may be set: they answer different questions, and a target whose Criticals are graded
  // AND whose tenancy indicator fires can assert both.
  mustBeLoud?: LoudChannel;
  // #934: the scale invariant carbon broke — placeholder/default credentials in docs/example
  // deployment paths must be REPORTED (in the non-grading informational section) and must NOT
  // appear in the graded set. Two-sided on purpose: "not graded" alone would also pass if the
  // detector stopped firing entirely, which would be a recall regression wearing a pass.
  mustNotGradeDocContextCreds?: boolean;
  why: string;
}

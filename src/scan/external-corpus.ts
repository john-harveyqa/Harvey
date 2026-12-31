// External-repo regression corpus (issue #222) — the answer key for the six PUBLIC targets swept
// on 2026-07-12, recorded as a manifest + per-module baselines so a precision regression on real
// code fails a check instead of waiting for the next live sweep (the #210 demo-key FP shipped
// exactly that way).
//
// WHY A MANIFEST AND NOT VENDORED FIXTURES (form (a), not form (b) of the issue's proposal):
// #222 recommended distilling the offending files into targets/calibration. That is NOT safe for
// the security-critical three it named:
//   - Wallens11/supabase-multi-tenant-starter (the self-join migration) ships **no LICENSE file**
//     — all-rights-reserved by default, so its source cannot be copied into this repo at all.
//   - The other five are MIT/Apache-2.0: copyable only WITH their notices, and a distilled copy
//     silently goes stale against the upstream it claims to represent.
// Distilling would also change what is being measured: the FP shapes that drove #230/#232 (dup%
// denominators, generated-file ratios, whole-repo render trees) are properties of the repo AS A
// WHOLE — a minimal extract cannot reproduce a 5.27%-of-52,165-lines duplication figure. The
// planted-bug fixtures in targets/calibration remain the right tool for the mechanical rules; this
// corpus is the complementary real-world tier, pinned by commit and cloned on demand.
//
// The baselines below were MEASURED on 2026-07-14 by cloning each pinned commit and running
// `pnpm detect-static` / `pnpm quality-scan` — not transcribed from the sweep's pre-fix notes.
// They therefore reflect the state AFTER the #230/#231/#232/#233 precision fixes landed, which is
// what a drift check must compare against. Numbers that moved materially since the sweep are
// called out per target (e.g. mvp-boilerplate's headline dup% 13.3% -> 1.35% once #232 excluded
// its `monero/patches/**` fork-mirror).
//
// LAYER 2 NOW EXISTS (#263): `pnpm corpus-drift` (src/cli/corpus-drift.ts, scheduled in
// the GitHub-era corpus-drift workflow, removed in #1480; no GitLab job runs it yet, see the
// `blocked` entry in ci/gitlab/migration-map.json) clones each pin and scores these baselines for real. Its
// first run corrected several numbers that had never been through the scorer: the M4 baselines
// were jscpd's raw CLUSTER counts (203/13/90/11/28) where the scorer counts FINDINGS (68/6/39/4/
// 14), the M8 baselines were test-FILE counts, and two M5 modules recorded as needs-install turned
// out to run fine. Per-target notes say which. The lesson is the corpus's own: a baseline no job
// ever scores is a number nobody has checked.
//
// WHERE THE BASELINES ARE NOW (GitLab #1119, #2078). This file is the typed registry of what
// DEFINES a scan: slug, repo, commit, schemaPath, m8, scanRoots, vendoredSubtrees and
// installationPolicy. Those values become git, install and scanner argv, and
// src/secret-spawn-policy.json audits them here, so they stay in TypeScript. That decision was made
// in stage 1 (#1119) and is CONFIRMED here: moving the pins into data would put argv inputs in a
// file the spawn-policy fingerprint reads as raw bytes, and every audited row that names this file
// states that repo and commit come from the committed registry.
//
// What a MEASUREMENT produced is not in this file: each module's counts and note, each
// not-assessed entry's reason and falsifier, the licence, provenance and security verdict, the
// free-tier expectation and the floor-claim dispositions are the one copy in
// corpus-baselines/<slug>.json, read and validated by corpus-baseline-schema.ts when this module
// loads. EXTERNAL_CORPUS, FREE_TIER_EXPECTATIONS and FLOOR_CLAIM_TRIAGE below are built from those
// files, so a missing, malformed or wrong-pin file stops every importer at start.
//
// WHY THE HISTORIES ARE STILL COMMENTS HERE. The per-target header comments, the M7 field precision
// record, the bracketed [modules.X] blocks and the `REASON:`/`FALSIFIER:` blocks were not moved into
// the JSON files. Three reasons: `pnpm validate-reasons` (src/recorded-reasons.ts) reads reason
// blocks from comments in source files and not from JSON, so a block moved there would stop being
// re-tested; JSON has no comments, so each history would become a schema field the loader has to
// validate and every baseline edit has to carry; and a comment costs the spawn policy nothing,
// because its fingerprint ignores comments. A row's own measurement note is data and is in its file.
// The scoring, classification, drift-explanation and free-tier code that used to follow the
// registry is in the corpus-*.ts policy modules, which name no target.

import type { Finding } from "../findings.js";
import { loadCorpusBaselines, scorerModules } from "./corpus-baseline-schema.js";
import * as classification from "./corpus-module-classification.js";
import type { ExternalTarget, FreeTierExpectation, ModuleBaseline } from "./corpus-records.js";
import * as scoring from "./corpus-scoring.js";
import { M8_CORPUS_CONFIGS } from "./m8-corpus.js";

// The policy, under the names every importer of the corpus already uses.
export { isMutationBaseline, isNotRun } from "./corpus-records.js";
export type { CorpusInstallationPolicy, ExternalTarget, FreeTierExpectation, ModuleBaseline, ModuleNotRun, MutationBaseline, Provenance } from "./corpus-records.js";
export { m10FindingsFromPrismaSchema, m10FindingsFromSchema, moduleMatches } from "./corpus-module-classification.js";
export { revalidateNotRunReasons, scoreMutationBaseline } from "./corpus-scoring.js";
export { countedBaselineAggregateLines, countedBaselineDiagnostic, driftExplanationLines, explainDrift, type CountedBaselineDiagnostic } from "./corpus-drift-explanation.js";
export { scoreFreeTierExpectation } from "./corpus-free-tier.js";

/** The fields that define a scan. Everything else an ExternalTarget carries is loaded from its baseline file. */
type CorpusScanDefinition = Pick<ExternalTarget, "slug" | "repo" | "commit" | "installationPolicy" | "schemaPath" | "m8" | "scanRoots" | "vendoredSubtrees">;

// THE ONE ROW-LEVEL BASELINE, and why it stays a constant here instead of moving into
// ghostfolio.json (GitLab #2078). It is still the only instance: its fields (two scanner heads, one
// recovered location, a before/after split) exist for the one scorer below, and a schema drawn from
// a single instance would be a guess at what the second one needs. It also binds scanner source
// revisions, which the environment census reads from this declaration. When a second row-level
// baseline appears, the two together are what a schema addition should be drawn from. The M7
// counts it used to repeat are no longer here: the scorer below reads them from the loaded row.
//
// #1795: count-only corpus scoring is blind to a semantic reclassification. The production change
// keeps Ghostfolio's M7 baseline at 78/78 and its whole-library population at 59 while correcting
// exactly one client-facing claim. Keep the controlled before/after as structured data so the live
// corpus scorer below can fail if the old 23/36 split returns without moving either count.
//
// Raw material is reproducible from the two Harvey heads and the content-addressed target pin/tree:
// `tools/harvey-tsx src/cli/static-detect.ts <ghostfolio-clone> --out findings.json`. The only
// location+taxonomy key whose impact/evidence changed was `recoveredLocation`.
export const GHOSTFOLIO_M7_NEST_IMPORT_CHAIN_BASELINE = {
  targetCommit: "7bd6ca6d48a2b88d454218dc1497536708e38c57",
  targetTree: "f394e3b267718197d83a85c351534bc436c9bfa5",
  beforeHarveyHead: "5d7b69a84d3e039e86c060575c923e3518dba0d3",
  afterHarveyHead: "aeb38ad1a548eeb610df327cf5896bfc9d1fa462",
  taxonomy: "M7 — Whole-library import",
  recoveredLocation: "apps/api/src/services/twitter-bot/twitter-bot.service.ts:13",
  wholeLibrary: {
    total: 59,
    before: { serverSideSupported: 23, reachabilityUnsupported: 36 },
    after: { serverSideSupported: 24, reachabilityUnsupported: 35 },
  },
} as const;

function hasSupportedServerSideClaim(finding: Finding): boolean {
  return finding.impact.startsWith("Server-side only:")
    && finding.evidence.includes("no client entry point does");
}

function hasUnsupportedReachabilityClaim(finding: Finding): boolean {
  return finding.impact.startsWith("Tens to hundreds of KB of dead code in the bundle")
    && finding.evidence.includes("Whether this module reaches a client chunk was not established");
}

// #1795: Ghostfolio's recovered Nest provider is a semantic movement at constant count. The
// ordinary M7 baseline treats 23 supported / 36 unsupported and 24 / 35 identically, so score the
// real client-facing evidence split and the exact recovered row in the same live corpus consumer.
function scoreGhostfolioM7NestImportChain(findings: Finding[], m7Baseline: ModuleBaseline): { pass: boolean; detail: string } {
  const baseline = GHOSTFOLIO_M7_NEST_IMPORT_CHAIN_BASELINE;
  const m7 = findings.filter((finding) => classification.moduleMatches(finding.taxonomy, "M7"));
  const m7Counted = classification.countedFor(findings, "M7");
  const wholeLibrary = findings.filter((finding) => finding.taxonomy === baseline.taxonomy);
  const supported = wholeLibrary.filter(hasSupportedServerSideClaim);
  const unsupported = wholeLibrary.filter(hasUnsupportedReachabilityClaim);
  const malformed = wholeLibrary.filter(
    (finding) => !hasSupportedServerSideClaim(finding) && !hasUnsupportedReachabilityClaim(finding),
  );
  const recovered = wholeLibrary.filter((finding) => finding.location === baseline.recoveredLocation);
  const recoveredIsSupported = recovered.length === 1 && hasSupportedServerSideClaim(recovered[0]!);
  const expected = baseline.wholeLibrary.after;
  const pass = m7Counted === m7Baseline.counted
    && m7.length === m7Baseline.total
    && wholeLibrary.length === baseline.wholeLibrary.total
    && supported.length === expected.serverSideSupported
    && unsupported.length === expected.reachabilityUnsupported
    && malformed.length === 0
    && recoveredIsSupported;
  const observed = `M7 ${m7Counted}/${m7.length}; whole-library ${wholeLibrary.length} = ${supported.length} server-side supported + ${unsupported.length} reachability unsupported`;

  return {
    pass,
    detail: pass
      ? `semantic baseline matches (${observed}); ${baseline.recoveredLocation} is the recovered imports-chain-only provider`
      : `SEMANTIC DRIFT: ${observed}; expected ${m7Baseline.counted}/${m7Baseline.total} and ${baseline.wholeLibrary.total} = ${expected.serverSideSupported} supported + ${expected.reachabilityUnsupported} unsupported; malformed=${malformed.length}; recovered twitter-bot supported=${recoveredIsSupported}`,
  };
}

// #251: the Layer 2 job now installs each clone's own dependency tree before quality-scan
// (installTargetDeps in src/cli/corpus-drift.ts), which is the prereq CLAUDE.md's M5 row names — so
// "needs the target's install" is no longer a reason for anything. #1268 (2026-07-28) made that
// install use the package manager the TARGET's own lockfile implies rather than always npm; #1404
// then re-measured the four M5-knip baselines that moved as a result (carbon, inbox-zero, rallly,
// saas-lite), all downward, all proven precision fixes by a controlled npm-vs-pnpm before/after on
// the identical pinned clone. Measured 2026-07-15 with deps installed: proposit
// (85) and boxyhq (12) now carry real baselines. #322's per-module scan root then gave
// mvp-boilerplate a scoped measurement over nextjs/ (see its entry). #544: saas-lite — the last
// M5-knip not-run — gained a measured baseline once #519 made knip run PER WORKSPACE (the old
// whole-repo run died loading apps/web's eslint config, which is what the retired
// M5_KNIP_ESLINT_PATCH_BROKEN reason recorded); NO M5-knip is not-run now. Installing is inert for
// the rest of the corpus: M4 reproduced byte-identically on all four installable targets, and the
// two M5-knip baselines that already scored without deps (subscription-payments 8,
// multi-tenant-starter 2) were re-measured WITH deps and did not move.

// #300: M8 on the targets WITH a real suite now runs for real, in a corpus-m8 job (the GitHub workflow was removed in #1480 and no GitLab job exists yet; `blocked` in ci/gitlab/migration-map.json) —
// a per-target install (npm until #1268, the target's own lockfile-implied package manager since),
// a vendored Stryker config (src/scan/m8-corpus.ts), and a timeout that matches the actual cost.
// RE-DERIVED 2026-07-31 (#1693) from this file's own 17 entries, because the sentence here counted
// "5 suite-carrying targets" and then named seven, and the en-route fix that was meant to correct
// it wrote THREE in front of four names. The split, by what actually measures each target's M8:
// FIVE carry an M8_CORPUS_CONFIGS entry and are mutation-scored by corpus-m8.yml — proposit,
// boxyhq, inbox-zero, rallly (#1268 added the latter two) and multi-tenant-starter, the only one
// that does NOT score the target's own suite (#1496's vendored DB-free suite, below). SIX record an
// M8 not-run with a measured reason and a falsifier: saas-lite, carbon, ghostfolio, tanstack-com,
// cravab, flori-web — every one of them DOES carry a real suite, which is why "suite-carrying" was
// never the line the old sentence drew. The remaining SIX have no percentage to report at all: a
// finding IS their measurement (#224's M8-00 zero-coverage on five of them, #932's M8-04
// workspace measurement-gap on documenso). Counts go stale — re-derive them from `modules.M8`
// rather than quoting this comment.
//
// #277 predicted boxyhq was blocked by its Playwright E2E specs needing a built app + browser.
// That was WRONG, and re-measuring rather than transcribing is what caught it: boxyhq's own
// jest.config.js already sets `testPathIgnorePatterns: ['<rootDir>/tests/e2e']`, so the jest runner
// never sees a Playwright spec. It scores 20% today (measured, 7/35). The targets WITHOUT a suite
// are different again — they need no Stryker at all, because #224's zero-coverage finding IS the
// measurement.
//
// #1436 split multi-tenant-starter's old single not-run reason in two, because it ran a FACT and a
// BUDGET RULING together and gave the ruling the fact's authority: the empirical half (its only
// suite starts a Docker Postgres container per invocation, so Stryker's per-mutant re-invocation
// means one container start per mutant) is still true and still watched — see rls.test.mjs's own
// FALSIFIER below, unchanged. #1496 is where the DECISIONAL half was ASKED, and the 2026-07-31
// operator ruling did not pick "pay it" or "decline it" — it picked REWORK: stub the DB layer so
// mutants run without Docker at all, rather than scoring the RLS suite. src/scan/m8-corpus.ts's
// `extraFiles` (a NEW field, #1496) vendors a standalone vitest suite for
// lib/security/guards.ts's role-hierarchy authorization logic (requireAuth/requireTenantAccess/
// requireTenantAdmin) into the disposable clone before Stryker runs, stubbing the two calls that
// file makes into the DB layer (createServerSupabaseClient's .auth.getUser(), tenants.ts's
// getUserTenantRole) — never a real Postgres connection. See this target's M8 baseline below for
// the accepted trade and the measured numbers.
//
// REASON: multi-tenant-starter's ORIGINAL suite (test/rls.test.mjs) starts a throwaway Docker Postgres container in its own `before()` hook and stops it in `after()`, so every whole-suite invocation is one container start — Stryker's command runner would re-invoke the whole suite per mutant, which is why #1496's vendored suite (below) runs against a DIFFERENT, DB-free test file instead of this one
// KIND: empirical
// PROVENANCE: MEASURED 2026-07-28 — re-read at the pin (dcc147c) and at upstream HEAD. test/rls.test.mjs lines 16-53: a `docker()` helper wrapping `spawnSync('docker', ...)`, `before()` running `docker run --rm -d ... postgres:15-alpine`, `after()` running `docker stop`. package.json `test` is still `node --test test/rls.test.mjs` and it is still the repo's only test file.
// FALSIFIER: sh -c 'command -v curl >/dev/null 2>&1 || exit 127; body=$(curl -fsS --max-time 20 https://raw.githubusercontent.com/Wallens11/supabase-multi-tenant-starter/HEAD/test/rls.test.mjs) || exit 127; case "$body" in *docker*) exit 1;; *) exit 0;; esac'
// TOUCHES: src/scan/m8-corpus.ts

const CORPUS_SCAN_REGISTRY: readonly CorpusScanDefinition[] = [
  {
    slug: "proposit",
    repo: "JakeLeoDev/proposit",
    commit: "82838cef3606a176c4bca0af0587c5ea6b08d3a0",
    schemaPath: "supabase/migrations",
    m8: M8_CORPUS_CONFIGS.proposit,
    // [modules.M7: the row is in corpus-baselines/proposit.json]
    // #1261 — THE FIELD PRECISION RECORD for the whole M7 code tier. Read this before quoting any
    // M7 precision number anywhere.
    //
    // #816's acceptance asked for "a re-run of the 6-repo triage". PR #833 reported 84.6% -> 100%
    // on a labeled corpus THE SAME PR AUTHORED. CLAUDE.md rules that out — an answer key we wrote
    // measures internal consistency only — and the field instrument was one command away. So it
    // was re-run here, against the pins, 2026-07-28.
    //
    // (1) WHAT #816's FOUR GUARDS ACTUALLY DID IN THE FIELD: NOTHING. Controlled one-commit
    // before/after — `static-detect` at 17a6b7b^ and at 17a6b7b, same six pinned clones, one
    // variable — reprints IDENTICAL per-class counts on all six (64/97 both arms). The four
    // guards (for-of over a const list, sort of a static const list in JSX, `select("*").eq("id")`
    // PK lookup, module-scope JSON deep-clone) matched nothing on any of the six repos whose
    // triage produced the ~10% figure that motivated them. The 100% is a corpus movement only.
    //
    // (2) THE FIELD NUMBER, by triage rather than by property check. Every one of the 65 graded
    // (non-Info) M7 rows on the six repos was read against its own source: 47 hold, 18 do not —
    // 72.3%. Corroborated on the four largest pinned targets (rallly/inbox-zero/ghostfolio/carbon,
    // 858 graded rows) by a seeded random sample of 40, also read individually: 31/40 = 77.5%,
    // 95% Wilson CI 62.5-87.7%. Pooled 78/105 = 74.3%. The two agree; ~3 in 4 is the honest claim.
    //
    // Per class over the six (n, precision): unbounded select 27, 100% | client fetch in useEffect
    // 3, 100% | Prisma unindexed FK 2, 100% | fetch in middleware 1 | blocking sync I/O 1 | React
    // Compiler flag unresolvable 1 (a disclosure row, correct) | nested-loop join 7, 71% | JSON
    // deep-clone 3, 67% | raw <img> 7, 43% | await in loop 5, 40% | Prisma N+1 1, 0% | oversized
    // committed images 1, 0% | STATE SPRAWL 6, 0%.
    //
    // (3) THE FP FAMILIES, each MEASURED on a pin and each filed rather than fixed here (fixing
    // them in this PR would invalidate the number this PR records; see the issues for populations):
    //   - state sprawl (6/6 false): its evidence asserts "every setter triggers a full re-render",
    //     which React >=18 automatic batching makes false; all six repos are React 18.3-19.2.
    //   - dev/CLI/seed/CI scripts graded as request-path perf: boxyhq delete-team.js (an
    //     interactive `readline` admin CLI, `npm run delete-team`) carries 2 rows, prisma/seed.ts
    //     1, saas-lite's turbo generator template 1, carbon's ci/src/assembler.ts 1.
    //   - documented guards defeated by one level of indirection: saas-lite's MFA QR `<img>` is
    //     the `data:`/`blob:` guard's own named example ("MFA QR codes") and misses because the
    //     src arrives as `form.getValues('qrCode')`, not a literal.
    //   - static SVG sources: subscription-payments' only two graded M7 rows are `<img
    //     src="/vercel.svg">`/`/nextjs.svg` — no image pipeline saves bytes on an SVG, so the
    //     stated LCP impact does not obtain. Both false, on the target the corpus pins AS its
    //     false-positive floor.
    //   - `getServerSideProps` JSON round-trips graded as deep-clone: boxyhq switch.tsx:65 is the
    //     documented Next serialization idiom, not a copy.
    //   - house-style pagination wrappers unresolved: carbon's `setGenericQueryFilters` applies
    //     `.range(offset, offset+limit-1)`, so the select IS bounded one call away. Sample rows 25
    //     and 26 were read and confirmed. POPULATION IS AN ESTIMATE, NOT A TRIAGE: 136 of carbon's
    //     344 unbounded-select rows sit within 60 lines of that helper (or a literal
    //     `.range(`/`.limit(`) — a mechanical proxy, and only 2 of the 136 were read individually.
    //   - Vite `?url` imports graded as heavy client imports: carbon entry.client.tsx:1 imports
    //     `pdfjs-dist/build/pdf.worker.min.mjs?url`, which yields the asset URL string, not the
    //     module.
    //
    // (4) A HYPOTHESIS RAISED AND WITHDRAWN, recorded so nobody re-raises it: carbon declares no
    // `next` dependency, so all 60 of its raw-`<img>` rows looked framework-inapplicable. MEASURED
    // false — #872's isVite branch fires on all 60 and they carry the Vite title and the
    // `vite-imagetools` fix. Only the TAXONOMY STRING still reads "instead of next/image" on a
    // non-Next project, which is a label defect, not a false positive.
    //
    // (5) WHAT WAS NOT TRIAGED, so no reader mistakes this for a full census: the 33 Info
    // exhaustive-deps rows on the six repos (Info by #230's ruling, excluded from the graded
    // denominator by design) and 818 of the 858 graded rows on the four large targets. The ~10%
    // figure in docs/m7-performance.md is NOT directly comparable to the 72.3% here: it was a
    // different judge on a raw denominator. Same-denominator raw today is 47/98 = 48.0%, and the
    // movement from ~10% is attributable to #230's demotions and #248's React Compiler gate
    // (both 2026-07-17), NOT to #816 — see (1).
  },
  {
    slug: "subscription-payments",
    repo: "vercel/nextjs-subscription-payments",
    commit: "bdd0813206e47e6b218d42f15a7976c8a0d3c3eb",
    schemaPath: "supabase/migrations",
  },
  {
    slug: "boxyhq",
    repo: "boxyhq/saas-starter-kit",
    commit: "abc9b686823cbfb4973c79bc36fea37a3244be6c",
    m8: M8_CORPUS_CONFIGS.boxyhq,
    // #299: Prisma migrations, not supabase/migrations — nested one level deeper
    // (prisma/migrations/<name>/migration.sql) than Supabase's flat layout, which is why
    // corpus-drift.ts's readMigrationSql had to read recursively too, not just this parser.
    schemaPath: "prisma/migrations",
    // [modules.M8: the row is in corpus-baselines/boxyhq.json]
    // #300: the manifest calls this target "the M8 upper reference point" — measurement says
    // otherwise, and that inversion is the whole reason to measure. It has the corpus's most
    // test FILES (8) but its jest suite is ONE unit spec; the other 7 are Playwright E2E.
  },
  {
    slug: "multi-tenant-starter",
    repo: "Wallens11/supabase-multi-tenant-starter",
    commit: "dcc147c0f945737f69df79e8aa544dc09e84ccbb",
    // No LICENSE file at this commit -> all rights reserved. This is why the corpus clones on
    // demand instead of vendoring: distilling this repo's migration into targets/calibration, as
    // #222 proposed, would be copying unlicensed source.
    m8: M8_CORPUS_CONFIGS["multi-tenant-starter"],
    schemaPath: "supabase/migrations",
    // [modules.M5-knip: the row is in corpus-baselines/multi-tenant-starter.json]
    // The one target small enough (13 deps) to `npm install` cheaply, so M5-knip DID run here.
  },
  // #1372: the seventh target, and the one the manifest had been missing for a stated reason that
  // was false. `docs/test-targets.md` recorded launch-mvp as "still unaudited … ships 0 migrations
  // in-tree, so an M2 stand-up needs a hand-built schema". Both clauses were false the day they
  // were written and re-measured false 2026-07-28: it has been disclosed twice (#168, #774), and it
  // ships a 104-line root-level `initial_supabase_table_schema.sql` with 4 CREATE TABLEs that #770's
  // discoverSchemaFiles resolves without help (measured: 2 schema files found over 7 probed
  // locations). That unconventional layout is exactly why schemaPath is "." here rather than the
  // conventional supabase/migrations — the schema is at the repo root and under supabase/scripts.
  //
  // What it buys the corpus that no existing target does: it is the only member with an
  // UNAUTHENTICATED service-role IDOR at Critical (#774 — `app/api/user/delete/route.ts` takes a
  // userId from the query string and soft-deletes that account through the service-role client, no
  // auth call in the file). #1473, CLOSED 2026-07-31: it is now IN FREE_TIER_EXPECTATIONS below,
  // carrying `mustBeLoud: "graded"` — measured grade F (51/100) with 0 review-tier tenant-isolation
  // indicators, which is why all three values of the older `mustRaiseLoudIndicator` stated something
  // false about it: its known Criticals land in the graded set, not in the indicator channel that
  // field scores. The channel-agnostic assertion is what let it into the gate.
  // MEASURED 2026-07-28 during the #1174 re-scan: the free tier now emits 3 High/Confirmed "tenant
  // predicate populated from the request" rows on it, and the same scan on the 2026-07-26 scanner
  // (d1da2e4) emitted ZERO — a real-code detection this manifest would otherwise have no baseline
  // for.
  {
    slug: "launch-mvp",
    repo: "ShenSeanChen/launch-mvp-stripe-nextjs-supabase",
    commit: "513a8f0ca6e405725dcf98eab1fc5cd6468b5f10",
    // "." because this target's schema is NOT under supabase/migrations — see the note above.
    schemaPath: ".",
  },
  {
    slug: "mvp-boilerplate",
    repo: "devtodollars/mvp-boilerplate",
    commit: "2aac5c2fcb45c35aa4a5f5eb9eb66645f0f84e70",
    // The app's own schema, not monero/supabase/migrations (the vendored payment-fork mirror
    // #232 already excludes from M4's duplication denominator for the same reason).
    schemaPath: "supabase/migrations",
    // #322: knip needs the tree that carries the Next app's package.json — this polyglot monorepo
    // (flutter/, monero/, nextjs/) has none at the root. M5-knip alone scans nextjs/; every other
    // module keeps the whole repo, and every scored row for this target states its scope.
    scanRoots: { "M5-knip": "nextjs" },
  },
  {
    slug: "saas-lite",
    repo: "makerkit/nextjs-saas-starter-kit-lite",
    commit: "63892cee72ffc9885bd5bf366ed6f4be78aab1ea",
    // Monorepo: the app lives under apps/web, not the repo root.
    schemaPath: "apps/web/supabase/migrations",
    m8: M8_CORPUS_CONFIGS["saas-lite"],
  },
  // ── #894: the Prisma app-layer tier (epic #756, shipped 2026-07-23) had NO real-code regression
  // baseline. The six targets above were all selected in the 2026-07-12 sweep; boxyhq carries a
  // schema.prisma but its baselines predate detectOrm routing, the Prisma tenant-scope/BOLA
  // detector (#760), M7's schema.prisma FK-index check (#761) and M10's Prisma classification
  // (#758). The four below are pinned and measured 2026-07-24 on this machine (clone at pin ->
  // `npm install --no-audit --no-fund` in the clone, which is what corpus-drift --install did at
  // the time — since #1268 it installs with the target's own lockfile-implied package manager, and
  // #1404 re-measured every baseline that moved as a result ->
  // detect-static + quality-scan + mutation-scan --detect-only + the M10 adapter). Licences are
  // AGPL-3.0/NOASSERTION: pinned-clone manifest only, never vendored — the Wallens11 rule at the
  // top of this file.
  {
    slug: "ghostfolio",
    repo: "ghostfolio/ghostfolio",
    commit: "7bd6ca6d48a2b88d454218dc1497536708e38c57",
    // #758's Prisma classifier, via m10FindingsFromPrismaSchema — this target has no SQL migration
    // dir a CREATE TABLE parser could read, which is the whole point of pinning it.
    schemaPath: "prisma/schema.prisma",
    // [modules.M8: the row is in corpus-baselines/ghostfolio.json]
    // REASON: ghostfolio is not mutation-scoreable because no M8_CORPUS_CONFIGS entry exists for it — the blocker is our own backlog, not the target
    // KIND: empirical
    // PROVENANCE: MEASURED 2026-07-24 (#894), re-checked 2026-07-28: `mutation-scan --detect-only` detects a real jest suite, and src/scan/m8-corpus.ts has entries for proposit, boxyhq, rallly and inbox-zero — none for ghostfolio. What is missing is a `mutate` scope narrowed to the files this Nx suite covers, which means running the target's own suite to see what it covers.
    // FALSIFIER: sh -c 'test -f src/scan/m8-corpus.ts || exit 127; grep -q "^  \"\{0,1\}ghostfolio\"\{0,1\}:" src/scan/m8-corpus.ts && exit 0 || exit 1'
    // TOUCHES: src/scan/m8-corpus.ts
  },
  {
    slug: "rallly",
    repo: "lukevella/rallly",
    commit: "a680798c542ec9613f68b7a05a639db8419500d9",
    // The Prisma `prismaSchemaFolder` layout: schema.prisma is 9 lines of datasource/generator and
    // the models live in prisma/models/*.prisma, so the schema.prisma path classifies ZERO columns
    // (measured). The SQL migrations are the schema input that actually carries this target's data.
    schemaPath: "packages/database/prisma/migrations",
    m8: M8_CORPUS_CONFIGS.rallly,
    // [modules.M5-knip: the row is in corpus-baselines/rallly.json]
    // #1436 criterion 4 — rallly's partial has a blocker that is cheap to re-test and WILL dissolve
    // when the target bumps dotenv, which is exactly the shape that decays unnoticed. It lives in a
    // `note` rather than a ModuleNotRun (the module DID run, at 147/148), so the type-level
    // falsifier does not reach it; the registry block does.
    //
    // REASON: 3 of rallly's 16 knip scopes stay reduced because the target's own dotenv@17 prints a `[dotenv@17.x]` banner to stdout, which knip then tries to parse as JSON when loading its config
    // KIND: empirical
    // PROVENANCE: MEASURED 2026-07-28 (#1404) — `pnpm corpus-drift --target rallly --install` reads 147/148 with apps/web, packages/database and packages/screenshots reduced; the failure is stdout pollution, not a missing dependency tree, and it is disclosed as this baseline's M5-98 Info row.
    // FALSIFIER: sh -c 'command -v curl >/dev/null 2>&1 || exit 127; b=$(curl -fsS --max-time 20 https://raw.githubusercontent.com/lukevella/rallly/HEAD/apps/web/package.json) || exit 127; c=$(printf %s "$b" | tr -d "\042 "); case "$c" in *dotenv:^17*) exit 1;; *) exit 0;; esac'
    // TOUCHES: src/quality-scan.ts src/cli/quality-scan.ts
  },
  {
    slug: "inbox-zero",
    repo: "elie222/inbox-zero",
    commit: "2b78f2b38576b7e69c77e5acf76676ff75fac75a",
    schemaPath: "apps/web/prisma/schema.prisma",
    m8: M8_CORPUS_CONFIGS["inbox-zero"],
  },
  {
    slug: "documenso",
    repo: "documenso/documenso",
    commit: "c02dfaba1a89f346db785879d39d35a04ec3450b",
    schemaPath: "packages/prisma/schema.prisma",
    // [modules.M4: the row is in corpus-baselines/documenso.json]
    // #948 (root-caused #931's own ask #2, RE-MEASURED 2026-07-24 against a fresh clone of the
    // SAME pinned commit): the "empty file list at some absolute paths" was TWO compounding
    // cwd/path-relativity bugs in how quality-scan invoked jscpd (src/cli/quality-scan.ts),
    // never a property of documenso or an unfixable environment split.
    //   1. jscpd resolves its `.jscpd.json` AND a separate, less-anchored `.gitignore` read
    //      (its own src/init/ignore.ts) from `process.cwd()` of the CHILD PROCESS, not the
    //      scanned dir — so without an explicit `cwd`, it could pick up an unrelated repo's
    //      config entirely (fixed: `cwd: dir`).
    //   2. Independent of (1): scanning an ABSOLUTE path makes fast-glob (inside
    //      @jscpd/finder) match gitignore-derived ignore globs against the FULL absolute
    //      path. documenso's own `.gitignore` has a bare `tmp` entry — correctly, per git
    //      semantics for a no-slash name, converted to an any-depth "**/tmp/**" glob — which
    //      then also matches any ANCESTOR directory literally named "tmp". A scratch clone
    //      under Linux's `os.tmpdir()` (`/tmp`) sits inside exactly such a directory, so the
    //      WHOLE tree got silently excluded; macOS's `os.tmpdir()` (`/var/folders/.../T`) does
    //      not contain a "tmp" segment, which is exactly the ubuntu-vs-macOS split #931
    //      measured (fixed: scan "." instead of the absolute dir, now that cwd anchors it).
    // MEASURED 2026-07-24 against the pinned commit re-cloned into a `/private/tmp`-prefixed
    // scratch path (the collision case) with the fix applied: 835 counted / 1,256 total — an
    // EXACT match to the one lucky non-colliding macOS run #931 recorded, confirming that
    // number was always the correct one and the zero was purely an invocation defect.
  },
  // ── #897: the corpus had never seen a LARGE Supabase schema — every Supabase target above is a
  // starter kit with single- to low-double-digit migration counts, so M10's classification, M4's
  // duplication pass and M7's code tier had only ever been measured at small scale. carbon is 859
  // migrations / 4,110 TS files / 36 workspaces, an order of magnitude past anything else pinned.
  // The measurement (wall-clock per module, what degrades, what becomes unusable) is written up in
  // docs/design/carbon-scale-measurement.md; these are the baselines that completed.
  {
    slug: "carbon",
    repo: "crbnos/carbon",
    commit: "92e19c04417e7023a38264315d7846449fd5c4a1",
    schemaPath: "packages/database/supabase/migrations",
    // [modules.M8: the row is in corpus-baselines/carbon.json]
    // #1268 RE-VERIFIED 2026-07-28 (corrects the #897 reason below, which cited npm's
    // EUNSUPPORTEDPROTOCOL failure — that is now FALSE): `pnpm install` (not npm) resolves this
    // target's install in full, MEASURED, 1m7s, no protocol error. But the target's OWN vitest
    // configs (e.g. packages/utils/vitest.config.ts) import a WORKSPACE-INTERNAL package
    // (@carbon/config) by its BUILT output (`@carbon/config/dist/vitest.mjs`), and a bare
    // `pnpm install` does not run this monorepo's build step — TRIED running vitest directly
    // against packages/utils's own spec after install: `Cannot find module
    // '.../packages/utils/node_modules/@carbon/config/dist/vitest.mjs'`. This is a NEW,
    // narrower blocker than the old "can't install at all" — the install now works, and the
    // gap is "needs this monorepo's own build pipeline run before any workspace member's tests
    // are loadable", which corpus-m8.yml/m8-corpus.ts do not attempt. Not chased further in
    // THIS PR (inbox-zero/rallly, #1268's two required real baselines, did not need a build
    // step — this is carbon-specific, population of one target so far). Recorded not-run with
    // the corrected reason rather than 0.
    //
    // #1436 RE-VERIFIED 2026-07-28 and corrected one detail: the import is not literally
    // `@carbon/config/dist/vitest.mjs`. packages/utils/vitest.config.ts reads
    // `export { default } from "@carbon/config/vitest"`, and it is packages/config/package.json's
    // own `exports` map that sends `./vitest` to `./dist/vitest.mjs`. Same blocker, one level
    // down — and the manifest is the durable place to watch it, which is what the falsifier does.
    // The SAME root cause is why this target's M5-knip stays partial at 2 of 33 scopes
    // (packages/kv, packages/logger each fail to load their own vitest.config.ts); that note
    // points here rather than repeating the claim, so one falsifier watches both.
    //
    // REASON: carbon is not mutation-scored: at the pinned commit its workspaces load their vitest config from a workspace-internal package's BUILT output (packages/config exports `./vitest` as `./dist/vitest.mjs`, which this monorepo's own build produces and corpus-m8.yml does not run). Upstream HEAD has since moved that export to source; the pin has not been moved, and carbon's baselines have not been re-measured at a newer commit (GitLab #4018)
    // KIND: empirical
    // PROVENANCE: MEASURED 2026-07-28 — `pnpm install` resolves the tree in full (1m7s, no EUNSUPPORTEDPROTOCOL), then running vitest against packages/utils's own spec fails with `Cannot find module .../packages/utils/node_modules/@carbon/config/dist/vitest.mjs`. Re-read at the pin (92e19c0) and at upstream HEAD: packages/config/package.json still maps `"./vitest": "./dist/vitest.mjs"` in both. Re-read 2026-12-29 (GitLab #1421): the pin still maps `./vitest` to `./dist/vitest.mjs`, upstream HEAD maps it to `./vitest.mts`; no install or test run was tried at HEAD.
    // FALSIFIER: sh -c 'command -v curl >/dev/null 2>&1 && test -f src/scan/external-corpus.ts || exit 127; c=$(grep -A2 "slug: \"carbon\"," src/scan/external-corpus.ts | grep -oE "[0-9a-f]{40}"); test ${#c} -eq 40 || exit 127; b=$(curl -fsS --max-time 20 "https://raw.githubusercontent.com/crbnos/carbon/$c/packages/config/package.json") || exit 127; case "$b" in *dist/vitest.mjs*) exit 1;; *) exit 0;; esac'
    // TOUCHES: src/scan/m8-corpus.ts
    // [modules.M9: the row is in corpus-baselines/carbon.json]
    // #964: BASELINED at the measured, FP-cleared number. The #916-918 RR7 ports first produced 347
    // non-Info M9 findings carrying a reproduced FP population; #964's detector precision fix removed 106
    // FPs and the residual 241 were individually confirmed real (see the note). Framework detection is and
    // stays CORRECT — carbon is @react-router/dev, ssr:true, analysed on the boundary model.
    // #1293 — THE INTEGRITY CORRECTION. What this note used to say, and why it was wrong, is
    // recorded here rather than deleted. A baseline that overstates its own verification does
    // more damage than one that claims nothing, because it reads as settled.
    //
    // #964's note asserted "Residual 241 verified real" and named four classes. A verification
    // METHOD was given for two of them. The other two — 56 data-fetching waterfall and 3
    // server→client leak — were the rows #964's own body had called "not individually verified",
    // and the assertion swallowed that. #1128 then re-measured to 233 and root-caused the -8
    // meticulously while re-stating the same sentence: drift discipline verified the delta and
    // inherited the base.
    //
    // ALL FOUR CLASSES HAVE NOW BEEN VERIFIED INDIVIDUALLY (2026-07-28, method and result per
    // class below). The headline arithmetic, and it closes: of the 194 rows the previous baseline
    // stood behind, 109 triaged FALSE (105 SSR + 3 leak + 1 waterfall) and 85 confirmed real
    // (66 validation + 16 waterfall + 3 SSR). The largest class — the one whose stated method
    // ("116 SSR-only by file type") this issue had ACCEPTED as adequate — was 105/108 false. That
    // method confirmed each row was WHERE ITS EVIDENCE SAID IT WAS; it never asked whether the row
    // was a defect. A mechanical property check is not a triage, and reading one as the other is
    // how 241 came to be called "individually confirmed".
  },
  // ── #1276: the first REAL TanStack Start application in this corpus. #918 shipped the TanStack
  // adapter graded only against six fixtures authored by the same PR, plus "verified against the
  // current docs" — which per CLAUDE.md measures internal consistency, not coverage, and the sibling
  // React-Router-7 adapter in that same PR then produced ≥36 confirmed false positives on the first
  // real target it met (#964, carbon). `grep -c -i tanstack src/scan/external-corpus.ts` was 0 until
  // this entry.
  //
  // WHY THIS TARGET: the framework's own maintainers wrote it, so its `createServerFn` conventions
  // are ground truth rather than our reading of the docs. It is a real application, not a demo —
  // Drizzle/Postgres, session auth, a role/capability system, MCP API keys, showcase moderation.
  // MEASURED on the pin: 142 `createServerFn` chains across 25 files, 21 of them DB-mutating. Two
  // other real candidates were scanned before choosing (Radionic/notesify, dosco/aithy — both real
  // TanStack Start + `createServerFn` apps); tanstack.com exercises the adapter hardest and all
  // three agreed on the adapter behaviour recorded below.
  //
  // WHAT MEETING A REAL TARGET ACTUALLY FOUND, which the six fixtures could not:
  //   1. A framework-true FP family — `createClientOnlyFn(fn)` and `createIsomorphicFn().client(fn)`
  //      are TanStack Start's own markers for "never runs on the server", and the SSR-only check
  //      fired inside them. 6 of 18 rows. FIXED in this PR, with a corpus pair
  //      (M9C-TANSTACK-CLIENTONLY-POS/NEG) that goes red if the rule is reverted.
  //   2. The adapter's own boundary machinery is REACHED and does fire — but under an `M1 —`
  //      taxonomy (`M1 — server function missing authorization check`, 12 rows here, 17 on notesify,
  //      13 on aithy). `moduleMatches` keys the M9 baseline on the `M9 ` prefix, so THOSE ROWS ARE
  //      NOT SCORED BY THIS OR ANY BASELINE. Stated because it bounds what the number below proves:
  //      the M9 baseline locks that the adapter is SELECTED and its shared checks run, not that its
  //      `createServerFn` mutation gates still work. Tracked as #1459.
  //   3. Those 12 M1 rows were triaged against the source and are FALSE POSITIVES, one root cause:
  //      every one sits behind `await requireAdmin()`, whose body reaches its real check through
  //      `await import('./auth.server-helpers')` — a DYNAMIC import, which #1263's GateResolver does
  //      not resolve. Two hops of static resolution would have reached `getCurrentUser` and matched.
  //      Tracked as #1462. NOT fixed here: the fix belongs with #1263's resolver and wants its own
  //      adversarial positives, not a rushed widening on the day the FP was found.
  {
    slug: "tanstack-com",
    repo: "TanStack/tanstack.com",
    commit: "6b61f4dcc19a950fe15f8b610925a4b74091313e",
    // [modules.M8: the row is in corpus-baselines/tanstack-com.json]
    // REASON: tanstack-com is not mutation-scoreable because no M8_CORPUS_CONFIGS entry exists for it — the blocker is our own backlog, not the target
    // KIND: empirical
    // PROVENANCE: MEASURED 2026-07-28 (#1276), re-checked the same day for #1436: a real suite is detected (25 test files) and src/scan/m8-corpus.ts carries no tanstack-com entry. Choosing the `mutate` scope means running the target's own suite to see what it covers.
    // FALSIFIER: sh -c 'test -f src/scan/m8-corpus.ts || exit 127; grep -q "^  \"\{0,1\}tanstack-com\"\{0,1\}:" src/scan/m8-corpus.ts && exit 0 || exit 1'
    // TOUCHES: src/scan/m8-corpus.ts
    // [modules.M10: the row is in corpus-baselines/tanstack-com.json]
    // REASON: no input the corpus M10 adapters read exists at the pin — the data layer is a Drizzle TypeScript schema, and the adapters read SQL migrations or schema.prisma only
    // KIND: empirical
    // PROVENANCE: MEASURED 2026-11-22 (#2079): the GitHub trees API listing for the pinned commit 6b61f4dc (recursive, not truncated) names drizzle.config.ts and src/db/schema.ts and no .sql file and no schema.prisma; tools/pii-classify.mjs has no pgTable reader.
    // FALSIFIER: sh -c 'test -f tools/pii-classify.mjs -a -f src/scan/external-corpus.ts || exit 127; grep -q pgTable tools/pii-classify.mjs && exit 0; awk "/slug: .tanstack-com./{t=1;next} /^    slug: /{t=0} t&&/^    schemaPath:/{f=1} END{exit !f}" src/scan/external-corpus.ts && exit 0; exit 1'
    // TOUCHES: tools/pii-classify.mjs
  },
  // ── #895: the only Supabase-native PAIRED ground truth that exists — broken and fixed variants of
  // the same lab, side by side. `docs/test-targets.md` recorded "No DVWA-style intentionally-
  // vulnerable Supabase repo exists (confirmed)" on 2026-06-27; that was true then and false by
  // 2026-03 (the repo's own last update), and it sat unchallenged for a month. This entry is the
  // durable fix.
  //
  // THE LABELLING WAS VERIFIED BEFORE IT WAS TRUSTED (#895's step 1), by diffing the migrations AND
  // by standing the lab up live in both states with `pnpm dynamic-validate --execute`. Result and
  // method: docs/design/supabase-security-labs-paired-validation.md. Two things came out of it that
  // no static baseline would have shown: M2 discriminates the pair correctly (3 cross-tenant Highs
  // on `families` that vanish when the fix migration is applied, none introduced), and the lab's own
  // "fixed" variant STILL leaks `public.profiles` to anon — an unlabelled bug in the target's own
  // ground truth.
  //
  // Licence NONE (all rights reserved by default), same constraint as Wallens11: pinned-clone
  // manifest only, never vendored into targets/ and never distilled into a *.entries.ts.
  {
    slug: "supabase-security-labs",
    repo: "elamilutinovic-vibePep/supabase-security-labs",
    commit: "c8ac29b9c19c1064212bd296c3712909924f9b22",
    schemaPath: "rls-broken-lab/supabase/migrations",
  },
  // ── #1524 (#1325 remainder, #542): full corpus-drift baselines for the three AI_FREQUENCY_CORPUS
  // (#413) targets that until now were measured ONLY for M6 hand-rolled-shape frequency. Same pins
  // handrolled-frequency.ts already uses, so the two measurements agree on which tree they describe.
  {
    slug: "cravab",
    repo: "stoimera/Cravab",
    commit: "f0b355fe5e082b9f67bacf3593393e763f50acea",
    schemaPath: "supabase/migrations",
    // [modules.M8: the row is in corpus-baselines/cravab.json]
    // REASON: cravab is not mutation-scoreable because no M8_CORPUS_CONFIGS entry exists for it — the blocker is our own backlog, not the target
    // KIND: empirical
    // PROVENANCE: MEASURED 2026-07-30 — `mutation-scan --detect-only` over the pinned clone reports "test suite detected" (jest.config.js + jest.setup.js + 3 spec files), so #224's zero-coverage finding correctly does NOT fire and a finding count is the wrong unit. src/scan/m8-corpus.ts has no cravab entry.
    // FALSIFIER: sh -c 'test -f src/scan/m8-corpus.ts || exit 127; grep -q "^  \"\{0,1\}cravab\"\{0,1\}:" src/scan/m8-corpus.ts && exit 0 || exit 1'
    // TOUCHES: src/scan/m8-corpus.ts
  },
  // RETIRED 2026-11-10 (operator ruling on GitLab #1399, "Retire flori web."): flori-web is no longer a corpus target.
  // Upstream flori-ai-kr/web is gone and the synthetic-root pin 908eaff6 lived only in a private mirror under the suspended
  // GitHub account, so the pin is not fetchable. Its baseline rows, advisory and registry-integrity captures were removed with it.
  // RETIRED 2026-11-10 (operator ruling on GitLab #1399, "Retire."): effective is no longer a corpus target.
  // Upstream joshcoolman/effective answers HTTP 404 and the synthetic-root pin 6c86752d lived only in a private mirror under
  // the suspended GitHub account, so the pin is not fetchable. Its baseline rows, advisory and registry-integrity captures were removed with it.
];

const BASELINE_FILES = loadCorpusBaselines(CORPUS_SCAN_REGISTRY);

function baselineFile(slug: string): NonNullable<ReturnType<typeof BASELINE_FILES.get>> {
  const file = BASELINE_FILES.get(slug);
  if (!file) throw new Error(`corpus baselines: no file was loaded for registered target ${slug}`);
  return file;
}

/** Every pinned target: its scan definition from the registry above, everything measured from its baseline file. */
export const EXTERNAL_CORPUS: ExternalTarget[] = CORPUS_SCAN_REGISTRY.map((definition) => {
  const file = baselineFile(definition.slug);
  // The registry is the only source of a scan-defining field: the descriptive fields are taken from
  // the file by name, so a key the file's `target` should not carry can never replace a registry value.
  const { license, provenance, provenanceNote, securityVerdict, disclosureIssue } = file.target;
  return { ...definition, license, provenance, provenanceNote, securityVerdict, ...(disclosureIssue === undefined ? {} : { disclosureIssue }), modules: scorerModules(file) };
});

// #227's free-tier calibration invariant, as data: one expectation per target that carries a
// `freeTier` object in its baseline file, in registry order. An expectation can no longer name a
// target outside the corpus (the module-load check that used to stand here): it is read from a
// file the loader has already tied to a registered target, and a file no target owns is refused.
//
// The histories behind individual expectations, kept as comments for the reason in this file's header:
//
// [freeTier of carbon: the expectation is in corpus-baselines/carbon.json]
// #934: the first LARGE repo in this gate — the invariant had only ever been scored against
// starter kits, and carbon is the target that broke it at scale (F (0/100), every Critical a
// placeholder credential in self-hosting docs / example docker-composes).
// #996 (the #934 remainder): flipped to true on a fresh measurement, not on the recorded
// numbers. Re-measured 2026-07-24 pre-change: F (0/100), graded set 11 High + 1 Low — the 11
// Highs were 7 harvey-permissive-cors bare-wildcard hits, all intended-public endpoints
// (OAuth .well-known discovery metadata — RFC 8414 REQUIRES public readability — an MCP
// endpoint, a public file route, the documented Supabase edge-function corsHeaders idiom),
// 3 registry GHA workflow findings (curl|sh ×2, run-shell-injection ×1), 1 postMessage
// wildcard. Post-change (same day, same pin): the CORS-bare and postMessage classes route
// non-grading informational, the GHA findings route to the non-grading CI/CD pipeline
// hygiene section — measured grade A (97/100), graded set 1 Low, all 11 former Highs still
// fully reported in the free output.
// No M1 semantic pass and no dynamic tier has ever run against carbon (securityVerdict: NOT
// ASSESSED), so the indicator posture is unasserted — scoreFreeTierExpectation emits an
// explicit "not asserted" row for it.
// [freeTier of launch-mvp: the expectation is in corpus-baselines/launch-mvp.json]
// #1473 — the sixth member, and the one the invariant could not previously express. It is the
// corpus's clearest known-vulnerable repo (two unauthenticated service-role Criticals, #774) and
// it sat OUTSIDE this gate entirely because every value of `mustRaiseLoudIndicator` stated
// something false about it. `mustBeLoud` is the field that fixed that, and this is its first
// real user — until now it existed with a passing planted control and no corpus row, which is a
// mechanism nothing exercises.
// Deliberately NOT asserted, and not an oversight: this repo SHOULD grade badly. Asserting
// "must not score F" here would be the #213 inversion in reverse.
// The promise, on the channel that actually carries it. MEASURED 2026-07-31 by cloning the pin
// and running buildQuickScanReport(await runMechanicalScan({ dir })): grade F (51/100), graded
// set 5 findings of which 4 are High, indicators 0 — reproducing #1473's original measurement
// exactly. `mustRaiseLoudIndicator` is left unset on purpose; the "indicator posture" row then
// says the loudness is asserted on the graded channel rather than calling this repo's tenancy
// posture NOT ASSESSED, which would be false of a target disclosed twice (#168, #774).
export const FREE_TIER_EXPECTATIONS: FreeTierExpectation[] = CORPUS_SCAN_REGISTRY.flatMap((definition) => {
  const { freeTier } = baselineFile(definition.slug);
  return freeTier ? [{ slug: definition.slug, ...freeTier }] : [];
});

// #1485 criterion 4 — the audit, recorded rather than re-derived by the next reader. Every note
// that claims a floor but does NOT carry the flag, with the reason it does not. MEASURED
// 2026-07-31 by `floorClaimingNotes` over the pinned manifest: 34 claims, 26 real floors (flagged),
// 8 triaged. Two shapes recur and they are different: a phrase used to DENY the role, and a role that
// was real and has since saturated. The second shape is #1485's own finding occurring elsewhere,
// so it is named here instead of being left for a future reader to rediscover.
//
// #1773 (2026-10-16) read the four SATURATED rows against source: subscription-payments:M9 and
// mvp-boilerplate:M4-diverged were false and are FIXED (flagged floors again, so they left this
// list — a triage entry on a flagged key fails the completeness test as stale); the two that
// carried a true-or-unfixed row had their role RETIRED here, with the module's remaining
// zero-counted floors named, because a module whose every floor saturated would have no FP guard
// and that has to be stated rather than implied. #1400 (2026-10-20) re-confirmed both: carbon keeps two
// TRUE rows, and ghostfolio's last FALSE row stays by decision (a swapped guard is never spared).
//
// The dispositions themselves are row data now: each is the `floorClaimDisposition` of its row in
// corpus-baselines/<slug>.json, and the loader refuses one on a flagged floor.
export const FLOOR_CLAIM_TRIAGE: readonly { readonly key: string; readonly disposition: string }[] = CORPUS_SCAN_REGISTRY.flatMap((definition) =>
  Object.entries(baselineFile(definition.slug).modules).flatMap(([module, entry]) =>
    entry.kind === "finding-count" && entry.floorClaimDisposition !== undefined ? [{ key: `${definition.slug}:${module}`, disposition: entry.floorClaimDisposition }] : []));

// Every baseline whose NOTE claims a floor role, flagged or not: the population the triage above has to account for.
export function floorClaimingNotes(corpus: readonly ExternalTarget[] = EXTERNAL_CORPUS): classification.FloorClaim[] {
  return classification.floorClaimingNotes(corpus);
}

// The failing direction the fpFloor flag exists for: a declared floor that is no longer silent.
export function fpFloorViolations(corpus: readonly ExternalTarget[] = EXTERNAL_CORPUS): classification.FloorClaim[] {
  return classification.fpFloorViolations(corpus);
}

const ROW_LEVEL_CHECKS: Partial<Record<string, Parameters<typeof scoring.scoreCountedBaselines>[2]>> = {
  ghostfolio: { M7: scoreGhostfolioM7NestImportChain },
};

// Scores a real scan of `target`'s pinned commit against its recorded baseline (corpus-scoring.ts),
// with the one row-level check above for the target that has it. A scheduled run calls it a second
// time with the mechanical scan's findings and execution records, for the scheduled-only keys (GitLab #1769).
export function scoreExternalBaseline(target: ExternalTarget, findings: Finding[], scheduled?: scoring.ScheduledScan): ReturnType<typeof scoring.scoreCountedBaselines> {
  return scoring.scoreCountedBaselines(target, findings, ROW_LEVEL_CHECKS[target.slug], scheduled);
}

/**
 * GitLab #3705: everything corpus-drift scores one target's baselines on, in one call a test can make without cloning a
 * pin. `findings` are the source-tier scanners' and `scored` their rows, which the command scores itself (the
 * environment census binds that call there); `mechanical`, given on a `--scheduled` run only, is that run's
 * mechanical scan, which adds the scheduled-only keys' rows, keeps their findings beside the others for the failed-row
 * report, and returns the line the run prints for the target, naming each key and how it scored.
 */
export function scoreTargetRun(target: ExternalTarget, findings: Finding[], scored: ReturnType<typeof scoreExternalBaseline>, mechanical?: { findings: Finding[] } & scoring.ScheduledScan): { scored: ReturnType<typeof scoreExternalBaseline>; findings: Finding[]; scheduledLine?: string } {
  if (!mechanical) return { scored, findings };
  const keys = Object.keys(classification.SCHEDULED_ONLY_MODULES);
  const rows = scoreExternalBaseline(target, mechanical.findings, { detectors: mechanical.detectors });
  const said = keys.map((key) => {
    const row = rows.find((entry) => entry.module === key);
    return `${key} ${row ? (row.pass ? "pass" : "FAIL") : "NOT SCORED (no measured baseline on this target)"}`;
  });
  return {
    scored: [...scored, ...rows],
    findings: [...findings, ...mechanical.findings.filter((f) => keys.some((key) => classification.moduleMatches(f.taxonomy, key)))],
    scheduledLine: `  ${target.slug}: SCORED scheduled-only baselines (GitLab #1769): ${said.join(", ")}`,
  };
}

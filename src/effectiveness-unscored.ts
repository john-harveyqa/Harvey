// Why a registered detector, or a finding family of one, has no planted example that scores it (GitLab #3420).
//
// These are the hand-written half of the coverage claim. Which detectors ARE scored is derived from the scorers'
// own evidence (src/effectiveness-coverage.ts), never listed here. The result's check fails on a detector that is
// neither scored nor explained here, on an entry whose detector is scored after all, and on an entry about a
// detector, family or tier that is not registered, so an entry is removed the day it stops being true.
//
// `name` and `why` are printed in the client report and are held to its plain wording
// (src/effectiveness-report.ts#isPlainClientText). `claim` and `provenance` are the internal record.

import type { ProducerTier } from "./effectiveness-schema.js";

export interface UnscoredProducer {
  readonly producerId: string;
  /** The registered tiers this speaks for; omitted for every one. */
  readonly tiers?: readonly ProducerTier[];
  /** The registered taxonomies this speaks for; omitted for every one. */
  readonly families?: readonly string[];
  /** What the client report calls the detector, or the part of it. */
  readonly name: string;
  /** Why it is not scored, in the client report's words. */
  readonly why: string;
  readonly kind: "empirical" | "structural";
  readonly claim: string;
  /** "MEASURED|TRIED|ASSUMED YYYY-MM-DD — …" (src/recorded-reasons.ts). */
  readonly provenance: string;
  /** The GitLab issue that tracks giving it a planted example. */
  readonly issue: number;
  /** What `why` and `claim` say about the practice applications, held to the tree. */
  readonly facts?: readonly TreeFact[];
  /** Statements about them that are left to a reader, each with why. */
  readonly unchecked?: readonly { readonly says: string; readonly because: string }[];
}

/** The command that asks the measured result whether the detector is scored at the tier (`scoredProducerVerdict`). */
export const unscoredFalsifier = (entry: UnscoredProducer, tier: ProducerTier): string =>
  `tools/harvey-tsx src/cli/effectiveness-result.ts --scored-producer ${entry.producerId} --tier ${tier}`;

/**
 * What a query asks of the files of one practice application (a folder of targets/). `schema` reads every .sql and
 * .prisma file, `scan` the committed record of a run over that application, matched against "id<tab>taxonomy<tab>evidence".
 */
export type TreeQuery =
  | { readonly in: "schema"; readonly table: "invitation" | "share-link" | "credential-store" }
  | { readonly in: "schema"; readonly column: "soft-delete" }
  | { readonly in: "files"; readonly path: string; readonly text?: string; readonly count?: number }
  | { readonly in: "scan"; readonly match: string; readonly count?: number }
  | { readonly in: "recordings" }
  /** The addresses the recorded probe run over the application requested, and the passes it made. */
  | { readonly in: "requests"; readonly path: string; readonly succeeded?: true }
  | { readonly in: "passes"; readonly name: string }
  /** The detector's registered categories in the application's run: none unless more than half are there. */
  | { readonly in: "scan-categories"; readonly of: string }
  | { readonly in: "env-schema" }
  | { readonly in: "assets" }
  /**
   * Planted rows of the scored answer keys. `rows` and `not` read a row's module, id, tier, class, place and keyword;
   * `of` takes the rows naming a category the detector is registered under; `finding` takes the rows the saved scan
   * satisfies with a matching finding, `also` those a second matching finding satisfies too, `without` those none does.
   */
  | { readonly in: "key"; readonly rows?: string; readonly not?: string; readonly of?: string; readonly finding?: string; readonly also?: string; readonly without?: string; readonly count?: number }
  /** The detectors the planted rows score through findings of the category. */
  | { readonly in: "producers-credited"; readonly category: string; readonly count?: number }
  /** The recorded probe runs that are scored, and the saved scan, that are of the application. */
  | { readonly in: "scored-recordings" }
  | { readonly in: "replayed"; readonly match: string }
  /** Recorded probe runs of the application that a live run started on this machine. */
  | { readonly in: "self-started" }
  /** Committed probe recordings of anything but a folder of targets/ on this machine. */
  | { readonly in: "recorded-elsewhere" }
  | { readonly in: "load-tests"; readonly of: "this-machine" | "elsewhere" }
  | { readonly in: "mutation-runs"; readonly with?: "mostly-uncovered-file" | "no-result"; readonly count?: number }
  /** Rows of the recorded adviser input that name a table the application's schema has, or has not. */
  | { readonly in: "advisor-input"; readonly table: "of-the-application" | "other" }
  /** Harvey's own files under `dir`. */
  | { readonly in: "repo"; readonly dir: string; readonly path: string; readonly text?: string; readonly count?: number };

/** A statement of a reason about the practice applications, in a form src/effectiveness-unscored.test.ts evaluates (GitLab #3462). */
export interface TreeFact {
  /** The words of `why` or `claim` that rest on this fact. */
  readonly says: string;
  /** "repository" asks once, about Harvey's own files, not about a practice application. */
  readonly targets: "every" | "repository" | readonly string[];
  /** Whether each of those applications has a match, or none of them does. */
  readonly holds: "some" | "none";
  readonly query: TreeQuery;
  /** Each application has at least this many, for a statement that says several. */
  readonly atLeast?: number;
  /** The applications hold exactly this many between them. */
  readonly total?: number;
}

const some = (says: string, targets: TreeFact["targets"], query: TreeQuery): TreeFact => ({ says, targets, holds: "some", query });
const none = (says: string, targets: TreeFact["targets"], query: TreeQuery): TreeFact => ({ says, targets, holds: "none", query });
const several = (says: string, targets: TreeFact["targets"], query: TreeQuery, atLeast: number): TreeFact => ({ ...some(says, targets, query), atLeast });
const CALIBRATION = ["calibration"], SAMPLE = ["sample-app"], SCORED = ["vuln-seam-app"], PRISMA = ["prisma-xtenant-app"], ACTIVE = ["active-exploit-app"];
const REPO = "repository" as const;
/** The files that score: a recording or sample none of them names is read by no scored check. */
const SCORERS = "^(effectiveness-result|effectiveness-m2-dynamic|m7-capacity-corpus|cli/validate-[^/]*|scan/calibration[^/]*|scan/calibration/.*|scan/heuristic[^/]*)(?<!\\.test)\\.ts$";
const scoredByNoCheck = (says: string, text: string): TreeFact => none(says, REPO, { in: "repo", dir: "src", path: SCORERS, text });
const notRun = (says: string): TreeFact => none(says, SAMPLE, { in: "scored-recordings" });
/** "Also caught by another rule": every planted row this rule's finding satisfies is satisfied by the other's too. */
const shared = (caught: string, unchanged: string, finding: string, also: string, count: number): TreeFact[] => [
  some(caught, REPO, { in: "key", finding, also, count }),
  none(unchanged, REPO, { in: "key", finding, without: also }),
];

export const UNSCORED_PRODUCERS: readonly UnscoredProducer[] = Object.freeze([
  // M1, connected tier: the live check runs another scan than these four.
  {
    producerId: "detector:deeper-definer", kind: "empirical", issue: 3448,
    name: "Database functions that run with their owner's rights",
    why: "The scheduled live check runs the main database scan and does not run this separate review of functions.",
    claim: "definerFindings is run by the live database review (src/cli/detect-deeper.ts) and over migration text by src/cli/dry-run.ts, where no answer-key row expects its two findings; the one live scorer starts neither",
    provenance: "MEASURED 2026-12-24 — src/cli/validate-connected.ts imports runSupabaseScan, probeExposedSchemas and hasPgGraphql from src/scan/supabase.ts and none of the classifiers; dry-run/findings.json holds M1-DEF-01 and M1-DEF-02 and no row in src/scan/calibration keys on them",
  },
  {
    producerId: "detector:deeper-definer-review", kind: "empirical", issue: 3448,
    name: "What database functions do with their owner's rights",
    why: "Planted functions with this fault are scored where they appear in saved migration files. Reading them back from a connected database is not scored.",
    claim: "definerReviewFindings reads function bodies from a connected database through src/cli/detect-deeper.ts; the same review is scored only over migration SQL, by mechanical:configuration:migration-definer-authz at the free tier",
    provenance: "MEASURED 2026-12-24 — src/cli/validate-connected.ts imports runSupabaseScan, probeExposedSchemas and hasPgGraphql from src/scan/supabase.ts and none of the classifiers; src/scan/supabase-static.ts calls definerReviewFindings over the migrations, and P-SECDEF-PRIV-WRITE-NOAUTH keys on that half",
    facts: [
      some("Planted functions with this fault are scored where they appear in saved migration files.", REPO, { in: "key", rows: "^M1\t[^\t]*\t(high|review)\tSECURITY DEFINER function does a privileged write with no" }),
      none("Reading them back from a connected database is not scored.", REPO, { in: "key", rows: "\t(connected|hosted|local)\t.*(caller check|auth\\.uid)" }),
    ],
  },
  {
    producerId: "detector:deeper-grants", kind: "empirical", issue: 3448,
    name: "Tables open to visitors with no access policy",
    why: "The live check finds the planted open tables through the database adviser, which is a different detector from this one.",
    claim: "grantFindings classifies tables that have grants and no policy; the live rows of that shape are satisfied by runSupabaseScan's own findings, and src/cli/dry-run.ts runs it over migration text with no finding",
    provenance: "MEASURED 2026-12-24 — src/cli/validate-connected.ts imports runSupabaseScan, probeExposedSchemas and hasPgGraphql from src/scan/supabase.ts and none of the classifiers; src/cli/detect-deeper.ts and src/cli/dry-run.ts are the two callers, and dry-run/findings.json holds no M1-GRANT row",
    facts: [
      some("The live check finds the planted open tables through the database adviser, which is a different detector from this one.", REPO, { in: "key", rows: "\tlocal\t.*rls_enabled_no_policy" }),
      none("The live check finds the planted open tables through the database adviser, which is a different detector from this one.", REPO, { in: "key", rows: "M1-GRANT" }),
    ],
  },
  {
    producerId: "detector:deeper-policy-review", kind: "empirical", issue: 3448,
    name: "Review of the access policies in a connected database",
    why: "Planted weak policies are scored where they appear in saved migration files. Reading them back from a connected database is not scored.",
    claim: "policyReviewFindings reads deployed policies from the catalog; the same rules are scored only over migration SQL, by mechanical:configuration:migration-policy-semantics at the free tier",
    provenance: "MEASURED 2026-12-24 — src/cli/validate-connected.ts imports runSupabaseScan, probeExposedSchemas and hasPgGraphql from src/scan/supabase.ts and none of the classifiers; src/cli/detect-deeper.ts is what reads the deployed policies, and src/scan/supabase-static.ts holds the migration half",
    facts: [
      some("Planted weak policies are scored where they appear in saved migration files.", REPO, { in: "key", rows: "^M1\t[^\t]*\t(high|review)\t.*polic" }),
      none("Reading them back from a connected database is not scored.", REPO, { in: "key", rows: "\t(connected|hosted|local)\t.*(permissive|USING\\(true\\)|WITH CHECK|auth\\.uid)" }),
    ],
  },
  // M1, free tier: a finding family with no planted defect.
  {
    producerId: "mechanical:secrets-history:secrets-history-bundle", families: ["Client-inlined secret*"], kind: "empirical", issue: 3448,
    name: "Secrets built into the shipped browser code (one part of the secret scan)",
    why: "This part reads a finished build, and the saved scan that is scored is made without one.",
    claim: "the Client-inlined secret family needs a built client bundle; the committed scan supplies none and says so in its own coverage row",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds SEC-BUNDLE-00 and no Client-inlined candidate; src/scan/built-bundle-secrets.ts emits the family",
    facts: [
      some("the saved scan that is scored is made without one", CALIBRATION, { in: "scan", match: "^SEC-BUNDLE-00\t" }),
      none("the saved scan that is scored is made without one", CALIBRATION, { in: "scan", match: "^(?!SEC-BUNDLE-00)[^\t]*\tClient-inlined" }),
    ],
  },
  {
    producerId: "mechanical:dependency-advisory:next-curated-cves", families: ["Known-vulnerable dependency"], kind: "structural", issue: 3448,
    name: "Known vulnerabilities in the web framework (one part of the framework version check)",
    why: "This check no longer raises this kind of finding itself. Three other dependency detectors do, and all three are scored.",
    claim: "the registration still lists a taxonomy that checkNextVersionCVEs and its companions do not emit; the emitters are curated-dependency-cves, osv-advisories and manifest-osv-advisories, each credited with rows",
    provenance: "MEASURED 2026-12-24 — the taxonomy is written in checkKnownDependencyCVEs and parseOsvFindings (src/scan/dependencies.ts) and in src/scan/manifest-osv.ts, and nowhere in the framework checks",
    facts: [
      some("Three other dependency detectors do, and all three are scored.", REPO, { in: "producers-credited", category: "Known-vulnerable dependency", count: 3 }),
    ],
  },
  {
    producerId: "mechanical:dependency-advisory:dependency-license", families: ["Unknown/missing dependency license", "Install lifecycle script (dependency)"], kind: "empirical", issue: 3448,
    name: "Unclear dependency licences and install scripts found in package records (two parts of the licence check)",
    why: "The check for copyleft licences is scored. The answer key expects no missing licence, and no install script that only the public package record shows.",
    claim: "the two positives of this producer are copyleft rows; targets/calibration and targets/sample-app each hold an unknown-licence finding that no scored row keys on, and SUP-INSTALL-SCRIPT-METADATA needs a registry answer the saved scan does not fetch",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds SUP-LICENSE-UNKNOWN-caniuse-lite and no SUP-INSTALL-SCRIPT-METADATA row (its SUP-INSTALL-SCRIPT-DEP rows are another producer's); no positive in src/scan/calibration matches either",
    facts: [
      some("targets/calibration and targets/sample-app each hold an unknown-licence finding", ["calibration", "sample-app"], { in: "scan", match: "^SUP-LICENSE-UNKNOWN-" }),
      none("SUP-INSTALL-SCRIPT-METADATA needs a registry answer the saved scan does not fetch", CALIBRATION, { in: "scan", match: "^SUP-INSTALL-SCRIPT-METADATA" }),
      some("The check for copyleft licences is scored.", REPO, { in: "key", rows: "^M1\tP-LICENSE-COPYLEFT" }),
      none("The answer key expects no missing licence", REPO, { in: "key", rows: "(unknown|missing)[^\t]*licen|SUP-LICENSE-UNKNOWN" }),
      none("The answer key expects no missing licence", REPO, { in: "key", finding: "^SUP-LICENSE-UNKNOWN-" }),
      none("no install script that only the public package record shows", REPO, { in: "key", rows: "SUP-INSTALL-SCRIPT-METADATA|registry metadata|public (package|registry) record" }),
    ],
  },
  {
    producerId: "mechanical:configuration:architecture-router", kind: "structural", issue: 3448,
    name: "Statement of the database layer an application uses (not a defect)",
    why: "It states which database checks apply to an application that uses another database layer. The application behind the saved scan uses the one Harvey checks fully, so nothing is stated.",
    claim: "the family describes the stack and routes the checks; the scored scan is of targets/calibration, a Supabase application, for which architectureFindings returns no row, and targets/prisma-xtenant-app has no committed scan",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds no \"Architecture —\" row; src/scan/mechanical-architecture.ts returns rows for the other database layers",
    facts: [
      none("The application behind the saved scan uses the one Harvey checks fully", CALIBRATION, { in: "scan", match: "\tArchitecture —" }),
      some("the scored scan is of targets/calibration, a Supabase application", CALIBRATION, { in: "files", path: "^supabase/migrations/.*\\.sql$" }),
      none("for which architectureFindings returns no row", CALIBRATION, { in: "scan", match: "\tArchitecture —" }),
      none("targets/prisma-xtenant-app has no committed scan", PRISMA, { in: "recordings" }),
    ],
    unchecked: [
      { says: "It states which database checks apply to an application that uses another database layer.", because: "it describes what the detector states, not a fact about one of the targets" },
    ],
  },
  {
    producerId: "mechanical:structural-ast:secret-rotation", kind: "empirical", issue: 1846,
    name: "Secrets that cannot be rotated without downtime",
    why: "It reports two places in the application behind the saved scan, and no planted example expects either, so losing them would change no score.",
    claim: "the detector fires twice on targets/calibration and also on targets/sample-app, and no positive answer-key row keys on it",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds two \"Static secret verified with no rotation-pair acceptance window\" rows and no positive in src/scan/calibration names them; report-template/sample-capture.json is that application's run and no scorer reads it",
    facts: [
      some("It reports two places in the application behind the saved scan", CALIBRATION, { in: "scan", match: "\tStatic secret verified with no rotation-pair", count: 2 }),
      some("the detector fires twice on targets/calibration", CALIBRATION, { in: "scan", match: "\tStatic secret verified with no rotation-pair", count: 2 }),
      some("also on targets/sample-app", SAMPLE, { in: "scan", match: "\tStatic secret verified with no rotation-pair" }),
      none("no planted example expects either", REPO, { in: "key", finding: "\tStatic secret verified with no rotation-pair" }),
    ],
  },
  {
    producerId: "mechanical:structural-ast:env-schema", kind: "empirical", issue: 1846,
    name: "Settings declared and never used, or used and never declared",
    why: "The application behind the saved scan declares no settings schema, so the check has nothing to compare there. Harvey's sample application has both faults, and its scan is not scored.",
    claim: "the detector compares reads of the environment with a declared schema; targets/calibration declares none and targets/sample-app plants both families outside every scorer",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds no \"Env var\" row; report-template/sample-capture.json is that application's run and no scorer reads it",
    facts: [
      none("The application behind the saved scan declares no settings schema", CALIBRATION, { in: "env-schema" }),
      none("targets/calibration declares none", CALIBRATION, { in: "env-schema" }),
      some("Harvey's sample application has both faults", SAMPLE, { in: "scan", match: "\tEnv var declared in env schema but never read" }),
      some("Harvey's sample application has both faults", SAMPLE, { in: "scan", match: "\tEnv var read but not declared in env schema" }),
      some("targets/sample-app plants both families", SAMPLE, { in: "scan", match: "\tEnv var declared in env schema but never read" }),
      some("targets/sample-app plants both families", SAMPLE, { in: "scan", match: "\tEnv var read but not declared in env schema" }),
      none("its scan is not scored", SAMPLE, { in: "scored-recordings" }),
    ],
  },
  // M1, free tier: the only scored planted defect is caught by a second rule too, so losing either one leaves the score as it is.
  {
    producerId: "semgrep:local:harvey-body-parser-no-limit", kind: "empirical", issue: 3448,
    name: "Request body parser with no size limit",
    why: "The planted unlimited request body that is scored is also caught by another of Harvey's own rules, so the score would not change if this detector stopped finding it.",
    claim: "P-OWASP-NODE-BODY-LIMIT is satisfied by this producer and by mechanical:structural-ast:raw-body-limit, so the row does not show that this one works",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-OWASP-NODE-BODY-LIMIT has findings of two owners",
    facts: [
      ...shared("The planted unlimited request body that is scored is also caught by another of Harvey's own rules", "so the score would not change if this detector stopped finding it", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-body-parser-no-limit", "\tRequest body accumulated with no size limit", 1),
    ],
  },
  {
    producerId: "mechanical:structural-ast:raw-body-limit", kind: "empirical", issue: 1846,
    name: "Request body collected by hand with no size limit",
    why: "The one planted example that is scored is also caught by Harvey's rule for body parsers with no limit, so the score would not change if this detector stopped finding it.",
    claim: "P-OWASP-NODE-BODY-LIMIT is satisfied by this producer and by semgrep:local:harvey-body-parser-no-limit, so the row does not show that this one works; targets/sample-app holds one more, outside every scorer",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-OWASP-NODE-BODY-LIMIT has findings of two owners",
    facts: [
      some("targets/sample-app holds one more", SAMPLE, { in: "scan", match: "\tRequest body accumulated with no size limit\t", count: 1 }),
      ...shared("The one planted example that is scored is also caught by Harvey's rule for body parsers with no limit", "so the score would not change if this detector stopped finding it", "\tRequest body accumulated with no size limit", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-body-parser-no-limit", 1),
    ],
  },
  {
    producerId: "semgrep:local:harvey-crypto-createcipher", kind: "empirical", issue: 3448,
    name: "Encryption call that takes no starting value",
    why: "The planted weak encryption call that is scored is also caught by a rule from a public rule pack, so the score would not change if this detector stopped finding it.",
    claim: "P-CIPHER-NO-IV is satisfied by this producer and by the third-party rule create-de-cipher-no-iv, so the row does not show that this one works; targets/sample-app holds one more, outside every scorer",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-CIPHER-NO-IV has findings of two owners",
    facts: [
      some("targets/sample-app holds one more", SAMPLE, { in: "scan", match: "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-crypto-createcipher\t", count: 1 }),
      ...shared("The planted weak encryption call that is scored is also caught by a rule from a public rule pack", "so the score would not change if this detector stopped finding it", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-crypto-createcipher", "\tjavascript\\..*\\.create-de-cipher-no-iv", 1),
    ],
  },
  {
    producerId: "semgrep:local:harvey-crypto-pseudorandombytes", kind: "empirical", issue: 3448,
    name: "Predictable random bytes",
    why: "The planted use of predictable random bytes that is scored is also caught by a rule from a public rule pack, so the score would not change if this detector stopped finding it.",
    claim: "P-PSEUDORANDOM-BYTES is satisfied by this producer and by the third-party rule detect-pseudoRandomBytes, so the row does not show that this one works; targets/sample-app holds one more, outside every scorer",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-PSEUDORANDOM-BYTES has findings of two owners",
    facts: [
      some("targets/sample-app holds one more", SAMPLE, { in: "scan", match: "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-crypto-pseudorandombytes\t", count: 1 }),
      ...shared("The planted use of predictable random bytes that is scored is also caught by a rule from a public rule pack", "so the score would not change if this detector stopped finding it", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-crypto-pseudorandombytes", "\tjavascript\\..*\\.detect-pseudoRandomBytes", 1),
    ],
  },
  {
    producerId: "semgrep:local:harvey-tls-verify-disabled", kind: "empirical", issue: 3448,
    name: "Certificate checking turned off",
    why: "The planted connection with certificate checking turned off that is scored is also caught by a rule from a public rule pack, so the score would not change if this detector stopped finding it.",
    claim: "P-TLS-VERIFY-DISABLED is satisfied by this producer and by the third-party rule bypass-tls-verification, so the row does not show that this one works; targets/sample-app holds one more, outside every scorer",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-TLS-VERIFY-DISABLED has findings of two owners",
    facts: [
      some("targets/sample-app holds one more", SAMPLE, { in: "scan", match: "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-tls-verify-disabled\t", count: 1 }),
      ...shared("The planted connection with certificate checking turned off that is scored is also caught by a rule from a public rule pack", "so the score would not change if this detector stopped finding it", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-tls-verify-disabled", "\tproblem-based-packs\\..*\\.bypass-tls-verification", 1),
    ],
  },
  {
    producerId: "semgrep:local:harvey-csrf-missing", kind: "empirical", issue: 3448,
    name: "State change with no request forgery protection",
    why: "The planted unprotected state change that is scored is also caught by another of Harvey's own rules, so the score would not change if this detector stopped finding it.",
    claim: "P-CSRF-MISSING is satisfied by this producer and by semgrep:local:harvey-server-action-noauth, so the row does not show that this one works; targets/sample-app holds one more, outside every scorer",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-CSRF-MISSING has findings of two owners",
    facts: [
      some("targets/sample-app holds one more", SAMPLE, { in: "scan", match: "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-csrf-missing\t", count: 1 }),
      ...shared("The planted unprotected state change that is scored is also caught by another of Harvey's own rules", "so the score would not change if this detector stopped finding it", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-csrf-missing", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-server-action-noauth", 1),
    ],
  },
  {
    producerId: "semgrep:local:harvey-dangerously-set-inner-html", kind: "empirical", issue: 3448,
    name: "Raw page markup from request data",
    why: "The two planted examples that are scored are also caught by another of Harvey's own rules, so the score would not change if this detector stopped finding them.",
    claim: "P-XSS-DSIH and P-OWASP-REACT-SSR-DOMPURIFY-FAKE-INSTANCE are each satisfied by this producer and by semgrep:local:harvey-dangerously-set-inner-html-prop, so neither row shows that this one works; targets/sample-app holds one more, outside every scorer",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-XSS-DSIH and P-OWASP-REACT-SSR-DOMPURIFY-FAKE-INSTANCE have findings of two owners",
    facts: [
      some("targets/sample-app holds one more", SAMPLE, { in: "scan", match: "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-dangerously-set-inner-html\t", count: 1 }),
      ...shared("The two planted examples that are scored are also caught by another of Harvey's own rules", "so the score would not change if this detector stopped finding them", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-dangerously-set-inner-html$", "\tsrc\\.scan\\.rules\\.semgrep\\.harvey-dangerously-set-inner-html-prop", 2),
    ],
  },
  {
    producerId: "semgrep:registry:javascript.express.security.audit.xss.direct-response-write.direct-response-write", kind: "empirical", issue: 3448,
    name: "Request data written straight into a response",
    why: "It reports several places in the application behind the saved scan, and no planted example expects them from this rule.",
    claim: "the pinned third-party rule fires on targets/calibration and no positive row keys on its id or its message",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds SEM rows with this taxonomy; none is relevant to a positive under relevantFindings",
    facts: [
      several("It reports several places in the application behind the saved scan", CALIBRATION, { in: "scan", match: "direct-response-write" }, 3),
      some("the pinned third-party rule fires on targets/calibration", CALIBRATION, { in: "scan", match: "direct-response-write" }),
      none("no planted example expects them from this rule", REPO, { in: "key", finding: "direct-response-write" }),
    ],
  },
  // M2: the recorded live run that is scored is of targets/vuln-seam-app. It holds the passes verify, verify-controls and
  // upload-attack, and its answer key plants defects in application routes only. targets/sample-app plants data-layer
  // defects as well; its run is behind the public sample report and is read by no scorer.
  {
    producerId: "m2:rest-explore", kind: "empirical", issue: 3340,
    name: "Reading or changing another customer's rows through the data interface",
    why: "The recorded test run is of an application whose tables are protected correctly on purpose. Harvey's sample application plants leaks of this kind, and its test run is not scored.",
    claim: "the scored target's key gives the cross-tenant matrix a clean expected verdict; targets/sample-app plants open tables and its run is outside every scorer",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7; targets/sample-app/ANSWER-KEY.md lists Tenant isolation / RLS on three tables; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("The recorded test run is of an application whose tables are protected correctly on purpose.", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "The schema plants no RLS bug" }),
      some("The recorded test run is of an application whose tables are protected correctly on purpose.", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "`M2-EXPLORE-SCOPE`.*`0 cross-tenant/unauthenticated read or write leak" }),
      some("the scored target's key gives the cross-tenant matrix a clean expected verdict", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "`M2-EXPLORE-SCOPE`.*`0 cross-tenant/unauthenticated read or write leak" }),
      some("Harvey's sample application plants leaks of this kind", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "^\\| M2 \\| tax:Tenant isolation / RLS \\|.*billing_exports.*employee_health.*invoices" }),
      some("targets/sample-app plants open tables", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "^\\| M2 \\| tax:Tenant isolation / RLS \\|.*billing_exports.*employee_health.*invoices" }),
      some("Harvey's sample application plants leaks of this kind", SAMPLE, { in: "scan", match: "^M2-EXPLORE-.*\tTenant isolation / RLS\t" }),
      some("targets/sample-app plants open tables", SAMPLE, { in: "scan", match: "^M2-EXPLORE-.*\tTenant isolation / RLS\t" }),
      notRun("its test run is not scored"),
    ],
  },
  {
    producerId: "m2:graphql", kind: "empirical", issue: 3340,
    name: "Reading another customer's rows through GraphQL",
    why: "Harvey's sample application plants leaks of this kind, but its test run is not scored. The recorded test run that is scored does not include this probe.",
    claim: "targets/sample-app plants three tables readable through pg_graphql and its run is outside every scorer; the scored target's key names no GraphQL defect",
    provenance: "MEASURED 2026-12-24 — targets/sample-app/ANSWER-KEY.md lists Tenant isolation / RLS (GraphQL); no GraphQL entry in targets/vuln-seam-app/ANSWER-KEY.md; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("Harvey's sample application plants leaks of this kind", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "billing_exportsCollection.*employee_healthCollection.*invoicesCollection" }),
      some("Harvey's sample application plants leaks of this kind", SAMPLE, { in: "scan", match: "^M2-GRAPHQL-" }),
      some("targets/sample-app plants three tables readable through pg_graphql", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "billing_exportsCollection.*employee_healthCollection.*invoicesCollection" }),
      none("the scored target's key names no GraphQL defect", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "graphql" }),
      notRun("its test run is not scored"),
      none("The recorded test run that is scored does not include this probe.", SCORED, { in: "replayed", match: "^M2-GRAPHQL-" }),
      none("The recorded test run that is scored does not include this probe.", SCORED, { in: "requests", path: "graphql" }),
    ],
  },
  {
    producerId: "m2:guest", kind: "empirical", issue: 3340,
    name: "Guest accounts reading another customer's rows",
    why: "The recorded test run is of an application that keeps guests inside their own customer on purpose. Harvey's sample application plants a leak for guests, and its test run is not scored.",
    claim: "on the scored target the guest door's expected verdict is not-vulnerable, a control with no positive beside it; targets/sample-app plants the positive outside every scorer",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7; targets/sample-app/ANSWER-KEY.md lists the guest rows; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("The recorded test run is of an application that keeps guests inside their own customer on purpose.", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "The schema plants no RLS bug" }),
      some("The recorded test run is of an application that keeps guests inside their own customer on purpose.", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "`M2-GUEST-SCOPE`.*VERIFIED not-vulnerable" }),
      some("on the scored target the guest door's expected verdict is not-vulnerable, a control with no positive beside it", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "`M2-GUEST-SCOPE`.*VERIFIED not-vulnerable" }),
      none("on the scored target the guest door's expected verdict is not-vulnerable, a control with no positive beside it", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-GUEST-XTENANT" }),
      some("Harvey's sample application plants a leak for guests", SAMPLE, { in: "scan", match: "^M2-GUEST-XTENANT-" }),
      some("targets/sample-app plants the positive", SAMPLE, { in: "scan", match: "^M2-GUEST-XTENANT-" }),
      notRun("its test run is not scored"),
    ],
  },
  {
    producerId: "m2:storage", kind: "empirical", issue: 3340,
    name: "Stored files open to the public or to another customer",
    why: "The application of the recorded test run stores no files. Harvey's sample application plants both faults, and its test run is not scored.",
    claim: "the scored target creates no storage bucket; targets/sample-app plants a public bucket and an open object policy outside every scorer",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/supabase/migrations/0001_schema.sql creates tenants, profiles and documents and no bucket; targets/sample-app/ANSWER-KEY.md lists the exports and attachments buckets; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("The application of the recorded test run stores no files.", SCORED, { in: "files", path: "\\.(sql|jsx?|tsx?|mjs)$", text: "storage\\.(buckets|objects|from\\()|createBucket" }),
      none("the scored target creates no storage bucket", SCORED, { in: "files", path: "\\.(sql|jsx?|tsx?|mjs)$", text: "storage\\.(buckets|objects|from\\()|createBucket" }),
      some("Harvey's sample application plants both faults", SAMPLE, { in: "scan", match: "^M2-STORAGE-PUBLIC-" }),
      some("Harvey's sample application plants both faults", SAMPLE, { in: "scan", match: "^M2-STORAGE-BOLA-" }),
      some("targets/sample-app plants a public bucket and an open object policy", SAMPLE, { in: "scan", match: "^M2-STORAGE-PUBLIC-" }),
      some("targets/sample-app plants a public bucket and an open object policy", SAMPLE, { in: "scan", match: "^M2-STORAGE-BOLA-" }),
      notRun("its test run is not scored"),
    ],
  },
  {
    producerId: "m2:realtime-postgres-changes", kind: "empirical", issue: 3340,
    name: "Live data changes sent to another customer",
    why: "This probe listens on a live connection, which the recording of web requests does not hold, and the application of the recorded test run plants no leak there.",
    claim: "the probe reads a WebSocket and the recorder keeps HTTP exchanges; the scored target's documents channel is a clean control",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("the application of the recorded test run plants no leak there", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "`M2-REALTIME-SCOPE-documents`.*`VERIFIED not-vulnerable`" }),
      none("the application of the recorded test run plants no leak there", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-REALTIME-LEAK" }),
      some("the scored target's documents channel is a clean control", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "`M2-REALTIME-SCOPE-documents`.*`VERIFIED not-vulnerable`" }),
      none("the scored target's documents channel is a clean control", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-REALTIME-LEAK" }),
      none("which the recording of web requests does not hold", SCORED, { in: "requests", path: "^/realtime/" }),
      some("which the recording of web requests does not hold", SCORED, { in: "requests", path: "^/rest/v1/" }),
    ],
  },
  {
    producerId: "m2:realtime-broadcast-presence", kind: "empirical", issue: 3340,
    name: "Live message channels open to outsiders",
    why: "The application of the recorded test run does leave these channels open, but the probe uses a live connection that the recording of web requests does not hold.",
    claim: "the scored target and targets/sample-app both have the defect, and the recorder keeps HTTP exchanges only, so no recorded run can replay the probe",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7 lists both open-channel findings; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("The application of the recorded test run does leave these channels open", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-REALTIME-BROADCAST-OPEN.*M2-REALTIME-PRESENCE-OPEN" }),
      some("the scored target and targets/sample-app both have the defect", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-REALTIME-BROADCAST-OPEN.*M2-REALTIME-PRESENCE-OPEN" }),
      some("the scored target and targets/sample-app both have the defect", SAMPLE, { in: "scan", match: "^M2-REALTIME-BROADCAST-OPEN" }),
      none("the probe uses a live connection that the recording of web requests does not hold", SCORED, { in: "requests", path: "^/realtime/" }),
      some("the probe uses a live connection that the recording of web requests does not hold", SCORED, { in: "requests", path: "^/rest/v1/" }),
    ],
  },
  {
    producerId: "m2:invitation", kind: "empirical", issue: 3340,
    name: "Using another person's invitation",
    why: "None of Harvey's practice applications has an invitation table, so this probe has nothing to test in them.",
    claim: "no target's schema has an invitation table, which is what the probe looks for",
    provenance: "MEASURED 2026-12-24 — no create table statement under targets names one (git grep over every tracked migration and schema file); src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("None of Harvey's practice applications has an invitation table", "every", { in: "schema", table: "invitation" }),
      none("no target's schema has an invitation table", "every", { in: "schema", table: "invitation" }),
    ],
  },
  {
    producerId: "m2:share-link", kind: "empirical", issue: 3340,
    name: "Opening another customer's data through a shared link",
    why: "None of Harvey's practice applications stores shared links in its database, so this probe has nothing to test in them.",
    claim: "no target's schema has a share table or a share column, which is what the probe looks for",
    provenance: "MEASURED 2026-12-24 — no create table statement under targets names one, and no column matches the share pattern of src/pentest/share-probe.ts; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("None of Harvey's practice applications stores shared links in its database", "every", { in: "schema", table: "share-link" }),
      none("no target's schema has a share table or a share column", "every", { in: "schema", table: "share-link" }),
    ],
  },
  {
    producerId: "m2:token-identity", kind: "empirical", issue: 3340,
    name: "Exposed credentials of automated accounts",
    why: "The application of the recorded test run has no table for the credentials of automated accounts. Another practice application has one, and no test run of it has been recorded.",
    claim: "the scored target's schema has no table whose name the probe reads as a service-account credential store; the ApiKey model in targets/prisma-xtenant-app/schema.prisma is one, and no recording of that target is committed",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/supabase/migrations/0001_schema.sql creates tenants, profiles and documents only; targets/prisma-xtenant-app/schema.prisma defines ApiKey with a secret column, which TOKEN_TABLE and SECRET_COL in src/pentest/token-identity-probe.ts match; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("The application of the recorded test run has no table for the credentials of automated accounts.", SCORED, { in: "schema", table: "credential-store" }),
      some("Another practice application has one", PRISMA, { in: "schema", table: "credential-store" }),
      none("no test run of it has been recorded", PRISMA, { in: "recordings" }),
      none("the scored target's schema has no table whose name the probe reads as a service-account credential store", SCORED, { in: "schema", table: "credential-store" }),
      some("the ApiKey model in targets/prisma-xtenant-app/schema.prisma is one", PRISMA, { in: "schema", table: "credential-store" }),
      none("no recording of that target is committed", PRISMA, { in: "recordings" }),
    ],
  },
  {
    producerId: "m2:service-credential-session", kind: "empirical", issue: 3340,
    name: "What an automated account's credential can reach",
    why: "It needs a working credential of an automated account, and the application of the recorded test run issues none. Harvey's sample application plants a fault of this kind, and its test run is not scored.",
    claim: "the probe needs an issued service credential and a contract for it; targets/sample-app has both and a planted cross-tenant read outside every scorer, and the scored target has neither",
    provenance: "MEASURED 2026-12-24 — targets/sample-app/harvey-service-credential-contract.json and its key's M2-SVCCRED rows; no such contract in targets/vuln-seam-app; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("the application of the recorded test run issues none", SCORED, { in: "files", path: "service-credential-contract\\.json$" }),
      some("Harvey's sample application plants a fault of this kind", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-SVCCRED" }),
      some("targets/sample-app has both and a planted cross-tenant read", SAMPLE, { in: "files", path: "service-credential-contract\\.json$" }),
      some("targets/sample-app has both and a planted cross-tenant read", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-SVCCRED" }),
      none("the scored target has neither", SCORED, { in: "files", path: "service-credential-contract\\.json$" }),
      none("the scored target has neither", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-SVCCRED" }),
      notRun("its test run is not scored"),
    ],
  },
  {
    producerId: "m2:data-residue", kind: "empirical", issue: 3340,
    name: "Deleted or restored data that stays readable",
    why: "The application of the recorded test run has no way to mark a row as deleted, and removing a customer there leaves nothing behind. Harvey's sample application plants readable deleted rows, and its test run is not scored.",
    claim: "on the scored target soft delete and restore are not assessable and tenant teardown is a clean control; targets/sample-app plants the soft-delete defect outside every scorer",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7; targets/sample-app/ANSWER-KEY.md lists the soft-delete rows; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("The application of the recorded test run has no way to mark a row as deleted", SCORED, { in: "schema", column: "soft-delete" }),
      none("on the scored target soft delete and restore are not assessable", SCORED, { in: "schema", column: "soft-delete" }),
      some("Harvey's sample application plants readable deleted rows", SAMPLE, { in: "schema", column: "soft-delete" }),
      some("Harvey's sample application plants readable deleted rows", SAMPLE, { in: "scan", match: "^M2-RESIDUE-SOFTDELETE-" }),
      some("targets/sample-app plants the soft-delete defect", SAMPLE, { in: "scan", match: "^M2-RESIDUE-SOFTDELETE-" }),
      some("removing a customer there leaves nothing behind", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "`M2-DATA-RESIDUE-SCOPE`.*tenant teardown `not-vulnerable`" }),
      some("tenant teardown is a clean control", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "`M2-DATA-RESIDUE-SCOPE`.*tenant teardown `not-vulnerable`" }),
      some("Harvey's sample application plants readable deleted rows", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "Data residue / soft delete \\|.*public\\.projects.*public\\.tasks" }),
      notRun("its test run is not scored"),
    ],
  },
  {
    producerId: "m2:powered-by", kind: "empirical", issue: 3340,
    name: "Framework version shown to visitors",
    why: "Harvey's sample application shows its framework version, but its test run is not scored. The recorded test run that is scored does not include this probe.",
    claim: "targets/sample-app's key lists the header and its run is outside every scorer; the scored target's key has no row for the header and no pass records the probe",
    provenance: "MEASURED 2026-12-24 — targets/sample-app/ANSWER-KEY.md lists the X-Powered-By row; no x-powered-by entry in targets/vuln-seam-app/ANSWER-KEY.md; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("Harvey's sample application shows its framework version", SAMPLE, { in: "scan", match: "^M2-POWERED-BY\t" }),
      some("targets/sample-app's key lists the header", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "Framework version disclosed via X-Powered-By" }),
      none("the scored target's key has no row for the header", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "x-powered-by" }),
      none("and no pass records the probe", SCORED, { in: "passes", name: "powered" }),
      notRun("its test run is not scored"),
      none("The recorded test run that is scored does not include this probe.", SCORED, { in: "replayed", match: "^M2-POWERED-BY" }),
      none("The recorded test run that is scored does not include this probe.", SCORED, { in: "passes", name: "powered" }),
    ],
  },
  {
    producerId: "m2:route-result-converters", families: ["M2 — External-target app-route / *"], kind: "structural", issue: 3340,
    name: "The same route checks run against an application Harvey did not start (one part of the route checks)",
    why: "The recorded test run starts its practice application itself. The path for an application that is already running elsewhere has no recording.",
    claim: "the M2-EXT family comes from runExternalTarget, which the replay never calls",
    provenance: "MEASURED 2026-12-24 — src/pentest/m2-dynamic-replay.ts imports verifyResultToFinding and not runExternalTarget; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("The recorded test run starts its practice application itself.", SCORED, { in: "self-started" }),
      none("The path for an application that is already running elsewhere has no recording.", REPO, { in: "recorded-elsewhere" }),
      none("the M2-EXT family comes from runExternalTarget, which the replay never calls", REPO, { in: "repo", dir: "src/pentest", path: "^m2-dynamic-replay\\.ts$", text: "import [^\\n]*runExternalTarget" }),
    ],
  },
  {
    producerId: "m2:prisma-cross-tenant-bola", kind: "empirical", issue: 3340,
    name: "Opening another customer's record by changing its number",
    why: "Its planted defect is in another practice application, and no test run of that one has been recorded.",
    claim: "targets/prisma-xtenant-app plants one cross-tenant route beside a safe one, and no recording of it is committed",
    provenance: "MEASURED 2026-12-24 — targets/prisma-xtenant-app exists and M2_DYNAMIC_KEY names targets/vuln-seam-app routes only; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("Its planted defect is in another practice application", PRISMA, { in: "files", path: "^README\\.md$", text: "UNSCOPED.*positive control", count: 1 }),
      none("no test run of that one has been recorded", PRISMA, { in: "recordings" }),
      some("targets/prisma-xtenant-app plants one cross-tenant route beside a safe one", PRISMA, { in: "files", path: "^README\\.md$", text: "UNSCOPED.*positive control", count: 1 }),
      some("targets/prisma-xtenant-app plants one cross-tenant route beside a safe one", PRISMA, { in: "files", path: "^README\\.md$", text: "membership-checked.*negative control", count: 1 }),
      none("no recording of it is committed", PRISMA, { in: "recordings" }),
    ],
  },
  {
    producerId: "m2:client-surface", kind: "empirical", issue: 3340,
    name: "Secrets visible in the pages a browser loads",
    why: "The recorded test run does not read the pages of its application, and that application's answer key plants no secret in them.",
    claim: "the scored target's key plants no secret in a served page or script and no pass records the survey; the sample run holds no finding of it either",
    provenance: "MEASURED 2026-12-24 — no client-surface entry in targets/vuln-seam-app/ANSWER-KEY.md; no M2-SURFACE row in report-template/sample-capture.json; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("The recorded test run does not read the pages of its application", SCORED, { in: "requests", path: "^/(?!api/|rest/v1/)" }),
      some("The recorded test run does not read the pages of its application", SCORED, { in: "requests", path: "^/api/" }),
      none("and no pass records the survey", SCORED, { in: "passes", name: "surface|client" }),
      none("that application's answer key plants no secret in them", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-SURFACE|embedded secret" }),
      none("the scored target's key plants no secret in a served page or script", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "M2-SURFACE|embedded secret" }),
      none("the sample run holds no finding of it either", SAMPLE, { in: "scan", match: "^M2-SURFACE-" }),
    ],
  },
  {
    producerId: "m2:standup-provisioning", kind: "empirical", issue: 3340,
    name: "Failing database preparation steps, and failing isolation tests of the client's own",
    why: "The database of the recorded test run's application is prepared cleanly on purpose and the application ships no isolation tests, so neither problem is planted there.",
    claim: "the scored target's migration applies and it holds no client test suite",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app holds app, supabase and configuration files and no test; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("the application ships no isolation tests", SCORED, { in: "files", path: "\\.(test|spec)\\.|(^|/)__tests__/" }),
      none("it holds no client test suite", SCORED, { in: "files", path: "\\.(test|spec)\\.|(^|/)__tests__/" }),
      some("The database of the recorded test run's application is prepared cleanly on purpose", SCORED, { in: "replayed", match: "^M2-APP-" }),
      some("The database of the recorded test run's application is prepared cleanly on purpose", SCORED, { in: "requests", path: "^/rest/v1/", succeeded: true }),
      some("the scored target's migration applies", SCORED, { in: "requests", path: "^/rest/v1/", succeeded: true }),
    ],
  },
  {
    producerId: "m2:auth-and-session-suites", kind: "empirical", issue: 3340,
    name: "Attacks on sign-in and sessions",
    why: "Harvey's sample application shows several of these faults, but its test run is not scored. The recorded test run that is scored does not include these attacks.",
    claim: "targets/sample-app's key lists four auth-attack rows and its run is outside every scorer; the scored target's key names no auth-attack or session class",
    provenance: "MEASURED 2026-12-24 — targets/sample-app/ANSWER-KEY.md lists signature bypass, account enumeration, missing rate limit and session fixation; no M2-AUTH entry in targets/vuln-seam-app/ANSWER-KEY.md; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      several("Harvey's sample application shows several of these faults", SAMPLE, { in: "scan", match: "^M2-AUTH-" }, 3),
      some("targets/sample-app's key lists four auth-attack rows", SAMPLE, { in: "files", path: "^ANSWER-KEY\\.md$", text: "^\\| M2 \\| tax:M2 — Auth attack / ", count: 4 }),
      none("the scored target's key names no auth-attack or session class", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "auth attack|session (fixation|lifecycle)" }),
      notRun("its test run is not scored"),
      none("The recorded test run that is scored does not include these attacks.", SCORED, { in: "replayed", match: "^M2-AUTH-" }),
      none("The recorded test run that is scored does not include these attacks.", SCORED, { in: "requests", path: "^/auth/" }),
    ],
  },
  {
    producerId: "m2:active-exploit-suite", kind: "empirical", issue: 3340,
    name: "Commands, addresses and markup injected through requests",
    why: "Its planted defects, each with a safe twin, are in a practice application that no recorded test run covers.",
    claim: "targets/active-exploit-app plants the routes with safe twins and no recording of it is committed",
    provenance: "MEASURED 2026-12-24 — targets/active-exploit-app/ANSWER-KEY.md exists and M2_DYNAMIC_KEY names targets/vuln-seam-app routes only; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("Its planted defects, each with a safe twin, are in a practice application", ACTIVE, { in: "files", path: "^(app/api/(run-cmd|run-cmd-safe|fetch-url|fetch-url-guarded)/route|pages/api/(echo|echo-safe))\\.js$", count: 6 }),
      none("that no recorded test run covers", ACTIVE, { in: "recordings" }),
      some("targets/active-exploit-app plants the routes with safe twins", ACTIVE, { in: "files", path: "^(app/api/(run-cmd|run-cmd-safe|fetch-url|fetch-url-guarded)/route|pages/api/(echo|echo-safe))\\.js$", count: 6 }),
      none("no recording of it is committed", ACTIVE, { in: "recordings" }),
    ],
  },
  {
    producerId: "m2:business-logic-suite", kind: "empirical", issue: 3340,
    name: "Business limits that can be exceeded",
    why: "A planted defect exists in the application of the recorded test run, but the probe sends nothing until a person has reviewed a safe test request for it, and none has been written.",
    claim: "the suite makes no sequential over-limit redeem of the planted coupon until a reviewed applicability seed exists (GitLab #2110)",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 6, re-measured 2026-11-21; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("A planted defect exists in the application of the recorded test run", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "BIZLOGIC-LIMIT.*/api/coupon/redeem" }),
      some("the probe sends nothing until a person has reviewed a safe test request for it, and none has been written", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "this fixture ships none" }),
      none("the probe sends nothing until a person has reviewed a safe test request for it, and none has been written", SCORED, { in: "files", path: "\\.(json|js|ts|ya?ml)$", text: "\"?(raceTargets|valueCases|limitCases|workflowCases|authzCases)\"?\\s*:" }),
    ],
  },
  {
    producerId: "m2:race-toctou-suite", kind: "empirical", issue: 3340,
    name: "Actions that can be repeated by sending requests at the same moment",
    why: "A planted defect exists in the application of the recorded test run, but the probe holds back until a person has reviewed a safe burst of requests for it, and none has been written.",
    claim: "the suite sends no burst at the planted once-only redeem route until a reviewed applicability seed exists (GitLab #2110)",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 6, re-measured 2026-11-21; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      some("A planted defect exists in the application of the recorded test run", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "RACE-TOCTOU.*/api/coupon/redeem" }),
      some("the probe holds back until a person has reviewed a safe burst of requests for it, and none has been written", SCORED, { in: "files", path: "^ANSWER-KEY\\.md$", text: "this fixture ships none" }),
      none("the probe holds back until a person has reviewed a safe burst of requests for it, and none has been written", SCORED, { in: "files", path: "\\.(json|js|ts|ya?ml)$", text: "\"?(raceTargets|valueCases|limitCases|workflowCases|authzCases)\"?\\s*:" }),
    ],
  },
  {
    producerId: "m2:webhook-replay-suite", kind: "empirical", issue: 3340,
    name: "Incoming service messages accepted twice",
    why: "It needs a written description of the message and of its lasting effect, and none has been written for any of Harvey's practice applications.",
    claim: "the suite stays not assessed without an explicit webhook contract and effect oracle, and no target ships either",
    provenance: "MEASURED 2026-12-24 — src/pentest/webhook-replay.ts states the contract it needs; no file under targets holds a webhookContracts document; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
    facts: [
      none("none has been written for any of Harvey's practice applications", "every", { in: "files", path: ".", text: "\"?webhookContracts\"?\\s*:" }),
      none("no target ships either", "every", { in: "files", path: ".", text: "\"?webhookContracts\"?\\s*:" }),
    ],
  },
  // M3 and M4.
  {
    producerId: "analytics:m3-facts", families: ["Codebase health trend (degrading)"], kind: "empirical", issue: 3447,
    name: "Falling code health over time (one part of the hotspot signals)",
    why: "A trend needs two analyses of the same code at different times, and only one is recorded.",
    claim: "the M3-TREND family reads trends.degrading and the recorded vitals report has no trends",
    provenance: "MEASURED 2026-12-24 — src/__fixtures__/vitals-report.json has trends null",
    facts: [
      some("only one is recorded", REPO, { in: "repo", dir: "src/__fixtures__", path: "vitals[^/]*\\.json$", count: 1 }),
      some("only one is recorded", REPO, { in: "repo", dir: "src/__fixtures__", path: "^vitals-report\\.json$", text: "\"trends\":\\s*null" }),
    ],
  },
  {
    producerId: "quality:diverged-security-clones", families: ["M4 — Duplication"], kind: "empirical", issue: 3447,
    name: "Exact copies in security code that the copy detector missed (one part of the drifted copy check)",
    why: "Every copy planted for this check in the answer key has drifted. None is an exact copy that the copy detector had missed, which is what this part reports.",
    claim: "the M4-DUPD family needs an identical pair the exact-clone pass did not report, and every positive keys on a drifted pair",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m4-m5.entries.ts matches \"diverged\" on each row of this pass",
    facts: [
      some("Every copy planted for this check in the answer key has drifted.", REPO, { in: "key", rows: "^M4\tM4-P-DIV" }),
      none("Every copy planted for this check in the answer key has drifted.", REPO, { in: "key", rows: "^M4\tM4-P-DIV", not: "\tdiverged$" }),
      none("None is an exact copy that the copy detector had missed", REPO, { in: "key", rows: "^M4\tM4-P-DIV", not: "\tdiverged$" }),
    ],
  },
  {
    producerId: "quality:diverged-whole-repo", families: ["M4 — Duplication"], kind: "empirical", issue: 3447,
    name: "Exact copies elsewhere in the code that the copy detector missed (one part of the drifted copy check)",
    why: "The one scored copy outside security code has drifted, so the exact copies this part reports have no planted example in the answer key.",
    claim: "the M4-DUPDW family needs an identical pair the exact-clone pass did not report, and the pass's one positive is drifted",
    provenance: "MEASURED 2026-12-24 — M4-P-DIVERGED-WIDE is the only positive of this pass in src/scan/calibration/m4-m5.entries.ts",
    facts: [
      some("The one scored copy outside security code has drifted", REPO, { in: "key", rows: "^M4\tM4-P-DIVERGED-WIDE\t.*\tdiverged$", count: 1 }),
      none("the exact copies this part reports have no planted example in the answer key", REPO, { in: "key", rows: "^M4\tM4-P-DIVERGED-WIDE", not: "\tdiverged$" }),
    ],
  },
  // M7.
  {
    producerId: "detector:perf-code", families: ["M7 — Raw <img> without dimensions or lazy-loading"], kind: "empirical", issue: 3444,
    name: "Images with no size or delayed loading (one part of the code performance detector)",
    why: "This form of the image check applies to applications that do not use the Next web framework, and the image example that is scored uses it.",
    claim: "the Vite form of the image rule has a fixture and no HEURISTIC_CORPUS row; the scored row is the next/image form",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m7-code.entries.ts holds M7CODE-P-IMG-TAG for \"M7 — Raw <img> instead of next/image\" only",
    unchecked: [
      { says: "This form of the image check applies to applications that do not use the Next web framework", because: "it is the scope of a rule, not a fact about one of the targets" },
    ],
    facts: [
      some("the image example that is scored uses it", REPO, { in: "key", rows: "^M7\tM7CODE-P-IMG-TAG\t.*Raw <img> instead of next/image" }),
      none("the image example that is scored uses it", REPO, { in: "key", rows: "Raw <img> without dimensions" }),
    ],
  },
  {
    producerId: "detector:hook-deps", kind: "empirical", issue: 3444,
    name: "Missing dependencies in React hooks",
    why: "Harvey's sample application has a component with this fault, but its scan is not scored. The answer key that is scored has none.",
    claim: "no M7 answer-key row carries the taxonomy; targets/sample-app plants one hook outside every scorer",
    provenance: "MEASURED 2026-12-24 — no row in src/scan/calibration names the taxonomy; report-template/sample-capture.json is that application's run and no scorer reads it",
    facts: [
      some("Harvey's sample application has a component with this fault", SAMPLE, { in: "scan", match: "\tM7 — Missing hook dependencies" }),
      some("targets/sample-app plants one hook", SAMPLE, { in: "scan", match: "\tM7 — Missing hook dependencies", count: 1 }),
      none("its scan is not scored", SAMPLE, { in: "scored-recordings" }),
      none("The answer key that is scored has none.", REPO, { in: "key", of: "detector:hook-deps" }),
    ],
  },
  {
    producerId: "detector:asset-weight", kind: "empirical", issue: 3444,
    name: "Oversized or unused images and media in the repository",
    why: "None of Harvey's practice applications holds an image or media file of the kinds this check weighs, so it has nothing to report there.",
    claim: "the detector weighs committed image and media files and no target commits one (the one icon has an extension it does not weigh)",
    provenance: "MEASURED 2026-12-24 — no file under targets matches IMAGE_EXT or MEDIA_EXT of src/detectors/asset-weight.ts",
    facts: [
      none("None of Harvey's practice applications holds an image or media file of the kinds this check weighs", "every", { in: "assets" }),
      none("no target commits one", "every", { in: "assets" }),
      { ...some("(the one icon has an extension it does not weigh)", CALIBRATION, { in: "files", path: "\\.ico$" }), total: 1 },
      none("(the one icon has an extension it does not weigh)", ["active-exploit-app", "calibration-polyglot", "monorepo-service-app", "prisma-xtenant-app", "sample-app", "ssr-cookie-app", "test-only-export-control", "vuln-seam-app"], { in: "files", path: "\\.ico$" }),
    ],
  },
  {
    producerId: "detector:bundle-next", kind: "empirical", issue: 3444,
    name: "Browser code size of an application built with Next",
    why: "It reads the size report of a finished build, and no such report is in the answer key.",
    claim: "parseBundleStats needs a build's stats and the answer key holds none",
    provenance: "MEASURED 2026-12-24 — src/detectors/bundle-stats.test.ts and the src/coverage-classes suites hold the only stats, written in the tests; no row in src/scan/calibration names the family",
    facts: [
      none("no such report is in the answer key", REPO, { in: "key", of: "detector:bundle-next" }),
    ],
  },
  {
    producerId: "detector:bundle-analyzer", kind: "empirical", issue: 3444,
    name: "Browser code size from a bundle analysis report",
    why: "It reads the output of a separate analysis tool. A sample exists for its own tests and is not scored.",
    claim: "parseBundleAnalyzerStats is run over src/detectors/__fixtures__/bundle-analyzer-stats and over stats written in unit suites, and by no scorer",
    provenance: "MEASURED 2026-12-24 — src/detectors/bundle-stats.test.ts reads the fixture; no scorer does",
    facts: [
      some("A sample exists for its own tests", REPO, { in: "repo", dir: "src/detectors", path: "^__fixtures__/bundle-analyzer-stats/" }),
      scoredByNoCheck("and is not scored", "__fixtures__/bundle-analyzer-stats"),
    ],
  },
  {
    producerId: "detector:bundle-vite", kind: "empirical", issue: 3444,
    name: "Browser code size of an application built with Vite",
    why: "It weighs the output folder of a finished Vite build, and no such folder is in the answer key.",
    claim: "parseViteBundleStats needs a built output directory and the answer key holds none",
    provenance: "MEASURED 2026-12-24 — src/detectors/bundle-stats.test.ts and the src/coverage-classes suites write the only directories read; no row in src/scan/calibration names the family",
    facts: [
      none("no such folder is in the answer key", REPO, { in: "key", of: "detector:bundle-vite" }),
    ],
  },
  {
    producerId: "detector:prisma-schema-perf", kind: "empirical", issue: 3444,
    name: "Database links with no index, read from a Prisma schema",
    why: "The application behind the saved scan has Prisma queries and no Prisma schema file, so there is no schema for this detector to read.",
    claim: "targets/calibration holds no schema.prisma; the schema of targets/prisma-xtenant-app is read by no scorer",
    provenance: "MEASURED 2026-12-24 — no schema.prisma file under targets/calibration, and targets/prisma-xtenant-app/schema.prisma has no committed scan; src/scan/prisma-schema-perf.test.ts holds the planted ones",
    facts: [
      some("The application behind the saved scan has Prisma queries", CALIBRATION, { in: "files", path: "^src/.*\\.ts$", text: "prisma\\.\\w+\\.find" }),
      none("no Prisma schema file", CALIBRATION, { in: "files", path: "\\.prisma$" }),
      none("targets/calibration holds no schema.prisma", CALIBRATION, { in: "files", path: "\\.prisma$" }),
      some("the schema of targets/prisma-xtenant-app", PRISMA, { in: "files", path: "^schema\\.prisma$" }),
    ],
  },
  {
    producerId: "detector:prisma-app-perf", kind: "empirical", issue: 3444,
    name: "Slow Prisma queries in application code",
    why: "It reads queries together with the Prisma schema they use. The application behind the saved scan has Prisma queries and no schema file, so nothing can be judged there.",
    claim: "the detector joins Prisma queries with a schema; targets/calibration holds the queries (src/db, src/owasp-mt) and no schema",
    provenance: "MEASURED 2026-12-24 — git grep finds Prisma queries in targets/calibration/src/db and src/owasp-mt and no schema.prisma file under targets/calibration; src/scan/prisma-app-perf.test.ts holds the planted ones",
    facts: [
      some("The application behind the saved scan has Prisma queries", CALIBRATION, { in: "files", path: "^src/.*\\.ts$", text: "prisma\\.\\w+\\.find" }),
      none("no schema file", CALIBRATION, { in: "files", path: "\\.prisma$" }),
      some("targets/calibration holds the queries (src/db, src/owasp-mt)", CALIBRATION, { in: "files", path: "^src/db/", text: "prisma\\.\\w+\\.find" }),
      some("targets/calibration holds the queries (src/db, src/owasp-mt)", CALIBRATION, { in: "files", path: "^src/owasp-mt/", text: "prisma\\.\\w+\\.find" }),
      none("and no schema", CALIBRATION, { in: "files", path: "\\.prisma$" }),
    ],
  },
  {
    producerId: "detector:supabase-performance-advisors", kind: "structural", issue: 3444,
    name: "Database adviser's performance report",
    why: "The live check scores planted database problems through a second reading of the adviser's report. The reading used here has no planted example that is scored.",
    claim: "validate-connected reads the advisor through src/scan/supabase-advisors.ts, and the registered producer is src/perf-scan.ts#parseAdvisorFindings, which runs over a hand-modelled report and over the recorded input of targets/sample-app, neither read by a scorer",
    provenance: "MEASURED 2026-12-24 — src/scan/supabase.ts imports parseAdvisorFindings from ./supabase-advisors.js; src/perf-scan.test.ts checks the registered one over a modelled report and report-template/sample-advisor-input.json",
    facts: [
      some("The live check scores planted database problems through a second reading of the adviser's report.", REPO, { in: "key", rows: "\tlocal\t.*rls_enabled_no_policy" }),
      some("The live check scores planted database problems through a second reading of the adviser's report.", REPO, { in: "repo", dir: "src/scan", path: "^supabase\\.ts$", text: "parseAdvisorFindings[^\\n]*supabase-advisors" }),
      scoredByNoCheck("The reading used here has no planted example that is scored.", "import [^\\n]*parseAdvisorFindings[^\\n]*/perf-scan"),
      some("validate-connected reads the advisor through src/scan/supabase-advisors.ts, and the registered producer is src/perf-scan.ts#parseAdvisorFindings, which runs over a hand-modelled report and over the recorded input of targets/sample-app, neither read by a scorer", REPO, { in: "repo", dir: "src/scan", path: "^supabase\\.ts$", text: "parseAdvisorFindings[^\\n]*supabase-advisors" }),
      some("validate-connected reads the advisor through src/scan/supabase-advisors.ts, and the registered producer is src/perf-scan.ts#parseAdvisorFindings, which runs over a hand-modelled report and over the recorded input of targets/sample-app, neither read by a scorer", REPO, { in: "repo", dir: "src", path: "^perf-scan\\.test\\.ts$", text: "sample-advisor-input\\.json" }),
      some("validate-connected reads the advisor through src/scan/supabase-advisors.ts, and the registered producer is src/perf-scan.ts#parseAdvisorFindings, which runs over a hand-modelled report and over the recorded input of targets/sample-app, neither read by a scorer", SAMPLE, { in: "advisor-input", table: "of-the-application" }),
      none("validate-connected reads the advisor through src/scan/supabase-advisors.ts, and the registered producer is src/perf-scan.ts#parseAdvisorFindings, which runs over a hand-modelled report and over the recorded input of targets/sample-app, neither read by a scorer", SAMPLE, { in: "advisor-input", table: "other" }),
      scoredByNoCheck("validate-connected reads the advisor through src/scan/supabase-advisors.ts, and the registered producer is src/perf-scan.ts#parseAdvisorFindings, which runs over a hand-modelled report and over the recorded input of targets/sample-app, neither read by a scorer", "sample-advisor-input|import [^\\n]*parseAdvisorFindings[^\\n]*/perf-scan"),
    ],
  },
  {
    producerId: "detector:lighthouse", kind: "empirical", issue: 3444,
    name: "Page speed measured in a browser (Lighthouse)",
    why: "Recorded page speed reports of a slow page and of a fast one exist, but no scored check reads them and none is in the answer key.",
    claim: "parseLighthouseFindings is run over recorded reports by unit suites and over the pages of targets/sample-app, and no answer-key row carries its taxonomies",
    provenance: "MEASURED 2026-12-24 — src/__fixtures__/lighthouse-report-slow-server.json and lighthouse-report-fast-page.json are read by src/lighthouse.test.ts; no row in src/scan/calibration names an M7L finding; report-template/sample-capture.json is that application's run and no scorer reads it",
    facts: [
      some("over the pages of targets/sample-app", SAMPLE, { in: "scan", match: "^M7L-" }),
      some("Recorded page speed reports of a slow page and of a fast one exist", REPO, { in: "repo", dir: "src/__fixtures__", path: "^lighthouse-report-slow-server\\.json$" }),
      some("Recorded page speed reports of a slow page and of a fast one exist", REPO, { in: "repo", dir: "src/__fixtures__", path: "^lighthouse-report-fast-page\\.json$" }),
      scoredByNoCheck("but no scored check reads them", "lighthouse-report-(slow|fast)"),
      none("none is in the answer key", REPO, { in: "key", rows: "lighthouse|Core Web Vitals|M7L" }),
    ],
  },
  {
    producerId: "m7:capacity-budget-verdicts", tiers: ["connected"], kind: "empirical", issue: 3444,
    name: "Load test results against agreed limits, on a connected system",
    why: "It is scored on recorded load tests of a test fixture, under the dynamic tier. No load test of a connected system has been recorded.",
    claim: "the recorded captures are of the loopback fixture, which is the dynamic tier",
    provenance: "MEASURED 2026-12-24 — src/scan/__fixtures__/m7-capacity/PROVENANCE.md; M7/dynamic/capacity-recorded-captures scores the producer",
    facts: [
      some("It is scored on recorded load tests of a test fixture, under the dynamic tier.", REPO, { in: "load-tests", of: "this-machine" }),
      some("It is scored on recorded load tests of a test fixture, under the dynamic tier.", REPO, { in: "repo", dir: "src", path: "^effectiveness-result\\.ts$", text: "M7/dynamic/capacity-recorded-captures" }),
      none("No load test of a connected system has been recorded.", REPO, { in: "load-tests", of: "elsewhere" }),
    ],
  },
  // M8.
  {
    producerId: "mutation:no-coverage", kind: "empirical", issue: 3586,
    name: "Code that no test reaches during mutation testing",
    why: "In the two recorded mutation tests that are scored, tests reach most of the code in every file. This detector reports a file where they do not.",
    claim: "noCoverageFindings reports a file of five or more mutants at least half of which no test covers; the most uncovered file of the two scored captures has 2 of 12; targets/sample-app's run, which holds one, is outside every scorer",
    provenance: "MEASURED 2026-12-25 — src/scan/__fixtures__/stryker: discount.ts has 2 uncovered of 15, vacuous.ts 2 of 12, authz.ts none; the thresholds are NO_COVERAGE_MIN_MUTANTS and NO_COVERAGE_RATIO_THRESHOLD in src/mutation-scan.ts",
    facts: [
      some("targets/sample-app's run, which holds one", SAMPLE, { in: "scan", match: "\tM8 — Module has no mutation test coverage" }),
      some("In the two recorded mutation tests that are scored, tests reach most of the code in every file.", REPO, { in: "mutation-runs", count: 2 }),
      none("In the two recorded mutation tests that are scored, tests reach most of the code in every file.", REPO, { in: "mutation-runs", with: "mostly-uncovered-file" }),
    ],
  },
  {
    producerId: "mutation:dry-run-failure", kind: "empirical", issue: 3586,
    name: "A test suite that already fails before any change is made",
    why: "Both recorded mutation tests that are scored start from a passing test suite, so no failing start is on record to score.",
    claim: "dryRunFailureFinding needs the output of a failed initial run and both scored captures completed",
    provenance: "MEASURED 2026-12-25 — src/scan/__fixtures__/stryker/PROVENANCE.md records no failed run; src/audit-runner.test.ts and src/mutation-scan.test.ts pass it written output",
    facts: [
      some("Both recorded mutation tests that are scored start from a passing test suite", REPO, { in: "mutation-runs", count: 2 }),
      none("Both recorded mutation tests that are scored start from a passing test suite", REPO, { in: "mutation-runs", with: "no-result" }),
    ],
  },
  // M10.
  {
    producerId: "m10:data-map", tiers: ["connected"], kind: "empirical", issue: 3327,
    name: "Data map of a connected database",
    why: "The free classifier is scored on a planted schema. No planted example is scored for the map read from a connected database.",
    claim: "no M10 answer-key row has a live tier, so the live check scores none; the connected run of targets/sample-app holds the map and is outside every scorer",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m10.entries.ts declares no live expectedTier; report-template/sample-capture.json is that application's run and no scorer reads it",
    facts: [
      some("the connected run of targets/sample-app holds the map", SAMPLE, { in: "scan", match: "^M10-\\d" }),
      some("The free classifier is scored on a planted schema.", REPO, { in: "key", rows: "^M10\t" }),
      some("The free classifier is scored on a planted schema.", CALIBRATION, { in: "files", path: "^supabase/migrations/.*pii_calibration\\.sql$" }),
      none("No planted example is scored for the map read from a connected database.", REPO, { in: "key", rows: "^M10\t[^\t]*\t(connected|hosted|local)\t" }),
    ],
  },
  {
    producerId: "m10:data-map", tiers: ["paid"], kind: "empirical", issue: 3326,
    name: "Column classification by the AI model",
    why: "No answer of the AI model over a labelled set of columns has been recorded.",
    claim: "the paid pass is the semantic classifier and no recorded response of it is committed; the data map in the run of targets/sample-app was made from column names and types",
    provenance: "MEASURED 2026-12-24 — src/scan/__fixtures__/m10-semantic/response.json does not exist; the evidence of the M10-01 to M10-07 rows in report-template/sample-capture.json says name/type classification only",
    facts: [
      some("the data map in the run of targets/sample-app was made from column names and types", SAMPLE, { in: "scan", match: "^M10-\\d.*\tM10 — .*name.?/?type" }),
      none("No answer of the AI model over a labelled set of columns has been recorded.", REPO, { in: "repo", dir: "src/scan", path: "^__fixtures__/m10-semantic/" }),
    ],
  },
  {
    producerId: "m10:value-sampling", kind: "empirical", issue: 3327,
    name: "Sensitive data found by sampling stored values",
    why: "It reads values from a connected database, and the columns planted for the data map hold no data.",
    claim: "the calibration columns are created without rows, so there is no value to sample",
    provenance: "MEASURED 2026-12-24 — targets/calibration/supabase/migrations/20260708000003_pii_calibration.sql creates pii_calibration_fixture, and no insert statement under targets names it",
    facts: [
      none("the calibration columns are created without rows", "every", { in: "files", path: "\\.sql$", text: "insert\\s+into\\s+(public\\.)?\"?pii_calibration_fixture" }),
      none("the columns planted for the data map hold no data", "every", { in: "files", path: "\\.sql$", text: "insert\\s+into\\s+(public\\.)?\"?pii_calibration_fixture" }),
    ],
  },
  {
    producerId: "m10:pii-protection", kind: "empirical", issue: 3327,
    name: "How sensitive columns are protected in a connected database",
    why: "Harvey's sample application has a health column open to visitors, but its test run is not scored. The answer key that is scored has no such column and no well protected twin.",
    claim: "no M10 answer-key row expects an M10-PII finding; targets/sample-app plants one outside every scorer",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m10.entries.ts holds column classifications only; report-template/sample-capture.json is that application's run and no scorer reads it",
    facts: [
      some("Harvey's sample application has a health column open to visitors", SAMPLE, { in: "scan", match: "^M10-PII-.*employee_health" }),
      some("targets/sample-app plants one", SAMPLE, { in: "scan", match: "^M10-PII-" }),
      notRun("its test run is not scored"),
      none("The answer key that is scored has no such column and no well protected twin.", REPO, { in: "key", rows: "M10-PII|M10-PROT|^M10\t.*(protect|encrypt|revoked|visitor|\\banon\\b)" }),
    ],
  },
  {
    producerId: "m10:protection-evidence", kind: "empirical", issue: 3327,
    name: "Views, functions, policies, files, backups and keys that expose sensitive data",
    why: "It is tried in its own tests, on small sample databases. No planted exposure is in the answer key that is scored.",
    claim: "no M10 answer-key row expects an M10-PROT finding",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m10.entries.ts holds column classifications only; src/scan/__fixtures__/m10-protection is read by unit suites and no scorer",
    facts: [
      some("It is tried in its own tests, on small sample databases.", REPO, { in: "repo", dir: "src/scan", path: "^__fixtures__/m10-protection/.*\\.sql$" }),
      none("No planted exposure is in the answer key that is scored.", REPO, { in: "key", rows: "M10-PII|M10-PROT|^M10\t.*(protect|encrypt|revoked|visitor|\\banon\\b)" }),
    ],
  },
]);

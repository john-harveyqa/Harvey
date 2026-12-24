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
}

/** Exits 0 once planted examples score every finding family of the detector at the tier, 1 while one is not scored, 127 when it cannot tell. */
export const unscoredFalsifier = (entry: UnscoredProducer, tier: ProducerTier): string =>
  `tools/harvey-tsx src/cli/effectiveness-result.ts --scored-producer ${entry.producerId} --tier ${tier}`;

export const UNSCORED_PRODUCERS: readonly UnscoredProducer[] = Object.freeze([
  // M1, connected tier: the live check runs another scan than these four.
  {
    producerId: "detector:deeper-definer", kind: "empirical", issue: 3448,
    name: "Database functions that run with their owner's rights",
    why: "The scheduled live check runs the main database scan and does not run this separate review of functions.",
    claim: "definerFindings is run only by the deeper database review, which the one live scorer never starts, so no live answer-key row can be satisfied by it",
    provenance: "MEASURED 2026-12-24 — src/cli/validate-connected.ts imports runSupabaseScan, probeExposedSchemas and hasPgGraphql from src/scan/supabase.ts and none of the classifiers; src/cli/detect-deeper.ts is what runs this one",
  },
  {
    producerId: "detector:deeper-definer-review", kind: "empirical", issue: 3448,
    name: "What database functions do with their owner's rights",
    why: "This review reads the text of each function in a connected database, and the live check that holds the planted examples never starts it.",
    claim: "definerReviewFindings reads function bodies from a connected database; the live scorer's planted functions are judged by the database adviser and the grant checks instead",
    provenance: "MEASURED 2026-12-24 — src/cli/validate-connected.ts imports runSupabaseScan, probeExposedSchemas and hasPgGraphql from src/scan/supabase.ts and none of the classifiers; src/cli/detect-deeper.ts is what runs this one",
  },
  {
    producerId: "detector:deeper-grants", kind: "empirical", issue: 3448,
    name: "Tables open to visitors with no access policy",
    why: "The live check finds the planted open tables through the database adviser, which is a different detector from this one.",
    claim: "grantFindings classifies tables that have grants and no policy; the planted rows of that shape are satisfied by runSupabaseScan's own findings",
    provenance: "MEASURED 2026-12-24 — src/cli/validate-connected.ts imports runSupabaseScan, probeExposedSchemas and hasPgGraphql from src/scan/supabase.ts and none of the classifiers; src/cli/detect-deeper.ts is what runs this one",
  },
  {
    producerId: "detector:deeper-policy-review", kind: "empirical", issue: 3448,
    name: "Review of the access policies in a connected database",
    why: "Planted weak policies are scored where they appear in saved migration files. Reading them back from a connected database is not scored.",
    claim: "policyReviewFindings reads deployed policies from the catalog; the same rules are scored only over migration SQL, by mechanical:configuration:migration-policy-semantics at the free tier",
    provenance: "MEASURED 2026-12-24 — src/cli/validate-connected.ts imports runSupabaseScan, probeExposedSchemas and hasPgGraphql from src/scan/supabase.ts and none of the classifiers; src/cli/detect-deeper.ts is what runs this one; src/scan/supabase-static.ts holds the migration half",
  },
  // M1, free tier: a finding family with no planted defect.
  {
    producerId: "mechanical:secrets-history:secrets-history-bundle", families: ["Client-inlined secret*"], kind: "empirical", issue: 3448,
    name: "Secrets built into the shipped browser code (one part of the secret scan)",
    why: "This part reads a finished build, and the saved scan of the practice application is made without one.",
    claim: "the Client-inlined secret family needs a built client bundle; the committed scan supplies none and says so in its own coverage row",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds \"Client-inlined secret — coverage not assessed\" and no candidate; src/scan/built-bundle-secrets.ts emits the family",
  },
  {
    producerId: "mechanical:dependency-advisory:next-curated-cves", families: ["Known-vulnerable dependency"], kind: "structural", issue: 3448,
    name: "Known vulnerabilities in the web framework (one part of the framework version check)",
    why: "This check no longer raises this kind of finding itself. Two other dependency detectors do, and both are scored.",
    claim: "the registration still lists a taxonomy that checkNextVersionCVEs and its companions do not emit; the two emitters are curated-dependency-cves and osv-advisories, both scored",
    provenance: "MEASURED 2026-12-24 — in src/scan/dependencies.ts the taxonomy is written in checkKnownDependencyCVEs and parseOsvFindings only",
  },
  {
    producerId: "mechanical:dependency-advisory:dependency-license", families: ["Unknown/missing dependency license", "Install lifecycle script (dependency)"], kind: "empirical", issue: 3448,
    name: "Unclear dependency licences and install scripts found in package records (two parts of the licence check)",
    why: "The check for copyleft licences is scored. No planted example expects a missing licence, or an install script that only the public package record shows.",
    claim: "the two positives of this producer are copyleft rows; the unknown-licence finding on a real package of the target is keyed by no row, and SUP-INSTALL-SCRIPT-METADATA needs a registry answer the saved scan does not fetch",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds SUP-LICENSE-UNKNOWN-caniuse-lite and no SUP-INSTALL-SCRIPT-METADATA row; no positive in src/scan/calibration matches either",
  },
  {
    producerId: "mechanical:configuration:architecture-router", kind: "structural", issue: 3448,
    name: "Statement of the database layer an application uses (not a defect)",
    why: "It states which database checks apply to an application that uses another database layer. The practice application uses the one Harvey checks fully, so nothing is stated.",
    claim: "the family describes the stack and routes the checks; targets/calibration is a Supabase application, for which architectureFindings returns no row",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds no \"Architecture —\" row; src/scan/mechanical-architecture.ts returns rows for the other database layers",
  },
  {
    producerId: "mechanical:structural-ast:secret-rotation", kind: "empirical", issue: 1846,
    name: "Secrets that cannot be rotated without downtime",
    why: "It reports two places in the practice application, and no planted example expects either, so losing them would change no score.",
    claim: "the detector fires twice on targets/calibration and no answer-key row keys on it",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds two \"Static secret verified with no rotation-pair acceptance window\" rows and no positive in src/scan/calibration names them",
  },
  {
    producerId: "mechanical:structural-ast:env-schema", kind: "empirical", issue: 1846,
    name: "Settings declared and never used, or used and never declared",
    why: "The practice application declares no settings schema, so the check has nothing to compare there.",
    claim: "the detector compares reads of the environment with a declared schema and targets/calibration declares none",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds no \"Env var\" row; src/scan/env-schema.test.ts is the only suite that runs the detector over a schema",
  },
  // M1, free tier: the only planted defect is caught by a second rule too, so losing either one leaves the score as it is.
  {
    producerId: "semgrep:local:harvey-body-parser-no-limit", kind: "empirical", issue: 3448,
    name: "Request body parser with no size limit",
    why: "The planted unlimited request body is also caught by another of Harvey's own rules, so the score would not change if this detector stopped finding it.",
    claim: "P-OWASP-NODE-BODY-LIMIT is satisfied by this producer and by mechanical:structural-ast:raw-body-limit, so the row does not show that this one works",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-OWASP-NODE-BODY-LIMIT has findings of two owners",
  },
  {
    producerId: "mechanical:structural-ast:raw-body-limit", kind: "empirical", issue: 1846,
    name: "Request body collected by hand with no size limit",
    why: "The only planted example is also caught by Harvey's rule for body parsers with no limit, so the score would not change if this detector stopped finding it.",
    claim: "P-OWASP-NODE-BODY-LIMIT is satisfied by this producer and by semgrep:local:harvey-body-parser-no-limit, so the row does not show that this one works",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-OWASP-NODE-BODY-LIMIT has findings of two owners",
  },
  {
    producerId: "semgrep:local:harvey-crypto-createcipher", kind: "empirical", issue: 3448,
    name: "Encryption call that takes no starting value",
    why: "The planted weak encryption call is also caught by a rule from a public rule pack, so the score would not change if this detector stopped finding it.",
    claim: "P-CIPHER-NO-IV is satisfied by this producer and by the third-party rule create-de-cipher-no-iv, so the row does not show that this one works",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-CIPHER-NO-IV has findings of two owners",
  },
  {
    producerId: "semgrep:local:harvey-crypto-pseudorandombytes", kind: "empirical", issue: 3448,
    name: "Predictable random bytes",
    why: "The planted use of predictable random bytes is also caught by a rule from a public rule pack, so the score would not change if this detector stopped finding it.",
    claim: "P-PSEUDORANDOM-BYTES is satisfied by this producer and by the third-party rule detect-pseudoRandomBytes, so the row does not show that this one works",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-PSEUDORANDOM-BYTES has findings of two owners",
  },
  {
    producerId: "semgrep:local:harvey-tls-verify-disabled", kind: "empirical", issue: 3448,
    name: "Certificate checking turned off",
    why: "The planted connection with certificate checking turned off is also caught by a rule from a public rule pack, so the score would not change if this detector stopped finding it.",
    claim: "P-TLS-VERIFY-DISABLED is satisfied by this producer and by the third-party rule bypass-tls-verification, so the row does not show that this one works",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-TLS-VERIFY-DISABLED has findings of two owners",
  },
  {
    producerId: "semgrep:local:harvey-csrf-missing", kind: "empirical", issue: 3448,
    name: "State change with no request forgery protection",
    why: "The planted unprotected state change is also caught by another of Harvey's own rules, so the score would not change if this detector stopped finding it.",
    claim: "P-CSRF-MISSING is satisfied by this producer and by semgrep:local:harvey-server-action-noauth, so the row does not show that this one works",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-CSRF-MISSING has findings of two owners",
  },
  {
    producerId: "semgrep:local:harvey-dangerously-set-inner-html", kind: "empirical", issue: 3448,
    name: "Raw page markup from request data",
    why: "The planted raw markup is also caught by another of Harvey's own rules, so the score would not change if this detector stopped finding it.",
    claim: "P-XSS-DSIH and P-OWASP-REACT-SSR-DOMPURIFY-FAKE-INSTANCE is satisfied by this producer and by semgrep:local:harvey-dangerously-set-inner-html-prop, so the row does not show that this one works",
    provenance: "MEASURED 2026-12-24 — familyCredits over dry-run/findings.json: P-XSS-DSIH and P-OWASP-REACT-SSR-DOMPURIFY-FAKE-INSTANCE has findings of two owners",
  },
  {
    producerId: "semgrep:registry:javascript.express.security.audit.xss.direct-response-write.direct-response-write", kind: "empirical", issue: 3448,
    name: "Request data written straight into a response",
    why: "It reports several places in the practice application, and no planted example expects them from this rule.",
    claim: "the pinned third-party rule fires on targets/calibration and no positive row keys on its id or its message",
    provenance: "MEASURED 2026-12-24 — dry-run/findings.json holds SEM rows with this taxonomy; none is relevant to a positive under relevantFindings",
  },
  // M2: the recorded live run holds the passes verify, verify-controls and upload-attack, and its answer key plants defects in application routes only.
  {
    producerId: "m2:rest-explore", kind: "empirical", issue: 3340,
    name: "Reading or changing another customer's rows through the data interface",
    why: "The practice application's tables are protected correctly on purpose, so there is no planted leak for this probe to find.",
    claim: "the answer key gives the cross-tenant matrix a clean expected verdict and plants no row-level defect",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:graphql", kind: "empirical", issue: 3340,
    name: "Reading another customer's rows through GraphQL",
    why: "No planted leak exists for this probe, and the recorded test run does not include it.",
    claim: "no answer key names a GraphQL defect on a recorded target",
    provenance: "MEASURED 2026-12-24 — no GraphQL entry in targets/vuln-seam-app/ANSWER-KEY.md; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:guest", kind: "empirical", issue: 3340,
    name: "Guest accounts reading another customer's rows",
    why: "The practice application keeps guests inside their own customer on purpose, so there is no planted leak to find.",
    claim: "the guest door's expected verdict is not-vulnerable, a control with no positive beside it",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:storage", kind: "empirical", issue: 3340,
    name: "Stored files open to the public or to another customer",
    why: "The practice application stores no files, so this probe has nothing to test there.",
    claim: "the target creates no storage bucket",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/supabase/migrations/0001_schema.sql creates tenants, profiles and documents and no bucket; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:realtime-postgres-changes", kind: "empirical", issue: 3340,
    name: "Live data changes sent to another customer",
    why: "This probe listens on a live connection, which the recording of web requests does not hold, and the practice application plants no leak there.",
    claim: "the probe reads a WebSocket and the recorder keeps HTTP exchanges; the documents channel is a clean control",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:realtime-broadcast-presence", kind: "empirical", issue: 3340,
    name: "Live message channels open to outsiders",
    why: "The practice application does leave these channels open, but the probe uses a live connection that the recording of web requests does not hold.",
    claim: "the target has the defect and the recorder keeps HTTP exchanges only, so no recorded run can replay the probe",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7 lists both open-channel findings; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:invitation", kind: "empirical", issue: 3340,
    name: "Using another person's invitation",
    why: "The practice application has no invitations, so this probe has nothing to test there.",
    claim: "the target has no invitation table or route",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/supabase/migrations/0001_schema.sql creates tenants, profiles and documents only; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:share-link", kind: "empirical", issue: 3340,
    name: "Opening another customer's data through a shared link",
    why: "The practice application has no shared links, so this probe has nothing to test there.",
    claim: "the target has no share-link table or route",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/supabase/migrations/0001_schema.sql creates tenants, profiles and documents only; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:token-identity", kind: "empirical", issue: 3340,
    name: "Exposed credentials of automated accounts",
    why: "The practice application stores no credentials for automated accounts, so this probe has nothing to test there.",
    claim: "the target has no service-account credential table",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/supabase/migrations/0001_schema.sql creates tenants, profiles and documents only; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:service-credential-session", kind: "empirical", issue: 3340,
    name: "What an automated account's credential can reach",
    why: "It needs a working credential of an automated account, and the practice application issues none.",
    claim: "the probe needs an issued service credential and its rotated predecessor, and the target issues neither",
    provenance: "MEASURED 2026-12-24 — no service credential in targets/vuln-seam-app; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:data-residue", kind: "empirical", issue: 3340,
    name: "Deleted or restored data that stays readable",
    why: "The practice application has no way to mark a row as deleted, and removing a customer there leaves nothing behind, so no defect is planted.",
    claim: "soft delete and restore are not assessable on this schema and tenant teardown is a clean control",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 7; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:powered-by", kind: "empirical", issue: 3340,
    name: "Framework version shown to visitors",
    why: "No planted example expects this finding, and the recorded test run does not include the probe.",
    claim: "no answer-key row names the header and no pass records it",
    provenance: "MEASURED 2026-12-24 — no x-powered-by entry in targets/vuln-seam-app/ANSWER-KEY.md; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:route-result-converters", families: ["M2 — External-target app-route / *"], kind: "structural", issue: 3340,
    name: "The same route checks run against an application Harvey did not start (one part of the route checks)",
    why: "The recorded test run starts the practice application itself. The path for an application that is already running elsewhere has no recording.",
    claim: "the M2-EXT family comes from runExternalTarget, which the replay never calls",
    provenance: "MEASURED 2026-12-24 — src/pentest/m2-dynamic-replay.ts imports verifyResultToFinding and not runExternalTarget; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:prisma-cross-tenant-bola", kind: "empirical", issue: 3340,
    name: "Opening another customer's record by changing its number",
    why: "Its planted defects are in a second practice application, and no test run of that one has been recorded.",
    claim: "targets/prisma-xtenant-app plants cross-tenant routes and no recording of it is committed",
    provenance: "MEASURED 2026-12-24 — targets/prisma-xtenant-app exists and M2_DYNAMIC_KEY names targets/vuln-seam-app routes only; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:client-surface", kind: "empirical", issue: 3340,
    name: "Secrets visible in the pages a browser loads",
    why: "The pages of the practice application hold no planted secret, and the recorded test run does not read them.",
    claim: "no answer-key row plants a secret in a served page or script",
    provenance: "MEASURED 2026-12-24 — no client-surface entry in targets/vuln-seam-app/ANSWER-KEY.md; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:standup-provisioning", kind: "empirical", issue: 3340,
    name: "Failing database preparation steps, and failing isolation tests of the client's own",
    why: "The practice application's database is prepared cleanly on purpose and it ships no isolation tests, so neither problem is planted.",
    claim: "the target's migration applies and it holds no client test suite",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app holds app, supabase and configuration files and no test; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:auth-and-session-suites", kind: "empirical", issue: 3340,
    name: "Attacks on sign-in and sessions",
    why: "No sign-in or session defect is planted in the practice application, and the recorded test run does not include these attacks.",
    claim: "no answer-key row names an auth-attack or session class",
    provenance: "MEASURED 2026-12-24 — no M2-AUTH entry in targets/vuln-seam-app/ANSWER-KEY.md; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:active-exploit-suite", kind: "empirical", issue: 3340,
    name: "Commands, addresses and markup injected through requests",
    why: "Its planted defects, each with a safe twin, are in a practice application that no recorded test run covers.",
    claim: "targets/active-exploit-app plants the routes with safe twins and no recording of it is committed",
    provenance: "MEASURED 2026-12-24 — targets/active-exploit-app/ANSWER-KEY.md exists and M2_DYNAMIC_KEY names targets/vuln-seam-app routes only; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:business-logic-suite", kind: "empirical", issue: 3340,
    name: "Business limits that can be exceeded",
    why: "A planted defect exists, but the probe sends nothing until a person has reviewed a safe test request for it, and none has been written.",
    claim: "the suite makes no sequential over-limit redeem of the planted coupon until a reviewed applicability seed exists (GitLab #2110)",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 6, re-measured 2026-11-21; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:race-toctou-suite", kind: "empirical", issue: 3340,
    name: "Actions that can be repeated by sending requests at the same moment",
    why: "A planted defect exists, but the probe holds back until a person has reviewed a safe burst of requests for it, and none has been written.",
    claim: "the suite sends no burst at the planted once-only redeem route until a reviewed applicability seed exists (GitLab #2110)",
    provenance: "MEASURED 2026-12-24 — targets/vuln-seam-app/ANSWER-KEY.md section 6, re-measured 2026-11-21; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  {
    producerId: "m2:webhook-replay-suite", kind: "empirical", issue: 3340,
    name: "Incoming service messages accepted twice",
    why: "It needs a written description of the message and of its lasting effect, and the practice application has none.",
    claim: "the suite stays not assessed without an explicit webhook contract and effect oracle, and the target ships neither",
    provenance: "MEASURED 2026-12-24 — src/pentest/webhook-replay.ts states the contract it needs; targets/vuln-seam-app holds none; src/pentest/__fixtures__/m2-dynamic-capture/vuln-seam-app.capture.json holds the passes verify, verify-controls and upload-attack",
  },
  // M3 and M4.
  {
    producerId: "analytics:m3-facts", families: ["Codebase health trend (degrading)"], kind: "empirical", issue: 3447,
    name: "Falling code health over time (one part of the hotspot signals)",
    why: "A trend needs two analyses of the same code at different times, and only one is recorded.",
    claim: "the M3-TREND family reads trends.degrading and the recorded vitals report has no trends",
    provenance: "MEASURED 2026-12-24 — src/__fixtures__/vitals-report.json has trends null",
  },
  {
    producerId: "quality:diverged-security-clones", families: ["M4 — Duplication"], kind: "empirical", issue: 3447,
    name: "Exact copies in security code that the copy detector missed (one part of the drifted copy check)",
    why: "Every planted copy for this check has drifted. None is an exact copy that the copy detector had missed, which is what this part reports.",
    claim: "the M4-DUPD family needs an identical pair the exact-clone pass did not report, and every positive keys on a drifted pair",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m4-m5.entries.ts matches \"diverged\" on each row of this pass",
  },
  {
    producerId: "quality:diverged-whole-repo", families: ["M4 — Duplication"], kind: "empirical", issue: 3447,
    name: "Exact copies elsewhere in the code that the copy detector missed (one part of the drifted copy check)",
    why: "The one planted copy outside security code has drifted, so the exact copies this part reports have no planted example.",
    claim: "the M4-DUPDW family needs an identical pair the exact-clone pass did not report, and the pass's one positive is drifted",
    provenance: "MEASURED 2026-12-24 — M4-P-DIVERGED-WIDE is the only positive of this pass in src/scan/calibration/m4-m5.entries.ts",
  },
  // M5.
  {
    producerId: "detector:slop", kind: "empirical", issue: 3446,
    name: "Leftover and filler code (narrating comments, placeholder stubs, redundant checks and similar)",
    why: "Its good and bad code examples are used only by its own tests. None of them is in the answer key.",
    claim: "15 finding families have fixtures under src/detectors/__fixtures__/slop that only the unit suite reads; no M5 answer-key row carries their taxonomies",
    provenance: "MEASURED 2026-12-24 — src/detectors/slop.test.ts reads the fixtures; dry-run/findings.json holds none of the 15 taxonomies",
  },
  // M7.
  {
    producerId: "detector:perf-code", families: ["M7 — Raw <img> without dimensions or lazy-loading"], kind: "empirical", issue: 3444,
    name: "Images with no size or delayed loading (one part of the code performance detector)",
    why: "This form of the image check applies to applications that do not use the Next web framework, and the planted image example uses it.",
    claim: "the Vite form of the image rule has a fixture and no HEURISTIC_CORPUS row; the scored row is the next/image form",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m7-code.entries.ts holds M7CODE-P-IMG-TAG for \"M7 — Raw <img> instead of next/image\" only",
  },
  {
    producerId: "detector:hook-deps", kind: "empirical", issue: 3444,
    name: "Missing dependencies in React hooks",
    why: "The answer key has no component with a wrongly declared hook. Only the detector's own tests hold one.",
    claim: "no M7 answer-key row carries the taxonomy",
    provenance: "MEASURED 2026-12-24 — src/detectors/hook-deps.test.ts holds the only planted hooks; no row in src/scan/calibration names the taxonomy",
  },
  {
    producerId: "detector:asset-weight", kind: "empirical", issue: 3444,
    name: "Oversized or unused images and media in the repository",
    why: "The practice application holds no large image or media file, so nothing there is over the limit.",
    claim: "the detector weighs committed files and targets/calibration commits no image or video",
    provenance: "MEASURED 2026-12-24 — no png, jpg, webp or mp4 file under targets/calibration",
  },
  {
    producerId: "detector:bundle-next", kind: "empirical", issue: 3444,
    name: "Browser code size of an application built with Next",
    why: "It reads the size report of a finished build, and no such report is in the answer key.",
    claim: "parseBundleStats needs a build's stats and the answer key holds none",
    provenance: "MEASURED 2026-12-24 — src/detectors/bundle-stats.test.ts holds the only stats, written in the test",
  },
  {
    producerId: "detector:bundle-analyzer", kind: "empirical", issue: 3444,
    name: "Browser code size from a bundle analysis report",
    why: "It reads the output of a separate analysis tool. A sample exists for its own tests and is not scored.",
    claim: "parseBundleAnalyzerStats is run over src/detectors/__fixtures__/bundle-analyzer-stats by the unit suite and by no scorer",
    provenance: "MEASURED 2026-12-24 — src/detectors/bundle-stats.test.ts reads the fixture; no scorer does",
  },
  {
    producerId: "detector:bundle-vite", kind: "empirical", issue: 3444,
    name: "Browser code size of an application built with Vite",
    why: "It weighs the output folder of a finished Vite build, and no such folder is in the answer key.",
    claim: "parseViteBundleStats needs a built output directory and the answer key holds none",
    provenance: "MEASURED 2026-12-24 — src/detectors/bundle-stats.test.ts writes the only directory it reads",
  },
  {
    producerId: "detector:prisma-schema-perf", kind: "empirical", issue: 3444,
    name: "Database links with no index, read from a Prisma schema",
    why: "The practice application does not use Prisma, so there is no schema for this detector to read.",
    claim: "targets/calibration holds no schema.prisma",
    provenance: "MEASURED 2026-12-24 — no schema.prisma file under targets/calibration; src/scan/prisma-schema-perf.test.ts holds the planted ones",
  },
  {
    producerId: "detector:prisma-app-perf", kind: "empirical", issue: 3444,
    name: "Slow Prisma queries in application code",
    why: "The practice application does not use Prisma, so there are no queries of that kind for this detector to read.",
    claim: "the detector joins Prisma queries with a schema and targets/calibration holds neither",
    provenance: "MEASURED 2026-12-24 — no schema.prisma file under targets/calibration; src/scan/prisma-app-perf.test.ts holds the planted ones",
  },
  {
    producerId: "detector:supabase-performance-advisors", kind: "structural", issue: 3444,
    name: "Database adviser's performance report",
    why: "The live check scores planted database problems through a second reading of the adviser's report. The reading used here has no planted example that is scored.",
    claim: "validate-connected reads the advisor through src/scan/supabase-advisors.ts, and the registered producer is src/perf-scan.ts#parseAdvisorFindings, which only a hand-modelled report exercises",
    provenance: "MEASURED 2026-12-24 — src/scan/supabase.ts imports parseAdvisorFindings from ./supabase-advisors.js; src/perf-scan.test.ts scores the registered one over a modelled report",
  },
  {
    producerId: "detector:lighthouse", kind: "empirical", issue: 3444,
    name: "Page speed measured in a browser (Lighthouse)",
    why: "No recorded page speed report with a planted slow page and a fast twin exists to score it against.",
    claim: "parseLighthouseFindings is run by unit suites only and no answer-key row carries its taxonomies",
    provenance: "MEASURED 2026-12-24 — src/lighthouse.test.ts is its suite; no row in src/scan/calibration names an M7L finding",
  },
  {
    producerId: "m7:capacity-budget-verdicts", tiers: ["connected"], kind: "empirical", issue: 3444,
    name: "Load test results against agreed limits, on a connected system",
    why: "It is scored on recorded load tests of a test fixture, under the dynamic tier. No load test of a connected system has been recorded.",
    claim: "the recorded captures are of the loopback fixture, which is the dynamic tier",
    provenance: "MEASURED 2026-12-24 — src/scan/__fixtures__/m7-capacity/PROVENANCE.md; M7/dynamic/capacity-recorded-captures scores the producer",
  },
  // M8.
  {
    producerId: "mutation:no-coverage", kind: "empirical", issue: 3445,
    name: "Code that no test reaches during mutation testing",
    why: "Neither recorded mutation test covers a file that no test reaches at all, which is what this detector reports.",
    claim: "noCoverageFindings reports a file whose mutants are all uncovered; both recorded captures have only files with a surviving or a killed mutant",
    provenance: "MEASURED 2026-12-24 — src/scan/__fixtures__/stryker: discount.ts and vacuous.ts hold survivors beside uncovered mutants, authz.ts holds only killed ones",
  },
  {
    producerId: "mutation:no-test-suite", kind: "empirical", issue: 3445,
    name: "No automated tests at all",
    why: "The practice application has tests, so there is no example without any for this detector to find.",
    claim: "noTestSuiteFinding needs a target with no suite and targets/calibration has one",
    provenance: "MEASURED 2026-12-24 — targets/calibration/test-quality holds a suite; src/mutation-scan.test.ts calls the finding directly",
  },
  {
    producerId: "mutation:dry-run-failure", kind: "empirical", issue: 3445,
    name: "A test suite that already fails before any change is made",
    why: "Both recorded mutation tests start from a passing test suite, so no failing start is on record to score.",
    claim: "dryRunFailureFinding needs the output of a failed initial run and both captures completed",
    provenance: "MEASURED 2026-12-24 — src/scan/__fixtures__/stryker/PROVENANCE.md; src/audit-runner.test.ts and src/mutation-scan.test.ts pass it written output",
  },
  // M10.
  {
    producerId: "m10:data-map", tiers: ["connected"], kind: "empirical", issue: 3327,
    name: "Data map of a connected database",
    why: "The free classifier is scored on a planted schema. The map read from a connected database has no planted example.",
    claim: "no M10 answer-key row has a live tier, so the live check scores none",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m10.entries.ts declares no live expectedTier",
  },
  {
    producerId: "m10:data-map", tiers: ["paid"], kind: "empirical", issue: 3326,
    name: "Column classification by the AI model",
    why: "No answer of the AI model over a labelled set of columns has been recorded.",
    claim: "the paid pass is the semantic classifier and no recorded response of it is committed",
    provenance: "MEASURED 2026-12-24 — src/scan/__fixtures__/m10-semantic/response.json does not exist",
  },
  {
    producerId: "m10:value-sampling", kind: "empirical", issue: 3327,
    name: "Sensitive data found by sampling stored values",
    why: "It reads values from a connected database, and the planted columns hold no data.",
    claim: "the calibration columns are created without rows, so there is no value to sample",
    provenance: "MEASURED 2026-12-24 — targets/calibration/supabase/migrations/20260708000003_pii_calibration.sql creates pii_calibration_fixture and inserts nothing",
  },
  {
    producerId: "m10:pii-protection", kind: "empirical", issue: 3327,
    name: "How sensitive columns are protected in a connected database",
    why: "No planted column with weak protection, and no well protected twin, is in the answer key.",
    claim: "no M10 answer-key row expects an M10-PII finding",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m10.entries.ts holds column classifications only; src/pii-protection-review.test.ts is the detector's suite",
  },
  {
    producerId: "m10:protection-evidence", kind: "empirical", issue: 3327,
    name: "Views, functions, policies, files, backups and keys that expose sensitive data",
    why: "It is tried only in its own tests, on small sample databases. No planted exposure is in the answer key.",
    claim: "no M10 answer-key row expects an M10-PROT finding",
    provenance: "MEASURED 2026-12-24 — src/scan/calibration/m10.entries.ts holds column classifications only; src/scan/__fixtures__/m10-protection is read by the detector's own suites",
  },
]);

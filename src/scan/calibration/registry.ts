// The calibration corpus registry (GitLab #1120): the ordered answer key assembled from the per-batch
// entry modules in this directory, and the views of it that select which rows a venue scores. This
// module owns data and data views only — it imports entry modules and types, never a scorer, a
// formatter or a CLI, so the registry can be read by anything that must not depend on scoring
// (the environment census interprets this file's CORPUS initializer statically).

import type { CorpusEntry } from "./types.js";
import { baseEntries } from "./base.entries.js";
import { b2DepsEntries } from "./b2-deps.entries.js";
import { b3InjectionEntries } from "./b3-injection.entries.js";
import { b4XssEntries } from "./b4-xss.entries.js";
import { b5HeadersEntries } from "./b5-headers.entries.js";
import { b6CryptoEntries } from "./b6-crypto.entries.js";
import { b7AuthEntries } from "./b7-auth.entries.js";
import { b8SupaEntries } from "./b8-supa.entries.js";
import { b9SecretsEntries } from "./b9-secrets.entries.js";
import { b10DepsEntries } from "./b10-deps.entries.js";
import { b11CryptoEntries } from "./b11-crypto.entries.js";
import { b12NextconfigEntries } from "./b12-nextconfig.entries.js";
import { b13SupaEntries } from "./b13-supa.entries.js";
import { b14AppLogicEntries } from "./b14-applogic.entries.js";
import { b15NextjsAuthzEntries } from "./b15-nextjs-authz.entries.js";
import { b16StorageSecdefEntries } from "./b16-storage-secdef.entries.js";
import { b17RaceUnscopedEntries } from "./b17-race-unscoped.entries.js";
import { b18JobTenantScopeEntries } from "./b18-job-tenant-scope.entries.js";
import { b19PrismaTenantScopeEntries } from "./b19-prisma-tenant-scope.entries.js";
import { b20DrizzleTenantScopeEntries } from "./b20-drizzle-tenant-scope.entries.js";
import { b21SilentFailureEntries } from "./b21-silent-failure.entries.js";
import { b22GhaPermissionsEntries } from "./b22-gha-permissions.entries.js";
import { b23D091GapEntries } from "./b23-d091-gaps.entries.js";
import { b24ConnectedPostgrestRealtimeEntries } from "./b24-connected-postgrest-realtime.entries.js";
import { b25DepProvenanceEntries } from "./b25-dep-provenance.entries.js";
import { b26ClientTrustedValueEntries } from "./b26-client-trusted-value.entries.js";
import { b27HeaderTrustEntries } from "./b27-header-trust.entries.js";
import { b28RuntimeVersionEntries } from "./b28-runtime-version.entries.js";
import { b29DeclaredRangeOsvEntries } from "./b29-declared-range-osv.entries.js";
import { b30CrispOsvTierEntries } from "./b30-crisp-osv-tier.entries.js";
import { b31BenignTwinEntries } from "./b31-benign-twins.entries.js";
import { b32ComposeEntries } from "./b32-compose.entries.js";
import { knownPublicCredsEntries } from "./known-public-creds.entries.js";
import { owaspMultiTenantEntries } from "./owasp-multitenant.entries.js";
import { owaspNextjsEntries } from "./owasp-nextjs.entries.js";
import { owaspNodejsEntries } from "./owasp-nodejs.entries.js";
import { owaspReactEntries } from "./owasp-react.entries.js";
import { rlsStaticSemanticsEntries } from "./rls-static-semantics.entries.js";
import { m3TrendEntries } from "./m3-trend.entries.js";
import { m3Entries } from "./m3.entries.js";
import { m6HandrolledEntries } from "./m6-handrolled.entries.js";
import { m1HardcodedTenantEntries } from "./m1-hardcoded-tenant.entries.js";
import { m5ExceptionTypeEntries } from "./m5-exception-type.entries.js";
import { m5HardcodedConfigEntries } from "./m5-hardcoded-config.entries.js";
import { m5PolyglotQualityEntries } from "./m5-polyglot-quality.entries.js";
import { m5UnusedCssEntries } from "./m5-unused-css.entries.js";
import { m7Entries } from "./m7.entries.js";
import { m7InitplanStaticEntries } from "./m7-initplan-static.entries.js";
import { m8Entries } from "./m8.entries.js";
import { m8VacuousPolyglotEntries } from "./m8-vacuous-polyglot.entries.js";
import { m9AuthzEntries } from "./m9-authz.entries.js";
import { m9CheckEntries } from "./m9-checks.entries.js";
import { m9PortEntries } from "./m9-ports.entries.js";
import { m10Entries } from "./m10.entries.js";
import { m4m5Entries } from "./m4-m5.entries.js";
import { secretsEntries } from "./secrets.entries.js";

// Answer key, assembled from per-batch entry modules in this directory. CONVENTION: each corpus
// batch (#71/#72 fan-out) adds a `<batch>.entries.ts` file exporting a CorpusEntry[] and one spread
// below — this keeps parallel batches conflict-free (a new batch touches only its own file plus
// this single line). Positives extend GROUND-TRUTH.md's planted bugs; negatives are the benign
// lookalikes from the FP catalog (briefs/fp-rules.txt). SPREAD ORDER IS BEHAVIOUR: it decides the
// order every gate prints rows in and which row a seeded-regression control darkens first.
export const CORPUS: CorpusEntry[] = [
  ...baseEntries,
  ...secretsEntries,
  ...b2DepsEntries,
  ...b3InjectionEntries,
  ...b4XssEntries,
  ...b5HeadersEntries,
  ...b6CryptoEntries,
  ...b7AuthEntries,
  ...b8SupaEntries,
  ...b9SecretsEntries,
  ...b10DepsEntries,
  ...b11CryptoEntries,
  ...b12NextconfigEntries,
  ...b13SupaEntries,
  ...b14AppLogicEntries,
  ...b15NextjsAuthzEntries,
  ...b16StorageSecdefEntries,
  ...b17RaceUnscopedEntries,
  ...b18JobTenantScopeEntries,
  ...b19PrismaTenantScopeEntries,
  ...b20DrizzleTenantScopeEntries,
  ...b21SilentFailureEntries,
  ...b22GhaPermissionsEntries,
  ...b23D091GapEntries,
  ...b24ConnectedPostgrestRealtimeEntries,
  ...b25DepProvenanceEntries,
  ...b26ClientTrustedValueEntries,
  ...b27HeaderTrustEntries,
  ...b28RuntimeVersionEntries,
  ...b29DeclaredRangeOsvEntries,
  ...b30CrispOsvTierEntries,
  ...b31BenignTwinEntries,
  ...b32ComposeEntries,
  ...knownPublicCredsEntries,
  ...owaspMultiTenantEntries,
  ...owaspNextjsEntries,
  ...owaspNodejsEntries,
  ...owaspReactEntries,
  ...rlsStaticSemanticsEntries,
  ...m9AuthzEntries,
  ...m9CheckEntries,
  ...m9PortEntries,
  ...m10Entries,
  ...m4m5Entries,
  ...m8Entries,
  ...m7Entries,
  ...m7InitplanStaticEntries,
  ...m3Entries,
  ...m3TrendEntries,
  ...m6HandrolledEntries,
  ...m1HardcodedTenantEntries,
  ...m5ExceptionTypeEntries,
  ...m5HardcodedConfigEntries,
  ...m5PolyglotQualityEntries,
  ...m5UnusedCssEntries,
  ...m8VacuousPolyglotEntries,
];

// The M1-only slice validate-calibration.ts scores against runMechanicalScan output (#341,
// #398): every entry that omits `module` (moduleOf() => "M1" in module-census.ts). A module-tagged
// entry has its own live pipeline outside runMechanicalScan (see each *.entries.ts file's header)
// and is gated by its own suite instead — moduleCensus() is what keeps that exclusion visible rather
// than silent. Centralized here (not re-filtered inline in the CLI script) so the exclusion rule has
// exactly one implementation for calibration.test.ts to hold accountable.
export function mechanicalCorpus(corpus: CorpusEntry[] = CORPUS): CorpusEntry[] {
  return corpus.filter((e) => e.module === undefined);
}

// The rows that carry an EXPLICIT `module: "M1"` (the exception-flow auth-boundary family, #1929).
// runMechanicalScan emits their findings, but mechanicalCorpus() admits only untagged rows, so they
// are scored by their own named block in validate-calibration.ts instead (#1447) — never by neither.
export function m1TaggedMechanicalCorpus(corpus: CorpusEntry[] = CORPUS): CorpusEntry[] {
  return corpus.filter((e) => e.module === "M1");
}

// The rows tagged `module: "M11"` (workflow token permissions, GitLab #3499). The mechanical scan emits their findings
// too, so validate-calibration.ts scores them in the same tagged block and a miss on one is fatal there.
export function m11TaggedMechanicalCorpus(corpus: CorpusEntry[] = CORPUS): CorpusEntry[] {
  return corpus.filter((e) => e.module === "M11");
}

// GitLab #1519, #1893. The independent answer-key view. It once excluded rows flagged `operatorAuthored`;
// the operator ruled on 2026-11-10 (GitLab #1893) that the OWASP Next.js corpus counts as independent
// (OWASP maintainers reviewed and merged the sheet), so the flag is now disclosed provenance and no longer
// removes a row. Anything that reports independent coverage goes through this view, not a file name or an id
// prefix, so a future exclusion rule lands in one place.
export function independentAnswerKeyRows(corpus: CorpusEntry[] = CORPUS): CorpusEntry[] {
  return corpus.slice();
}

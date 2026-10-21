// Functional Proof — the versioned client-approved journey contract (#1169, child of #1110/#1844).
//
// WHAT THIS IS. A Functional Proof journey is a client-APPROVED plan to independently prove that the
// running application completes one of its most important user journeys end to end. This module
// freezes the versioned contract (`FunctionalJourneyV1`), the client-approval/mutation-authority
// admission gate, and the auth-adapter interface. It deliberately does NOT run a browser or claim an
// outcome — that is the runner child (#1170). Its one production seam today is
// `src/cli/functional-proof-plan.ts`, which validates a plan file and emits the deterministic
// normalized plan the runner will consume.
//
// TWO BOUNDARIES THIS CONTRACT KEEPS (both tested in journey-schema.test.ts):
//   - vs M8 Journey Coverage (#1109/#1843): that module ASSESSES the client's EXISTING tests. A
//     Functional Proof journey is an INDEPENDENT, client-approved proof plan. Existing-test evidence
//     can never stand in for client approval here — `approval.businessIntent` is explicit and has no
//     field a route or a test title could populate.
//   - vs M2 security (src/pentest/**): a journey may REUSE M2 persona/session primitives, but a
//     functional expectation is not a security finding. Nothing in this contract or its result shape
//     carries an M2 `taxonomy`/`severity`, and `assertNoSecurityTaxonomy` enforces that structurally.

/** The only schema version this module accepts. An unknown version is rejected, never coerced. */
export const FUNCTIONAL_JOURNEY_SCHEMA_VERSION = "FunctionalJourneyV1" as const;

/**
 * A reference to a credential — never its value. The runner resolves `name` from `source` at
 * execution time; the contract (which may be committed, shared, and attached to a report) must
 * never hold a literal secret.
 */
export interface CredentialRef {
  source: "env" | "vault" | "client-provided-state";
  /** The env var / vault key / state key the runner resolves — the NAME, not the secret value. */
  name: string;
}

/** Password/session login: the baseline auth method every Functional Proof runner must support. */
export interface PasswordSessionAuth {
  method: "password-session";
  /** The persona/role this login establishes (must be one of the journey's declared personas). */
  persona: string;
  loginUrl: string;
  usernameRef: CredentialRef;
  passwordRef: CredentialRef;
  /** How the runner confirms the session is live (an authenticated route or a post-login assertion). */
  sessionCheck: string;
}

/** Non-password login mechanisms, behind one typed extension hook the runner resolves by `adapterId`. */
export type ExtensionAuthMechanism = "oauth" | "magic-link" | "mfa" | "client-provided-state";

export interface ExtensionAuth {
  method: "extension";
  mechanism: ExtensionAuthMechanism;
  /** Stable id the runner maps to a login adapter implementation. */
  adapterId: string;
  persona: string;
  /** Non-secret adapter parameters (provider id, callback URL, …). */
  params?: Record<string, string>;
  /** Secret inputs the adapter needs — by reference only, never literal values. */
  credentialRefs?: CredentialRef[];
}

export type FunctionalAuthAdapter = PasswordSessionAuth | ExtensionAuth;

/** A journey persona/role. Reuses the idea of an M2 persona without importing its attack semantics. */
export interface JourneyPersona {
  id: string;
  role: string;
  /** The tenant/account identity this persona operates as. */
  tenant: string;
}

export type AssertionKind = "business-outcome" | "negative-state" | "data-state" | "ui-state";

/**
 * One checkable assertion. `check` must be a concrete predicate the runner can evaluate — a selector,
 * a value comparison, a response-shape check. A bare "page loaded" is rejected at validation.
 */
export interface JourneyAssertion {
  kind: AssertionKind;
  description: string;
  check: string;
}

export interface JourneyStep {
  id: string;
  action: string;
  target?: string;
  /** Non-secret step inputs (secrets go through the auth adapter's CredentialRefs). */
  input?: Record<string, string>;
  assertions: JourneyAssertion[];
}

export interface JourneySetup {
  description: string;
  /** Ordered setup actions the runner performs before step 1. */
  steps: string[];
}

export interface SeedDataSpec {
  description: string;
  /** Named seed fixtures/records the journey depends on. */
  records: string[];
}

export interface CleanupSpec {
  description: string;
  /** Ordered teardown actions. A journey with no cleanup is rejected at validation. */
  steps: string[];
}

export interface AllowedEnvironment {
  /** The environment names this plan may run against (e.g. "ephemeral", "staging-authorized"). */
  names: string[];
  /** True when any named environment is production-class; requires mutation authority to admit. */
  productionClass: boolean;
}

export interface ApprovalReceipt {
  /** Client contact reference who approved — an identity, never a secret. */
  approvedBy: string;
  /** Stable reference to the approval artifact (ticket id / signed-doc ref). */
  reference: string;
  approvedAt: string;
}

export interface MutationAuthority {
  approvedBy: string;
  reference: string;
  /** The mutation scope the client authorized (tables/routes/accounts that may be written). */
  scope: string;
}

/**
 * Client approval. `businessIntent` is a distinct receipt from `mutationAuthority` BY DESIGN: a
 * client can approve that a journey matters without authorizing writes against a shared environment.
 * There is deliberately no field an inferred route, criticality heuristic, or test title could fill —
 * approval must be an explicit recorded receipt.
 */
export interface ClientApproval {
  businessIntent: ApprovalReceipt;
  mutationAuthority?: MutationAuthority;
}

export interface JourneyProvenance {
  target: string;
  revision: string;
  /** Tenant/persona identities bound into this plan. */
  tenants: string[];
  mutationScope: string;
  source: string;
  blockers: string[];
  /** Executable falsifier for the plan's readiness claim. */
  falsifier: string;
}

export interface FunctionalJourneyV1 {
  schemaVersion: typeof FUNCTIONAL_JOURNEY_SCHEMA_VERSION;
  journeyId: string;
  title: string;
  expectedBusinessOutcome: string;
  personas: JourneyPersona[];
  setup: JourneySetup;
  seedData: SeedDataSpec;
  auth: FunctionalAuthAdapter;
  steps: JourneyStep[];
  /** At least one required negative/error-state assertion per journey; page-load alone never passes. */
  requiredNegativeState: JourneyAssertion;
  cleanup: CleanupSpec;
  allowedEnvironment: AllowedEnvironment;
  approval: ClientApproval;
  provenance: JourneyProvenance;
}

export interface ValidationIssue {
  /** The acceptance concern this issue maps to, so a reader can trace a rejection to its rule. */
  rule:
    | "schema-version"
    | "identity"
    | "business-outcome"
    | "personas"
    | "auth"
    | "steps"
    | "assertions"
    | "negative-state"
    | "cleanup"
    | "environment"
    | "approval"
    | "mutation-authority"
    | "provenance";
  path: string;
  message: string;
}

export type ValidationResult =
  | { ok: true; journey: FunctionalJourneyV1 }
  | { ok: false; issues: ValidationIssue[] };

// A "page loaded / rendered / 200 OK" style assertion is not proof a journey completed. These are the
// shapes we refuse as the sole evidence of success (#1844: "page-loaded alone is insufficient").
const PAGE_LOADED_ONLY = /^(?:page\s+loaded|loaded|rendered|visible|200|ok|status\s*200|navigated)\.?$/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isAmbiguousAssertion(a: JourneyAssertion): boolean {
  if (!nonEmptyString(a.description) || !nonEmptyString(a.check)) return true;
  // A ui-state "page loaded" check carries no business meaning; a business-outcome/negative/data
  // assertion with a "loaded" check is equally empty.
  return PAGE_LOADED_ONLY.test(a.check.trim()) || PAGE_LOADED_ONLY.test(a.description.trim());
}

function validateAssertion(a: unknown, path: string, issues: ValidationIssue[]): a is JourneyAssertion {
  if (!isRecord(a)) {
    issues.push({ rule: "assertions", path, message: "assertion must be an object" });
    return false;
  }
  const kinds: AssertionKind[] = ["business-outcome", "negative-state", "data-state", "ui-state"];
  if (!kinds.includes(a["kind"] as AssertionKind)) {
    issues.push({ rule: "assertions", path: `${path}.kind`, message: `kind must be one of ${kinds.join(", ")}` });
    return false;
  }
  const assertion = a as unknown as JourneyAssertion;
  if (isAmbiguousAssertion(assertion)) {
    issues.push({ rule: "assertions", path, message: "assertion is ambiguous or page-loaded-only; give a concrete, checkable predicate" });
    return false;
  }
  return true;
}

function validateAuth(auth: unknown, personaIds: Set<string>, issues: ValidationIssue[]): void {
  if (!isRecord(auth)) {
    issues.push({ rule: "auth", path: "auth", message: "auth is required" });
    return;
  }
  const refHasNoLiteralSecret = (ref: unknown, path: string): void => {
    if (!isRecord(ref) || !["env", "vault", "client-provided-state"].includes(ref["source"] as string) || !nonEmptyString(ref["name"])) {
      issues.push({ rule: "auth", path, message: "credential reference must name a source and a key, never a literal secret" });
    }
  };
  if (auth["method"] === "password-session") {
    if (!nonEmptyString(auth["persona"]) || !personaIds.has(auth["persona"] as string)) {
      issues.push({ rule: "auth", path: "auth.persona", message: "password-session auth must name a declared persona" });
    }
    if (!nonEmptyString(auth["loginUrl"])) issues.push({ rule: "auth", path: "auth.loginUrl", message: "loginUrl required" });
    if (!nonEmptyString(auth["sessionCheck"])) issues.push({ rule: "auth", path: "auth.sessionCheck", message: "sessionCheck required (page-load is not a session check)" });
    refHasNoLiteralSecret(auth["usernameRef"], "auth.usernameRef");
    refHasNoLiteralSecret(auth["passwordRef"], "auth.passwordRef");
  } else if (auth["method"] === "extension") {
    const mechanisms: ExtensionAuthMechanism[] = ["oauth", "magic-link", "mfa", "client-provided-state"];
    if (!mechanisms.includes(auth["mechanism"] as ExtensionAuthMechanism)) {
      issues.push({ rule: "auth", path: "auth.mechanism", message: `extension mechanism must be one of ${mechanisms.join(", ")}` });
    }
    if (!nonEmptyString(auth["adapterId"])) issues.push({ rule: "auth", path: "auth.adapterId", message: "extension auth needs a stable adapterId" });
    if (!nonEmptyString(auth["persona"]) || !personaIds.has(auth["persona"] as string)) {
      issues.push({ rule: "auth", path: "auth.persona", message: "extension auth must name a declared persona" });
    }
    const refs = auth["credentialRefs"];
    if (refs !== undefined) {
      if (!Array.isArray(refs)) issues.push({ rule: "auth", path: "auth.credentialRefs", message: "credentialRefs must be an array of references" });
      else refs.forEach((ref, i) => refHasNoLiteralSecret(ref, `auth.credentialRefs[${i}]`));
    }
  } else {
    issues.push({ rule: "auth", path: "auth.method", message: "auth.method must be 'password-session' or 'extension'" });
  }
}

/**
 * Validate an untrusted value against `FunctionalJourneyV1`. Rejects (not throws) with a complete,
 * rule-tagged issue list so both the CLI and the runner can report every problem at once.
 */
export function validateFunctionalJourney(input: unknown): ValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isRecord(input)) return { ok: false, issues: [{ rule: "schema-version", path: "", message: "journey must be an object" }] };

  if (input["schemaVersion"] !== FUNCTIONAL_JOURNEY_SCHEMA_VERSION) {
    issues.push({ rule: "schema-version", path: "schemaVersion", message: `unknown schema version ${JSON.stringify(input["schemaVersion"])}; expected ${FUNCTIONAL_JOURNEY_SCHEMA_VERSION}` });
    return { ok: false, issues }; // never interpret an unknown version's fields
  }

  if (!nonEmptyString(input["journeyId"])) issues.push({ rule: "identity", path: "journeyId", message: "stable journeyId required" });
  if (!nonEmptyString(input["title"])) issues.push({ rule: "identity", path: "title", message: "title required" });
  if (!nonEmptyString(input["expectedBusinessOutcome"])) issues.push({ rule: "business-outcome", path: "expectedBusinessOutcome", message: "expectedBusinessOutcome required — the journey must declare what it proves" });

  const personas = input["personas"];
  const personaIds = new Set<string>();
  if (!Array.isArray(personas) || personas.length === 0) {
    issues.push({ rule: "personas", path: "personas", message: "at least one persona/role required" });
  } else {
    personas.forEach((p, i) => {
      if (!isRecord(p) || !nonEmptyString(p["id"]) || !nonEmptyString(p["role"]) || !nonEmptyString(p["tenant"])) {
        issues.push({ rule: "personas", path: `personas[${i}]`, message: "persona needs id, role, and tenant" });
      } else personaIds.add(p["id"] as string);
    });
  }

  validateAuth(input["auth"], personaIds, issues);

  for (const [field, rule] of [["setup", "steps"], ["seedData", "steps"], ["cleanup", "cleanup"]] as const) {
    const section = input[field];
    const listKey = field === "seedData" ? "records" : "steps";
    if (!isRecord(section) || !nonEmptyString(section["description"]) || !Array.isArray(section[listKey])) {
      issues.push({ rule: rule as ValidationIssue["rule"], path: field, message: `${field} needs a description and a ${listKey} array` });
    } else if (field === "cleanup" && (section[listKey] as unknown[]).length === 0) {
      issues.push({ rule: "cleanup", path: "cleanup.steps", message: "cleanup must have at least one teardown step; a journey that mutates without cleanup is rejected" });
    }
  }

  const steps = input["steps"];
  if (!Array.isArray(steps) || steps.length === 0) {
    issues.push({ rule: "steps", path: "steps", message: "at least one ordered step required" });
  } else {
    steps.forEach((s, i) => {
      if (!isRecord(s) || !nonEmptyString(s["id"]) || !nonEmptyString(s["action"])) {
        issues.push({ rule: "steps", path: `steps[${i}]`, message: "step needs id and action" });
        return;
      }
      const assertions = s["assertions"];
      if (!Array.isArray(assertions) || assertions.length === 0) {
        issues.push({ rule: "assertions", path: `steps[${i}].assertions`, message: "each step needs at least one assertion" });
      } else {
        assertions.forEach((a, j) => validateAssertion(a, `steps[${i}].assertions[${j}]`, issues));
      }
    });
  }

  // The required negative/error-state assertion, separate from per-step assertions.
  const neg = input["requiredNegativeState"];
  if (!validateAssertion(neg, "requiredNegativeState", issues)) {
    // validateAssertion already pushed the specific problem.
  } else if ((neg as JourneyAssertion).kind !== "negative-state") {
    issues.push({ rule: "negative-state", path: "requiredNegativeState.kind", message: "requiredNegativeState must be a negative-state assertion" });
  }

  const env = input["allowedEnvironment"];
  if (!isRecord(env) || !Array.isArray(env["names"]) || (env["names"] as unknown[]).length === 0 || typeof env["productionClass"] !== "boolean") {
    issues.push({ rule: "environment", path: "allowedEnvironment", message: "allowedEnvironment needs non-empty names and a productionClass flag" });
  }

  const approval = input["approval"];
  if (!isRecord(approval) || !isRecord(approval["businessIntent"])) {
    issues.push({ rule: "approval", path: "approval.businessIntent", message: "explicit client approval of business intent required; a route or test title is never approval" });
  } else {
    const intent = approval["businessIntent"] as Record<string, unknown>;
    if (!nonEmptyString(intent["approvedBy"]) || !nonEmptyString(intent["reference"]) || !nonEmptyString(intent["approvedAt"])) {
      issues.push({ rule: "approval", path: "approval.businessIntent", message: "businessIntent needs approvedBy, reference, and approvedAt" });
    }
  }

  // Production-class environment may run only with explicit, separate mutation authority.
  const productionClass = isRecord(env) && env["productionClass"] === true;
  const hasMutationAuthority = isRecord(approval) && isRecord(approval["mutationAuthority"])
    && nonEmptyString((approval["mutationAuthority"] as Record<string, unknown>)["reference"])
    && nonEmptyString((approval["mutationAuthority"] as Record<string, unknown>)["scope"]);
  if (productionClass && !hasMutationAuthority) {
    issues.push({ rule: "mutation-authority", path: "approval.mutationAuthority", message: "a production-class environment requires explicit mutation authority (reference + scope); none supplied" });
  }

  const prov = input["provenance"];
  if (!isRecord(prov) || !nonEmptyString(prov["target"]) || !nonEmptyString(prov["revision"]) || !Array.isArray(prov["tenants"]) || !nonEmptyString(prov["mutationScope"]) || !nonEmptyString(prov["source"]) || !Array.isArray(prov["blockers"]) || !nonEmptyString(prov["falsifier"])) {
    issues.push({ rule: "provenance", path: "provenance", message: "provenance needs target, revision, tenants[], mutationScope, source, blockers[], and a falsifier" });
  }

  if (issues.length > 0) return { ok: false, issues };
  return { ok: true, journey: input as unknown as FunctionalJourneyV1 };
}

export interface AdmissionContext {
  /** The environment the operator intends to run against — must be in the plan's allowed set. */
  environment: string;
  /** Whether the run will perform staging mutations (writes). */
  willMutate: boolean;
}

export type AdmissionResult =
  | { admitted: true; journey: FunctionalJourneyV1 }
  | { admitted: false; reasons: string[] };

/**
 * Decide whether a validated journey may execute in `context`. Admission consumes the DISTINCT
 * client-approval and mutation-authority receipts — never an inferred signal. A mutating run without
 * recorded mutation authority is refused before the first request.
 */
export function admitJourneyForExecution(journey: FunctionalJourneyV1, context: AdmissionContext): AdmissionResult {
  const reasons: string[] = [];
  if (!journey.allowedEnvironment.names.includes(context.environment)) {
    reasons.push(`environment "${context.environment}" is not in the plan's allowed set [${journey.allowedEnvironment.names.join(", ")}]`);
  }
  if (!journey.approval.businessIntent.reference) {
    reasons.push("no client business-intent approval receipt");
  }
  if (context.willMutate && !journey.approval.mutationAuthority) {
    reasons.push("run intends to mutate but the plan carries no mutation authority");
  }
  if (journey.allowedEnvironment.productionClass && !journey.approval.mutationAuthority) {
    reasons.push("production-class environment admitted without mutation authority");
  }
  return reasons.length === 0 ? { admitted: true, journey } : { admitted: false, reasons };
}

export interface NormalizedJourneyPlan {
  schemaVersion: typeof FUNCTIONAL_JOURNEY_SCHEMA_VERSION;
  journeyId: string;
  /** Ordered step ids — the deterministic execution order handed to the runner (#1170). */
  stepOrder: string[];
  authMethod: FunctionalAuthAdapter["method"];
  personas: string[];
  allowedEnvironments: string[];
  requiresMutationAuthority: boolean;
  /** Carried so the runner records the same provenance the plan was approved under. */
  provenance: JourneyProvenance;
}

/**
 * Produce the deterministic, order-stable handoff the runner child consumes. Sorting the scalar
 * sets (personas, environments) keeps the plan byte-stable regardless of authoring order; step order
 * is preserved exactly because the journey is ordered.
 */
export function normalizeJourneyPlan(journey: FunctionalJourneyV1): NormalizedJourneyPlan {
  return {
    schemaVersion: journey.schemaVersion,
    journeyId: journey.journeyId,
    stepOrder: journey.steps.map((s) => s.id),
    authMethod: journey.auth.method,
    personas: [...journey.personas.map((p) => p.id)].sort(),
    allowedEnvironments: [...journey.allowedEnvironment.names].sort(),
    requiresMutationAuthority: journey.allowedEnvironment.productionClass,
    provenance: journey.provenance,
  };
}

/**
 * The M2 boundary, enforced structurally (#1844: "without reclassifying functional failures as M2
 * findings"). A Functional Proof artifact must never carry a security `taxonomy`/`severity`. This is
 * called on any object about to be emitted as a Functional Proof result and throws if it would.
 */
export function assertNoSecurityTaxonomy(candidate: Record<string, unknown>, at: string): void {
  for (const banned of ["taxonomy", "severity"]) {
    if (banned in candidate) {
      throw new Error(`${at}: a Functional Proof artifact must not carry an M2 "${banned}" field — a functional expectation is not a security finding`);
    }
  }
}

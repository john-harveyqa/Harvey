import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  admitJourneyForExecution,
  assertNoSecurityTaxonomy,
  FUNCTIONAL_JOURNEY_SCHEMA_VERSION,
  normalizeJourneyPlan,
  validateFunctionalJourney,
  type AdmissionContext,
  type AdmissionResult,
  type ApprovalReceipt,
  type AssertionKind,
  type CredentialRef,
  type ExtensionAuth,
  type ExtensionAuthMechanism,
  type FunctionalJourneyV1,
  type MutationAuthority,
  type NormalizedJourneyPlan,
  type PasswordSessionAuth,
  type ValidationIssue,
  type ValidationResult,
} from "./journey-schema.js";

const fixture = (name: string): unknown =>
  JSON.parse(readFileSync(fileURLToPath(new URL(`./__fixtures__/${name}`, import.meta.url)), "utf8"));

// A valid base used for both-direction mutation tests: the accepted fixture, re-validated here so the
// base itself is proven to pass before each mutation is proven to fail.
function validBase(): FunctionalJourneyV1 {
  const result = validateFunctionalJourney(fixture("accepted-password-session.json"));
  if (!result.ok) throw new Error(`base fixture must validate, got issues: ${JSON.stringify(result.issues)}`);
  return structuredClone(result.journey);
}

// The exported building-block types ARE the versioned contract (#1169). Referencing them from an
// entry keeps the unused-export gate honest about the public surface, and the typed literals below
// break the build if any shape changes incompatibly — a both-direction guard on the contract.
describe("FunctionalJourneyV1 — the public type surface is constructible (criteria 1, 3)", () => {
  it("exposes credential-ref, auth-adapter, approval, and result types that hold their shape", () => {
    const cred: CredentialRef = { source: "env", name: "FP_PASSWORD" };
    const mechanism: ExtensionAuthMechanism = "magic-link";
    const password: PasswordSessionAuth = { method: "password-session", persona: "customer", loginUrl: "/login", usernameRef: cred, passwordRef: cred, sessionCheck: "GET /api/me" };
    const extension: ExtensionAuth = { method: "extension", mechanism, adapterId: "magic-link-test", persona: "customer", credentialRefs: [cred] };
    const intent: ApprovalReceipt = { approvedBy: "client:x", reference: "A-1", approvedAt: "2026-10-19" };
    const mutate: MutationAuthority = { approvedBy: "client:x", reference: "M-1", scope: "orders" };
    const kind: AssertionKind = "business-outcome";
    const issue: ValidationIssue = { rule: "approval", path: "approval", message: "x" };

    expect(cred.source).toBe("env");
    expect(password.method).toBe("password-session");
    expect(extension.mechanism).toBe("magic-link");
    expect(intent.reference).toBe("A-1");
    expect(mutate.scope).toBe("orders");
    expect(kind).toBe("business-outcome");
    expect(issue.rule).toBe("approval");
  });

  it("types the validate/admit/normalize results the runner child (#1170) will consume", () => {
    const result: ValidationResult = validateFunctionalJourney(fixture("accepted-password-session.json"));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    const plan: NormalizedJourneyPlan = normalizeJourneyPlan(result.journey);
    expect(plan.schemaVersion).toBe(FUNCTIONAL_JOURNEY_SCHEMA_VERSION);
    const ctx: AdmissionContext = { environment: "ephemeral", willMutate: false };
    const admission: AdmissionResult = admitJourneyForExecution(result.journey, ctx);
    expect(admission.admitted).toBe(true);
  });
});

describe("validateFunctionalJourney — accepted shapes (criteria 1, 3)", () => {
  it("accepts a complete password/session journey", () => {
    const result = validateFunctionalJourney(fixture("accepted-password-session.json"));
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.journey.auth.method).toBe("password-session");
  });

  it("accepts a complete OAuth extension-hook journey", () => {
    const result = validateFunctionalJourney(fixture("accepted-extension-oauth.json"));
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.journey.auth.method).toBe("extension");
  });
});

// Each case proves BOTH directions: the unmutated base is accepted (above), and this one mutation
// flips it to rejected naming the right rule. Delete the matching validation branch and the mutated
// case would be accepted and fail here.
describe("validateFunctionalJourney — rejected shapes, both directions (criteria 1, 2, 5)", () => {
  const cases: { name: string; rule: string; mutate: (j: FunctionalJourneyV1) => void }[] = [
    { name: "unknown schema version", rule: "schema-version", mutate: (j) => { (j as unknown as Record<string, unknown>).schemaVersion = "FunctionalJourneyV2"; } },
    { name: "missing business outcome", rule: "business-outcome", mutate: (j) => { j.expectedBusinessOutcome = ""; } },
    { name: "no personas", rule: "personas", mutate: (j) => { j.personas = []; } },
    { name: "page-loaded-only assertion", rule: "assertions", mutate: (j) => { j.steps[0]!.assertions[0] = { kind: "ui-state", description: "page loaded", check: "page loaded" }; } },
    { name: "ambiguous (empty) assertion check", rule: "assertions", mutate: (j) => { j.steps[0]!.assertions[0]!.check = "   "; } },
    { name: "missing required negative state", rule: "negative-state", mutate: (j) => { j.requiredNegativeState = { kind: "business-outcome", description: "order is recorded as paid", check: "GET /api/orders/latest returns status paid" }; } },
    { name: "missing cleanup steps", rule: "cleanup", mutate: (j) => { j.cleanup.steps = []; } },
    { name: "production-class origin without authority", rule: "mutation-authority", mutate: (j) => { j.allowedEnvironment.productionClass = true; delete j.approval.mutationAuthority; } },
    { name: "missing client approval", rule: "approval", mutate: (j) => { (j.approval as unknown as Record<string, unknown>).businessIntent = undefined; } },
    { name: "literal secret instead of a credential ref", rule: "auth", mutate: (j) => { (j.auth as unknown as Record<string, unknown>).passwordRef = { source: "env" }; } },
    { name: "auth names an undeclared persona", rule: "auth", mutate: (j) => { (j.auth as { persona: string }).persona = "ghost"; } },
    { name: "missing provenance falsifier", rule: "provenance", mutate: (j) => { j.provenance.falsifier = ""; } },
  ];

  for (const c of cases) {
    it(`rejects: ${c.name}`, () => {
      const base = validBase();
      const accepted = validateFunctionalJourney(base);
      expect(accepted.ok, "base must be accepted before mutation").toBe(true);

      c.mutate(base);
      const result = validateFunctionalJourney(base);
      expect(result.ok, `${c.name} should be rejected`).toBe(false);
      if (!result.ok) expect(result.issues.map((i) => i.rule)).toContain(c.rule);
    });
  }
});

describe("admitJourneyForExecution — authority gating (criterion 2)", () => {
  it("admits a validated journey for an allowed, non-mutating run", () => {
    const base = validBase();
    expect(admitJourneyForExecution(base, { environment: "ephemeral", willMutate: false }).admitted).toBe(true);
  });

  it("refuses an environment outside the plan's allowed set", () => {
    const base = validBase();
    const r = admitJourneyForExecution(base, { environment: "production", willMutate: false });
    expect(r.admitted).toBe(false);
    if (!r.admitted) expect(r.reasons.join(" ")).toMatch(/not in the plan's allowed set/);
  });

  it("refuses a mutating run when the plan carries no mutation authority", () => {
    const base = validBase();
    delete base.approval.mutationAuthority;
    const r = admitJourneyForExecution(base, { environment: "ephemeral", willMutate: true });
    expect(r.admitted).toBe(false);
    if (!r.admitted) expect(r.reasons.join(" ")).toMatch(/intends to mutate/);
  });
});

describe("normalizeJourneyPlan — deterministic handoff (criterion 4, runner handoff)", () => {
  it("preserves step order and sorts scalar sets so output is byte-stable", () => {
    const base = validBase();
    base.personas = [
      { id: "zeta", role: "r", tenant: "t" },
      { id: "alpha", role: "r", tenant: "t" },
    ];
    base.allowedEnvironment.names = ["staging-authorized", "ephemeral"];
    const plan = normalizeJourneyPlan(base);
    expect(plan.personas).toEqual(["alpha", "zeta"]);
    expect(plan.allowedEnvironments).toEqual(["ephemeral", "staging-authorized"]);
    expect(plan.stepOrder).toEqual(["add-to-cart", "pay"]);
    expect(plan.schemaVersion).toBe(FUNCTIONAL_JOURNEY_SCHEMA_VERSION);
    // Re-normalizing an authoring-order permutation yields identical bytes.
    const permuted = structuredClone(base);
    permuted.personas = [permuted.personas[1]!, permuted.personas[0]!];
    expect(JSON.stringify(normalizeJourneyPlan(permuted))).toBe(JSON.stringify(plan));
  });
});

describe("M2 boundary — functional outcomes are not security findings (criterion 7)", () => {
  it("rejects any artifact carrying an M2 taxonomy/severity", () => {
    expect(() => assertNoSecurityTaxonomy({ taxonomy: "RLS-USING-TRUE" }, "x")).toThrow(/not carry an M2 "taxonomy"/);
    expect(() => assertNoSecurityTaxonomy({ severity: "High" }, "x")).toThrow(/not carry an M2 "severity"/);
  });

  it("passes a clean functional artifact", () => {
    expect(() => assertNoSecurityTaxonomy(normalizeJourneyPlan(validBase()) as unknown as Record<string, unknown>, "plan")).not.toThrow();
  });
});

describe("M8 boundary — only an explicit receipt is approval (criterion 6)", () => {
  it("a journey with no business-intent receipt cannot be admitted, so an inferred signal never stands in", () => {
    const base = validBase();
    // Simulate "approval" that is actually just an inferred signal: no explicit receipt fields.
    (base.approval as unknown as Record<string, unknown>).businessIntent = { approvedBy: "", reference: "", approvedAt: "" };
    const validated = validateFunctionalJourney(base);
    expect(validated.ok).toBe(false);
  });
});

describe("functional-proof-plan CLI (production seam)", () => {
  const cli = fileURLToPath(new URL("../cli/functional-proof-plan.ts", import.meta.url));
  const fixturePath = (name: string) => fileURLToPath(new URL(`./__fixtures__/${name}`, import.meta.url));
  const run = (args: string[]): { status: number; stdout: string; stderr: string } => {
    try {
      const stdout = execFileSync("node", ["--import", "tsx", cli, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      return { status: 0, stdout, stderr: "" };
    } catch (err) {
      const e = err as { status?: number; stdout?: string; stderr?: string };
      return { status: e.status ?? 1, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
    }
  };

  it("exits 0 and emits a normalized plan for an accepted journey", () => {
    const r = run(["--plan", fixturePath("accepted-password-session.json"), "--json"]);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as { ok: boolean; plan: { journeyId: string } };
    expect(parsed.ok).toBe(true);
    expect(parsed.plan.journeyId).toBe("checkout-paid-order");
  });

  it("exits 1 on a production-class plan with no mutation authority", () => {
    const r = run(["--plan", fixturePath("rejected-prod-class-no-authority.json")]);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/mutation authority|REJECTED/);
  });

  it("exits 1 when admitted against an environment outside the allowed set", () => {
    const r = run(["--plan", fixturePath("accepted-password-session.json"), "--env", "production"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/NOT ADMITTED/);
  });
});

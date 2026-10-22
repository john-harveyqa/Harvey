// #1454 — the gate over PARITY_EXEMPTIONS. An exemption silently closes a coverage question ("this
// module has no fixtures, and that is fine because <gate>"), and until this file it was the only
// claim-bearing structure in the repo that nothing checked: `{ module, reason }`, free text, no
// KIND, no PROVENANCE, no OWNER, no FALSIFIER, while every `REASON:` block is held to exactly those
// by `pnpm validate-reasons`.
//
// The controls below matter more than the pass. Each one plants a defective exemption and asserts
// the specific error — because a gate nobody has watched fail is indistinguishable from a gate that
// is incapable of failing, and the M6 row this issue came from would have passed a shape-only
// check: it was a well-formed English sentence and it was false the day it was written.
//
// This rides inside `pnpm verify`. The same function runs at the live gate
// (src/cli/validate-calibration.ts) with a real `existsSync`, which is what makes the
// substitute-gate path check real rather than structural.

import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { describeCadence, loadGateInputs, type ForgeVenues } from "../scored-gates.js";
import { CORPUS, parityExemptionReasons, parityVerdict, validateParityExemptions, type CadenceVenues, type ParityExemption, type SubstituteGate } from "./calibration.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const inRepo = (path: string): boolean => existsSync(resolve(REPO_ROOT, path));

const WELL_FORMED: ParityExemption = {
  module: "M2",
  substituteGates: [{ what: "src/cli/pentest.ts --mode=coverage → assertComplete (src/pentest/targets.ts)", invokes: "src/cli/pentest.ts", cadence: { kind: "none", issue: 1483 } }],
  reason: {
    claim: "a probe-only module produces no offline finding a planted fixture could be scored against",
    kind: "empirical",
    provenance: "MEASURED 2026-07-28 — ran the offline scan and counted zero findings of this module's taxonomy",
    falsifier: "test -f dry-run/findings.json || exit 127; grep -q 'nope' dry-run/findings.json",
  },
};

const modify = (over: Partial<ParityExemption>, reason: Partial<ParityExemption["reason"]> = {}): ParityExemption => ({
  ...WELL_FORMED,
  ...over,
  reason: { ...WELL_FORMED.reason, ...reason },
});

/** Errors for a single planted exemption, so each control reads as one assertion. */
function errorsFor(e: ParityExemption): string[] {
  return validateParityExemptions([e], inRepo)[0]?.errors ?? [];
}

describe("#1454 a parity exemption is held to the recorded-reasons registry", () => {
  it("every COMMITTED exemption is well-formed against the real checkout", () => {
    // The live assertion: not a fixture. If someone adds an exemption asserting anything, this fails.
    expect(validateParityExemptions(undefined, inRepo)).toEqual([]);
    // Canary — an empty list would satisfy the line above vacuously.
    expect(parityExemptionReasons().length).toBeGreaterThan(0);
  });

  it("every committed exemption declares a kind, a dated provenance, and either a falsifier or a named ruler", () => {
    for (const r of parityExemptionReasons()) {
      expect(r.fields.KIND, r.file).toMatch(/^(empirical|decisional)$/);
      expect(r.fields.PROVENANCE, r.file).toMatch(/^(MEASURED|TRIED|ASSUMED) \d{4}-\d{2}-\d{2}/);
      if (r.fields.KIND === "empirical") expect(r.fields.FALSIFIER, r.file).toBeTruthy();
      else expect([r.fields.OWNER, r.fields.DECISION].every(Boolean), r.file).toBe(true);
    }
  });

  it("the well-formed control is accepted — so every rejection below is about its planted defect", () => {
    expect(errorsFor(WELL_FORMED)).toEqual([]);
  });

  it("CONTROL — an exemption with no KIND is refused", () => {
    const errors = errorsFor(modify({}, { kind: undefined as unknown as "empirical" }));
    expect(errors.join(" ")).toMatch(/KIND: must be "empirical"/);
  });

  it("CONTROL — an exemption with no dated provenance is refused", () => {
    expect(errorsFor(modify({}, { provenance: "we looked into it" })).join(" ")).toMatch(/PROVENANCE: must start/);
  });

  it("CONTROL — an empirical exemption with no falsifier is refused (it is unfalsifiable, therefore permanent)", () => {
    expect(errorsFor(modify({}, { falsifier: undefined })).join(" ")).toMatch(/FALSIFIER: missing/);
  });

  it("CONTROL — a decisional exemption with no OWNER and no DECISION venue is refused", () => {
    const errors = errorsFor(modify({}, { kind: "decisional", falsifier: undefined }));
    expect(errors.join(" ")).toMatch(/OWNER: missing/);
    expect(errors.join(" ")).toMatch(/DECISION: missing/);
  });

  it("CONTROL — THE M6 SHAPE: impossibility vocabulary on an ASSUMED provenance is a structural error", () => {
    // Verbatim from the row that caused this issue. It is grammatical, confident, and was measured
    // false the same day it was written; a shape-only check would have passed it.
    const errors = errorsFor(modify({}, {
      claim: "M6's indicators are whole-repo shape counts, which a planted single-file fixture cannot express",
      provenance: "ASSUMED 2026-07-28",
    }));
    expect(errors.join(" ")).toMatch(/impossibility's vocabulary/);
  });

  it("CONTROL — a substitute gate naming a path that is not in the checkout is refused", () => {
    const errors = errorsFor(modify({ substituteGates: [{ what: "src/cli/pentest-coverage-runner.ts --mode=coverage", invokes: "src/cli/pentest-coverage-runner.ts", cadence: { kind: "none", issue: 1483 } }] }));
    expect(errors.join(" ")).toMatch(/substituteGates: names path\(s\) that do not exist here/);
  });

  it("CONTROL — a substitute gate naming no path at all is refused (a sentence is not a gate)", () => {
    expect(errorsFor(modify({ substituteGates: [{ what: "covered by the pentest suite", invokes: "pentest", cadence: { kind: "none", issue: 1483 } }] })).join(" ")).toMatch(/names no path in this checkout/);
  });

  it("CONTROL — an exemption for a module outside M1–M10 exempts nothing and is refused", () => {
    expect(errorsFor(modify({ module: "M11" })).join(" ")).toMatch(/is not one of the ten audited modules/);
  });
});

// #1483 — the half the check above does NOT reach: a path that EXISTS and a gate that RUNS are
// different claims, and re-validating M2 for #1454 found them apart. `pentest.ts --mode=coverage`
// works in both directions and is invoked by no workflow and no script, so an exemption could cite
// a gate nothing ever runs while the census printed EXEMPT.
describe("#1483 a substitute gate declares a cadence, and the cadence is checked", () => {
  const FORGE: ForgeVenues = {
    migration: {
      ".github/workflows/ci.yml": { status: "translated", replacementJobs: ["x:job"] },
      ".github/workflows/x.yml": { status: "translated", replacementJobs: ["x:job"] },
    },
    jobs: { "x:job": { automatic: true } },
  };
  const VENUES: CadenceVenues = {
    scripts: { verify: "pnpm typecheck && pnpm test", test: "vitest run" },
    workflows: { ".github/workflows/ci.yml": "run: pnpm exec tsx src/cli/corpus-drift.ts" },
    forge: FORGE,
  };
  const withGate = (gate: SubstituteGate): ParityExemption => modify({ substituteGates: [gate] });
  const cadenceErrorsFor = (gate: SubstituteGate): string =>
    (validateParityExemptions([withGate(gate)], inRepo, VENUES)[0]?.errors ?? []).join(" ");

  it("every COMMITTED exemption's cadence holds against the real package.json and workflows", () => {
    expect(validateParityExemptions(undefined, inRepo, loadGateInputs())).toEqual([]);
  });

  // This test used to assert the OPPOSITE — that the gate ran on no cadence — and said so: "if the
  // gate gets wired into a venue, this test goes red and the row has to be re-declared with its new
  // cadence". It went red on 2026-07-31 when #1483 wired it, which is the mechanism working. What it
  // asserts now is the same claim from the other side, and it is still checked in both directions:
  // the workflow really does invoke the CLI, and the row really does name that venue.
  it("MEASURED 2026-07-31 — M2's pentest --mode=coverage gate now runs in heavy-cli, and the row names that venue (#1483)", () => {
    const real = loadGateInputs();
    expect(Object.values(real.workflows).some((w) => w.includes("mode=coverage"))).toBe(true);
    const m2 = parityVerdict(CORPUS).exempt.find((e) => e.module === "M2")?.exemption as ParityExemption;
    const pentest = m2.substituteGates.find((g) => g.invokes === "src/cli/pentest.ts") as SubstituteGate;
    expect(pentest.cadence).toEqual({
      kind: "workflow",
      file: ".github/workflows/ci.yml",
      job: "heavy-cli planned M2-coverage slot",
      when: "mapped/shared-runtime PRs that launch heavy-cli + merge queue/main/daily schedule",
      gitlabJob: "heavy:calibration-and-recall",
    });
    expect(describeCadence(pentest.cadence)).not.toContain("NO CADENCE");
  });

  // #1420 — the workflow text still invoking the CLI is not enough once its forge stopped running it.
  it("CONTROL — a live `run:` step in a workflow the active forge no longer runs is refused", () => {
    const cadence = { kind: "workflow", file: ".github/workflows/x.yml", job: "x", when: "PR", gitlabJob: "x:job" } as const;
    const lines = ["jobs:", "  x:", "    steps:", "      - run: pnpm exec tsx src/cli/pentest.ts --mode=coverage"];
    const dead: ForgeVenues = { ...FORGE, migration: { ...FORGE.migration, ".github/workflows/x.yml": { status: "blocked", replacementJobs: [] } } };
    const errors = (validateParityExemptions([withGate({ what: "src/cli/pentest.ts --mode=coverage", invokes: "src/cli/pentest.ts", cadence })], inRepo, { scripts: {}, workflows: { ".github/workflows/x.yml": lines.join("\n") }, forge: dead })[0]?.errors ?? []).join(" ");
    expect(errors).toMatch(/cannot execute on the active forge: ci\/gitlab\/migration-map\.json records it blocked with 0 replacement job/);
  });

  it("CONTROL — a gate declaring a workflow cadence that workflow no longer invokes is refused", () => {
    const errors = cadenceErrorsFor({
      what: "the #483 baselines in src/scan/external-corpus.ts",
      invokes: "src/cli/dry-run.ts",
      cadence: { kind: "workflow", file: ".github/workflows/ci.yml", job: "ci", when: "every PR", gitlabJob: "x:job" },
    });
    expect(errors).toMatch(/there invokes `src\/cli\/dry-run\.ts` — the cadence was removed, or never landed/);
  });

  // #1702 — the check used to score `gate.invokes` against the workflow's RAW text, so any mention
  // anywhere satisfied it. Found by the acceptance verifier on PR #1701: the control above passed by
  // an accident of wording (`dry-run.ts` happens not to appear in the fixture at all), so it proved
  // nothing about a workflow that DOES name the CLI in a dead position. These three do.
  it("CONTROL — a mention only a reader executes (comment, step name, paths: filter) is refused", () => {
    const cadence = { kind: "workflow", file: ".github/workflows/x.yml", job: "x", when: "PR", gitlabJob: "x:job" } as const;
    const cases = {
      comment: ["jobs:", "  x:", "    steps:", "      # M2 coverage gate — src/cli/pentest.ts --mode=coverage; disabled while the stack is flaky", "      - run: echo hi"],
      "step name": ["jobs:", "  x:", "    steps:", "      - name: M2 target-coverage gate (src/cli/pentest.ts)", "        run: echo hi"],
      "paths filter": ["on:", "  pull_request:", "    paths:", '      - "src/cli/pentest.ts"', "jobs:", "  x:", "    steps:", "      - run: echo hi"],
    };
    for (const [label, lines] of Object.entries(cases)) {
      const errors = (validateParityExemptions([withGate({ what: "src/cli/pentest.ts --mode=coverage", invokes: "src/cli/pentest.ts", cadence })], inRepo, { scripts: {}, workflows: { ".github/workflows/x.yml": lines.join("\n") }, forge: FORGE })[0]?.errors ?? []).join(" ");
      expect(errors, label).toMatch(/there invokes `src\/cli\/pentest\.ts`/);
    }
  });

  it("CONTROL — the same file with a live `run:` step passes, so the check above is not always-on", () => {
    const cadence = { kind: "workflow", file: ".github/workflows/x.yml", job: "x", when: "PR", gitlabJob: "x:job" } as const;
    const lines = ["jobs:", "  x:", "    steps:", "      # M2 coverage gate", "      - run: pnpm exec tsx src/cli/pentest.ts --mode=coverage"];
    const errors = (validateParityExemptions([withGate({ what: "src/cli/pentest.ts --mode=coverage", invokes: "src/cli/pentest.ts", cadence })], inRepo, { scripts: {}, workflows: { ".github/workflows/x.yml": lines.join("\n") }, forge: FORGE })[0]?.errors ?? []).join(" ");
    expect(errors).toBe("");
  });

  it("CONTROL — a gate declaring a workflow that does not exist is refused", () => {
    const errors = cadenceErrorsFor({
      what: "the #483 baselines in src/scan/external-corpus.ts",
      invokes: "src/cli/corpus-drift.ts",
      cadence: { kind: "workflow", file: ".github/workflows/gone.yml", job: "gone", when: "never", gitlabJob: "x:job" },
    });
    expect(errors).toMatch(/which does not exist — the venue was renamed or deleted/);
  });

  it("CONTROL — a gate claiming the `verify` cadence the verify chain never reaches is refused", () => {
    const errors = cadenceErrorsFor({
      what: "the fixtures under src/detectors/__fixtures__/handrolled",
      invokes: "src/cli/corpus-drift.ts",
      cadence: { kind: "verify" },
    });
    expect(errors).toMatch(/declares the `verify` cadence, but the verify chain/);
  });

  it("CONTROL — 'no cadence' is allowed, but only with the issue tracking it", () => {
    const gate = { what: "src/cli/pentest.ts --mode=coverage", invokes: "src/cli/pentest.ts" };
    expect(cadenceErrorsFor({ ...gate, cadence: { kind: "none", issue: 1483 } })).toBe("");
    expect(cadenceErrorsFor({ ...gate, cadence: { kind: "none", issue: 0 } })).toMatch(/names no tracking issue/);
  });
});

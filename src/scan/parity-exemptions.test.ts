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
import { describeCadence, loadGateInputs } from "../scored-gates.js";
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

  it("CONTROL — an exemption for a module outside the audited list exempts nothing and is refused", () => {
    expect(errorsFor(modify({ module: "M12" })).join(" ")).toMatch(/is not one of the audited modules/);
  });
});

// #1483 — the half the check above does NOT reach: a path that EXISTS and a gate that RUNS are
// different claims, and re-validating M2 for #1454 found them apart. `pentest.ts --mode=coverage`
// works in both directions and was invoked by no workflow and no script, so an exemption could cite
// a gate nothing ever runs while the census printed EXEMPT.
//
// #1480: venues are `.gitlab-ci.yml` jobs and the ci/gitlab helpers they call (the GitHub workflows
// these controls were first written against are gone). Each fixture is a one-job pipeline `x`.
describe("#1483 a substitute gate declares a cadence, and the cadence is checked", () => {
  const job = (lines: string[], jobKeys = ""): string =>
    `x:\n${jobKeys}  script:\n    - |\n${lines.map((line) => `      ${line}`).join("\n")}\n`;
  const VENUES: CadenceVenues = {
    scripts: { verify: "pnpm typecheck && pnpm test", test: "vitest run" },
    workflows: { ".gitlab-ci.yml": job(["pnpm exec tsx src/cli/corpus-drift.ts"]) },
  };
  const withGate = (gate: SubstituteGate): ParityExemption => modify({ substituteGates: [gate] });
  const cadenceErrorsFor = (gate: SubstituteGate): string =>
    (validateParityExemptions([withGate(gate)], inRepo, VENUES)[0]?.errors ?? []).join(" ");

  it("every COMMITTED exemption's cadence holds against the real package.json and .gitlab-ci.yml", () => {
    expect(validateParityExemptions(undefined, inRepo, loadGateInputs())).toEqual([]);
  });

  // This test used to assert the OPPOSITE — that the gate ran on no cadence — and said so: "if the
  // gate gets wired into a venue, this test goes red and the row has to be re-declared with its new
  // cadence". It went red on 2026-07-31 when #1483 wired it, which is the mechanism working. What it
  // asserts now is the same claim from the other side, and it is still checked in both directions:
  // the job really does invoke the CLI, and the row really does name that venue — including that it
  // starts only on demand, which #1480 made true when the GitHub heavy-cli venue went away.
  it("M2's pentest --mode=coverage gate runs in the GitLab heavy:calibration-and-recall job, and the row names that venue (#1483, #1480)", () => {
    const real = loadGateInputs();
    expect(real.workflows["ci/gitlab/run-scored-source-gates.sh"]).toContain("src/cli/pentest.ts --mode=coverage");
    const m2 = parityVerdict(CORPUS).exempt.find((e) => e.module === "M2")?.exemption as ParityExemption;
    const pentest = m2.substituteGates.find((g) => g.invokes === "src/cli/pentest.ts") as SubstituteGate;
    expect(pentest.cadence).toMatchObject({ kind: "workflow", file: ".gitlab-ci.yml", job: "heavy:calibration-and-recall" });
    expect(describeCadence(pentest.cadence)).toContain("on demand only");
  });

  it("CONTROL — a gate declaring a job cadence that job no longer invokes is refused", () => {
    const errors = cadenceErrorsFor({
      what: "the #483 baselines in src/scan/external-corpus.ts",
      invokes: "src/cli/dry-run.ts",
      cadence: { kind: "workflow", file: ".gitlab-ci.yml", job: "x", when: "every MR" },
    });
    expect(errors).toMatch(/no top-level command that job executes runs `src\/cli\/dry-run\.ts` — the cadence was removed, or never landed/);
  });

  // #1702 — the check used to score `gate.invokes` against the venue's RAW text, so any mention
  // anywhere satisfied it. Found by the acceptance verifier on PR #1701: the control above passed by
  // an accident of wording (`dry-run.ts` happens not to appear in the fixture at all), so it proved
  // nothing about a venue that DOES name the CLI in a dead position. These do.
  const cadence = { kind: "workflow", file: ".gitlab-ci.yml", job: "x", when: "MR" } as const;
  const errorsWith = (venue: string): string =>
    (validateParityExemptions([withGate({ what: "src/cli/pentest.ts --mode=coverage", invokes: "src/cli/pentest.ts", cadence })], inRepo, { scripts: {}, workflows: { ".gitlab-ci.yml": venue } })[0]?.errors ?? []).join(" ");
  it("CONTROL — a mention only a reader executes (comment, rules: changes: filter, negative control, conditional) is refused", () => {
    const cases = {
      comment: job(["# M2 coverage gate — src/cli/pentest.ts --mode=coverage; disabled while the stack is flaky", "echo hi"]),
      "changes filter": job(["echo hi"], "  rules:\n    - changes:\n        - src/cli/pentest.ts\n"),
      "negative control only": job(["ci/gitlab/expect-failure.sh 'seeded' pnpm exec tsx src/cli/pentest.ts --tested bogus"]),
      "under a conditional": job(["if false; then", "  pnpm exec tsx src/cli/pentest.ts --mode=coverage", "fi"]),
    };
    for (const [label, venue] of Object.entries(cases)) expect(errorsWith(venue), label).toMatch(/runs `src\/cli\/pentest\.ts`/);
  });

  // GitLab #1569 M7: a path that is only an ARGUMENT at the top level does not run it. Until #1569 any
  // whole-token mention counted, so this passed, and `line.includes(gate.invokes)` at the call site
  // survived because no test reached it.
  it("CONTROL — a top-level command that only names the path as an argument is refused", () => {
    for (const line of ["echo src/cli/pentest.ts --mode=coverage", "pnpm exec vitest run src/cli/pentest.ts"]) {
      expect(errorsWith(job([line])), line).toMatch(/runs `src\/cli\/pentest\.ts`/);
    }
  });

  it("CONTROL — the same job with a live top-level command passes, so the check above is not always-on", () => {
    expect(errorsWith(job(["# M2 coverage gate", "pnpm exec tsx src/cli/pentest.ts --mode=coverage"]))).toBe("");
  });

  // #1420 — the job still running the gate is not enough once nothing starts it, or once it starts
  // other than the row claims: three venues sat in that state while the census printed EXEMPT.
  it("CONTROL — a live command in a job whose rules admit no pipeline, or start it other than the row says, is refused", () => {
    const live = ["pnpm exec tsx src/cli/pentest.ts --mode=coverage"];
    expect(errorsWith(job(live, "  rules:\n    - when: never\n"))).toMatch(/has rules that admit no pipeline, so it never runs/);
    expect(errorsWith(job(live, `  rules:\n    - if: '$HARVEY_RUN_JOB == "x"'\n`))).toMatch(/runs only on demand \(HARVEY_RUN_JOB=x\), but its row says "MR"/);
  });

  it("CONTROL — a gate declaring a venue or a job that does not exist is refused", () => {
    const gate = { what: "the #483 baselines in src/scan/external-corpus.ts", invokes: "src/cli/corpus-drift.ts" };
    expect(cadenceErrorsFor({ ...gate, cadence: { kind: "workflow", file: "gone.gitlab-ci.yml", job: "gone", when: "never" } })).toMatch(/which does not exist — the venue was renamed or deleted/);
    expect(cadenceErrorsFor({ ...gate, cadence: { kind: "workflow", file: ".gitlab-ci.yml", job: "gone", when: "never" } })).toMatch(/job gone, which that file does not define/);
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

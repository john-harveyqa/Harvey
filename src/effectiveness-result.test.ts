// #1167 — the effectiveness result's `pnpm verify` gate, and the proof that each ratchet can fail.
//
// Every scored row here is recomputed from the committed artifact and the live detectors on every
// run, so this file IS the cadence the result's provenance names. The controls below exercise the
// failing direction of each ratchet by darkening, planting, dropping, and faking — against the same
// implementation the clean run uses, so a ratchet softened in production turns a control red.

import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { M2_DYNAMIC_CAPTURE, M2_DYNAMIC_REPLAY } from "./effectiveness-m2-dynamic.js";
import { effectivenessProducerBindings } from "./effectiveness-registry.js";
import { suiteAbsenceFindings } from "./mutation-workspace-runner.js";
import { PRODUCER_TIERS } from "./effectiveness-schema.js";
import {
  buildEffectivenessResult,
  liveVenueOnlyReason,
  serializeEffectivenessResult,
  validateEffectivenessResult,
  type EffectivenessResult,
  type NotAssessedObservation,
  type ScoredByVenueObservation,
  type ScoredObservation,
} from "./effectiveness-result.js";
import type { Finding } from "./findings.js";
import { CORPUS, mechanicalCorpus, type CorpusEntry } from "./scan/calibration.js";
import { M7_CAPACITY_CAPTURES, M7_CAPACITY_CORPUS, scoreM7CapacityCorpus } from "./m7-capacity-corpus.js";
import { SCORED_GATES } from "./scored-gates.js";
import { committedScanFindings } from "./scan/rule-corpus-pairing.js";

const NOW = new Date("2026-10-20T12:00:00Z");
// The bindings are the slow half (≈0.5 s); build them once and hand them to every control.
// Built in a file-level beforeEach (#1490), not while collecting and not in a file-level beforeAll: a throw at collection
// leaves no test to fail, and a top-level beforeAll failure is invisible to Stryker's Vitest runner (it reads hook
// failures off a test's enclosing describe), so the mutant scores Survived. A beforeEach failure fails every test.
let bindings: ReturnType<typeof effectivenessProducerBindings>;
let committed: ReturnType<typeof committedScanFindings>;
let clean: EffectivenessResult;
let built = false;
beforeEach(() => {
  if (built) return;
  bindings = effectivenessProducerBindings();
  committed = committedScanFindings();
  clean = buildEffectivenessResult({ bindings, committedFindings: committed, now: NOW });
  built = true;
});

const scored = (r: EffectivenessResult, id: string): ScoredObservation => {
  const o = r.observations.find((x) => x.id === id);
  if (!o || o.state !== "scored") throw new Error(`${id} is not a scored observation (${o?.state ?? "absent"})`);
  return o;
};
const byVenue = (r: EffectivenessResult, id: string): ScoredByVenueObservation => {
  const o = r.observations.find((x) => x.id === id);
  if (!o || o.state !== "scored-by-venue") throw new Error(`${id} is not a scored-by-venue observation (${o?.state ?? "absent"})`);
  return o;
};
const notAssessed = (r: EffectivenessResult, id: string): NotAssessedObservation => {
  const o = r.observations.find((x) => x.id === id);
  if (!o || o.state !== "not-assessed") throw new Error(`${id} is not a not-assessed observation (${o?.state ?? "absent"})`);
  return o;
};

describe("effectiveness result — the clean build (#1167)", () => {
  it("is clean on the committed tree, and says so through the same validator the controls use", () => {
    expect(clean.problems, clean.problems.join("\n")).toEqual([]);
    expect(clean.ok).toBe(true);
    expect(validateEffectivenessResult(clean, { bindings })).toEqual([]);
  });

  it("covers every module × tier cell exactly once, and every populated cell carries a real disposition", () => {
    expect(clean.cells).toHaveLength(AUDIT_MODULES.length * PRODUCER_TIERS.length);
    for (const cell of clean.cells) {
      if (cell.producers > 0) expect(cell.state, `${cell.module}/${cell.tier}`).not.toBe("not-applicable");
      else expect(cell.observationIds.length, `${cell.module}/${cell.tier} has no producer`).toBeGreaterThan(0);
    }
    for (const module of AUDIT_MODULES) {
      expect(clean.observations.some((o) => o.module === module && o.state !== "not-applicable"), module).toBe(true);
    }
  });

  it("scores every module through a paired population somewhere, never through a fixture count (#1118)", () => {
    const scoredModules = new Set(clean.observations.filter((o) => o.state === "scored").map((o) => o.module));
    // M2's findings exist only against a running stack, so its number comes from a recorded live probe run
    // (GitLab #1118, src/effectiveness-m2-dynamic.ts) and exists exactly when that recording is committed. The
    // producers the recording does not reach keep a disclosed row with the substitute gates, never a number.
    const m2Recorded = existsSync(M2_DYNAMIC_CAPTURE) && existsSync(M2_DYNAMIC_REPLAY);
    expect([...scoredModules].sort()).toEqual(AUDIT_MODULES.filter((m) => m !== "M2" || m2Recorded).sort());
    const m2 = notAssessed(clean, "M2/dynamic/producers-without-a-labelled-population");
    expect(m2.reason.kind).toBe("structural");
    expect(m2.substituteGates.length).toBeGreaterThan(0);
    for (const o of clean.observations) {
      if (o.state !== "scored") continue;
      expect(o.population.positives + o.population.negatives, o.id).toBeGreaterThan(0);
      expect(o.confusion.tp + o.confusion.fn, o.id).toBe(o.population.positives);
      expect(o.confusion.fp + o.confusion.tn, o.id).toBe(o.population.negatives);
      expect(o.provenance.inputs.length, `${o.id} names its inputs`).toBeGreaterThan(0);
      for (const input of o.provenance.inputs) expect(input.sha256).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it("keeps the M1 offline artifact row honest about what the artifact cannot reach", () => {
    const m1 = scored(clean, "M1/free/mechanical-corpus-committed-artifact");
    const deferred = mechanicalCorpus(CORPUS).filter((e) => liveVenueOnlyReason(e) !== undefined);
    expect(deferred.length).toBeGreaterThan(0);
    // Every deferred row is a secondary manifest or the network lookup — nothing else may hide there.
    for (const e of deferred) expect(/^fixtures\/[^/]+\/package\.json$/.test(e.location) || e.manifest?.startsWith("fixtures/") || e.match?.some((k) => /slopsquat/i.test(k)), e.id).toBe(true);
    const m1Rows = new Set(m1.rows.map((r) => r.id));
    for (const e of deferred) expect(m1Rows.has(e.id), `${e.id} must not be scored offline`).toBe(false);
    const venue = clean.observations.find((o) => o.id === "M1/free/mechanical-corpus-live-venue-only");
    expect(venue?.state).toBe("scored-by-venue");
    if (venue?.state === "scored-by-venue") expect([...venue.rowIds].sort()).toEqual(deferred.map((e) => e.id).sort());
    expect(m1.population.liveNotScored).toBeGreaterThan(0);
    expect(m1.confusion.fn).toBe(0);
    // GitLab #2002: the one operator-accepted known false alarm is counted as the false positive it is.
    const uncleared = m1.rows.filter((r) => r.kind === "negative" && !r.notScored && !r.pass);
    expect(uncleared.map((r) => [r.id, r.detail.startsWith("KNOWN FALSE ALARM")])).toEqual([["N-OWASP-MT-SESSION-TENANT", true]]);
    expect(m1.confusion.fp).toBe(1);
  });

  // 274-R1-1: on another line, and on the recorded line itself (the record excuses exactly one).
  it("still reports a known-false-alarm negative as noisy when another free-count finding lands on it (GitLab #2002)", () => {
    const entry = CORPUS.find((e) => e.id === "N-OWASP-MT-SESSION-TENANT")!;
    for (const location of [`${entry.location}:12`, `${entry.location}:21`]) {
      const second: Finding = {
        id: "CONTROL-2002",
        status: "Open",
        category: "Security",
        title: "planted second free-count hit (negative control)",
        severity: "High",
        confidence: "Confirmed",
        precisionTier: "high",
        taxonomy: entry.knownFalseAlarm!.taxonomy,
        location,
        evidence: "synthetic",
        impact: "n/a",
        fix: "n/a",
        value: 1,
        ease: 1,
        safety: 1,
      };
      const result = buildEffectivenessResult({ bindings, committedFindings: [...committed, second], now: NOW });
      expect(result.ok, location).toBe(false);
      expect(result.problems.some((p) => p.includes("noisy benign twin") && p.includes(entry.id)), `${location}\n${result.problems.join("\n")}`).toBe(true);
    }
  });

  // #1480: the venue is the .gitlab-ci.yml job itself. The note used to look the cadence's file up
  // in the migration map, keyed on .github/workflows paths, and printed "[GitLab: .gitlab-ci.yml has
  // no migration-map row]" over a live venue. It now reads the job, and speaks only when the job does
  // not run the way its row says.
  it("names the live venue's GitLab job without a false note, and notes a venue whose job does not start as its row says", () => {
    const cadenceOf = (r: EffectivenessResult): string => {
      const venue = r.observations.find((o) => o.id === "M1/free/mechanical-corpus-live-venue-only");
      return venue?.state === "scored-by-venue" ? venue.venue.cadence : "";
    };
    expect(cadenceOf(clean)).toContain(".gitlab-ci.yml job heavy:calibration-and-recall (on demand only");
    expect(cadenceOf(clean)).not.toContain("[GitLab");
    const claimsAutomatic = SCORED_GATES.map((g) => (g.id === "validate-calibration" && g.cadence.kind === "workflow" ? { ...g, cadence: { ...g.cadence, when: "every MR pipeline" } } : g));
    const wrong = buildEffectivenessResult({ bindings, committedFindings: committed, now: NOW, scoredGates: claimsAutomatic });
    expect(cadenceOf(wrong)).toContain("[GitLab: .gitlab-ci.yml job heavy:calibration-and-recall runs only on demand (HARVEY_RUN_JOB=calibration-recall)");
  });

  it("keeps tiers apart: no observation pools rows from two tiers, and connected/paid rows carry their own venue or reason", () => {
    const connected = byVenue(clean, "M1/connected/live-tier-corpus");
    expect(connected.population.positives).toBeGreaterThan(0);
    expect(connected.venue.invokes).toBe("src/cli/validate-connected.ts");
    const paid = notAssessed(clean, "M1/paid/semantic-recorded-pass");
    expect(paid.population.positives).toBeGreaterThan(0);
    expect(paid.reason.claim).toContain("validate-semantic");
    const m1Free = scored(clean, "M1/free/mechanical-corpus-committed-artifact");
    for (const id of connected.rowIds) expect(m1Free.rows.find((r) => r.id === id)?.notScored, `${id} is listed but not scored in the free row`).toBe(true);
  });

  it("scores the knip answer-key rows through validate-calibration's live knip block, not as a not-assessed gap (#1448)", () => {
    const knip = clean.observations.find((o) => o.id === "M5/free/knip-corpus-rows");
    expect(knip?.state).toBe("scored-by-venue");
    if (knip?.state !== "scored-by-venue") throw new Error("unreachable");
    expect(knip.rowIds).toEqual(expect.arrayContaining(["M5-P-DEAD-EXPORT", "M5-P-DEAD-FILE", "M5-N-NEXT-MAGIC", "M5-N-DYNAMIC-REF", "M5-N-PUBLIC-API"]));
    expect(knip.population).toEqual({ positives: 2, negatives: 3 });
    expect(knip.venue.invokes).toBe("src/cli/validate-calibration.ts");
    expect(knip.venue.cadence).toContain("heavy:calibration-and-recall");
  });

  it("reads every one-sided row only through a structured unpaired reason, and records how each scored row was checked for masking (criterion 3)", () => {
    for (const id of ["M1/free/module-tagged-rows-committed-artifact", "M6/free/source-coverage-disclosure-committed-artifact", "M7/free/m7-owasp-blocking-loop"]) {
      const o = scored(clean, id);
      expect(o.population.negatives, id).toBe(0);
      expect(o.pairing.unpaired?.kind, id).toBe("structural");
      expect(o.pairing.unpaired?.side, id).toBe("negatives");
      expect(o.pairing.unpaired?.provenance, id).toMatch(/^MEASURED \d{4}-\d{2}-\d{2}/);
      expect(o.pairing.unpaired?.falsifier, id).toContain("exit 127");
    }
    for (const o of clean.observations) {
      if (o.state !== "scored") continue;
      if (o.population.positives > 0 && o.population.negatives > 0) expect(o.pairing.unpaired, o.id).toBeUndefined();
      if (o.pairing.masking.state === "checked") expect(o.pairing.masking.positivesExamined, o.id).toBe(o.population.positives);
      else expect(o.pairing.masking.reason.length, o.id).toBeGreaterThan(40);
    }
    // The rows whose scorer hands back its findings are checked; the per-fixture scorers say why not.
    expect(clean.observations.filter((o) => o.state === "scored" && o.pairing.masking.state === "checked").map((o) => o.id).sort()).toEqual([
      "M1/free/mechanical-corpus-committed-artifact", "M1/free/module-tagged-rows-committed-artifact", "M2/dynamic/vuln-seam-app-recorded-probe-run", "M3/free/m3-boolean-facts", "M3/free/m3-health-trend", "M4/free/m4-diverged-clones",
      "M5/free/static-detectors-committed-artifact", "M6/free/source-coverage-disclosure-committed-artifact", "M7/free/m7-owasp-blocking-loop",
      "M8/connected/m8-stryker-captures", "M8/connected/m8-suite-absence", "M8/free/m8-suite-absence", "M8/free/vacuous-assertion-committed-artifact", "M9/free/app-router-corpus", "M10/free/m10-column-classifier",
      "M11/free/workflow-permission-rows-committed-artifact",
    ].sort());
  });

  // GitLab #1592: validate-connected runs daily in heavy:connected, so the cells it scores name that venue.
  it("hands the connected M1 and M7 cells to validate-connected's registered job, and does not credit it with the M10 cell it holds no row of", () => {
    for (const id of ["M1/connected/live-tier-corpus", "M7/connected/live-advisor-corpus"]) {
      const cell = byVenue(clean, id);
      expect(cell.venue.cadence, id).toContain(".gitlab-ci.yml job heavy:connected (daily on main from the HARVEY_SCHEDULE_KIND=connected pipeline schedule");
      expect(cell.venue.cadence, id).not.toContain("[GitLab");
      expect(cell.population.positives, id).toBeGreaterThan(0);
    }
    const m10 = notAssessed(clean, "M10/connected/live-data-map");
    expect(m10.reason.kind).toBe("structural");
    expect(m10.reason.claim).toContain("scores no M10 row");
    expect(m10.reason.claim).not.toContain("no CI cadence");
    expect(m10.reason.falsifier).toContain("exit 127");
    expect(m10.population).toMatchObject({ positives: 0, negatives: 0 });
    expect(clean.cells.find((c) => c.module === "M10" && c.tier === "connected")?.state).toBe("not-assessed");
    // With the cadence taken away again, all three read as before: the gate's own no-cadence reason.
    const unregistered = SCORED_GATES.map((g) => (g.id === "validate-connected" ? { ...g, cadence: { kind: "none", issue: 887 } as const } : g));
    const before = buildEffectivenessResult({ bindings, committedFindings: committed, now: NOW, scoredGates: unregistered });
    for (const id of ["M1/connected/live-tier-corpus", "M7/connected/live-advisor-corpus", "M10/connected/live-data-map"]) {
      expect(notAssessed(before, id).reason.claim, id).toContain("runs on no CI cadence (#887)");
    }
  });

  // PR 244 review, 244-R1-1. The scheduled heavy:connected run (GitLab job 19210721165) printed
  // "Scored 20/24; 0 failing; 4 not scored." and listed three M7 rows, all positives. The first
  // version of the registration credited the venue with 27 rows.
  describe("a venue is credited only with the rows its own run scores", () => {
    const HOSTED = ["P-EMAIL-CONFIRM-OFF", "P-LEAKED-PW-OFF", "P-OAUTH-REDIRECT-WILD", "P-OTP-LONG-EXPIRY"];
    const TWINS = ["M7-N-INDEXED-FK", "M7-N-USED-INDEX", "M7-N-WRAPPED-RLS"];
    const tierOf = (id: string) => CORPUS.find((e) => e.id === id)?.expectedTier;
    const withRows = (observationId: string, extra: readonly string[]): EffectivenessResult => ({
      ...clean,
      observations: clean.observations.map((o) => (o.id === observationId && o.state === "scored-by-venue" ? { ...o, rowIds: [...o.rowIds, ...extra], population: { ...o.population, positives: o.population.positives + extra.length } } : o)),
    });

    it("credits validate-connected with the 20 rows of local and connected tier, and gives the other seven their own tested reasons", () => {
      const m1 = byVenue(clean, "M1/connected/live-tier-corpus");
      const m7 = byVenue(clean, "M7/connected/live-advisor-corpus");
      expect(m1.population).toEqual({ positives: 14, negatives: 3 });
      expect(m7.population).toEqual({ positives: 3, negatives: 0 });
      expect(m1.rowIds.length + m7.rowIds.length).toBe(20);
      // Every credited row is one the gate reads (a live tier) at a venue its job stands up.
      for (const id of [...m1.rowIds, ...m7.rowIds]) expect(["local", "connected"], id).toContain(tierOf(id));
      // And no row of those tiers is left out: the selection is the gate's, not a shorter list.
      const live = CORPUS.filter((e) => e.expectedTier === "local" || e.expectedTier === "connected").map((e) => e.id).sort();
      expect([...m1.rowIds, ...m7.rowIds].sort()).toEqual(live);

      const hosted = notAssessed(clean, "M1/connected/hosted-venue-rows");
      expect([...hosted.rowIds].sort()).toEqual(HOSTED);
      for (const id of HOSTED) expect(tierOf(id), id).toBe("hosted");
      expect(hosted.reason.claim).toContain("has no hosted venue");
      expect(hosted.reason.provenance).toMatch(/^MEASURED \d{4}-\d{2}-\d{2} — src\/cli\/validate-connected\.ts adds the venues connected and local to its run and no other/);
      expect(hosted.reason.falsifier).toBe(`test -f src/cli/validate-connected.ts || exit 127; grep -q 'venues.add("hosted")' src/cli/validate-connected.ts && exit 0; exit 1`);

      const twins = notAssessed(clean, "M7/connected/advisor-benign-twins-no-live-tier");
      expect([...twins.rowIds].sort()).toEqual(TWINS);
      for (const id of TWINS) expect(tierOf(id), id).toBeUndefined();
      expect(twins.population).toMatchObject({ positives: 0, negatives: 3 });
      expect(twins.reason.claim).toContain("the connected M7 venue is recall only");
      expect(twins.reason.falsifier).toContain("|| exit 127");
      expect(twins.reason.falsifier).toContain("&& exit 0; exit 1");

      // The M7 venue row says it is one-sided, and neither cell reads as wholly venue-scored.
      expect(m7.observation).toContain("3 positive and 0 negative answer-key rows; not established: precision");
      expect(m7.doesNotEstablish[0]).toBe("precision — the venue scores no benign twin of this cell, so its verdict is recall only");
      expect(m1.doesNotEstablish.some((d) => d.startsWith("precision"))).toBe(false);
      for (const module of ["M1", "M7"]) expect(clean.cells.find((c) => c.module === module && c.tier === "connected")?.state, module).toBe("partially-scored-by-venue");
    });

    it("fails when the venue is credited with a row its run prints NOT SCORED, or a row it never reads", () => {
      const hostedCredited = validateEffectivenessResult(withRows("M1/connected/live-tier-corpus", ["P-LEAKED-PW-OFF"]), { bindings });
      expect(hostedCredited.join("\n")).toContain("M1/connected/live-tier-corpus: 1 row(s) credited to src/cli/validate-connected.ts that its run does not score (P-LEAKED-PW-OFF)");
      const twinCredited = validateEffectivenessResult(withRows("M7/connected/live-advisor-corpus", ["M7-N-USED-INDEX"]), { bindings });
      expect(twinCredited.join("\n")).toContain("M7/connected/live-advisor-corpus: 1 row(s) credited to src/cli/validate-connected.ts that its run does not score (M7-N-USED-INDEX)");
      // Several rows at once, across both cells of one result: each cell names its own.
      const twinsCredited = withRows("M7/connected/live-advisor-corpus", TWINS);
      const both = validateEffectivenessResult({ ...twinsCredited, observations: twinsCredited.observations.map((o) => (o.id === "M1/connected/live-tier-corpus" && o.state === "scored-by-venue" ? { ...o, rowIds: [...o.rowIds, ...HOSTED], population: { ...o.population, positives: o.population.positives + HOSTED.length } } : o)) }, { bindings });
      expect(both.join("\n")).toContain("M1/connected/live-tier-corpus: 4 row(s) credited");
      expect(both.join("\n")).toContain("M7/connected/live-advisor-corpus: 3 row(s) credited");
      // A population that counts rows the row list does not hold is refused too.
      const padded: EffectivenessResult = { ...clean, observations: clean.observations.map((o) => (o.id === "M7/connected/live-advisor-corpus" && o.state === "scored-by-venue" ? { ...o, population: { positives: 3, negatives: 3 } } : o)) };
      expect(validateEffectivenessResult(padded, { bindings }).join("\n")).toContain("M7/connected/live-advisor-corpus: population 3+3 does not close on its 3 credited row(s)");
      // The clean result carries none of these.
      expect(clean.problems.filter((p) => p.includes("credited") || p.includes("does not close on its"))).toEqual([]);
    });

    it("fails a one-sided venue population that does not say so", () => {
      const silent: EffectivenessResult = { ...clean, observations: clean.observations.map((o) => (o.id === "M7/connected/live-advisor-corpus" ? { ...o, doesNotEstablish: o.doesNotEstablish.slice(1) } : o)) };
      expect(validateEffectivenessResult(silent, { bindings }).join("\n")).toContain("M7/connected/live-advisor-corpus: a one-sided venue population (3 positive, 0 negative) must say what it does not establish");
    });

    it("fails when the gate's source stands up a venue this result does not credit it with", () => {
      // A checkout in which the gate has gained the hosted venue and the credited list has not moved.
      const root = mkdtempSync(join(tmpdir(), "harvey-venue-drift-"));
      try {
        const source = readFileSync(fileURLToPath(new URL("./cli/validate-connected.ts", import.meta.url)), "utf8");
        expect(source).toContain('venues.add("connected");');
        mkdirSync(join(root, "src", "cli"), { recursive: true });
        writeFileSync(join(root, "src", "cli", "validate-connected.ts"), source.replace('venues.add("connected");', 'venues.add("connected");\n  venues.add("hosted");'));
        const drift = validateEffectivenessResult(clean, { bindings, root }).filter((p) => p.includes("adds the venue(s)"));
        expect(drift).toEqual([
          "M1/connected/live-tier-corpus: src/cli/validate-connected.ts adds the venue(s) [connected, hosted, local] to its run but this result credits it with [connected, local] — update GATE_LIVE_VENUES with the gate",
          "M7/connected/live-advisor-corpus: src/cli/validate-connected.ts adds the venue(s) [connected, hosted, local] to its run but this result credits it with [connected, local] — update GATE_LIVE_VENUES with the gate",
        ]);
        // With the gate's source as it is in the tree, the same check is silent.
        writeFileSync(join(root, "src", "cli", "validate-connected.ts"), source);
        expect(validateEffectivenessResult(clean, { bindings, root }).filter((p) => p.includes("adds the venue(s)"))).toEqual([]);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  });

  it("gives the paid M10 tier a tested reason instead of the generic no-scorer row (GitLab #1118)", () => {
    const paid = notAssessed(clean, "M10/paid/semantic-classifier-no-recorded-response");
    expect(paid.reason.kind).toBe("empirical");
    expect(paid.reason.provenance).toMatch(/^MEASURED \d{4}-\d{2}-\d{2}/);
    expect(paid.reason.falsifier).toBe("test -f tools/pii-classify.mjs || exit 127; test -f src/scan/__fixtures__/m10-semantic/response.json && exit 0; exit 1");
    expect(paid.producerIds).toEqual(["m10:data-map"]);
    expect(clean.observations.some((o) => o.id.endsWith("/no-scorer")), "no populated cell is left on the generic no-scorer row").toBe(false);
  });

  it("serializes deterministically for the same inputs", () => {
    const again = buildEffectivenessResult({ bindings, committedFindings: committed, now: NOW });
    expect(createHash("sha256").update(serializeEffectivenessResult(again)).digest("hex")).toBe(createHash("sha256").update(serializeEffectivenessResult(clean)).digest("hex"));
  });
});

describe("the planted missing-suite rows say what their lookalikes do not cover", () => {
  const flagged = (files: Record<string, string>): boolean => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-suite-single-"));
    try {
      for (const [path, text] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, path)), { recursive: true });
        writeFileSync(join(dir, path), text);
      }
      return suiteAbsenceFindings(dir, dir).length > 0;
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const project = (runner: string, files: Record<string, string>): Record<string, string> => ({
    "package.json": JSON.stringify({ name: "p", scripts: { test: runner }, devDependencies: { [runner]: "1.0.0" } }),
    "src/pay.js": "module.exports = 1;\n",
    ...files,
  });
  const SPEC = "it('adds', () => { expect(add(1, 2)).toBe(3); });\n";
  const limits = (tier: string): string => scored(clean, `M8/${tier}/m8-suite-absence`).plain!.limits.join("\n");

  it("discloses the remaining false alarms for exactly as long as they happen, and claims no complete set of lookalikes", () => {
    const happens = [flagged(project("ava", { "test.js": SPEC })), flagged(project("jasmine", { "spec/pay_spec.js": SPEC }))];
    for (const tier of ["free", "connected"]) {
      expect(limits(tier).includes("can still be reported as having no test suite"), tier).toBe(happens.every(Boolean));
      expect(limits(tier), tier).not.toContain("each known false-alarm shape");
    }
  });

  it("says an untested project with test settings is not assessed only while it is", () => {
    expect(flagged(project("vitest", {}))).toBe(true);
    const gap = !flagged(project("vitest", { "vitest.config.js": "export default {};\n" }));
    for (const tier of ["free", "connected"]) expect(limits(tier).includes("is also what a project with no tests at all gets"), tier).toBe(gap);
  });
});

describe("effectiveness result — every ratchet has a failing direction", () => {
  it("fails on a dark positive: drop every artifact finding that scores a caught M1 row", () => {
    const victim = scored(clean, "M1/free/mechanical-corpus-committed-artifact").rows.find((r) => r.kind === "positive" && r.pass && !r.notScored && r.expectedTier !== "none")!;
    const entry = CORPUS.find((e) => e.id === victim.id)!;
    const darkened = committed.filter((f) => !f.location.toLowerCase().includes(entry.location.toLowerCase()));
    const result = buildEffectivenessResult({ bindings, committedFindings: darkened, now: NOW });
    expect(result.ok).toBe(false);
    expect(result.problems.some((p) => p.includes("dark positive") && p.includes(victim.id)), result.problems.join("\n")).toBe(true);
  });

  it("fails on a newly noisy benign twin: plant a free-count finding on an M1 negative", () => {
    const negative = scored(clean, "M1/free/mechanical-corpus-committed-artifact").rows.find((r) => r.kind === "negative" && r.pass)!;
    const entry = CORPUS.find((e) => e.id === negative.id)!;
    const planted: Finding = {
      id: "CONTROL-1167",
      status: "Open",
      category: "Security",
      title: "planted free-count hit (negative control)",
      severity: "High",
      confidence: "Confirmed",
      precisionTier: "high",
      taxonomy: `control.1167.${(entry.match ?? ["x"])[0]}`,
      location: `${entry.location}:1`,
      evidence: `synthetic — ${(entry.match ?? []).join(" ")}`,
      impact: "n/a",
      fix: "n/a",
      value: 1,
      ease: 1,
      safety: 1,
    };
    const result = buildEffectivenessResult({ bindings, committedFindings: [...committed, planted], now: NOW });
    expect(result.ok).toBe(false);
    expect(result.problems.some((p) => p.includes("noisy benign twin") && p.includes(negative.id)), result.problems.join("\n")).toBe(true);
  });

  it("fails when a deferred row is quietly caught offline (a decayed deferral)", () => {
    // A deferral is stale only when the artifact meets the row's DECLARED tier, so the planted finding
    // below carries the picked row's own tier. GitLab #1509 moved the first high-tier deferred row
    // (P-NEXT-CVE-29927) into the artifact and #1625 moved the last one (P-KNOWN-IOC-PKG), so the control
    // takes whichever deferred positive remains instead of requiring a high one.
    const deferred = mechanicalCorpus(CORPUS).find((e) => e.kind === "positive" && (e.expectedTier === "high" || e.expectedTier === "review") && liveVenueOnlyReason(e) !== undefined)!;
    const fake: Finding = {
      id: "CONTROL-1167-DEFERRED",
      status: "Open",
      category: "Security",
      title: `planted ${(deferred.match ?? []).join(" ")}`,
      severity: "High",
      confidence: "Confirmed",
      precisionTier: deferred.expectedTier as "high" | "review",
      taxonomy: "control.1167.deferred",
      // Dependency findings locate as "<manifest> (<pkg>)" and a manifest-pinned row matches only that shape (#253).
      location: deferred.manifest ? `${deferred.manifest} (control)` : deferred.location,
      evidence: `synthetic — ${(deferred.match ?? []).join(" ")}`,
      impact: "n/a",
      fix: "n/a",
      value: 1,
      ease: 1,
      safety: 1,
    };
    const result = buildEffectivenessResult({ bindings, committedFindings: [...committed, fake], now: NOW });
    expect(result.problems.some((p) => p.includes("stale deferral") && p.includes(deferred.id)), result.problems.join("\n")).toBe(true);
  });

  it("fails on a missing tier: a populated cell whose observation was dropped", () => {
    const victim = clean.cells.find((c) => c.producers > 0 && c.observationIds.length === 1)!;
    const dropped: EffectivenessResult = {
      ...clean,
      observations: clean.observations.filter((o) => !victim.observationIds.includes(o.id)),
      cells: clean.cells.map((c) => (c === victim ? { ...c, observationIds: [], state: "not-applicable" } : c)),
    };
    const problems = validateEffectivenessResult(dropped, { bindings });
    expect(problems.some((p) => p.startsWith(`${victim.module}/${victim.tier}:`) && p.includes("no observation")), problems.join("\n")).toBe(true);
  });

  it("fails on a dropped cell and on a producer count that no longer matches the live bindings", () => {
    const [first, ...rest] = clean.cells;
    const missing = validateEffectivenessResult({ ...clean, cells: rest }, { bindings });
    expect(missing.some((p) => p.includes(`${first!.module}/${first!.tier}: cell is missing`))).toBe(true);
    const drifted = validateEffectivenessResult({ ...clean, cells: [{ ...first!, producerIds: [], producers: 0 }, ...rest] }, { bindings });
    expect(drifted.some((p) => p.includes("do not match the live producer bindings"))).toBe(true);
  });

  it("fails on a stale substitute: a not-assessed row, or a venue's row, that a scored observation now covers", () => {
    const m1 = scored(clean, "M1/free/mechanical-corpus-committed-artifact");
    const paid = notAssessed(clean, "M1/paid/semantic-recorded-pass");
    const promoted: EffectivenessResult = {
      ...clean,
      observations: clean.observations.map((o) => (o.id === m1.id ? { ...m1, rows: [...m1.rows, ...paid.rowIds.map((id) => ({ id, kind: "positive" as const, pass: true, detail: "faked as scored" }))] } : o)),
    };
    const problems = validateEffectivenessResult(promoted, { bindings });
    expect(problems.some((p) => p.startsWith(`${paid.id}: stale`)), problems.join("\n")).toBe(true);
    // The connected rows sit in the free row as listed-not-scored; scoring them there too gives a row two dispositions.
    const connected = byVenue(clean, "M1/connected/live-tier-corpus");
    const doubled: EffectivenessResult = {
      ...clean,
      observations: clean.observations.map((o) => (o.id === m1.id ? { ...m1, rows: m1.rows.map((r) => (connected.rowIds.includes(r.id) ? { id: r.id, kind: r.kind, pass: true, detail: "faked as scored" } : r)) } : o)),
    };
    const twice = validateEffectivenessResult(doubled, { bindings });
    expect(twice.some((p) => p.startsWith(`${connected.id}:`) && p.includes("exactly one disposition")), twice.join("\n")).toBe(true);
  });

  it("fails on a vanished venue and on a not-assessed reason that lost its falsifier", () => {
    const venue = clean.observations.find((o) => o.state === "scored-by-venue")!;
    const gone = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === venue.id && o.state === "scored-by-venue" ? { ...o, venue: { ...o.venue, invokes: "src/does-not-exist.test.ts" } } : o)) }, { bindings });
    expect(gone.some((p) => p.includes("does not exist in this checkout"))).toBe(true);
    const open = notAssessed(clean, "M1/paid/semantic-recorded-pass");
    const unfalsifiable = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === open.id ? { ...open, reason: { kind: "empirical", claim: open.reason.claim, provenance: open.reason.provenance } } : o)) }, { bindings });
    expect(unfalsifiable.some((p) => p.startsWith(`${open.id}:`) && p.includes("FALSIFIER"))).toBe(true);
  });

  it("fails when an answer-key row has no home and when a row is scored twice", () => {
    const m3 = scored(clean, "M3/free/m3-boolean-facts");
    const orphaned = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === m3.id ? { ...m3, rows: m3.rows.slice(1) } : o)) }, { bindings });
    expect(orphaned.some((p) => p.includes("appear in no observation") && p.includes(m3.rows[0]!.id))).toBe(true);
    const m10 = scored(clean, "M10/free/m10-column-classifier");
    const pooled = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === m10.id ? { ...m10, rows: [...m10.rows, m3.rows[0]!] } : o)) }, { bindings });
    expect(pooled.some((p) => p.includes(m3.rows[0]!.id) && p.includes("counts twice"))).toBe(true);
  });

  it("fails when every benign twin of a module is removed, and when every positive is (criterion 3)", () => {
    const noTwins = buildEffectivenessResult({ bindings, committedFindings: committed, now: NOW, corpus: CORPUS.filter((e) => !(e.module === "M3" && e.kind === "negative")) });
    expect(noTwins.ok).toBe(false);
    expect(noTwins.problems.some((p) => p.startsWith("M3/free/m3-boolean-facts:") && p.includes("no benign twin")), noTwins.problems.join("\n")).toBe(true);
    const noPositives = buildEffectivenessResult({ bindings, committedFindings: committed, now: NOW, corpus: CORPUS.filter((e) => !(e.module === "M3" && e.kind === "positive")) });
    expect(noPositives.problems.some((p) => p.startsWith("M3/free/m3-boolean-facts:") && p.includes("no positive")), noPositives.problems.join("\n")).toBe(true);
    // The rule reaches the hand-built heuristic rows through the validator, not through observe().
    const heur = scored(clean, "M7/free/heuristic-corpus");
    const oneSided = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === heur.id ? { ...heur, population: { ...heur.population, negatives: 0 }, confusion: { ...heur.confusion, fp: 0, tn: 0 }, rows: heur.rows.filter((r) => r.kind === "positive") } : o)) }, { bindings });
    expect(oneSided.some((p) => p.startsWith(`${heur.id}:`) && p.includes("no benign twin")), oneSided.join("\n")).toBe(true);
    // A one-sided row stands only with its reason, and a reason on a paired row is a decayed claim.
    const m1 = scored(clean, "M1/free/module-tagged-rows-committed-artifact");
    const lost = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === m1.id ? { ...m1, pairing: { masking: m1.pairing.masking } } : o)) }, { bindings });
    expect(lost.some((p) => p.startsWith(`${m1.id}:`) && p.includes("no benign twin")), lost.join("\n")).toBe(true);
    const unfalsifiable = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === m1.id ? { ...m1, pairing: { ...m1.pairing, unpaired: { kind: "structural", claim: m1.pairing.unpaired!.claim, provenance: m1.pairing.unpaired!.provenance, side: "negatives" } } } : o)) }, { bindings });
    expect(unfalsifiable.some((p) => p.startsWith(`${m1.id}: unpaired reason`) && p.includes("retire")), unfalsifiable.join("\n")).toBe(true);
    const m3 = scored(clean, "M3/free/m3-boolean-facts");
    const spurious = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === m3.id ? { ...m3, pairing: { ...m3.pairing, unpaired: m1.pairing.unpaired } } : o)) }, { bindings });
    expect(spurious.some((p) => p.startsWith(`${m3.id}:`) && p.includes("retire the reason")), spurious.join("\n")).toBe(true);
    // A reason written for the missing twins is not evidence about missing positives.
    const wrongSide = validateEffectivenessResult({ ...clean, observations: clean.observations.map((o) => (o.id === m1.id ? { ...m1, pairing: { ...m1.pairing, unpaired: { ...m1.pairing.unpaired!, side: "positives" } } } : o)) }, { bindings });
    expect(wrongSide.some((p) => p.startsWith(`${m1.id}:`) && p.includes("speaks for the positives side")), wrongSide.join("\n")).toBe(true);
  });

  // #1781: one test per masking shape. All six shapes in one test ran seven buildEffectivenessResult calls
  // back to back and blocked the worker 11.3 s on a quiet host (MEASURED 2026-11-08) and 38.6 s under
  // load 60-82, past the 30 s budget; each now carries one or two builds.
  describe("criterion 3's masking shape", () => {
    const control = (id: string, evidence: string): Finding => ({
      id, status: "Open", category: "Security", title: `planted ${evidence}`, severity: "High", confidence: "Confirmed", precisionTier: "high",
      taxonomy: `control.1167.${id}`, location: "control/masked.ts:1", evidence: `synthetic — ${evidence}`, impact: "n/a", fix: "n/a", value: 1, ease: 1, safety: 1,
    });
    const entry = (id: string, cls: string, key: string): CorpusEntry => ({ id, kind: "positive", cls, module: "M1", location: "control/masked.ts", match: [key], expectedTier: "high", note: "criterion 3 control" });
  it("fails when one finding satisfies two independent classes", () => {
    const masked = buildEffectivenessResult({ bindings, committedFindings: [...committed, control("CONTROL-1167-MASK", "control masked")], now: NOW, corpus: [...CORPUS, entry("CONTROL-1167-CLASS-A", "control class A", "control masked"), entry("CONTROL-1167-CLASS-B", "control class B", "control masked")] });
    expect(masked.ok).toBe(false);
    expect(masked.problems.some((p) => p.startsWith("M1/free/module-tagged-rows-committed-artifact: masking:") && p.includes("CONTROL-1167-CLASS-A") && p.includes("CONTROL-1167-CLASS-B")), masked.problems.join("\n")).toBe(true);
  });

  it("fails on a location-only row beside a keyed one", () => {
    // A location-only row beside a keyed one is masked too: any finding at the location satisfies it.
    const keyless = buildEffectivenessResult({ bindings, committedFindings: [...committed, control("CONTROL-1167-MASK", "control masked")], now: NOW, corpus: [...CORPUS, entry("CONTROL-1167-CLASS-A", "control class A", "control masked"), { ...entry("CONTROL-1167-CLASS-B", "control class B", "x"), match: undefined }] });
    expect(keyless.problems.some((p) => p.includes("masking:") && p.includes("CONTROL-1167-CLASS-B")), keyless.problems.join("\n")).toBe(true);
  });

  it("does not fail when each class has its own finding", () => {
    const distinct = buildEffectivenessResult({ bindings, committedFindings: [...committed, control("CONTROL-1167-MASK-A", "control masked"), control("CONTROL-1167-MASK-B", "control other")], now: NOW, corpus: [...CORPUS, entry("CONTROL-1167-CLASS-A", "control class A", "control masked"), entry("CONTROL-1167-CLASS-B", "control class B", "control other")] });
    expect(distinct.problems.filter((p) => p.includes("masking")), distinct.problems.join("\n")).toEqual([]);
    expect(scored(distinct, "M1/free/module-tagged-rows-committed-artifact").pairing.masking).toEqual({ state: "checked", positivesExamined: 5 });
  });

  it("does not fail when one aggregate finding enumerates both instances, each row keying on its own", () => {
    // One aggregate finding that enumerates both instances is not masking while each row keys on its
    // own instance (SUP-UNPINNED-TREE's shape in the real corpus): darkening one instance fails only its row.
    const aggregate = buildEffectivenessResult({ bindings, committedFindings: [...committed, control("CONTROL-1167-AGG", "control masked, control other")], now: NOW, corpus: [...CORPUS, entry("CONTROL-1167-CLASS-A", "control class A", "control masked"), entry("CONTROL-1167-CLASS-B", "control class B", "control other")] });
    expect(aggregate.problems.filter((p) => p.includes("masking")), aggregate.problems.join("\n")).toEqual([]);
    // The exemption is explicit: each row records the finding and the instance key it holds in it.
    const aggRows = scored(aggregate, "M1/free/module-tagged-rows-committed-artifact").rows;
    expect(aggRows.find((r) => r.id === "CONTROL-1167-CLASS-A")?.discriminator).toEqual({ finding: "CONTROL-1167-AGG", key: "control masked" });
    expect(aggRows.find((r) => r.id === "CONTROL-1167-CLASS-B")?.discriminator).toEqual({ finding: "CONTROL-1167-AGG", key: "control other" });
    expect(scored(clean, "M1/free/mechanical-corpus-committed-artifact").rows.find((r) => r.id === "P-UNPINNED-LOCK-NATURAL")?.discriminator?.finding).toBe("SUP-UNPINNED-TREE");
  });

  it("flags a row keyed on text every finding on its file carries", () => {
    // The vacuous-key shape (#1062, the verifier's b17 probe): a row keyed on text every finding on
    // its file carries stays green when its own finding goes dark, so it is flagged — and only it.
    const vacuous = buildEffectivenessResult({ bindings, committedFindings: [...committed, control("CONTROL-1167-ALPHA", "GENERIC control alpha"), control("CONTROL-1167-BETA", "GENERIC control beta")], now: NOW, corpus: [...CORPUS, entry("CONTROL-1167-CLASS-A", "control class A", "GENERIC"), entry("CONTROL-1167-CLASS-B", "control class B", "control beta")] });
    const vacuousProblem = vacuous.problems.find((p) => p.startsWith("M1/free/module-tagged-rows-committed-artifact: masking:"));
    expect(vacuousProblem, vacuous.problems.join("\n")).toBeDefined();
    expect(vacuousProblem).toContain("CONTROL-1167-CLASS-A key(s) on nothing of its own");
    expect(vacuousProblem).not.toContain("CONTROL-1167-CLASS-B key(s)");
    const probe = buildEffectivenessResult({ bindings, committedFindings: [...committed, control("CONTROL-1167-BETA", "GENERIC control beta")], now: NOW, corpus: [...CORPUS, entry("CONTROL-1167-CLASS-A", "control class A", "GENERIC"), entry("CONTROL-1167-CLASS-B", "control class B", "control beta")] });
    expect(scored(probe, "M1/free/module-tagged-rows-committed-artifact").rows.find((r) => r.id === "CONTROL-1167-CLASS-A")?.pass, "the vacuous row survives the loss of its own finding — the shape the check exists to name").toBe(true);
  });

  it("darkening one instance of an aggregate fails only its own row", () => {
    const darkenedB = buildEffectivenessResult({ bindings, committedFindings: [...committed, control("CONTROL-1167-AGG", "control masked")], now: NOW, corpus: [...CORPUS, entry("CONTROL-1167-CLASS-A", "control class A", "control masked"), entry("CONTROL-1167-CLASS-B", "control class B", "control other")] });
    expect(darkenedB.problems.some((p) => p.includes("dark positive") && p.includes("CONTROL-1167-CLASS-B") && !p.includes("CONTROL-1167-CLASS-A")), darkenedB.problems.join("\n")).toBe(true);
  });
  });

  it("fails on a population of zero rather than reporting a perfect rate", () => {
    const m3 = scored(clean, "M3/free/m3-boolean-facts");
    const empty = buildEffectivenessResult({ bindings, committedFindings: committed, now: NOW, corpus: CORPUS.filter((e) => e.module !== "M3") });
    const row = empty.observations.find((o) => o.id === m3.id);
    expect(row?.state).toBe("scored");
    expect(empty.problems.some((p) => p.startsWith(`${m3.id}:`) && p.includes("population of zero")), empty.problems.join("\n")).toBe(true);
  });
});

// GitLab #1118: the M7/dynamic cell. The captures are recordings; what is scored is this revision's
// verdict rule and finding converter over them, so each control below changes what that code is given
// and reads the direction it fails in.
describe("effectiveness result — M7 dynamic, the capacity tier over recorded captures (GitLab #1118)", () => {
  const CAPTURES = fileURLToPath(new URL(`../${M7_CAPACITY_CAPTURES}`, import.meta.url));
  const scratch: string[] = [];
  afterEach(() => {
    for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  /** A copy of the captures with one capture's files rewritten; evidence.json's digest of a rewritten raw file is restamped, as a new recording would. */
  function editedCaptures(capture: string, edit: (file: (name: string) => Record<string, unknown>) => void): string {
    const dir = mkdtempSync(join(tmpdir(), "harvey-m7-capacity-"));
    scratch.push(dir);
    cpSync(CAPTURES, dir, { recursive: true });
    const touched = new Map<string, Record<string, unknown>>();
    edit((name) => {
      if (!touched.has(name)) touched.set(name, JSON.parse(readFileSync(join(dir, capture, name), "utf8")) as Record<string, unknown>);
      return touched.get(name)!;
    });
    const texts = new Map([...touched].filter(([name]) => name !== "evidence.json").map(([name, value]) => [name, `${JSON.stringify(value, null, 2)}\n`]));
    const evidence = touched.get("evidence.json") ?? (JSON.parse(readFileSync(join(dir, capture, "evidence.json"), "utf8")) as Record<string, unknown>);
    for (const artifact of evidence.artifacts as { name: string; bytes: number; sha256: string }[]) {
      const text = texts.get(artifact.name);
      if (text === undefined) continue;
      artifact.bytes = Buffer.byteLength(text);
      artifact.sha256 = createHash("sha256").update(text).digest("hex");
    }
    texts.set("evidence.json", `${JSON.stringify(evidence, null, 2)}\n`);
    for (const [name, text] of texts) writeFileSync(join(dir, capture, name), text);
    return dir;
  }
  const dynamic = (r: EffectivenessResult): ScoredObservation => scored(r, "M7/dynamic/capacity-recorded-captures");
  const withCaptures = (capacityCapturesDir: string): EffectivenessResult => buildEffectivenessResult({ bindings, committedFindings: committed, now: NOW, capacityCapturesDir });
  type Attributed = { queries: { attribution: { attributed: { queries: number }[] }[] } };

  it("scores the cell: every planted over-budget measurement delivered, every twin within budget, and the population paired", () => {
    const o = dynamic(clean);
    expect(o.problems).toEqual([]);
    expect(o.metric).toBe("precision-recall-f1");
    expect(o.population).toEqual({ positives: 7, negatives: 7, liveNotScored: 0, noRuleGaps: 0 });
    expect(o.confusion).toMatchObject({ tp: 7, fn: 0, fp: 0, tn: 7 });
    expect(o.rows.filter((r) => !r.pass)).toEqual([]);
    expect(clean.cells.find((c) => c.module === "M7" && c.tier === "dynamic")).toMatchObject({ state: "scored", producerIds: ["m7:capacity-budget-verdicts"] });
    // Every twin names a positive of the same metric, and every positive has one.
    for (const row of M7_CAPACITY_CORPUS.filter((r) => r.kind === "negative")) {
      expect(M7_CAPACITY_CORPUS.find((p) => p.id === row.twinOf), row.id).toMatchObject({ kind: "positive", metric: row.metric });
    }
    for (const row of M7_CAPACITY_CORPUS.filter((r) => r.kind === "positive")) expect(M7_CAPACITY_CORPUS.some((n) => n.twinOf === row.id), row.id).toBe(true);
    // Rows share runs: three positives in one capture, a positive and its twin in another, four twins in a third.
    const perCapture = (name: string) => M7_CAPACITY_CORPUS.filter((r) => r.capture === name).map((r) => r.kind).sort().join(",");
    expect(perCapture("slow-route")).toBe("positive,positive,positive");
    expect(perCapture("failing-route")).toBe("negative,positive");
    expect(perCapture("healthy")).toBe("negative,negative,negative,negative");
    expect(o.doesNotEstablish.join(" ")).toContain("aborted, targetResources.maxRssBytes, timeouts");
  });

  it("fails on a dark positive: the N+1 capture's contract allows the query count, so no finding is delivered", () => {
    const dir = editedCaptures("n-plus-one", (file) => {
      (file("contract.json") as { evidence: { queryCounts: { goldenPaths: { maxQueriesPerRequest: number }[] } } }).evidence.queryCounts.goldenPaths[0]!.maxQueriesPerRequest = 20;
    });
    const result = withCaptures(dir);
    expect(result.ok).toBe(false);
    const row = dynamic(result).rows.find((r) => r.id === "M7CAP-P-N-PLUS-ONE")!;
    expect(row).toMatchObject({ pass: false });
    expect(row.detail).toContain("no over-budget finding delivered (verdict within-budget, observed 12 against 20)");
    expect(result.problems.some((p) => p.startsWith("M7/dynamic/capacity-recorded-captures: dark positive(s): M7CAP-P-N-PLUS-ONE")), result.problems.join("\n")).toBe(true);
    expect(dynamic(result).confusion).toMatchObject({ tp: 6, fn: 1 });
    // The edited contract is not the one the run's receipt records, and the verdict moved under the recording: both are said.
    expect(result.problems.some((p) => p.includes("capture n-plus-one: contract.json is not the contract its own receipt records"))).toBe(true);
    expect(result.problems.some((p) => p.includes("capture n-plus-one: 1 verdict row(s) no longer come out as recorded (GET /orders (measure) queries.maxPerRequest)"))).toBe(true);
    // Only that row moved: the other captures' rows are untouched.
    expect(dynamic(result).rows.filter((r) => !r.pass).map((r) => r.id)).toEqual(["M7CAP-P-N-PLUS-ONE"]);
  });

  it("fails on a noisy benign twin: the healthy capture's raw trace holds one request with too many queries", () => {
    const dir = editedCaptures("healthy", (file) => {
      (file("queries.json") as Attributed).queries.attribution[0]!.attributed[0]!.queries = 9;
    });
    const result = withCaptures(dir);
    expect(result.ok).toBe(false);
    const row = dynamic(result).rows.find((r) => r.id === "M7CAP-N-QUERY-COUNT")!;
    expect(row.pass).toBe(false);
    expect(row.detail).toContain("M7CAP-01 raised on the benign twin (observed 9 against 3)");
    expect(result.problems.some((p) => p.startsWith("M7/dynamic/capacity-recorded-captures: noisy benign twin(s): M7CAP-N-QUERY-COUNT")), result.problems.join("\n")).toBe(true);
    expect(dynamic(result).confusion).toMatchObject({ fp: 1, tn: 6 });
    // The three other twins scored in the same healthy run still hold.
    expect(dynamic(result).rows.filter((r) => !r.pass).map((r) => r.id)).toEqual(["M7CAP-N-QUERY-COUNT"]);
  });

  it("fails a twin that was not judged, a twin under another budget, an unlabelled finding, and a positive with no twin", () => {
    // Not judged: the pool observer's readings are gone, so the twin has no verdict and its silence proves nothing.
    const unread = editedCaptures("pool-healthy", (file) => {
      const pool = (file("pool.json") as { pool: { readings: unknown[] } }).pool;
      pool.readings = [];
    });
    const dark = scoreM7CapacityCorpus({ capturesDir: unread });
    expect(dark.rows.find((r) => r.id === "M7CAP-N-POOL-WAITING")).toMatchObject({ pass: false });
    expect(dark.rows.find((r) => r.id === "M7CAP-N-POOL-WAITING")!.detail).toContain("not judged (verdict not-assessed)");

    // Another budget: the twin's ceiling is not the positive's, so it does not discriminate.
    const looser = editedCaptures("healthy", (file) => {
      (file("contract.json") as { evidence: { budgets: { latencyMs: { p95: number } }[] } }).evidence.budgets[0]!.latencyMs.p95 = 5_000;
    });
    expect(scoreM7CapacityCorpus({ capturesDir: looser }).problems.join("\n")).toContain("M7CAP-N-ROUTE-P95: is not a discriminating twin of M7CAP-P-SLOW-ROUTE-P95");

    // An over-budget finding no row claims is named, and a positive whose twin is dropped is recall only.
    const unlabelled = scoreM7CapacityCorpus({ corpus: M7_CAPACITY_CORPUS.filter((r) => r.id !== "M7CAP-P-STARVED-ROUTE-THROUGHPUT" && r.twinOf !== "M7CAP-P-STARVED-ROUTE-THROUGHPUT") });
    expect(unlabelled.problems.join("\n")).toContain("capture slow-route: 1 over-budget finding(s) no row labels (GET /orders (measure): throughput over the contract's budget)");
    const untwinned = scoreM7CapacityCorpus({ corpus: M7_CAPACITY_CORPUS.filter((r) => r.id !== "M7CAP-N-ERROR-RATE") });
    expect(untwinned.problems).toContain("M7CAP-P-FAILING-ROUTE: no benign twin — a positive with no twin contributes to recall only");
  });

  it("scores a capture that does not read as failing rows, never as a smaller population", () => {
    const dir = editedCaptures("pool-exhausted", (file) => {
      file("evidence.json").schema = "harvey-capacity-evidence/0";
    });
    const result = withCaptures(dir);
    const o = dynamic(result);
    expect(o.population).toEqual({ positives: 7, negatives: 7, liveNotScored: 0, noRuleGaps: 0 });
    expect(o.rows.filter((r) => !r.pass).map((r) => r.id).sort()).toEqual(["M7CAP-P-POOL-SATURATED", "M7CAP-P-POOL-WAITING"]);
    // Their twins are in another capture and still read within budget, but with no positive verdict beside them they pair with nothing.
    expect(result.problems.some((p) => p.includes("M7CAP-N-POOL-WAITING: is not a discriminating twin of M7CAP-P-POOL-WAITING"))).toBe(true);
    expect(result.problems.some((p) => p.includes("capture pool-exhausted: not readable as capacity evidence at this revision"))).toBe(true);
  });
});

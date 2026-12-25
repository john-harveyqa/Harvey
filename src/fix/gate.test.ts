// #883 fix-verification gate. The load-bearing invariant: a finding is NOT reported resolved —
// and its ticket is never planned for closing — until the detector that produced it actually
// stops firing on a re-run. Proven against the REAL planted calibration class (M5 unused-param,
// same fixture discipline as detector-rerun.test.ts), not a stub.

import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { findingMarker } from "../trackers/findings-to-tickets.js";
import { planWriteback } from "../trackers/verify-writeback.js";
import type { DetectorRun } from "./verify.js";
import { runGate, type GateReport } from "./gate.js";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const PLANTED = "app/api/ar-cors-reflected-safe/route.ts";

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(rel: string, body: string): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-gate-"));
  created.push(dir);
  mkdirSync(dirname(join(dir, rel)), { recursive: true });
  writeFileSync(join(dir, rel), body);
  return dir;
}

function finding(o: Partial<Finding> = {}): Finding {
  return {
    id: "F-07", title: "Unused parameter", severity: "Low", confidence: "Confirmed",
    category: "Maintainability", taxonomy: "M5 — Unused parameter", location: `${PLANTED}:8`,
    status: "Open", evidence: "GET(request: Request) never reads request", impact: "dead surface",
    fix: "drop the unused parameter", value: 3, ease: 5, safety: 5, ...o,
  };
}

const firedRun = (output = "still firing"): DetectorRun => ({ detectorId: "d", fired: true, output });
const cleanRun = (output = "clean"): DetectorRun => ({ detectorId: "d", fired: false, output });

describe("runGate — a fix is not closed until the re-audit stops detecting it", async () => {
  const planted = readFileSync(join(REPO_ROOT, "targets/calibration", PLANTED), "utf8");

  it("reports persistent (NOT resolved) while the detector still fires, and plans no ticket close", async () => {
    const dir = scratch(PLANTED, planted); // "fix" claimed but nothing changed
    const report = await runGate([finding()], dir);
    expect(report.results[0]?.status).toBe("persistent");
    expect(report.counts).toEqual({ resolved: 0, persistent: 1, regressed: 0, unverifiable: 0 });
    const plan = planWriteback(report);
    expect(plan[0]?.intent).toBe("none"); // fail-loud core: an unverified fix is never closed
    expect(plan[0]?.reason).toContain("still detected");
  });

  it("reports resolved only once the detector no longer fires, and plans the close", async () => {
    const fixed = planted.replace("export async function GET(request: Request) {", "export async function GET() {");
    expect(fixed).not.toEqual(planted);
    const dir = scratch(PLANTED, fixed);
    const report = await runGate([finding()], dir);
    expect(report.results[0]?.status).toBe("resolved");
    expect(planWriteback(report)[0]?.intent).toBe("closed");
  });

  it("reports unverifiable — never resolved — for a taxonomy with no resolver of any kind, and never closes its ticket", async () => {
    // Not an AST-engine prefix, not a harvey-* rule id, and not shaped like a registry-pack check_id
    // (src/fix/detector-rerun.ts's REGISTRY_RULE_SHAPE) — no resolver exists for this taxonomy at all.
    const dir = scratch(PLANTED, planted);
    const f = finding({ taxonomy: "M5 — A taxonomy no producer emits", location: "pages/api/redirect.js:9" });
    const report = await runGate([f], dir);
    expect(report.results[0]?.status).toBe("unverifiable");
    expect(report.results[0]?.detail).toContain("no detector re-run resolver");
    const plan = planWriteback(report);
    expect(plan[0]?.intent).toBe("none");
    expect(plan[0]?.reason).toContain("never closed on faith");
  });

  // #1365: a registry-pack rule (`p/*`) is re-verified only against the original scan's rule bytes.
  // The shipping gate with no snapshot binding must not fall back to a live fetch: unverifiable,
  // its ticket untouched. With a binding, a missing file is still checked before any semgrep run.
  it("a registry-pack finding with no original rule-pack snapshot is unverifiable, NOT resolved", async () => {
    const dir = scratch(PLANTED, planted);
    const f = finding({ taxonomy: "javascript.browser.security.open-redirect.js-open-redirect", location: "pages/api/redirect.js:9" });
    const report = await runGate([f], dir);
    expect(report.results[0]?.status).toBe("unverifiable");
    expect(report.results[0]?.detail).toContain("were not supplied");
    expect(planWriteback(report)[0]?.intent).toBe("none");
  });

  it("carries a registry replay's two-sided receipt onto the gate result (#1365)", async () => {
    const dir = scratch(PLANTED, planted);
    const side = { file: "components/Nav.jsx", sha256: "a".repeat(64), status: "scanned" as const, native: { results: [], errors: [] } };
    const receipt = { snapshotIdentity: "b".repeat(64), semgrepVersion: "1.164.0", before: { ...side, hitLines: [10] }, after: { ...side, hitLines: [] } };
    const report = await runGate([finding({ taxonomy: "javascript.browser.security.open-redirect.js-open-redirect" })], dir, {
      rerun: () => ({ detectorId: "x", fired: false, output: "clean", receipt }),
    });
    expect(report.results[0]?.status).toBe("resolved");
    expect(report.results[0]?.receipt).toEqual(receipt);
  });

  it("a registry-pack finding whose file is gone from the checkout is unverifiable, NOT resolved, with no semgrep call", async () => {
    const dir = scratch(PLANTED, planted);
    const f = finding({ taxonomy: "javascript.browser.security.open-redirect.js-open-redirect", location: "components/Gone.jsx:9" });
    const report = await runGate([f], dir, { registry: { snapshot: {} as never, baselineDir: dir } });
    expect(report.results[0]?.status).toBe("unverifiable");
    expect(report.results[0]?.detail).toContain("does not exist");
    expect(planWriteback(report)[0]?.intent).toBe("none");
  });

  it("a harvey-* finding whose file is gone from the checkout is unverifiable, NOT resolved (#1012)", async () => {
    // The failure mode the semgrep resolver must not have: a deleted/moved file makes the rule match
    // nothing. That is an unscanned file, not a fixed bug — the ticket stays open with the reason.
    const dir = scratch(PLANTED, planted);
    const f = finding({ taxonomy: "harvey-open-redirect", location: "pages/api/redirect.js:18" });
    const report = await runGate([f], dir);
    expect(report.results[0]?.status).toBe("unverifiable");
    expect(report.results[0]?.detail).toContain("does not exist");
    expect(planWriteback(report)[0]?.intent).toBe("none");
  });

  it("stamps each result with the ticket marker findings-to-tickets filed under, per engagement namespace", async () => {
    const dir = scratch(PLANTED, planted);
    const report = await runGate([finding()], dir, { engagement: "acme-q3" });
    expect(report.results[0]?.marker).toBe(findingMarker(finding(), "acme-q3"));
    expect(report.engagement).toBe("acme-q3");
  });

  it("reuses history and marker identity across root, separator, dot, and symlink spellings without folding case", async () => {
    const dir = scratch("src/a.ts", "export {}\n");
    symlinkSync("src/a.ts", join(dir, "alias.ts"));
    const priorFinding = finding({ location: "./src//a.ts:7" });
    const prior = await runGate([priorFinding], dir, {
      rerun: () => cleanRun(), sources: [], caseSensitive: true,
    });
    const equivalent = ["./src/./a.ts:19", join(dir, "src", "a.ts") + ":23", "alias.ts#L42"];
    for (const location of equivalent) {
      const next = await runGate([finding({ id: "F-new", location })], dir, {
        prior, rerun: () => firedRun(), sources: [], caseSensitive: true,
      });
      expect(next.results[0]?.status).toBe("regressed");
      expect(next.results[0]?.identity).toBe(prior.results[0]?.identity);
      expect(next.results[0]?.marker).toBe(prior.results[0]?.marker);
    }

    // GitLab #1471: a backslash is part of a file name, so this is another file with no history of its own.
    const literalName = await runGate([finding({ id: "F-new", location: "src\\a.ts:19" })], dir, {
      prior, rerun: () => firedRun(), sources: [], caseSensitive: true,
    });
    expect(literalName.results[0]?.identity).not.toBe(prior.results[0]?.identity);
    expect(literalName.results[0]?.marker).not.toBe(prior.results[0]?.marker);
    expect(literalName.results[0]).toMatchObject({ status: "persistent" });
    expect(literalName.results[0]?.previousStatus).toBeUndefined();

    const distinctCase = await runGate([finding({ location: "src/A.ts" })], dir, {
      prior: await runGate([finding({ location: "src/a.ts" })], dir, {
        rerun: () => cleanRun(), sources: [], caseSensitive: true,
      }),
      rerun: () => firedRun(), sources: [], caseSensitive: true,
    });
    expect(distinctCase.results[0]?.status).toBe("persistent");
    expect(distinctCase.results[0]?.previousStatus).toBeUndefined();
  });
});

describe("runGate — prior-run deltas (the accumulated re-audit)", async () => {
  it("classifies a previously-resolved finding that fires again as regressed, planned as a reopen", async () => {
    const f = finding();
    const dir = scratch("noop.ts", "export {};\n");
    const prior = await runGate([f], dir, { rerun: () => cleanRun() });
    expect(prior.results[0]?.status).toBe("resolved");

    const next = await runGate([f], dir, { prior, rerun: () => firedRun("fires again at app/api/ar-cors-reflected-safe/route.ts:8") });
    expect(next.results[0]?.status).toBe("regressed");
    expect(next.results[0]?.previousStatus).toBe("resolved");
    const plan = planWriteback(next);
    expect(plan[0]?.intent).toBe("reopened");
    expect(plan[0]?.comment).toContain("reintroduced");
  });

  it("matches prior results by stable identity, not positional id, so re-numbered findings still carry their history", async () => {
    const dir = scratch("noop.ts", "export {};\n");
    const prior = await runGate([finding({ id: "F-07" })], dir, { rerun: () => cleanRun() });
    // Same finding, re-numbered by a later run (ids reshuffle per run — #457).
    const next = await runGate([finding({ id: "F-42" })], dir, { prior, rerun: () => firedRun() });
    expect(next.results[0]?.status).toBe("regressed");
  });

  it("does not re-close a finding already verified resolved by the prior run", async () => {
    const f = finding();
    const dir = scratch("noop.ts", "export {};\n");
    const prior = await runGate([f], dir, { rerun: () => cleanRun() });
    const next = await runGate([f], dir, { prior, rerun: () => cleanRun() });
    expect(next.results[0]?.status).toBe("resolved");
    const plan = planWriteback(next);
    expect(plan[0]?.intent).toBe("none");
    expect(plan[0]?.reason).toContain("already verified resolved");
  });

  it("a persistent finding never becomes regressed without a prior resolved verification", async () => {
    const f = finding();
    const dir = scratch("noop.ts", "export {};\n");
    const prior = await runGate([f], dir, { rerun: () => firedRun() }); // persistent, never resolved
    const next = await runGate([f], dir, { prior, rerun: () => firedRun() });
    expect(next.results[0]?.status).toBe("persistent");
  });
});

// GitLab #1751. The prior record below is FROZEN text, as a gate report written before the per-class M2
// taxonomy (#1411) stored it; computing it with current code would hide the drift this guards.
describe("runGate: a prior record stored under a pre-#1411 identity (#1751)", () => {
  const url = "http://127.0.0.1:3000/api/coupon/redeem";
  const perClass = (): Finding => finding({
    id: "M2-APP-NO-RATE-LIMIT", category: "Dynamic pen-test (M2)", taxonomy: "M2 \u2014 App-route / NO-RATE-LIMIT", location: url, status: "Proven",
  });
  const frozenPrior = (status: "resolved" | "persistent"): GateReport => ({
    engagement: "harvey", targetDir: "/t", commit: "abc", generatedAt: "2026-10-01T00:00:00.000Z",
    counts: { resolved: 0, persistent: 0, regressed: 0, unverifiable: 0 },
    results: [{
      findingId: "M2-APP-NO-RATE-LIMIT", identity: "m2 \u2014 app-route / seam probe::http:/127.0.0.1/api/coupon/redeem", marker: "<!-- harvey-finding:ac2e6459a8e2 -->",
      title: "NO-RATE-LIMIT: proven by live app-route probe", taxonomy: "M2 \u2014 App-route / seam probe", location: url, status, detail: "d",
    }],
  });

  it("applies the recorded decision to the per-class successor: resolved then firing is regressed", async () => {
    const dir = scratch(PLANTED, "export {}\n");
    const next = await runGate([perClass()], dir, { prior: frozenPrior("resolved"), rerun: () => firedRun(), sources: [] });
    expect(next.results[0]?.previousStatus).toBe("resolved");
    expect(next.results[0]?.status).toBe("regressed");
  });

  it("a current-identity record still wins over the legacy one", async () => {
    const dir = scratch(PLANTED, "export {}\n");
    const first = await runGate([perClass()], dir, { rerun: () => firedRun(), sources: [] });
    const both: GateReport = { ...first, results: [...frozenPrior("resolved").results, ...first.results] };
    const next = await runGate([perClass()], dir, { prior: both, rerun: () => firedRun(), sources: [] });
    expect(next.results[0]?.previousStatus).toBe("persistent");
  });

  it("a finding with no legacy identity is unaffected by an unrelated legacy-shaped record", async () => {
    const dir = scratch(PLANTED, "export {}\n");
    const next = await runGate([finding({ location: url })], dir, { prior: frozenPrior("resolved"), rerun: () => firedRun(), sources: [] });
    expect(next.results[0]?.previousStatus).toBeUndefined();
  });
});

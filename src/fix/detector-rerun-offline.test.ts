// #1546: the "semgrep is not runnable here" branch of rerunDetector, in a venue that ACTUALLY RUNS.
//
// Both assertions below existed already, as `it.skipIf(SEMGREP_PRESENT)` cases inside
// src/fix/detector-rerun.test.ts — a heavy-CLI-only file. Heavy CLI jobs install the mechanical
// binaries, so `SEMGREP_PRESENT` is true there and both skipped; they also skipped on any dev
// machine with semgrep installed. Net effect: `rerunDetector`'s notRun composition, including the
// registry-pack-specific reason #1368 added, was executed by NO automated venue at all.
//
// That is the coverage guard's own doctrine turned inward. A `notRun` that silently becomes a
// `resolved` tells a client their finding was fixed when nothing was measured, so the branch that
// prevents it is exactly the branch that must be watched.
//
// The skip is replaced by a module-level ENOENT fake for `semgrep` — the approach
// src/scan/semgrep.test.ts already uses and which runs in the light suite on every PR. It is
// deterministic and binary-independent, so the result no longer depends on what the runner happens
// to have installed. What it does NOT cover, stated rather than left to be discovered: a semgrep
// that IS present and fails for some other reason (a live network outage on the registry fetch).
// That path is the same `execFile` error branch with a different message, and MEASURED
// 2026-07-30 in #1368, forcing a real network failure through a dead proxy took 96s — an unusable
// test time, which is why the ENOENT shape is the one exercised here.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import type { ValidatedSemgrepRegistryInput } from "../semgrep-registry-input.js";
import type { SemgrepPackReceipt } from "../corpus-mechanical-readiness.js";
import { ProducerReplay, registryReplayFromFlags, rerunDetector } from "./detector-rerun.js";
import { detectorHalfClean } from "./verify.js";

// #1365: a test may script semgrep's stdout per invocation (keyed on its argv) to drive the replay's
// receipt deterministically; unscripted, semgrep is absent (ENOENT), as #1546 requires.
const fakeSemgrep = vi.hoisted(() => ({ respond: undefined as undefined | ((args: string[]) => string) }));

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    execFile: vi.fn((bin: string, args: string[], opts: unknown, callback: (err: Error | null, stdout: string, stderr: string) => void) => {
      if (bin === "semgrep" && fakeSemgrep.respond) {
        const stdout = fakeSemgrep.respond(args);
        queueMicrotask(() => callback(null, stdout, ""));
        return {} as never;
      }
      if (bin === "semgrep") {
        const err = new Error("spawn semgrep ENOENT") as NodeJS.ErrnoException;
        err.code = "ENOENT";
        queueMicrotask(() => callback(err, "", ""));
        return {} as never;
      }
      return actual.execFile(bin as never, args as never, opts as never, callback as never);
    }),
    execFileSync: vi.fn((bin: string, args: string[], opts?: unknown) => {
      if (bin === "semgrep") {
        const err = new Error("spawnSync semgrep ENOENT") as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      }
      return actual.execFileSync(bin, args, opts as never);
    }),
  };
});

const created: string[] = [];
afterEach(() => {
  fakeSemgrep.respond = undefined;
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(rel: string, body: string): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-rerun-offline-"));
  created.push(dir);
  mkdirSync(dirname(join(dir, rel)), { recursive: true });
  writeFileSync(join(dir, rel), body);
  return dir;
}

const finding = (o: Partial<Finding>): Finding => ({
  id: "F", title: "t", severity: "Medium", confidence: "Confirmed", category: "Next.js/web footgun",
  taxonomy: "x", location: "x:1", status: "Open", evidence: "e", impact: "i", fix: "f",
  precisionTier: "high", value: 3, ease: 3, safety: 3, ...o,
});

// The source bodies are irrelevant — semgrep never runs. The FILE must exist, because rerunDetector
// returns a different (also correct) notRun for a missing file, and a test that passed through the
// wrong branch would be asserting the right string for the wrong reason.
const HARVEY_RULE = "harvey-open-redirect";
const REGISTRY_RULE = "javascript.browser.security.open-redirect.js-open-redirect";
const NAV = "components/LocationNav.jsx";
const registryFinding = () => finding({ taxonomy: REGISTRY_RULE, confidence: "Review", location: `${NAV}:1` });
const registryTree = () => scratch(NAV, 'export default () => { window.location = new URLSearchParams(location.search).get("to"); };\n');
const RECEIPT_PATH = new URL("../scan/__fixtures__/dry-run-semgrep-registry-receipt.json", import.meta.url).pathname;

// The committed dry-run receipt is a real, complete six-pack snapshot. It is wrapped without the
// semgrep-backed loader (that loader shells out to semgrep, which this file fakes as absent).
function recordedSnapshot(mutate?: (receipt: SemgrepPackReceipt) => void): ValidatedSemgrepRegistryInput {
  const receipt = JSON.parse(readFileSync(RECEIPT_PATH, "utf8")) as SemgrepPackReceipt;
  mutate?.(receipt);
  return { source: { kind: "receipt-carrier", path: RECEIPT_PATH, sha256: "0".repeat(64) }, directory: dirname(RECEIPT_PATH), identity: receipt.aggregateSha256, files: [], receipt };
}

describe("rerunDetector is notRun, never clean, when semgrep is not runnable (#1546)", async () => {
  it("a harvey-* rule reports semgrep's absence rather than an unearned clean", async () => {
    const dir = scratch("pages/api/redirect.js", "export default function handler(req, res) { res.redirect(302, req.query.u); }\n");
    const run = await rerunDetector(finding({ taxonomy: HARVEY_RULE, location: "pages/api/redirect.js:1" }), dir);
    expect(run.notRun).toContain("semgrep not found on PATH");
    expect(run.fired).toBe(false);
    // The half that matters commercially: a notRun must never satisfy the detector half of green.
    expect(detectorHalfClean(run)).toBe(false);
  });

  it("a registry-pack rule reports the REGISTRY-SPECIFIC reason, not just the shared failure", async () => {
    const run = await rerunDetector(registryFinding(), registryTree(), undefined, { registry: { snapshot: recordedSnapshot(), baselineDir: registryTree() } });
    expect(run.notRun).toContain("semgrep not found on PATH");
    // #1368's widened reason. Asserting only the shared "semgrep not found" half would pass with the
    // registry branch deleted, which is the coverage this file exists to add.
    expect(run.notRun).toContain("registry-pack rule");
    expect(run.notRun).toContain(REGISTRY_RULE);
    expect(detectorHalfClean(run)).toBe(false);
    // #1365: the failed BASELINE side is a receipt, not only reason text.
    expect(run.receipt?.before).toMatchObject({ file: NAV, status: "semgrep-run-incomplete", failure: expect.stringContaining("semgrep not found on PATH"), native: {} });
    expect(run.receipt?.after.status).toBe("semgrep-run-incomplete");
  });

  it("NEGATIVE CONTROL: a detector that needs no binary still runs to a real verdict under the same mock", async () => {
    // Proves the mock is scoped to semgrep and has not simply broken every re-run into notRun —
    // without this, both assertions above would pass for a reason that has nothing to do with them.
    const dir = scratch("app/api/x/route.ts", "export async function GET(request: Request) {\n  return new Response('ok');\n}\n");
    const run = await rerunDetector(finding({ taxonomy: "M5 — Unused parameter", location: "app/api/x/route.ts:1", severity: "Low" }), dir);
    expect(run.notRun).toBeUndefined();
    expect(run.fired).toBe(true);
  });
});

// #1365: a registry-pack finding is re-verified only against the ORIGINAL scan's rule bytes, on both
// the pre-fix baseline and the fixed tree. Every way that binding can be missing or broken is a
// stated notRun — none of these ever reaches semgrep, so none can become a live-fetch clean.
describe("registry-pack re-verification is bound to the original rule bytes (#1365)", () => {
  it("is notRun, naming the missing binding, when no snapshot or baseline was supplied", async () => {
    const run = await rerunDetector(registryFinding(), registryTree());
    expect(run.notRun).toContain("were not supplied");
    expect(run.notRun).toContain("upstream rule change");
    expect(detectorHalfClean(run)).toBe(false);
  });

  it("carries the client-legible reason a supplied snapshot was refused", async () => {
    const run = await rerunDetector(registryFinding(), registryTree(), undefined, { registry: { unavailable: "the supplied Semgrep rule-pack snapshot is sha256:aa, not the recorded sha256:bb" } });
    expect(run.notRun).toContain("not the recorded sha256:bb");
    expect(detectorHalfClean(run)).toBe(false);
  });

  it.each([
    ["corrupt rule bytes", (r: SemgrepPackReceipt) => { r.files[0]!.bodyBase64 = Buffer.from("rules: []\n").toString("base64"); }],
    ["a mismatched aggregate identity", (r: SemgrepPackReceipt) => { r.aggregateSha256 = "f".repeat(64); }],
  ])("refuses a snapshot with %s before running anything", async (_label, mutate) => {
    const run = await rerunDetector(registryFinding(), registryTree(), undefined, { registry: { snapshot: recordedSnapshot(mutate), baselineDir: registryTree() } });
    expect(run.notRun).toContain("failed validation");
    expect(detectorHalfClean(run)).toBe(false);
  });

  it("is notRun when the pre-fix baseline lacks the finding's file", async () => {
    const run = await rerunDetector(registryFinding(), registryTree(), undefined, { registry: { snapshot: recordedSnapshot(), baselineDir: scratch("other.js", "") } });
    expect(run.notRun).toContain("pre-fix baseline");
    expect(detectorHalfClean(run)).toBe(false);
  });
});

// #1365 criterion 2: both replayed sides keep semgrep's NATIVE result and their parse/failure status,
// a failed baseline included. semgrep is scripted per scanning root, so the assertions read exactly
// what "semgrep" printed — including fields (fingerprint, lines, is_ignored, spans) the typed
// projection never names, which is what distinguishes a preserved envelope from a re-derived one.
describe("registry replay receipt preserves each side's native semgrep result and status (#1365)", () => {
  const hit = (abs: string) => ({
    check_id: REGISTRY_RULE, path: abs, start: { line: 1, col: 24, offset: 23 }, end: { line: 1, col: 90, offset: 89 },
    extra: { message: "open redirect", severity: "WARNING", lines: "window.location = new URLSearchParams(location.search).get(\"to\")", fingerprint: "requires login", is_ignored: false, metadata: { cwe: ["CWE-601"] } },
  });
  const envelope = (abs: string, o: Record<string, unknown>) => JSON.stringify({ version: "1.164.0", results: [], errors: [], paths: { scanned: [abs] }, skipped_rules: [], ...o });
  // GitLab #2422: semgrep scans a copy of the one file, never the tree it came from. The side is the tree whose file the
  // copy holds; semgrep prints the copy's paths, and the receipt names that tree's paths again, so each side scripts
  // its output against its own tree and the copy's root is put in what "semgrep" prints.
  function script(sides: Record<string, (abs: string) => string>): void {
    fakeSemgrep.respond = (args) => {
      if (args[0] === "--version") return "1.164.0\n";
      const copy = args.at(-1)!;
      const rel = args[args.indexOf("--include") + 1]!;
      expect(Object.keys(sides)).not.toContain(copy);
      const root = Object.keys(sides).find((tree) => readFileSync(join(tree, rel), "utf8") === readFileSync(join(copy, rel), "utf8"))!;
      return sides[root]!(join(root, rel)).replaceAll(root, copy);
    };
  }

  it("records both sides' native envelopes verbatim on a resolved replay", async () => {
    const baseline = registryTree();
    const fixed = scratch(NAV, 'export default () => { window.location = "/"; };\n');
    const outputs: Record<string, string> = {};
    script({
      [baseline]: (abs) => (outputs.before = envelope(abs, { results: [hit(abs)] })),
      [fixed]: (abs) => (outputs.after = envelope(abs, {})),
    });
    const run = await rerunDetector(registryFinding(), fixed, undefined, { registry: { snapshot: recordedSnapshot(), baselineDir: baseline } });
    expect(run.notRun).toBeUndefined();
    expect(run.fired).toBe(false);
    expect(run.receipt?.semgrepVersion).toBe("1.164.0");
    expect(run.receipt?.before).toMatchObject({ file: NAV, status: "scanned", hitLines: [1] });
    expect(run.receipt?.before.native).toEqual(JSON.parse(outputs.before!));
    expect(run.receipt?.after).toMatchObject({ file: NAV, status: "scanned", hitLines: [] });
    expect(run.receipt?.after.native).toEqual(JSON.parse(outputs.after!));
    expect(run.receipt?.before.failure).toBeUndefined();
  });

  it("keeps a FAILED baseline side as a receipt — status, semgrep's message and its native errors", async () => {
    const baseline = registryTree();
    const fixed = scratch(NAV, 'export default () => { window.location = "/"; };\n');
    const outputs: Record<string, string> = {};
    script({
      [baseline]: (abs) => (outputs.before = envelope(abs, {
        paths: { scanned: [] },
        errors: [{ code: 3, level: "warn", type: ["PartialParsing", [{ path: abs }]], message: "Syntax error at line 1: unexpected token", path: abs, spans: [{ file: abs, start: { line: 1, col: 5 } }] }],
      })),
      [fixed]: (abs) => (outputs.after = envelope(abs, {})),
    });
    const run = await rerunDetector(registryFinding(), fixed, undefined, { registry: { snapshot: recordedSnapshot(), baselineDir: baseline } });
    expect(run.notRun).toContain("pre-fix baseline");
    expect(detectorHalfClean(run)).toBe(false);
    expect(run.receipt?.before).toMatchObject({ file: NAV, status: "file-unparseable", failure: expect.stringContaining("Syntax error at line 1"), hitLines: [] });
    expect(run.receipt?.before.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(run.receipt?.before.native).toEqual(JSON.parse(outputs.before!));
    expect(run.receipt?.after).toMatchObject({ status: "scanned", native: JSON.parse(outputs.after!) });
  });

  it("names an unparseable envelope as its own status, distinct from semgrep never completing", async () => {
    const baseline = registryTree();
    const fixed = scratch(NAV, 'export default () => { window.location = "/"; };\n');
    script({ [baseline]: () => "<ERROR: missing output>", [fixed]: (abs) => envelope(abs, {}) });
    const run = await rerunDetector(registryFinding(), fixed, undefined, { registry: { snapshot: recordedSnapshot(), baselineDir: baseline } });
    expect(run.notRun).toContain("pre-fix baseline");
    expect(run.receipt?.before).toMatchObject({ status: "envelope-unparseable", native: {} });
  });
});

describe("registryReplayFromFlags turns every unusable binding into a stated reason (#1365)", () => {
  it("leaves the binding absent when no registry flag was given", () => {
    expect(registryReplayFromFlags(undefined, undefined, undefined)).toBeUndefined();
  });

  it("refuses a partial set of flags", () => {
    expect(registryReplayFromFlags("/snapshot", undefined, "/baseline")).toEqual({ unavailable: expect.stringContaining("only some were supplied") });
  });

  it("refuses a snapshot directory that cannot be admitted", () => {
    const missing = join(tmpdir(), "harvey-no-such-registry-snapshot");
    expect(registryReplayFromFlags(missing, "a".repeat(64), "/baseline")).toEqual({ unavailable: expect.stringContaining("could not be admitted") });
  });
});

// A producer replay that throws is the one path where "no finding came back" is a lie: nothing ran.
// The catch must turn the throw into an unverifiable row naming the producer and the error, never a
// clean one (and never let the exception escape and abort the whole gate run).
describe("rerunDetector — a producer replay that throws is unverifiable, never clean", () => {
  class ExplodingReplay extends ProducerReplay {
    override run(): never {
      throw new Error("parser exploded");
    }
  }
  const emptyCatch = (): Finding => ({
    id: "M5EXC-01", title: "Empty catch", severity: "Low", confidence: "Confirmed", category: "Maintainability",
    taxonomy: "M5 — Empty catch", location: "src/a.ts:3", status: "Open", evidence: "empty catch", impact: "swallowed", fix: "handle it", value: 3, ease: 5, safety: 5,
  });

  it("returns a notRun naming the producer, the target and the error", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-replay-throws-"));
    try {
      writeFileSync(join(dir, "a.ts"), "export const a = 1;\n");
      const run = await rerunDetector(emptyCatch(), dir, undefined, { replay: new ExplodingReplay(dir) });
      expect(run.notRun).toContain("producer m5-exception-flow could not be re-run");
      expect(run.notRun).toContain("parser exploded");
      expect(run.notRun).not.toContain("no detector re-run resolver"); // one sentence, not two contradictory ones
      expect(run.fired).toBe(false);
      expect(detectorHalfClean(run)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("rerunDetector — a withheld disclosure row states one coherent reason", () => {
  it("names the producer that withholds it and does not also claim there is no resolver", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-withheld-"));
    try {
      const f: Finding = {
        id: "COV-1", title: "Source coverage", severity: "Info", confidence: "N/A", category: "Coverage",
        taxonomy: "Coverage — some external tool finding", location: "(repo-wide)", status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 1, safety: 5,
      };
      const run = await rerunDetector(f, dir);
      expect(run.notRun).toContain("producer path-scope-disclosure");
      expect(run.notRun).toContain("the ticket stays open until a re-audit");
      expect(run.notRun).not.toContain("no detector re-run resolver");
      expect(detectorHalfClean(run)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

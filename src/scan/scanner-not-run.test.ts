import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import type { Finding } from "../findings.js";
import { haltIfScannerDidNotRun, SCANNER_NOT_RUN_IDS, scannerNotRunRows, untrustedCredentialTesting } from "./scanner-not-run.js";
import { credentialTestingCheckFinding } from "./secrets.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

const row = (id: string, evidence = "e"): Finding => ({
  id, title: id, severity: "Info", confidence: "N/A", category: "c", taxonomy: "t", location: "(repo-wide)", status: "Open", evidence, impact: "", fix: "", value: 1, ease: 1, safety: 1,
});

describe("scannerNotRunRows (GitLab #1655)", () => {
  it.each(SCANNER_NOT_RUN_IDS)("flags %s", (id) => {
    expect(scannerNotRunRows([row("OTHER-1"), row(id)]).map((f) => f.id)).toEqual([id]);
  });

  it("names the three scanners whose absence the dry-run already refuses", () => {
    expect([...SCANNER_NOT_RUN_IDS].sort()).toEqual(["SEC-GL-00", "SEC-TH-00", "SEM-00"]);
  });

  it("does not flag scope or coverage disclosures that share the -00 suffix, nor real findings", () => {
    expect(scannerNotRunRows([row("SEM-ERR-00"), row("M1-LANG-00"), row("SUP-SCOPE-00"), row("M1-AUTH-1")])).toEqual([]);
    expect(scannerNotRunRows([])).toEqual([]);
  });
});

describe("untrustedCredentialTesting (GitLab#3519)", () => {
  it("names the machine, not a detector, for the row the scan emits, and nothing without it", () => {
    const untrusted = credentialTestingCheckFinding({ accepted: ["Gitlab"], incomplete: [] }, [], ["Gitlab"])!;
    expect(untrustedCredentialTesting([row("OTHER-1"), untrusted])).toMatch(/^ENVIRONMENTAL: this host's credential verification is untrustworthy.*made-up Gitlab credential/);
    expect(untrustedCredentialTesting([row("SEC-TH-00"), row("SEC-TH-source-1")])).toBeUndefined();
    expect(scannerNotRunRows([untrusted])).toEqual([]);
  });
});

describe("haltIfScannerDidNotRun", () => {
  it("exits 2 naming the row and the gate, and prints nothing when every scanner ran", () => {
    const exit = vi.spyOn(process, "exit").mockImplementation((() => { throw new Error("exit"); }) as never);
    const err = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      expect(() => haltIfScannerDidNotRun([row("SEC-GL-00", "gitleaks missing")], "some-gate", "slug-a")).toThrow("exit");
      expect(exit).toHaveBeenCalledWith(2);
      const out = err.mock.calls.flat().join("\n");
      expect(out).toContain("THE SCAN DID NOT RUN (slug-a)");
      expect(out).toContain("some-gate measured nothing");
      expect(out).toContain("SEC-GL-00: gitleaks missing");
      exit.mockClear();
      err.mockClear();
      haltIfScannerDidNotRun([row("M1-AUTH-1")], "some-gate");
      expect(exit).not.toHaveBeenCalled();
      expect(err).not.toHaveBeenCalled();
    } finally {
      exit.mockRestore();
      err.mockRestore();
    }
  });
});

// GitLab #1655 criterion 2: a discovery ratchet, so a new scored gate does not repeat the #1475 shape
// (scoring a pass that never ran). Every CLI that runs the mechanical scan must be classified here;
// a gate that SCORES must route through the shared helper, and a CLI that merely delivers must say why
// it does not. An unclassified CLI fails, so adding one forces the question.
const SCORED_GATES = ["active-exploit-fixture-check", "corpus-drift", "validate-calibration", "validate-free-recall", "validate-source-recall"];
const OTHER_MECHANICAL_CLIS: Record<string, string> = {
  "dry-run": "refuses the same rows through scannerNotRunRows and throws before publishing an artifact",
  "quick-scan": "delivers the scan to a client; the SEM-00 row is the correct deliverable there",
  "quick-scan-test-support": "test support for quick-scan",
  "replay-current-mechanical": "replays a recorded execution artifact; scores nothing",
  "scan": "delivers the scan to a client; the SEM-00 row is the correct deliverable there",
  "validate-secbench": "runs semgrep itself and halts through its own semgrepOrDie",
};
const cliDir = join(REPO_ROOT, "src", "cli");
const source = (name: string): string => readFileSync(join(cliDir, `${name}.ts`), "utf8");
const cliNames = (): string[] => readNamesSafe(cliDir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts")).map((f) => f.slice(0, -3));

describe("every scored gate refuses a scanner that did not run (GitLab #1655)", () => {
  it.each(SCORED_GATES)("%s calls the shared helper", (name) => {
    expect(source(name)).toMatch(/haltIfScannerDidNotRun\(/);
  });

  it("classifies every CLI that runs the mechanical scan", () => {
    const runsScan = cliNames().filter((n) => /runMechanicalScan(Detailed)?\(|quick-scan\.ts/.test(source(n)));
    const unclassified = runsScan.filter((n) => !SCORED_GATES.includes(n) && !(n in OTHER_MECHANICAL_CLIS));
    expect(unclassified, "a CLI that runs the mechanical scan must be a scored gate (calling haltIfScannerDidNotRun) or carry a reason in OTHER_MECHANICAL_CLIS").toEqual([]);
    for (const n of SCORED_GATES) expect(runsScan, `${n} no longer runs the mechanical scan; drop it from SCORED_GATES`).toContain(n);
  });

  it("dry-run keeps using the shared row list", () => {
    expect(source("dry-run")).toMatch(/scannerNotRunRows\(/);
  });
});

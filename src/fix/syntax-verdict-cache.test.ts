// GitLab #1621: several findings usually share one file, and each replay used to start its own
// checker process for it. One ProducerReplay must run the language checker once per file.
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, expect, it } from "vitest";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { runRegisteredMechanicalDetectors } from "../scan/mechanical-detector-registry.js";
import { ProducerReplay, rerunDetector } from "./detector-rerun.js";

const root = mkdtempSync(join(tmpdir(), "harvey-syntax-cache-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const originalPath = process.env.PATH;
afterEach(() => {
  process.env.PATH = originalPath;
});

const plant = (name: string, source: string): string => {
  const target = join(root, name);
  mkdirSync(join(target, "pkg"), { recursive: true });
  writeFileSync(join(target, "pkg", "lib.go"), source);
  return target;
};

it("runs the language checker once for two findings on the same file", async () => {
  const unfixed = plant("unfixed", 'package lib\n\nfunc A() error {\n\tpanic("a")\n}\n\nfunc B() error {\n\tpanic("b")\n}\n');
  const context = new MechanicalScanContext(unfixed);
  const findings = (() => {
    try {
      return runRegisteredMechanicalDetectors(context, {}).findings.filter((f) => /^M5 — Go library/.test(f.taxonomy) && f.location.startsWith("pkg/lib.go:"));
    } finally {
      context.dispose();
    }
  })();
  expect(findings.length).toBeGreaterThanOrEqual(2);

  const log = join(root, "gofmt.log");
  const bin = join(root, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "gofmt"), `#!/bin/sh\necho run >> "${log}"\nexit 0\n`);
  chmodSync(join(bin, "gofmt"), 0o755);
  process.env.PATH = bin;

  const fixed = plant("fixed", 'package lib\n\nimport "errors"\n\nfunc A() error {\n\treturn errors.New("a")\n}\n');
  const replay = new ProducerReplay(fixed);
  try {
    for (const finding of findings) expect((await rerunDetector(finding, fixed, undefined, { replay })).notRun, finding.location).toBeUndefined();
  } finally {
    replay.dispose();
  }
  expect(readFileSync(log, "utf8").trim().split("\n")).toEqual(["run"]);
});

// GitLab #3421: the command named as the source of the effectiveness figures prints and emits no rate
// that a one-sided row did not measure. Runs the real command.

import { execFile } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { buildEffectivenessSection } from "../effectiveness-report.js";
import { formatRowRates, type EffectivenessResult, type ScoredObservation } from "../effectiveness-result.js";
import { cleanCiEnv } from "./ci-context-test-support.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const cli = join(root, "src/cli/effectiveness-result.ts");

const run = (args: readonly string[]): Promise<string> =>
  new Promise((done, fail) => {
    execFile(process.execPath, ["--import", "tsx", cli, ...args], { cwd: root, env: cleanCiEnv(), timeout: 60_000, maxBuffer: 32 * 1024 * 1024 }, (error, stdout, stderr) =>
      error ? fail(new Error(`${error.message}\n${stderr}\n${stdout.slice(-2000)}`)) : done(stdout),
    );
  });

describe("tools/harvey-tsx src/cli/effectiveness-result.ts on one-sided rows (GitLab #3421)", () => {
  let text: string;
  let json: string;
  let scored: ScoredObservation[];
  beforeAll(async () => {
    [text, json] = await Promise.all([run([]), run(["--json"])]);
    scored = (JSON.parse(json) as EffectivenessResult).observations.filter((o): o is ScoredObservation => o.state === "scored");
  }, 90_000);

  const block = (id: string): string => new RegExp(`^  SCORED {8}${id}\\n(?: {16}.*\\n)+`, "m").exec(`${text}\n`)?.[0] ?? "";

  it("prints recall, no precision, and the recorded reason for every row with zero negatives", () => {
    const zeroNegatives = scored.filter((o) => o.population.negatives === 0);
    expect(zeroNegatives.map((o) => o.module)).toEqual(expect.arrayContaining(["M1", "M6", "M7"]));
    for (const o of zeroNegatives) {
      const printed = block(o.id);
      const rates = printed.split("\n")[1];
      expect(rates, o.id).toMatch(new RegExp(`TP ${o.confusion.tp} FN ${o.confusion.fn} FP 0 TN 0 \\| recall \\d+\\.\\d%, precision not measured`));
      expect(rates, o.id).not.toMatch(/precision \d|F1|FPR|Youden/);
      expect(printed, o.id).toContain(`WHY PRECISION IS NOT MEASURED [STRUCTURAL]: ${o.pairing.unpaired!.claim}`);
      expect(printed, o.id).toContain(`PROVENANCE: ${o.pairing.unpaired!.provenance}`);
    }
  });

  it("still prints all five rates for a row with both sides", () => {
    const paired = scored.filter((o) => o.population.positives > 0 && o.population.negatives > 0);
    expect(paired.length).toBeGreaterThan(0);
    for (const o of paired) {
      expect(block(o.id).split("\n")[1], o.id).toMatch(/precision \d+\.\d%, recall \d+\.\d%, F1 \d+\.\d%, FPR \d+\.\d%, Youden's J/);
      expect(Object.keys(o.confusion), o.id).toEqual(expect.arrayContaining(["precision", "recall", "f1", "fpr", "youden"]));
    }
  });

  it("emits no precision, F1, false-positive rate or Youden value on a one-sided row", () => {
    const oneSided = scored.filter((o) => o.population.positives === 0 || o.population.negatives === 0);
    expect(oneSided.length).toBeGreaterThanOrEqual(3);
    for (const o of oneSided) expect(Object.keys(o.confusion).sort(), o.id).toEqual(o.population.negatives === 0 ? ["fn", "fp", "recall", "tn", "tp"] : ["fn", "fp", "tn", "tp"]);
  });

  it("the client section still accepts the artifact and quotes recall alone for those rows", () => {
    const section = buildEffectivenessSection(json);
    expect(section.state).toBe("delivered");
    if (section.state !== "delivered") return;
    for (const o of scored.filter((row) => row.population.negatives === 0)) expect(section.rows.find((r) => r.id === o.id)?.rates.map((r) => r.name), o.id).toEqual(["recall"]);
  });

  it("still refuses a one-sided row whose quoted rate differs from its counts, and a paired row that leaves one out", () => {
    const refusal = (edit: (o: ScoredObservation) => object, pick: (o: ScoredObservation) => boolean): string => {
      const artifact = JSON.parse(json) as EffectivenessResult;
      const id = scored.find(pick)!.id;
      const section = buildEffectivenessSection(JSON.stringify({ ...artifact, observations: artifact.observations.map((o) => (o.id === id ? edit(o as ScoredObservation) : o)) }));
      return section.state === "not-assessed" ? section.reason : section.state;
    };
    const zeroNegatives = (o: ScoredObservation): boolean => o.population.negatives === 0;
    expect(refusal((o) => ({ ...o, confusion: { ...o.confusion, precision: 0.5 } }), zeroNegatives)).toContain("quoted precision does not follow");
    expect(refusal((o) => ({ ...o, confusion: { ...o.confusion, recall: undefined } }), zeroNegatives)).toContain("quoted recall does not follow");
    expect(refusal((o) => ({ ...o, confusion: { ...o.confusion, precision: undefined } }), (o) => o.population.negatives > 0 && o.confusion.tp > 0)).toContain("quoted precision does not follow");
  });

  it("prints specificity alone for a row with zero positives", () => {
    const line = formatRowRates({ population: { positives: 0, negatives: 4, liveNotScored: 0, noRuleGaps: 0 }, confusion: { tp: 0, fn: 0, fp: 1, tn: 3 } });
    expect(line).toBe("TP 0 FN 0 FP 1 TN 3 | specificity 75.0%, precision not measured, recall not measured");
  });
});

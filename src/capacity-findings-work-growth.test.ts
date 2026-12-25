import inspector from "node:inspector";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { capacityEvidenceFindings, readCapacityEvidenceDirectory } from "./capacity-findings.js";

// Review 335-S1-1: a reason of 600 KB held the capacity conversion for over a minute, because a long repetitive shown run was
// compared again from each start in a hidden stretch of the same repetition. These rows count work and do not time it
// (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows"): `workOf` is V8's count of how often each block of code
// ran, as in src/secret-redact-work-growth.test.ts, which says why the count needs a file of its own and starts before the
// code under test first runs. A native search is one block whatever it compares, so while the work is counted indexOf and
// lastIndexOf are stood in for by a search that compares unit by unit from each start, which the count sees.
type Coverage = { url: string; functions: { ranges: { count: number }[] }[] };
const takeCoverage = ((): (() => Coverage[]) => {
  const session = new inspector.Session();
  session.connect();
  const post = (method: string, params?: object): Coverage[] => {
    let taken: Coverage[] = [];
    session.post(method, params, (error, reply) => {
      if (error) throw error;
      if (reply && "result" in reply) taken = reply.result as Coverage[];
    });
    return taken;
  };
  post("Profiler.enable");
  post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
  return () => post("Profiler.takePreciseCoverage");
})();

const startsAt = (text: string, search: string, at: number): boolean => {
  for (let index = 0; index < search.length; index++) if (text.charCodeAt(at + index) !== search.charCodeAt(index)) return false;
  return true;
};
const workOf = (run: () => void): number => {
  const { indexOf, lastIndexOf } = String.prototype;
  takeCoverage();
  String.prototype.indexOf = function (this: string, search: string, position = 0) {
    for (let at = Math.min(Math.max(0, position), this.length); at + search.length <= this.length; at++) if (startsAt(String(this), search, at)) return at;
    return -1;
  };
  String.prototype.lastIndexOf = function (this: string, search: string, position = Infinity) {
    for (let at = Math.min(Math.max(0, position), this.length - search.length); at >= 0; at--) if (startsAt(String(this), search, at)) return at;
    return -1;
  };
  try {
    run();
  } finally {
    String.prototype.indexOf = indexOf;
    String.prototype.lastIndexOf = lastIndexOf;
  }
  let ran = 0;
  for (const script of takeCoverage()) {
    if (script.url.startsWith("node:") || script.url.includes("node_modules")) continue;
    for (const fn of script.functions) for (const range of fn.ranges) ran += range.count;
  }
  return ran;
};

const { document, evidenceSha256, secrets: sourceSecrets } = readCapacityEvidenceDirectory(fileURLToPath(new URL("./__fixtures__/capacity-evidence/accepted-v1", import.meta.url)));
const over = document.verdicts.find((row) => row.verdict === "over-budget")!;
const VALUE = ["Zq9x7Kp2", "Lm4NabC"].join("");
const evidenceFor = (reason: string): string =>
  capacityEvidenceFindings({ ...document, verdicts: [{ ...over, subject: `GET /reset/${VALUE} (measure)`, reason }], notAssessed: [] }, evidenceSha256, sourceSecrets).findings[0]!.evidence;

// Half of the text is hidden (a private-key block) and half is shown, both the same repetition; the shown run has one odd
// unit in its middle, so it fits nowhere in the hidden half and every start there compares a quarter of the text.
const hiddenRun = (n: number): string => ["-----BEGIN PRI", "VATE KEY-----", " a".repeat(n / 4), "-----END PRI", "VATE KEY-----"].join("");
const shownRun = (n: number): string => `${" a".repeat(n / 8)} b${" a".repeat(n / 8)}`;
const SHAPES: [string, (n: number) => string][] = [
  ["the hidden stretch before the shown run (searched forward)", (n) => `${hiddenRun(n)}${shownRun(n)} ${VALUE}`],
  ["the hidden stretch after the shown run (searched backward)", (n) => `${VALUE}${shownRun(n)} ${hiddenRun(n)}`],
];
const SIZES = [4_000, 8_000, 16_000] as const;
// The bound of the redactor's counted rows: work per character may grow at most 1.3 times for a text twice as long. A search
// that compares the run again from each start grows it nearly two times.
const DOUBLING_LIMIT = 1.3;
const perCharacter = (run: (n: number) => void): number[] => SIZES.map((n) => workOf(() => run(n)) / n);
const doubling = (work: readonly number[]): number => Math.max(...work.slice(1).map((w, index) => w / work[index]!));

describe("a capacity text is placed in work linear in its length, counted, not timed (335-S1-1)", () => {
  it.each(SHAPES)("does work in proportion to the text with %s", (_name, make) => {
    expect(evidenceFor(make(SIZES[0]))).toContain(shownRun(SIZES[0]).trim());
    expect(evidenceFor(make(SIZES[0]))).not.toContain(VALUE);
    const work = perCharacter((n) => void evidenceFor(make(n)));
    expect(Math.min(...work), "no work was counted").toBeGreaterThan(1);
    expect(doubling(work), work.map((w) => w.toFixed(1)).join(", ")).toBeLessThan(DOUBLING_LIMIT);
  });

  it("counts indexOf and lastIndexOf over the same repetition as growing (the instrument's own failing direction)", () => {
    expect(doubling(perCharacter((n) => void `${" a".repeat(n / 4)}${shownRun(n)}`.indexOf(shownRun(n))))).toBeGreaterThan(1.8);
    expect(doubling(perCharacter((n) => void `${shownRun(n)}${" a".repeat(n / 4)}`.lastIndexOf(shownRun(n))))).toBeGreaterThan(1.8);
  });
});

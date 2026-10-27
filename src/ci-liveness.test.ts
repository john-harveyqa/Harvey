// Both directions of the CI gate-liveness guard, plus the registry that stops a new gate job from
// quietly joining without one. A guard nobody has watched fail is indistinguishable from a guard with
// no failing direction — so every verdict below is exercised, not asserted about.
//
// The assert half is BASH (ci/gitlab/gate-liveness.sh), deliberately: the failure
// it exists to catch is a job dying in setup, which is exactly when node/pnpm/tsx are unavailable.
// These tests execute that script rather than a TypeScript copy of it — a copy would only prove the
// copy.

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { readNamesSafe } from "./fs-walk.js";
import { recordDeclaredNoOp, recordMeasured } from "./ci-liveness.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(REPO_ROOT, "ci", "gitlab", "gate-liveness.sh");

function run(env: Record<string, string>): { status: number; out: string } {
  const r = spawnSync("bash", [SCRIPT], { env: { PATH: process.env.PATH ?? "", ...env }, encoding: "utf8" });
  return { status: r.status ?? -1, out: `${r.stdout}${r.stderr}` };
}

function receipt(): string {
  return join(mkdtempSync(join(tmpdir(), "harvey-liveness-")), "receipt");
}

describe("recordMeasured — the producer side", () => {
  it("refuses to claim a zero-unit run measured anything, the way Examined refuses unitsExamined: 0", () => {
    const path = receipt();
    process.env.HARVEY_LIVENESS_RECEIPT = path;
    try {
      expect(() => recordMeasured("corpus-drift", 0, "baseline checks")).toThrow(/never reached its measuring phase/);
      expect(() => recordMeasured("corpus-drift", -1, "baseline checks")).toThrow(/never reached its measuring phase/);
    } finally {
      delete process.env.HARVEY_LIVENESS_RECEIPT;
    }
    // nothing reached the receipt, so the workflow's assert still FAILS rather than passing on a lie
    expect(run({ MODE: "assert", EXPECT: "corpus-drift", HARVEY_LIVENESS_RECEIPT: path }).status).toBe(1);
  });

  it("refuses a unit count with no statement of what the units are", () => {
    expect(() => recordMeasured("corpus-drift", 12, "  ")).toThrow(/no scope/);
  });

  it("writes a line the bash asserter can read back", () => {
    const path = receipt();
    process.env.HARVEY_LIVENESS_RECEIPT = path;
    try {
      recordMeasured("corpus-drift", 42, "baseline checks over 6 pinned target(s)");
    } finally {
      delete process.env.HARVEY_LIVENESS_RECEIPT;
    }
    expect(readFileSync(path, "utf8")).toBe("harvey-liveness gate=corpus-drift status=measured units=42 scope=baseline checks over 6 pinned target(s)\n");
    expect(run({ MODE: "assert", EXPECT: "corpus-drift", HARVEY_LIVENESS_RECEIPT: path }).status).toBe(0);
  });

  it("stays silent off CI — a local gate run must read exactly as it did before", () => {
    delete process.env.HARVEY_LIVENESS_RECEIPT;
    expect(() => recordMeasured("corpus-drift", 42, "baseline checks")).not.toThrow();
  });
});

describe("gate-liveness.sh — the three verdicts a reader has to tell apart", () => {
  it("a scored run passes and says MEASURED with the count", () => {
    const path = receipt();
    expect(run({ MODE: "record", GATE: "corpus-drift", UNITS: "97", SCOPE: "baseline checks", HARVEY_LIVENESS_RECEIPT: path }).status).toBe(0);
    const r = run({ MODE: "assert", EXPECT: "corpus-drift", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(0);
    expect(r.out).toContain("GATE LIVENESS: MEASURED");
    expect(r.out).toContain("97");
  });

  it("a job that died before scoring FAILS, naming the phase that never ran", () => {
    const path = receipt();
    const r = run({ MODE: "assert", EXPECT: "corpus-drift", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(1);
    expect(r.out).toContain("GATE LIVENESS: FAILED");
    expect(r.out).toContain("NEVER REACHED");
    expect(r.out).toContain('::error::gate "corpus-drift" never reached its measuring phase');
  });

  it("a declared no-op passes but cannot be read as a scoring run", () => {
    const path = receipt();
    run({ MODE: "record", GATE: "dry-run-regen, dry-run-diff", STATUS: "declared-no-op", SCOPE: "in-job filter found nothing relevant", HARVEY_LIVENESS_RECEIPT: path });
    const r = run({ MODE: "assert", EXPECT: "dry-run-regen, dry-run-diff", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(0);
    expect(r.out).toContain("GATE LIVENESS: DECLARED NO-OP");
    expect(r.out).toContain("carries no evidence about the code");
    expect(r.out).not.toContain("GATE LIVENESS: MEASURED");
  });

  it("the three verdicts are visibly different headlines, not three shades of green", () => {
    const headline = (setup: (p: string) => void): string => {
      const path = receipt();
      setup(path);
      return run({ MODE: "assert", EXPECT: "g", HARVEY_LIVENESS_RECEIPT: path }).out.split("\n").find((l) => l.includes("GATE LIVENESS")) ?? "";
    };
    const measured = headline((p) => void run({ MODE: "record", GATE: "g", UNITS: "3", SCOPE: "things", HARVEY_LIVENESS_RECEIPT: p }));
    const noop = headline((p) => void run({ MODE: "record", GATE: "g", STATUS: "declared-no-op", SCOPE: "why", HARVEY_LIVENESS_RECEIPT: p }));
    const dead = headline(() => {});
    expect(new Set([measured, noop, dead]).size).toBe(3);
  });

  it("recording zero units is itself refused — the count cannot be laundered through the action", () => {
    const path = receipt();
    const r = run({ MODE: "record", GATE: "corpus-drift", UNITS: "0", SCOPE: "baseline checks", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(1);
    expect(r.out).toContain("Examining nothing is not a clean run");
  });

  it("a hand-forged zero-unit record still FAILS the assert", () => {
    const path = receipt();
    writeFileSync(path, "harvey-liveness gate=corpus-drift status=measured units=0 scope=forged\n");
    const r = run({ MODE: "assert", EXPECT: "corpus-drift", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(1);
    expect(r.out).toContain("ZERO UNITS");
  });

  it("one gate's record cannot satisfy another's — a shard-conditional step that stops matching is caught", () => {
    const path = receipt();
    run({ MODE: "record", GATE: "heavy-cli-tests", UNITS: "12", SCOPE: "tests", HARVEY_LIVENESS_RECEIPT: path });
    const r = run({ MODE: "assert", EXPECT: "heavy-cli-tests calibration-gate", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(1);
    expect(r.out).toContain("GATE LIVENESS: FAILED");
    expect(r.out).toContain("| `calibration-gate` | ❌ NEVER REACHED");
  });

  it("a mix of scored and declared-no-op reads as partial, not as a full scoring run", () => {
    const path = receipt();
    run({ MODE: "record", GATE: "dry-run-regen", UNITS: "9", SCOPE: "findings", HARVEY_LIVENESS_RECEIPT: path });
    run({ MODE: "record", GATE: "dry-run-diff", STATUS: "declared-no-op", SCOPE: "nothing to compare", HARVEY_LIVENESS_RECEIPT: path });
    const r = run({ MODE: "assert", EXPECT: "dry-run-regen, dry-run-diff", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(0);
    expect(r.out).toContain("GATE LIVENESS: MEASURED (partial)");
  });

  it("sums repeated records, so the #1498 narrowed corpus-drift path is still a scoring run", () => {
    const path = receipt();
    run({ MODE: "record", GATE: "corpus-drift", UNITS: "5", SCOPE: "target a", HARVEY_LIVENESS_RECEIPT: path });
    run({ MODE: "record", GATE: "corpus-drift", UNITS: "7", SCOPE: "target b", HARVEY_LIVENESS_RECEIPT: path });
    const r = run({ MODE: "assert", EXPECT: "corpus-drift", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(0);
    // and the summing is SAID, not left to be inferred: conservation invokes its gate three times
    // over ten module plants, and a bare "30" reads as thirty plants.
    expect(r.out).toContain("| 12 (sum of 2 runs) |");
  });

  it("an assert that expects nothing is refused rather than passing vacuously", () => {
    expect(run({ MODE: "assert", EXPECT: "", HARVEY_LIVENESS_RECEIPT: receipt() }).status).toBe(1);
  });
});

// #1237: the guard census measured these producer behaviors as unkilled — a gate id of any shape
// passed, and recordDeclaredNoOp had no test at all.
describe("ci-liveness producer — id shape, declared no-op, and receipt-line hygiene (#1237)", () => {
  const record = (fn: () => void): string => {
    const path = receipt();
    process.env.HARVEY_LIVENESS_RECEIPT = path;
    try {
      fn();
    } finally {
      delete process.env.HARVEY_LIVENESS_RECEIPT;
    }
    try {
      return readFileSync(path, "utf8");
    } catch {
      return "";
    }
  };

  // The asserter matches the id literally in bash, so an id with a space, an uppercase letter or a
  // leading dash could never be found again: the receipt would carry a line nobody could match.
  it.each(["Bad-gate", "-leading-dash", "gate with space", "gate_underscore", "gate\nnewline", ""])(
    "refuses the malformed gate id %j from both recorders, and writes nothing",
    (id) => {
      const written = record(() => {
        expect(() => recordMeasured(id, 3, "things")).toThrow(/must be lowercase \[a-z0-9-\]/);
        expect(() => recordDeclaredNoOp(id, "why")).toThrow(/must be lowercase \[a-z0-9-\]/);
      });
      expect(written).toBe("");
    },
  );

  it("names the offending id in the refusal", () => {
    expect(() => recordMeasured("Bad-gate", 3, "things")).toThrow('gate id "Bad-gate" must be lowercase');
  });

  it("accepts the id shapes the workflows actually use", () => {
    const written = record(() => {
      recordMeasured("heavy-cli-tests", 1, "tests");
      recordMeasured("9-lives", 1, "tests");
    });
    expect(written.split("\n").filter(Boolean)).toHaveLength(2);
  });

  it("writes a declared no-op line the bash asserter reads as DECLARED NO-OP, never as measured", () => {
    const path = receipt();
    process.env.HARVEY_LIVENESS_RECEIPT = path;
    try {
      recordDeclaredNoOp("corpus-drift", "PR closes no issue");
    } finally {
      delete process.env.HARVEY_LIVENESS_RECEIPT;
    }
    expect(readFileSync(path, "utf8")).toBe("harvey-liveness gate=corpus-drift status=declared-no-op scope=PR closes no issue\n");
    const r = run({ MODE: "assert", EXPECT: "corpus-drift", HARVEY_LIVENESS_RECEIPT: path });
    expect(r.status).toBe(0);
    expect(r.out).toContain("GATE LIVENESS: DECLARED NO-OP");
    expect(r.out).not.toContain("GATE LIVENESS: MEASURED");
  });

  it("refuses a declared no-op that gives no reason, and leaves the receipt empty so the assert still fails", () => {
    const path = receipt();
    process.env.HARVEY_LIVENESS_RECEIPT = path;
    try {
      expect(() => recordDeclaredNoOp("corpus-drift", "")).toThrow(/declared a no-op with no reason/);
      expect(() => recordDeclaredNoOp("corpus-drift", " \t\n ")).toThrow(/declared a no-op with no reason/);
    } finally {
      delete process.env.HARVEY_LIVENESS_RECEIPT;
    }
    expect(run({ MODE: "assert", EXPECT: "corpus-drift", HARVEY_LIVENESS_RECEIPT: path }).status).toBe(1);
  });

  it("still validates a declared no-op off CI, where nothing is written", () => {
    delete process.env.HARVEY_LIVENESS_RECEIPT;
    expect(() => recordDeclaredNoOp("corpus-drift", "")).toThrow(/no reason/);
    expect(() => recordDeclaredNoOp("corpus-drift", "filter found nothing")).not.toThrow();
  });

  // The receipt is line-oriented: a newline inside a scope would let a caller forge a second record.
  it.each([
    ["recordMeasured", (scope: string) => recordMeasured("g", 2, scope), "harvey-liveness gate=g status=measured units=2 scope="],
    ["recordDeclaredNoOp", (scope: string) => recordDeclaredNoOp("g", scope), "harvey-liveness gate=g status=declared-no-op scope="],
  ] as const)("%s collapses a run of line breaks and tabs to one space and trims the ends", (_name, call, prefix) => {
    const written = record(() => call("  first\r\n\n\tsecond\t\tthird  "));
    expect(written).toBe(`${prefix}first second third\n`);
  });

  it("cannot be made to forge a second record through the scope text", () => {
    const written = record(() => recordMeasured("g", 1, "real\nharvey-liveness gate=other status=measured units=9 scope=fake"));
    expect(written.split("\n").filter(Boolean)).toHaveLength(1);
  });
});

describe("the GitLab venues — every liveness assert is produced, pinned and reachable", () => {
  // #1480 ported this from the GitHub registry (.github/gate-liveness.json), which classified every
  // GitHub workflow as a gate or an exemption. That tree no longer exists. The asserts that still
  // RUN are the ones in ci/gitlab/*.sh helpers, so the population here is DISCOVERED from those
  // helpers rather than listed: a new helper that asserts liveness joins it by construction.
  const HELPERS = join(REPO_ROOT, "ci", "gitlab");
  const helpers = readNamesSafe(HELPERS)
    .filter((f) => f.endsWith(".sh") && f !== "gate-liveness.sh")
    .map((f) => ({ path: `ci/gitlab/${f}`, text: readFileSync(join(HELPERS, f), "utf8") }));
  const pipeline = readFileSync(join(REPO_ROOT, ".gitlab-ci.yml"), "utf8");

  /** Each `bash ci/gitlab/gate-liveness.sh` invocation, continuation lines joined, with its env prefix. */
  const invocations = (text: string): string[] =>
    text.replace(/\\\n\s*/g, " ").split("\n").filter((line) => /\bbash ci\/gitlab\/gate-liveness\.sh\b/.test(line));
  /** The ids one VAR= assignment carries — quoted or bare, comma- or space-separated. */
  const ids = (line: string, key: "EXPECT" | "GATE"): string[] => {
    const value = new RegExp(String.raw`(?:^|\s)${key}=(?:"([^"]*)"|'([^']*)'|(\S*))`).exec(line);
    return (value?.[1] ?? value?.[2] ?? value?.[3] ?? "").split(/[\s,]+/).filter(Boolean);
  };
  const asserting = (text: string): string[] => invocations(text).filter((l) => /(?:^|\s)MODE=assert\b/.test(l));
  const producers = readNamesSafe(join(REPO_ROOT, "src", "cli"))
    .filter((f) => f.endsWith(".ts"))
    .map((f) => readFileSync(join(REPO_ROOT, "src", "cli", f), "utf8"))
    .join("\n");
  // #1716's whole-token rule, kept: `${id}s` must not satisfy `${id}`, so ids are compared as
  // members of a parsed set and the CLI producer is matched with its closing quote.
  const produced = (text: string, id: string, cli = producers): boolean =>
    invocations(text).some((l) => /(?:^|\s)MODE=record\b/.test(l) && ids(l, "GATE").includes(id)) || cli.includes(`recordMeasured("${id}"`);

  it("discovers the live population — both GitLab gate helpers assert liveness", () => {
    const names = helpers.filter((h) => asserting(h.text).length > 0).map((h) => h.path);
    expect(names).toEqual(expect.arrayContaining(["ci/gitlab/run-heavy-shard.sh", "ci/gitlab/run-scored-source-gates.sh"]));
  });

  it("every asserting helper is reached by a .gitlab-ci.yml job, so the assert is not dead code", () => {
    for (const helper of helpers.filter((h) => asserting(h.text).length > 0)) {
      expect(pipeline, `${helper.path} asserts liveness but no .gitlab-ci.yml job runs it`).toContain(helper.path);
    }
  });

  it("every asserted gate id is produced by a record in the same helper or by a gate CLI", () => {
    let checked = 0;
    for (const helper of helpers) {
      for (const line of asserting(helper.text)) {
        const expected = ids(line, "EXPECT");
        expect(expected.length, `${helper.path}: an assert that expects nothing passes vacuously`).toBeGreaterThan(0);
        for (const id of expected) {
          expect(produced(helper.text, id), `${helper.path}: ${id} is asserted but nothing records it`).toBe(true);
          checked++;
        }
      }
    }
    expect(checked).toBeGreaterThan(4);
  });

  // The failing direction over the REAL helpers rather than a fixture: extend each asserted id by
  // one character and it must stop being recognised as produced.
  it("a one-character extension of a gate id is not accepted as produced", () => {
    let checked = 0;
    for (const helper of helpers) {
      for (const line of asserting(helper.text)) {
        for (const id of ids(line, "EXPECT")) {
          const typo = (text: string): string => text.replaceAll(id, `${id}s`);
          expect(produced(typo(helper.text), id, typo(producers)), `${helper.path}: ${id}s satisfies ${id}`).toBe(false);
          checked++;
        }
      }
    }
    expect(checked).toBeGreaterThan(0);
  });

  // The producer and the asserter must agree WHERE the receipt is: recordMeasured writes nothing
  // when HARVEY_LIVENESS_RECEIPT is unset, while the asserter falls back to a temp path — so an
  // assert without the pin reads an empty file and fails a run that scored perfectly (MEASURED
  // 2026-07-31 on five GitHub workflows, all red on their first real run).
  const pinsReceipt = (text: string, line: string): boolean =>
    /(?:^|\s)HARVEY_LIVENESS_RECEIPT=/.test(line) || /^\s*export HARVEY_LIVENESS_RECEIPT=/m.test(text);
  it("every assert runs with the receipt path pinned", () => {
    for (const helper of helpers) {
      for (const line of asserting(helper.text)) {
        expect(pinsReceipt(helper.text, line), `${helper.path} asserts liveness without pinning HARVEY_LIVENESS_RECEIPT`).toBe(true);
      }
    }
  });

  it("and the pin check fails when the pin is removed", () => {
    const scored = helpers.find((h) => h.path === "ci/gitlab/run-scored-source-gates.sh")!;
    const unpinned = scored.text.replace(/^\s*export HARVEY_LIVENESS_RECEIPT=.*$/m, "");
    expect(asserting(unpinned).some((line) => !pinsReceipt(unpinned, line))).toBe(true);
  });
});

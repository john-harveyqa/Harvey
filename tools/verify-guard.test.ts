import { describe, expect, it } from "vitest";
import {
  BUSY_PER_CORE,
  CONTENDED_PER_CORE,
  annotate,
  formatHolder,
  isHolderStale,
  loadVerdict,
  parseHolder,
  perCore,
  run,
  shouldSerialize,
} from "./verify-guard.mjs";

describe("the lock is skipped exactly where waiting would be worse than contending (#1429)", () => {
  // light:verify runs `pnpm verify` on a runner on this same host. A CI job that waited on a lock a
  // local run holds would stall the pipeline behind a person — a worse failure than the one the
  // lock prevents, and one that would look like a hung runner.
  it("does not serialize under CI", () => {
    for (const env of [{ CI: "true" }, { GITLAB_CI: "true" }, { GITHUB_ACTIONS: "true" }]) {
      expect(shouldSerialize(env), JSON.stringify(env)).toBe(false);
    }
  });

  it("honours the operator's escape hatch", () => {
    expect(shouldSerialize({ HARVEY_VERIFY_NO_LOCK: "1" })).toBe(false);
  });

  it("serializes an ordinary local run", () => {
    expect(shouldSerialize({})).toBe(true);
    expect(shouldSerialize({ TERM: "xterm" })).toBe(true);
  });
});

describe("holder records survive a round trip and refuse to be guessed at", () => {
  it("round-trips", () => {
    const rec = { pid: 123, repo: "/r/Harvey", command: "pnpm verify:steps", startedAt: "2026-10-18T00:00:00.000Z" };
    expect(parseHolder(formatHolder(rec))).toEqual(rec);
  });

  it("reads an unusable record as absent rather than inventing a holder", () => {
    for (const bad of ["", "   ", "not json", "{}", '{"pid":"nine"}', "[]", "null"]) {
      expect(parseHolder(bad), JSON.stringify(bad)).toBeNull();
    }
  });
});

describe("a lock never outlives its usefulness", () => {
  const live = () => true;
  const dead = () => false;
  const now = Date.parse("2026-10-18T12:00:00.000Z");
  const held = (startedAt: string, pid = 42) => ({ pid, repo: "/r", command: "verify", startedAt });

  it("takes over when the holder process is gone", () => {
    expect(isHolderStale(held("2026-10-18T11:59:00.000Z"), now, dead)).toBe(true);
  });

  it("waits while the holder is alive and recent", () => {
    expect(isHolderStale(held("2026-10-18T11:59:00.000Z"), now, live)).toBe(false);
  });

  it("takes over a live but abandoned hold, so a wedged run cannot block every future one", () => {
    expect(isHolderStale(held("2026-10-18T10:00:00.000Z"), now, live)).toBe(true); // 2h > 90m
    expect(isHolderStale(held("2026-10-18T10:35:00.000Z"), now, live)).toBe(false); // 85m < 90m
  });

  // An unreadable lock that blocked every future run would be worse than a lost race, and the
  // takeover is announced on stderr rather than performed quietly.
  it("treats an absent or malformed record as stale", () => {
    expect(isHolderStale(null, now, live)).toBe(true);
  });

  it("does not stale a holder whose timestamp is unusable, while its process is alive", () => {
    expect(isHolderStale({ pid: 42, startedAt: "not a date" }, now, live)).toBe(false);
  });
});

describe("load is reported per core, which is what makes it comparable", () => {
  it("divides by cores", () => {
    expect(perCore(20, 10)).toBe(2);
    expect(perCore(3.4, 10)).toBeCloseTo(0.34);
  });

  it("degrades to the raw figure rather than dividing by zero", () => {
    expect(perCore(8, 0)).toBe(8);
  });

  // The two measured incidents: load 22.80 and 29.98 on 10 cores.
  it("classifies the measured false-failure loads as contended", () => {
    expect(loadVerdict(22.8, 10)).toBe("contended");
    expect(loadVerdict(29.98, 10)).toBe("contended");
  });

  it("classifies an ordinary idle machine as quiet", () => {
    expect(loadVerdict(3.4, 10)).toBe("quiet");
  });

  it("names the band between them", () => {
    expect(loadVerdict(BUSY_PER_CORE * 10, 10)).toBe("busy");
    expect(loadVerdict(CONTENDED_PER_CORE * 10 - 0.1, 10)).toBe("busy");
  });
});

describe("every run records the load it ran under (#1429 acceptance)", () => {
  const base = { startLoad: 1, peakLoad: 1, endLoad: 1, cores: 10, serialized: true, waitedMs: 0 };

  it("annotates a passing run too, so the number exists before it is needed", () => {
    const out = annotate({ ...base, exitCode: 0 }).join("\n");
    expect(out).toMatch(/load 1\.00 start \/ 1\.00 peak \/ 1\.00 end on 10 cores/);
    expect(out).toMatch(/quiet/);
  });

  it("tells a reader what to do when a run fails under contention", () => {
    const out = annotate({ ...base, exitCode: 1, peakLoad: 23 }).join("\n");
    expect(out).toMatch(/2\.30 per core/);
    expect(out).toMatch(/re-run those files isolated/);
  });

  // It does not read the child's output, so it does not know an assertion from a timeout. Claiming
  // "this was contention" would be the exact overreach that buries a real defect.
  it("does not claim the failure WAS contention", () => {
    const out = annotate({ ...base, exitCode: 1, peakLoad: 30 }).join("\n").toLowerCase();
    expect(out).toContain("if the failures are timeouts");
    expect(out).not.toMatch(/this failure was (caused by )?contention/);
  });

  it("says nothing alarming when a run fails on a quiet machine", () => {
    const out = annotate({ ...base, exitCode: 1 }).join("\n");
    expect(out).not.toMatch(/re-run those files isolated/);
    expect(out).not.toMatch(/was busy/);
  });

  it("discloses when a run was not serialized, rather than implying it was", () => {
    expect(annotate({ ...base, exitCode: 0, serialized: false }).join("\n")).toMatch(/not serialized/);
    expect(annotate({ ...base, exitCode: 0, serialized: true }).join("\n")).not.toMatch(/not serialized/);
  });

  it("reports a wait, so time spent blocked is visible rather than mysterious", () => {
    expect(annotate({ ...base, exitCode: 0, waitedMs: 65_000 }).join("\n")).toMatch(/waited 65s for the lock/);
  });
});

describe("the wrapper runs the real command and preserves its outcome", () => {
  const quiet = { env: { ...process.env, HARVEY_VERIFY_NO_LOCK: "1" }, log: () => {} };

  it("passes a success through", async () => {
    expect(await run(["node", "-e", "process.exit(0)"], quiet)).toBe(0);
  });

  // The whole point is a gate. A wrapper that swallowed a non-zero exit would turn pnpm verify into
  // a no-op, which is the one failure direction that must not be possible here.
  it("passes a failure through with its exact code", async () => {
    expect(await run(["node", "-e", "process.exit(7)"], quiet)).toBe(7);
  });

  it("reports a command that does not exist rather than reporting success", async () => {
    expect(await run(["definitely-not-a-real-binary-1429"], quiet)).toBe(127);
  });

  it("refuses an empty command instead of exiting 0", async () => {
    expect(await run([], quiet)).toBe(2);
  });
});

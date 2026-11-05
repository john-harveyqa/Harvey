import { describe, expect, it } from "vitest";
import { childOutputExcerpt } from "./terminal-text.js";

// GitLab #1723: the run-audit "emits readiness from the same app inventory" control compares the M3 reason of two
// separate real runs. Their capture directories are different mkdtemp names and only the retaining run numbers its
// artifacts, so a path quoted into the reason made equal failures unequal.
const PREAMBLE = "vitals plugin unavailable: " + "x".repeat(400);
const failureAt = (path: string, why = "no hotspot ranking") =>
  `${PREAMBLE}\n⚠ M3 EMPTY CAPTURE: retained any existing M3 artifact at ${path}\n${why}\n`;

describe("childOutputExcerpt: run-unique capture paths", () => {
  it("reads the same failure identically whichever capture directory and artifact name it came from", () => {
    const plain = childOutputExcerpt(failureAt("/var/folders/vp/T/harvey-audit-ERC4CG/M3.json"));
    const retained = childOutputExcerpt(failureAt("/tmp/harvey-audit-w3308I/M3.invocation-2.json"));
    expect(retained).toBe(plain);
    expect(plain).toContain("retained any existing M3 artifact at <capture artifact>");
    expect(plain).not.toMatch(/harvey-audit-|invocation-/);
  });

  it("states the same elided-prefix count for paths of different length, because the path is replaced before the cut", () => {
    const short = childOutputExcerpt(failureAt("/a/harvey-audit-ERC4CG/M3.json"));
    const long = childOutputExcerpt(failureAt("/a/much/longer/prefix/harvey-audit-w3308I/M3.invocation-2.json"));
    expect(long.match(/^\[(\d+) earlier characters elided\]/)?.[1]).toBe(short.match(/^\[(\d+) earlier characters elided\]/)?.[1]);
  });

  it("still tells two failures that differ in substance apart", () => {
    const path = "/tmp/harvey-audit-ERC4CG/M3.json";
    expect(childOutputExcerpt(failureAt(path, "exit code 1"))).not.toBe(childOutputExcerpt(failureAt(path, "exit code 2")));
  });

  it("leaves an unrelated path that merely mentions the prefix alone", () => {
    expect(childOutputExcerpt("see /repo/src/harvey-audit-readiness.ts and /repo/harvey-audit-fixture/file")).toBe(
      "see /repo/src/harvey-audit-readiness.ts and /repo/harvey-audit-fixture/file",
    );
  });
});

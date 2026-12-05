import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { childOutputExcerpt, relativizeBeforeHiding, relativizeRunPaths } from "./terminal-text.js";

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

// GitLab #2155: detect-static's stack for an unreadable file (MEASURED by the !309 security review, 309-S2-1, Node
// v24.19.0), with the run's own paths put back in: the target, a scan-scope scratch copy under the temp directory and
// Harvey's own checkout in the frames.
const HARVEY = fileURLToPath(new URL("..", import.meta.url)).replace(/\/$/, "");
const eaccesStack = (target: string, scratch: string): string => [
  "node:fs:3177",
  "  binding.copyFile(",
  "          ^",
  "",
  `Error: EACCES: permission denied, copyfile '${target}/src/locked.ts' -> '${scratch}/src/locked.ts'`,
  "    at copyFileSync (node:fs:3177:11)",
  `    at <anonymous> (${HARVEY}/src/source-copy.ts:71:38)`,
  `    at skipUnreadable (${HARVEY}/src/source-copy.ts:50:7)`,
  `    at resolveScanScope (${HARVEY}/src/scan/scan-scope.ts:102:5)`,
  `    at <anonymous> (${HARVEY}/src/cli/static-detect.ts:70:30)`,
  "    at ModuleJob.run (node:internal/modules/esm/module_job:439:25) {",
  "  errno: -13,",
  "  code: 'EACCES',",
  "  syscall: 'copyfile',",
  `  path: '${target}/src/locked.ts',`,
  `  dest: '${scratch}/src/locked.ts'`,
  "}",
  "",
  "Node.js v24.19.0",
].join("\n");
// An absolute path anywhere: a / then a letter, after the start, a space, a quote or a bracket.
const ABSOLUTE_PATH = /(?:^|[\s'"(=])\/[A-Za-z]/;

describe("childOutputExcerpt: target, Harvey and temp scratch paths (GitLab #2155)", () => {
  const TARGET = "/Users/operator/clients/acme-app";
  it.each([
    ["the os.tmpdir() form", join(tmpdir(), "harvey-scan-scope-kMWDBG")],
    ["the /private form a resolved path prints", `/private${join(tmpdir(), "harvey-scan-scope-Q1w2E3")}`.replace(/^\/private\/private\//, "/private/")],
    ["/tmp", "/tmp/harvey-scan-scope-a1B2c3"],
    ["a probe child's socket-safe temp directory", "/tmp/hv-501/harvey-scan-scope-Zz9Yy8"],
  ])("leaves no absolute path in an EACCES stack whose scratch copy is under %s, and keeps what failed", (_label, scratch) => {
    const excerpt = childOutputExcerpt(eaccesStack(TARGET, scratch), 4_000, TARGET);
    expect(excerpt).not.toMatch(ABSOLUTE_PATH);
    expect(excerpt).toContain("Error: EACCES: permission denied, copyfile '<target>/src/locked.ts' -> '<tmp>/harvey-scan-scope-*/src/locked.ts'");
    expect(excerpt).toContain("at resolveScanScope (<harvey>/src/scan/scan-scope.ts:102:5)");
  });

  it("reads the same failure identically in two runs, at the default length too", () => {
    for (const limit of [200, 4_000]) {
      const first = childOutputExcerpt(eaccesStack(TARGET, join(tmpdir(), "harvey-scan-scope-kMWDBG")), limit, TARGET);
      const second = childOutputExcerpt(eaccesStack(TARGET, join(tmpdir(), "harvey-scan-scope-w3308I")), limit, TARGET);
      expect(second).toBe(first);
    }
    expect(childOutputExcerpt(eaccesStack(TARGET, join(tmpdir(), "harvey-scan-scope-kMWDBG")), 200, TARGET)).toContain("dest: '<tmp>/harvey-scan-scope-*/src/locked.ts'");
  });

  it("writes a target given under /tmp or /var in both of its forms", () => {
    expect(relativizeRunPaths("open /private/var/t/app/a.ts and /var/t/app/b.ts", "/var/t/app")).toBe("open <target>/a.ts and <target>/b.ts");
    expect(relativizeRunPaths("open /tmp/app/a.ts and /private/tmp/app/b.ts", "/private/tmp/app")).toBe("open <target>/a.ts and <target>/b.ts");
  });

  it("leaves a sibling of the target, a path inside another path and a temp path that is not Harvey's alone", () => {
    for (const text of [`see ${TARGET}-static/src/a.ts`, `see /mirror${TARGET}/src/a.ts`, `see ${join(tmpdir(), "other-tool-abc123")}/x`, "see /repo/src/harvey-audit-readiness.ts"]) {
      expect(relativizeRunPaths(text, TARGET)).toBe(text);
    }
  });
});

// 449-R1-1: a client reason's paths are written before its held values are hidden, unless rewriting first would split a
// held value and leave part of it. Made-up paths and values; the target does not exist, so its real path is itself.
describe("relativizeBeforeHiding", () => {
  const TARGET = "/Users/operator/clients/acme-postgres-svc";
  it.each([
    ["a held value inside the root goes with the root", `open ${TARGET}/src/db.ts failed`, ["postgres"], `open <target>/src/db.ts failed`],
    ["a held value away from every rewritten path stays for the redactor", `open ${TARGET}/src/db.ts with Zq9Secret449xyz`, ["Zq9Secret449xyz"], `open <target>/src/db.ts with Zq9Secret449xyz`],
    // 449-R2-2: a value rewriting first would split is hidden whole first, and the rest of the text is still written.
    ["a held value that holds the root is hidden whole, and the root elsewhere is written", `using sqlite:${TARGET}/data.db?k=Zq9 for ${TARGET}/src/db.ts`, [`sqlite:${TARGET}/data.db?k=Zq9`, "postgres"], "using [REDACTED] for <target>/src/db.ts"],
    // The residual, pinned as it is: a value that runs across the root's edge is hidden whole with the part of the root it
    // covers, and what is left of that occurrence is no longer the root, so the folders above it print.
    ["a held value that runs from the root into the path below it takes that occurrence's root with it", `open ${TARGET}/src/db.ts`, ["acme-postgres-svc/src"], "open /Users/operator/clients/[REDACTED]/db.ts"],
    // A value that hiding the first ones makes meet a rewritten path is not split either: the caller hides first.
    ["a held value that only meets a rewritten path once another is hidden", `${TARGET}/a and ${TARGET}/b`, [`${TARGET}/a`, "D] and /Users/operator"], undefined],
  ])("%s", (_case, text, held, expected) => {
    expect(relativizeBeforeHiding(text, TARGET, held)).toBe(expected);
  });
  // A probe's own sentence can end with the root (M1's `... source-population receipt under <root>.`).
  it("writes a root that ends a sentence, and leaves a sibling folder named after it", () => {
    expect(relativizeRunPaths(`no receipt under ${TARGET}. A pricing file count`, TARGET)).toBe("no receipt under <target>. A pricing file count");
    expect(relativizeRunPaths(`no receipt under ${TARGET}.`, TARGET)).toBe("no receipt under <target>.");
    expect(relativizeRunPaths(`copied to ${TARGET}.bak/src`, TARGET)).toBe(`copied to ${TARGET}.bak/src`);
  });
});

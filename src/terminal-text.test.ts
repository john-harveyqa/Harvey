import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { childOutputExcerpt, pathSpellings, relativizeRunPaths, relativizeRunPathsDeep } from "./terminal-text.js";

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

// GitLab #2538: the client's checkout above the target is the operator's layout too, and a retained run's command line
// carries it as a `--checkout-root` argument that a later assembly, told no checkout, must still write `<checkout>`.
describe("relativizeRunPaths: the checkout root above the target (GitLab #2538)", () => {
  const CHECKOUT = "/work/opco-private-ZQCANARY/client";
  const TARGET = `${CHECKOUT}/apps/acme`;

  it("writes the target and the checkout by placeholder, whichever is quoted first", () => {
    expect(relativizeRunPaths(`${TARGET}/src/a.ts under ${CHECKOUT}/packages`, TARGET, CHECKOUT)).toBe("<target>/src/a.ts under <checkout>/packages");
    expect(relativizeRunPaths(`${CHECKOUT} holds ${TARGET}`, TARGET, CHECKOUT)).toBe("<checkout> holds <target>");
  });

  it("leaves a sibling folder that only shares the checkout's name as a prefix, and text with no checkout given, alone", () => {
    const text = `see ${CHECKOUT}-other/x`;
    expect(relativizeRunPaths(text, TARGET, CHECKOUT)).toBe(text);
    expect(relativizeRunPaths(`${CHECKOUT}/x`, TARGET)).toBe(`${CHECKOUT}/x`);
  });

  it.each([`pnpm mutation-scan ${TARGET} --checkout-root ${CHECKOUT} [examined 1 source files]`, `pnpm mutation-scan ${TARGET} --checkout-root=${CHECKOUT}`])("writes the argument of --checkout-root by placeholder with no checkout given (%#)", (command) => {
    const written = relativizeRunPaths(command, TARGET);
    expect(written).toMatch(/--checkout-root[ =]<checkout>/);
    expect(written).not.toContain("ZQCANARY");
  });

  it("rewrites every string of a document, keys and numbers untouched", () => {
    const document = { [TARGET]: 3, rows: [{ detail: `pnpm quality-scan ${TARGET}`, n: 1, ok: true, none: null }], text: `${CHECKOUT}/x` };
    expect(relativizeRunPathsDeep(document, TARGET, CHECKOUT)).toEqual({ [TARGET]: 3, rows: [{ detail: "pnpm quality-scan <target>", n: 1, ok: true, none: null }], text: "<checkout>/x" });
  });
});

// GitLab #2538, review 20-R1-1 and 20-R1-2: a probe quotes the spelling of a folder it was handed, and a checkout path
// may hold any character, so the rewrite takes every spelling and matches it as an exact string.
describe("relativizeRunPaths: every spelling, and checkout names that hold any character (GitLab #2538)", () => {
  const CANARY = "opco-private-ZQCANARY";

  it.each([
    ["a space", `/work/Client Work/${CANARY}/repo`],
    ["a comma", `/work/acme,inc/${CANARY}/repo`],
    ["parentheses", `/work/(x) y/${CANARY}/repo`],
    ["unicode", `/work/café 東京/${CANARY}/repo`],
    ["quote characters", `/work/o'brien "q" \`b\`/${CANARY}/repo`],
  ])("writes a checkout that holds %s whole when it is known, and the rest of the text stays", (_label, checkout) => {
    const target = `${checkout}/apps/acme`;
    const command = `pnpm mutation-scan ${target} --checkout-root ${checkout} [examined 1 source files]; falsifier: ls ${checkout}/x`;
    expect(relativizeRunPaths(command, [target], [checkout])).toBe("pnpm mutation-scan <target> --checkout-root <checkout> [examined 1 source files]; falsifier: ls <checkout>/x");
  });

  it.each([
    ["a space", `/work/Client Work/${CANARY}/repo`],
    ["a comma", `/work/acme,inc/${CANARY}/repo`],
    ["a quote", `/work/o'brien/${CANARY}/repo`],
  ])("never prints part of a checkout that holds %s when the evidence does not record it", (_label, checkout) => {
    const written = relativizeRunPaths(`pnpm mutation-scan /work/t --checkout-root ${checkout} [examined 1 source files]`, "/work/t");
    expect(written).toContain("--checkout-root <checkout> [the rest of this text is withheld");
    expect(written).not.toContain(CANARY);
    expect(written).not.toMatch(/Work|acme|brien|repo/);
    // Written twice, it stays as it is.
    expect(relativizeRunPaths(written, "/work/t")).toBe(written);
  });

  describe("pathSpellings of a folder reached through links", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-spellings-"));
    const real = join(base, "real parent", CANARY, "acme");
    const viaParent = join(base, "via-parent", CANARY, "acme");
    const itself = join(base, "the-target");
    mkdirSync(real, { recursive: true });
    symlinkSync(join(base, "real parent"), join(base, "via-parent"));
    symlinkSync(real, itself);
    afterAll(() => rmSync(base, { recursive: true, force: true }));

    it.each([
      ["a symlinked parent", viaParent],
      ["a symlink that is the folder", itself],
      ["a trailing slash", `${viaParent}/`],
      ["a parent step", join(viaParent, "src", "..")],
      ["the real path", real],
    ])("writes every spelling a probe may quote for %s", (_label, given) => {
      const spellings = pathSpellings(given);
      expect(spellings).toContain(realpathSync(real));
      const text = [given.replace(/\/$/, ""), resolve(given), realpathSync(given)].map((spelling) => `reads ${spelling}/src/a.ts`).join("; ");
      const written = relativizeRunPaths(text, spellings);
      expect(written).toBe("reads <target>/src/a.ts; reads <target>/src/a.ts; reads <target>/src/a.ts");
      expect(written).not.toContain(CANARY);
    });

    it("resolves a relative path against the working directory and writes only absolute spellings", () => {
      const spellings = pathSpellings(relative(process.cwd(), real));
      expect(spellings.every((spelling) => spelling.startsWith("/"))).toBe(true);
      expect(relativizeRunPaths(`reads ${real}/x`, spellings)).toBe("reads <target>/x");
      // The relative spelling itself is never a pattern: a word that is a folder's name is left alone.
      expect(relativizeRunPaths("the acme folder", pathSpellings("acme"))).toBe("the acme folder");
    });
  });
});

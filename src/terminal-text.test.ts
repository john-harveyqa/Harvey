import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { Finding } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { childOutputExcerpt, clientPathText, cutQuote, pathSpellings, relativizeFindingProse, relativizeRunPaths, relativizeRunPathsDeep } from "./terminal-text.js";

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
    const written = relativizeRunPaths(command, TARGET, undefined, { checkoutNotRecorded: true });
    expect(written).toMatch(/--checkout-root[ =]<checkout, path withheld/);
    expect(written).not.toContain("ZQCANARY");
    // Without that option (a run, a bundle with the record) nothing is withheld: the text is the caller's own.
    expect(relativizeRunPaths(command, TARGET)).toBe(command.replace(TARGET, "<target>"));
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
    const old = { checkoutNotRecorded: true };
    const written = relativizeRunPaths(`pnpm mutation-scan /work/t --checkout-root ${checkout} [examined 1 source files]; falsifier: rerun with the flag. Provenance: MEASURED`, "/work/t", undefined, old);
    // Only the value goes; the rest of the sentence, its fix step and its provenance stay.
    expect(written).toBe("pnpm mutation-scan <target> --checkout-root <checkout, path withheld: the bundle predates the checkout record> [examined 1 source files]; falsifier: rerun with the flag. Provenance: MEASURED");
    expect(written).not.toContain(CANARY);
    expect(written).not.toMatch(/Work|acme|brien|repo\b/);
    // Written twice, it stays as it is.
    expect(relativizeRunPaths(written, "/work/t", undefined, old)).toBe(written);
  });

  // Review 20-R2-1: the flag is also a word in Harvey's own sentences and may sit in a client's file name.
  describe("--checkout-root as a word is never cut", () => {
    const SENTENCES = [
      "the root-scoped run was not attempted, so mutation testing was not assessed: the root lies above the folder named with --checkout-root, and Harvey runs a folder above the named target only when the target is inside that folder's own checkout. Provenance: MEASURED, falsifier: rerun with --checkout-root naming the client checkout that holds it, or with the target moved into a checkout of its own",
      "the folder is in no checkout Harvey found above the target (no .git at or above it, and no --checkout-root naming one). Falsifier: rerun with --checkout-root naming the client checkout",
      "the workspace root that lists the target is ../.. from the folder named as the audit target, above the folder named with --checkout-root, so nothing was copied; rerun with --checkout-root naming it (../.. from the target) to install against its lockfile, or HARVEY_CLIENT_SANDBOX=unavailable to run the step in place",
      "the pnpm install resolves its packages from ../.. from the folder named as the audit target, above that folder, so the install was not run; rerun with --checkout-root naming it. Provenance: MEASURED",
    ];
    it.each(SENTENCES.map((sentence, index) => [index + 1, sentence] as const))("Harvey sentence %i arrives byte-identical in a run, a recorded assembly and an old one", (_n, sentence) => {
      for (const checkout of [undefined, "/work/Client Work/repo"]) {
        expect(relativizeRunPaths(sentence, "/work/t", checkout)).toBe(sentence);
        expect(relativizeRunPaths(sentence, ["/work/t"], checkout ? [checkout] : [], {})).toBe(sentence);
        expect(relativizeRunPaths(sentence, "/work/t", checkout, { checkoutNotRecorded: true })).toBe(sentence);
      }
    });

    // Discovery: every string literal in the production tree that holds the flag, so a new sentence is never missed.
    it("rewrites no string literal of src/ that holds the flag, in a run", () => {
      const root = fileURLToPath(new URL(".", import.meta.url));
      const literal = /(["'`])((?:\\.|(?!\1)[^\\\n])*--checkout-root(?:\\.|(?!\1)[^\\\n])*)\1/g;
      const found: string[] = [];
      for (const file of readRecursiveSafe(root).filter((name) => name.endsWith(".ts") && !name.endsWith(".test.ts"))) {
        const text = readFileSync(join(root, file), "utf8");
        for (const match of text.matchAll(literal)) found.push(match[2]!);
      }
      expect(found.length).toBeGreaterThan(5);
      for (const text of found) {
        for (const checkout of [undefined, "/work/Client Work/repo"]) {
          expect(relativizeRunPaths(text, "/work/t", checkout), text).toBe(text);
        }
      }
    });

    it("leaves a client file name that holds the flag, and a quoted client string, whole", () => {
      const body = "M5 read src/--checkout-root=x.ts and src/--checkout-root /y.ts, then \"--checkout-root=/q\" and a note --checkout-root=notes.md under /work/t; Falsifier: rerun";
      const expected = body.replace("/work/t;", "<target>;");
      expect(relativizeRunPaths(body, "/work/t")).toBe(expected);
      // Even in an old bundle: a value that is no absolute path, or a flag inside a path segment or a quote, is not an argument.
      expect(relativizeRunPaths(body, "/work/t", undefined, { checkoutNotRecorded: true })).toBe(expected);
      const quoted = "see src/--checkout-root=/x.ts and \"--checkout-root=/q\"";
      expect(relativizeRunPaths(quoted, "/work/t", undefined, { checkoutNotRecorded: true })).toBe(quoted);
    });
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

  // GitLab #3454: on a case-insensitive volume a target typed in another letter case is the same folder, and a child writes it by
  // its disk spelling. The macOS volume folds case and the test asserts that precondition, so it is skipped elsewhere: the
  // case-sensitive filesystems of Linux have no second spelling of the folder to miss.
  describe.skipIf(process.platform !== "darwin")("a target typed in another letter case (GitLab #3454)", () => {
    let base = "";
    beforeAll(() => {
      base = mkdtempSync(join(tmpdir(), "harvey-case-3454-"));
      mkdirSync(join(base, "Acme Case", "MyApp", "src"), { recursive: true });
    });
    afterAll(() => rmSync(base, { recursive: true, force: true }));

    it("replaces the disk spelling of a target typed in lower case with the placeholder", () => {
      const typed = join(base, "acme case", "myapp");
      expect(existsSync(typed)).toBe(true);
      expect(relativizeRunPaths(`ENOENT open ${join(base, "Acme Case", "MyApp")}/src/a.ts`, typed)).toBe("ENOENT open <target>/src/a.ts");
    });
  });
});

describe("clientPathText, then the cut (GitLab #3400)", () => {
  const clientPathExcerpt = (message: string, limit: number, targets: readonly string[]): string => childOutputExcerpt(clientPathText(message, targets), limit);
  it("replaces every spelling of a linked target, and the home folder, before the cut", () => {
    const home = mkdtempSync(join(tmpdir(), "harvey-home-3400-"));
    const real = join(home, "work", "app");
    mkdirSync(real, { recursive: true });
    const named = join(home, "named");
    symlinkSync(real, named);
    vi.stubEnv("HOME", home);
    try {
      const long = `copyfile '${realpathSync(real)}/src/a.ts' then '${realpathSync(home)}/cache/${"x".repeat(300)}'`;
      expect(clientPathExcerpt(`copyfile '${realpathSync(real)}/src/a.ts'`, 600, [named])).toBe("copyfile '<target>/src/a.ts'");
      expect(clientPathExcerpt(`open '${realpathSync(home)}/cache/store'`, 600, [named])).toBe("open '~/cache/store'");
      for (let limit = 300; limit < long.length; limit += 7) expect(clientPathExcerpt(long, limit, [named])).not.toContain("harvey-home-3400");
    } finally {
      vi.unstubAllEnvs();
      rmSync(home, { recursive: true, force: true });
    }
  });
});

// GitLab #3472 — the two directions of each rule an M2 quote is written by.
describe("a folder in a quoted answer (GitLab #3472)", () => {
  it("is rewritten before a sentence's period, and a longer name starting with it is left alone", () => {
    expect(relativizeRunPaths("in /srv/app. See /srv/app... and /srv/app.bak", "/srv/app")).toBe("in <target>. See <target>... and /srv/app.bak");
  });

  it("is rewritten in a file URL with its percent-encoding, and any other file URL stays", () => {
    expect(relativizeRunPaths("file:///srv/my%20app/a.ts file:///etc/passwd", "/srv/my app")).toBe("<target>/a.ts file:///etc/passwd");
  });

  const delivered = (evidence: string): string => relativizeFindingProse([{ title: "t", evidence, impact: "i" } as Finding], "/srv/operator/app", "/srv/operator")[0]!.evidence;

  it("is not left half-written by a cut: the split piece of a known folder is dropped", () => {
    expect(cutQuote("cannot open /srv/a", 20)).toBe("cannot open /srv/a");
    expect(delivered(cutQuote("cannot open /srv/operator/app/file", 20))).toBe("cannot open …");
    expect(delivered(`(a /srv/operator/app…) (b file:///srv/oper…) (c ${homedir().slice(0, -1)}…)`)).toContain("(a …) (b …) (c ");
  });

  it("leaves a cut that split no known folder as quoted: markup, a spaced slash, a URL", () => {
    for (const quote of ["<p>a</p> / b </t…", "either / or /s…", "GET http://127.0.0.1/srv/oper…", "see /srv/other/pa…", "in /sr…"]) expect(delivered(quote)).toBe(quote);
  });
});

// GitLab#3145: a built-bundle folder the operator supplies from outside the audited tree has an absolute path that names the
// operator's machine, and every bundle finding used to carry it into the findings file, the SARIF export and the report. These
// tests drive runMechanicalScan, the seam quick-scan and scan share, with the real resolveBundleScan and the real scanSecrets,
// over a target on disk and a supplied folder whose own path holds a marker built at run time. Only the scanner programs are
// faked, and they answer the way the real ones do: with absolute file paths under the folder they were given. Network and Semgrep
// are stubbed the way bundle-scan-seam.test.ts stubs them.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { toSarif } from "../sarif.js";
import { AUDITED_FOLDER_REFUSAL, AUDITED_FOLDER_UNRESOLVED } from "./common.js";

// The folder every fake scanner treats as the bundle: any operand whose last segment is this name.
const BUILD = "build-out";
const scanner = vi.hoisted(() => ({ gitleaksFails: false, trufflehogOutput: undefined as string | undefined, secret: "", strayFile: undefined as string | undefined, rule: "generic-api-key", sourceExtra: [] as string[], bundleExtra: [] as string[] }));

const bundleOperand = (args: string[]): string | undefined => {
  const operand = args.at(-1);
  return operand !== undefined && (basename(operand) === "build-out" || basename(operand) === "dist") ? operand : undefined;
};

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
      if (bin === "osv-scanner") throw Object.assign(new Error("offline fixture"), { code: "ENOENT" });
      if (bin !== "gitleaks") return actual.execFileSync(bin as never, args as never, opts as never);
      const dir = args[args.indexOf("-s") + 1]!;
      const isBundle = basename(dir) === "build-out" || basename(dir) === "dist";
      if (isBundle && scanner.gitleaksFails) {
        throw Object.assign(new Error(`Command failed: gitleaks detect --no-git -s ${dir} --report-path /scratch/report.json`), { status: 2 });
      }
      const sourceHits = [
        { RuleID: scanner.rule, Description: "Generic API Key", File: join(dir, "src", "ok.ts"), StartLine: 1, EndLine: 1, Match: `apiKey = "${scanner.secret}"`, Secret: scanner.secret },
        ...scanner.sourceExtra.map((file) => ({ RuleID: scanner.rule, Description: "Generic API Key", File: join(dir, file), StartLine: 7, EndLine: 7, Match: `apiKey = "${scanner.secret}"`, Secret: scanner.secret })),
        ...(scanner.strayFile ? [{ RuleID: "generic-api-key", Description: "Generic API Key", File: scanner.strayFile, StartLine: 2, EndLine: 2, Match: `apiKey = "${scanner.secret}"`, Secret: scanner.secret }] : []),
      ];
      const hits = !isBundle ? sourceHits : [
        { RuleID: scanner.rule, Description: "Generic API Key", File: join(dir, "chunks", "main.js"), StartLine: 5, EndLine: 5, Match: `apiKey = "${scanner.secret}"`, Secret: scanner.secret },
        ...scanner.bundleExtra.map((file) => ({ RuleID: scanner.rule, Description: "Generic API Key", File: join(dir, file), StartLine: 7, EndLine: 7, Match: `apiKey = "${scanner.secret}"`, Secret: scanner.secret })),
        { RuleID: "generic-api-key", Description: "Generic API Key", File: join(dir, "config.template"), StartLine: 1, EndLine: 1, Match: `apiKey = "${scanner.secret}"`, Secret: scanner.secret },
      ];
      writeFileSync(args[args.indexOf("--report-path") + 1]!, JSON.stringify(hits));
      return "";
    }),
    spawnSync: vi.fn((bin: string, args: string[], opts: unknown) => {
      if (bin !== "trufflehog") return actual.spawnSync(bin as never, args as never, opts as never);
      const operand = bundleOperand(args);
      const reply = (stdout: string) => ({ status: 0, signal: null, stdout, stderr: "", pid: 1, output: [] });
      if (operand === undefined) return reply("");
      if (scanner.trufflehogOutput !== undefined) return reply(scanner.trufflehogOutput);
      const hit = (detector: string, verified: boolean, file: string, line: number) => `${JSON.stringify({ DetectorName: detector, Verified: verified, Redacted: "(held)", Raw: "not-a-uri", SourceMetadata: { Data: { Filesystem: { file: join(operand, file), line } } } })}\n`;
      return reply(args.includes("--no-verification") ? hit("Postgres", false, join("chunks", "db.js"), 2) : hit("Stripe", true, join("chunks", "main.js"), 3));
    }),
  };
});
vi.mock("../client-run-sync.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../client-run-sync.js")>();
  const { spawnSync } = await import("node:child_process");
  // GitLab #4258: TruffleHog starts through ownedRunSync; its runs are answered by this file's spawnSync stand-in.
  const ownedRunSync = (file: string, args: readonly string[], options: Parameters<typeof actual.ownedRunSync>[2]): unknown => {
    if (file !== "trufflehog") return actual.ownedRunSync(file, args, options);
    const run = spawnSync(file, [...args], options as never) as unknown as { status: number | null; signal: NodeJS.Signals | null; error?: NodeJS.ErrnoException; stdout: string | null; stderr: string | null };
    return { status: run.status, signal: run.signal, ...(run.error === undefined ? {} : { errorCode: run.error.code }), stdout: run.stdout ?? "", stderr: run.stderr ?? "", end: { state: "none" } };
  };
  return { ...actual, ownedRunSync };
});
vi.mock("./supply-chain.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./supply-chain.js")>();
  return { ...actual, checkSlopsquat: vi.fn(async () => []), checkLicenseCompliance: vi.fn(async () => []) };
});
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { runMechanicalScan, runMechanicalScanDetailed } = await import("./mechanical.js");

const containers: string[] = [];
afterEach(() => {
  scanner.gitleaksFails = false;
  scanner.trufflehogOutput = undefined;
  scanner.strayFile = undefined;
  scanner.rule = "generic-api-key";
  scanner.sourceExtra = [];
  scanner.bundleExtra = [];
  vi.mocked(spawnSync).mockClear();
  vi.mocked(execFileSync).mockClear();
  for (const dir of containers.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// The marker stands for the operator's account name inside the supplied folder's absolute path; it is built from pieces so
// no run holds it as a literal, and so a leak shows up as exactly this string.
const marker = (): string => ["acct", "marker", Math.random().toString(36).slice(2, 10)].join("-");

function fixture(mark: string, treeMark = marker()): { repo: string; supplied: string; container: string; treeMark: string } {
  const container = mkdtempSync(join(tmpdir(), `harvey-${mark}-`));
  containers.push(container);
  const repo = mkdtempSync(join(tmpdir(), `harvey-${treeMark}-repo-`));
  containers.push(repo);
  for (const [path, text] of [["package.json", JSON.stringify({ name: "x", version: "1.0.0" })], ["src/ok.ts", "export const ok = 1;\n"]] as const) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  const supplied = join(container, BUILD);
  // The same build three ways: outside the tree, supplied from inside it, and where Harvey looks for one itself.
  for (const folder of [supplied, join(repo, "out", BUILD), join(repo, "dist")]) {
    for (const path of ["chunks/main.js", "chunks/db.js", "config.template"]) {
      mkdirSync(dirname(join(folder, path)), { recursive: true });
      writeFileSync(join(folder, path), "x\n");
    }
  }
  return { repo, supplied, container, treeMark };
}

const scan = (dir: string, bundleDir?: string): Promise<Finding[]> => runMechanicalScan({ dir, ...(bundleDir === undefined ? {} : { bundleDir }), skipNetworkChecks: true, secretVerificationTier: "free" });
const bundleLocations = (findings: Finding[]): string[] => findings.filter((f) => f.location.startsWith("[bundle]")).map((f) => f.location).sort();
const bundleOperands = (): string[] => vi.mocked(spawnSync).mock.calls.filter(([bin]) => bin === "trufflehog").map(([, args]) => (args as string[]).at(-1)!).filter((operand) => basename(operand) !== "");

describe("a supplied built-bundle folder outside the audited tree (GitLab#3145)", () => {
  it("locates every bundle finding by a labelled path below the folder, and no export carries the folder's own path", async () => {
    const mark = marker();
    scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
    const { repo, supplied } = fixture(mark);
    const findings = await scan(repo, supplied);

    // The finding is delivered, with the relative, labelled location, from each of the three bundle readers.
    expect(bundleLocations(findings)).toEqual([
      "[bundle] (supplied build)/chunks/db.js:2",
      "[bundle] (supplied build)/chunks/main.js:3",
      "[bundle] (supplied build)/chunks/main.js:5",
    ]);
    const allowlist = findings.find((f) => f.id === "SEC-GL-ALLOW-00");
    expect(allowlist?.evidence).toContain("(supplied build)/config.template:1 (generic-api-key)");

    // Not in the findings file, the SARIF export, or any text a client can read.
    const sarif = toSarif(findings, { coverageAbsent: "fixture" }, { baseUri: repo });
    for (const [name, text] of [["findings", JSON.stringify(findings)], ["sarif", JSON.stringify(sarif)]] as const) {
      expect(text, name).not.toContain(mark);
      expect(text, name).not.toContain(tmpdir());
    }
    expect(JSON.stringify(sarif)).not.toContain("originalUriBaseIds");
    const uris = (sarif as { runs: { results: { locations?: { physicalLocation: { artifactLocation: { uri: string } } }[] }[] }[] }).runs[0]!.results
      .flatMap((result) => result.locations?.map((l) => l.physicalLocation.artifactLocation.uri) ?? []);
    expect(uris.filter((uri) => uri.includes("supplied")).sort()).toEqual(["(supplied%20build)/chunks/db.js", "(supplied%20build)/chunks/main.js", "(supplied%20build)/chunks/main.js"]);

    // The secret value stays redacted exactly as it is for a build inside the tree.
    expect(JSON.stringify(findings)).not.toContain(scanner.secret);
  });

  it("words a finding from a folder inside the tree as it did before, and the same hit outside differs only in its location", async () => {
    const mark = marker();
    scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
    const { repo, supplied } = fixture(mark);
    const outside = await scan(repo, supplied);

    const within = await scan(repo, join(repo, "out", BUILD));
    expect(bundleLocations(within)).toEqual([
      `[bundle] out/${BUILD}/chunks/db.js:2`,
      `[bundle] out/${BUILD}/chunks/main.js:3`,
      `[bundle] out/${BUILD}/chunks/main.js:5`,
    ]);
    const evidenceOf = (rows: Finding[]): string[] => rows.filter((f) => f.id.startsWith("SEC-GL-bundle") || f.id.startsWith("SEC-TH-")).map((f) => f.evidence).sort();
    expect(evidenceOf(outside)).toEqual(evidenceOf(within));
  });

  it.each([
    ["the link", (link: string) => link],
    ["the link with a trailing slash", (link: string) => `${link}/`],
    ["the link with two trailing slashes", (link: string) => `${link}//`],
    ["the link and a dot", (link: string) => `${link}/.`],
    ["a child of the link and its parent", (link: string) => `${link}/chunks/..`],
    ["the link and a dot, behind a dot", (link: string) => `${dirname(link)}/./${basename(link)}/.`],
  ])("refuses %s and starts no scanner on it", async (_label, spell) => {
    const mark = marker();
    const { repo, supplied, container } = fixture(mark);
    const link = join(container, "linked");
    symlinkSync(supplied, link);
    const findings = await scan(repo, spell(link));
    const row = findings.find((f) => f.id === "SEC-BUNDLE-00");
    expect(row?.coverageClass).toBe("core-not-run");
    expect(row?.evidence).toContain("the supplied path is or lies behind a symbolic link, which is not followed");
    expect(JSON.stringify(findings)).not.toContain(mark);
    expect(bundleOperands().filter((operand) => operand.includes(mark))).toEqual([]);
    expect(vi.mocked(execFileSync).mock.calls.filter(([bin, args]) => bin === "gitleaks" && (args as string[]).some((arg) => arg.includes(mark)))).toEqual([]);
  });

  it("scans a real folder given with a dot or a parent segment, from the one resolved path, and writes neither into a location", async () => {
    const mark = marker();
    scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
    const { repo, supplied, container } = fixture(mark);
    for (const spelling of [`${supplied}/.`, `${supplied}/chunks/..`, `${container}/./${BUILD}//`]) {
      vi.mocked(spawnSync).mockClear();
      const findings = await scan(repo, spelling);
      expect(bundleLocations(findings), spelling).toContain("[bundle] (supplied build)/chunks/main.js:3");
      expect(JSON.stringify(findings), spelling).not.toContain("/./");
      expect(JSON.stringify(findings), spelling).not.toContain(mark);
      // The scanners were handed one path with no dot segment, whatever the spelling was.
      expect(bundleOperands().every((operand) => !/(^|\/)\.{1,2}(\/|$)/.test(operand) && !operand.endsWith("/")), spelling).toBe(true);
    }
  });

  it("names neither the folder nor a scratch path in the row a failed scanner leaves", async () => {
    const mark = marker();
    const { repo, supplied } = fixture(mark);
    scanner.gitleaksFails = true;
    scanner.trufflehogOutput = `not json ${mark}`;
    const findings = await scan(repo, supplied);
    const gitleaks = findings.find((f) => f.id === "SEC-GL-00");
    const trufflehog = findings.find((f) => f.id === "SEC-TH-00");
    expect(gitleaks?.evidence).toBe("gitleaks failed to run: gitleaks run did not complete (exited with code 2)");
    expect(trufflehog?.evidence).toBe("TruffleHog failed to run: trufflehog exited 0 but its JSON stream did not parse");
    expect(JSON.stringify(findings)).not.toContain(mark);
    expect(JSON.stringify(findings)).not.toContain("/scratch/");
  });

  // 173-S1-1: the location of a bundle finding must not depend on how --dir was spelled.
  describe("every spelling of the audited folder, with the marker in the tree's path and in the bundle's", () => {
    const spellings: [string, (tree: string, linkDir: string) => string][] = [
      ["absolute", (tree) => tree],
      ["absolute with a trailing slash", (tree) => `${tree}/`],
      ["absolute with a dot", (tree) => `${tree}/.`],
      ["relative to the working folder", (tree) => relative(process.cwd(), tree)],
      ["relative with a trailing slash", (tree) => `${relative(process.cwd(), tree)}/`],
      ["relative with a dot", (tree) => `${relative(process.cwd(), tree)}/.`],
      ["through a link", (tree, linkDir) => { const link = join(linkDir, "tree-link"); symlinkSync(tree, link); return link; }],
      ["through a link with a dot", (tree, linkDir) => { const link = join(linkDir, "tree-link"); symlinkSync(tree, link); return `${link}/.`; }],
    ];
    const builds: [string, (f: { supplied: string; repo: string }) => string | undefined, string][] = [
      ["outside the tree", (f) => f.supplied, "(supplied build)"],
      ["inside the tree, supplied", (f) => join(f.repo, "out", BUILD), `out/${BUILD}`],
      ["found by Harvey itself", () => undefined, "dist"],
    ];
    // `workingFolder` is the folder the run starts in, for the spellings that name the tree relative to it (GitLab#3152).
    async function checkSpelling(spell: (tree: string, linkDir: string) => string, bundle: (f: { supplied: string; repo: string }) => string | undefined, where: string, workingFolder?: (tree: string) => string): Promise<void> {
        const bundleMark = marker();
        scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
        const f = fixture(bundleMark);
        const linkDir = mkdtempSync(join(tmpdir(), "harvey-bundle-path-links-"));
        containers.push(linkDir);
        const startedIn = process.cwd();
        let findings: Finding[];
        try {
          if (workingFolder) process.chdir(workingFolder(f.repo));
          findings = await scan(spell(f.repo, linkDir), bundle(f));
        } finally {
          process.chdir(startedIn);
        }
        expect(bundleLocations(findings)).toEqual([`[bundle] ${where}/chunks/db.js:2`, `[bundle] ${where}/chunks/main.js:3`, `[bundle] ${where}/chunks/main.js:5`]);
        // The ordinary source finding keeps its repository-relative location, whatever the spelling.
        expect(findings.filter((row) => row.location.startsWith("[source]") && row.id.startsWith("SEC-GL")).map((row) => row.location)).toEqual(["[source] src/ok.ts:1"]);
        const sarif = JSON.stringify(toSarif(findings, { coverageAbsent: "fixture" }, { baseUri: f.repo }));
        for (const [name, text] of [["findings", JSON.stringify(findings)], ["sarif", sarif]] as const) {
          for (const mark of [bundleMark, f.treeMark]) expect(text, `${name} ${mark}`).not.toContain(mark);
          expect(text, name).not.toContain(tmpdir());
        }
    }

    it.each(spellings.flatMap(([spelling, spell]) => builds.map(([build, bundle, where]) => ({ spelling, spell, build, bundle, where }))))(
      "--dir $spelling with a build $build: the location is repository-relative or labelled, and no output holds either marker",
      ({ spell, bundle, where }) => checkSpelling(spell, bundle, where),
    );

    // GitLab#3152: the target named from the folder that holds it, as an operator types it.
    const fromParent: [string, (tree: string) => string][] = [
      ["./repo", (tree) => `./${basename(tree)}`],
      ["repo", (tree) => basename(tree)],
      ["repo/", (tree) => `${basename(tree)}/`],
      ["./repo/.", (tree) => `./${basename(tree)}/.`],
    ];
    it.each(fromParent.flatMap(([spelling, spell]) => builds.map(([build, bundle, where]) => ({ spelling, spell, build, bundle, where }))))(
      "--dir $spelling, started from the folder that holds the tree, with a build $build: the location is repository-relative or labelled",
      ({ spell, bundle, where }) => checkSpelling(spell, bundle, where, (tree) => dirname(tree)),
    );
  });

  // 173-R1-1 / 173-S1-2: a `..` after a link is read the way the system reads it, or the path is refused.
  describe("a `..` after a link", () => {
    function linked(): { repo: string; supplied: string; container: string; linkDir: string; link: string; mark: string } {
      const mark = marker();
      const f = fixture(mark);
      const linkDir = mkdtempSync(join(tmpdir(), `harvey-${mark}-links-`));
      containers.push(linkDir);
      const link = join(linkDir, "linked");
      symlinkSync(f.supplied, link);
      return { ...f, linkDir, link, mark };
    }
    const refused = async (spelling: string, repo: string, mark: string) => {
      const findings = await scan(repo, spelling);
      const row = findings.find((f) => f.id === "SEC-BUNDLE-00");
      expect(row?.coverageClass).toBe("core-not-run");
      expect(row?.evidence).toContain("the supplied path is or lies behind a symbolic link, which is not followed");
      expect(JSON.stringify(findings)).not.toContain(mark);
      expect(bundleOperands().filter((operand) => operand.includes(mark))).toEqual([]);
    };

    it("refuses the link's parent, which the system reads as the target's parent and the text as the link's own folder", async () => {
      const { repo, link, mark } = linked();
      await refused(`${link}/..`, repo, mark);
    });

    it("refuses a sibling named after `..` when a decoy of that name exists beside the link, and when none does", async () => {
      const { repo, link, linkDir, container, mark } = linked();
      mkdirSync(join(container, "x", "chunks"), { recursive: true });
      writeFileSync(join(container, "x", "chunks", "main.js"), "real build\n");
      await refused(`${link}/../x`, repo, mark);
      mkdirSync(join(linkDir, "x", "chunks"), { recursive: true });
      writeFileSync(join(linkDir, "x", "chunks", "main.js"), "decoy\n");
      vi.mocked(spawnSync).mockClear();
      await refused(`${link}/../x`, repo, mark);
    });

    it("refuses a path whose text exists and whose system reading does not", async () => {
      const { repo, link, linkDir, mark } = linked();
      mkdirSync(join(linkDir, "only-by-text"), { recursive: true });
      await refused(`${link}/../only-by-text`, repo, mark);
    });

    it("still scans a build under a linked parent that is named without `..`, with or without a trailing slash", async () => {
      const mark = marker();
      scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
      const f = fixture(mark);
      const linkDir = mkdtempSync(join(tmpdir(), `harvey-${mark}-volume-`));
      containers.push(linkDir);
      symlinkSync(f.container, join(linkDir, "volume"));
      for (const spelling of [join(linkDir, "volume", BUILD), `${join(linkDir, "volume", BUILD)}/`]) {
        const findings = await scan(f.repo, spelling);
        expect(bundleLocations(findings), spelling).toContain("[bundle] (supplied build)/chunks/main.js:3");
        expect(findings.find((row) => row.id === "SEC-BUNDLE-00"), spelling).toBeUndefined();
        expect(JSON.stringify(findings), spelling).not.toContain(mark);
      }
    });
  });

  // 173-S1-1: a scanner path no spelling of the audited folder explains is counted and never printed.
  it("withholds and counts a secret location that falls outside every spelling of the audited folder", async () => {
    const mark = marker();
    scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
    scanner.strayFile = join(tmpdir(), `harvey-${mark}-elsewhere`, "x.js");
    const { repo } = fixture(marker());
    const result = await runMechanicalScanDetailed({ dir: repo, skipNetworkChecks: true, secretVerificationTier: "free" });
    const stray = result.findings.filter((row) => row.location === "[source] (location outside the audited folder):2");
    expect(stray.length).toBe(1);
    expect(result.withheldLocations).toBe(1);
    expect(result.findings.filter((row) => JSON.stringify(row).includes(mark)).map((row) => JSON.stringify(row))).toEqual([]);
    expect(result.findings.filter((row) => row.location === "[source] src/ok.ts:1").length).toBe(1);
  });
});

// GitLab#3153: a finding is classified as documentation or example from the path below the build folder (or the repository-relative
// path of a build inside the tree), never from the folders the operator stored the build or the tree under.
describe("documentation and example classification ignores the folders above the build and the tree (GitLab#3153)", () => {
  const credentialRule = "npm-access-token";

  // A tree and a supplied build, both stored below `top/<above>`, each holding a build in the three ways of `fixture`.
  function storedUnder(above: string): { top: string; repo: string; supplied: string } {
    const top = mkdtempSync(join(tmpdir(), "harvey-stored-"));
    containers.push(top);
    const repo = join(top, above, "repo");
    const supplied = join(top, above, BUILD);
    for (const [path, text] of [["package.json", JSON.stringify({ name: "x", version: "1.0.0" })], ["src/ok.ts", "export const ok = 1;\n"]] as const) {
      mkdirSync(dirname(join(repo, path)), { recursive: true });
      writeFileSync(join(repo, path), text);
    }
    for (const folder of [supplied, join(repo, "out", BUILD), join(repo, "dist"), join(repo, "docs", BUILD)]) {
      for (const path of ["chunks/main.js", "chunks/db.js", "config.template"]) {
        mkdirSync(dirname(join(folder, path)), { recursive: true });
        writeFileSync(join(folder, path), "x\n");
      }
    }
    return { top, repo, supplied };
  }
  const severities = (findings: Finding[]): Record<string, string> => Object.fromEntries(
    findings.filter((f) => (f.location.startsWith("[bundle]") || f.location.startsWith("[source]")) && (f.id.startsWith("SEC-GL-") || f.id.startsWith("SEC-TH-UNTESTED")) && f.id !== "SEC-GL-ALLOW-00")
      .map((f) => [f.location, f.severity]),
  );
  const arm = (): void => {
    scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
    scanner.rule = credentialRule;
  };

  it("grades the same credential alike for a build stored under `examples`, under `docs` and under a plain folder", async () => {
    arm();
    const seen: Record<string, Record<string, string>> = {};
    for (const above of ["examples", "docs", "plain"]) {
      const { repo, supplied } = storedUnder(above);
      seen[above] = severities(await scan(repo, supplied));
    }
    expect(seen.plain).toEqual({
      "[source] src/ok.ts:1": "Critical",
      "[bundle] (supplied build)/chunks/main.js:5": "Critical",
      "[bundle] (supplied build)/chunks/db.js:2": "High",
    });
    expect(seen.examples).toEqual(seen.plain);
    expect(seen.docs).toEqual(seen.plain);
  });

  it("grades a tree stored under `docs` alike for the found build, the supplied build inside it and the source", async () => {
    arm();
    for (const above of ["docs", "examples", "plain"]) {
      const { repo } = storedUnder(above);
      expect(severities(await scan(repo)), above).toEqual({
        "[source] src/ok.ts:1": "Critical",
        "[bundle] dist/chunks/main.js:5": "Critical",
        "[bundle] dist/chunks/db.js:2": "High",
      });
      expect(severities(await scan(repo, join(repo, "out", BUILD))), above).toEqual({
        "[source] src/ok.ts:1": "Critical",
        [`[bundle] out/${BUILD}/chunks/main.js:5`]: "Critical",
        [`[bundle] out/${BUILD}/chunks/db.js:2`]: "High",
      });
    }
  });

  it("grades the source pass alike when the scratch folder the copy is made in sits under `examples`", async () => {
    arm();
    const { top, repo } = storedUnder("plain");
    const scratch = join(top, "examples", "tmp");
    mkdirSync(scratch, { recursive: true });
    const before = process.env.TMPDIR;
    process.env.TMPDIR = scratch;
    try {
      expect(severities(await scan(repo))["[source] src/ok.ts:1"]).toBe("Critical");
    } finally {
      if (before === undefined) delete process.env.TMPDIR;
      else process.env.TMPDIR = before;
    }
  });

  it("keeps the documentation demotion for a file under docs/ inside the build, inside the tree, and for a build inside the tree's docs folder", async () => {
    arm();
    scanner.bundleExtra = ["docs/guide.js"];
    scanner.sourceExtra = ["docs/guide.js"];
    const { repo, supplied } = storedUnder("plain");
    const outside = await scan(repo, supplied);
    expect(severities(outside)).toMatchObject({
      "[bundle] (supplied build)/docs/guide.js:7": "Low",
      "[bundle] (supplied build)/chunks/main.js:5": "Critical",
      "[source] docs/guide.js:7": "Low",
      "[source] src/ok.ts:1": "Critical",
    });
    expect(outside.find((f) => f.location === "[bundle] (supplied build)/docs/guide.js:7")?.taxonomy).toContain("docs/example context");
    // A build whose own repository-relative path runs through docs/ is documentation content of the tree, as it was.
    scanner.bundleExtra = [];
    expect(severities(await scan(repo, join(repo, "docs", BUILD)))).toMatchObject({ [`[bundle] docs/${BUILD}/chunks/main.js:5`]: "Low" });
  });
});

// GitLab#3163: the audited folder is read by the system's reading and by its spelling, and both must name one folder.
describe("a --dir spelled with a parent step after a link (GitLab#3163)", () => {
  // top/repo/sub holds the target's own files; top/link leads to it; top/dist is a decoy build that only the text `link/..` names.
  function decoyed(): { top: string; repo: string; link: string } {
    const top = mkdtempSync(join(tmpdir(), "harvey-decoy-"));
    containers.push(top);
    const repo = join(top, "repo");
    for (const [path, text] of [["package.json", JSON.stringify({ name: "x", version: "1.0.0" })], ["src/ok.ts", "export const ok = 1;\n"], ["sub/.keep", "\n"], ["dist/chunks/main.js", "real\n"]] as const) {
      mkdirSync(dirname(join(repo, path)), { recursive: true });
      writeFileSync(join(repo, path), text);
    }
    mkdirSync(join(top, "dist", "chunks"), { recursive: true });
    writeFileSync(join(top, "dist", "chunks", "main.js"), "decoy\n");
    const link = join(top, "link");
    symlinkSync(join(repo, "sub"), link);
    return { top, repo, link };
  }
  const scannerCalls = (): number => vi.mocked(spawnSync).mock.calls.filter(([bin]) => bin === "trufflehog").length + vi.mocked(execFileSync).mock.calls.filter(([bin]) => bin === "gitleaks").length;

  it.each([
    ["the link's parent", (link: string) => `${link}/..`],
    ["the link's parent, with a trailing slash", (link: string) => `${link}/../`],
    ["the link's parent, reached through a sibling folder of the target", (link: string) => `${link}/../sub/..`],
  ])("refuses %s, names no path, and scans nothing from the decoy build", async (_label, spell) => {
    scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
    const { link, top } = decoyed();
    await expect(scan(spell(link))).rejects.toThrow(AUDITED_FOLDER_REFUSAL);
    expect(AUDITED_FOLDER_REFUSAL).not.toContain(top);
    expect(scannerCalls()).toBe(0);
    expect(vi.mocked(spawnSync).mock.calls.concat(vi.mocked(execFileSync).mock.calls as never).flatMap(([, args]) => args as string[]).filter((a) => a.includes(top))).toEqual([]);
  });

  // 182-S1-1: when the system gives no answer, the text's folder is never audited in its place.
  it.each([
    ["a broken link", (top: string) => { symlinkSync(join(top, "gone"), join(top, "broken")); return join(top, "broken"); }],
    ["a link that points at itself", (top: string) => { symlinkSync("selfloop", join(top, "selfloop")); return join(top, "selfloop"); }],
  ])("refuses a parent step after %s, whose text names the folder holding a decoy build, and scans nothing", async (_label, make) => {
    scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
    const { top } = decoyed();
    const link = make(top);
    for (const spelling of [`${link}/..`, `${link}/../`]) {
      await expect(scan(spelling), spelling).rejects.toThrow(AUDITED_FOLDER_UNRESOLVED);
    }
    expect(AUDITED_FOLDER_UNRESOLVED).not.toContain(top);
    expect(scannerCalls()).toBe(0);
  });

  it("keeps the ordinary absent-folder failure for a typed folder that no reading names, and does not call it a link", async () => {
    const { top } = decoyed();
    const failure = await scan(join(top, "no-such-folder")).then(() => undefined, (error: unknown) => String(error));
    expect(failure).toBeDefined();
    expect(failure).not.toContain(AUDITED_FOLDER_UNRESOLVED);
    expect(failure).not.toContain(AUDITED_FOLDER_REFUSAL);
    expect(scannerCalls()).toBe(0);
  });

  it("still scans a target reached through a link that has no parent step after it, spelled with or without a trailing slash or dot", async () => {
    scanner.secret = ["Zk", "q9Hh7", "Vx2NwLp4", "Rt8Bc"].join("");
    const { top, repo } = decoyed();
    const targetLink = join(top, "target-link");
    symlinkSync(repo, targetLink);
    for (const spelling of [targetLink, `${targetLink}/`, `${targetLink}/.`]) {
      const findings = await scan(spelling);
      expect(bundleLocations(findings), spelling).toContain("[bundle] dist/chunks/main.js:5");
      expect(JSON.stringify(findings), spelling).not.toContain("decoy");
    }
    expect(vi.mocked(spawnSync).mock.calls.concat(vi.mocked(execFileSync).mock.calls as never).flatMap(([, args]) => args as string[]).filter((a) => a.startsWith(join(top, "dist")))).toEqual([]);
  });
});

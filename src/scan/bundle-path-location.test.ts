// GitLab#3145: a built-bundle folder the operator supplies from outside the audited tree has an absolute path that names the
// operator's machine, and every bundle finding used to carry it into the findings file, the SARIF export and the report. These
// tests drive runMechanicalScan, the seam quick-scan and scan share, with the real resolveBundleScan and the real scanSecrets,
// over a target on disk and a supplied folder whose own path holds a marker built at run time. Only the scanner programs are
// faked, and they answer the way the real ones do: with absolute file paths under the folder they were given. Network and Semgrep
// are stubbed the way bundle-scan-seam.test.ts stubs them.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { toSarif } from "../sarif.js";

// The folder every fake scanner treats as the bundle: any operand whose last segment is this name.
const BUILD = "build-out";
const scanner = vi.hoisted(() => ({ gitleaksFails: false, trufflehogOutput: undefined as string | undefined, secret: "" }));

const bundleOperand = (args: string[]): string | undefined => {
  const operand = args.at(-1);
  return operand !== undefined && basename(operand) === "build-out" ? operand : undefined;
};

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
      if (bin === "osv-scanner") throw Object.assign(new Error("offline fixture"), { code: "ENOENT" });
      if (bin !== "gitleaks") return actual.execFileSync(bin as never, args as never, opts as never);
      const dir = args[args.indexOf("-s") + 1]!;
      if (basename(dir) === "build-out" && scanner.gitleaksFails) {
        throw Object.assign(new Error(`Command failed: gitleaks detect --no-git -s ${dir} --report-path /scratch/report.json`), { status: 2 });
      }
      const hits = basename(dir) !== "build-out" ? [] : [
        { RuleID: "generic-api-key", Description: "Generic API Key", File: join(dir, "chunks", "main.js"), StartLine: 5, EndLine: 5, Match: `apiKey = "${scanner.secret}"`, Secret: scanner.secret },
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
vi.mock("./supply-chain.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./supply-chain.js")>();
  return { ...actual, checkSlopsquat: vi.fn(async () => []), checkLicenseCompliance: vi.fn(async () => []) };
});
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { runMechanicalScan } = await import("./mechanical.js");

const containers: string[] = [];
afterEach(() => {
  scanner.gitleaksFails = false;
  scanner.trufflehogOutput = undefined;
  vi.mocked(spawnSync).mockClear();
  vi.mocked(execFileSync).mockClear();
  for (const dir of containers.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// The marker stands for the operator's account name inside the supplied folder's absolute path; it is built from pieces so
// no run holds it as a literal, and so a leak shows up as exactly this string.
const marker = (): string => ["acct", "marker", Math.random().toString(36).slice(2, 10)].join("-");

function fixture(mark: string): { repo: string; supplied: string; container: string } {
  const container = mkdtempSync(join(tmpdir(), `harvey-${mark}-`));
  containers.push(container);
  const repo = mkdtempSync(join(tmpdir(), "harvey-bundle-path-repo-"));
  containers.push(repo);
  for (const [path, text] of [["package.json", JSON.stringify({ name: "x", version: "1.0.0" })], ["src/ok.ts", "export const ok = 1;\n"]] as const) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  const supplied = join(container, BUILD);
  for (const path of ["chunks/main.js", "chunks/db.js", "config.template"]) {
    mkdirSync(dirname(join(supplied, path)), { recursive: true });
    writeFileSync(join(supplied, path), "x\n");
  }
  return { repo, supplied, container };
}

const scan = (dir: string, bundleDir: string): Promise<Finding[]> => runMechanicalScan({ dir, bundleDir, skipNetworkChecks: true });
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

    const inside = join(repo, "out", BUILD);
    for (const path of ["chunks/main.js", "chunks/db.js", "config.template"]) {
      mkdirSync(dirname(join(inside, path)), { recursive: true });
      writeFileSync(join(inside, path), "x\n");
    }
    const within = await scan(repo, inside);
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
});

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { checkKnownDependencyCVEs, checkNextVersionCVEs, CURATED_CLAIMS, curatedSourceDisclosure, nextEolSourceDisclosure, osvUnavailableFinding, readCuratedSourceGaps, resolvedTree, runOsvScanner } from "./dependencies.js";
import { curatedSourceGaps, type CuratedSourceGap } from "./curated-source-gaps.js";
import { buildSbom, collectDependencies, isComparableVersion, lockfileSourceForReport, parsePnpmLock } from "../sbom.js";

// The scan seam below runs the real registry; only the network, secret and Semgrep passes are replaced.
// Every lockfile here has an unresolved version, so osv-scanner is never started, and one that was
// would fail the test rather than answer.
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return { ...actual, execFileSync: vi.fn((bin: string, args: string[], opts: unknown) => {
    if (bin === "osv-scanner") throw new Error("osv-scanner must not run for a lockfile with an unresolved version");
    return actual.execFileSync(bin as never, args as never, opts as never);
  }) };
});
vi.mock("./supply-chain.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./supply-chain.js")>();
  return { ...actual, checkSlopsquat: vi.fn(async () => []), checkLicenseCompliance: vi.fn(async () => []) };
});
vi.mock("./secrets.js", async (importOriginal) => ({ ...await importOriginal<typeof import("./secrets.js")>(), scanSecrets: vi.fn(() => []), resolveBundleScan: vi.fn(() => ({})) }));
vi.mock("./semgrep.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./semgrep.js")>();
  return { ...actual, runSemgrep: vi.fn(() => ({ result: { results: [], errors: [], paths: { scanned: [], skipped: [] }, time: { rules: [], fixpoint_timeouts: [] } } })) };
});

const { assembleEngagementDocument } = await import("../audit-report.js");
const { conservationLedger } = await import("../conservation-ledger.js");
const { renderFidelityBreaches } = await import("../render-fidelity.js");
const { toSarif } = await import("../sarif.js");
const { buildHtml } = await import("../../report-template/render.mjs");
const { esc } = await import("../../report-template/sections.mjs");
const { runMechanicalScanDetailed } = await import("./mechanical.js");
const { MechanicalScanContext } = await import("./mechanical-context.js");

// The reader the registry hands readCuratedSourceGaps: the scan context's own bounded reader over a directory.
function admittedReader(dir: string): (path: string) => string | undefined {
  const context = new MechanicalScanContext(dir);
  return (path) => context.readAdmittedText(path);
}

// GitLab #2672: a curated package installed from a git, file or URL source has no comparable version in
// the lockfile, so the curated checks drew no row and the report said nothing about the copy.
const SAFE = "99.0.0";
const CURATED = [...new Set(CURATED_CLAIMS.map((claim) => claim.pkg))];
const NAMES = new Set([...CURATED, "next"]);

type Copy = { release: string } | { source: string };

interface Format {
  label: string;
  file: string;
  /** One lockfile recording `name` once per copy, in the order given. */
  write: (name: string, copies: Copy[]) => string;
  /** What the report prints for the source the lockfile records. */
  printed: (source: string) => string;
}

const printedAsIs = (source: string): string => lockfileSourceForReport(source);

const FORMATS: Format[] = [
  {
    label: "package-lock v3, no version recorded",
    file: "package-lock.json",
    write: (name, copies) => JSON.stringify({ name: "t", lockfileVersion: 3, packages: {
      "": { name: "t" },
      ...Object.fromEntries(copies.map((copy, i) => [i === copies.length - 1 ? `node_modules/${name}` : `node_modules/@holder/dep${i}/node_modules/${name}`, "release" in copy ? { version: copy.release } : { resolved: copy.source }])),
    } }),
    printed: printedAsIs,
  },
  {
    label: "package-lock v1, source in the version slot",
    file: "package-lock.json",
    write: (name, copies) => JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: Object.fromEntries(copies.map((copy, i) => [
      i === copies.length - 1 ? name : `holder${i}`,
      i === copies.length - 1 ? { version: "release" in copy ? copy.release : copy.source } : { version: "1.0.0", dependencies: { [name]: { version: "release" in copy ? copy.release : copy.source } } },
    ])) }),
    printed: printedAsIs,
  },
  {
    label: "pnpm lockfile 9, source key and no version line",
    file: "pnpm-lock.yaml",
    write: (name, copies) => {
      const keys = copies.map((copy) => ("release" in copy ? { key: `${name}@${copy.release}`, resolution: "{integrity: sha512-AAAA}" } : { key: `${name}@${copy.source}`, resolution: `{tarball: ${copy.source}}` }));
      return ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", `      '${name}':`, "        specifier: '*'", `        version: ${keys.at(-1)!.key.slice(name.length + 1)}`, "", "packages:", "",
        ...keys.flatMap((k) => [`  '${k.key}':`, `    resolution: ${k.resolution}`, ""]), "snapshots:", "", ...keys.flatMap((k) => [`  '${k.key}': {}`, ""])].join("\n");
    },
    printed: printedAsIs,
  },
  {
    label: "yarn berry, local package",
    file: "yarn.lock",
    write: (name, copies) => ["__metadata:", "  version: 6", "", ...copies.flatMap((copy, i) => "release" in copy
      ? [`"${name}@npm:^${copy.release}":`, `  version: ${copy.release}`, `  resolution: "${name}@npm:${copy.release}"`, ""]
      : [`"${name}@portal:../local/${i}::locator=t%40workspace%3A.":`, "  version: 0.0.0-use.local", `  resolution: "${name}@portal:../local/${i}::locator=t%40workspace%3A."`, ""])].join("\n"),
    printed: () => "portal:../local/",
  },
  {
    label: "yarn classic, no version line",
    file: "yarn.lock",
    write: (name, copies) => ["# yarn lockfile v1", "", ...copies.flatMap((copy, i) => "release" in copy
      ? [`"${name}@^${copy.release}":`, `  version "${copy.release}"`, `  resolved "https://registry.npmjs.org/${name}/-/x-${copy.release}.tgz#abc"`, ""]
      : [`"${name}@file:${i}":`, `  resolved "${copy.source}"`, ""])].join("\n"),
    printed: printedAsIs,
  },
];

const SOURCES: string[] = ["github:acme/fork#abc1234", "file:../local/copy", "https://example.test/copy.tgz"];

function gapsOf(format: Format, name: string, copies: Copy[]): CuratedSourceGap[] {
  return curatedSourceGaps(format.file, format.write(name, copies), NAMES);
}

function treeOf(format: Format, name: string, copies: Copy[]): ReturnType<typeof resolvedTree> {
  const dir = mkdtempSync(join(tmpdir(), "harvey-curated-tree-"));
  try {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { [name]: "*" } }));
    writeFileSync(join(dir, format.file), format.write(name, copies));
    return resolvedTree(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("curatedSourceGaps names each copy the lockfile records without a comparable version (#2672)", () => {
  for (const format of FORMATS) {
    it(`${format.label}: a source-only copy of every curated package and next is named, a release copy never is`, () => {
      for (const name of NAMES) {
        for (const source of SOURCES) {
          const gaps = gapsOf(format, name, [{ source }]);
          expect(gaps.map((gap) => [gap.lockfile, gap.name]), `${name} from ${source}`).toEqual([[format.file, name]]);
          expect(gaps[0]!.source, `${name} from ${source}`).toContain(format.printed(source));
          expect(gaps[0]!.why.length).toBeGreaterThan(20);
        }
        expect(gapsOf(format, name, [{ release: SAFE }]), `${name} as a release`).toEqual([]);
      }
    });

    it(`${format.label}: a release copy beside a source copy is not named, in either order`, () => {
      for (const name of NAMES) {
        for (const copies of [[{ release: SAFE }, { source: SOURCES[0]! }], [{ source: SOURCES[0]! }, { release: SAFE }]] satisfies Copy[][]) {
          const gaps = gapsOf(format, name, copies);
          expect(gaps, `${name} ${JSON.stringify(copies)}`).toHaveLength(1);
          expect(gaps[0]!.name).toBe(name);
          expect(gaps[0]!.source).not.toContain(SAFE);
        }
      }
    });

    it(`${format.label}: two source copies of one package are two gaps and a package that is not curated is none`, () => {
      expect(gapsOf(format, "undici", [{ source: SOURCES[0]! }, { source: SOURCES[1]! }])).toHaveLength(2);
      expect(gapsOf(format, "left-pad", [{ source: SOURCES[0]! }])).toEqual([]);
    });

    // One reading of the lockfile decides both: every copy is either a version the checks judge or a gap, never both and never neither.
    it(`${format.label}: each copy is judged or named, once`, () => {
      for (const copies of [[{ release: SAFE }, { source: SOURCES[0]! }], [{ source: SOURCES[1]! }, { release: SAFE }], [{ source: SOURCES[2]! }]] satisfies Copy[][]) {
        const judged = [...(treeOf(format, "undici", copies)?.candidates.get("undici") ?? [])].filter(isComparableVersion);
        expect(judged.length + gapsOf(format, "undici", copies).length, JSON.stringify(copies)).toBe(copies.length);
        expect(judged.length, JSON.stringify(copies)).toBe(copies.filter((copy) => "release" in copy).length);
      }
    });
  }

  it("package-lock v3: a link whose target entry records a version is judged, and one with no target entry is named", () => {
    // What `npm install ./vendor/jwt` writes: the link and, under the target's own path, an entry with name and version.
    const withTarget = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t" },
      "node_modules/jsonwebtoken": { resolved: "vendor/jwt", link: true },
      "vendor/jwt": { name: "jsonwebtoken", version: "8.5.1" } } });
    expect(curatedSourceGaps("package-lock.json", withTarget, NAMES)).toEqual([]);
    // A workspace package named like a curated one is the same shape.
    const workspace = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t", workspaces: ["packages/*"] },
      "node_modules/undici": { resolved: "packages/undici", link: true },
      "packages/undici": { name: "undici", version: "5.0.0" } } });
    expect(curatedSourceGaps("package-lock.json", workspace, NAMES)).toEqual([]);
    // A target that records no version, or another package's name, leaves the link unjudged.
    const noVersion = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t" },
      "node_modules/undici": { resolved: "vendor/u", link: true }, "vendor/u": { name: "undici" } } });
    expect(curatedSourceGaps("package-lock.json", noVersion, NAMES)).toMatchObject([{ name: "undici", source: "link:vendor/u" }]);
    const renamed = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t" },
      "node_modules/undici": { resolved: "vendor/u", link: true }, "vendor/u": { name: "other", version: "1.0.0" } } });
    expect(curatedSourceGaps("package-lock.json", renamed, NAMES)).toMatchObject([{ name: "undici", source: "link:vendor/u" }]);
    const dangling = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t" }, "node_modules/undici": { resolved: "../undici", link: true } } });
    expect(curatedSourceGaps("package-lock.json", dangling, NAMES)).toMatchObject([{ name: "undici", source: "link:../undici" }]);
  });

  it("package-lock v3: the linked copy draws its curated row and no disclosure", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-curated-link-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { jsonwebtoken: "file:vendor/jwt" } }));
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t" },
        "node_modules/jsonwebtoken": { resolved: "vendor/jwt", link: true }, "vendor/jwt": { name: "jsonwebtoken", version: "8.5.1" } } }));
      const rows = checkKnownDependencyCVEs({ jsonwebtoken: "file:vendor/jwt" }, "package.json", resolvedTree(dir));
      expect(rows.map((f) => f.id)).toContain("DEP-CVE-2022-23540");
      expect(readCuratedSourceGaps(admittedReader(dir), ["package-lock.json"]).gaps).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("pnpm: a source entry that records a version is judged like a source copy in package-lock v3 and Yarn, and one that records none is named", () => {
    const lock = (versionLine: string[]): string => ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      next:", "        specifier: github:vercel/next.js#abc1234", "        version: https://codeload.github.com/vercel/next.js/tar.gz/abc1234", "",
      "packages:", "", "  next@https://codeload.github.com/vercel/next.js/tar.gz/abc1234:", "    resolution: {tarball: https://codeload.github.com/vercel/next.js/tar.gz/abc1234}", ...versionLine, "",
      "snapshots:", "", "  next@https://codeload.github.com/vercel/next.js/tar.gz/abc1234: {}", ""].join("\n");
    const dir = mkdtempSync(join(tmpdir(), "harvey-curated-pnpm-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { next: "github:vercel/next.js#abc1234" } }));
      writeFileSync(join(dir, "pnpm-lock.yaml"), lock(["    version: 13.0.0"]));
      expect(curatedSourceGaps("pnpm-lock.yaml", lock(["    version: 13.0.0"]), NAMES)).toEqual([]);
      expect(resolvedTree(dir)?.candidates.get("next")).toEqual(["13.0.0"]);
      expect(checkNextVersionCVEs("github:vercel/next.js#abc1234", "package.json", resolvedTree(dir)).map((f) => [f.id, f.severity])).toEqual([["DEP-NEXT-EOL", "Medium"]]);
      expect(curatedSourceGaps("pnpm-lock.yaml", lock([]), NAMES)).toMatchObject([{ name: "next", source: "https://codeload.github.com/…/abc1234" }]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("names a pnpm importer link to a local directory", () => {
    const pnpm = ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      axios:", "        specifier: link:../axios", "        version: link:../axios", ""].join("\n");
    expect(curatedSourceGaps("pnpm-lock.yaml", pnpm, NAMES)).toMatchObject([{ name: "axios", source: "link:../axios" }]);
  });

  it("names a package-lock v1 alias descriptor under the package it selects", () => {
    const lock = JSON.stringify({ lockfileVersion: 1, dependencies: { renamed: { version: "npm:undici@^7.0.0" } } });
    expect(curatedSourceGaps("package-lock.json", lock, NAMES)).toMatchObject([{ name: "undici", source: "npm:undici@^7.0.0" }]);
  });

  it("names a pnpm lockfile 5 git entry through its name field when it records no version", () => {
    const lock = ["lockfileVersion: 5.4", "", "packages:", "", "  github.com/acme/undici/abc1234:", "    resolution: {tarball: https://codeload.github.com/acme/undici/tar.gz/abc1234}", "    name: undici", ""].join("\n");
    expect(curatedSourceGaps("pnpm-lock.yaml", lock, NAMES)).toMatchObject([{ name: "undici", source: "https://codeload.github.com/…/abc1234" }]);
  });

  it("reads no lockfile of a kind it does not parse, and no text that is not a lockfile", () => {
    expect(curatedSourceGaps("bun.lockb", "undici@github:a/b", NAMES)).toEqual([]);
    expect(curatedSourceGaps("package-lock.json", "{not json", NAMES)).toEqual([]);
  });
});

// GitLab #2672 fix round 1, finding 504-S1-1: a source is printed from its structure, never from a pattern that recognises a credential.
describe("lockfileSourceForReport strips a source by structure", () => {
  const CASES: { shape: string; source: string; canary: string; printed: string }[] = [
    { shape: "letters-only token as the user name", source: "git+https://lettersonlytokenvalue@github.com/acme/undici.git#abc1234", canary: "lettersonlytokenvalue", printed: "https://github.com/acme/undici.git#abc1234" },
    { shape: "mixed-case token as the user name", source: "git+https://AbCdEfGhIjKlMnOpQrStUvWxYz@github.com/org/repo.git", canary: "AbCdEfGhIjKlMnOpQrStUvWxYz", printed: "https://github.com/org/repo.git" },
    { shape: "user name and password", source: "git+https://deploy:hunter2pw@host.example.com/org/repo.git#v1.2.3", canary: "hunter2pw", printed: "https://host.example.com/org/repo.git" },
    { shape: "token in the query", source: "https://host.example.com/jwt.tgz?token=Yw9vL4qMn3oC8yS5uZ7x", canary: "Yw9vL4qMn3oC8yS5uZ7x", printed: "https://host.example.com/…/jwt.tgz" },
    { shape: "signed query", source: "https://s3.example.com/bucket/pkg.tgz?X-Amz-Signature=0123456789abcdef0123&X-Amz-Credential=AKIAQQQQQQQQ", canary: "AKIAQQQQQQQQ", printed: "https://s3.example.com/…/pkg.tgz" },
    { shape: "token in a path segment", source: "https://npm-proxy.fury.io/Zq8vK3pLm2nB7xR4tY6w/acme/axios/-/axios-1.0.0.tgz", canary: "Zq8vK3pLm2nB7xR4tY6w", printed: "https://npm-proxy.fury.io/…/axios-1.0.0.tgz" },
    { shape: "scheme without slashes", source: "https:slashlessuser:slashlesspass@host.example.com/pkg.tgz", canary: "slashlessuser", printed: "https://host.example.com/…/pkg.tgz" },
    { shape: "token in the fragment", source: "https://host.example.com/pkg.tgz#access=fragmenttokenvalue", canary: "fragmenttokenvalue", printed: "https://host.example.com/…/pkg.tgz" },
    { shape: "ssh user", source: "git+ssh://secretsshuser@github.com/acme/undici.git#0123456789abcdef", canary: "secretsshuser", printed: "ssh://github.com/acme/undici.git#0123456789ab…" },
    { shape: "scp-like address that does not parse", source: "scpuser@github.com:acme/undici.git", canary: "scpuser", printed: "a git source" },
    { shape: "absolute file URL", source: "file:///Users/alicesmith/work/next", canary: "alicesmith", printed: "an absolute path outside the project" },
    { shape: "absolute link path", source: "link:/home/alicesmith/work/next", canary: "alicesmith", printed: "an absolute path outside the project" },
    { shape: "absolute path", source: "/Users/alicesmith/work/next", canary: "alicesmith", printed: "an absolute path outside the project" },
    { shape: "something that is not a source", source: "https://%zz@@", canary: "%zz", printed: "a URL source" },
  ];

  for (const { shape, source, canary, printed } of CASES) {
    it(`${shape}: prints ${printed} and not the secret`, () => {
      const out = lockfileSourceForReport(source);
      expect(out).toBe(printed);
      expect(out).not.toContain(canary);
    });
  }

  it("keeps what locates the copy: a commit fragment, a semver range, a relative path and a shorthand", () => {
    expect(lockfileSourceForReport("github:acme/undici#semver:^7.0.0")).toBe("github:acme/undici#semver:^7.0.0");
    // A commit longer than 12 characters prints as its first 12 and an ellipsis (GitLab#2773).
    expect(lockfileSourceForReport("github:acme/undici#0123456789abcdef0123456789abcdef01234567")).toBe("github:acme/undici#0123456789ab…");
    expect(lockfileSourceForReport("file:../local/copy")).toBe("file:../local/copy");
    expect(lockfileSourceForReport("portal:../local/copy")).toBe("portal:../local/copy");
    expect(lockfileSourceForReport(undefined)).toBe("no source recorded");
  });
});

describe("the two disclosure rows", () => {
  const gaps: CuratedSourceGap[] = [
    { lockfile: "package-lock.json", name: "undici", source: "github:acme/undici#abc1234", why: "the lockfile's version field holds a source, not a release version" },
    { lockfile: "services/api/pnpm-lock.yaml", name: "axios", source: "file:../axios", why: "the lockfile's package key holds a source, not a release version" },
    { lockfile: "package-lock.json", name: "next", source: "https://example.test/…/next.tgz", why: "the lockfile's version field holds a source, not a release version" },
  ];

  // GitLab #3255 curated next advisories, so a next copy with no comparable version is unassessed by BOTH checks: the
  // curated row names it with the other packages, and the end-of-life row names only next.
  it("names each copy in the check that judged it, each row naming package, source, reason, provenance and falsifier", () => {
    const [curated] = curatedSourceDisclosure(gaps);
    const [eol] = nextEolSourceDisclosure(gaps);
    expect([curated!.id, eol!.id]).toEqual(["DEP-CURATED-00", "DEP-NEXT-EOL-00"]);
    for (const row of [curated!, eol!]) {
      expect(row.taxonomy).toBe("Known-vulnerable dependency — coverage not assessed");
      expect(row.severity).toBe("Info");
      expect(row.dependency, "a coverage row names no package of its own").toBeUndefined();
      expect(row.evidence).toMatch(/^Not assessed: /);
      expect(row.evidence).toContain("MEASURED");
      expect(row.evidence).toContain("Falsifier:");
    }
    expect(curated!.evidence).toContain("undici in package-lock.json, installed from github:acme/undici#abc1234");
    expect(curated!.evidence).toContain("axios in services/api/pnpm-lock.yaml, installed from file:../axios");
    expect(curated!.evidence).toContain("next in package-lock.json, installed from https://example.test/…/next.tgz");
    expect(curated!.evidence).toContain("axios, jsonwebtoken, next, undici, ws");
    expect(eol!.evidence).toContain("next in package-lock.json, installed from https://example.test/…/next.tgz");
    expect(eol!.evidence).not.toContain("undici");
  });

  it("draws no row when there is nothing to disclose, and none of the other check's rows", () => {
    expect(curatedSourceDisclosure([])).toEqual([]);
    expect(nextEolSourceDisclosure([])).toEqual([]);
    expect(curatedSourceDisclosure(gaps.filter((gap) => gap.name === "next")).map((row) => row.id)).toEqual(["DEP-CURATED-00"]);
    expect(curatedSourceDisclosure(gaps.filter((gap) => gap.name === "left-pad"))).toEqual([]);
    expect(nextEolSourceDisclosure(gaps.filter((gap) => gap.name !== "next"))).toEqual([]);
  });
});

describe("a Yarn Berry local package is not a release (#2672, adjacent defect of #2664)", () => {
  it("draws no curated advisory row for jsonwebtoken at 0.0.0-use.local, which read as 0.0.0 matched every 'introduced 0' range", () => {
    const tree = treeOf(FORMATS[3]!, "jsonwebtoken", [{ source: "../jwt" }]);
    expect(tree?.candidates.get("jsonwebtoken")).toEqual(["0.0.0-use.local"]);
    expect(checkKnownDependencyCVEs({ jsonwebtoken: "portal:../jwt" }, "package.json", tree)).toEqual([]);
  });
});

// GitLab #2672 fix round 1, finding 504-S1-3: a peer suffix is cut with the linear helper, not `/\(.*$/`, which retries from every `(`.
describe("a long run of parentheses in a pnpm lockfile is read in linear time", () => {
  const RUN = "(".repeat(200_000);

  // The peer suffix of an importer's selected version is cut after YAML has decoded it, so a `\n` in the value leaves the
  // run of `(` followed by a line terminator that `/\(.*$/` retries from every `(` on. There is no timing assertion: a
  // quadratic strip makes this one call run for many seconds and the test fail on its timeout.
  it("an importer selection that is a long run of parentheses and a line terminator completes", () => {
    const lock = ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      axios:", "        specifier: '*'", `        version: "${RUN}\\nz"`, ""].join("\n");
    expect(parsePnpmLock(lock).unmatched).toBe(1);
  });

  it("a package key that is a long run of parentheses completes and is named", () => {
    const lock = ["lockfileVersion: '9.0'", "", "packages:", "", `  'axios@https://host.example.com/axios.tgz${RUN}':`, "    resolution: {tarball: https://host.example.com/axios.tgz}", ""].join("\n");
    expect(parsePnpmLock(lock).uncomparable).toMatchObject([{ name: "axios", source: "https://host.example.com/axios.tgz" }]);
    expect(curatedSourceGaps("pnpm-lock.yaml", lock, NAMES)).toHaveLength(1);
  });
});

// GitLab #2672 fix round 2, finding 504-R2-2: a pnpm source entry that records a version is a component, so it is not a
// missing entry. The count of missing entries feeds the SBOM note and the DEP-OSV-00 reason; the fact that a copy came from
// a source, which is why osv-scanner is not run on the lockfile, is reported on its own.
describe("a pnpm source entry that records a version is counted once (#2672)", () => {
  const LOCK = ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      ms:", "        specifier: 2.1.3", "        version: 2.1.3", "      left-pad:", "        specifier: github:stevemao/left-pad#abc1234", "        version: https://codeload.github.com/stevemao/left-pad/tar.gz/abc1234", "",
    "packages:", "", "  ms@2.1.3:", "    resolution: {integrity: sha512-AAAA}", "",
    "  left-pad@https://codeload.github.com/stevemao/left-pad/tar.gz/abc1234:", "    resolution: {tarball: https://codeload.github.com/stevemao/left-pad/tar.gz/abc1234}", "    version: 1.3.0", "",
    "snapshots:", "", "  ms@2.1.3: {}", "  left-pad@https://codeload.github.com/stevemao/left-pad/tar.gz/abc1234: {}", ""].join("\n");
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-pnpm-source-count-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { ms: "2.1.3", "left-pad": "github:stevemao/left-pad#abc1234" } }));
    writeFileSync(join(dir, "pnpm-lock.yaml"), LOCK);
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("the parser counts nothing missing and one source component", () => {
    const parsed = parsePnpmLock(LOCK);
    expect(parsed.components.map((c) => `${c.name}@${c.version}`).sort()).toEqual(["left-pad@1.3.0", "ms@2.1.3"]);
    expect(parsed.unmatched).toBe(0);
    expect(parsed.sourceComponents).toBe(1);
  });

  it("the SBOM note does not call a listed package missing and says a copy came from a source", () => {
    const { note, completeness } = collectDependencies(dir);
    expect(note).not.toMatch(/MISSING|could not be resolved/);
    expect(completeness).toBe("complete");
    expect(note).toContain("1 installed from a git, tarball or file source");
    expect(JSON.stringify(buildSbom(dir))).not.toMatch(/MISSING from this BOM/);
  });

  it("the OSV preflight still skips the lockfile (osv-scanner is not started), and its reason counts no package as missing", () => {
    const { execution, assessment } = runOsvScanner(dir);
    expect(execution.inputs[0]).toMatchObject({ status: "input-not-assessed", inputGap: { code: "incomplete-parse", unmatched: 0, sourceComponents: 1, resolved: 2 } });
    const reason = assessment.invocations[0]!.reason!;
    expect(reason).toContain("0 unresolved entries and 1 resolved packages");
    expect(reason).toContain("1 installed from a git, tarball or file source");
    expect(osvUnavailableFinding(assessment).evidence).toContain("1 installed from a git, tarball or file source");
  });

  it("an entry that records no version is still a missing one, beside a source entry that does", () => {
    writeFileSync(join(dir, "pnpm-lock.yaml"), LOCK.replace("    version: 1.3.0\n", ""));
    const parsed = parsePnpmLock(LOCK.replace("    version: 1.3.0\n", ""));
    expect(parsed.unmatched).toBe(2);
    expect(parsed.sourceComponents).toBe(0);
    expect(collectDependencies(dir).note).toMatch(/2 of 3 entries could not be resolved/);
  });
});

// GitLab #2672 fix round 3, finding 504-R2-2 for older lockfiles: versions 5 and 6 key a git entry `github.com/<owner>/<repo>/<commit>`,
// with no `name@`, and an importer selects it by that text. The same copy must be counted once there too.
describe("a pnpm lockfile 5 or 6 git entry that records a version is counted once (#2672)", () => {
  const GIT_KEY = "github.com/stevemao/left-pad/abc1234";
  const TARBALL = "{tarball: https://codeload.github.com/stevemao/left-pad/tar.gz/abc1234}";
  const lockfile6 = (pkg: string, versionLine: string[]): string => ["lockfileVersion: '6.0'", "", "dependencies:", "  ms:", "    specifier: 2.1.3", "    version: 2.1.3", `  ${pkg}:`, "    specifier: github:stevemao/left-pad#abc1234", `    version: ${GIT_KEY}`, "",
    "packages:", "", "  /ms@2.1.3:", "    resolution: {integrity: sha512-AAAA}", "    dev: false", "", `  ${GIT_KEY}:`, `    resolution: ${TARBALL}`, `    name: ${pkg}`, ...versionLine, "    dev: false", ""].join("\n");
  const lockfile5 = (pkg: string, versionLine: string[]): string => ["lockfileVersion: 5.4", "", "specifiers:", "  ms: 2.1.3", "  " + pkg + ": github:stevemao/left-pad#abc1234", "", "dependencies:", "  ms: 2.1.3", `  ${pkg}: ${GIT_KEY}`, "",
    "packages:", "", "  /ms/2.1.3:", "    resolution: {integrity: sha512-AAAA}", "    dev: false", "", `  ${GIT_KEY}:`, `    resolution: ${TARBALL}`, `    name: ${pkg}`, ...versionLine, "    dev: false", ""].join("\n");
  const VARIANTS: [string, (pkg: string, versionLine: string[]) => string][] = [["lockfile 6.0", lockfile6], ["lockfile 5.4", lockfile5]];
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-pnpm-old-source-count-"));
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { ms: "2.1.3", "left-pad": "github:stevemao/left-pad#abc1234", undici: "github:stevemao/left-pad#abc1234" } }));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  for (const [label, build] of VARIANTS) {
    it(`${label}: the parser counts nothing missing and one source component`, () => {
      const parsed = parsePnpmLock(build("left-pad", ["    version: 1.3.0"]));
      expect(parsed.components.map((c) => `${c.name}@${c.version}`).sort()).toEqual(["left-pad@1.3.0", "ms@2.1.3"]);
      expect(parsed.unmatched).toBe(0);
      expect(parsed.sourceComponents).toBe(1);
    });

    it(`${label}: the SBOM note does not call a listed package missing`, () => {
      writeFileSync(join(dir, "pnpm-lock.yaml"), build("left-pad", ["    version: 1.3.0"]));
      const { note, completeness } = collectDependencies(dir);
      expect(note).not.toMatch(/MISSING|could not be resolved/);
      expect(completeness).toBe("complete");
      expect(note).toContain("1 installed from a git, tarball or file source");
    });

    it(`${label}: the OSV preflight still skips the lockfile, and its reason counts no package as missing`, () => {
      writeFileSync(join(dir, "pnpm-lock.yaml"), build("left-pad", ["    version: 1.3.0"]));
      const { execution, assessment } = runOsvScanner(dir);
      expect(execution.inputs[0]).toMatchObject({ status: "input-not-assessed", inputGap: { code: "incomplete-parse", unmatched: 0, sourceComponents: 1, resolved: 2 } });
      const reason = assessment.invocations[0]!.reason!;
      expect(reason).toContain("0 unresolved entries and 1 resolved packages");
      expect(reason).toContain("1 installed from a git, tarball or file source");
    });

    it(`${label}: an entry that records no version is still missing, and a curated one is disclosed as before`, () => {
      const parsed = parsePnpmLock(build("undici", []));
      expect(parsed.sourceComponents).toBe(0);
      expect(parsed.unmatched).toBe(2);
      writeFileSync(join(dir, "pnpm-lock.yaml"), build("undici", []));
      expect(collectDependencies(dir).note).toMatch(/2 of 3 entries could not be resolved/);
      expect(curatedSourceGaps("pnpm-lock.yaml", build("undici", []), NAMES)).toMatchObject([{ name: "undici", source: "https://codeload.github.com/…/abc1234" }]);
    });
  }
});

describe("the disclosure reaches the rendered client report (#2672)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-curated-source-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const FORMAT_SEAMS: { label: string; file: string; lock: string }[] = [
    { label: "package-lock v1", file: "package-lock.json", lock: JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      undici: { version: "github:acme/undici#abc1234" },
      next: { version: "https://registry.npmjs.org/next/-/next-13.0.0.tgz" },
      jsonwebtoken: { version: "8.5.1" },
    } }) },
    { label: "package-lock v3, a link that npm wrote without a target entry", file: "package-lock.json", lock: JSON.stringify({ name: "t", lockfileVersion: 3, packages: {
      "": { name: "t" },
      "node_modules/undici": { resolved: "git+ssh://git@github.com/acme/undici.git#abc1234" },
      "node_modules/next": { resolved: "../next", link: true },
      "node_modules/jsonwebtoken": { version: "8.5.1" },
    } }) },
    { label: "pnpm lockfile", file: "pnpm-lock.yaml", lock: ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      jsonwebtoken:", "        specifier: 8.5.1", "        version: 8.5.1", "", "packages:", "",
      "  jsonwebtoken@8.5.1:", "    resolution: {integrity: sha512-AAAA}", "",
      "  undici@https://codeload.github.com/acme/undici/tar.gz/abc1234:", "    resolution: {tarball: https://codeload.github.com/acme/undici/tar.gz/abc1234}", "",
      "  next@https://codeload.github.com/vercel/next.js/tar.gz/abc1234:", "    resolution: {tarball: https://codeload.github.com/vercel/next.js/tar.gz/abc1234}", "",
      "snapshots:", "", "  jsonwebtoken@8.5.1: {}", ""].join("\n") },
    { label: "yarn berry", file: "yarn.lock", lock: ["__metadata:", "  version: 6", "",
      "\"jsonwebtoken@npm:8.5.1\":", "  version: 8.5.1", "  resolution: \"jsonwebtoken@npm:8.5.1\"", "",
      "\"undici@portal:../undici::locator=t%40workspace%3A.\":", "  version: 0.0.0-use.local", "  resolution: \"undici@portal:../undici::locator=t%40workspace%3A.\"", "",
      "\"next@portal:../next::locator=t%40workspace%3A.\":", "  version: 0.0.0-use.local", "  resolution: \"next@portal:../next::locator=t%40workspace%3A.\"", ""].join("\n") },
  ];

  async function scanAndRender(): Promise<{ scan: Awaited<ReturnType<typeof runMechanicalScanDetailed>>; html: string; document: ReturnType<typeof assembleEngagementDocument>; surfaces: string[] }> {
    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, scan.findings, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-08", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Curated source disclosure", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    const html = buildHtml(document);
    expect(conservationLedger(scan.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    return { scan, html, document, surfaces: [JSON.stringify(scan.findings), JSON.stringify(document), html, JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }))] };
  }

  for (const seam of FORMAT_SEAMS) {
    it(`${seam.label}: both disclosures are in the delivered document and the rendered page, beside the row for the release copy`, async () => {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { undici: "*", next: "^13.0.0", jsonwebtoken: "8.5.1" } }));
      writeFileSync(join(dir, seam.file), seam.lock);
      const { scan, html, document } = await scanAndRender();
      const findings = scan.findings;
      const curated = findings.find((f) => f.id === "DEP-CURATED-00");
      const eol = findings.find((f) => f.id === "DEP-NEXT-EOL-00");
      expect(curated, "curated disclosure").toBeDefined();
      expect(eol, "Next.js disclosure").toBeDefined();
      expect(curated!.evidence).toContain("undici in " + seam.file);
      expect(curated!.evidence).not.toContain("jsonwebtoken in ");
      expect(eol!.evidence).toContain("next in " + seam.file);
      // The release copy in the same lockfile is still judged: another unit in the run is unaffected.
      expect(findings.some((f) => f.id === "DEP-CVE-2022-23540" && f.dependency === "jsonwebtoken")).toBe(true);
      for (const row of [curated!, eol!]) {
        expect(document.findings.some((f) => f.id === row.id), `${row.id} delivered`).toBe(true);
        expect(html, `${row.id} on the page`).toContain(esc(row.evidence));
        expect(renderFidelityBreaches(document, html.replace(esc(row.evidence), "")).length, `${row.id} dropped from the page`).toBeGreaterThan(0);
      }
    });
  }

  // GitLab #2672 fix round 1, finding 504-S1-1: nothing that can carry a credential reaches the document, the page or the SARIF export.
  it("a credential in any shape of source is in none of the document, the page and the SARIF export, and the locating part is", async () => {
    const shapes = [
      ["git+https://lettersonlytokenvalue@github.com/acme/undici.git#abc1234", "lettersonlytokenvalue", "https://github.com/acme/undici.git#abc1234"],
      ["git+https://deploy:hunter2pw@host.example.com/org/undici.git", "hunter2pw", "https://host.example.com/org/undici.git"],
      ["https://host.example.com/undici.tgz?token=Yw9vL4qMn3oC8yS5uZ7x", "Yw9vL4qMn3oC8yS5uZ7x", "https://host.example.com/…/undici.tgz"],
      ["https://s3.example.com/b/undici.tgz?X-Amz-Signature=0123456789abcdef0123&X-Amz-Credential=AKIAQQQQQQQQ", "AKIAQQQQQQQQ", "https://s3.example.com/…/undici.tgz"],
      ["https://npm-proxy.fury.io/Zq8vK3pLm2nB7xR4tY6w/acme/undici/-/undici-1.0.0.tgz", "Zq8vK3pLm2nB7xR4tY6w", "https://npm-proxy.fury.io/…/undici-1.0.0.tgz"],
      ["https:slashlessuser:slashlesspass@host.example.com/undici.tgz", "slashlesspass", "https://host.example.com/…/undici.tgz"],
      ["git+ssh://secretsshuser@github.com/acme/undici.git#0123456789abcdef", "secretsshuser", "ssh://github.com/acme/undici.git#0123456789ab…"],
    ] as const;
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { undici: "*" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 3, packages: {
      "": { name: "t" },
      ...Object.fromEntries(shapes.map(([source], i) => [`node_modules/@holder/dep${i}/node_modules/undici`, { resolved: source }])),
    } }));
    const { scan, surfaces } = await scanAndRender();
    const evidence = scan.findings.find((f) => f.id === "DEP-CURATED-00")!.evidence;
    for (const [, canary, printed] of shapes) {
      expect(evidence, `${canary} printed as ${printed}`).toContain(printed);
      for (const surface of surfaces) expect(surface, canary).not.toContain(canary);
    }
  });

  it("a sole source copy in a pnpm lockfile that yields no component is still disclosed", async () => {
    // The tree falls back to package.json when the lockfile yields nothing, so the disclosure reads the lockfile itself.
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { undici: "github:acme/undici#abc1234" } }));
    writeFileSync(join(dir, "pnpm-lock.yaml"), ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      undici:", "        specifier: github:acme/undici#abc1234", "        version: https://codeload.github.com/acme/undici/tar.gz/abc1234", "",
      "packages:", "", "  undici@https://codeload.github.com/acme/undici/tar.gz/abc1234:", "    resolution: {tarball: https://codeload.github.com/acme/undici/tar.gz/abc1234}", "",
      "snapshots:", "", "  undici@https://codeload.github.com/acme/undici/tar.gz/abc1234: {}", ""].join("\n"));
    expect(resolvedTree(dir), "the premise: no resolved tree").toBeUndefined();
    const { scan, html } = await scanAndRender();
    const curated = scan.findings.find((f) => f.id === "DEP-CURATED-00");
    expect(curated?.evidence).toContain("undici in pnpm-lock.yaml, installed from https://codeload.github.com/…/abc1234");
    expect(html).toContain(esc(curated!.evidence));
  });

  it("a nested lockfile's copy is named with its own path and is an examined unit of both producers", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t" }));
    mkdirSync(join(dir, "svc"), { recursive: true });
    writeFileSync(join(dir, "svc/package.json"), JSON.stringify({ name: "svc", dependencies: { undici: "*", next: "^13.0.0" } }));
    writeFileSync(join(dir, "svc/package-lock.json"), JSON.stringify({ name: "svc", lockfileVersion: 3, packages: { "": { name: "svc" },
      "node_modules/undici": { resolved: "git+ssh://git@github.com/acme/undici.git#abc1234" }, "node_modules/next": { resolved: "file:../next" } } }));
    const { scan, html } = await scanAndRender();
    const curated = scan.findings.find((f) => f.id === "DEP-CURATED-00");
    expect(curated?.evidence).toContain("undici in svc/package-lock.json, installed from ssh://github.com/acme/undici.git#abc1234");
    expect(html).toContain(esc(curated!.evidence));
    const curatedRecord = scan.detectors.find((row) => row.detector === "curated-dependency-cves")!;
    expect(curatedRecord.status).not.toBe("not-applicable");
    expect(curatedRecord.examinedUnitIdentities).toContainEqual({ producer: "curated-dependency-cves", kind: "target-path", identity: "svc/package-lock.json" });
    // The root has no lockfile and svc is not a workspace member, so svc's lockfile is the only unit the Next.js check records too.
    const nextRecord = scan.detectors.find((row) => row.detector === "next-curated-cves")!;
    expect(nextRecord.examinedUnitIdentities).toContainEqual({ producer: "next-curated-cves", kind: "target-path", identity: "svc/package-lock.json" });
  });

  // The read goes through the context's reader, so a lockfile the context refuses is neither read nor listed as read.
  it("a lockfile that is a link out of the target, and one that is a FIFO, is not read and not counted as read", () => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-curated-outside-"));
    try {
      writeFileSync(join(outside, "lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t" }, "node_modules/undici": { resolved: "git+ssh://git@github.com/acme/undici.git#abc1234" } } }));
      symlinkSync(join(outside, "lock.json"), join(dir, "package-lock.json"));
      mkdirSync(join(dir, "svc"));
      execFileSync("mkfifo", [join(dir, "svc/package-lock.json")]);
      const { gaps, read } = readCuratedSourceGaps(admittedReader(dir), ["package-lock.json", "svc/package-lock.json"]);
      expect(read).toEqual([]);
      expect(gaps).toEqual([]);
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  it("a lockfile whose every copy has a version draws neither disclosure", () => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 3, packages: { "": { name: "t" }, "node_modules/jsonwebtoken": { version: "8.5.1" }, "node_modules/next": { version: "13.0.0" } } }));
    const { gaps, read } = readCuratedSourceGaps(admittedReader(dir), ["package-lock.json"]);
    expect(read).toEqual(["package-lock.json"]);
    expect(gaps).toEqual([]);
    expect([...curatedSourceDisclosure(gaps), ...nextEolSourceDisclosure(gaps)]).toEqual([]);
  });
});

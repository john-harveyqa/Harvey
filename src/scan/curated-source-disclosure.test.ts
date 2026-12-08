import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { checkKnownDependencyCVEs, CURATED_CLAIMS, curatedSourceDisclosure, nextEolSourceDisclosure, readCuratedSourceGaps, resolvedTree } from "./dependencies.js";
import { curatedSourceGaps, type CuratedSourceGap } from "./curated-source-gaps.js";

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
const { buildHtml } = await import("../../report-template/render.mjs");
const { esc } = await import("../../report-template/sections.mjs");
const { runMechanicalScanDetailed } = await import("./mechanical.js");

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
  /** What the lockfile records as the copy's source. */
  recorded: (source: string) => string;
}

const FORMATS: Format[] = [
  {
    label: "package-lock v3, no version recorded",
    file: "package-lock.json",
    write: (name, copies) => JSON.stringify({ name: "t", lockfileVersion: 3, packages: {
      "": { name: "t" },
      ...Object.fromEntries(copies.map((copy, i) => [i === copies.length - 1 ? `node_modules/${name}` : `node_modules/@holder/dep${i}/node_modules/${name}`, "release" in copy ? { version: copy.release } : { resolved: copy.source }])),
    } }),
    recorded: (source) => source,
  },
  {
    label: "package-lock v1, source in the version slot",
    file: "package-lock.json",
    write: (name, copies) => JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: Object.fromEntries(copies.map((copy, i) => [
      i === copies.length - 1 ? name : `holder${i}`,
      i === copies.length - 1 ? { version: "release" in copy ? copy.release : copy.source } : { version: "1.0.0", dependencies: { [name]: { version: "release" in copy ? copy.release : copy.source } } },
    ])) }),
    recorded: (source) => source,
  },
  {
    label: "pnpm lockfile 9",
    file: "pnpm-lock.yaml",
    write: (name, copies) => {
      const keys = copies.map((copy) => ("release" in copy ? { key: `${name}@${copy.release}`, resolution: "{integrity: sha512-AAAA}" } : { key: `${name}@${copy.source}`, resolution: `{tarball: ${copy.source}}` }));
      return ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", `      '${name}':`, "        specifier: '*'", `        version: ${keys.at(-1)!.key.slice(name.length + 1)}`, "", "packages:", "",
        ...keys.flatMap((k) => [`  '${k.key}':`, `    resolution: ${k.resolution}`, ""]), "snapshots:", "", ...keys.flatMap((k) => [`  '${k.key}': {}`, ""])].join("\n");
    },
    recorded: (source) => source,
  },
  {
    label: "yarn berry, local package",
    file: "yarn.lock",
    write: (name, copies) => ["__metadata:", "  version: 6", "", ...copies.flatMap((copy, i) => "release" in copy
      ? [`"${name}@npm:^${copy.release}":`, `  version: ${copy.release}`, `  resolution: "${name}@npm:${copy.release}"`, ""]
      : [`"${name}@portal:${copy.source}${i}::locator=t%40workspace%3A.":`, "  version: 0.0.0-use.local", `  resolution: "${name}@portal:${copy.source}${i}::locator=t%40workspace%3A."`, ""])].join("\n"),
    recorded: (source) => `${source}`,
  },
  {
    label: "yarn classic, no version line",
    file: "yarn.lock",
    write: (name, copies) => ["# yarn lockfile v1", "", ...copies.flatMap((copy, i) => "release" in copy
      ? [`"${name}@^${copy.release}":`, `  version "${copy.release}"`, `  resolved "https://registry.npmjs.org/${name}/-/x-${copy.release}.tgz#abc"`, ""]
      : [`"${name}@file:${i}":`, `  resolved "${copy.source}"`, ""])].join("\n"),
    recorded: (source) => source,
  },
];

const SOURCES = ["github:acme/fork#abc123", "file:../local/copy", "https://example.test/copy.tgz"];

function gapsOf(format: Format, name: string, copies: Copy[]): CuratedSourceGap[] {
  return curatedSourceGaps(format.file, format.write(name, copies), NAMES);
}

describe("curatedSourceGaps names each copy the lockfile records without a comparable version (#2672)", () => {
  for (const format of FORMATS) {
    it(`${format.label}: a source-only copy of every curated package and next is named, a release copy never is`, () => {
      for (const name of NAMES) {
        for (const source of SOURCES) {
          const gaps = gapsOf(format, name, [{ source }]);
          expect(gaps.map((gap) => [gap.lockfile, gap.name]), `${name} from ${source}`).toEqual([[format.file, name]]);
          expect(gaps[0]!.source, `${name} from ${source}`).toContain(format.label.startsWith("yarn berry") ? "portal:" : format.recorded(source));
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
  }

  it("names a package-lock v3 link to a local directory and a pnpm importer link", () => {
    const npm = JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t" }, "node_modules/undici": { resolved: "../undici", link: true } } });
    expect(curatedSourceGaps("package-lock.json", npm, NAMES)).toMatchObject([{ name: "undici", source: "link to ../undici" }]);
    const pnpm = ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      axios:", "        specifier: link:../axios", "        version: link:../axios", ""].join("\n");
    expect(curatedSourceGaps("pnpm-lock.yaml", pnpm, NAMES)).toMatchObject([{ name: "axios", source: "link:../axios" }]);
  });

  it("names a package-lock v1 alias descriptor under the package it selects", () => {
    const lock = JSON.stringify({ lockfileVersion: 1, dependencies: { renamed: { version: "npm:undici@^7.0.0" } } });
    expect(curatedSourceGaps("package-lock.json", lock, NAMES)).toMatchObject([{ name: "undici", source: "npm:undici@^7.0.0" }]);
  });

  it("names a pnpm lockfile 5 git entry through its name field", () => {
    const lock = ["lockfileVersion: 5.4", "", "packages:", "", "  github.com/acme/undici/abc123:", "    resolution: {tarball: https://codeload.github.com/acme/undici/tar.gz/abc123}", "    name: undici", "    version: 7.20.0", ""].join("\n");
    expect(curatedSourceGaps("pnpm-lock.yaml", lock, NAMES)).toMatchObject([{ name: "undici", source: "https://codeload.github.com/acme/undici/tar.gz/abc123" }]);
  });

  it("reads no lockfile of a kind it does not parse, and no text that is not a lockfile", () => {
    expect(curatedSourceGaps("bun.lockb", "undici@github:a/b", NAMES)).toEqual([]);
    expect(curatedSourceGaps("package-lock.json", "{not json", NAMES)).toEqual([]);
    expect(curatedSourceGaps("pnpm-lock.yaml", ": : :\n\t- [", NAMES)).toEqual([]);
  });

  it("never carries a credential from a git or URL source into the row", () => {
    const lock = JSON.stringify({ lockfileVersion: 1, dependencies: { undici: { version: "git+https://bob:hunter2abcdef@github.com/acme/undici.git#abc" } } });
    const rows = curatedSourceDisclosure(curatedSourceGaps("package-lock.json", lock, NAMES));
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows)).not.toContain("hunter2abcdef");
    expect(rows[0]!.evidence).toContain("github.com/acme/undici");
  });
});

describe("the two disclosure rows", () => {
  const gaps: CuratedSourceGap[] = [
    { lockfile: "package-lock.json", name: "undici", source: "github:acme/undici#abc", why: "the lockfile's version field holds a source, not a release version" },
    { lockfile: "services/api/pnpm-lock.yaml", name: "axios", source: "file:../axios", why: "the lockfile's package key holds a source, not a release version" },
    { lockfile: "package-lock.json", name: "next", source: "https://example.test/next.tgz", why: "the lockfile's version field holds a source, not a release version" },
  ];

  it("splits the copies between the curated check and the Next.js check, each row naming package, source, reason, provenance and falsifier", () => {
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
    expect(curated!.evidence).toContain("undici in package-lock.json, installed from github:acme/undici#abc");
    expect(curated!.evidence).toContain("axios in services/api/pnpm-lock.yaml, installed from file:../axios");
    expect(curated!.evidence).not.toContain("next");
    expect(eol!.evidence).toContain("next in package-lock.json, installed from https://example.test/next.tgz");
    expect(eol!.evidence).not.toContain("undici");
  });

  it("draws no row when there is nothing to disclose, and none of the other check's rows", () => {
    expect(curatedSourceDisclosure([])).toEqual([]);
    expect(nextEolSourceDisclosure([])).toEqual([]);
    expect(curatedSourceDisclosure(gaps.filter((gap) => gap.name === "next"))).toEqual([]);
    expect(nextEolSourceDisclosure(gaps.filter((gap) => gap.name !== "next"))).toEqual([]);
  });
});

describe("a Yarn Berry local package is not a release (#2672, adjacent defect of #2664)", () => {
  it("draws no curated advisory row for jsonwebtoken at 0.0.0-use.local, which read as 0.0.0 matched every 'introduced 0' range", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-berry-local-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { jsonwebtoken: "portal:../jwt" } }));
      writeFileSync(join(dir, "yarn.lock"), FORMATS[3]!.write("jsonwebtoken", [{ source: "../jwt" }]));
      const tree = resolvedTree(dir);
      expect(tree?.candidates.get("jsonwebtoken")).toEqual(["0.0.0-use.local"]);
      expect(checkKnownDependencyCVEs({ jsonwebtoken: "portal:../jwt" }, "package.json", tree)).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// The same seam the client report is built from: the registry's rows, the assembled engagement document,
// the rendered HTML and the render-fidelity check that proves each row's own words reached the page.
describe("the disclosure reaches the rendered client report (#2672)", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "harvey-curated-source-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const FORMAT_SEAMS: { label: string; file: string; lock: string }[] = [
    { label: "package-lock v1", file: "package-lock.json", lock: JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: {
      undici: { version: "github:acme/undici#abc123" },
      next: { version: "https://registry.npmjs.org/next/-/next-13.0.0.tgz" },
      jsonwebtoken: { version: "8.5.1" },
    } }) },
    { label: "package-lock v3", file: "package-lock.json", lock: JSON.stringify({ name: "t", lockfileVersion: 3, packages: {
      "": { name: "t" },
      "node_modules/undici": { resolved: "git+ssh://git@github.com/acme/undici.git#abc123" },
      "node_modules/next": { resolved: "file:../next", link: true },
      "node_modules/jsonwebtoken": { version: "8.5.1" },
    } }) },
    { label: "pnpm lockfile", file: "pnpm-lock.yaml", lock: ["lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", "      jsonwebtoken:", "        specifier: 8.5.1", "        version: 8.5.1", "", "packages:", "",
      "  jsonwebtoken@8.5.1:", "    resolution: {integrity: sha512-AAAA}", "",
      "  undici@https://codeload.github.com/acme/undici/tar.gz/abc123:", "    resolution: {tarball: https://codeload.github.com/acme/undici/tar.gz/abc123}", "    version: 7.20.0", "",
      "  next@https://codeload.github.com/vercel/next.js/tar.gz/abc123:", "    resolution: {tarball: https://codeload.github.com/vercel/next.js/tar.gz/abc123}", "    version: 13.0.0", "",
      "snapshots:", "", "  jsonwebtoken@8.5.1: {}", ""].join("\n") },
    { label: "yarn berry", file: "yarn.lock", lock: ["__metadata:", "  version: 6", "",
      "\"jsonwebtoken@npm:8.5.1\":", "  version: 8.5.1", "  resolution: \"jsonwebtoken@npm:8.5.1\"", "",
      "\"undici@portal:../undici::locator=t%40workspace%3A.\":", "  version: 0.0.0-use.local", "  resolution: \"undici@portal:../undici::locator=t%40workspace%3A.\"", "",
      "\"next@portal:../next::locator=t%40workspace%3A.\":", "  version: 0.0.0-use.local", "  resolution: \"next@portal:../next::locator=t%40workspace%3A.\"", ""].join("\n") },
  ];

  async function scanAndRender(): Promise<{ findings: Awaited<ReturnType<typeof runMechanicalScanDetailed>>["findings"]; html: string; document: ReturnType<typeof assembleEngagementDocument> }> {
    const scan = await runMechanicalScanDetailed({ dir, skipNetworkChecks: true });
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, scan.findings, {
      client: "Fixture", subtitle: "Audit", date: "2026-12-08", commit: "fixture", auditor: "Harvey", confidential: true,
      overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Curated source disclosure", scope: "Fixture", methodology: "Mechanical", outOfScope: "Live application",
    });
    const html = buildHtml(document);
    expect(conservationLedger(scan.findings, document.findings).ok).toBe(true);
    expect(renderFidelityBreaches(document, html)).toEqual([]);
    return { findings: scan.findings, html, document };
  }

  for (const seam of FORMAT_SEAMS) {
    it(`${seam.label}: both disclosures are in the delivered document and the rendered page, beside the row for the release copy`, async () => {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { undici: "*", next: "^13.0.0", jsonwebtoken: "8.5.1" } }));
      writeFileSync(join(dir, seam.file), seam.lock);
      const { findings, html, document } = await scanAndRender();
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

  it("a nested lockfile's copy is named with its own path", async () => {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { jsonwebtoken: "8.5.1" } }));
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 1, dependencies: { jsonwebtoken: { version: "8.5.1" } } }));
    mkdirSync(join(dir, "services/api"), { recursive: true });
    writeFileSync(join(dir, "services/api/package.json"), JSON.stringify({ name: "api", dependencies: { undici: "*" } }));
    writeFileSync(join(dir, "services/api/package-lock.json"), JSON.stringify({ name: "api", lockfileVersion: 1, dependencies: { undici: { version: "github:acme/undici#abc123" } } }));
    const { findings, html } = await scanAndRender();
    const curated = findings.find((f) => f.id === "DEP-CURATED-00");
    expect(curated?.evidence).toContain("undici in services/api/package-lock.json, installed from github:acme/undici#abc123");
    expect(html).toContain(esc(curated!.evidence));
  });

  it("a lockfile whose every copy has a version draws neither disclosure", () => {
    writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "t", lockfileVersion: 3, packages: { "": { name: "t" }, "node_modules/jsonwebtoken": { version: "8.5.1" }, "node_modules/next": { version: "13.0.0" } } }));
    const gaps = readCuratedSourceGaps(dir, ["package-lock.json"]);
    expect(gaps).toEqual([]);
    expect([...curatedSourceDisclosure(gaps), ...nextEolSourceDisclosure(gaps)]).toEqual([]);
  });
});

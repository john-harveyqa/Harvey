import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkKnownDependencyCVEs, CURATED_CLAIMS, curatedRowVersion, resolvedTree, type ResolvedTree } from "./dependencies.js";
import type { Finding } from "../findings.js";

// GitLab #2664: a lockfile that records a package at two versions was judged on the first only, so a
// vulnerable second copy drew no curated row. Table-driven over every curated range and every lockfile
// format the resolved tree is read from; each case shares one run between two installed versions.
const SAFE = "99.0.0";
const bump = (v: string): string => v.replace(/(\d+)$/, (n) => String(Number(n) + 1));
const vulnerableOf = (claim: (typeof CURATED_CLAIMS)[number]): string => (claim.introduced === "0" ? "0.0.1" : claim.introducedExclusive ? bump(claim.introduced) : claim.introduced);

interface Format {
  file: string;
  write: (name: string, versions: string[]) => string;
}

const FORMATS: Format[] = [
  {
    file: "package-lock.json",
    // Nested copies are listed before the root install, the order the defect hides behind.
    write: (name, versions) =>
      JSON.stringify({
        name: "t",
        lockfileVersion: 3,
        packages: {
          "": { name: "t", dependencies: { [name]: "*" } },
          ...Object.fromEntries(versions.slice(0, -1).map((v, i) => [`node_modules/@holder/dep${i}/node_modules/${name}`, { version: v }])),
          [`node_modules/${name}`]: { version: versions[versions.length - 1] },
        },
      }),
  },
  {
    file: "pnpm-lock.yaml",
    write: (name, versions) =>
      [
        "lockfileVersion: '9.0'", "", "importers:", "  .:", "    dependencies:", `      '${name}':`, "        specifier: '*'", `        version: ${versions[versions.length - 1]}`, "", "packages:", "",
        ...versions.flatMap((v) => [`  '${name}@${v}':`, "    resolution: {integrity: sha512-AAAA}", ""]),
        "snapshots:", "",
        ...versions.flatMap((v) => [`  '${name}@${v}': {}`, ""]),
      ].join("\n"),
  },
  {
    file: "yarn.lock",
    write: (name, versions) =>
      ["# yarn lockfile v1", "", ...versions.flatMap((v) => [`"${name}@^${v}":`, `  version "${v}"`, `  resolved "https://registry.npmjs.org/${name}/-/x-${v}.tgz#abc"`, ""])].join("\n"),
  },
];

function treeFor(format: Format, name: string, versions: string[]): ResolvedTree {
  const dir = mkdtempSync(join(tmpdir(), "harvey-curated-multi-"));
  try {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "t", dependencies: { [name]: "*" } }));
    writeFileSync(join(dir, format.file), format.write(name, versions));
    const tree = resolvedTree(dir);
    if (!tree) throw new Error(`${format.file} produced no resolved tree`);
    return tree;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function rowsFor(format: Format, name: string, versions: string[]): Finding[] {
  const tree = treeFor(format, name, versions);
  expect([...(tree.candidates?.get(name) ?? [])].sort(), `${format.file} ${name} candidates`).toEqual([...versions].sort());
  return checkKnownDependencyCVEs({ [name]: "*" }, "package.json", tree);
}

describe("checkKnownDependencyCVEs over a package installed at two versions (#2664)", () => {
  for (const format of FORMATS) {
    it(`${format.file}: every curated range draws its own row for the vulnerable copy in either order`, () => {
      for (const claim of CURATED_CLAIMS) {
        const vulnerable = vulnerableOf(claim);
        const want = `DEP-${claim.id}#${claim.pkg}@${vulnerable}`;
        for (const versions of [[SAFE, vulnerable], [vulnerable, SAFE]]) {
          const rows = rowsFor(format, claim.pkg, versions);
          const row = rows.find((f) => f.id === want);
          expect(row, `${claim.id} ${claim.pkg} ${versions.join(" then ")} in ${format.file}`).toBeDefined();
          expect(row!.title).toContain(`${claim.pkg}@${vulnerable}`);
          expect(row!.evidence).toContain(`Installed ${claim.pkg}@${vulnerable}`);
          expect(curatedRowVersion(row!, undefined)).toBe(vulnerable);
          expect(rows.filter((f) => f.id.includes(`@${SAFE}`)), "the safe copy draws no row").toEqual([]);
          expect(new Set(rows.map((f) => f.id)).size, "ids are unique").toBe(rows.length);
        }
      }
    });
  }

  it("gives two vulnerable versions of one package a row each, under distinct stable ids", () => {
    const first = CURATED_CLAIMS.find((c) => c.pkg === "undici" && CURATED_CLAIMS.filter((d) => d.id === c.id).length > 1)!;
    const lines = CURATED_CLAIMS.filter((claim) => claim.id === first.id);
    const [a, b] = [vulnerableOf(lines[0]!), vulnerableOf(lines[1]!)];
    for (const format of FORMATS) {
      const ids = rowsFor(format, "undici", [a, b]).filter((f) => f.id.startsWith(`DEP-${first.id}#`)).map((f) => f.id).sort();
      expect(ids, format.file).toEqual([`DEP-${first.id}#undici@${a}`, `DEP-${first.id}#undici@${b}`].sort());
    }
  });

  it("keeps the plain id for a single install, and a nested root's manifest comes before the version", () => {
    const claim = CURATED_CLAIMS.find((c) => c.pkg === "undici")!;
    const vulnerable = vulnerableOf(claim);
    const single = checkKnownDependencyCVEs({}, "package.json", treeFor(FORMATS[0]!, "undici", [vulnerable]));
    expect(single.map((f) => f.id)).toContain(`DEP-${claim.id}`);
    expect(curatedRowVersion(single.find((f) => f.id === `DEP-${claim.id}`)!, treeFor(FORMATS[0]!, "undici", [vulnerable]))).toBe(vulnerable);
    const nested = checkKnownDependencyCVEs({}, "services/api/package.json", treeFor(FORMATS[0]!, "undici", [SAFE, vulnerable]));
    expect(nested.map((f) => f.id)).toContain(`DEP-${claim.id}#services/api/package.json#undici@${vulnerable}`);
  });

  it("the issue's reproduction: a vulnerable root 7.20.0 with a nested 5.28.4 that sorts first", () => {
    const tree: ResolvedTree = { versions: new Map([["undici", "5.28.4"]]), candidates: new Map([["undici", ["5.28.4", "7.20.0"]]]), rootVersions: new Map([["undici", "7.20.0"]]), source: "package-lock.json" };
    const rows = checkKnownDependencyCVEs({ undici: "7.20.0" }, "package.json", tree);
    expect(rows.length).toBeGreaterThanOrEqual(5);
    expect(rows.every((f) => f.id.endsWith("#undici@7.20.0") && f.severity === "High")).toBe(true);
  });
});

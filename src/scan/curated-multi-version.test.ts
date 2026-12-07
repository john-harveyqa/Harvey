import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkKnownDependencyCVEs, checkNextVersionCVEs, CURATED_CLAIMS, curatedRowVersion, resolvedTree, type ResolvedTree } from "./dependencies.js";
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
          expect(curatedRowVersion(row!)).toBe(vulnerable);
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
    expect(curatedRowVersion(single.find((f) => f.id === `DEP-${claim.id}`)!)).toBe(vulnerable);
    const nested = checkKnownDependencyCVEs({}, "services/api/package.json", treeFor(FORMATS[0]!, "undici", [SAFE, vulnerable]));
    expect(nested.map((f) => f.id)).toContain(`DEP-${claim.id}#services/api/package.json#undici@${vulnerable}`);
  });

  // The row's version is stored at emission, so a version containing `#` comes back whole.
  it("returns the exact version of a row whose lockfile version contains a hash", () => {
    const hashed = "1.0.0-rc.1+build#7";
    const tree: ResolvedTree = { versions: new Map([["jsonwebtoken", "9.0.2"]]), candidates: new Map([["jsonwebtoken", ["9.0.2", hashed]]]), source: "package-lock.json" };
    const rows = checkKnownDependencyCVEs({}, "package.json", tree);
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.map((f) => curatedRowVersion(f))).toEqual(rows.map(() => hashed));
  });

  // package-lock v1 records a git dependency's version as its URL; read as 0.0.0 it matched every
  // "introduced 0" range, so a git-installed copy drew a false High row.
  it("draws no row for a copy installed from a git or file source", () => {
    for (const source of ["github:auth0/node-jsonwebtoken#abc123", "git+ssh://git@github.com/auth0/node-jsonwebtoken.git#abc123", "file:../local/jsonwebtoken"]) {
      const tree: ResolvedTree = { versions: new Map([["jsonwebtoken", source]]), candidates: new Map([["jsonwebtoken", [source, "9.0.2"]]]), source: "package-lock.json" };
      expect(checkKnownDependencyCVEs({}, "package.json", tree), source).toEqual([]);
    }
  });

  it("judges every installed next for end of life, with a version-suffixed id only when listed more than once", () => {
    const tree = (...versions: string[]): ResolvedTree => ({ versions: new Map([["next", versions[0]!]]), candidates: new Map([["next", versions]]), source: "package-lock.json" });
    expect(checkNextVersionCVEs("*", "package.json", tree("15.0.0", "12.3.5")).map((f) => f.id)).toEqual(["DEP-NEXT-EOL#next@12.3.5"]);
    expect(checkNextVersionCVEs("*", "package.json", tree("12.3.5", "15.0.0")).map((f) => f.id)).toEqual(["DEP-NEXT-EOL#next@12.3.5"]);
    expect(checkNextVersionCVEs("*", "services/api/package.json", tree("12.3.5", "11.1.4")).map((f) => f.id).sort()).toEqual(["DEP-NEXT-EOL#services/api/package.json#next@11.1.4", "DEP-NEXT-EOL#services/api/package.json#next@12.3.5"]);
    expect(checkNextVersionCVEs("*", "package.json", tree("12.3.5")).map((f) => f.id)).toEqual(["DEP-NEXT-EOL"]);
  });

  it("the issue's reproduction: a vulnerable root 7.20.0 with a nested 5.28.4 that sorts first", () => {
    const tree: ResolvedTree = { versions: new Map([["undici", "5.28.4"]]), candidates: new Map([["undici", ["5.28.4", "7.20.0"]]]), rootVersions: new Map([["undici", "7.20.0"]]), source: "package-lock.json" };
    const rows = checkKnownDependencyCVEs({ undici: "7.20.0" }, "package.json", tree);
    expect(rows.length).toBeGreaterThanOrEqual(5);
    expect(rows.every((f) => f.id.endsWith("#undici@7.20.0") && f.severity === "High")).toBe(true);
  });
});

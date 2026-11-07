import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

// GitLab #1681: a JSON.parse of a target repository's file that sits outside any try block turns a
// malformed manifest into a thrown SyntaxError that aborts the whole scan, where the doctrine is
// that an unreadable input is disclosed. A site is keyed by file and call text, never by line,
// so unrelated edits above it do not churn the list. This ratchet discovers every un-guarded JSON.parse in the
// scan-reachable source and fails on any that is not audited below. An entry names why the parsed
// text is NOT target-repository input (or where its failure is disclosed).
const SRC = dirname(fileURLToPath(import.meta.url));

const AUDITED: Record<string, string> = {
  "src/sbom.ts|JSON.parse(text)": "parsePackageLock; every caller (collectDependencies, inventoryOsvInputs, observeOsvInputs) calls it inside try and discloses the parse failure",
  "src/sbom.ts|JSON.parse(readFileSync( new URL(\"./__fixtures__/schemas/cyc": "Harvey's own vendored CycloneDX SPDX id list, read at module load",
  "src/scan/built-bundle-secrets.ts|JSON.parse(canonicalBuiltBundleManifest(expected.manifest))": "Harvey's own canonical manifest string, round-tripped",
  "src/scan/built-bundle-secrets.ts|JSON.parse(JSON.stringify(input.binding))": "deep clone of Harvey's own binding",
  "src/scan/dep-review-queue.ts|JSON.parse(text)": "devOnlyIdentities; its only caller wraps it in try and degrades to no proof",
  "src/scan/fixture-drift-contracts.ts|JSON.parse(raw)": "Harvey's committed vitals capture, not target input",
  "src/scan/lockfile-artifact-source.ts|JSON.parse(text)": "packageLockSources; reached only through lockfileArtifactSources, which catches and returns undefined",
  "src/scan/manifest-osv.ts|JSON.parse(readFileSync(absolute, \"utf8\"))": "Harvey's committed advisory snapshot, not target input",
  "src/scan/mechanical-phase-cache.ts|JSON.parse(text)": "Harvey's own phase cache artifact, validated by its caller",
  "src/scan/mechanical-semgrep-registry.ts|JSON.parse(scanRoots.reduce((text, root) => text.replaceAll(": "clone of Harvey's own finding rows",
  "src/scan/module-corpora.ts|JSON.parse(readFileSync(join(REPO_ROOT, VITALS_CAPTURE), \"ut": "Harvey's committed vitals capture, not target input",
  "src/scan/module-corpora.ts|JSON.parse(readFileSync(join(REPO_ROOT, rel), \"utf8\"))": "Harvey's own corpus registry",
  "src/scan/registry-integrity.ts|JSON.parse(readFileSync(absolute, \"utf8\"))": "Harvey's own committed registry-integrity file",
  "src/scan/rule-corpus-pairing.ts|JSON.parse(readFileSync(join(repoRoot, \"dry-run\", \"findings.": "Harvey's committed dry-run findings, not target input",
  "src/scan/semgrep-family-cache.ts|JSON.parse(text)": "Harvey's own semgrep family cache artifact, validated by parseArtifact",
  "src/scan/semgrep-family-cache.ts|JSON.parse(readFileSync(path, \"utf8\"))": "re-read of the artifact Harvey just wrote",
  "src/scan/supabase.ts|JSON.parse(body)": "KNOWN GAP, GitLab #1780: the live connected-tier PostgREST probe response body (not a repository file) throws on HTML; delete this entry when #1780 lands",
  "src/scan/supabase-drift.ts|JSON.parse(k)": "a key Harvey itself serialized with JSON.stringify",
  "src/scan/supabase-drift.ts|JSON.parse(readFileSync(p, \"utf8\"))": "Harvey's own pass-evidence artifact directory, not target input",
};

export function unguardedJsonParses(path: string, text: string): string[] {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const visit = (node: ts.Node, guarded: boolean): void => {
    if (ts.isCallExpression(node) && node.expression.getText(sf) === "JSON.parse" && !guarded) {
      found.push(`${path}|${node.getText(sf).replace(/\s+/g, " ").slice(0, 60)}`);
    }
    if (ts.isTryStatement(node)) {
      visit(node.tryBlock, true);
      if (node.catchClause) visit(node.catchClause, guarded);
      if (node.finallyBlock) visit(node.finallyBlock, guarded);
      return;
    }
    ts.forEachChild(node, (child) => visit(child, guarded));
  };
  visit(sf, false);
  return found;
}

function scanReachableSources(): string[] {
  const tracked = execFileSync("git", ["ls-files", "--", "src/scan", "src/detectors", "src/sbom.ts", "src/workspaces.ts"], { cwd: join(SRC, ".."), encoding: "utf8" })
    .split("\n").filter(Boolean);
  return tracked.filter((file) => file.endsWith(".ts") && !/\.test\.ts$|\.entries\.ts$|__fixtures__|__tests__/.test(file));
}

describe("un-guarded JSON.parse over scan-reachable source (#1681)", () => {
  it("finds a parse outside a try block and ignores one inside it", () => {
    expect(unguardedJsonParses("a.ts", "const a = JSON.parse(x);")).toEqual(["a.ts|JSON.parse(x)"]);
    expect(unguardedJsonParses("a.ts", "try { JSON.parse(x); } catch {}")).toEqual([]);
    expect(unguardedJsonParses("a.ts", "try { } catch { JSON.parse(x); }")).toEqual(["a.ts|JSON.parse(x)"]);
  });

  it("has every un-guarded parse audited", () => {
    const sites = scanReachableSources().flatMap((file) => unguardedJsonParses(file, readFileSync(join(SRC, "..", file), "utf8")));
    const unaudited = sites.filter((site) => !(site in AUDITED));
    expect(unaudited).toEqual([]);
    // An audit entry whose site is gone is a stale reason, not a standing exemption.
    expect(Object.keys(AUDITED).filter((key) => !sites.includes(key))).toEqual([]);
  });
});

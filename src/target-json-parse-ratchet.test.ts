import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

// GitLab #1681: a JSON.parse of a target repository's file that sits outside a try block with a catch
// turns a malformed manifest into a thrown SyntaxError that aborts the whole scan, where the doctrine is
// that an unreadable input is disclosed. This ratchet discovers every such parse in the scan-reachable
// source and fails on any that is not audited below. A site is keyed by file, enclosing function and
// occurrence index, never by line or call text (see unguardedJsonParses), and an entry names why the parsed
// text is NOT target-repository input, or where its failure is disclosed.
const SRC = dirname(fileURLToPath(import.meta.url));

// Files outside the directory roots that read a target's package.json or Stryker config. src/pentest/live-standup.ts
// joined with GitLab #1784, which guarded its app-manifest parse (readAppManifest).
const EXTRA_SCOPE = ["src/mutation-workspace.ts", "src/dynamic-validate.ts", "src/cli/mutation-scan.ts", "src/cli/dynamic-validate.ts", "src/pentest/live-standup.ts"];

const AUDITED: Record<string, string> = {
  "src/cli/mutation-scan.ts|<module>#1": "--mutation-selection, an operator-supplied file naming production paths, not a target file",
  "src/cli/mutation-scan.ts|<module>#2": "the Stryker JSON report Harvey's own run just wrote (or the operator's --report); a parse failure exits non-zero and the M8 probe records the mutation tier as blocked",
  "src/cli/mutation-scan.ts|attemptRootScopedRun#1": "the Stryker JSON report of the root-scoped run Harvey just launched; a parse failure exits non-zero and the M8 probe records the mutation tier as blocked",
  "src/pentest/live-standup.ts|curlJson#1": "the body of a response from the local Supabase stack Harvey itself stood up (GoTrue admin/token, PostgREST, Storage), not a repository file; the catch rethrows a named Error, and every requestJson call site in createLiveStandUp sits in a catch (provisioning, persona, schema sample, storage list/upload/re-list, guest) that turns it into a failed step or a NOT SEEDED row (live-standup.test.ts: 'preserves the ordinary failure outcome at the shipping … catch')",
  "src/sbom.ts|<module>#1": "Harvey's own vendored CycloneDX SPDX id list, read at module load",
  "src/sbom.ts|parsePackageLock#1": "every caller (collectDependencies, inventoryOsvInputs, observeOsvInputs) calls it inside try and discloses the parse failure",
  "src/scan/built-bundle-secrets.ts|snapshotInput#1": "deep clone of Harvey's own binding",
  "src/scan/built-bundle-secrets.ts|validateExpectation#1": "Harvey's own canonical manifest string, round-tripped",
  "src/scan/calibration/dependency-pairings.ts|scanRoot#1": "Harvey's committed targets/calibration fixture manifest, not a client repository (try/finally only disposes the scan context)",
  "src/scan/dep-review-queue.ts|devOnlyIdentities#1": "its only caller wraps it in try and degrades to no proof",
  "src/scan/duplication.ts|runJscpd#1": "the report jscpd just wrote into Harvey's own temp directory; both callers (quick-scan measureDuplication, quality-scan) catch and fold the failure into a stated duplication gap",
  "src/scan/duplication.ts|readJscpdConfig#1": "the target's package.json#jscpd block; the catch rethrows a wrapped Error when the file exists, and both callers (quick-scan measureDuplication, quality-scan's whole-repo pass) catch it and record a stated duplication gap",
  "src/scan/duplication.ts|readJscpdConfig#2": "the target's .jscpd.json; the catch rethrows a wrapped Error, and both callers (quick-scan measureDuplication, quality-scan's whole-repo pass) catch it and record a stated duplication gap",
  "src/scan/fixture-drift-contracts.ts|<module>#1": "Harvey's committed vitals capture, not target input",
  "src/scan/knip-calibration.ts|scoreKnipCalibration#1": "the quality-scan output Harvey just wrote for its own calibration fixture, not a client repository",
  "src/scan/lockfile-artifact-source.ts|packageLockSources#1": "reached only through lockfileArtifactSources, which catches and returns undefined",
  "src/scan/m8-corpus-artifacts.ts|parseM8TargetResult#1": "Harvey's own per-target M8 result.json from a corpus run, not a client repository; its only caller (corpus-m8 aggregate) catches the rethrown corrupt-JSON error and exits non-zero with 'M8 AGGREGATE INPUT INVALID'",
  "src/scan/manifest-osv.ts|committedManifestAdvisorySource#1": "Harvey's committed advisory snapshot, not target input",
  "src/scan/mechanical-phase-cache.ts|parseArtifact#1": "Harvey's own phase cache artifact, validated by its caller",
  "src/scan/mechanical-semgrep-registry.ts|canonicalFindingRows#1": "clone of Harvey's own finding rows",
  "src/scan/module-corpora.ts|read#1": "Harvey's own corpus registry",
  "src/scan/module-corpora.ts|scoreM3FactCorpus#1": "Harvey's committed vitals capture, not target input",
  "src/scan/registry-integrity.ts|committedRegistryIntegritySource#1": "Harvey's own committed registry-integrity file",
  "src/scan/rule-corpus-pairing.ts|committedScanFindings#1": "Harvey's committed dry-run findings, not target input",
  "src/scan/scan-scope.ts|parsePolicyObservation#1": "stdout of Harvey's own verified-source-policy child, not a target file; invalid JSON throws SourceCopyError and the mechanical session fails closed on it, a fault in Harvey's own child, not an unreadable target file",
  "src/scan/scan-scope.ts|policyObservation#1": "the same child's refusal record, written by Harvey's own observer; invalid JSON throws SourceCopyError (verified source policy observer failed without a complete refusal)",
  "src/scan/semgrep-family-cache.ts|executeSemgrepFamily#1": "re-read of the artifact Harvey just wrote",
  "src/scan/semgrep-family-cache.ts|inspectSemgrepFamilySeed#1": "Harvey's own semgrep family cache artifact, validated by parseArtifact",
  "src/scan/supabase.ts|parseJsonBody#1": "the body of a Supabase Management API reply (hosted scan) or of the target's GoTrue /health and /settings (self-hosted probe), not a repository file; it is the parse res.json() did before GitLab #1989 made the body read bounded, and a non-JSON body throws a named error that ends the run with that message (the probe's deadline and size-cap hits are the ones disclosed, as SB-GOTRUE-00 / SB-SCOPE-00)",
  "src/scan/supabase-drift.ts|checkMigrationDrift#1": "a key Harvey itself serialized with JSON.stringify",
  "src/scan/supabase-drift.ts|checkMigrationDrift#2": "a key Harvey itself serialized with JSON.stringify",
  "src/scan/supabase-drift.ts|readDriftPassEvidence#1": "Harvey's own pass-evidence artifact directory, not target input",
};

const ENCLOSING_FALLBACK = "<module>";

/** Nearest named function, method or function-valued variable around a node; anonymous callbacks defer outward. */
function enclosingName(node: ts.Node, sf: ts.SourceFile): string {
  for (let cur: ts.Node | undefined = node.parent; cur; cur = cur.parent) {
    if ((ts.isFunctionDeclaration(cur) || ts.isMethodDeclaration(cur)) && cur.name) {
      const owner = ts.isMethodDeclaration(cur) && ts.isClassLike(cur.parent) && cur.parent.name ? `${cur.parent.name.getText(sf)}.` : "";
      return `${owner}${cur.name.getText(sf)}`;
    }
    if (ts.isVariableDeclaration(cur) && cur.initializer && (ts.isArrowFunction(cur.initializer) || ts.isFunctionExpression(cur.initializer))) return cur.name.getText(sf);
  }
  return ENCLOSING_FALLBACK;
}

/**
 * Sites are keyed `file|enclosing function#n` (n counts the un-guarded JSON.parse calls in that function, in
 * source order). A text key such as `JSON.parse(text)` is reusable by any later site in the same file; this
 * one changes when a parse is added to an audited function, so the new site must be audited itself.
 * A try is a guard only when it has a catch that can swallow the failure: try/finally lets the exception
 * escape, and so does a catch that throws (unconditionally, or on a branch the SyntaxError can reach), so
 * the site stays in the ratchet until its reason names where a caller discloses it.
 */
function catchThrows(clause: ts.CatchClause): boolean {
  let throws = false;
  const walk = (node: ts.Node): void => {
    if (ts.isThrowStatement(node)) throws = true;
    if (!ts.isFunctionLike(node)) ts.forEachChild(node, walk);
  };
  walk(clause.block);
  return throws;
}

export function unguardedJsonParses(path: string, text: string): string[] {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const counts = new Map<string, number>();
  const found: string[] = [];
  const visit = (node: ts.Node, guarded: boolean): void => {
    if (ts.isCallExpression(node) && node.expression.getText(sf) === "JSON.parse") {
      if (!guarded) {
        const fn = enclosingName(node, sf);
        const index = (counts.get(fn) ?? 0) + 1;
        counts.set(fn, index);
        found.push(`${path}|${fn}#${index}`);
      }
    }
    if (ts.isTryStatement(node)) {
      visit(node.tryBlock, guarded || (node.catchClause !== undefined && !catchThrows(node.catchClause)));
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
  const tracked = execFileSync("git", ["ls-files", "--", "src/scan", "src/detectors", "src/sbom.ts", "src/workspaces.ts", ...EXTRA_SCOPE], { cwd: join(SRC, ".."), encoding: "utf8" })
    .split("\n").filter(Boolean);
  return tracked.filter((file) => file.endsWith(".ts") && !/\.test\.ts$|\.entries\.ts$|__fixtures__|__tests__/.test(file));
}

describe("un-guarded JSON.parse over scan-reachable source (#1681)", () => {
  it("finds a parse outside a try block and ignores one inside a try with a catch", () => {
    expect(unguardedJsonParses("a.ts", "const a = JSON.parse(x);")).toEqual(["a.ts|<module>#1"]);
    expect(unguardedJsonParses("a.ts", "try { JSON.parse(x); } catch {}")).toEqual([]);
    expect(unguardedJsonParses("a.ts", "try { } catch { JSON.parse(x); }")).toEqual(["a.ts|<module>#1"]);
    expect(unguardedJsonParses("a.ts", "try { JSON.parse(x); } catch {} finally { JSON.parse(y); }")).toEqual(["a.ts|<module>#1"]);
  });

  it("does not count a try/finally with no catch as a guard", () => {
    // The exception escapes a try/finally, so this is the shape that let an unguarded scan/mechanical.ts parse through.
    expect(unguardedJsonParses("a.ts", "function f() { try { return JSON.parse(x); } finally { cleanup(); } }")).toEqual(["a.ts|f#1"]);
    expect(unguardedJsonParses("a.ts", "function f() { try { try { JSON.parse(x); } finally { c(); } } catch {} }")).toEqual([]);
  });

  it("does not count a catch that rethrows as a guard", () => {
    // jscpd's readJscpdConfig wraps the parse in a catch that rethrows a wrapped Error: the failure still escapes.
    expect(unguardedJsonParses("a.ts", "function f() { try { return JSON.parse(x); } catch (e) { throw new Error(String(e)); } }")).toEqual(["a.ts|f#1"]);
    expect(unguardedJsonParses("a.ts", "function f() { try { return JSON.parse(x); } catch (e) { if (exists) throw e; } }")).toEqual(["a.ts|f#1"]);
    // A throw inside a callback declared in the catch does not rethrow the caught failure; a swallowing catch stays a guard.
    expect(unguardedJsonParses("a.ts", "function f() { try { return JSON.parse(x); } catch (e) { log(() => { throw 1; }); return null; } }")).toEqual([]);
    expect(unguardedJsonParses("a.ts", "function f() { try { return JSON.parse(x); } catch { return null; } }")).toEqual([]);
  });

  it("keys a site by enclosing function and occurrence so a new parse in an audited function is a new site", () => {
    const one = "function parse(text) { return JSON.parse(text); }";
    const two = "function parse(text) { const a = JSON.parse(text); return [a, JSON.parse(text)]; }";
    expect(unguardedJsonParses("a.ts", one)).toEqual(["a.ts|parse#1"]);
    expect(unguardedJsonParses("a.ts", two)).toEqual(["a.ts|parse#1", "a.ts|parse#2"]);
    // A guarded parse neither appears nor shifts the index of the un-guarded ones around it.
    expect(unguardedJsonParses("a.ts", "function parse(t) { try { JSON.parse(t); } catch {} return JSON.parse(t); }")).toEqual(["a.ts|parse#1"]);
  });

  it("names the enclosing method, function-valued variable and class", () => {
    expect(unguardedJsonParses("a.ts", "const read = (p) => JSON.parse(p);")).toEqual(["a.ts|read#1"]);
    expect(unguardedJsonParses("a.ts", "class Box { open(p) { return JSON.parse(p); } }")).toEqual(["a.ts|Box.open#1"]);
    expect(unguardedJsonParses("a.ts", "function outer() { return items.map((p) => JSON.parse(p)); }")).toEqual(["a.ts|outer#1"]);
  });

  it("has every un-guarded parse audited", () => {
    const sites = scanReachableSources().flatMap((file) => unguardedJsonParses(file, readFileSync(join(SRC, "..", file), "utf8")));
    const unaudited = sites.filter((site) => !(site in AUDITED));
    expect(unaudited).toEqual([]);
    // An audit entry whose site is gone is a stale reason, not a standing exemption.
    expect(Object.keys(AUDITED).filter((key) => !sites.includes(key))).toEqual([]);
  });
});

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { isFocusedLocalVerificationPath } from "./local-verify.js";
import { parseUnifiedDiff, policyPaths, riskTier, securityScope, securitySpawnPolicyPaths } from "./review-scope.js";
import { notesFolder, SPAWN_POLICY, SPAWN_POLICY_FOLDER, stampPath } from "./spawn-policy-store.js";

// GitLab #3780, criterion 3 (operator ruling 2026-12-28): every change to the audited spawn policy is High with the
// security pass, wherever in its layout it is and however small; the Medium rating of a stamp-only change is gone.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const NAMED = policyPaths(JSON.parse(readFileSync(join(ROOT, SPAWN_POLICY), "utf8")));
type Inputs = Parameters<typeof riskTier>[1];
const INPUTS: Inputs = { spawnPolicyPaths: NAMED, sensitive: ["docs/**/*.md"], namedBaselines: new Set(), rendererModules: new Map(), guardExports: new Map(), guardMethods: new Map(), ruleCode: new Set(), launchConfig: new Map(), testSelection: new Map(), testRouting: new Map(), testRoutingUnplaced: [] };
const diffOf = (path: string, ...changed: string[]): string => [`diff --git a/${path} b/${path}`, `--- a/${path}`, `+++ b/${path}`, "@@ -1 +1 @@", ...changed, ""].join("\n");
const rated = (diff: string) => {
  const files = parseUnifiedDiff(diff);
  return { ...riskTier(files, INPUTS, () => undefined, isFocusedLocalVerificationPath), security: securityScope(files, NAMED, () => undefined).map(({ path }) => path) };
};
const digests = [`-${"a".repeat(64)}`, `+${"b".repeat(64)}`];
const STAMP = stampPath("src/lighthouse.ts");
const NOTE = `${notesFolder("src/a.ts#run:spawn:1")}2027-01-02-0123456789abcdef.note`;

describe("the rating of a spawn-policy change (GitLab #3780)", () => {
  it.each<[string, string, string]>([
    ["one digest of one stamp", STAMP, diffOf(STAMP, ...digests)],
    ["a test file's stamp", stampPath("src/a.test.ts"), diffOf(stampPath("src/a.test.ts"), ...digests)],
    ["a new review note", NOTE, diffOf(NOTE, "+Read it again.")],
    ["a file of neither kind, Markdown included", `${SPAWN_POLICY_FOLDER}/README.md`, diffOf(`${SPAWN_POLICY_FOLDER}/README.md`, "+prose")],
    ["a spelling a case-insensitive checkout writes over the folder", STAMP.replace("secret-spawn-policy", "Secret-Spawn-Policy"), diffOf(STAMP.replace("secret-spawn-policy", "Secret-Spawn-Policy"), ...digests)],
    ["the rows, by fingerprint lines alone", SPAWN_POLICY, diffOf(SPAWN_POLICY, `-      "reviewedSourceSha256": "${"a".repeat(64)}",`, `+      "reviewedSourceSha256": "${"b".repeat(64)}",`)],
    ["the rows, by one reason", SPAWN_POLICY, diffOf(SPAWN_POLICY, '-      "reason": "old",', '+      "reason": "new",')],
  ])("is High with the security pass for %s", (_label, path, diff) => {
    expect(rated(diff)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(/^security pass: /) }], security: [path] });
  });

  // 626-S1-2: the code that writes and compares the policy was rated by whatever happened to import it, so Medium.
  it.each(["src/spawn-policy-layout.ts", "src/cli/spawn-policy-layout.ts", "src/spawn-policy-store.ts", "src/spawn-policy-fingerprint.ts", "src/Spawn-Policy-Layout.ts"])("is High with the security pass for the policy's own code, %s, whatever names it", (path) => {
    const files = parseUnifiedDiff(diffOf(path, "+x"));
    expect(riskTier(files, { ...INPUTS, spawnPolicyPaths: new Set() }, () => undefined, isFocusedLocalVerificationPath)).toMatchObject({ tier: "high", reviews: ["defect", "security", "acceptance"], operatorSignoff: "not-required", paths: [{ path, tier: "high", reason: expect.stringMatching(/^security pass: .*audited child-process policy/) }] });
    expect(securityScope(files, new Set(), () => undefined).map((match) => match.path)).toEqual([path]);
  });

  it("names the folder and files that exist in what --list prints", () => {
    for (const path of securitySpawnPolicyPaths().keys()) expect(existsSync(join(ROOT, path)), path).toBe(true);
  });

  it("is High for a stamp moved out of the folder, and for one beside an ordinary file", () => {
    const moved = [`diff --git a/${STAMP} b/src/kept.txt`, "similarity index 100%", `rename from ${STAMP}`, "rename to src/kept.txt", ""].join("\n");
    expect(rated(moved).paths.map(({ tier }) => tier)).toEqual(["high", "high"]);
    const ordinary = diffOf("src/zz-ordinary.txt", "+x");
    for (const diff of [ordinary + diffOf(STAMP, ...digests), diffOf(STAMP, ...digests) + ordinary]) expect(rated(diff)).toMatchObject({ tier: "high", security: [STAMP] });
  });

  it("leaves a path that only starts like the folder to the other rules", () => {
    expect(rated(diffOf(`${SPAWN_POLICY_FOLDER}-notes.txt`, "+x"))).toMatchObject({ tier: "medium", security: [] });
  });
});

// Usage: node docs/evidence/spawn-policy-fingerprint-v2/compare-policy.mjs <old-rev> [new-file]
// GitLab #1895 evidence: the version-2 re-derivation of src/secret-spawn-policy.json is a pure re-stamp.
// Compares the policy at <old-rev> with [new-file] (default: the working-tree policy) row by row by FULL
// call key (template key for template rows) and fails unless:
//   - both files hold the same keys, each exactly once, in the same order, and the same top-level fields;
//   - every row is identical once its fingerprint VALUES are blanked and the new fingerprintVersion is
//     removed (so no path, symbol, anchor list, reason, provenance text or template digest moved);
//   - every new row carries fingerprintVersion 2 and no old row carries one;
//   - every old fingerprint is the raw-byte SHA-256 of its file at <old-rev> (the base was valid).
// That every NEW fingerprint matches the version-2 function is the guard's own production test
// (src/secret-spawn-guard.test.ts, "conserves every discovered production call ...").
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const [oldRev, newFile = "src/secret-spawn-policy.json"] = process.argv.slice(2);
if (!oldRev) { console.error("usage: compare-policy.mjs <old-rev> [new-file]"); process.exit(2); }
const POLICY = "src/secret-spawn-policy.json";
const show = (path) => execFileSync("git", ["show", `${oldRev}:${path}`], { encoding: "utf8", maxBuffer: 1 << 28 });
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const before = JSON.parse(show(POLICY));
const after = JSON.parse(readFileSync(newFile, "utf8"));
const FINGERPRINTS = new Set(["sourceSha256", "reviewedSourceSha256"]);
const blank = (row) => JSON.stringify(row, (key, value) => (key === "fingerprintVersion" ? undefined : FINGERPRINTS.has(key) ? "<fingerprint>" : value));
const anchors = (row) => [
  ...(row.reviewedSourceSha256 ? [["spawning", row.path, row.reviewedSourceSha256]] : []),
  ...(row.provenance?.inputs ?? []).map((a) => ["input", a.path, a.sourceSha256]),
  ...["guard", "inputConstructor", "consumer"].filter((role) => row[role]?.sourceSha256).map((role) => [role, row[role].path, row[role].sourceSha256]),
  ...(row.runtimeTests ?? []).map((a) => ["runtimeTest", a.path, a.sourceSha256]),
];
const failures = [];
const rows = [];
const top = (policy) => JSON.stringify({ ...policy, entries: undefined, templates: undefined });
if (top(before) !== top(after)) failures.push("top-level fields differ");
const rawAtOld = new Map();
for (const [list, keyField] of [["entries", "callKey"], ["templates", "templateKey"]]) {
  const oldRows = before[list] ?? [], newRows = after[list] ?? [];
  const oldKeys = oldRows.map((row) => row[keyField]), newKeys = newRows.map((row) => row[keyField]);
  if (new Set(oldKeys).size !== oldKeys.length) failures.push(`${list}: duplicate key in the old policy`);
  if (new Set(newKeys).size !== newKeys.length) failures.push(`${list}: duplicate key in the new policy`);
  if (JSON.stringify(oldKeys) !== JSON.stringify(newKeys)) failures.push(`${list}: key list or order differs`);
  const byKey = new Map(newRows.map((row) => [row[keyField], row]));
  for (const oldRow of oldRows) {
    const key = oldRow[keyField], newRow = byKey.get(key);
    if (!newRow) continue;
    if (blank(oldRow) !== blank(newRow)) failures.push(`${key}: a field other than a fingerprint value changed`);
    if (newRow.fingerprintVersion !== 2) failures.push(`${key}: new row does not carry fingerprintVersion 2`);
    if ("fingerprintVersion" in oldRow) failures.push(`${key}: old row already carries a fingerprintVersion`);
    const oldAnchors = anchors(oldRow), newAnchors = anchors(newRow);
    const pairs = oldAnchors.map(([role, path, oldFingerprint], index) => {
      if (!rawAtOld.has(path)) rawAtOld.set(path, sha256(show(path)));
      if (rawAtOld.get(path) !== oldFingerprint) failures.push(`${key}: old ${role} fingerprint of ${path} is not the raw-byte SHA-256 at ${oldRev}`);
      return { role, path, old: oldFingerprint, new: newAnchors[index]?.[2] };
    });
    rows.push({ list, key, anchors: pairs });
  }
}
const anchorCount = rows.reduce((n, row) => n + row.anchors.length, 0);
const unchanged = rows.flatMap((row) => row.anchors.filter((a) => a.old === a.new).map((a) => a.path));
console.log(JSON.stringify({
  oldPolicy: `${execFileSync("git", ["rev-parse", oldRev], { encoding: "utf8" }).trim()}:${POLICY}`,
  newPolicySha256: sha256(readFileSync(newFile, "utf8")),
  entries: (after.entries ?? []).length,
  templates: (after.templates ?? []).length,
  rowsCompared: rows.length,
  anchorsCompared: anchorCount,
  anchorsWithUnchangedFingerprint: [...new Set(unchanged)].sort(),
  failures,
  verdict: failures.length === 0 ? "pure re-stamp" : "NOT a pure re-stamp",
  rows,
}, null, 2));
// exitCode, not process.exit(): exiting at once cuts a piped stdout at the pipe buffer (64 KB, GitLab #1899).
process.exitCode = failures.length === 0 ? 0 : 1;

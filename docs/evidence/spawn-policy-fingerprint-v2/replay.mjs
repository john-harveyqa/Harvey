// Usage: node replay.mjs <repo> <anchor> [N=120]
// GitLab #1895: replay the spawn-policy history of the last N first-parent commits of <anchor> as if
// the policy had bound a different source fingerprint, and count the re-stamps and conflicts avoided.
//   v1  raw-byte SHA-256 (what the window actually used)
//   v2  SHA-256 of the comment-stripped printed source (TypeScript printer, removeComments) for a
//       source-extension path that parses; raw bytes otherwise (the function the guard now implements)
//   v2f v2, except the SPAWNING file binds only the printed text of the call's own enclosing symbol
//       (the design option the issue left open; measured, not implemented)
// A row change counts as a pure re-stamp when only fingerprints and provenance.evidence moved (the
// #1586 restamp-kinds.mjs definition). Under F, a pure re-stamp is still needed when any anchor of the
// row has a different F fingerprint before and after the commit; otherwise F would have avoided it.
// Conflicts are replayed on simulated policy histories: P_F(C) is the real policy at C with every
// avoided re-stamp kept at its P_F(C^1) row, so v1 must reproduce the #1586 figures (113 and 37).
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, resolve } from "node:path";

const [repo, anchor, nArg] = process.argv.slice(2);
const N = Number(nArg ?? 120);
const ts = createRequire(join(repo, "package.json"))("typescript");
const POLICY = "src/secret-spawn-policy.json";
const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const git = (...args) => execFileSync("/usr/bin/git", ["-C", repo, ...args], { encoding: "utf8", maxBuffer: 1 << 28 });
const blobAt = (rev, path) => { const r = spawnSync("/usr/bin/git", ["-C", repo, "rev-parse", "-q", "--verify", `${rev}:${path}`], { encoding: "utf8" }); return r.status === 0 ? r.stdout.trim() : undefined; };
const blobText = new Map();
const textOf = (blob) => { if (!blobText.has(blob)) blobText.set(blob, git("cat-file", "blob", blob)); return blobText.get(blob); };

// Same construction as src/secret-spawn-guard.test.ts parsedSource().
function parsedSource(path, text) {
  const filename = resolve("/spawn-policy-source", SOURCE_EXTENSIONS.has(extname(path)) ? path : `${path}.cjs`);
  const options = { target: ts.ScriptTarget.Latest, module: ts.ModuleKind.ESNext, moduleDetection: ts.ModuleDetectionKind.Force, allowJs: true, noLib: true, noResolve: true, types: [] };
  const host = ts.createCompilerHost(options);
  host.fileExists = (name) => name === filename;
  host.readFile = (name) => name === filename ? text : undefined;
  const program = ts.createProgram([filename], options, host);
  const source = program.getSourceFile(filename);
  program.getTypeChecker(); // binds parents, as the guard's parsedSource does
  return { source, syntaxErrors: program.getSyntacticDiagnostics(source) };
}
const printer = ts.createPrinter({ removeComments: true });
const printedNode = (source, node) => printer.printNode(ts.EmitHint.Unspecified, node, source).trim();
function v2(path, text) {
  if (!SOURCE_EXTENSIONS.has(extname(path))) return sha256(text);
  const { source, syntaxErrors } = parsedSource(path, text);
  return syntaxErrors.length > 0 ? sha256(text) : sha256(printer.printFile(source));
}
// Symbol naming copied from the guard's functionName()/containingSymbol().
const propertyName = (node) => node && (ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isNumericLiteral(node)) ? node.text : undefined;
function functionName(node, source) {
  if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) return node.name?.text ?? "<anonymous-class>";
  if (ts.isConstructorDeclaration(node)) return "constructor";
  if (ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node)) return propertyName(node.name) ?? `<computed:${sha256(printedNode(source, node.name)).slice(0, 16)}>`;
  if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) { if (node.name) return node.name.text; }
  else if (!ts.isArrowFunction(node)) return undefined;
  const parent = node.parent;
  if (ts.isVariableDeclaration(parent) || ts.isPropertyAssignment(parent) || ts.isPropertyDeclaration(parent)) return propertyName(parent.name) ?? "<binding-function>";
  if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) return `<callback:${printedNode(source, parent.expression)}:${parent.arguments?.indexOf(node) ?? -1}>`;
  return "<anonymous-function>";
}
function containingSymbol(node, source) {
  const names = [];
  for (let p = node; p && !ts.isSourceFile(p); p = p.parent) { const n = functionName(p, source); if (n) names.unshift(n); }
  return names.join(".") || "<module>";
}
// v2t: the syntax tree (node kinds and leaf token texts, JSDoc skipped) plus the shebang, so every
// whitespace and line-break choice is normalised too.
function v2t(path, text) {
  if (!SOURCE_EXTENSIONS.has(extname(path))) return sha256(text);
  const { source, syntaxErrors } = parsedSource(path, text);
  if (syntaxErrors.length > 0) return sha256(text);
  const walk = (n) => { if (n.kind >= ts.SyntaxKind.FirstJSDocNode && n.kind <= ts.SyntaxKind.LastJSDocNode) return undefined; const kids = n.getChildren(source); return kids.length === 0 ? [n.kind, n.getText(source)] : [n.kind, ...kids.map(walk).filter((x) => x !== undefined)]; };
  return sha256(JSON.stringify([ts.getShebang(text) ?? null, walk(source)]));
}
function v2f(path, text, symbol) {
  if (!SOURCE_EXTENSIONS.has(extname(path)) || symbol === "<module>") return v2(path, text);
  const { source, syntaxErrors } = parsedSource(path, text);
  if (syntaxErrors.length > 0) return sha256(text);
  const parts = [];
  const visit = (node) => { if (functionName(node, source) !== undefined && containingSymbol(node, source) === symbol) parts.push(printedNode(source, node)); else ts.forEachChild(node, visit); };
  visit(source);
  return parts.length ? sha256(parts.join("\n")) : v2(path, text);
}
const memo = new Map();
function fp(kind, rev, path, symbol) {
  const blob = blobAt(rev, path);
  if (blob === undefined) return "<absent>";
  const key = `${kind}|${blob}|${path}|${kind === "v2f" ? symbol : ""}`;
  if (!memo.has(key)) {
    const text = textOf(blob);
    memo.set(key, kind === "v1" ? sha256(text) : kind === "v2" ? v2(path, text) : kind === "v2t" ? v2t(path, text) : v2f(path, text, symbol));
  }
  return memo.get(key);
}
const keyOf = (r) => r.callKey ?? r.templateKey;
const rowsOf = (p) => new Map(p ? [...p.entries, ...(p.templates ?? [])].map((r) => [keyOf(r), r]) : []);
const strip = (r) => JSON.stringify(r, (k, v) => (["sourceSha256", "reviewedSourceSha256", "templateSha256", "evidence", "fingerprintVersion"].includes(k) ? undefined : v));
// [path, recorded fingerprint, isSpawningFile]
function anchors(r) {
  const out = [];
  if (r.reviewedSourceSha256) out.push([r.path, r.reviewedSourceSha256, true]);
  for (const i of r.provenance?.inputs ?? []) out.push([i.path, i.sourceSha256, false]);
  if (r.guard?.sourceSha256) out.push([r.guard.path, r.guard.sourceSha256, false]);
  for (const t of r.runtimeTests ?? []) out.push([t.path, t.sourceSha256, false]);
  for (const k of ["inputConstructor", "consumer"]) if (r[k]?.sourceSha256) out.push([r[k].path, r[k].sourceSha256, false]);
  return out;
}
const showPolicy = (rev) => { const b = blobAt(rev, POLICY); return b === undefined ? undefined : JSON.parse(textOf(b)); };
const commits = git("log", "--first-parent", `-${N}`, "--format=%H %ct", anchor).trim().split("\n").map((l) => { const [sha, ct] = l.split(" "); return { sha, ct: Number(ct) }; }).reverse();
const KINDS = ["v1", "v2", "v2t", "v2f"];
const totals = { policyCommits: 0, changedRows: 0, pureRestampRows: 0, pureWithMovedAnchor: 0, pureEvidenceTextOnly: 0, addedOrRemoved: 0, substantive: 0, needed: { v1: 0, v2: 0, v2t: 0, v2f: 0 } };
const v2fOnly = [];
const sim = Object.fromEntries(KINDS.map((k) => [k, new Map()]));
const start = `${commits[0].sha}^1`;
for (const k of KINDS) sim[k].set(start, showPolicy(start));
let prev = start;
for (const c of commits) {
  c.parent = prev;
  const real = showPolicy(c.sha);
  c.avoided = { v1: new Set(), v2: new Set(), v2t: new Set(), v2f: new Set() };
  if (git("diff", "--name-only", `${c.sha}^1`, c.sha, "--", POLICY).trim()) {
    totals.policyCommits++;
    const a = rowsOf(showPolicy(`${c.sha}^1`)), b = rowsOf(real);
    for (const key of new Set([...a.keys(), ...b.keys()])) {
      const x = a.get(key), y = b.get(key);
      if (JSON.stringify(x) === JSON.stringify(y)) continue;
      totals.changedRows++;
      if (!x || !y) { totals.addedOrRemoved++; continue; }
      if (strip(x) !== strip(y)) { totals.substantive++; continue; }
      totals.pureRestampRows++;
      const before = new Set(anchors(x).map(([p, f]) => `${p}|${f}`));
      const moved = anchors(y).filter(([p, f]) => !before.has(`${p}|${f}`));
      if (moved.length === 0) { totals.pureEvidenceTextOnly++; for (const k of KINDS) totals.needed[k]++; continue; }
      totals.pureWithMovedAnchor++;
      for (const kind of KINDS) {
        const needed = anchors(y).some(([p, , spawning]) => {
          const k = kind === "v2f" && !spawning ? "v2" : kind;
          return fp(k, `${c.sha}^1`, p, y.symbol) !== fp(k, c.sha, p, y.symbol);
        });
        if (needed) totals.needed[kind]++;
        else c.avoided[kind].add(key);
      }
      if (c.avoided.v2f.has(key) && !c.avoided.v2.has(key)) v2fOnly.push(`${c.sha.slice(0, 9)} ${key}`);
    }
  }
  for (const kind of KINDS) {
    const before = sim[kind].get(prev);
    if (!real) { sim[kind].set(c.sha, undefined); continue; }
    const kept = rowsOf(before);
    const out = JSON.parse(JSON.stringify(real));
    for (const list of ["entries", "templates"]) if (out[list]) out[list] = out[list].map((r) => c.avoided[kind].has(keyOf(r)) ? kept.get(keyOf(r)) : r);
    sim[kind].set(c.sha, out);
  }
  prev = c.sha;
}
const text = (p) => p === undefined ? undefined : JSON.stringify(p, null, 2) + "\n";
const tmp = mkdtempSync(join(tmpdir(), "replay-1895-"));
function merge3(base, ours, theirs) {
  if (ours === theirs || ours === base || theirs === base) return false;
  if (ours === undefined || theirs === undefined) return true;
  const files = [["o", ours], ["b", base ?? ""], ["t", theirs]].map(([n, t]) => { const p = join(tmp, n); writeFileSync(p, t); return p; });
  return spawnSync("/usr/bin/git", ["merge-file", "-p", ...files], { encoding: "utf8", maxBuffer: 1 << 28 }).status !== 0;
}
function applyRows(base, b1, b2) {
  const p = JSON.parse(JSON.stringify(base)), before = new Map([...rowsOf(b1)].map(([k, r]) => [k, JSON.stringify(r)])), after = b2;
  const afterRows = rowsOf(after);
  for (const list of ["entries", "templates"]) {
    if (!p[list]) continue;
    const out = [];
    for (const r of p[list]) {
      const k = keyOf(r);
      const changedInB = before.get(k) !== (afterRows.has(k) ? JSON.stringify(afterRows.get(k)) : undefined);
      if (!changedInB) out.push(r); else if (afterRows.has(k)) out.push(afterRows.get(k));
    }
    const have = new Set(out.map(keyOf));
    for (const [i, r] of (after[list] ?? []).entries()) {
      const k = keyOf(r);
      if (before.has(k) || have.has(k)) continue;
      const prevKey = i > 0 ? keyOf(after[list][i - 1]) : undefined;
      out.splice(out.findIndex((x) => keyOf(x) === prevKey) + 1, 0, r);
      have.add(k);
    }
    p[list] = out;
  }
  return p;
}
const policyModified = (c) => git("diff", "--name-status", "--no-renames", `${c.sha}^1`, c.sha, "--", POLICY).trim().startsWith("M");
for (const c of commits) c.policyModified = policyModified(c);
const conflicts = Object.fromEntries(KINDS.map((k) => [k, { issueMethod: 0, concurrent: 0, issueMethodPairs: [], concurrentPairs: [] }]));
let policyPairs = 0;
for (let j = 0; j < commits.length; j++) for (let i = j + 1; i < commits.length; i++) {
  const A = commits[j], B = commits[i];
  if (Math.abs(B.ct - A.ct) > 86400 || !(A.policyModified && B.policyModified)) continue;
  policyPairs++;
  for (const kind of KINDS) {
    const s = sim[kind];
    const base = s.get(A.parent), ours = s.get(A.sha);
    if (merge3(text(base), text(ours), text(s.get(B.sha)))) { conflicts[kind].issueMethod++; conflicts[kind].issueMethodPairs.push(`${A.sha.slice(0, 9)} ${B.sha.slice(0, 9)}`); }
    if (merge3(text(base), text(ours), text(applyRows(base, s.get(B.parent), s.get(B.sha))))) { conflicts[kind].concurrent++; conflicts[kind].concurrentPairs.push(`${A.sha.slice(0, 9)} ${B.sha.slice(0, 9)}`); }
  }
}
rmSync(tmp, { recursive: true, force: true });
for (const line of v2fOnly) console.log(`v2f-only-avoided ${line}`);
for (const kind of KINDS) for (const m of ["issueMethodPairs", "concurrentPairs"]) for (const p of conflicts[kind][m]) console.log(`${kind} ${m} ${p}`);
const summary = Object.fromEntries(KINDS.map((k) => [k, { issueMethodConflicts: conflicts[k].issueMethod, concurrentConflicts: conflicts[k].concurrent }]));
console.log(JSON.stringify({ anchor: git("rev-parse", anchor).trim(), commits: commits.length, policySharingPairs: policyPairs, ...totals,
  avoided: { v2: totals.pureRestampRows - totals.needed.v2, v2t: totals.pureRestampRows - totals.needed.v2t, v2f: totals.pureRestampRows - totals.needed.v2f }, conflicts: summary }, null, 2));

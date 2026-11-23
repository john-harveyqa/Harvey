// Usage: node changed-declarations.mjs <repo> <replay-log>
// GitLab #1898, the upper bound behind replay-symbols.mjs: for each input file whose whole-file fingerprint moved in
// a re-stamp the shipping fingerprint still needs, which top-level declarations did the commit change? A symbol
// list, however a reviewer chose it, avoids that re-stamp only when every changed declaration lies outside the
// listed symbols' closure. So for each input file this prints, per changed declaration, how many of those commits
// changed it, and per commit which declarations it changed. The (commit, input) pairs are read from the
// `needed-input` lines of the replay-symbols.mjs log.
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const [repo, log] = process.argv.slice(2);
const ts = createRequire(join(repo, "package.json"))("typescript");
const show = (rev, path) => { const r = spawnSync("/usr/bin/git", ["-C", repo, "show", `${rev}:${path}`], { encoding: "utf8", maxBuffer: 1 << 28 }); return r.status === 0 ? r.stdout : undefined; };
const printer = ts.createPrinter({ removeComments: true });
function declarations(path, text) {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const out = new Map();
  const add = (name, stmt) => out.set(name, (out.get(name) ?? "") + printer.printNode(ts.EmitHint.Unspecified, stmt, source));
  const ids = (node) => { const s = new Set(); const v = (n) => { if (ts.isIdentifier(n)) s.add(n.text); ts.forEachChild(n, v); }; v(node); return s; };
  for (const stmt of source.statements) {
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt) || ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt)) && stmt.name) add(stmt.name.text, stmt);
    else if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) for (const id of ids(d.name)) add(id, stmt);
    else if (ts.isImportDeclaration(stmt)) add("<imports>", stmt);
    else add("<module statements>", stmt);
  }
  return out;
}
// One `needed-input <sha> <path>` line per commit and input file, printed by replay-symbols.mjs.
const inputs = new Map(); // path -> Map<declaration, count>
const perCommit = [];
for (const line of readFileSync(log, "utf8").split("\n").filter((l) => l.startsWith("needed-input "))) {
  const [, sha, path] = line.split(" ");
  const before = show(`${sha}^1`, path), after = show(sha, path);
  if (before === undefined || after === undefined) continue;
  const a = declarations(path, before), b = declarations(path, after);
  const changed = [...new Set([...a.keys(), ...b.keys()])].filter((n) => a.get(n) !== b.get(n));
  perCommit.push(`${sha} ${path} changed=${changed.length} ${changed.slice(0, 8).join(",")}`);
  const m = inputs.get(path) ?? new Map();
  for (const n of changed) m.set(n, (m.get(n) ?? 0) + 1);
  m.set("<commits>", (m.get("<commits>") ?? 0) + 1);
  inputs.set(path, m);
}
for (const line of perCommit) console.log(`commit ${line}`);
for (const [path, m] of [...inputs].sort((x, y) => y[1].get("<commits>") - x[1].get("<commits>"))) {
  const commitsTouching = m.get("<commits>");
  console.log(`input ${path} commits=${commitsTouching} ${[...m].filter(([n]) => n !== "<commits>").sort((x, y) => y[1] - x[1]).slice(0, 8).map(([n, c]) => `${n}:${c}`).join(" ")}`);
}

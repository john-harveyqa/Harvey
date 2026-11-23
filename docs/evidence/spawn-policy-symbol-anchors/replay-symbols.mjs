// Usage: node replay-symbols.mjs <repo> <anchor> [N=120]
// GitLab #1898: replay the spawn-policy history of the last N first-parent commits of <anchor> (the #1895 window
// ends 12b8cb54d) as if each input anchor (provenance.inputs) had bound only the symbols the row's spawn uses,
// and count the re-stamps and policy conflicts that would avoid, and the changes it would miss.
//   v2   the shipping fingerprint (version 2, comment-stripped printed source of the whole file)
//   v2s  v2, except an input anchor binds the printed declarations of a symbol list plus every same-file
//        top-level declaration they reach (imports included). The symbol list is DERIVED, standing in for the
//        reviewer's: the names the spawning file imports from the input file that the spawn's enclosing function
//        reaches (through same-file top-level declarations). An input the spawning file does not import directly,
//        one it imports as a namespace it uses whole, or a name the input re-exports from elsewhere, keeps the
//        whole-file v2 fingerprint.
//   v2sg v2s, and the guard anchor binds its declared guard.symbol the same way.
//   v2p  v2, except the src/scan/external-corpus.ts input anchor binds the file with every `modules:` property value
//        (the per-target measured baselines and their notes) printed as null: a field projection, not a symbol list,
//        measured because the symbol replay showed that file's edits all land in the one EXTERNAL_CORPUS declaration.
// Under each kind a pure re-stamp (only fingerprints and evidence moved, the #1586/#1895 definition) is needed
// when any anchor's fingerprint differs before and after the commit; otherwise the kind would have avoided it.
// A miss is an avoided re-stamp where the commit changed, in a narrowed input, either a top-level declaration
// the spawn reaches by another import route (cross-file reach through src/ relative imports, any depth) that the
// symbol closure left out, or a top-level statement that is not a declaration (it can mutate a reached value).
// Conflicts are replayed exactly as replay.mjs in docs/evidence/spawn-policy-fingerprint-v2/ does.
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, posix, resolve } from "node:path";

const [repo, anchor, nArg] = process.argv.slice(2);
const N = Number(nArg ?? 120);
const ts = createRequire(join(repo, "package.json"))("typescript");
const POLICY = "src/secret-spawn-policy.json";
const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const git = (...args) => execFileSync("/usr/bin/git", ["-C", repo, ...args], { encoding: "utf8", maxBuffer: 1 << 28 });
const blobs = new Map();
const blobAt = (rev, path) => {
  const key = `${rev}:${path}`;
  if (!blobs.has(key)) { const r = spawnSync("/usr/bin/git", ["-C", repo, "rev-parse", "-q", "--verify", key], { encoding: "utf8" }); blobs.set(key, r.status === 0 ? r.stdout.trim() : undefined); }
  return blobs.get(key);
};
const blobText = new Map();
const textOf = (blob) => { if (!blobText.has(blob)) blobText.set(blob, git("cat-file", "blob", blob)); return blobText.get(blob); };

// Same construction as src/secret-spawn-guard.test.ts parsedSource(); the checker binds parent pointers.
const parsedCache = new Map();
function parsed(path, text) {
  const key = `${path}\0${sha256(text)}`;
  if (parsedCache.has(key)) return parsedCache.get(key);
  const filename = resolve("/spawn-policy-source", SOURCE_EXTENSIONS.has(extname(path)) ? path : `${path}.cjs`);
  const options = { target: ts.ScriptTarget.Latest, module: ts.ModuleKind.ESNext, moduleDetection: ts.ModuleDetectionKind.Force, allowJs: true, noLib: true, noResolve: true, types: [] };
  const host = ts.createCompilerHost(options);
  host.fileExists = (name) => name === filename;
  host.readFile = (name) => name === filename ? text : undefined;
  const program = ts.createProgram([filename], options, host);
  const source = program.getSourceFile(filename);
  program.getTypeChecker();
  const value = { source, syntaxErrors: program.getSyntacticDiagnostics(source) };
  parsedCache.set(key, value);
  return value;
}
const printer = ts.createPrinter({ removeComments: true });
const printedNode = (source, node) => printer.printNode(ts.EmitHint.Unspecified, node, source).trim();
function v2(path, text) {
  if (!SOURCE_EXTENSIONS.has(extname(path))) return sha256(text);
  const { source, syntaxErrors } = parsed(path, text);
  return syntaxErrors.length > 0 ? sha256(text) : sha256(printer.printFile(source));
}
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
function identifiers(node) { const out = new Set(); const v = (n) => { if (ts.isIdentifier(n)) out.add(n.text); ts.forEachChild(n, v); }; v(node); return out; }

// One file's module structure: top-level declarations by name (each name -> its statements), the statements that
// declare nothing, and its relative imports (local name -> { spec, imported }).
const structures = new Map();
function structure(path, text) {
  const key = `${path}\0${sha256(text)}`;
  if (structures.has(key)) return structures.get(key);
  const { source } = parsed(path, text);
  const decls = new Map();
  const statementIds = new Map();
  const other = [];
  const imports = new Map();
  const add = (name, stmt) => { if (!decls.has(name)) decls.set(name, new Set()); decls.get(name).add(stmt); };
  for (const stmt of source.statements) {
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt) || ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt) || ts.isModuleDeclaration(stmt)) && stmt.name) add(stmt.name.text, stmt);
    else if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) for (const id of identifiers(d.name)) add(id, stmt);
    else if (ts.isImportDeclaration(stmt) && stmt.importClause) {
      const spec = ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : undefined;
      const clause = stmt.importClause;
      if (clause.name) { add(clause.name.text, stmt); if (spec) imports.set(clause.name.text, { spec, imported: "default" }); }
      const named = clause.namedBindings;
      if (named && ts.isNamespaceImport(named)) { add(named.name.text, stmt); if (spec) imports.set(named.name.text, { spec, imported: "*" }); }
      else if (named) for (const el of named.elements) { add(el.name.text, stmt); if (spec) imports.set(el.name.text, { spec, imported: (el.propertyName ?? el.name).text }); }
    } else if (ts.isExportAssignment(stmt)) add("default", stmt);
    else if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause) && !stmt.moduleSpecifier) {
      for (const el of stmt.exportClause.elements) add(el.name.text, stmt); // `export { a as b }` declares b as a
    } else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier) {
      if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) for (const el of stmt.exportClause.elements) add(el.name.text, stmt);
      else other.push(stmt); // export * from: names unknown here
    } else other.push(stmt);
  }
  for (const [name, set] of decls) for (const stmt of set) { if (!statementIds.has(stmt)) statementIds.set(stmt, new Set()); statementIds.get(stmt).add(name); }
  const value = { source, decls, other, imports, printed: (stmt) => printedNode(source, stmt) };
  structures.set(key, value);
  return value;
}
// Same-file closure: the top-level names reachable from the root identifiers through top-level declarations.
function closure(st, roots) {
  const seen = new Set();
  const queue = [...roots];
  while (queue.length) {
    const id = queue.pop();
    if (seen.has(id) || !st.decls.has(id)) continue;
    seen.add(id);
    for (const stmt of st.decls.get(id)) for (const x of identifiers(stmt)) queue.push(x);
  }
  return seen;
}
function spawnRoots(st, symbol) {
  // A module-level spawn reaches from the module's own code: every top-level statement that is not a declaration of a
  // function, class, interface or type (those run only when called, and are reached through the names they use).
  if (symbol === "<module>") return st.source.statements.filter((stmt) => !ts.isFunctionDeclaration(stmt) && !ts.isClassDeclaration(stmt) && !ts.isInterfaceDeclaration(stmt) && !ts.isTypeAliasDeclaration(stmt) && !ts.isImportDeclaration(stmt));
  const roots = [];
  const visit = (n) => { if (functionName(n, st.source) !== undefined && containingSymbol(n, st.source) === symbol) roots.push(n); else ts.forEachChild(n, visit); };
  visit(st.source);
  return roots;
}
// Every identifier reachable from the spawn's enclosing function in the spawning file (the function's own
// identifiers plus the same-file declarations they reach).
function spawnReach(st, symbol) {
  const roots = spawnRoots(st, symbol);
  if (roots.length === 0) return undefined;
  const ids = new Set(roots.flatMap((r) => [...identifiers(r)]));
  const reached = closure(st, ids);
  const all = new Set(ids);
  for (const name of reached) for (const stmt of st.decls.get(name)) for (const x of identifiers(stmt)) all.add(x);
  return { names: reached, identifiers: all };
}
function resolveSpec(rev, fromPath, spec) {
  if (!spec.startsWith(".")) return undefined;
  const base = posix.normalize(posix.join(posix.dirname(fromPath), spec));
  const stem = base.replace(/\.(?:js|mjs|cjs|jsx)$/, "");
  for (const candidate of [base, `${stem}.ts`, `${stem}.tsx`, `${stem}.mts`, `${stem}.cts`, `${stem}.js`, `${stem}.mjs`, `${stem}/index.ts`]) if (blobAt(rev, candidate) !== undefined) return candidate;
  return undefined;
}
// The symbols the spawn uses from one input file, or undefined when the anchor cannot be narrowed.
function symbolList(rev, row, inputPath) {
  const pb = blobAt(rev, row.path), ib = blobAt(rev, inputPath);
  if (!pb || !ib || !SOURCE_EXTENSIONS.has(extname(inputPath))) return undefined;
  const st = structure(row.path, textOf(pb));
  const reach = spawnReach(st, row.symbol);
  if (!reach) return undefined;
  const names = new Set();
  for (const [local, imp] of st.imports) {
    if (!reach.names.has(local) || resolveSpec(rev, row.path, imp.spec) !== inputPath) continue;
    if (imp.imported === "*") return undefined; // a namespace import: the members it reaches are not read here
    names.add(imp.imported);
  }
  return names.size ? [...names].sort() : undefined;
}
// The printed closure of a symbol list in one file, or undefined when a name is not declared there.
function scopedPrint(path, text, symbols) {
  if (parsed(path, text).syntaxErrors.length) return undefined;
  const st = structure(path, text);
  if (symbols.some((s) => !st.decls.has(s))) return undefined;
  const reached = closure(st, symbols);
  const statements = new Set();
  for (const name of reached) for (const stmt of st.decls.get(name)) statements.add(stmt);
  return { reached, text: st.source.statements.filter((s) => statements.has(s)).map((s) => st.printed(s)).join("\n") };
}
const PROJECTED = "src/scan/external-corpus.ts";
function projected(path, text) {
  const { source, syntaxErrors } = parsed(path, text);
  if (syntaxErrors.length) return sha256(text);
  const result = ts.transform(source, [(context) => (root) => {
    const visit = (node) => ts.isPropertyAssignment(node) && propertyName(node.name) === "modules" ? context.factory.updatePropertyAssignment(node, node.name, context.factory.createNull()) : ts.visitEachChild(node, visit, context);
    return ts.visitNode(root, visit);
  }]);
  const printedText = printer.printFile(result.transformed[0]);
  result.dispose();
  return `p:${sha256(printedText)}`;
}
const memo = new Map();
function fingerprint(rev, path, symbols, projection = false) {
  const blob = blobAt(rev, path);
  if (blob === undefined) return "<absent>";
  const key = `${blob}|${path}|${symbols ? symbols.join(",") : ""}|${projection}`;
  if (!memo.has(key)) {
    const text = textOf(blob);
    const scoped = symbols ? scopedPrint(path, text, symbols) : undefined;
    memo.set(key, projection ? projected(path, text) : scoped ? `s:${sha256(scoped.text)}` : v2(path, text));
  }
  return memo.get(key);
}
// Cross-file reach of the spawn through src/ relative imports: file -> set of top-level names reached.
function crossReach(rev, row) {
  const out = new Map();
  const pb = blobAt(rev, row.path);
  if (!pb) return out;
  const st0 = structure(row.path, textOf(pb));
  const reach = spawnReach(st0, row.symbol);
  if (!reach) return out;
  const queue = [[row.path, reach.names]];
  while (queue.length) {
    const [path, names] = queue.pop();
    const blob = blobAt(rev, path);
    if (!blob) continue;
    const st = structure(path, textOf(blob));
    const reached = path === row.path ? names : closure(st, [...names]);
    const have = out.get(path) ?? new Set();
    const fresh = [...reached].filter((n) => !have.has(n));
    if (fresh.length === 0 && out.has(path)) continue;
    for (const n of fresh) have.add(n);
    out.set(path, have);
    const next = new Map();
    for (const name of fresh) {
      const imp = st.imports.get(name);
      if (!imp) continue;
      const target = resolveSpec(rev, path, imp.spec);
      if (!target) continue;
      const tb = blobAt(rev, target);
      if (!tb) continue;
      const tst = structure(target, textOf(tb));
      const wanted = imp.imported === "*" ? [...tst.decls.keys()] : [imp.imported];
      if (!next.has(target)) next.set(target, new Set());
      for (const w of wanted) next.get(target).add(w);
    }
    for (const [target, set] of next) queue.push([target, set]);
  }
  return out;
}
function changedDeclarations(path, beforeText, afterText) {
  const a = structure(path, beforeText), b = structure(path, afterText);
  const printedSet = (st, name) => [...(st.decls.get(name) ?? [])].map((s) => st.printed(s)).join("\n");
  const names = new Set([...a.decls.keys(), ...b.decls.keys()]);
  const changed = [...names].filter((n) => printedSet(a, n) !== printedSet(b, n));
  const otherChanged = a.other.map((s) => a.printed(s)).join("\n") !== b.other.map((s) => b.printed(s)).join("\n");
  return { changed, otherChanged };
}

const keyOf = (r) => r.callKey ?? r.templateKey;
const rowsOf = (p) => new Map(p ? [...p.entries, ...(p.templates ?? [])].map((r) => [keyOf(r), r]) : []);
const strip = (r) => JSON.stringify(r, (k, v) => (["sourceSha256", "reviewedSourceSha256", "templateSha256", "evidence", "fingerprintVersion"].includes(k) ? undefined : v));
// [path, recorded fingerprint, role]
function anchors(r) {
  const out = [];
  if (r.reviewedSourceSha256) out.push([r.path, r.reviewedSourceSha256, "spawning"]);
  for (const i of r.provenance?.inputs ?? []) out.push([i.path, i.sourceSha256, "input"]);
  if (r.guard?.sourceSha256) out.push([r.guard.path, r.guard.sourceSha256, "guard"]);
  for (const t of r.runtimeTests ?? []) out.push([t.path, t.sourceSha256, "runtimeTest"]);
  for (const k of ["inputConstructor", "consumer"]) if (r[k]?.sourceSha256) out.push([r[k].path, r[k].sourceSha256, k]);
  return out;
}
const showPolicy = (rev) => { const b = blobAt(rev, POLICY); return b === undefined ? undefined : JSON.parse(textOf(b)); };
const commits = git("log", "--first-parent", `-${N}`, "--format=%H %ct", anchor).trim().split("\n").map((l) => { const [sha, ct] = l.split(" "); return { sha, ct: Number(ct) }; }).reverse();
const KINDS = ["v2", "v2s", "v2sg", "v2p"];
const totals = { policyCommits: 0, pureRestampRows: 0, needed: { v2: 0, v2s: 0, v2sg: 0, v2p: 0 }, inputAnchorsMovedInNeededV2: 0, movedInputAnchorsNarrowable: 0, movedInputAnchorsStillMovedWhenNarrowed: 0, inputAnchorsNarrowedUnchanged: 0 };
const inputBreakdown = new Map(); // path -> { moved, narrowable, stillMoved }
const neededInputs = new Set();
const misses = { v2s: [], v2sg: [] };
const avoidedRows = { v2s: [], v2sg: [] };
const sim = Object.fromEntries(KINDS.map((k) => [k, new Map()]));
const start = `${commits[0].sha}^1`;
for (const k of KINDS) sim[k].set(start, showPolicy(start));
let prev = start;
for (const c of commits) {
  c.parent = prev;
  const real = showPolicy(c.sha);
  c.avoided = Object.fromEntries(KINDS.map((k) => [k, new Set()]));
  if (git("diff", "--name-only", `${c.sha}^1`, c.sha, "--", POLICY).trim()) {
    totals.policyCommits++;
    const a = rowsOf(showPolicy(`${c.sha}^1`)), b = rowsOf(real);
    for (const key of new Set([...a.keys(), ...b.keys()])) {
      const x = a.get(key), y = b.get(key);
      if (!x || !y || JSON.stringify(x) === JSON.stringify(y) || strip(x) !== strip(y)) continue;
      totals.pureRestampRows++;
      const before = new Set(anchors(x).map(([p, f]) => `${p}|${f}`));
      if (anchors(y).every(([p, f]) => before.has(`${p}|${f}`))) { for (const k of KINDS) totals.needed[k]++; continue; }
      const parentRev = `${c.sha}^1`;
      const v2Needed = anchors(y).some(([p]) => fingerprint(parentRev, p) !== fingerprint(c.sha, p));
      const narrowed = new Map();
      for (const [p, , role] of anchors(y)) {
        if (role !== "input" && role !== "guard") continue;
        const movedInput = role === "input" && v2Needed && fingerprint(parentRev, p) !== fingerprint(c.sha, p);
        let symbols;
        if (role === "input") {
          const s1 = symbolList(parentRev, y, p), s2 = symbolList(c.sha, y, p);
          symbols = s1 && s2 ? [...new Set([...s1, ...s2])].sort() : undefined;
        } else symbols = y.guard?.symbol ? [y.guard.symbol.split(".")[0]] : undefined;
        narrowed.set(`${role}|${p}`, symbols);
        if (movedInput) {
          neededInputs.add(`needed-input ${c.sha} ${p}`);
          totals.inputAnchorsMovedInNeededV2++;
          const entry = inputBreakdown.get(p) ?? { moved: 0, narrowable: 0, stillMoved: 0 };
          entry.moved++;
          if (symbols) {
            totals.movedInputAnchorsNarrowable++; entry.narrowable++;
            if (fingerprint(parentRev, p, symbols) !== fingerprint(c.sha, p, symbols)) { totals.movedInputAnchorsStillMovedWhenNarrowed++; entry.stillMoved++; }
          }
          inputBreakdown.set(p, entry);
        }
      }
      for (const kind of KINDS) {
        let movedNarrowed = [];
        const needed = anchors(y).some(([p, , role]) => {
          const symbols = ((kind === "v2s" || kind === "v2sg") && role === "input") || (kind === "v2sg" && role === "guard") ? narrowed.get(`${role}|${p}`) : undefined;
          const projection = kind === "v2p" && role === "input" && p === PROJECTED;
          const moved = fingerprint(parentRev, p, symbols, projection) !== fingerprint(c.sha, p, symbols, projection);
          if (!moved && symbols && fingerprint(parentRev, p) !== fingerprint(c.sha, p)) movedNarrowed.push([p, role, symbols]);
          return moved;
        });
        if (needed) { totals.needed[kind]++; continue; }
        c.avoided[kind].add(key);
        if (kind === "v2" || kind === "v2p") continue;
        avoidedRows[kind].push(`${c.sha.slice(0, 9)} ${key}`);
        if (kind === "v2s") totals.inputAnchorsNarrowedUnchanged += movedNarrowed.filter(([, role]) => role === "input").length;
        // Misses: in each narrowed anchor that moved under v2 but not under the narrowing.
        const reach = crossReach(c.sha, y), reachBefore = crossReach(parentRev, y);
        for (const [p, role, symbols] of movedNarrowed) {
          const bt = textOf(blobAt(parentRev, p)), at = textOf(blobAt(c.sha, p));
          const { changed, otherChanged } = changedDeclarations(p, bt, at);
          const scopedNames = new Set([...(scopedPrint(p, bt, symbols)?.reached ?? []), ...(scopedPrint(p, at, symbols)?.reached ?? [])]);
          const reached = new Set([...(reach.get(p) ?? []), ...(reachBefore.get(p) ?? [])]);
          const leftOut = changed.filter((n) => reached.has(n) && !scopedNames.has(n));
          if (leftOut.length || otherChanged) misses[kind].push(`${c.sha.slice(0, 9)} ${key} ${role} ${p} symbols=${symbols.join(",")}${leftOut.length ? ` reachedElsewhereChanged=${leftOut.slice(0, 6).join(",")}` : ""}${otherChanged ? " moduleStatementChanged" : ""}`);
        }
      }
    }
    for (const kind of KINDS) if (kind !== "v2") for (const key of c.avoided.v2) c.avoided[kind].add(key);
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
const tmp = mkdtempSync(join(tmpdir(), "replay-1898-"));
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
const conflicts = Object.fromEntries(KINDS.map((k) => [k, { issueMethod: 0, concurrent: 0 }]));
for (let j = 0; j < commits.length; j++) for (let i = j + 1; i < commits.length; i++) {
  const A = commits[j], B = commits[i];
  if (Math.abs(B.ct - A.ct) > 86400 || !(A.policyModified && B.policyModified)) continue;
  for (const kind of KINDS) {
    const s = sim[kind];
    const base = s.get(A.parent), ours = s.get(A.sha);
    if (merge3(text(base), text(ours), text(s.get(B.sha)))) conflicts[kind].issueMethod++;
    if (merge3(text(base), text(ours), text(applyRows(base, s.get(B.parent), s.get(B.sha))))) conflicts[kind].concurrent++;
  }
}
rmSync(tmp, { recursive: true, force: true });
for (const kind of ["v2s", "v2sg"]) {
  for (const line of avoidedRows[kind]) console.log(`${kind} avoided ${line}`);
  for (const line of misses[kind]) console.log(`${kind} MISS ${line}`);
}
for (const line of neededInputs) console.log(line);
for (const [path, e] of [...inputBreakdown].sort((a, b) => b[1].moved - a[1].moved)) console.log(`input ${path} moved=${e.moved} narrowable=${e.narrowable} stillMovedWhenNarrowed=${e.stillMoved}`);
console.log(JSON.stringify({ anchor: git("rev-parse", anchor).trim(), commits: commits.length, ...totals,
  avoidedBeyondV2: { v2s: totals.needed.v2 - totals.needed.v2s, v2sg: totals.needed.v2 - totals.needed.v2sg, v2p: totals.needed.v2 - totals.needed.v2p },
  avoidedRowsWithAMiss: { v2s: new Set(misses.v2s.map((m) => m.split(" ").slice(0, 2).join(" "))).size, v2sg: new Set(misses.v2sg.map((m) => m.split(" ").slice(0, 2).join(" "))).size },
  conflicts }, null, 2));

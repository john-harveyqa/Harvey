// GitLab #4252: which test files hold a row that only a Mac runs, and what a macOS run of them is held to.
// ci/gitlab/run-macos-sandbox-tests.sh calls both halves; src/macos-ci-selection.test.ts calls them on hosted Linux.
//
// A row is Mac-only when its gate is definitely false on hosted Linux and not definitely false on a Mac. The gates read:
// runIf/skipIf, context.skip(condition), `{ skip: condition }`, a ternary choosing between it/test/describe, and an `if`.
// A leaf of a condition that depends on the host is either read here (process.platform, the Seatbelt probes) or named in
// src/macos-test-gates.json. A leaf of a registering gate that is neither is a problem, and so is a platform comparison
// used anywhere this reader does not follow: both fail the job and the guard, so a new shape is not read as "nothing".
// What it does not see: an `if` (which registers no row) on an unnamed probe of its own, and a host check a test makes
// inside a helper imported from another file.
import { accessSync, constants, readFileSync } from "node:fs";
import { delimiter, join } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";

const REGISTRY = "src/macos-test-gates.json";
const HOSTS = { mac: { platform: "darwin", sandbox: true, arch: "arm64" }, linux: { platform: "linux", sandbox: false, arch: "x64" } };

const not = (value) => (value === undefined ? undefined : !value);
const and = (a, b) => (a === false || b === false ? false : a === true && b === true ? true : undefined);
const or = (a, b) => not(and(not(a), not(b)));
const squash = (node) => node.getText().replace(/\s+/g, " ");

function lexicalDeclaration(identifier) {
  for (let scope = identifier.parent; scope; scope = scope.parent) {
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope) && !ts.isModuleBlock(scope)) continue;
    for (const statement of scope.statements) {
      if (!ts.isVariableStatement(statement)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.name.text === identifier.text) return declaration;
      }
    }
  }
  return undefined;
}

const isPlatform = (node) => {
  if (ts.isPropertyAccessExpression(node) && squash(node) === "process.platform") return true;
  if (!ts.isIdentifier(node)) return false;
  const initializer = lexicalDeclaration(node)?.initializer;
  return initializer !== undefined && squash(initializer) === "process.platform";
};
const equality = (node) => ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(node.operatorToken.kind);
const negated = (node) => [ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(node.operatorToken.kind);

/** The host-dependent readings this file knows without a registry entry; undefined when `node` is none of them. */
function builtinAtom(node) {
  if (equality(node)) {
    const [a, b] = [node.left, node.right];
    const [subject, literal] = ts.isStringLiteralLike(b) ? [a, b] : ts.isStringLiteralLike(a) ? [b, a] : [];
    if (literal) {
      let read;
      if (isPlatform(subject)) read = (host) => HOSTS[host].platform === literal.text;
      else if (squash(subject) === "process.arch") read = (host) => HOSTS[host].arch === literal.text;
      else if (/(^|[^\w])(clientSandbox|detectClientSandbox|detectKnipSandbox)\(\)\.kind$/.test(squash(subject)) && literal.text === "seatbelt") read = (host) => HOSTS[host].sandbox;
      else if (squash(subject) === "sep" && literal.text === "/") read = () => true;
      if (read) return { mac: negated(node) ? !read("mac") : read("mac"), linux: negated(node) ? !read("linux") : read("linux") };
    }
  }
  if (ts.isCallExpression(node) && squash(node) === 'existsSync("/usr/bin/sandbox-exec")') return { mac: true, linux: false };
  return undefined;
}

/** {mac, linux, names, unknown}: each host's truth (undefined: either), the registry names met, the leaves not recognised. */
function evaluate(node, gates, depth = 0) {
  const both = (value, extra = {}) => ({ mac: value, linux: value, names: [], unknown: [], ...extra });
  const merge = (op, a, b) => ({ mac: op(a.mac, b.mac), linux: op(a.linux, b.linux), names: [...a.names, ...b.names], unknown: [...a.unknown, ...b.unknown] });
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node)) return evaluate(node.expression, gates, depth);
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = evaluate(node.operand, gates, depth);
    return { ...inner, mac: not(inner.mac), linux: not(inner.linux) };
  }
  const named = gates[squash(node)];
  if (named) return { mac: named.mac, linux: named.linux, names: [squash(node)], unknown: [] };
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) return merge(and, evaluate(node.left, gates, depth), evaluate(node.right, gates, depth));
  if (ts.isBinaryExpression(node) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(node.operatorToken.kind)) return merge(or, evaluate(node.left, gates, depth), evaluate(node.right, gates, depth));
  const atom = builtinAtom(node);
  if (atom) return { ...atom, names: [], unknown: [] };
  if (node.kind === ts.SyntaxKind.TrueKeyword) return both(true);
  if (node.kind === ts.SyntaxKind.FalseKeyword) return both(false);
  // The environment and the account are the same question on both hosts.
  if (/process\.env\b|process\.getuid/.test(squash(node)) && !/platform/.test(squash(node))) return both(undefined);
  if (equality(node)) {
    // `x === "1"`, `x !== undefined`: a comparison with a literal is as known as what it compares.
    const literal = (side) => ts.isStringLiteralLike(side) || ts.isNumericLiteral(side) || squash(side) === "undefined" || side.kind === ts.SyntaxKind.TrueKeyword;
    const other = literal(node.right) ? node.left : literal(node.left) ? node.right : undefined;
    if (other) {
      const inner = evaluate(other, gates, depth);
      return { ...inner, mac: undefined, linux: undefined };
    }
  }
  // Which tools are installed is the host's own business: the same question on both, and the job judges it by name.
  if (ts.isCallExpression(node) && /^(hasBinary|findOnPath|spawnSync)\(/.test(squash(node)) && !/platform|darwin/.test(squash(node))) return both(undefined);
  if (ts.isIdentifier(node) && depth < 8) {
    const initializer = lexicalDeclaration(node)?.initializer;
    if (initializer) {
      const inner = evaluate(initializer, gates, depth + 1);
      // Name the const, not the body of the probe behind it.
      return inner.unknown.length > 0 ? { ...inner, unknown: [node.text] } : inner;
    }
  }
  return both(undefined, { unknown: [squash(node)] });
}

const REGISTRARS = /^(it|test|describe)\b/;
// A branch of a ternary that picks how rows register: `it`, `describe.skip`, `test.sequential`.
const REGISTRAR_VALUE = /^(it|test|describe)(\.\w+)*$/;

/** The call that registers the rows a gate applies to: `it.skipIf(c).each(t)("name", fn)` from its `it.skipIf(c)`. */
function registeringCall(gateCall) {
  let node = gateCall;
  while (node.parent && ((ts.isPropertyAccessExpression(node.parent) && node.parent.expression === node) || (ts.isCallExpression(node.parent) && node.parent.expression === node))) node = node.parent;
  return node;
}

const enclosingCall = (node) => {
  for (let at = node.parent; at; at = at.parent) {
    if (ts.isCallExpression(at) && REGISTRARS.test(squash(at.expression))) return at;
  }
  return node;
};

export function analyzeFile(path, text, gates) {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const line = (position) => source.getLineAndCharacterOfPosition(position).line + 1;
  const spans = [];
  const problems = [];
  const span = (node, kind, names) => spans.push({ start: line(node.getStart()), end: line(node.getEnd()), kind, names });
  const macOnly = (runs) => runs.linux === false && runs.mac !== false;
  const flip = (reading) => ({ ...reading, mac: not(reading.mac), linux: not(reading.linux) });
  const followed = (node) => {
    for (let at = node; at.parent; at = at.parent) {
      const parent = at.parent;
      if (ts.isIfStatement(parent) && parent.expression === at) return true;
      if (ts.isConditionalExpression(parent) && parent.condition === at) return true;
      if (ts.isVariableDeclaration(parent)) return true;
      if (ts.isPropertyAssignment(parent) && parent.name.getText() === "skip") return true;
      if (ts.isCallExpression(parent) && ts.isPropertyAccessExpression(parent.expression) && ["runIf", "skipIf", "skip"].includes(parent.expression.name.text)) return true;
      const passesThrough = ts.isParenthesizedExpression(parent) || ts.isPrefixUnaryExpression(parent) || (ts.isBinaryExpression(parent) && [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.EqualsEqualsEqualsToken].includes(parent.operatorToken.kind));
      if (!passesThrough) return false;
    }
    return false;
  };
  // A gate that decides whether rows register or run: every leaf must be recognised.
  const gate = (condition, runsWhenTrue, place) => {
    const reading = evaluate(condition, gates);
    for (const leaf of reading.unknown) problems.push(`${path}:${line(condition.getStart())}: unrecognised skip condition \`${leaf}\`: name it in ${REGISTRY} with the host it is true on`);
    const runs = runsWhenTrue ? reading : flip(reading);
    if (macOnly(runs)) place(reading.names);
  };
  const visit = (node) => {
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const method = node.expression.name.text;
      if ((method === "runIf" || method === "skipIf") && node.arguments.length > 0) {
        gate(node.arguments[0], method === "runIf", (names) => {
          const whole = registeringCall(node);
          const declaration = ts.isVariableDeclaration(whole.parent) ? whole.parent : undefined;
          if (!declaration) return span(whole, "row", names);
          // `const onMac = it.runIf(c)`: the rows are where the alias is called.
          let calls = 0;
          const find = (at) => {
            if (ts.isIdentifier(at) && at !== declaration.name && at.text === declaration.name.getText() && lexicalDeclaration(at) === declaration) {
              calls += 1;
              span(registeringCall(at), "row", names);
            }
            ts.forEachChild(at, find);
          };
          find(source);
          if (calls === 0) problems.push(`${path}:${line(node.getStart())}: a Mac-only gate is kept in \`${declaration.name.getText()}\` and no call of it was found in the file`);
        });
      }
      if (method === "skip" && /^(context|ctx)$/.test(squash(node.expression.expression)) && node.arguments.length > 0 && !ts.isStringLiteralLike(node.arguments[0])) gate(node.arguments[0], false, (names) => span(enclosingCall(node), "row", names));
    }
    if (ts.isPropertyAssignment(node) && node.name.getText() === "skip") {
      const reading = evaluate(node.initializer, gates);
      // A data row's `skip:` reaches its gate as `c.skip`, where this reader cannot tell which rows it covers.
      if (reading.mac !== reading.linux) problems.push(`${path}:${line(node.getStart())}: a host-dependent \`skip:\` value is a shape this reader does not follow: gate the row with runIf or skipIf`);
    }
    if (ts.isConditionalExpression(node) && [node.whenTrue, node.whenFalse].every((branch) => REGISTRAR_VALUE.test(squash(branch)))) {
      const skipped = (branch) => /\.(skip|todo)\b/.test(squash(branch));
      gate(node.condition, skipped(node.whenFalse), (names) => {
        const declaration = ts.isVariableDeclaration(node.parent) ? node.parent : undefined;
        if (!declaration) return span(registeringCall(node.parent), "row", names);
        const find = (at) => {
          if (ts.isIdentifier(at) && at !== declaration.name && at.text === declaration.name.getText() && lexicalDeclaration(at) === declaration) span(registeringCall(at), "row", names);
          ts.forEachChild(at, find);
        };
        find(source);
      });
    }
    if (ts.isIfStatement(node)) {
      const reading = evaluate(node.expression, gates);
      const leaves = /\breturn;|\bskip\(/.test(node.thenStatement.getText());
      if (/\bskip\(/.test(node.thenStatement.getText())) gate(node.expression, false, (names) => span(enclosingCall(node), "row", names));
      // The rest of a test after `if (c) return;` runs when c is false; a block runs when c is true.
      else if (leaves ? macOnly(flip(reading)) : macOnly(reading) || (node.elseStatement && macOnly(flip(reading)))) {
        // The row that holds the `if` is what runs. An `if` in a helper has no row this reader can name.
        const row = enclosingCall(node);
        if (row === node) problems.push(`${path}:${line(node.getStart())}: a Mac-only \`if\` outside every it/test/describe: gate the row that calls it`);
        else span(row, "block", reading.names);
      }
    }
    const atom = builtinAtom(node);
    if (atom && atom.mac !== atom.linux && /darwin|seatbelt|sandbox-exec/.test(squash(node)) && !followed(node)) problems.push(`${path}:${line(node.getStart())}: \`${squash(node)}\` is used where this reader does not follow it: gate the row on it, or keep it in a const`);
    ts.forEachChild(node, visit);
  };
  visit(source);
  return { spans, problems };
}

export const readGates = (root = ".") => JSON.parse(readFileSync(join(root, REGISTRY), "utf8")).gates;

export function macOnlyFiles(paths, gates, read = (path) => readFileSync(path, "utf8")) {
  const files = new Map();
  const problems = [];
  for (const path of paths) {
    const result = analyzeFile(path, read(path), gates);
    problems.push(...result.problems);
    if (result.spans.length > 0) files.set(path, result.spans);
  }
  return { files, problems };
}

const onPath = (tool, path) => path.split(delimiter).some((dir) => {
  try {
    accessSync(join(dir, tool), constants.X_OK);
    return true;
  } catch {
    return false;
  }
});

/** Why this host may not run a row behind `name`, or undefined when it has everything the entry lists. */
function absence(entry, env) {
  const need = entry?.mayBeAbsent;
  if (!need) return undefined;
  const missing = [...(need.tools ?? []).filter((tool) => !onPath(tool, env.PATH ?? "")), ...(need.env ?? []).filter((name) => !env[name])];
  return missing.length > 0 ? `${need.reason} (missing here: ${missing.join(", ")})` : undefined;
}

const literal = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").split(" > ").join("(?: > | )");

/**
 * The `-t` pattern that runs the Mac-only rows and no other, from `vitest list --includeTaskLocation --json`. A file's
 * other rows run on hosted Linux already, and several need tools the runner account does not have, or signal processes
 * on the strength of a refusal in production code. `vitest list` leaves out a row skipped where it is collected; that
 * row is still in the report of its file, where `judge` reads it. The pattern matches nothing when no row is listed.
 */
export function rowPattern(listed, files) {
  const names = [...files].flatMap(([file, spans]) => listed
    .filter((row) => row.file.endsWith(`/${file}`) && spans.some((s) => row.location?.line >= s.start && row.location?.line <= s.end))
    .map((row) => literal(row.name)));
  return names.length > 0 ? `^(?:${[...new Set(names)].join("|")})$` : "(?!)";
}

/**
 * The judgement of one vitest JSON report (written with --includeTaskLocation). `failures` end the job; `notRun` are
 * Mac-only rows this host lacks something for, each with its reason; `other` are skipped rows another host runs.
 */
export function judge(report, files, gates, env = process.env) {
  const failures = [];
  const notRun = [];
  const other = [];
  for (const [file, spans] of files) {
    const entries = report.testResults.filter((result) => result.name.endsWith(`/${file}`));
    if (entries.length !== 1) {
      failures.push(`${file}: ${entries.length} report entries, not 1: the run dropped it`);
      continue;
    }
    const [entry] = entries;
    const rows = entry.assertionResults;
    if (entry.message) failures.push(`${file}: the file failed: ${entry.message.split("\n")[0]}`);
    const before = notRun.length;
    for (const row of rows) {
      if (row.status === "failed") failures.push(`${file}: failed: ${row.fullName}`);
      if (row.status === "passed" || row.status === "failed") continue;
      const at = row.location?.line;
      const inside = spans.filter((s) => at >= s.start && at <= s.end);
      if (at === undefined) failures.push(`${file}: a skipped row carries no location, so it cannot be judged: ${row.fullName}`);
      else if (inside.length === 0) other.push(`${file}: ${row.fullName}`);
      else {
        const why = inside.flatMap((s) => s.names).map((name) => absence(gates[name], env)).find(Boolean);
        if (why) notRun.push(`${file}: ${row.fullName}\n  reason: ${why}`);
        else failures.push(`${file}: a Mac-only row did not run: ${row.fullName}`);
      }
    }
    if (!rows.some((row) => row.status === "passed") && notRun.length === before) failures.push(`${file}: no row passed`);
    for (const s of spans) {
      if (!rows.some((row) => row.location?.line >= s.start && row.location?.line <= s.end)) failures.push(`${file}: the Mac-only gate at lines ${s.start}-${s.end} has no row in the report`);
    }
  }
  return { failures, notRun, other };
}

function main([command, ...args]) {
  const gates = readGates();
  const input = command === "pattern" || command === "check" ? JSON.parse(readFileSync(args.shift(), "utf8")) : undefined;
  const { files, problems } = macOnlyFiles(args, gates);
  if (!["list", "pattern", "check"].includes(command)) problems.push("usage: list <test files> | pattern <list.json> <test files> | check <report.json> <test files>");
  if (files.size === 0) problems.push(`no file with a Mac-only row among ${args.length}: the reader or the tree changed`);
  // A file handed to `pattern` or `check` that the reader no longer sees is a failure, not a file to pass over.
  if (command !== "list") for (const path of args) if (!files.has(path)) problems.push(`${path}: no Mac-only row found in a file that was run for one`);
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    return 1;
  }
  if (command === "list") {
    console.log([...files.keys()].join("\n"));
    return 0;
  }
  if (command === "pattern") {
    console.log(rowPattern(input, files));
    return 0;
  }
  const { failures, notRun, other } = judge(input, files, gates);
  for (const row of notRun) console.log(`NOT RUN: ${row}`);
  for (const failure of failures) console.error(failure);
  console.log(`macOS-gated files: ${files.size} judged, ${notRun.length} Mac-only row(s) NOT RUN, ${other.length} other row(s) left to hosted Linux, ${failures.length} failure(s)`);
  return failures.length > 0 ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = main(process.argv.slice(2));

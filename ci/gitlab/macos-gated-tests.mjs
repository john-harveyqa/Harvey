// GitLab #4252: which test files hold a row that only a Mac runs, and what a macOS run of them is held to.
// ci/gitlab/run-macos-sandbox-tests.sh calls both halves; src/macos-ci-selection.test.ts calls them on hosted Linux.
//
// A row is Mac-only when its gate is definitely false on hosted Linux and not definitely false on a Mac. The gates read:
// runIf/skipIf, context.skip(condition), `{ skip: condition }`, a ternary choosing between it/test/describe, and an `if`.
// A leaf of a condition that depends on the host is either read here (process.platform, os.platform(), the Seatbelt
// probes) or named in src/macos-test-gates.json. A problem fails the job and the guard, so a new shape is not read as
// "nothing": an unrecognised leaf of a registering gate, of a skip, or of an `if` that returns from a test body (unless
// the line before asserts it, or it reads only the row's parameters), and a platform or sandbox read that no gate took
// in and the registry does not record as gating nothing.
// What it does not see: an `if` that neither skips nor returns, on an unnamed probe of its own; a host check a test
// makes inside a helper imported from another file; a probe whose body reads no platform, used outside a gate; a probe
// computed in an `it.each` table and read back through a row parameter; and a platform read through an `os` or `process`
// object kept under another name by assignment, or under a property name built at run time.
import { accessSync, constants, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { delimiter, join } from "node:path";
import { pathToFileURL } from "node:url";

// Required, not imported: vitest rewrites each use of an import into a getter, which made reading the tree about three
// times as slow in the guard test and held its worker past vitest's 60 s reply window on the shared Mac.
const ts = createRequire(import.meta.url)("typescript");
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

const directPlatform = (node) => (ts.isPropertyAccessExpression(node) && squash(node) === "process.platform") || (ts.isCallExpression(node) && /^(os\.)?platform\(\)$/.test(squash(node)));
/** Whether a function around the identifier takes it as a parameter, which is the binding it reads. */
function isParameter(identifier) {
  const binds = (name) => (ts.isIdentifier(name) ? name.text === identifier.text : name.elements.some((element) => element.name !== undefined && binds(element.name)));
  for (let at = identifier.parent; at; at = at.parent) {
    if (ts.isFunctionLike(at) && at.parameters.some((parameter) => binds(parameter.name))) return true;
  }
  return false;
}

const isPlatform = (node) => {
  if (directPlatform(node)) return true;
  if (!ts.isIdentifier(node)) return false;
  const initializer = lexicalDeclaration(node)?.initializer;
  return initializer !== undefined && directPlatform(initializer);
};
const sandboxProbe = (node) => ts.isCallExpression(node) && (squash(node) === 'existsSync("/usr/bin/sandbox-exec")' || /^(hasBinary|findOnPath)\("(\/usr\/bin\/)?sandbox-exec"\)$/.test(squash(node)));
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
  if (sandboxProbe(node)) return { mac: true, linux: false };
  return undefined;
}

const moduleOf = (node) => (node && ts.isStringLiteralLike(node) ? /^(?:node:)?(os|process)$/.exec(node.text)?.[1] : undefined);

/** `require("os")`, `await import("node:process")`: the module the expression loads, if it is one of the two. */
function loadedModule(node) {
  const call = ts.isAwaitExpression(node) ? node.expression : node;
  return ts.isCallExpression(call) && /^(import|require)$/.test(squash(call.expression)) ? moduleOf(call.arguments[0]) : undefined;
}

/** The names this file holds the `os` and `process` objects under: their own, and any import or require of the module. */
function hostObjects(source) {
  const held = { os: new Set(["os"]), process: new Set(["process", "globalThis.process"]) };
  const find = (node) => {
    if (ts.isImportDeclaration(node) && moduleOf(node.moduleSpecifier)) {
      const clause = node.importClause;
      const object = clause?.namedBindings && ts.isNamespaceImport(clause.namedBindings) ? clause.namedBindings.name : clause?.name;
      if (object) held[moduleOf(node.moduleSpecifier)].add(object.text);
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const loads = loadedModule(node.initializer);
      if (loads) held[loads].add(node.name.text);
    }
    ts.forEachChild(node, find);
  };
  find(source);
  return held;
}

/**
 * A platform read spelled so that no gate reading takes it in: destructured, a renamed or `process` import, `os` or
 * `process` under another name, the bracket form, or `os.type()`. Each is a host read for the closing sweep.
 */
function aliasedRead(node, held) {
  const is = (kind, object) => held[kind].has(squash(object)) || loadedModule(object) === kind;
  const read = (object, name) => (is("process", object) && name === "platform") || (is("os", object) && (name === "platform" || name === "type"));
  if (ts.isPropertyAccessExpression(node)) return read(node.expression, node.name.text) && !["process.platform", "os.platform"].includes(squash(node));
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) return read(node.expression, node.argumentExpression.text);
  if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent) && ts.isVariableDeclaration(node.parent.parent) && node.parent.parent.initializer) {
    const name = node.propertyName ?? node.name;
    return ts.isIdentifier(name) && read(node.parent.parent.initializer, name.text);
  }
  if (ts.isImportSpecifier(node)) {
    const from = moduleOf(node.parent.parent.parent.moduleSpecifier);
    const imported = (node.propertyName ?? node.name).text;
    // `platform` from `os` under its own name is read where it is called.
    return (from === "process" && imported === "platform") || (from === "os" && (imported === "type" || (imported === "platform" && node.name.text !== "platform")));
  }
  return false;
}

/**
 * {mac, linux, names, unknown, reads}: each host's truth (undefined: either), the registry names met, the leaves not
 * recognised, and the host reads that went into the answer. A read no gate's answer holds is reported by analyzeFile.
 * A registry key `<path>#<condition>` speaks for one file; a local const is read before a key that names it everywhere.
 */
function evaluate(node, gates, path, depth = 0) {
  const both = (value, extra = {}) => ({ mac: value, linux: value, names: [], unknown: [], reads: [], ...extra });
  const merge = (op, a, b) => ({ mac: op(a.mac, b.mac), linux: op(a.linux, b.linux), names: [...a.names, ...b.names], unknown: [...a.unknown, ...b.unknown], reads: [...a.reads, ...b.reads] });
  const into = (child) => evaluate(child, gates, path, depth);
  const entry = (name) => ({ mac: gates[name].mac, linux: gates[name].linux, names: [name], unknown: [], reads: [node] });
  const text = squash(node);
  // A `value` entry records a read that gates nothing: only the closing sweep reads it, never a gate.
  const ownEntry = gates[`${path}#${text}`];
  if (ownEntry && !ownEntry.value) return entry(`${path}#${text}`);
  if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node)) return into(node.expression);
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = into(node.operand);
    return { ...inner, mac: not(inner.mac), linux: not(inner.linux) };
  }
  let local;
  if (ts.isIdentifier(node) && depth < 8) {
    const initializer = lexicalDeclaration(node)?.initializer;
    if (initializer) {
      local = evaluate(initializer, gates, path, depth + 1);
      if (local.unknown.length === 0) return { ...local, reads: [...local.reads, node] };
    }
  }
  // `Boolean(x)` is what `x` is, and a const in this file says more than a name shared by every file.
  if (ts.isCallExpression(node) && squash(node.expression) === "Boolean" && node.arguments.length === 1) {
    const inner = into(node.arguments[0]);
    if (inner.unknown.length === 0 && inner.reads.length > 0) return inner;
  }
  if (gates[text]) return entry(text);
  // Name the const, not the body of the probe behind it.
  if (local) return { ...local, unknown: [text], reads: [] };
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) return merge(and, into(node.left), into(node.right));
  if (ts.isBinaryExpression(node) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(node.operatorToken.kind)) return merge(or, into(node.left), into(node.right));
  const atom = builtinAtom(node);
  if (atom) return { ...atom, names: [], unknown: [], reads: [node] };
  if (node.kind === ts.SyntaxKind.TrueKeyword) return both(true);
  if (node.kind === ts.SyntaxKind.FalseKeyword) return both(false);
  if (ts.isStringLiteralLike(node)) return both(node.text !== "");
  // The environment and the account are the same question on both hosts; RUNNER_OS names the host.
  // Only a read of one of them: a call or a probe body that merely mentions it is judged on what it does.
  if (/^process\.(env\b(?!\.RUNNER_OS)|getuid\b)/.test(text)) return both(undefined);
  if (equality(node)) {
    // `x === "1"`, `x !== undefined`: a comparison with a literal is as known as what it compares.
    const literal = (side) => ts.isStringLiteralLike(side) || ts.isNumericLiteral(side) || squash(side) === "undefined" || side.kind === ts.SyntaxKind.TrueKeyword;
    const other = literal(node.right) ? node.left : literal(node.left) ? node.right : undefined;
    if (other) {
      const inner = into(other);
      return { ...inner, mac: undefined, linux: undefined };
    }
  }
  // Which tools are installed is the host's own business: the same question on both, and the job judges it by name.
  if (ts.isCallExpression(node) && /^(hasBinary|findOnPath|spawnSync)\(/.test(text) && !/platform|darwin|sandbox-exec/.test(text)) return both(undefined);
  return both(undefined, { unknown: [text] });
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

const within = (node, found) => {
  if (found(node)) return true;
  return ts.forEachChild(node, (child) => (ts.isFunctionLike(child) ? undefined : within(child, found) || undefined)) === true;
};

/** Whether the nearest function around `node` is the body handed to it/test. */
function inTestBody(node) {
  for (let at = node.parent; at; at = at.parent) {
    if (ts.isFunctionLike(at)) return ts.isCallExpression(at.parent) && REGISTRARS.test(squash(at.parent.expression));
  }
  return false;
}

/** `expect(x).toBe(true); if (!x) return;`: the assertion on the line before already fails where the `if` would leave. */
function pinnedByAssertion(statement) {
  const siblings = statement.parent.statements;
  const before = siblings?.[siblings.indexOf(statement) - 1];
  const call = before && ts.isExpressionStatement(before) ? before.expression : undefined;
  if (!call || !ts.isCallExpression(call) || !ts.isPropertyAccessExpression(call.expression)) return false;
  const asserted = call.expression.expression;
  if (!["toBe", "toEqual"].includes(call.expression.name.text) || !ts.isCallExpression(asserted) || squash(asserted.expression) !== "expect" || call.arguments.length !== 1) return false;
  const [subject, value] = [squash(asserted.arguments[0]), squash(call.arguments[0])];
  const condition = squash(statement.expression);
  return condition === `${subject} !== ${value}` || (value === "true" && condition === `!${subject}`) || (value === "false" && condition === subject);
}

/** The row of an `it.each` table, not the host: the condition reads only parameters and literals. */
function readsOnlyParameters(condition) {
  const only = (node) => {
    if (ts.isIdentifier(node)) return !reference(node) || node.text === "undefined" || isParameter(node);
    if (ts.isCallExpression(node) && !ts.isPropertyAccessExpression(node.expression)) return false;
    return ts.forEachChild(node, (child) => (only(child) ? undefined : true)) !== true;
  };
  return only(condition);
}

/** A reference to a value, not the name in a declaration, a property or an import. */
const reference = (node) => {
  const parent = node.parent;
  return !((ts.isPropertyAccessExpression(parent) && parent.name === node) || (ts.isPropertyAssignment(parent) && parent.name === node) || (parent.name === node && !ts.isShorthandPropertyAssignment(parent)) || ts.isImportSpecifier(parent) || ts.isPropertySignature(parent));
};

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
  const consumed = new Set();
  const used = new Set();
  const read = (condition) => {
    const reading = evaluate(condition, gates, path);
    for (const name of reading.names) used.add(name);
    for (const node of reading.reads) consumed.add(node);
    return reading;
  };
  const unrecognised = (condition, reading) => {
    for (const leaf of reading.unknown) problems.push(`${path}:${line(condition.getStart())}: unrecognised skip condition \`${leaf}\`: name it in ${REGISTRY} with the host it is true on`);
  };
  // A gate that decides whether rows register or run: every leaf must be recognised.
  const gate = (condition, runsWhenTrue, place) => {
    const reading = read(condition);
    unrecognised(condition, reading);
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
    }
    // `context.skip(condition)` under any name the test gives its context, and a destructured `skip(condition)`.
    if (ts.isCallExpression(node) && node.arguments.length > 0) {
      const callee = node.expression;
      const skipCall = ts.isPropertyAccessExpression(callee) ? callee.name.text === "skip" && !REGISTRAR_VALUE.test(squash(callee.expression)) : ts.isIdentifier(callee) && callee.text === "skip";
      const first = node.arguments[0];
      if (skipCall && !ts.isStringLiteralLike(first) && !ts.isTemplateExpression(first) && inTestBody(node)) {
        gate(first, false, (names) => span(enclosingCall(node), "row", names));
        // The second argument is the note the skip prints, which gates nothing.
        for (const note of node.arguments.slice(1)) consumed.add(note);
      }
    }
    if ((ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) && node.name.getText() === "skip") {
      const reading = read(ts.isPropertyAssignment(node) ? node.initializer : node.name);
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
      const reading = read(node.expression);
      const skips = within(node.thenStatement, (at) => ts.isCallExpression(at) && /(^|\.)skip$/.test(squash(at.expression)));
      const returns = within(node.thenStatement, ts.isReturnStatement);
      // A test body that leaves early, or skips, on a condition not read here may have lost its rows on one host.
      if (skips || (returns && inTestBody(node) && !pinnedByAssertion(node) && !readsOnlyParameters(node.expression))) unrecognised(node.expression, reading);
      // The rest of a test after `if (c) return;` runs when c is false; a block runs when c is true.
      if (returns || skips ? macOnly(flip(reading)) : macOnly(reading) || (node.elseStatement && macOnly(flip(reading)))) {
        // The row that holds the `if` is what runs. An `if` in a helper has no row this reader can name.
        const row = enclosingCall(node);
        if (row === node) problems.push(`${path}:${line(node.getStart())}: a Mac-only \`if\` outside every it/test/describe: gate the row that calls it`);
        else span(row, "block", reading.names);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);

  // Fail closed: every host read in the file went into a gate's answer, or is a value recorded as gating no row.
  const held = (node) => {
    for (let at = node; at && !ts.isStatement(at); at = at.parent) if (consumed.has(at)) return true;
    return false;
  };
  // A const whose whole value is recognised: its uses are the reads, each checked where it stands.
  const keptInConst = (node) => {
    for (let at = node; at.parent; at = at.parent) {
      if (ts.isVariableDeclaration(at.parent) && at.parent.initializer === at) return ts.isIdentifier(at.parent.name) && (directPlatform(at) || evaluate(at, gates, path).unknown.length === 0);
    }
    return false;
  };
  const sameOnBoth = (node) => {
    const parent = node.parent;
    if (!equality(parent)) return false;
    const atom = builtinAtom(parent);
    return atom !== undefined && atom.mac === atom.linux;
  };
  const hostRead = (node) => {
    if (directPlatform(node) || sandboxProbe(node) || squash(node) === "process.env.RUNNER_OS") return true;
    const atom = builtinAtom(node);
    if (atom && atom.mac !== atom.linux && /seatbelt/.test(squash(node))) return true;
    if (!ts.isIdentifier(node) || !reference(node)) return false;
    if (isPlatform(node)) return true;
    const named = gates[node.text];
    if (named && named.mac !== named.linux && !isParameter(node) && !ts.isVariableDeclaration(node.parent)) return true;
    if (!lexicalDeclaration(node)?.initializer) return false;
    const reading = evaluate(node, gates, path);
    return reading.unknown.length === 0 && reading.mac !== reading.linux && reading.reads.length > 1;
  };
  const objects = hostObjects(source);
  const sweep = (node) => {
    if (hostRead(node) || aliasedRead(node, objects)) {
      if (!held(node) && !sameOnBoth(node) && !keptInConst(node)) {
        let around = node;
        while (around.parent && (equality(around.parent) || ts.isPrefixUnaryExpression(around.parent) || ts.isParenthesizedExpression(around.parent))) around = around.parent;
        const key = `${path}#${squash(around)}`;
        if (gates[key]?.value) used.add(key);
        else problems.push(`${path}:${line(node.getStart())}: the host read \`${squash(around)}\` is used where this reader does not follow it: gate the row on it, or record in ${REGISTRY} that it gates none`);
      }
      return;
    }
    ts.forEachChild(node, sweep);
  };
  sweep(source);
  return { spans, problems, used: [...used] };
}

export const readGates = (root = ".") => JSON.parse(readFileSync(join(root, REGISTRY), "utf8")).gates;

export function macOnlyFiles(paths, gates, read = (path) => readFileSync(path, "utf8")) {
  const files = new Map();
  const problems = [];
  const used = new Set();
  for (const path of paths) {
    const result = analyzeFile(path, read(path), gates);
    problems.push(...result.problems);
    for (const key of result.used) used.add(key);
    if (result.spans.length > 0) files.set(path, result.spans);
  }
  return { files, problems, used };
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

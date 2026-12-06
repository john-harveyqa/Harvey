// GitLab #2423: a write to a child's piped stdin with no `error` listener on that stream kills Harvey with an unhandled
// EPIPE whenever the child exits before reading. This discovery check keeps every such write behind a listener.
//
// The check is structural: each file is parsed, and every `.end()`/`.write()` on a stdin stream, every `.pipe(<stdin>)` and
// every `pipeline(..., <stdin>)` is paired with an `error` listener on the same stream. A stream is `X.stdin` or
// `X.stdio[0]` seen through `!`, `?.`, parentheses and `as` casts, or a local bound to one (`const s = X.stdin`,
// `const { stdin } = X`). The listener must resolve to the same declaration of `X`, so a listener in another function that
// reuses the name `child` or `stdin` does not count.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const PROJECT_ROOT = fileURLToPath(new URL("..", import.meta.url));

type Stream = { text: string; scope: ts.Node };

function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (ts.isParenthesizedExpression(current) || ts.isNonNullExpression(current) || ts.isAsExpression(current) || ts.isTypeAssertionExpression(current) || ts.isSatisfiesExpression(current)) current = current.expression;
  return current;
}

const isScope = (node: ts.Node): boolean => ts.isFunctionLike(node) || ts.isBlock(node) || ts.isSourceFile(node) || ts.isModuleBlock(node) || ts.isCaseClause(node) || ts.isDefaultClause(node);

function bindsName(name: ts.BindingName, wanted: string): ts.Node | undefined {
  if (ts.isIdentifier(name)) return name.text === wanted ? name : undefined;
  for (const element of name.elements) {
    if (ts.isOmittedExpression(element)) continue;
    const found = bindsName(element.name, wanted);
    if (found) return found;
  }
  return undefined;
}

/** The declaration of `name` visible from `from`: its binding node and the scope that holds it. */
function declaration(from: ts.Node, name: string): { binding: ts.Node; scope: ts.Node } | undefined {
  for (let node: ts.Node | undefined = from; node; node = node.parent) {
    if (ts.isFunctionLike(node)) {
      for (const parameter of node.parameters) {
        const binding = bindsName(parameter.name, name);
        if (binding) return { binding, scope: node };
      }
    }
    const statements = ts.isBlock(node) || ts.isSourceFile(node) || ts.isModuleBlock(node) ? node.statements : ts.isCaseClause(node) || ts.isDefaultClause(node) ? node.statements : undefined;
    for (const statement of statements ?? []) {
      if (!ts.isVariableStatement(statement)) continue;
      for (const declared of statement.declarationList.declarations) {
        const binding = bindsName(declared.name, name);
        if (binding) return { binding, scope: node };
      }
    }
  }
  return undefined;
}

/** The stream an expression names, when it is a child's stdin or a local bound to one. */
function streamOf(expression: ts.Expression, source: ts.SourceFile): Stream | undefined {
  const node = unwrap(expression);
  if (ts.isIdentifier(node)) {
    const found = declaration(node, node.text);
    // A parameter inside `const f = (c) => ...` must not be read as that outer declaration.
    const declared = found && ts.findAncestor(found.binding, (up): boolean | "quit" => ts.isVariableDeclaration(up) ? true : ts.isFunctionLike(up) ? "quit" : false) as ts.VariableDeclaration | undefined;
    if (found && declared && declared.initializer) {
      if (ts.isIdentifier(declared.name)) {
        const aliased = streamOf(declared.initializer, source);
        if (aliased) return aliased;
      } else if (node.text === "stdin" && ts.isObjectBindingPattern(declared.name)) {
        const owner = declared.initializer;
        return { text: `${nameOf(owner, source).text}.stdin`, scope: nameOf(owner, source).scope };
      }
    }
    return node.text === "stdin" ? { text: "stdin", scope: found?.scope ?? source } : undefined;
  }
  if (ts.isPropertyAccessExpression(node) && node.name.text === "stdin") {
    const owner = nameOf(node.expression, source);
    return owner.text === "process" ? undefined : { text: `${owner.text}.stdin`, scope: owner.scope };
  }
  if (ts.isElementAccessExpression(node) && ts.isNumericLiteral(node.argumentExpression) && node.argumentExpression.text === "0") {
    const inner = unwrap(node.expression);
    if (ts.isPropertyAccessExpression(inner) && inner.name.text === "stdio") {
      const owner = nameOf(inner.expression, source);
      return { text: `${owner.text}.stdio[0]`, scope: owner.scope };
    }
  }
  return undefined;
}

/** A canonical name for the expression a stream hangs off, with the scope that declares its root identifier. */
function nameOf(expression: ts.Expression, source: ts.SourceFile): Stream {
  const node = unwrap(expression);
  if (ts.isIdentifier(node)) return { text: node.text, scope: declaration(node, node.text)?.scope ?? source };
  if (node.kind === ts.SyntaxKind.ThisKeyword) return { text: "this", scope: ts.findAncestor(node, ts.isClassLike) ?? source };
  if (ts.isPropertyAccessExpression(node)) {
    const owner = nameOf(node.expression, source);
    return { text: `${owner.text}.${node.name.text}`, scope: owner.scope };
  }
  return { text: node.getText(source).replace(/\s+/g, ""), scope: ts.findAncestor(node, isScope) ?? source };
}

const sameStream = (a: Stream, b: Stream): boolean => a.text === b.text && a.scope === b.scope;
const isErrorEvent = (node: ts.Expression | undefined): boolean => node !== undefined && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && node.text === "error";

/** Stream writes with no `error` listener on the same stream, as `line: stream`. */
function stdinWrites(path: string, text: string): { all: string[]; unguarded: string[] } {
  const kind = /\.[mc]?js$/.test(path) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, kind);
  const writes: { stream: Stream; line: number }[] = [];
  const listeners: Stream[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = unwrap(node.expression);
      const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
      if (ts.isPropertyAccessExpression(callee)) {
        const stream = streamOf(callee.expression, source);
        if (stream && (callee.name.text === "end" || callee.name.text === "write")) writes.push({ stream, line });
        if (stream && ["on", "once", "addListener", "prependListener"].includes(callee.name.text) && isErrorEvent(node.arguments[0])) listeners.push(stream);
        if (callee.name.text === "pipe" && node.arguments[0]) {
          const target = streamOf(node.arguments[0], source);
          if (target) writes.push({ stream: target, line });
        }
      }
      if (ts.isIdentifier(callee) && callee.text === "pipeline" || ts.isPropertyAccessExpression(callee) && callee.name.text === "pipeline") {
        for (const argument of node.arguments) {
          const target = streamOf(argument, source);
          if (target) writes.push({ stream: target, line });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  const label = (write: { stream: Stream; line: number }): string => `${write.line}: ${write.stream.text}`;
  return { all: writes.map(label), unguarded: writes.filter((write) => !listeners.some((listener) => sameStream(listener, write.stream))).map(label) };
}

function productionSources(): string[] {
  const listed = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "src", "tools"], { cwd: PROJECT_ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\0").filter(Boolean);
  return listed.filter((path) => /\.(?:ts|mts|mjs|js)$/.test(path) && !/\.test\.[mc]?[jt]s$/.test(path) && !path.includes("__fixtures__") && !path.endsWith(".d.ts"));
}

// Each row is one unguarded shape. `listen` is the listener that must make it pass, written for the same stream.
const SHAPES: { shape: string; body: string; listen: string }[] = [
  { shape: "plain end", body: "c.stdin.end(x);", listen: 'c.stdin.on("error", f);' },
  { shape: "write", body: "c.stdin.write(x);", listen: 'c.stdin.once("error", f);' },
  { shape: "optional chain", body: "c.stdin?.end(x);", listen: 'c.stdin?.on("error", f);' },
  { shape: "non-null assertion on end", body: "c.stdin!.end(x);", listen: 'c.stdin!.on("error", f);' },
  { shape: "non-null assertion on write", body: "c.stdin!.write(x);", listen: 'c.stdin!.on("error", f);' },
  { shape: "cast", body: "(c.stdin as Writable).write(x);", listen: '(c.stdin as Writable).on("error", f);' },
  { shape: "stdio[0]", body: "c.stdio[0].end(x);", listen: 'c.stdio[0].on("error", f);' },
  { shape: "chain broken across lines", body: "c.stdin\n  .end(x);", listen: 'c.stdin\n  .on("error", f);' },
  { shape: "pipe() into stdin", body: "Readable.from(x).pipe(c.stdin);", listen: 'c.stdin.on("error", f);' },
  { shape: "pipeline() into stdin", body: "pipeline(Readable.from(x), c.stdin, f);", listen: 'c.stdin.on("error", f);' },
  { shape: "local bound to stdin", body: "const s = c.stdin;\n  s.end(x);", listen: 'c.stdin.on("error", f);' },
  { shape: "local cast from stdin", body: "const s = c.stdin as Writable;\n  s.end(x);", listen: "s.on('error', f);" },
  { shape: "destructured stdin", body: "const { stdin } = c;\n  stdin.end(x);", listen: 'c.stdin.on("error", f);' },
  { shape: "write on a nested callback", body: "setImmediate(() => { c.stdin.end(x); });", listen: 'c.stdin.on("error", f);' },
  { shape: "write on a property of this", body: "this.child.stdin.end(x);", listen: 'this.child.stdin.on("error", f);' },
];

const wrap = (body: string, listen = ""): string => `function run(c: any) {\n  ${listen}\n  ${body}\n}\n`;
const count = (text: string): number => stdinWrites("fixture.ts", text).unguarded.length;

describe("every piped child stdin write has an error listener (GitLab #2423)", () => {
  it.each(SHAPES)("fails a $shape with no listener and passes it with one", ({ body, listen }) => {
    expect(count(wrap(body)), "no listener").toBe(1);
    expect(count(wrap(body, listen)), "with a listener").toBe(0);
  });

  it("does not take a listener in another function that reuses the name, in either order", () => {
    const first = 'function a() { const child = spawn("x"); child.stdin.on("error", f); child.stdin.end(x); }\n';
    const second = 'function b() { const child = spawn("y"); child.stdin.end(y); }\n';
    expect(count(first + second)).toBe(1);
    expect(count(second + first)).toBe(1);
    expect(stdinWrites("fixture.ts", first + second).unguarded[0]).toContain("child.stdin");
    expect(count(first.replace("function a", "function b") + first)).toBe(0);
    const local = 'function a(child: any) { const stdin = child.stdin; stdin.on("error", f); stdin.end(x); }\nfunction b(child: any) { const stdin = child.stdin; stdin.end(y); }\n';
    expect(count(local)).toBe(1);
  });

  it("does not take a listener on a different stream, or a longer path that ends the same way", () => {
    expect(count('function r(a: any, b: any) { a.stdin.on("error", f); b.stdin.end(x); }')).toBe(1);
    expect(count('function r(sub: any, child: any) { sub.child.stdin.on("error", f); child.stdin.end(x); }')).toBe(1);
    expect(count('function r(x: any, stdin: any) { x.stdin.on("error", f); stdin.end(y); }')).toBe(1);
    expect(count('function r(c: any) { c.stdin.on("close", f); c.stdin.end(x); }')).toBe(1);
  });

  it("leaves alone the parent's own stdin, a stream that is not a stdin, and comments", () => {
    expect(count("function r() { process.stdin.on('data', f); process.stdin.resume(); }")).toBe(0);
    expect(count("function r(out: any) { out.end(x); out.write(y); }")).toBe(0);
    expect(count("// child.stdin.end(x)\n/* c.stdin.write(y) */\nconst s = 'c.stdin.end(x)';\n")).toBe(0);
  });

  it("finds no first-party source that writes to a child's stdin without one", () => {
    const sources = productionSources();
    expect(sources.length).toBeGreaterThan(100);
    const scanned = sources.map((path) => ({ path, ...stdinWrites(path, readFileSync(resolve(PROJECT_ROOT, path), "utf8")) }));
    expect(scanned.flatMap((file) => file.unguarded.map((write) => `${file.path}:${write}`))).toEqual([]);
    // The scan must see the guarded sites too, or an empty offender list proves nothing.
    const seen = scanned.flatMap((file) => file.all.map((write) => `${file.path}:${write}`));
    expect(seen.length).toBeGreaterThanOrEqual(8);
    expect(seen.join("\n")).toContain("src/trackers/fix-diff.ts");
  });
});

// GitLab #1991: every psql child Harvey starts passes -X (--no-psqlrc). Without it psql runs the
// operator's ~/.psqlrc, the system psqlrc or the file PSQLRC names inside the session Harvey opened,
// so a `\pset` reshapes the output a scan parses and a statement or a `\!` shell escape runs against
// the database. The discovery below reads every production source under src/ and tools/ and finds a
// psql spawn by its program name: a "psql" literal (or a path ending in /psql) that is the program of
// a call, an element of an argv array (`docker exec ... psql ...`), or the head of a shell command
// line. Each must carry -X in the argv it resolves to; any other use of the literal must be classified
// here, so a new spelling is reviewed rather than missed. Test files are outside the scan.
import { readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);
const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$/;
const PSQL_PROGRAM = /^(?:.*\/)?psql$/;
const NO_PSQLRC = new Set(["-X", "--no-psqlrc"]);
// A shell command line that starts psql: the word psql followed by an option, a quoted or expanded
// argument, a conninfo keyword or a connection URI. Prose such as "via psql (no migrations dir)",
// "psql run did not complete" or "`psql`" is not a command line.
const SHELL_PSQL = /(?:^|[\s;&|(`'"/])psql\s+(?:-|["'$]|\w+=|postgres(?:ql)?:)/;
const SHELL_NO_PSQLRC = /(?:^|[\s;&|(`'"/])psql\s(?:.*\s)?(?:-X|--no-psqlrc)(?:\s|$)/;
// Calls that take the program name without starting it (path construction).
const NON_SPAWN_CALLEES = new Set(["join", "resolve"]);

interface PsqlScan { spawns: string[]; errors: string[] }

function literalText(node: ts.Node): string | undefined {
  return ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) ? node.text : undefined;
}

function calleeName(call: ts.CallExpression | ts.NewExpression): string {
  const callee = call.expression;
  if (ts.isIdentifier(callee)) return callee.text;
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text;
  return "";
}

// The array a call's argv argument names: an array literal, or a const in an enclosing scope whose
// initializer is one. Anything else is left unresolved and reported as an error, since its -X is unknown.
function resolveArray(node: ts.Expression | undefined): ts.ArrayLiteralExpression | undefined {
  if (!node) return undefined;
  if (ts.isArrayLiteralExpression(node)) return node;
  if (!ts.isIdentifier(node)) return undefined;
  for (let scope: ts.Node | undefined = node.parent; scope; scope = scope.parent) {
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope)) continue;
    for (const statement of scope.statements) {
      if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name) && declaration.name.text === node.text && declaration.initializer && ts.isArrayLiteralExpression(declaration.initializer)) return declaration.initializer;
      }
    }
  }
  return undefined;
}

const carriesNoPsqlrc = (elements: readonly ts.Expression[]): boolean => elements.some((element) => NO_PSQLRC.has(literalText(element) ?? ""));

function templateText(node: ts.TemplateExpression): string {
  return node.head.text + node.templateSpans.map((span) => `\${}${span.literal.text}`).join("");
}

function scanPsqlSpawns(path: string, text: string): PsqlScan {
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const spawns: string[] = [];
  const errors: string[] = [];
  const at = (node: ts.Node): string => `${path}:${source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1}`;
  const visit = (node: ts.Node): void => {
    const shellText = ts.isTemplateExpression(node) ? templateText(node) : literalText(node);
    if (shellText !== undefined && SHELL_PSQL.test(shellText)) {
      spawns.push(`${at(node)} shell command line`);
      if (!SHELL_NO_PSQLRC.test(shellText.replace(/\s+/g, " "))) errors.push(`${at(node)}: a shell command line starts psql without -X`);
    }
    const value = literalText(node);
    if (value !== undefined && PSQL_PROGRAM.test(value)) {
      const parent = node.parent;
      const call = ts.isCallExpression(parent) || ts.isNewExpression(parent) ? parent : undefined;
      if (call && NON_SPAWN_CALLEES.has(calleeName(call))) {
        // join(dir, "psql"): a path to the program, not a start of it.
      } else if (call && call.arguments?.[0] === node) {
        spawns.push(`${at(node)} ${calleeName(call)}(${JSON.stringify(value)}, ...)`);
        const argv = resolveArray(call.arguments[1]);
        if (!argv) errors.push(`${at(node)}: the argv of this psql spawn does not resolve to an array literal, so whether it carries -X is unknown`);
        else if (!carriesNoPsqlrc(argv.elements)) errors.push(`${at(node)}: psql spawn without -X`);
      } else if (ts.isArrayLiteralExpression(parent)) {
        spawns.push(`${at(node)} argv element`);
        const after = parent.elements.slice(parent.elements.indexOf(node as ts.Expression) + 1);
        if (!carriesNoPsqlrc(after)) errors.push(`${at(node)}: psql started from an argv array without -X after it`);
      } else {
        errors.push(`${at(node)}: unclassified ${JSON.stringify(value)} literal; start psql inline with -X, or classify this use in src/psql-no-psqlrc.test.ts`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return { spawns, errors };
}

function productionSources(): string[] {
  return ["src", "tools"].flatMap((root) => readRecursiveSafe(join(ROOT, root))
    .filter((rel) => SOURCE_EXTENSIONS.has(extname(rel)) && !TEST_FILE.test(rel) && !/\.d\.[cm]?ts$/.test(rel) && !rel.split("/").includes("node_modules"))
    .map((rel) => `${root}/${rel}`));
}

describe("every psql child passes -X (GitLab #1991)", () => {
  it.each([
    ["a program literal with an inline argv", 'execFileSync("psql", ["host=db", "-c", "select 1"]);', 'execFileSync("psql", ["host=db", "-X", "-c", "select 1"]);'],
    ["the long option", 'spawnSync("psql", [conninfo, "-c", "select 1"]);', 'spawnSync("psql", [conninfo, "--no-psqlrc", "-c", "select 1"]);'],
    ["an argv held in a const", 'const argv = [conninfo, "-f", file];\nexecFileSync("psql", argv, { env });', 'const argv = [conninfo, "-X", "-f", file];\nexecFileSync("psql", argv, { env });'],
    ["an argv const in an enclosing function", 'function f() { const argv = [c, "-f", x]; return () => run("psql", argv); }', 'function f() { const argv = [c, "-X", "-f", x]; return () => run("psql", argv); }'],
    ["a wrapper's runner", 'return run("psql", [conninfo, ...args], undefined, env);', 'return run("psql", [conninfo, "-X", ...args], undefined, env);'],
    ["psql inside a docker exec argv", 'run("docker", ["exec", "-i", container, "psql", "-U", user, "-tA"]);', 'run("docker", ["exec", "-i", container, "psql", "-X", "-U", user, "-tA"]);'],
    ["an absolute program path", 'execFileSync("/usr/local/bin/psql", ["-c", "select 1"]);', 'execFileSync("/usr/local/bin/psql", ["-X", "-c", "select 1"]);'],
    ["a shell command string", "execSync(\"psql host=db -c 'select 1'\");", "execSync(\"psql -X host=db -c 'select 1'\");"],
    ["a shell command template", "execSync(`psql ${url} -tA -c 'select 1'`);", "execSync(`psql ${url} -X -tA -c 'select 1'`);"],
    ["a shell command after another", "execSync(\"cd /tmp && psql -tA -c 'select 1'\");", "execSync(\"cd /tmp && psql -tA -X -c 'select 1'\");"],
  ])("finds %s without -X and accepts it with -X", (_label, without, withFlag) => {
    const missing = scanPsqlSpawns("src/fixture.ts", without);
    expect(missing.spawns).toHaveLength(1);
    expect(missing.errors).toHaveLength(1);
    expect(scanPsqlSpawns("src/fixture.ts", withFlag)).toEqual({ spawns: missing.spawns, errors: [] });
  });

  it.each([
    ["an argv built by a call", 'execFileSync("psql", buildArgv());', "does not resolve to an array literal"],
    ["an argv const that is not an array literal", 'const argv = base.concat(["-X"]);\nexecFileSync("psql", argv);', "does not resolve to an array literal"],
    ["the program held in a const", 'const BIN = "psql";\nspawn(BIN, ["-X"]);', 'unclassified "psql" literal'],
    ["the program in an object", 'const tools = { db: "psql" };', 'unclassified "psql" literal'],
  ])("refuses %s rather than reading it as clean", (_label, text, message) => {
    expect(scanPsqlSpawns("src/fixture.ts", text).errors.join("\n")).toContain(message);
  });

  it.each([
    ["a PATH lookup", 'const found = dirs.some((dir) => executable(join(dir, "psql")));'],
    ["prose naming psql", 'const why = "apply the schema file(s) via psql (no migrations dir)";\nconst how = "install `psql` and re-run";'],
    ["a comment", '// psql -c "select 1" runs here\nconst x = 1;'],
  ])("reads %s as no spawn", (_label, text) => {
    expect(scanPsqlSpawns("src/fixture.ts", text)).toEqual({ spawns: [], errors: [] });
  });

  it("finds the production psql spawns, and each carries -X", () => {
    const sources = productionSources();
    expect(sources.length).toBeGreaterThan(100);
    const scans = sources.map((path) => scanPsqlSpawns(path, readFileSync(join(ROOT, path), "utf8")));
    const spawns = scans.flatMap((scan) => scan.spawns);
    expect(scans.flatMap((scan) => scan.errors)).toEqual([]);
    // A floor, not the list: the scan going blind (zero spawns, or a known one gone) is a failure.
    for (const file of ["src/scan/supabase-splinter.ts:", "src/pentest/live-standup.ts:", "src/pentest/prisma-standup.ts:", "tools/postgrest-delete-probe-harness.mjs:"]) {
      expect(spawns.some((spawn) => spawn.startsWith(file)), file).toBe(true);
    }
  });
});

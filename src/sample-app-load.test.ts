import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe, statSafe } from "./fs-walk.js";

// GitLab #2986 (138-R2-2): a planted route must load and answer under the supported install, `npm ci --ignore-scripts`.
// Two things stop that without any build error: a module that opens a network connection or throws while it loads, and a
// dependency that only works after its install script ran. The first is read from each source file's top level (what runs
// when the module is imported, not what a handler runs later); the second from the lockfile. tools/sample-app-proof.mjs
// then loads every built route module for real after the build.
const TARGET = resolve(import.meta.dirname, "../targets/sample-app");
const SOURCE = /\.(?:[cm]?[jt]sx?)$/;
const NOT_LOADED_BY_THE_APP = /^(?:node_modules|\.next|\.stryker-tmp|reports|tests|deploy|supabase\/functions)\/|\.test\.[cm]?[jt]sx?$|\.d\.ts$|^(?:next|vitest)\.config\.[cm]?[jt]s$/;

// A constructor or call that opens a connection when it runs.
const CONNECTS = /^(?:new )?(?:ldap|ldapjs)\.createClient$|^new (?:WebSocket|Redis|IORedis|MongoClient|Client|Socket)$|^(?:net|tls|http2)\.(?:connect|createConnection)$|^createConnection$/;
// Service factories that throw when the key they are handed is missing.
const THROWS_WITHOUT_KEY = /^(?:new )?(?:createClient|OpenAI|Stripe|Resend)$/;

export interface TopLevelProblem {
  file: string;
  line: number;
  what: string;
}

const isEnvRead = (node: ts.Node): boolean => {
  const text = node.getText();
  return /^process\.env(?:\.[A-Za-z_][A-Za-z0-9_]*|\[["'][^"']+["']\])!?$/.test(text);
};

/** What a module does at its top level that opens a connection or throws for want of a variable. */
export function topLevelProblems(file: string, text: string): TopLevelProblem[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, /x$/.test(file) ? ts.ScriptKind.TSX : undefined);
  const found: TopLevelProblem[] = [];
  const at = (node: ts.Node, what: string): void => {
    found.push({ file, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, what });
  };
  const visit = (node: ts.Node): void => {
    // Code in a function or class body runs when it is called, not when the module loads.
    if (ts.isFunctionLike(node) || ts.isClassLike(node)) return;
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const callee = `${ts.isNewExpression(node) ? "new " : ""}${node.expression.getText()}`;
      if (CONNECTS.test(callee)) at(node, `${callee} runs at module load`);
      if (THROWS_WITHOUT_KEY.test(callee)) {
        const values = (node.arguments ?? []).flatMap((arg) => (ts.isObjectLiteralExpression(arg) ? arg.properties.map((p) => (ts.isPropertyAssignment(p) ? p.initializer : p)) : [arg]));
        for (const value of values) if (isEnvRead(value)) at(value, `${callee} is handed ${value.getText()} with no fallback, so it throws at module load when the variable is unset`);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

// Packages whose install script may be skipped, each with why. Anything else with a script fails.
const SCRIPT_PACKAGES_SAFE_UNBUILT: Record<string, string> = {
  "node_modules/esbuild": "a development dependency of Vite and Vitest; its install script only verifies the platform binary, which npm installs as its own optional dependency, so the bundler runs unbuilt, and no route imports it",
  "node_modules/fsevents": "an optional macOS-only file watcher; Vite falls back to polling without it and no route imports it",
};

describe("the sample app loads under `npm ci --ignore-scripts`", () => {
  const files = readRecursiveSafe(TARGET)
    .filter((file) => SOURCE.test(file) && !NOT_LOADED_BY_THE_APP.test(file) && statSafe(resolve(TARGET, file))?.isFile() === true)
    .sort();

  it("opens no connection and reads no unset variable into a throwing factory at module load", () => {
    expect(files.length).toBeGreaterThan(150);
    const problems = files.flatMap((file) => topLevelProblems(file, readFileSync(resolve(TARGET, file), "utf8")));
    expect(problems.map((p) => `${p.file}:${p.line} ${p.what}`)).toEqual([]);
  });

  it("depends on no package that needs its install script at runtime", () => {
    const lock = JSON.parse(readFileSync(resolve(TARGET, "package-lock.json"), "utf8")) as { packages: Record<string, { hasInstallScript?: boolean; dev?: boolean; optional?: boolean }> };
    const withScript = Object.entries(lock.packages).filter(([, meta]) => meta.hasInstallScript === true);
    expect(withScript.filter(([name]) => !(name in SCRIPT_PACKAGES_SAFE_UNBUILT)).map(([name]) => name)).toEqual([]);
    expect(withScript.filter(([, meta]) => meta.dev !== true && meta.optional !== true).map(([name]) => name), "a package with an install script that is neither dev nor optional").toEqual([]);
    expect(Object.keys(SCRIPT_PACKAGES_SAFE_UNBUILT).filter((name) => !withScript.some(([n]) => n === name)), "a reason for a package that no longer has a script").toEqual([]);
  });

  it("finds a top-level client and a throwing factory, in more than one file and order, and nothing inside a handler", () => {
    const a = 'import ldap from "ldapjs";\nconst client = ldap.createClient({ url: "ldap://x" });\nexport default function h() { return ldap.createClient({ url: "ldap://y" }); }\n';
    const b = 'import { createClient } from "@supabase/supabase-js";\nexport const s = createClient(process.env.SUPABASE_URL, process.env.KEY ?? "k");\nexport const ok = createClient(process.env.SUPABASE_URL ?? "u", process.env.KEY ?? "k");\n';
    const c = 'export function connectLiveFeed() { return new WebSocket("ws://x"); }\nconst pool = new Pool({ connectionString: process.env.DATABASE_URL });\n';
    const run = (order: [string, string][]) => order.flatMap(([name, text]) => topLevelProblems(name, text)).map((p) => `${p.file}:${p.line}`);
    expect(run([["a.js", a], ["b.ts", b], ["c.js", c]])).toEqual(["a.js:2", "b.ts:2"]);
    expect(run([["c.js", c], ["b.ts", b], ["a.js", a]])).toEqual(["b.ts:2", "a.js:2"]);
  });
});

// GitLab #2394, #2756 (31-R1-3, 31-S1-2): the shapes whose redaction work is a character loop, a copied array or a
// regular expression that the search counter of src/secret-redact-wide-shapes.test.ts does not follow step by step. One list
// for the counter rows there, the counted-work rows of src/secret-redact-work-growth.test.ts and the CPU-time ceilings of
// src/secret-redact-cpu-ceiling.test.ts, so a shape added to one is held by all three. It lives in src/cli beside
// thread-cpu-test-support.ts because the test-only-exports gate counts an export read only by tests as shipped with no caller
// everywhere but there.
const fillTo = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);

export const GROWTH_SHAPES: [string, (n: number) => string][] = [
  ["a login call and a backslash run", (n) => "login(a, " + "\\".repeat(n)],
  ["a closed login call and a backslash run", (n) => "connect(host, " + "\\".repeat(n) + ")"],
  ["-p and attached -p runs", (n) => "x -p" + fillTo(".-p", n)],
  ["a credential heredoc and identical word-only lines", (n) => "password=$(cat <<EOF\n" + fillTo("end\n", n) + "EOF\n)"],
  ["an unterminated credential heredoc and identical word-only lines", (n) => "password <<EOF\n" + fillTo("x\n", n)],
  ["long flags that are each other's values", (n) => fillTo("--secret-key=", n)],
  // GitLab #2554: the cookie rule's quote search, its line folding and its list are character loops.
  ["cookies with open and escaped quotes in one header", (n) => "Cookie: " + fillTo("a=\"x\\\\'; b='y; ", n)],
  ["folded cookie headers", (n) => fillTo("Set-Cookie: a=x;\n b=\n y;\n", n)],
  ["headers already redacted, joined on one line", (n) => "Cookie: a=[REDACTED] | ".repeat(Math.floor(n / 23)) + "Cookie: a=b"],
  ["cookie header names with no cookie", (n) => fillTo("cookie:x; cookie: [", n)],
  // GitLab #2100: dotted keys that are each other's values: one the rule declines (a path after `pwd`), one it hides.
  ["dotted pwd keys that are each other's paths", (n) => fillTo("a.pwd=/", n)],
  ["dotted passwd keys before quotes of every depth, each followed by a comma", (n) => fillTo("a.passwd=\", a.passwd=\\\", a.passwd=\\\\\", a.passwd=', ", n)],
  // GitLab #3849: SQL comparisons with their lists and casts, values written on the left, nested keyed calls, rows of a keys
  // table, dollar quotes that never close, and references with the look-back that judges them.
  ["credential comparisons with casts and open lists", (n) => fillTo("token::text in ('a', ", n)],
  ["values compared with a credential on their right", (n) => fillTo("'x'=token::text", n)],
  ["nested keyed calls that never close", (n) => fillTo("hmac(crypt('a',", n)],
  ["rows of a keys table", (n) => "insert into keys values " + fillTo("('a', b(c)), ", n)],
  ["declarations with a dollar quote that never closes", (n) => fillTo("v_token text := $a$\n", n)],
  ["comparisons with a column, bracket after bracket", (n) => fillTo("(from t where token = t.x) (token = ab123456))) token = ab123456) ", n)],
  // A quote, then a blank run no comparison follows, with and without a cast and a bracket. A run of blanks is read inside
  // expressions, which the counted rows do not see, so the last quarter of each text is work they count. Then the walks' steps.
  ["a quoted value and a run of blanks", (n) => "'x'" + " ".repeat(n * 0.75) + fillTo("x token = 'a' ", n / 4)],
  ["a quoted value and a run of line breaks", (n) => "'x'" + "\n".repeat(n * 0.75) + fillTo("x token = 'a' ", n / 4)],
  ["a quoted value with a cast and a run of blanks", (n) => "'x'::text" + " ".repeat(n * 0.75) + fillTo("x token = 'a' ", n / 4)],
  ["a quoted value with a cast and a run of line breaks", (n) => "'x'::text" + "\n".repeat(n * 0.75) + fillTo("x token = 'a' ", n / 4)],
  ["a quoted value, a bracket and a run of blanks", (n) => "('x')" + " ".repeat(n * 0.75) + fillTo("x token = 'a' ", n / 4)],
  ["values compared with lists that name no credential", (n) => fillTo("'x'=any(array[a,b,c,", n)],
  ["keyed calls with comments that never close", (n) => fillTo("hmac(/*;", n)],
  ["rows between comments, on one line and then a line each", (n) => fillTo("insert into keys values (1) --", n / 2) + "\n" + fillTo("--\n", n / 2)],
  ["column lists behind comments that never close", (n) => fillTo("insert into keys (--", n / 2) + "\n" + fillTo("a ", n / 2)],
  ["rows whose literals run over line breaks", (n) => "insert into keys values " + fillTo("('a\nb', array['c', 'd']), ", n)],
  ["dotted passwd keys and open quotes", (n) => fillTo("a.passwd: \"b.passwd=${ c\\\n", n)],
  // GitLab #4206: expressions whose literals are tied to a credential: open brackets, one long chain, a constant per line
  // compared later, templates in templates, code quoted in code, and the two sides of a diff.
  ["fallbacks in brackets that never close", (n) => fillTo("f([{ k: secret || 'a1b2c3d4', ", n)],
  ["one chain of fallbacks and conditionals", (n) => "secret" + fillTo(" ?? 'a1b2c3d4' || x ? 'b2c3d4e5' : y", n)],
  ["constants compared with a credential", (n) => fillTo("const x = 'a1b2c3d4'; if (secret !== x) { y(); }\n", n)],
  ["templates inside templates", (n) => "`${secret ?? 'a1b2c3d4'}" + fillTo("${`a ${b}`}\n", n) + "`"],
  ["code quoted in strings and comments", (n) => fillTo("run(\"secret || 'a1b2c3d4'\") // secret ?? 'a1b2c3d4'\n", n)],
  ["hunks that compare across lines", (n) => fillTo("@@ -1,2 +1,2 @@\n-if (secret !==\n+if (ok) {\n-  'a1b2c3d4')\n", n)],
  // One unbroken statement with a `>` in front of every bracket or value: the look back for type arguments or a cast stays short.
  ["one statement of greater-than signs and empty brackets", (n) => "secret || 'a1b2c3d4' " + fillTo("a>() ", n)],
  ["one statement of comparisons joined by plus", (n) => "secret || 'a1b2c3d4' + " + fillTo("a >(b) + ", n)],
  ["one statement of greater-than signs and names", (n) => "secret || 'a1b2c3d4' " + fillTo("a >b ", n)],
  ["conditions with no brackets, each with its block", (n) => fillTo("if secret != 'a1b2c3d4' { a() } else if 'b2c3d4e5' == token { b() }\n", n)],
  ["one statement of values and blocks", (n) => "secret != 'a1b2c3d4' " + fillTo("{ a } ", n)],
  ["constants joined into texts compared with a credential", (n) => "secret === 'Bearer ' + a + b === ".repeat(Math.floor(n / 33))], // whole units: a cut inside the quote is read twice
];

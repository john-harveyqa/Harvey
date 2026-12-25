import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { beginFreshAuditContext } from "./audit-context.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { recordM2NotAssessed } from "./dynamic-validate.js";
import type { Finding } from "./findings.js";
import { gitlabReads } from "./review-replay.js";
import { toSarif } from "./sarif.js";
import { attachSourceExcerpts, redactedLines } from "./scan/source-excerpt.js";
import { createBoundedLineRedactor, hideQuotedValues, redactJsonStrings, redactSecrets, redactSecretsKeepingNames, redactSecretsTail, redactSecretsThen, redactSecretsWithoutQuotedValues } from "./secret-redact.js";

// GitLab #2554: a cookie header's values are hidden whatever the cookies are named; the names and the attributes stay
// readable. Every planted value is built from pieces, so this file holds no whole credential-shaped literal.
const V = ["Zq9Session", "CookieValue2554"].join("");
const W = ["Rk7Second", "Qp2Lm9Xw"].join("");

const throughLines = (make: typeof createBoundedLineRedactor, text: string, chunk = 7): string => {
  let out = "";
  const redactor = make({ write: (piece) => { out += piece; } });
  for (let i = 0; i < text.length; i += chunk) redactor.write(text.slice(i, i + chunk));
  redactor.end();
  return out;
};
// Each way text reaches a report or a log. A caller that cuts text reads it through redactSecretsThen, and an excerpt line
// by line through hideQuotedValues with the file as context.
const ROUTES: [string, (text: string) => string][] = [
  ["redactSecrets", (text) => redactSecrets(text)],
  ["redactSecretsThen", (text) => redactSecretsThen(text, [], (shown) => shown)],
  ["redactSecretsKeepingNames", (text) => redactSecretsKeepingNames(text, [], () => false)],
  ["redactSecretsTail", (text) => redactSecretsTail(text, 1_000)],
  ["the line redactor", (text) => throughLines(createBoundedLineRedactor, text)],
  ["hideQuotedValues, line by line", (text) => {
    let at = 0;
    return text.split("\n").map((line) => {
      const shown = hideQuotedValues(line, line, text, at);
      at += line.length + 1;
      return shown;
    }).join("\n");
  }],
];
const H = "[REDACTED]";

// The text, and what every route prints for it.
const rows: [string, string, string][] = [
  ["a Set-Cookie header named session", `Set-Cookie: session=${V}; Path=/`, `Set-Cookie: session=${H}; Path=/`],
  ["a Cookie header", `Cookie: session=${V}`, `Cookie: session=${H}`],
  ["a lower-case header named sid", `set-cookie: sid=${V}; HttpOnly`, `set-cookie: sid=${H}; HttpOnly`],
  ["a lower-case cookie header named connect.sid", `cookie: connect.sid=s%3A${V}.${W}`, `cookie: connect.sid=${H}`],
  ["a __Host- name with every attribute", `Set-Cookie: __Host-id=${V}; Domain=app.example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Path=/a; SameSite=Lax; Secure; HttpOnly; Partitioned; Priority=High`, `Set-Cookie: __Host-id=${H}; Domain=app.example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Path=/a; SameSite=Lax; Secure; HttpOnly; Partitioned; Priority=High`],
  ["several cookies in one header", `Cookie: sid=${V}; theme=dark; __Secure-x=${W}`, `Cookie: sid=${H}; theme=${H}; __Secure-x=${H}`],
  ["several Set-Cookie headers joined by a comma", `set-cookie: a=${V}; Path=/, b=${W}; HttpOnly`, `set-cookie: a=${H}; Path=/, b=${H}; HttpOnly`],
  ["a value that holds =", `Cookie: a=${V}==; b=x=${W}=`, `Cookie: a=${H}; b=${H}`],
  ["a quoted value that holds ;", `Set-Cookie: a="${V};${W}"; Path=/`, `Set-Cookie: a="${H}"; Path=/`],
  ["an unquoted value that holds ;", `Cookie: a=${V};${W}`, `Cookie: a=${H};${H}`],
  ["a value of JSON", `Cookie: prefs={"t":"${V}","u":"${W}"}; b=c`, `Cookie: prefs=${H}; b=${H}`],
  ["cookies named as attributes, with no attribute's value", `Cookie: path=${V}; Path=${W}`, `Cookie: path=${H}; Path=${H}`],
  ["a header folded after ;", `Set-Cookie: a=${V};\r\n Path=/;\r\n b=${W}\r\nHost: kept`, `Set-Cookie: a=${H};\r\n Path=/;\r\n b=${H}\r\nHost: kept`],
  ["a header folded before its value", `Set-Cookie: a=\n ${V}; Path=/\nkept`, `Set-Cookie: a=\n ${H}; Path=/\nkept`],
  ["a header folded after a cut value", `Set-Cookie: a=${V}=\n ${W}; b=${V}\nkept`, `Set-Cookie: a=${H}\n ${H}; b=${H}\nkept`],
  ["a header folded before a semicolon", `Set-Cookie: a=${V}\n ; b=${W}\nkept`, `Set-Cookie: a=${H}\n ; b=${H}\nkept`],
  ["a header folded after a comma", `Set-Cookie: a=${V},\n Path=/;\n b=${W}\nkept`, `Set-Cookie: a=${H}\n Path=/;\n b=${H}\nkept`],
  ["a folded line that ends a value and holds another", `Set-Cookie: a=${V},\n ${W}; b=${W}\nkept`, `Set-Cookie: a=${H}\n ${H}; b=${H}\nkept`],
  // 332-R2-2: an indented line that starts with no cookie is not folded, whatever the header's line ends in.
  ...[";", ",", "; HttpOnly;", "=="].map((end): [string, string, string] => [`a stack frame under a header that ends in "${end}"`, `bad Set-Cookie: a=${V}${end}\n    at kept (/x/y.js:3)\n    at also (/x/z.js:4)`,
    `bad Set-Cookie: a=${H}${end === "," || end === "==" ? "" : end}\n    at kept (/x/y.js:3)\n    at also (/x/z.js:4)`]),
  ["statements under a comment that ends in ;", `  // sends Cookie: a=${V};\n  const total = sum(rows);\n  rate = total / 3;\n  if (total == 3) report(total);`, `  // sends Cookie: a=${H};\n  const total = sum(rows);\n  rate = total / 3;\n  if (total == 3) report(total);`],
  // 332-S2-1: a padded value written with no cookie name.
  ["a padded value with no name", `Cookie: ${V}==`, `Cookie: ${H}`],
  ["a padded value with no name among cookies", `Cookie: a=${W}; ${V}==; b=${W}`, `Cookie: a=${H}; ${H}; b=${H}`],
  ["a header folded before its first cookie", `Set-Cookie:\n a=${V}\nkept`, `Set-Cookie:\n a=${H}\nkept`],
  ["an indented header above another", `  Cookie: a=${V};\n  Host: kept`, `  Cookie: a=${H};\n  Host: kept`],
  ["a header above a stack frame", `bad Set-Cookie: a=${V}\n    at kept (/x/y.js:3)`, `bad Set-Cookie: a=${H}\n    at kept (/x/y.js:3)`],
  ["a curl log", `< Set-Cookie: a=${V}; Path=/\r\n< Host: kept\r\n`, `< Set-Cookie: a=${H}; Path=/\r\n< Host: kept\r\n`],
  ["a single-quoted curl argument", `curl -H 'Cookie: a="${V}"; b=c' https://kept.example`, `curl -H 'Cookie: a="${H}"; b=${H}' https://kept.example`],
  ["a double-quoted curl argument", `curl -H "Cookie: a=${V}" https://kept.example`, `curl -H "Cookie: a=${H}" https://kept.example`],
  ["a JSON key and value", `{"cookie":"a=${V}","k":"kept"}`, `{"cookie":"a=${H}","k":"kept"}`],
  ["a JSON list on one line", `{"set-cookie":["a=${V}; Path=/","b=${W}; Secure"],"k":"kept"}`, `{"set-cookie":["a=${H}; Path=/","b=${H}; Secure"],"k":"kept"}`],
  ["a JSON list, one item a line", `{\n  "set-cookie": [\n    "a=${V}; Path=/",\n    "b=${W}; Secure"\n  ],\n  "k": "kept"\n}`, `{\n  "set-cookie": [\n    "a=${H}; Path=/",\n    "b=${H}; Secure"\n  ],\n  "k": "kept"\n}`],
  ["JSON inside a JSON string", `{\\"cookie\\":\\"a=${V}\\",\\"k\\":\\"kept\\"}`, `{\\"cookie\\":\\"a=${H}\\",\\"k\\":\\"kept\\"}`],
  ["a JSON log line", JSON.stringify({ msg: `sent Cookie: a=${V}; b="${W} x;y"`, k: "kept" }), `{"msg":"sent Cookie: a=${H}; b=\\"${H}\\"","k":"kept"}`],
  ["a request quoted in JSON", JSON.stringify({ raw: `GET / HTTP/1.1\r\nCookie: a=${V}\r\nHost: kept\r\n\r\n` }), `{"raw":"GET / HTTP/1.1\\r\\nCookie: a=${H}\\r\\nHost: kept\\r\\n\\r\\n"}`],
  ["a Ruby hash", `{"Set-Cookie"=>"a=${V}; path=/", "k"=>"kept"}`, `{"Set-Cookie"=>"a=${H}; path=/", "k"=>"kept"}`],
  ["a header name with a prefix", `x-middleware-set-cookie: a=${V}; Path=/`, `x-middleware-set-cookie: a=${H}; Path=/`],
  ["words after an attribute", `Set-Cookie: a=${V}; HttpOnly flag missing`, `Set-Cookie: a=${H}; HttpOnly flag missing`],
  // 332-R1-3: a flag or a fixed word ends where the word does, whatever punctuation follows; the words after it stay.
  ...["HttpOnly", "Secure", "Partitioned", "SameSite", "Path=/; SameSite=Lax", "Priority=High"].flatMap((flag) => [
    ". The other flag is missing.", "| other flag missing |", " | other flag missing |", "** but no other flag", ": no other flag", "! No other flag", "/no other flag",
    "<br>no other flag", "</code> no other flag", "? No other flag", ", no other flag", ") no other flag", "", ".",
  ].map((after): [string, string, string] => [`${flag} before "${after}"`, `Set-Cookie: a=${V}; ${flag}${after}`, `Set-Cookie: a=${H}; ${flag}${after}`])),
  ...["Max-Age=60", "Domain=app.example.com", "Expires=Wed, 21 Oct 2026 07:28:00 GMT"].flatMap((attribute) => [". No flag.", "** no flag", "| no flag |", "</code> no flag"]
    .map((after): [string, string, string] => [`${attribute} before "${after}"`, `Set-Cookie: a=${V}; ${attribute}${after}`, `Set-Cookie: a=${H}; ${attribute}${after}`])),
  ["words after an attribute that name other attributes", `Set-Cookie: a=${V}; HttpOnly. Add SameSite=Lax and Secure, not Path=/ alone.`, `Set-Cookie: a=${H}; HttpOnly. Add SameSite=Lax and Secure, not Path=/ alone.`],
  ["words after an attribute that hold a cookie", `Set-Cookie: a=${V}; HttpOnly and SameSite=Lax b=${W}; Secure`, `Set-Cookie: a=${H}; HttpOnly ${H}; Secure`],
  ["cookies whose names start with a flag's", `Cookie: secure-id=${V}; Secure=${W}; httponly_x=${V}; SameSite=${W}; Secure.id=${V}`, `Cookie: secure-id=${H}; Secure=${H}; httponly_x=${H}; SameSite=${H}; Secure.id=${H}`],
  ["a cookie named domain whose value starts as a host", `Cookie: a=${V}; domain=a.example/${W}; Domain=a.example.${W}_x`, `Cookie: a=${H}; domain=${H}; Domain=${H}`],
];

describe("a cookie header's values are hidden whatever the cookies are named (GitLab #2554)", () => {
  it.each(rows)("%s", (_name, text, expected) => {
    for (const [route, run] of ROUTES) expect(run(text), route).toBe(expected);
  });

  it.each([false, true])("hides every header of one text that holds them all, and keeps its lines (reversed: %s)", (reversed) => {
    const texts = rows.map((row) => row[1]);
    if (reversed) texts.reverse();
    const text = texts.join("\n");
    for (const [route, run] of ROUTES) {
      const out = run(text);
      expect(out, route).not.toContain(V);
      expect(out, route).not.toContain(W);
      expect(out.split("\n").length, route).toBe(text.split("\n").length);
    }
  });

  it("hides the value beside a credential-named cookie, whose own rule takes the `;` with it", () => {
    expect(redactSecrets(`Set-Cookie: sb-access-token=${V}; Path=/; HttpOnly; sid=${W}`)).toBe(`Set-Cookie: sb-access-token=${H} Path=/; HttpOnly; sid=${H}`);
    // The same through the entry point that cuts the text between its two readings.
    expect(redactSecretsThen(`Set-Cookie: sb-access-token=${V}; Path=/; sid=${W}`, [], (shown) => shown)).toBe(`Set-Cookie: sb-access-token=${H} Path=/; sid=${H}`);
  });

  it("hides the value behind an invisible character in the header's name", () => {
    expect(redactSecrets(`Set-Coo\u200Bkie: sid=${V}; Path=/`)).toBe(`Set-Coo\u200Bkie: sid=${H}; Path=/`);
  });

  it("hides the value in a source excerpt", () => {
    expect(redactedLines(`fetch(url, {\n  headers: { Cookie: 'sid=${V}' },\n});`)!.join("\n")).toBe(`fetch(url, {\n  headers: { Cookie: 'sid=${H}' },\n});`);
  });

  it("keeps the reported line and its neighbours under a comment that quotes a header", () => {
    const source = `function send(rows) {\n  // The client sends Cookie: sid=${V};\n    const total = sum(rows);\n    rate = total / rows.length;\n    report(rate);\n}`;
    const finding = { id: "M4-01", module: "M4", title: "t", severity: "Low", confidence: "Review", category: "quality", evidence: "e", impact: "i", fix: "f", location: "a.ts:3" } as unknown as Finding;
    const delivered = attachSourceExcerpts([finding], () => source);
    expect(delivered[0]!.sourceSnippet!.lines).toEqual(source.replace(V, H).split("\n").slice(0, 5));
    expect(JSON.stringify(toSarif(delivered, { coverage: [{ module: "M4", status: "ran" }] } as never))).toContain("const total = sum(rows);");
  });

  it("hides the cookies of a header that a tail's window starts inside", () => {
    // The window is the last 1,048,576 characters: each lead puts its start inside the list or the header.
    const list = `{"set-cookie": [\n${`  "a=${V}; Path=/",\n`.repeat(60)}`;
    for (const cookies of [list, `Set-Cookie: a=${V}; ${`b=${W}; `.repeat(200)}\n`]) {
      for (const back of [40, 700, 1_500]) {
        const text = `${"x\n".repeat(2_000)}${cookies}${"y ".repeat((1_048_576 - back) / 2)}`;
        const out = redactSecretsTail(text, 1_000);
        expect(out).toContain("y y y");
        expect(out).not.toContain(V);
        expect(out).not.toContain(W);
      }
    }
  });
});

// 332-R1-1, 332-R1-2: text the reader meets again (a second call, a cut, a child's joined output) reads as it did the first time.
describe("a cookie header read in text already redacted, cut or joined (GitLab #2554)", () => {
  const target = mkdtempSync(join(tmpdir(), "harvey-cookie-headers-target-"));
  afterAll(() => {
    rmSync(target, { recursive: true, force: true });
  });
  // The reason the M9 runner records for a child that failed with this output; no process starts.
  const runnerReason = async (output: string): Promise<string> => {
    const report = await AUDIT_RUNNERS.find((runner) => runner.module === "M9")!.run({
      targetDir: target, apps: [], exec: async () => ({ ok: false, output }), fileExists: () => false, readArtifact: () => undefined, readFindings: () => undefined,
    } as never);
    return ([report].flat()[0] as { reason: string }).reason;
  };
  const contextReason = (reason: string, module: "M2" | "M4" | "M5" | "M9" = "M9"): string | undefined => {
    const context = beginFreshAuditContext({ target, configuration: {}, engineRoot: target });
    context.observeModule(module, [{ kind: "not-assessed", reason, provenance: "MEASURED", falsifier: "exit 0" }]);
    return context.finish([]).provenance!.moduleObservations[0]!.reason;
  };

  const REST = "Host: shop.example\nError: column total=3 is missing\nexit code 3";
  it.each([
    ["one cookie", `Cookie: sid=${V}`, `Cookie: sid=${H}`],
    ["two cookies", `Cookie: theme=dark; sid=${V}`, `Cookie: theme=${H}; sid=${H}`],
    ["a credential-named cookie", `Cookie: access_token=${V}`, `Cookie: access_token=${H}`],
    ["a cookie and a flag", `Set-Cookie: sid=${V}; HttpOnly`, `Set-Cookie: sid=${H}; HttpOnly`],
    ["a value that holds the excerpt's own separator", `Cookie: sid=${V} | ${W}`, `Cookie: sid=${H}`],
    ["a value of several words after a hidden one", `Cookie: access_token=${V} ${W}`, `Cookie: access_token=${H}`],
    ["a folded header", `Set-Cookie: sid=${V};\r\n b=${W}`, `Set-Cookie: sid=${H}; | b=${H}`],
    ["a list, one item a line", `"set-cookie": [\n  "sid=${V}; Path=/",\n  "b=${W}"\n]`, `"set-cookie": [ | "sid=${H}; Path=/", | "b=${H}" | ]`],
    ["a path of the target in the value", `Cookie: from=${target}/a?u=${V}; sid=${W}`, `Cookie: from=${H}; sid=${H}`],
  ])("keeps the later lines of a child's output: %s", async (_name, header, hidden) => {
    const reason = await runnerReason(`request failed\n${header}\n${REST}`);
    const lines = `request failed | ${hidden} | ${REST.replaceAll("\n", " | ")}`;
    expect(reason.endsWith(`: ${lines}`), reason).toBe(true);
    // The audit context reads the joined reason again.
    expect(contextReason(reason)).toBe(reason.replaceAll(target, "<target>"));
    expect(contextReason(lines)).toBe(lines);
    // A second whole-text call too, which is not told that the lines were joined.
    expect(redactSecrets(lines)).toBe(lines);
  });
  it("ends a header at the excerpt's separator in a joined reason no pass has read", () => {
    const joined = `request failed | Cookie: sid=${V} | ${REST.replaceAll("\n", " | ")}`;
    expect(contextReason(joined)).toBe(joined.replace(V, H));
  });
  it("hides a value whose header the excerpt's cut dropped", async () => {
    const reason = await runnerReason(`Cookie: sid=${V}${"-".repeat(200)}\nexit code 3`);
    expect(reason).toContain("earlier characters elided");
    expect(reason).toMatch(/…\[REDACTED\] \| exit code 3$/);
  });

  // 332-R2-1: Harvey's own sentence after an excerpt that ends in a hidden value.
  const endings: [string, string, string][] = [
    ["a plain cookie", `Cookie: sid=${V}`, `Cookie: sid=${H}`],
    ["two cookies", `Cookie: theme=dark; sid=${V}`, `Cookie: theme=${H}; sid=${H}`],
    ["a padded value", `Set-Cookie: sid=${V}==`, `Set-Cookie: sid=${H}`],
    ["a quoted value", `Set-Cookie: sid="${V}"`, `Set-Cookie: sid="${H}"`],
    ["a flag", `Set-Cookie: sid=${V}; HttpOnly`, `Set-Cookie: sid=${H}; HttpOnly`],
  ];
  it.each(endings)("keeps the M2 not-assessed statement after a child's last line: %s", async (_name, header, hidden) => {
    const path = recordM2NotAssessed({ artifactsDir: target, targetDir: target, now: () => new Date().toISOString(), path: "Supabase", reason: `the app did not start\nexit code 3\n${header}` });
    const stored = (JSON.parse(readFileSync(path, "utf8")) as { reason: string }).reason;
    expect(stored).toContain(`| ${hidden}. Nothing was probed`);
    expect(stored).toMatch(/is NOT ASSESSED on this engagement, not clean$/);
    const report = await AUDIT_RUNNERS.find((runner) => runner.module === "M2")!.run({
      targetDir: target, artifactsDir: target, apps: [], exists: existsSync, readArtifact: (file: string) => JSON.parse(readFileSync(file, "utf8")) as unknown,
    } as never);
    const row = ([report].flat()[0] as { reason: string }).reason;
    expect(row).toBe(stored);
    expect(contextReason(row, "M2")).toBe(stored);
  });
  it.each((["M4", "M5"] as const).flatMap((module) => endings.map(([name, header, hidden]) => [module, name, header, hidden] as const)))("keeps the statement of a timed-out %s after a child's last line: %s", async (module, _name, header, hidden) => {
    const report = await AUDIT_RUNNERS.find((runner) => runner.module === module)!.run({
      targetDir: target, apps: [], fileExists: () => false, exists: () => false, readArtifact: () => undefined, readFindings: () => undefined,
      exec: async () => ({ ok: false, output: `scanning\n${header}`, receipt: { outcome: { state: "timed-out" }, timeoutPolicy: { timeoutMs: 1_000 } }, descendantEnd: "complete" }),
    } as never);
    const row = ([report].flat()[0] as { reason: string }).reason;
    expect(row).toContain(`| ${hidden}. The pass was stopped`);
    expect(row).toMatch(/so nothing was measured; this is not a result of zero findings/);
    expect(contextReason(row, module)).toBe(row.replaceAll(target, "<target>"));
  });
  it.each([". Nothing ran.", ".", "... then more", "- then more", "/ then more", ".</code> more", "~", "%"])("keeps the words after a hidden value and \"%s\"", (after) => {
    for (const [route, run] of ROUTES) expect(run(`Cookie: sid=${H}${after}`), route).toBe(`Cookie: sid=${H}${after}`);
  });
  it.each([`.${W}`, `-${W}`, `/${W} x`, `==`, `%3D${W}`, `...${W}`])("hides the rest of a value after a marker: \"%s\"", (after) => {
    for (const [route, run] of ROUTES) expect(run(`Cookie: sid=${H}${after}`), route).toBe(`Cookie: sid=${H}`);
  });

  // 332-S2-1: the score writer of review-replay hides held values in reads an earlier pass redacted without them.
  it("leaves nothing of a held padded value written as a cookie with no name, through the read list and the score", () => {
    const held = `${V}==`;
    const stream = JSON.stringify({ type: "assistant", message: { content: [{ type: "tool_use", name: "Bash", input: { command: `glab api projects/1 -H "Cookie: ${held}"` } }] } });
    const reads = gitlabReads(stream);
    expect(reads).toHaveLength(1);
    expect(redactJsonStrings({ gitlabReads: reads }, [held])).toEqual({ gitlabReads: [`glab api projects/1 -H "Cookie: ${H}"`] });
  });

  // 332-S2-2: the pattern that names capture paths starts again at each character of an unbroken run, so its steps are the
  // sum of each run's square. Counted, not timed, on what the M9 runner hands it.
  it("hands the capture-path pattern no unbroken run made of a hidden value's words", async () => {
    const steps: number[] = [];
    for (const n of [25_000, 50_000, 100_000]) {
      let count = 0;
      const replace = String.prototype.replace;
      String.prototype.replace = function (this: string, ...args: unknown[]) {
        if (args[0] instanceof RegExp && args[0].source.startsWith("\\S*\\/harvey-audit-")) for (const run of String(this).split(/\s+/)) count += run.length ** 2;
        return (replace as (...all: unknown[]) => string).apply(this, args);
      } as typeof replace;
      try {
        expect(await runnerReason(`Cookie: a=${"word ".repeat(n / 5)}`)).toMatch(/earlier characters elided\] … ?\[REDACTED\]$/);
      } finally {
        String.prototype.replace = replace;
      }
      steps.push(count / n);
    }
    expect(steps[0]).toBeGreaterThan(1);
    expect(steps[2]! / steps[0]!, steps.join(", ")).toBeLessThan(1.3);
  });

  const TICK = "`";
  it.each([
    ["one credential-named cookie in backticks", `The answer ${TICK}Set-Cookie: access_token=${V}${TICK} omits HttpOnly and SameSite; set them both.`, `The answer ${TICK}Set-Cookie: access_token=${H} omits HttpOnly and SameSite; set them both.`],
    ["the same before a full stop", `See ${TICK}Set-Cookie: access_token=${V}${TICK}. It omits HttpOnly; add it.`, `See ${TICK}Set-Cookie: access_token=${H} It omits HttpOnly; add it.`],
    ["the same before an attribute that has a value", `${TICK}Set-Cookie: access_token=${V}${TICK} needs SameSite=Lax and Secure.`, `${TICK}Set-Cookie: access_token=${H} needs SameSite=Lax and Secure.`],
    ["a harmless name in backticks", `The answer ${TICK}Set-Cookie: sid=${V}${TICK} omits HttpOnly; set it.`, `The answer ${TICK}Set-Cookie: sid=${H}${TICK} omits HttpOnly; set it.`],
    ["double quotes", `The answer "Set-Cookie: access_token=${V}" omits HttpOnly; set it.`, `The answer "Set-Cookie: access_token=${H}" omits HttpOnly; set it.`],
    ["a quoted value of a credential-named cookie", `Set-Cookie: csrf_token="${V}"; Path=/; HttpOnly`, `Set-Cookie: csrf_token="${H}"; Path=/; HttpOnly`],
    ["a compact header with such a value", `Set-Cookie: csrf_token="${V}";Path=/;HttpOnly`, `Set-Cookie: csrf_token="${H}";Path=/;HttpOnly`],
    ["a short value of a credential-named cookie", `Cookie: sid=${V}; csrf_token=abc; theme=dark`, `Cookie: sid=${H}; csrf_token=${H} theme=${H}`],
    ["such a value in backticks", `See ${TICK}Cookie: csrf_token=abc${TICK} in the answer; Secure is absent.`, `See ${TICK}Cookie: csrf_token=${H} in the answer; Secure is absent.`],
    ["such a value in a JSON string", `{"m":"{\\"cookie\\":\\"csrf_token=abc\\"}"}`, `{"m":"{\\"cookie\\":\\"csrf_token=${H}"}"}`],
  ])("redacts twice as once, and cut as plain: %s", async (_name, text, expected) => {
    // hideQuotedValues is given the text as written here, so it keeps the quote the older rules take.
    for (const [route, run] of ROUTES.slice(0, -1)) {
      expect(run(text), route).toBe(expected);
      expect(run(run(text)), `${route}, twice`).toBe(expected);
    }
    const reason = await runnerReason(text);
    expect(reason.endsWith(`: ${expected}`), reason).toBe(true);
    expect(contextReason(expected)).toBe(expected);
  });
  it("reads a value of several words in the original text, not in what a cut left of it", () => {
    const text = `Cookie: access_token=${V} ${W}; sid=${V}`;
    expect(redactSecretsThen(text, [], (shown) => shown)).toBe(redactSecrets(text));
    expect(redactSecretsThen(text, [], (shown) => shown.slice(-40))).not.toContain(W);
  });
});

describe("text that names a cookie and quotes no header value stays readable (GitLab #2554)", () => {
  it.each([
    "the session cookie is HttpOnly",
    "Set-Cookie: missing HttpOnly flag",
    "Set-Cookie is written with no Secure/HttpOnly/SameSite attributes; a session cookie = readable",
    "Cookie: none",
    "a cookie: read by parseCookie, then a = b",
    "function read(cookie: string = document.cookie) {}",
    "const x = { cookie: req.headers.cookie, y: a = b };",
    'cookie: (value) => value === "a=b"',
    "headers: { cookie: `sid=${sessionId}; HttpOnly; Secure; SameSite=Strict` },",
    'headers: { cookie: "sid=" + sessionId },',
    'res.setHeader("Set-Cookie", "sid=" + sessionId);',
    "cookies: 3, cookie_name=sid, cookieJar: x=1",
    "cookie:\n  name: session\n  secure: true",
  ])("%s", (text) => {
    for (const [route, run] of ROUTES) expect(run(text), route).toBe(text);
  });
});

// Main's redactor, pinned byte for byte (src/secret-redact-wide-shapes.test.ts says how the copy is held).
const MAIN_BLOB = "d0119683d6433c9b33863f3b36c005973432b855";
describe("the cookie rule only adds to what main hides (seeded)", () => {
  let dir: string;
  let main: { redactSecrets: typeof redactSecrets; redactSecretsTail: typeof redactSecretsTail; createBoundedLineRedactor: typeof createBoundedLineRedactor };
  beforeAll(async () => {
    const bytes = readFileSync(fileURLToPath(new URL("./__fixtures__/secret-redact-main-632be6b1e/secret-redact.ts.pinned", import.meta.url)));
    expect(createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex")).toBe(MAIN_BLOB);
    dir = mkdtempSync(join(tmpdir(), "harvey-cookie-headers-main-"));
    writeFileSync(join(dir, "secret-redact.ts"), bytes);
    main = (await import(join(dir, "secret-redact.ts"))) as typeof main;
  });
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  let state = 2554;
  const rand = (n: number): number => {
    state = (Math.imul(state, 1_103_515_245) + 12_345) >>> 0;
    return Math.floor((state / 0x1_0000_0000) * n);
  };
  const pick = <T,>(from: readonly T[]): T => from[rand(from.length)]!;
  const planted: string[] = [];
  const value = (): string => {
    const made = `Qz${Array.from({ length: 10 }, () => pick([..."ABCdefghij0123456789"])).join("")}`;
    planted.push(made);
    return made;
  };
  const cookie = (): string => `${pick(["session", "sid", "connect.sid", "__Host-id", "sb-access-token", "password", "theme", "path", "secret_key"])}=${pick([
    () => value(), () => `"${value()}"`, () => `"${value()};${value()}"`, () => `${value()}==`, () => `{"token":"${value()}","u":"${value()}"}`, () => `${value()} ${value()}`,
  ])()}`;
  const attribute = (): string => pick(["Path=/", "HttpOnly", "Secure", "SameSite=Lax", "Max-Age=60", "Domain=app.example.com", "Expires=Wed, 21 Oct 2026 07:28:00 GMT"]);
  const header = (): string => {
    const parts = [cookie(), ...Array.from({ length: rand(4) }, () => (rand(2) ? attribute() : cookie()))];
    const line = `${pick(["Cookie", "cookie", "Set-Cookie", "set-cookie", "SET-COOKIE"])}: ${parts.join(pick(["; ", ";", ";\r\n "]))}`;
    return pick([() => line, () => line, () => `< ${line}\r`, () => JSON.stringify({ msg: line }), () => `curl -H '${line}' https://x.example`,
      () => JSON.stringify({ "set-cookie": [parts.join("; "), cookie()] }, null, 2)])();
  };
  const other = (): string => pick([
    () => `password=${value()}`, () => `token: "${value()} ${value()}"`, () => `https://user:${value()}@host.example/x?token=${value()}`, () => `Authorization: Bearer ${value()}`,
    () => `secret_key='${value()}`, () => `-----BEGIN PRIVATE KEY-----\n${value()}${value()}\n-----END PRIVATE KEY-----`, () => `passphrase:\n  ${value()}`, () => "password:", () => "plain words here",
  ])();
  const bodies = Array.from({ length: 2_000 }, () => {
    planted.length = 0;
    const text = Array.from({ length: 1 + rand(5) }, () => (rand(3) ? header() : other())).join("\n");
    return { text, planted: [...planted] };
  });
  const headersOnly = Array.from({ length: 2_000 }, () => {
    planted.length = 0;
    const text = Array.from({ length: 1 + rand(4) }, () => header()).join("\n");
    return { text, planted: [...planted] };
  });
  // Every visible piece of `head` sits inside a visible piece of `was`, in order.
  const shownInside = (head: string, was: string): boolean => {
    const theirs = was.split(H);
    let at = 0;
    let offset = 0;
    return head.split(H).every((piece) => {
      let found = theirs[at]!.indexOf(piece, offset);
      while (found < 0 && at < theirs.length - 1) {
        at++;
        offset = 0;
        found = theirs[at]!.indexOf(piece, offset);
      }
      offset = found + piece.length;
      return found >= 0;
    });
  };

  it("shows nothing main hides, through each entry point, and keeps main's lines in the line redactor", () => {
    const worse = bodies.filter(({ text }) => {
      const lines = throughLines(createBoundedLineRedactor, text);
      const mainLines = throughLines(main.createBoundedLineRedactor, text);
      return !shownInside(redactSecrets(text), main.redactSecrets(text)) || !shownInside(redactSecretsTail(text, 4), main.redactSecretsTail(text, 4))
        || !shownInside(lines, mainLines) || lines.split("\n").length !== mainLines.split("\n").length;
    });
    expect(worse).toEqual([]);
    // The bodies exercise both: text main hides something in, and text it shows a cookie of.
    expect(bodies.filter(({ text }) => main.redactSecrets(text) !== text).length).toBeGreaterThan(500);
    expect(bodies.filter((body) => body.planted.some((made) => main.redactSecrets(body.text).includes(made))).length).toBeGreaterThan(500);
  });
  it("shows no planted cookie value of any header, several to a text", () => {
    const shown = headersOnly.filter((body) => [redactSecrets(body.text), throughLines(createBoundedLineRedactor, body.text)].some((out) => body.planted.some((made) => out.includes(made))));
    expect(shown).toEqual([]);
  });
  it("changes on a second pass as seldom as main's redactor does, compact headers apart", () => {
    const changed = (redact: typeof redactSecrets, texts: readonly string[]): string[] => texts.filter((text) => redact(redact(text)) !== redact(text));
    // Compact headers (no blank after the `;`) are apart: main's credential-word rule reads on through one to the next blank.
    const all = [...bodies, ...headersOnly].map((body) => body.text);
    const compact = (text: string): boolean => /;(?:[^\s"]|\\r)/.test(text);
    const spaced = all.filter((text) => !compact(text));
    expect(spaced.length).toBeGreaterThan(1_000);
    expect(changed(redactSecrets, spaced)).toEqual([]);
    expect(changed(main.redactSecrets, spaced)).toEqual([]);
    // What a second pass takes from a compact header is never more than one text in eight here.
    expect(changed(redactSecrets, all).length).toBeLessThan(all.length / 8);
  });
  it("counts a shown piece main hid as a failure (the comparison's own failing direction)", () => {
    expect(shownInside(`a ${V}`, `a ${H}`)).toBe(false);
    expect(shownInside(`a ${H}`, `a ${V}`)).toBe(true);
  });
  it("leaves the rules a caller decides on (redactSecretsWithoutQuotedValues) without the cookie rule", () => {
    expect(redactSecretsWithoutQuotedValues(`Cookie: sid=${V}`)).toBe(`Cookie: sid=${V}`);
  });
});

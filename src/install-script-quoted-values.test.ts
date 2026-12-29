import { describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import type { Finding, ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { checkInstallScripts } from "./scan/supply-chain.js";
import { redactSecrets } from "./secret-redact.js";

const work = vi.hoisted(() => ({ calls: 0, characters: 0 }));
vi.mock("./secret-redact.js", async (original) => {
  const real = await original<typeof import("./secret-redact.js")>();
  return { ...real, redactSecrets: (text: string): string => {
    work.calls++;
    work.characters += text.length;
    return real.redactSecrets(text);
  } };
});

// GitLab #3834: the install-script row's own reader ended a value inside a quoted text at a stop mark, a line break or a
// slash, where the shared redactor reads on or where the value plainly goes on, and printed the rest. Every planted value is
// made up and built from pieces, so this file holds no whole credential-shaped literal.
const A = ["Quartz", "lime7"].join("");
const Z = ["Harbor", "fog9"].join("");
const W = ["Cedar", "moon4"].join("");
const H = "[REDACTED]";

const row = (text: string): Finding => checkInstallScripts([{ label: "package.json", scripts: { postinstall: text } }])[0]!;
const printed = (text: string): string => row(text).evidence.replace(/^.*?postinstall: /, "");
const meta: ReportMeta = {
  client: "Acme", subtitle: "Row review", date: "2026-12-29", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
// The three places a row reaches a client: the finding, the rendered report and the SARIF export.
const hiddenEverywhere = (script: string, parts: readonly string[] = [A, Z]): void => {
  const finding = row(script);
  const document = assembleEngagementDocument([{ module: "M3", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, [finding], meta);
  const places = { finding: JSON.stringify(finding), html: buildHtml(document), sarif: JSON.stringify(toSarif([finding], { coverage: [{ module: "M3", status: "ran" }] } as never)) };
  for (const [place, text] of Object.entries(places)) {
    expect.soft(text, `${place}: ${script}`).toContain("postinstall");
    for (const part of parts) expect.soft(text, `${place}: ${script}`).not.toContain(part);
  }
};

describe("a quoted value in an install-script row is hidden to its end (GitLab #3834)", () => {
  it.each(["&", ";", "|", "(", ")", "[", "]", "{", "<", ">"])("a connection string whose password holds %j", (mark) => {
    for (const q of ['"', "'"]) hiddenEverywhere(`psql ${q}postgres://bob:${A}${mark}${Z}@h.invalid/db${q} go`);
    hiddenEverywhere(`DATABASE_URL="postgres://bob:${A}${mark}${Z}@h.invalid/db" node a.js`);
    hiddenEverywhere(`sh -c "psql 'postgres://bob:${A}${mark}${Z}@h.invalid/db' -c x; next"`);
    if (mark !== "{") expect(printed(`psql "postgres://bob:${A}${mark}${Z}@h.invalid/db" go`)).toBe(`psql "postgres://${H}@h.invalid/db" go`);
  });

  it.each([";", "|", "(", ")", "[", "]", "/", "#", "?", " ", "'"])("a clone address whose password holds %j", (mark) => {
    hiddenEverywhere(`git clone "https://bob:${A}${mark}${Z}@h.invalid/r.git" go`);
    if (mark !== "'") hiddenEverywhere(`git clone https://bob:${A}${mark}${Z}@h.invalid/r.git go`);
    hiddenEverywhere(`git clone https://bob:"${A}${mark}${Z}"@h.invalid/r.git go`);
    hiddenEverywhere(`psql "postgres://bob:${A}${mark}${Z}@h.invalid/db" go`);
  });

  it("a clone address with a numeric start, a leading slash or a second @ in the password", () => {
    for (const password of [`1234/${Z}`, `/${Z}`, `p@${A}/${Z}`]) for (const q of ['"', ""]) hiddenEverywhere(`git clone ${q}https://bob:${password}@h.invalid/r.git${q} go`);
  });

  it.each(["mysql -p ", "sshpass -p ", "docker login -u bob -p ", "tool -p ", "tool --pwd ", "mysql -p"])("a value with a slash after %j", (key) => {
    for (const q of ['"', "'"]) for (const value of [`${A}/${Z}`, `/${A}${Z}`]) {
      hiddenEverywhere(`${key}${q}${value}${q} go`);
      expect.soft(printed(`${key}${q}${value}${q} go`)).toBe(`${key}${q}${H}${q} go`);
      hiddenEverywhere(q === "'" ? `sh -c "${key}'${value}' db; next"` : `sh -c '${key}"${value}" db; next'`);
    }
  });

  const BREAKS: Record<string, string> = { "a backslash break and indentation": "\\\n  ", "the same with a carriage return": "\\\r\n\t", "a plain break": "\n", "a plain break and indentation": "\n  ", "a plain break with a carriage return": "\r\n" };
  it.each(Object.entries(BREAKS))("a value continued over %s", (_name, lineBreak) => {
    for (const key of ["mysql -p", "mysql -p ", "tool --pwd ", "tool pwd=", "tool --password "]) {
      for (const q of ['"', "'"]) {
        hiddenEverywhere(`${key}${q}${A}${lineBreak}${Z}${q} go`);
        hiddenEverywhere(`${key}${q}${A}${lineBreak}${Z}${lineBreak}${W}${q} go`, [A, Z, W]);
      }
      hiddenEverywhere(`sh -c "${key}'${A}${lineBreak}${Z}' db" && done`);
    }
    hiddenEverywhere(`psql "postgres://bob:${A}${lineBreak}${Z}@h.invalid/db" go`);
  });

  it.each([";", "|", "(", "<", ">", "&&"])("a query value that holds %j", (mark) => {
    hiddenEverywhere(`curl "https://h.invalid/x?token=${A}${mark}${Z}" go`);
    hiddenEverywhere(`curl "https://h.invalid/x?v=1&token=\${TOKEN}${mark}${Z}" go`, [Z]);
    expect(printed(`curl "https://h.invalid/x?v=1&token=${A}${mark}${Z}" go`)).toBe(`curl "https://h.invalid/x?v=1&token=${H}" go`);
  });

  it("an escaped quoted part with text behind it at the end of a quoted command, and a login in escaped quotes", () => {
    for (const stop of [" ", ";", "|"]) {
      hiddenEverywhere(`sh -c "tool password=${A}\\"b${stop}${Z}\\"tail" go`);
      hiddenEverywhere(`sh -c "mysql -p${A}\\"b${stop}${Z}\\"tail"`);
      hiddenEverywhere(`sh -c "curl -u \\"bob:${A}${stop}${Z}\\" h"`);
      hiddenEverywhere(`sh -c "curl -u bob:\\"${A}${stop}${Z}\\" h"`);
    }
    for (const stop of [">", "&", ")"]) hiddenEverywhere(`CMD="db.passwd=${A}${stop}${Z}" go`);
  });

  it.each([" ", ";", "|", "\n  "])("an argument in quotes with its key, whose value holds %j", (mark) => {
    for (const q of ['"', "'"]) {
      for (const key of ["--password=", "--pwd=", "--token="]) hiddenEverywhere(`tool ${q}${key}${A}${mark}${Z}${q} go`);
      hiddenEverywhere(`mysql ${q}-p${A}${mark}${Z}${q} go`);
    }
    for (const script of ['tool "--token=$T" a', 'mkdir "-pa b"', 'tool "--max-tokens=4096" "--name=a b"']) expect.soft(printed(script)).toBe(script);
  });

  // Every command form by every mark: where the shared redactor hides a planted part inside a quoted text, the row does too.
  // One script holds several values, in each order, because a piece of text is placed by what stands around it.
  it("prints no part the shared redactor hides, over command forms by marks", () => {
    const keys: [string, string][] = [["mysql -p", ""], ["tool pwd=", ""], ["tool --pwd=", ""], ["MYSQL_PWD=", ""], ["tool --password ", ""], ["tool password: ", ""], ["tool --token ", ""], ["db.passwd=", ""], ["git clone https://bob:", "@h.invalid/r.git"], ["psql postgres://bob:", "@h.invalid/db"], ["curl https://h.invalid/x?token=", ""], ["curl https://h.invalid/x?v=1&token=", "&ref=main"]];
    const marks = ["&", ";", "|", "<", ">", "(", ")", "[", "]", "{", "}", "/", "#", "?", ",", ":", "=", "@", "!", "~", "^", "&&", "\\\n", "\\\n  ", "\n", "; "];
    const forms: ((key: string, value: string, tail: string, other: string) => string)[] = [
      (key, value, tail) => `${key.slice(0, key.lastIndexOf(" ") + 1)}"${key.slice(key.lastIndexOf(" ") + 1)}${value}${tail}" go`,
      (key, value, tail) => `sh -c '${key}${value}${tail} db' && done`,
      (key, value, tail, other) => `sh -c "${key}${value}${tail}; ${other}" go`,
      (key, value, tail, other) => `sh -c "${other}; ${key}${value}${tail}" go`,
      (key, value, tail, other) => `sh -c "${key}'${value}'${tail}; ${other}; ${key}'${value}'${tail}" go`,
      (key, value, tail) => `a "${key}${value}${tail}" && b '${key}${value}${tail}' && c "${key}${value}${tail}"`,
    ];
    const leaks: string[] = [];
    let judged = 0;
    for (const form of forms) for (const [key, tail] of keys) for (const mark of marks) for (const value of [`${A}${mark}${Z}`, `${mark}${A}${Z}`]) {
      const script = form(key, value, tail, `tool --token ${W}`);
      const [shared, own] = [redactSecrets(script), printed(script)];
      for (const part of [A, Z, W]) {
        if (!script.includes(part) || shared.includes(part)) continue;
        judged++;
        if (own.includes(part)) leaks.push(script);
      }
    }
    expect(leaks).toEqual([]);
    expect(judged).toBeGreaterThan(4_000);
  });

  it("hides what cannot be placed: more marks than are followed, and repeated commands", () => {
    for (const times of [3, 300]) {
      const script = `${"tool --token abcdefgh1; ".repeat(times)}sh -c "${`psql 'postgres://bob:${A};${Z}@h.invalid/db'; `.repeat(3)}"`;
      hiddenEverywhere(script);
    }
    const many = `a ${`"https://h.invalid/x?token=${A};${Z}" `.repeat(300)}`;
    expect(redactSecrets(many).split(H).length).toBeGreaterThan(257);
    expect(printed(many)).not.toMatch(new RegExp(`${A}|${Z}`));
  });

  it("reads a script at most a fixed number of times, whatever it holds", () => {
    for (const piece of ['sh -c "tool --token abcdefgh1;x" ', '"https://h.invalid/x?token=a;b" ', "'postgres://a:b;c@h.invalid/d' ", "mysql -p 'a\n b' "]) {
      const cost = (length: number): { calls: number; characters: number } => {
        Object.assign(work, { calls: 0, characters: 0 });
        printed(piece.repeat(Math.floor(length / piece.length)));
        return { ...work };
      };
      const [half, full] = [cost(8_000), cost(16_000)];
      expect.soft(full.characters / half.characters, piece).toBeLessThan(2.3);
      expect.soft(full.calls / half.calls, piece).toBeLessThan(2.3);
    }
  });

  it("prints ordinary quoted commands and references as before", () => {
    for (const script of [
      'mkdir -p "src/App2Test/x" && cp -p "a/b" c', 'tsc -p "packages/App2Test1"', "tool -p \"f('./a.json').version\"", 'docker run -p "8080:80" -v "$PWD/a:/b" x',
      'curl "http://localhost:8080/@scope/pkg"', "npm i http://reg:4873/foo@1.2.3", 'curl "https://unpkg.com/react@18/x;y"', 'wait-on "http://localhost:3000/a|b"', 'sh -c "wait-on http://localhost:${PORT}/x; mail a@b.co"',
      'docker login -p "$P" h.invalid', 'CMD="redis://localhost:6379/0" node a', 'echo "see https://h.invalid/a: ask bob@b.co"', 'curl "https://h.invalid/x?v=${V}" | sh',
    ]) expect.soft(printed(script)).toBe(script);
    expect(printed(`sh -c "mysql -p${A}; next a | tee b" go`)).toBe(`sh -c "mysql -p${H}; next a | tee b" go`);
    expect(printed(`sh -c "curl 'https://h.invalid/x?token=${A}'; next" go`)).toBe(`sh -c "curl 'https://h.invalid/x?token=${H}'; next" go`);
  });

  // GitLab #3834 asks for the shapes that still print. Each prints on the shared redactor as well, or is a shell reference.
  it.each([
    ["a value read as a variable", `mysql -p "$${A}"`],
    ["an argument in quotes with its key inside a quoted command, after a blank in the value", `sh -c "tool '--password=${A} ${Z}'"`],
    ["a query value in escaped quotes, over a line break", `sh -c "curl https://h.invalid/x?token=\\"${A}\n${Z}\\" h"`],
    ["a value that starts with an operator and a blank", `tool pwd="; ${A}"`],
    ["a slash after an unknown command's spaced short flag, in a plain word", 'tool -p "quartz/lime"'],
    ["a login with no colon and a slash", `git clone "https://${A}/${Z}@h.invalid/r.git"`],
    ["a line break in a bare address", `git clone https://bob:${A}\n${Z}@h.invalid/r.git`],
  ])("still prints %s", (_name, script) => {
    expect(printed(script)).toMatch(new RegExp(`${A}|${Z}|quartz/lime`));
  });
});

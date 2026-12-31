import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import type { Finding, ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { checkInstallScripts } from "./scan/supply-chain.js";
import { redactSecrets } from "./secret-redact.js";

// GitLab #3796: the shared redactor marks the first part of a value and stops at a quote mark, an escaped character or a
// line break; the install-script row printed the rest when the key is one its own rule does not read. Every planted value
// is made up and built from pieces, so this file holds no whole credential-shaped literal.
const A = ["Quartz", "lime7"].join("");
const Z = ["Harbor", "fog9"].join("");
const H = "[REDACTED]";

const row = (text: string): Finding => checkInstallScripts([{ label: "package.json", scripts: { postinstall: text } }])[0]!;
const printed = (text: string): string => row(text).evidence.replace(/^.*?postinstall: /, "");
const meta: ReportMeta = {
  client: "Acme", subtitle: "Row review", date: "2026-12-27", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
// The three places a row reaches a client: the finding, the rendered report and the SARIF export.
const delivered = (finding: Finding): Record<"finding" | "html" | "sarif", string> => {
  const document = assembleEngagementDocument([{ module: "M3", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, [finding], meta);
  return { finding: JSON.stringify(finding), html: buildHtml(document), sarif: JSON.stringify(toSarif([finding], { coverage: [{ module: "M3", status: "ran" }] } as never)) };
};

const KEYS = ["mysql -p", "mysql -p ", "tool pwd=", "tool --pwd ", "tool --pwd=", "MYSQL_PWD=", "tool --password:"];
const JOINERS: Record<string, string> = {
  "joined double quotes": `${A}"${Z}"`,
  "joined single quotes": `${A}'${Z}'`,
  "an escaped quote": `${A}\\"${Z}`,
  "an escaped single quote": `${A}\\'${Z}`,
  "an escaped blank": `${A}\\ ${Z}`,
  "an escaped tab": `${A}\\\t${Z}`,
  "a joined dollar-quoted part": `${A}$'${Z}'`,
  "a line break": `${A}\\\n${Z}`,
  "a line break with a carriage return": `${A}\\\r\n${Z}`,
};
// Keys the row's own rule reads, which leaked across a line break only.
const READ_KEYS = ["tool password=", "tool --token ", "tool db.password=", "tool --password: "];

describe("an install-script row hides the rest of a value the shared redactor marks a part of (GitLab #3796)", () => {
  for (const [name, value] of Object.entries(JOINERS)) {
    it.each(name.startsWith("a line break") ? [...KEYS, ...READ_KEYS] : KEYS)(`${name}, after %j`, (key) => {
      const script = `${key}${value} -jar app.jar`;
      expect(redactSecrets(script)).toContain(Z); // the row is the only reader that hides it
      for (const [place, text] of Object.entries(delivered(row(script)))) for (const part of [A, Z]) expect.soft(text, place).not.toContain(part);
      expect(printed(script)).toMatch(/^[^[]*\[REDACTED\](?:\\\r?\n\[REDACTED\])? -jar app\.jar$/);
    });
  }

  // The shared redactor hides these whole and the row printed them.
  it.each(["mysql -p", "tool -p", "tool --pwd"])("a quoted value after %s and a blank", (flag) => {
    for (const q of ['"', "'"]) {
      for (const [place, text] of Object.entries(delivered(row(`${flag} ${q}${A}${q} go`)))) expect.soft(text, place).not.toContain(A);
      expect(printed(`${flag} ${q}${A}${q} go`)).toBe(`${flag} ${q}${H}${q} go`);
    }
  });

  it("inside a quoted command, up to the end of that command's word", () => {
    expect(printed(`sh -c "mysql -p${A}'${Z}' db" && done`)).toBe(`sh -c "mysql -p${H} db" && done`);
    expect(printed(`CMD="mysql -p${A}\\"${Z}\\" db" run`)).toBe(`CMD="mysql -p${H} db" run`);
    expect(printed(`sh -c "mysql -p${A}\\"b c${Z}\\" db" run`)).toBe(`sh -c "mysql -p${H} db" run`);
    expect(printed(`CMD="tool pwd=${A}\\\r\n${Z} go" run`)).toBe(`CMD="tool pwd=${H} go" run`);
    expect(printed(`echo "$(curl https://bob:${A}"${Z}"@h.invalid/r) y"`)).not.toMatch(new RegExp(`${A}|${Z}`));
  });

  // Review round 1 of PR 418: rows that printed what the row's own reading already hid, and the tail of a quoted part.
  const W = ["Cedar", "moon4"].join("");
  const hiddenIn = (script: string, parts: string[]): void => {
    for (const [place, text] of Object.entries(delivered(row(script)))) for (const part of parts) expect.soft(text, `${place}: ${script}`).not.toContain(part);
  };

  it.each([";", " ; ", "&&", " && "])("two credentials in one quoted command, joined by %j", (operator) => {
    for (const shell of ["sh -c ", "CMD="]) for (const own of ["'", '\\"']) for (const after of ["", " && done"]) {
      hiddenIn(`${shell}"mysql -p${own}${A}${own}${operator}tool --password="${Z}""${after}`, [A, Z]);
      hiddenIn(`${shell}"mysql -p${own}${A}${own} db${operator}tool --password "${Z}""${after}`, [A, Z]);
    }
    expect(printed(`sh -c "mysql -p'${A}'${operator}tool --password="${Z}"" && done`)).toBe(`sh -c "mysql -p'${H}'${operator}tool --password=${H} && done`);
  });

  it.each([" ", "(", ")", ";", "|", "&", "\n  "])("a value with a backslash and a quote mark in a quoted assignment, then %j", (stop) => {
    for (const key of ["tool --token ", "tool --secret ", "tool password=", "export API_KEY="]) {
      hiddenIn(`CMD="${key}${A}\\'${Z}${stop}${W}" run`, [A, Z, W]);
      expect.soft(printed(`CMD="${key}${A}\\'${Z}${stop}${W}" run`)).toBe(`CMD="${key}${H}" run`);
    }
  });

  it("a header in a here-string, its value split by a line break", () => {
    for (const scheme of ["Bearer", "Basic"]) for (const lineBreak of ["\\\n", "\\\r\n"]) {
      hiddenIn(`cat <<< "curl -H 'Authorization: ${scheme} $"${A}${lineBreak}${Z}"' h"`, [A, Z]);
      hiddenIn(`cat <<< 'curl -H "Authorization: ${scheme} $"${A}${lineBreak}${Z}"" h'`, [A, Z]);
    }
  });

  it.each([",", ":", "\\n"])("the next value, whose key follows a hidden value and %j", (joiner) => {
    for (const quote of ['"', "'"]) for (const flag of ["--token", "--password"]) for (const value of ["zebra", Z]) {
      hiddenIn(`mysql -p${quote}${A}${quote}${joiner}${flag} ${value} go`, [A, value]);
      expect.soft(printed(`mysql -p${quote}${A}${quote}${joiner}${flag} ${value} go`)).toBe(`mysql -p${quote}${H}${quote} ${H} go`);
    }
  });

  it.each(["password:", "token:", "--password"])("the next value, whose key %j follows a hidden value and a line break", (key) => {
    for (const lead of ["mysql -p", "tool pwd="]) for (const lineBreak of ["\\\n", "\\\r\n"]) {
      hiddenIn(`${lead}${A}${lineBreak}${key} zebra go`, [A, "zebra"]);
      expect.soft(printed(`${lead}${A}${lineBreak}${key} zebra go`)).toBe(`${lead}${H}${lineBreak}${H} ${H} go`);
    }
  });

  it.each([" ", ";", "|", "&", "(", ")", "<", ">"])("the rest of a joined quoted part that holds %j", (stop) => {
    for (const key of KEYS) for (const [open, close] of [['"', '"'], ["'", "'"], ["$'", "'"]]) {
      hiddenIn(`${key}${A}${open}x${stop}${Z}${close} go`, [A, Z]);
      expect.soft(printed(`${key}${A}${open}x${stop}${Z}${close} go`)).toBe(`${key}${H} ${key.endsWith("--password:") ? H : "go"}`); // main hides the word after that key too
    }
    hiddenIn(`sh -c "mysql -p${A}'x${stop}${Z}' db" && done`, [A, Z]);
    expect(printed(`sh -c "mysql -p${A}'x${stop}${Z}' db" && done`)).toBe(`sh -c "mysql -p${H} db" && done`);
    for (const shell of ["sh -c ", "CMD="]) for (const key of [...KEYS, "tool --token "]) {
      hiddenIn(`${shell}"cd a && ${key}${A}\\"x${stop}${Z}\\" db" && ${shell}"${key}${A}\\"x${stop}${Z}\\""`, [A, Z]);
      hiddenIn(`${shell}"cd a && ${key}\\"${A}${stop}${Z}\\" db" && ${shell}"${key}\\"${A}${stop}${Z}\\""`, [A, Z]);
    }
    for (const rest of [" db", ""]) expect(printed(`sh -c "mysql -p\\"${A}${stop}${Z}\\"${rest}" && done`)).toBe(`sh -c "mysql -p\\"${H}\\"${rest}" && done`);
  });

  it("prints ordinary scripts, and what follows a value in a JSON text or a program, as before", () => {
    for (const script of [
      "docker run -p 8080:80 x", 'docker run -p "8080:80" x', "mkdir -p a/b && tsc -p tsconfig.json", 'mkdir -p "dist/a b"', "cp -p 'a.txt' b", "tool -p '1 + 1'",
      "tool -p \"f('./a.json').version\"", 'sh -c "tool a && tool --flag \'b c\'; tool d" && done', "CMD=\"tool a | tool b & tool (c)\" run", 'PWD="$PWD" node a', 'cd "$PWD/x"', "tool config set '//h.invalid/:_authToken' '${NPM_TOKEN}'", "tool a \\\n  --flag b",
    ]) expect.soft(printed(script)).toBe(script);
    expect(printed(`curl -d '{"pwd":"${A}","user":"bob"}' h`)).toBe(`curl -d '{"pwd":"${H}","user":"bob"}' h`);
    expect(printed(`node -e "f({pwd:'${A}',user:'bob'})"`)).toBe(`node -e "f({pwd:'${H}',user:'bob'})"`);
    expect(printed(`mysql -p${A} db && node b.js`)).toBe(`mysql -p${H} db && node b.js`);
  });
});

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

  it("prints ordinary scripts, and what follows a value in a JSON text or a program, as before", () => {
    for (const script of [
      "docker run -p 8080:80 x", 'docker run -p "8080:80" x', "mkdir -p a/b && tsc -p tsconfig.json", 'mkdir -p "dist/a b"', "cp -p 'a.txt' b", "tool -p '1 + 1'",
      "tool -p \"f('./a.json').version\"", 'PWD="$PWD" node a', 'cd "$PWD/x"', "tool config set '//h.invalid/:_authToken' '${NPM_TOKEN}'", "tool a \\\n  --flag b",
    ]) expect.soft(printed(script)).toBe(script);
    expect(printed(`curl -d '{"pwd":"${A}","user":"bob"}' h`)).toBe(`curl -d '{"pwd":"${H}","user":"bob"}' h`);
    expect(printed(`node -e "f({pwd:'${A}',user:'bob'})"`)).toBe(`node -e "f({pwd:'${H}',user:'bob'})"`);
    expect(printed(`mysql -p${A} db && node b.js`)).toBe(`mysql -p${H} db && node b.js`);
  });
});

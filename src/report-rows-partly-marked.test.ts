import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import type { Finding, ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import { declaredSpecForReport, lockfileSourceForReport } from "./sbom.js";
import { curatedDeclarationDisclosure } from "./scan/dependencies.js";
import { checkInstallScripts } from "./scan/supply-chain.js";
import { redactSecrets } from "./secret-redact.js";

// GitLab #3702: the install-script and package-source rows read text the shared redactor has marked, or mask text before it
// reads it, and printed a part of a credential the two rules together hide. Every planted value is made up and built from
// pieces, so this file holds no whole credential-shaped literal.
const A = ["Quartz", "lime7"].join("");
const Z = ["Harbor", "fog"].join("");
const H = "[REDACTED]";
const USER = ["svc", "user"].join("");
const NESTED = `${USER}:${A}pw@inner.invalid/repo.git`;

const scriptRow = (text: string): string => checkInstallScripts([{ label: "package.json", scripts: { postinstall: text } }])[0]!.evidence.replace(/^.*?postinstall: /, "");
const meta: ReportMeta = {
  client: "Acme", subtitle: "Row review", date: "2026-12-26", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};
// The three places a row reaches a client: the findings document, the rendered report and the SARIF export.
const delivered = (findings: Finding[]): Record<"findings" | "html" | "sarif", string> => {
  const document = assembleEngagementDocument([{ module: "M3", status: "ran", detail: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, meta);
  return { findings: JSON.stringify(document), html: buildHtml(document), sarif: JSON.stringify(toSarif(findings, { coverage: [{ module: "M3", status: "ran" }] } as never)) };
};

const JOINED: [string, string][] = [
  ["joined double quotes", `${A}"${Z}"`], ["joined single quotes", `${A}'${Z}'`], ["an escaped quote", `${A}\\"${Z}`], ["an escaped blank", `${A}\\ ${Z}`],
  ["an escaped single quote", `${A}\\'${Z}`], ["a joined dollar-quoted part", `${A}$'${Z}'`],
];
const ATTACHED = ["passwd=", "password=", "PASSWD=", "token=", "db.password=", "db.secret=", "-Ddb.password=", "-Dapp.password=", "--db.password=", "--passwd=", "--password=", "password:"];
const SPACED = ["--passwd ", "--password ", "--token ", "password ", "password: "];

describe("an install-script row hides the whole value the shared redactor marked a part of (GitLab #3702)", () => {
  it.each(JOINED)("%s", (_name, value) => {
    for (const key of [...ATTACHED, ...SPACED]) {
      const script = `tool ${key}${value} -jar app.jar`;
      // The shared redactor hides the first part and prints the second: the row is the only reader that hides it.
      expect(redactSecrets(script), key).toContain(Z);
      expect(scriptRow(script), key).toBe(`tool ${key}${H} -jar app.jar`);
    }
  });

  it.each(JOINED)("%s, inside a quoted command and after a user name", (_name, value) => {
    const inner = value.replaceAll('"', "'");
    expect(scriptRow(`sh -c "tool password=${inner}" && done`)).toBe(`sh -c "tool password=${H}" && done`);
    expect(scriptRow(`curl -u bob:${value} https://host.invalid/x`)).toBe(`curl -u bob:${H} https://host.invalid/x`);
  });

  it("reaches the findings document, the report and the SARIF export hidden", () => {
    const scripts = JOINED.flatMap(([, value]) => [...ATTACHED, ...SPACED].map((key) => `tool ${key}${value} -jar app.jar`));
    const findings = scripts.flatMap((script, i) => checkInstallScripts([{ label: "package.json", scripts: { postinstall: script } }], `-${i}`));
    expect(findings).toHaveLength(scripts.length);
    for (const [name, text] of Object.entries(delivered(findings))) {
      expect(text, name).toContain("tool passwd=");
      for (const value of [A, Z]) expect(text, name).not.toContain(value);
    }
  });

  it("prints the rows it printed before", () => {
    for (const script of [
      "node-gyp rebuild", "prisma generate && node build.js", "PASSWORD=$DB_PASSWORD node migrate.js", "mvn -Ddb.password=${DB_PASS} install", "docker login -u $USER -p $PASS registry.example.invalid",
      "tool --timeout 30 --name app", `tool name=${A}"${Z}" run`, "node tools/check.js --token-file .npm-token",
    ]) expect(scriptRow(script)).toBe(script);
    expect(scriptRow(`tool password=${A} run`)).toBe(`tool password=${H} run`);
    expect(scriptRow(`tool password="${A}" run`)).toBe(`tool password="${H}" run`);
    expect(scriptRow(`tool --token ${H} run`)).toBe(`tool --token ${H} run`);
    expect(scriptRow(`curl -H "Authorization: Bearer $TOKEN" https://host.invalid/x`)).toBe(`curl -H "Authorization: Bearer $TOKEN" https://host.invalid/x`);
  });
});

const OUTER = ["git+https://host.invalid/org/", "https://host.invalid/org/", "git+ssh://git@host.invalid/org/", "git://host.invalid/org/", "file:../org/"];
const KEYS = ["passwd", "password", "token", "pwd", "secret", "api_key", "db.password", "PASSWORD"];

describe("a package-source row hides the user name and password of an address written inside its path (GitLab #3702)", () => {
  it.each(["+", ",", ";", ""])("joined to a credential word's segment by %j", (join) => {
    for (const outer of OUTER) for (const key of KEYS) for (const sep of ["=", ":"]) for (const scheme of ["https:", "ssh:", "git:", ""]) {
      const source = `${outer}${key}${sep}${Z}x${join}${scheme}//${NESTED}`;
      for (const [route, print] of [["declared", declaredSpecForReport], ["lockfile", lockfileSourceForReport]] as const) {
        const row = print(source);
        for (const hidden of [USER, A]) expect(row, `${route} ${source}`).not.toContain(hidden);
        expect(print(row), `${route}, printed again`).toBe(row);
      }
    }
  });

  // The printed row is cut at 160 characters and keeps printable ASCII only; the row is judged before either.
  it("where the address crosses the cut of the printed row", () => {
    for (let segments = 0; segments <= 40; segments++) for (const outer of ["git+https://host.invalid/", "https://host.invalid/", "file:../"]) {
      const source = `${outer}${"abcd/".repeat(segments)}passwd=${Z}x+https://${NESTED}`;
      for (const print of [declaredSpecForReport, lockfileSourceForReport]) {
        const row = print(source);
        for (const hidden of [USER, USER.slice(0, 4), A.slice(0, 4)]) expect(row, `${segments} ${outer}`).not.toContain(hidden);
      }
    }
  });

  it("where the user name or the value holds a letter the printed row drops", () => {
    for (const outer of OUTER) for (const [user, value] of [[USER, `${A.slice(0, 5)}\u00e9${A.slice(5)}pw`], [`${USER.slice(0, 3)}\u00fc${USER.slice(3)}`, `${A}pw`], [USER, `${A}\u200bpw`]] as const) {
      const source = `${outer}passwd=${Z}x+https://${user}:${value}@inner.invalid/repo.git`;
      for (const print of [declaredSpecForReport, lockfileSourceForReport]) {
        const row = print(source);
        for (const hidden of [USER, USER.slice(3), A, A.slice(0, 5), A.slice(5)]) expect(row, source).not.toContain(hidden);
      }
    }
  });

  it("after a vendor-shaped key in the same segment", () => {
    const key = ["ghp_", "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5"].join("");
    const row = lockfileSourceForReport(`git+https://host.invalid/org/${key}+https://${NESTED}`);
    for (const hidden of [USER, A, key]) expect(row).not.toContain(hidden);
  });

  it("reaches the findings document, the report and the SARIF export hidden", () => {
    const sources = OUTER.flatMap((outer) => KEYS.map((key) => `${outer}${key}=${Z}x+https://${NESTED}`));
    const findings = curatedDeclarationDisclosure(sources.map((specifier, i) => ({ manifest: `packages/p${i}/package.json`, lockfile: "package-lock.json", name: "next", specifier, why: "records no copy of it", remedy: "run the install again" })));
    expect(findings).toHaveLength(1);
    for (const [name, text] of Object.entries(delivered(findings))) {
      expect(text, name).toContain("packages/p0/package.json declares next as");
      for (const value of [USER, A]) expect(text, name).not.toContain(value);
    }
  });

  it("prints the rows it printed before", () => {
    const T = "redacted";
    for (const [source, row] of [
      ["git+https://host.invalid/org/repo.git", "https://host.invalid/org/repo.git"],
      ["https://deploy:" + A + "@host.invalid/org/repo.git", "https://host.invalid/org/repo.git"],
      ["https://registry.invalid/x/token=" + Z + "9/pkg-1.0.0.tgz", "https://registry.invalid/…/pkg-1.0.0.tgz"],
      ["git+https://host.invalid/org/token=left-pad/left-pad.git", `https://host.invalid/org/${T}/left-pad.git`],
      // The address stands in segments of its own, so the redactor's pass over the row knows it.
      [`https://host.invalid/org/passwd=${Z}x/https://${NESTED}`, `https://host.invalid/org/passwd=${Z}x/https://${H}@inner.invalid/repo.git`],
      ["git+ssh://git@host.invalid/org/mirror/ssh://git@inner.invalid/repo.git", `ssh://host.invalid/org/mirror/ssh://${H}@inner.invalid/repo.git`],
      ["file:../packages/ui-kit", "file:../packages/ui-kit"],
    ] as const) {
      expect(lockfileSourceForReport(source), source).toBe(row);
      expect(lockfileSourceForReport(row), `${source}, printed again`).toBe(row);
    }
  });
});

import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { runAudit } from "./audit-runner.js";
import { redactDependencyRange } from "./findings.js";
import { clientFailureExcerpt, detectDryRunFailure } from "./mutation-scan.js";
import { declaredSpecForReport, lockfileSourceForReport, maskSourceTokens } from "./sbom.js";
import { clientFailureText } from "./scan/semgrep.js";
import { checkInstallScripts } from "./scan/supply-chain.js";
import { redactSecrets } from "./secret-redact.js";
import { stubRunReceipt } from "./stub-check.js";
import { relativizeRunPaths } from "./terminal-text.js";

// GitLab #2100: the install-script and lockfile-source rows decide what else to hide from the shared redactor's output, so a
// value it newly hides must not make them print what they hid before. The same callers are read a second time over main
// 632be6b1e's redactor, pinned byte for byte. Every planted value is made up.
type Callers = Record<"script" | "declared" | "lockfile" | "tokens" | "range", (text: string) => string>;
const callers = (check: typeof checkInstallScripts, sbom: { declaredSpecForReport: typeof declaredSpecForReport; lockfileSourceForReport: typeof lockfileSourceForReport; maskSourceTokens: typeof maskSourceTokens }, range: typeof redactDependencyRange): Callers => ({
  script: (text) => check([{ label: "package.json", scripts: { postinstall: text } }])[0]!.evidence.replace(/^.*?postinstall: /, ""),
  declared: sbom.declaredSpecForReport,
  lockfile: sbom.lockfileSourceForReport,
  tokens: (text) => sbom.maskSourceTokens(text),
  range,
});
const now = callers(checkInstallScripts, { declaredSpecForReport, lockfileSourceForReport, maskSourceTokens }, redactDependencyRange);
let main: Callers;
const mainDir = mkdtempSync(join(tmpdir(), "harvey-report-rows-main-"));
beforeAll(async () => {
  const bytes = readFileSync(fileURLToPath(new URL("./__fixtures__/secret-redact-main-632be6b1e/secret-redact.ts.pinned", import.meta.url)));
  expect(createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex")).toBe("d0119683d6433c9b33863f3b36c005973432b855");
  writeFileSync(join(mainDir, "secret-redact.ts"), bytes);
  const pinned = (await import(join(mainDir, "secret-redact.ts"))) as Record<string, unknown>;
  vi.resetModules();
  vi.doMock("./secret-redact.js", () => ({ ...pinned, hideDottedPasswdAfter: (build: () => string) => build(), hideDottedPasswdUntilStable: (text: string, print: (text: string) => string) => print(text), readingScript: (_script: string, read: () => string) => read(), shellArguments: () => [] }));
  const sbom = await import("./sbom.js");
  main = callers((await import("./scan/supply-chain.js")).checkInstallScripts, sbom, (await import("./findings.js")).redactDependencyRange);
  vi.doUnmock("./secret-redact.js");
});
afterAll(() => {
  rmSync(mainDir, { recursive: true, force: true });
});

const A = ["Quartz", "lime7"].join("");
const Z = ["Harbor", "fog"].join("");
const H = "[REDACTED]";
// The values of which a row shows any four characters together.
const shownParts = (printed: string, values: readonly string[]): string[] =>
  values.filter((value) => Array.from({ length: value.length - 3 }, (_, i) => value.slice(i, i + 4)).some((part) => printed.includes(part)));
const NESTED = `https://svcuser:${A}pw@inner.invalid/repo.git`;

describe("an install-script row hides the whole value of a dotted key (GitLab #2100)", () => {
  it.each([
    ["joined double quotes", `${A}"${Z}"`], ["joined single quotes", `${A}'${Z}'`], ["an escaped quote", `${A}\\"${Z}`], ["an escaped blank", `${A}\\ ${Z}`],
    ["a joined part that starts with !", `${A}'!${Z}'`], ["a joined part that starts with &", `${A}'&${Z}'`], ["a joined part that starts with a blank", `${A}" ${Z}"`],
  ])("%s", (_name, value) => {
    for (const key of ["-Ddb.passwd", "-Dapp.db.userpasswd", "--spring.datasource.passwd"]) {
      const script = `java ${key}=${value} -jar app.jar`;
      expect(now.script(script)).toBe(`java ${key}=${H} -jar app.jar`);
      expect(now.script(script)).toBe(main.script(script));
    }
  });
});

describe("a source row hides the user information of an address after a dotted key (GitLab #2100)", () => {
  it.each(["+", ",", "/"])("joined by %j", (join) => {
    for (const key of ["db.passwd", "app.db.pwd"]) for (const sep of ["=", ":"]) {
      const source = `git+https://host.invalid/org/${key}${sep}${A}x${join}${NESTED}`;
      for (const route of ["declared", "lockfile", "range"] as const) {
        const row = now[route](source);
        expect(main[route](source), route).not.toContain("svcuser");
        for (const hidden of ["svcuser", A]) expect(row, route).not.toContain(hidden);
        expect(row, route).toContain(route === "range" ? "[redacted embedded dependency URL]" : "//host.invalid/");
        expect(now[route](row), `${route}, printed again`).toBe(row);
      }
    }
  });
});

describe("a dependency range with a blank after the separator and an empty query (GitLab #2100)", () => {
  it.each(["=", ":"])("%j", (sep) => {
    for (const key of ["db.passwd", "app.db.pwd"]) for (const gap of [" ", "  ", "\t"]) {
      const range = `https://host.invalid/${Z}/org/${key}${sep}${gap}${A}x/repo?`;
      const row = now.range(range);
      expect(row).not.toContain(A);
      expect(shownParts(row, [Z, A])).toEqual(shownParts(main.range(range), [Z, A]));
      expect(now.range(row)).toBe(row);
    }
  });
});

describe("a lockfile source a hidden value turns into another kind (GitLab #2100)", () => {
  it("prints again unchanged", () => {
    const row = now.lockfile(`file:../a/b/db.passwd:\tJnbzssngjBPNQ%22Authorization:  Lzdtwsbkhd6TRform.name="Qhpkwrcvrv'`);
    expect(now.lockfile(row)).toBe(row);
  });
});

// A folder whose names hold blanks: hidden up to the first blank, it would leave the names after it where main writes a placeholder.
describe("a client text names no part of the audited folder after a dotted key (GitLab #2100)", () => {
  const FOLDERS = ["/data7/Quill Orchard/Maple Lantern", "/home/user7/Quill Orchard/Maple Lantern"];
  const builders: [string, (message: string, folder: string) => string | Promise<string>][] = [
    ["a probe that failed", async (message, folder) => {
      const crash = () => { throw new Error(message); };
      const run = await runAudit(AUDIT_MODULES.map((module) => ({ module, producers: [], run: crash })), { targetDir: folder, env: { connected: false }, exists: () => false } as unknown as Parameters<typeof runAudit>[1]);
      return run.recorded.find((row) => row.module === "M4")!.reason!;
    }],
    ["a semgrep failure", (message, folder) => clientFailureText(message, folder)],
    ["a mutation scan step that failed", (message, folder) => clientFailureExcerpt(message, 600, [folder])],
    ["a failed dry run", (message, folder) => detectDryRunFailure(`There were failed tests in the initial test run.\n✖ ${message}`, (detail) => relativizeRunPaths(detail, folder)).detail!],
  ];
  it.each(builders)("%s", async (_name, build) => {
    for (const folder of FOLDERS) for (const key of ["nginx.htpasswd", "db.passwd"]) for (const sep of [": ", ":", "=", " = "]) {
      const text = await build(`cannot read ${key}${sep}${folder}/conf/users`, folder);
      for (const name of ["Quill", "Orchard", "Maple", "Lantern", "user7"]) expect(text, `${key}${sep}`).not.toContain(name);
      const secret = await build(`refused ${key}${sep}${A}x at ${folder}/conf/users`, folder);
      expect(secret).not.toContain(A);
      expect(secret).toContain("<target>/conf/users");
    }
  });
});

describe("a failing suite's tail keeps the label its second redaction reads (GitLab #2100)", () => {
  it("a value on the next line, which the second pass hides on main", () => {
    const stderr = `log conf/x.userpasswd="""${A}b more db.password="""/data7/Quill\nlog error:= ${Z}9 more`;
    const tail = stubRunReceipt({ status: 1, signal: null, stderr }).stderrTail!;
    for (const value of [A, Z]) expect(redactSecrets(tail)).not.toContain(value);
  });
  it("a value on the line after its key", () => {
    const stderr = `Error: nginx.htpasswd:\n  F9jmqjsg)passwd\\": \\"${A}x\nnext db_passwd:= ${Z}9"`;
    const tail = stubRunReceipt({ status: 1, signal: null, stderr }).stderrTail!;
    for (const value of [A, Z, "F9jmqjsg"]) expect(tail).not.toContain(value);
  });
});

describe("a cut that drops a dotted key hides its value (GitLab #2100)", () => {
  it.each(["db.passwd", "a.b.pwd", "db_passwd"])("%s, in the text of a mutation scan step that failed", (key) => {
    // From a cut inside the key to one inside the value.
    for (let rest = 170; rest <= 200; rest++) {
      const excerpt = clientFailureExcerpt(`refused ${key}=${A}x7${Z}${" kept".repeat(60).slice(0, rest)}`, 200, []);
      for (let at = 0; at + 5 <= A.length; at++) expect(excerpt, `${rest}`).not.toContain(A.slice(at, at + 5));
      expect(excerpt, `${rest}`).not.toContain(Z);
    }
  });
});

describe("a failure excerpt redacted again in the audit (GitLab #2100)", () => {
  it.each([
    ["a label inside a hidden value", `a.userPwd:";,${A}xx at token=";,${Z}s lantern quayside`],
    ["a last value the quoting sentence completes", `open conf/x.userpasswd: '+${A}xx at log app.db.pwd: 'Harbor7`],
  ])("%s", (_name, message) => {
    const note = redactSecrets(`was not compared: ${clientFailureExcerpt(message, 600, [])}. Rerun it.`);
    for (const word of [A, Z, "Harbor7", "lantern", "quayside"]) expect(note).not.toContain(word);
  });
});

describe("no report row prints what main's redactor made it hide (GitLab #2100)", () => {
  let seed = 361;
  const rand = (n: number): number => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % n;
  };
  const pick = <T,>(items: readonly T[]): T => items[rand(items.length)]!;
  const LOWER = "bcdfghjkmnpqrstvwz";
  const letters = (n: number): string => Array.from({ length: n }, () => LOWER[rand(LOWER.length)]).join("");
  const KEYS = ["db.passwd", "app.db.pwd", "spring.datasource.passwd", "x.y_passwd", "passwd", "password", "token", "db.password", "db.host", "form.name"];
  interface Row { text: string; values: string[] }
  const row = (build: (value: () => string) => string): Row => {
    const values: string[] = [];
    const text = build(() => {
      values.push(`${letters(1).toUpperCase()}${letters(4 + rand(8))}${pick(["", "7", "2", "9"])}${letters(rand(4))}`);
      return values.at(-1)!;
    });
    return { text, values };
  };
  const times = (n: number, make: () => string): string => Array.from({ length: n }, make).join("");
  const script = (): Row => row((value) => pick(["java ", "", "cat <<EOF > f\n", "npm ci && ", "sh -c \"", "curl https://h.invalid/a "]) + times(1 + rand(2), () =>
    pick(["", "-D", "--", "export ", "-H ", "-H'", "\"", "'", "echo ", "$'", "'-D"]) + pick(KEYS) + pick(["=", ":", "= ", ": ", " = ", "\":\"", "=\"", "='", " ", "=\"\"\"", "=\\\""]) + value() +
    times(rand(3), () => pick(["\"", "'", "\\\"", "\\'", "\\ ", "'!", "'&", "\" ", "+", ",", ";", "$X", "`", "\\n", "\n  ", "=", ":", "&&", " "]) + (rand(5) > 0 ? value() : "")) +
    pick(["", "\"", "'", " -jar app.jar", " && npm ci", "\nEOF\n"]) + " "));
  const source = (): Row => row((value) => pick(["git+https://host.invalid/", "https://host.invalid/", "git+ssh://git@host.invalid/", "github:o/", "file:../"]) + pick(["", "org/", "a/b/"]) +
    times(1 + rand(3), () => pick(KEYS) + pick(["=", ":", "%3D", "/", "=\""]) + pick(["", "", " ", "  ", "\t"]) + value() + pick(["/", "+", ",", ";", "", "'", "\"", "@", "//"])) +
    (rand(3) > 0 ? `${pick(["https://", "http://", "ssh://", "git+https://", "//"])}${pick(["user:", "", ":"])}${value()}@inner.invalid/${pick(["repo.git", "r", "a.tgz"])}` : "") + pick(["", "", "?", "#", "?#"]));

  it.each([["script", script], ["declared", source], ["lockfile", source], ["tokens", source], ["range", source]] as const)("%s", (route, make) => {
    let hiddenByMain = 0, hiddenOnlyNow = 0;
    const wrong: string[] = [];
    for (let i = 0; i < 4_000; i++) {
      const { text, values } = make();
      const before = shownParts(main[route](text), values), after = shownParts(now[route](text), values);
      hiddenByMain += values.length - before.length;
      hiddenOnlyNow += before.filter((value) => !after.includes(value)).length;
      if (after.some((value) => !before.includes(value))) wrong.push(`${JSON.stringify(text)}: ${main[route](text)} -> ${now[route](text)}`);
    }
    expect(hiddenByMain).toBeGreaterThan(1_000);
    expect(hiddenOnlyNow).toBeGreaterThan(0);
    expect(wrong.length, wrong.slice(0, 5).join("\n")).toBe(0);
  });
});

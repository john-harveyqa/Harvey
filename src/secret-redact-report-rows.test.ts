import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { redactDependencyRange } from "./findings.js";
import { declaredSpecForReport, lockfileSourceForReport, maskSourceTokens } from "./sbom.js";
import { checkInstallScripts } from "./scan/supply-chain.js";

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
  vi.doMock("./secret-redact.js", () => ({ ...pinned, hideDottedPasswdAfter: (build: () => string) => build() }));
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
    times(1 + rand(3), () => pick(KEYS) + pick(["=", ":", "%3D", "/", "=\""]) + value() + pick(["/", "+", ",", ";", "", "'", "\"", "@", "//"])) +
    (rand(3) > 0 ? `${pick(["https://", "http://", "ssh://", "git+https://", "//"])}${pick(["user:", "", ":"])}${value()}@inner.invalid/${pick(["repo.git", "r", "a.tgz"])}` : ""));
  // The values of which a row shows any four characters together.
  const shown = (printed: string, values: readonly string[]): string[] =>
    values.filter((value) => Array.from({ length: value.length - 3 }, (_, i) => value.slice(i, i + 4)).some((part) => printed.includes(part)));

  it.each([["script", script], ["declared", source], ["lockfile", source], ["tokens", source], ["range", source]] as const)("%s", (route, make) => {
    let hiddenByMain = 0, hiddenOnlyNow = 0;
    const wrong: string[] = [];
    for (let i = 0; i < 4_000; i++) {
      const { text, values } = make();
      const before = shown(main[route](text), values), after = shown(now[route](text), values);
      hiddenByMain += values.length - before.length;
      hiddenOnlyNow += before.filter((value) => !after.includes(value)).length;
      if (after.some((value) => !before.includes(value))) wrong.push(`${JSON.stringify(text)}: ${main[route](text)} -> ${now[route](text)}`);
    }
    expect(hiddenByMain).toBeGreaterThan(1_000);
    expect(hiddenOnlyNow).toBeGreaterThan(0);
    expect(wrong.length, wrong.slice(0, 5).join("\n")).toBe(0);
  });
});

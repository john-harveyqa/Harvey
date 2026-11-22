// GitLab #1889 — `next dev` as the production service. Two Semgrep rules cover the spellings: the PM2
// process-file rule (a JS object) and the regex rule for the text entry points. The regex half is run
// here against each spelling and its `next start` twin on every light run; the whole pair is also run
// through the real binary when HARVEY_SEMGREP_LIVE_TESTS=1 (the gate semgrep.test.ts uses for its live
// controls), which is the half that reads the PM2 rule's patterns. The Dockerfile spelling reports under
// the regex rule's id but is decided in code by build stage (runNextDevDockerfilePass, MR !295 findings
// 295-R2-1 and 295-R2-2); its cases run on every light run.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { execSemgrep, parseSemgrepFindings, runNextDevDockerfilePass } from "./semgrep.js";

const HEADERS = fileURLToPath(new URL("./rules/semgrep/headers.yml", import.meta.url));
const COMMAND_RULE = "harvey-next-dev-production-command";
const PM2_RULE = "harvey-next-dev-pm2-production";

interface YamlRule {
  id: string;
  "pattern-regex"?: string;
  message?: string;
}

const rules = (parse(readFileSync(HEADERS, "utf8")) as { rules: YamlRule[] }).rules;
const commandRegex = (() => {
  const source = rules.find((r) => r.id === COMMAND_RULE)?.["pattern-regex"];
  if (!source) throw new Error(`${COMMAND_RULE} has no pattern-regex in ${HEADERS}`);
  // Semgrep reads PCRE; the only construct here that JS spells differently is the leading (?m).
  return new RegExp(source.replace(/^\(\?m\)/, ""), "m");
})();

const PACKAGE = (scripts: Record<string, string>) => JSON.stringify({ name: "web", scripts }, null, 2);

// [description, file text, whether the production-command rule reports it]
const COMMAND_CASES: [string, string, boolean][] = [
  ["Procfile web process", "web: next dev -p $PORT\n", true],
  ["Procfile next start twin", "web: next start -p $PORT\n", false],
  ["package.json start script", PACKAGE({ dev: "next dev", start: "next dev -p 3000" }), true],
  ["package.json serve script", PACKAGE({ serve: "npx next dev" }), true],
  ["package.json dev script alone is where next dev belongs", PACKAGE({ dev: "next dev", build: "next build", start: "next start" }), false],
  ["package.json start next start twin", PACKAGE({ start: "next start" }), false],
  ["compose command string", "services:\n  web:\n    command: npx next dev -p 3000\n", true],
  ["compose command list", 'services:\n  web:\n    command: ["next", "dev"]\n', true],
  ["compose next start twin", 'services:\n  web:\n    command: ["next", "start"]\n', false],
  ["Procfile next and dev on different lines", "web: npx next\ndev -p 3000\n", false],
  ["a Dockerfile instruction is not one of this regex's shapes (the Dockerfile pass reads it)", 'FROM node:24.22.1-slim\nCMD ["npx", "next", "dev"]\n', false],
];

describe("harvey-next-dev-production-command regex (GitLab #1889)", () => {
  for (const [name, text, reported] of COMMAND_CASES) {
    it(`${reported ? "reports" : "stays silent on"}: ${name}`, () => {
      expect(commandRegex.test(text)).toBe(reported);
    });
  }
});

const NODE = "FROM node:24.22.1-slim";
const DEV = 'CMD ["npx", "next", "dev"]';

// [description, Dockerfile text, the lines reported]. The probe files of the MR !295 review and confirm
// passes are here verbatim where a case names one (scratch confirm-295-r1/d, confirm-295-r2/p1..p7).
const DOCKERFILE_CASES: [string, string, number[]][] = [
  ["CMD exec form", `${NODE}\n${DEV}\n`, [2]],
  ["CMD shell form", `${NODE}\nCMD npx next dev -p 3000\n`, [2]],
  ["ENTRYPOINT", `${NODE}\nENTRYPOINT ["pnpm", "next", "dev"]\n`, [2]],
  ["yarn next dev", `${NODE}\nCMD yarn next dev\n`, [2]],
  ["next start twin", `${NODE}\nRUN npx next build\nCMD ["npx", "next", "start"]\n`, []],
  ["RUN is not the service command", `${NODE}\nRUN echo next dev is for laptops\n`, []],
  ["npm run dev is not resolved to its script", `${NODE}\nCMD ["npm", "run", "dev"]\n`, []],
  ["next and dev on different lines without a continuation", `${NODE}\nCMD npx next\ndev -p 3000\n`, []],
  [
    "three stages: dev stage runs next dev, final stage runs next start (295-R1-1, confirm-295-r1/d)",
    'FROM node:20 AS dev\nWORKDIR /app\nCOPY . .\nRUN npm ci\nCMD ["npx","next","dev"]\n\nFROM node:20 AS build\nWORKDIR /app\nCOPY . .\nRUN npm ci && npx next build\n\nFROM node:20-slim\nWORKDIR /app\nCOPY --from=build /app .\nCMD ["npx","next","start"]\n',
    [],
  ],
  [
    "the final stage runs next dev",
    `FROM node:24.22.1-slim AS build\nRUN npx next build\nFROM node:24.22.1-slim AS prod\nCOPY --from=build /app /app\n${DEV}\n`,
    [5],
  ],
  ["single stage", `${NODE}\nWORKDIR /app\nCOPY . .\n${DEV}\n`, [4]],
  ["a later CMD that is not next overrides an earlier next dev CMD", `${NODE}\n${DEV}\nCMD ["node", "server.js"]\n`, []],
  ["a next dev ENTRYPOINT followed by a CMD still runs next dev", `${NODE}\nENTRYPOINT ["npx", "next", "dev"]\nCMD ["-p", "3000"]\n`, [2]],
  ["HEALTHCHECK continued onto a CMD line after next dev (295-R2-2, confirm-295-r2/p1)", 'FROM node:20\nCMD ["npx","next","dev"]\nHEALTHCHECK --interval=5s \\\n  CMD curl -f localhost\n', [2]],
  ["heredoc body line `from` before next dev (confirm-295-r2/p2)", 'FROM node:20\nRUN <<EOF python3\nfrom os import x\nEOF\nCMD ["npx","next","dev"]\n', [5]],
  ["heredoc body line `from` after next dev (295-R2-2, confirm-295-r2/p3)", 'FROM node:20\nCMD ["npx","next","dev"]\nRUN <<EOF python3\nfrom os import x\nEOF\n', [2]],
  ["mixed-case From stages, production stage runs next start (confirm-295-r2/p4)", 'From node:20 AS dev\nCMD ["npx","next","dev"]\nFrom node:20\nCMD ["npx","next","start"]\n', []],
  ["upper-case FROM stages, production stage runs next start (confirm-295-r2/p5)", 'FROM node:20 AS dev\nCMD ["npx","next","dev"]\nFROM node:20\nCMD ["npx","next","start"]\n', []],
  // A stage with no CMD runs its base image's command; node:20's is not next dev, and it is not the earlier stage's.
  ["mixed-case From starts a stage that has no CMD of its own (295-R2-2, confirm-295-r2/p6)", 'From node:20 AS dev\nCMD ["npx","next","dev"]\nFrom node:20\nRUN x\n', []],
  ["upper-case FROM starts a stage that has no CMD of its own (confirm-295-r2/p7)", 'FROM node:20 AS dev\nCMD ["npx","next","dev"]\nFROM node:20\nRUN x\n', []],
  // p6 opens with `From`, so a parser that missed the mixed case would open no stage and stay silent anyway; here it would fire.
  ["a mixed-case From after an upper-case FROM stage starts a new stage", 'FROM node:20 AS dev\nCMD ["npx","next","dev"]\nFrom node:20\nRUN x\n', []],
  ["a stage built FROM an earlier stage keeps that stage's next dev", `FROM node:20 AS dev\n${DEV}\nFROM dev AS prod\nRUN npx next build\n`, [2]],
  ["an ENTRYPOINT clears a CMD the stage only inherited", `FROM node:20 AS dev\n${DEV}\nFROM dev AS prod\nENTRYPOINT ["node", "server.js"]\n`, []],
  ["single-line HEALTHCHECK CMD and ONBUILD CMD are not the stage's command", `${NODE}\n${DEV}\nHEALTHCHECK CMD curl -f localhost\nONBUILD CMD ["node", "x.js"]\n`, [2]],
  ["HEALTHCHECK CMD and ONBUILD CMD running next dev are not the stage's command", `${NODE}\nCMD ["node", "server.js"]\nHEALTHCHECK CMD npx next dev\nONBUILD CMD npx next dev\n`, []],
  ["lower-case instructions", "from node:20\ncmd npx next dev\n", [2]],
  ["CRLF line endings", `${NODE}\r\n${DEV}\r\n`, [2]],
  ["a continued CMD whose next dev is on the continuation line", `${NODE}\nCMD npx next \\\n    dev -p 3000\n`, [2]],
  ["a comment line inside a continued CMD", `${NODE}\nCMD npx \\\n# the dev server\n    next dev\n`, [2]],
  ["`# escape=` backtick continues a line", "# escape=`\nFROM node:20\nCMD npx next `\n    dev\n", [3]],
  ["under `# escape=` backtick a trailing backslash does not continue the line", '# escape=`\nFROM node:20\nCMD ["npx","next","dev"]\nHEALTHCHECK --interval=5s \\\nCMD ["npx","next","start"]\n', []],
  ["a `<<-` heredoc ends at its tab-indented delimiter", `${NODE}\n${DEV}\nRUN <<-EOT sh\n\tCMD ["node", "x.js"]\n\tEOT\n`, [2]],
  ["a quoted heredoc delimiter", `${NODE}\n${DEV}\nCOPY <<"EOF" /app/notes.txt\nFROM scratch\nEOF\n`, [2]],
  ["a heredoc ends, and a CMD after it counts", `${NODE}\n${DEV}\nRUN <<EOF\necho hi\nEOF\nCMD ["node", "server.js"]\n`, []],
];

const commandRule = rules.find((r) => r.id === COMMAND_RULE)!;
const dockerfilePass = (files: Record<string, string>) => runNextDevDockerfilePass("/target", Object.keys(files), (path) => files[path]);

describe("the Dockerfile half of harvey-next-dev-production-command: the final stage's effective command (GitLab #1889)", () => {
  for (const [name, text, lines] of DOCKERFILE_CASES) {
    it(`${lines.length > 0 ? `reports line ${lines.join(", ")}` : "stays silent"}: ${name}`, () => {
      expect(dockerfilePass({ Dockerfile: text }).results.map((r) => r.start?.line)).toEqual(lines);
    });
  }

  it("reads the Dockerfile names the rule read and skips the ones named for development", () => {
    const text = `${NODE}\n${DEV}\n`;
    const names = ["Dockerfile", "web/Dockerfile.prod", "web.Dockerfile", "Dockerfile.dev", "Dockerfile.local", "web.dev.Dockerfile", "development/Dockerfile", "node_modules/pkg/Dockerfile", "Containerfile", "README.md"];
    const pass = dockerfilePass(Object.fromEntries(names.map((name) => [name, text])));
    expect(pass.results.map((r) => r.path)).toEqual(["/target/Dockerfile", "/target/web/Dockerfile.prod", "/target/web.Dockerfile"]);
  });

  it("emits the rule's own result, which intake turns into the same review-tier Medium finding the rule gave", () => {
    const text = `${NODE}\nCMD npx \\\n    next dev\n`;
    const [result] = dockerfilePass({ "app/Dockerfile": text }).results;
    expect(result).toEqual({
      check_id: `src.scan.rules.semgrep.${COMMAND_RULE}`,
      path: "/target/app/Dockerfile",
      start: { line: 2, col: 1, offset: Buffer.byteLength(`${NODE}\n`) },
      end: { line: 3, col: 13, offset: Buffer.byteLength(`${NODE}\nCMD npx \\\n    next dev`) },
      extra: { message: commandRule.message, severity: "WARNING", metadata: { cwe: ["CWE-489: Active Debug Code"], confidence: "MEDIUM", category: "security", harveySeverity: "Medium" } },
    });
    const [finding] = parseSemgrepFindings({ results: [result!] });
    expect(finding).toMatchObject({
      title: `src.scan.rules.semgrep.${COMMAND_RULE}: ${commandRule.message!.trim()}`,
      severity: "Medium",
      precisionTier: "review",
      taxonomy: `src.scan.rules.semgrep.${COMMAND_RULE}`,
      location: "/target/app/Dockerfile:2",
    });
  });

  // 295-R2-1 / 295-S2-1: the regex form scanned to end of file from every line (20,000 lines took 74-81 s
  // in Semgrep, which Harvey runs with --timeout 0). One pass over the file is linear; a bound of one
  // second is far above the measured time and far below any quadratic form at these sizes.
  for (const lineCount of [20_000, 200_000]) {
    it(`reads a ${lineCount.toLocaleString("en-US")}-line Dockerfile in linear time`, () => {
      const filler = `${NODE}\n${"RUN x\n".repeat(lineCount - 2)}${DEV}\n`;
      const manyCommands = `${NODE}\n${`${DEV}\n`.repeat(lineCount - 1)}`;
      for (const [text, line] of [[filler, lineCount], [manyCommands, lineCount]] as const) {
        const started = performance.now();
        const lines = dockerfilePass({ Dockerfile: text }).results.map((r) => r.start?.line);
        const elapsed = performance.now() - started;
        expect(lines).toEqual([line]);
        expect(elapsed).toBeLessThan(1000);
      }
    });
  }
});

const LIVE = process.env.HARVEY_SEMGREP_LIVE_TESTS === "1";

describe.runIf(LIVE)("the Next.js dev-server rules through the real Semgrep binary (GitLab #1889)", () => {
  const caseText = (cases: [string, string, unknown][], name: string): string => cases.find(([n]) => n === name)![1];
  const FILES: Record<string, string> = {
    "pm2/string-args/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "node_modules/next/dist/bin/next", args: "dev -H 0.0.0.0" }] };\n',
    "pm2/array-args/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "node_modules/.bin/next", args: ["dev", "-p", "3000"] }] };\n',
    "pm2/npx/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "npx", args: "next dev" }] };\n',
    "pm2/script-string/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "npx next dev -p 3000" }] };\n',
    "pm2/start-twin/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "node_modules/next/dist/bin/next", args: "start -p 3000" }] };\n',
    "pm2/other-tool/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "./node_modules/.bin/vite", args: "dev" }] };\n',
    "dockerfile/Dockerfile": caseText(DOCKERFILE_CASES, "CMD exec form"),
    "dockerfile-twin/Dockerfile": caseText(DOCKERFILE_CASES, "next start twin"),
    "dockerfile-dev/Dockerfile.dev": caseText(DOCKERFILE_CASES, "CMD exec form"),
    "dockerfile-multistage-safe/Dockerfile": caseText(DOCKERFILE_CASES, "three stages: dev stage runs next dev, final stage runs next start (295-R1-1, confirm-295-r1/d)"),
    "dockerfile-multistage-final-dev/Dockerfile": caseText(DOCKERFILE_CASES, "the final stage runs next dev"),
    "procfile/Procfile": caseText(COMMAND_CASES, "Procfile web process"),
    "package-json/package.json": caseText(COMMAND_CASES, "package.json start script"),
    "package-json-dev-only/package.json": caseText(COMMAND_CASES, "package.json dev script alone is where next dev belongs"),
    "compose/docker-compose.yml": caseText(COMMAND_CASES, "compose command string"),
    "compose-override/docker-compose.override.yml": caseText(COMMAND_CASES, "compose command string"),
  };
  const REPORTED_BY_SEMGREP = ["pm2/string-args", "pm2/array-args", "pm2/npx", "pm2/script-string", "procfile/", "package-json/", "compose/"];
  const REPORTED_BY_DOCKERFILE_PASS = ["dockerfile/Dockerfile", "dockerfile-multistage-final-dev/Dockerfile"];

  it("reports every spelling at review tier and nothing on the twins or on files named for development", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-next-dev-"));
    try {
      for (const [rel, text] of Object.entries(FILES)) {
        mkdirSync(dirname(join(dir, rel)), { recursive: true });
        writeFileSync(join(dir, rel), text);
      }
      const run = execSemgrep(["--config", HEADERS, "--metrics", "off", "--disable-version-check", "--disable-nosem", "--json", "--exclude", "node_modules", dir]);
      if (!("out" in run)) throw new Error(`semgrep did not run: ${run.failure}`);
      const results = (JSON.parse(run.out) as { results: { check_id: string; path: string; extra: { metadata: { confidence: string } } }[] }).results.filter(
        (r) => r.check_id.endsWith(PM2_RULE) || r.check_id.endsWith(COMMAND_RULE),
      );
      const reportedAt = results.map((r) => r.path.slice(dir.length + 1));
      for (const prefix of REPORTED_BY_SEMGREP) expect(reportedAt.filter((p) => p.startsWith(prefix)), prefix).not.toHaveLength(0);
      expect(reportedAt.filter((p) => !REPORTED_BY_SEMGREP.some((prefix) => p.startsWith(prefix)))).toEqual([]);
      expect(new Set(results.map((r) => r.extra.metadata.confidence))).toEqual(new Set(["MEDIUM"]));
      const pass = runNextDevDockerfilePass(dir, Object.keys(FILES), (path) => readFileSync(join(dir, path), "utf8"));
      expect(pass.results.map((r) => r.path.slice(dir.length + 1))).toEqual(REPORTED_BY_DOCKERFILE_PASS);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

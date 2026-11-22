// GitLab #1889 — `next dev` as the production service. Two Semgrep rules cover the spellings: the PM2
// process-file rule (a JS object) and the regex rule for the text entry points. The regex half is run
// here against each spelling and its `next start` twin on every light run; the whole pair is also run
// through the real binary when HARVEY_SEMGREP_LIVE_TESTS=1 (the gate semgrep.test.ts uses for its live
// controls), which is the half that reads the PM2 rule's patterns.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { execSemgrep } from "./semgrep.js";

const HEADERS = fileURLToPath(new URL("./rules/semgrep/headers.yml", import.meta.url));
const COMMAND_RULE = "harvey-next-dev-production-command";
const PM2_RULE = "harvey-next-dev-pm2-production";

interface YamlRule {
  id: string;
  "pattern-regex"?: string;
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
  ["Dockerfile CMD exec form", 'FROM node:24.22.1-slim\nCMD ["npx", "next", "dev"]\n', true],
  ["Dockerfile CMD shell form", "FROM node:24.22.1-slim\nCMD npx next dev -p 3000\n", true],
  ["Dockerfile ENTRYPOINT", 'FROM node:24.22.1-slim\nENTRYPOINT ["pnpm", "next", "dev"]\n', true],
  ["Dockerfile next start twin", 'FROM node:24.22.1-slim\nRUN npx next build\nCMD ["npx", "next", "start"]\n', false],
  ["Dockerfile RUN is not the service command", "FROM node:24.22.1-slim\nRUN echo next dev is for laptops\n", false],
  ["Procfile web process", "web: next dev -p $PORT\n", true],
  ["Procfile next start twin", "web: next start -p $PORT\n", false],
  ["package.json start script", PACKAGE({ dev: "next dev", start: "next dev -p 3000" }), true],
  ["package.json serve script", PACKAGE({ serve: "npx next dev" }), true],
  ["package.json dev script alone is where next dev belongs", PACKAGE({ dev: "next dev", build: "next build", start: "next start" }), false],
  ["package.json start next start twin", PACKAGE({ start: "next start" }), false],
  ["compose command string", "services:\n  web:\n    command: npx next dev -p 3000\n", true],
  ["compose command list", 'services:\n  web:\n    command: ["next", "dev"]\n', true],
  ["compose next start twin", 'services:\n  web:\n    command: ["next", "start"]\n', false],
  ["next and dev on different lines", "FROM node:24.22.1-slim\nCMD npx next\ndev -p 3000\n", false],
  [
    "multi-stage Dockerfile: dev stage runs next dev, final stage runs next start (295-R1-1)",
    'FROM node:24.22.1-slim AS deps\nRUN npm ci\nFROM deps AS dev\nCMD ["npx", "next", "dev"]\nFROM deps AS build\nRUN npx next build\nFROM node:24.22.1-slim AS prod\nCOPY --from=build /app /app\nCMD ["npx", "next", "start"]\n',
    false,
  ],
  [
    "multi-stage Dockerfile: final stage runs next dev",
    'FROM node:24.22.1-slim AS build\nRUN npx next build\nFROM node:24.22.1-slim AS prod\nCOPY --from=build /app /app\nCMD ["npx", "next", "dev"]\n',
    true,
  ],
  ["Dockerfile: a later CMD overrides an earlier next dev CMD", 'FROM node:24.22.1-slim\nCMD ["npx", "next", "dev"]\nCMD ["npx", "next", "start"]\n', false],
  ["Dockerfile: next dev ENTRYPOINT in the final stage, a CMD in between does not hide it", 'FROM node:24.22.1-slim\nENTRYPOINT ["npx", "next", "dev"]\nCMD ["-p", "3000"]\n', true],
];

describe("harvey-next-dev-production-command regex (GitLab #1889)", () => {
  for (const [name, text, reported] of COMMAND_CASES) {
    it(`${reported ? "reports" : "stays silent on"}: ${name}`, () => {
      expect(commandRegex.test(text)).toBe(reported);
    });
  }
});

const LIVE = process.env.HARVEY_SEMGREP_LIVE_TESTS === "1";

describe.runIf(LIVE)("the Next.js dev-server rules through the real Semgrep binary (GitLab #1889)", () => {
  const FILES: Record<string, string> = {
    "pm2/string-args/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "node_modules/next/dist/bin/next", args: "dev -H 0.0.0.0" }] };\n',
    "pm2/array-args/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "node_modules/.bin/next", args: ["dev", "-p", "3000"] }] };\n',
    "pm2/npx/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "npx", args: "next dev" }] };\n',
    "pm2/script-string/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "npx next dev -p 3000" }] };\n',
    "pm2/start-twin/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "node_modules/next/dist/bin/next", args: "start -p 3000" }] };\n',
    "pm2/other-tool/ecosystem.config.js": 'module.exports = { apps: [{ name: "web", script: "./node_modules/.bin/vite", args: "dev" }] };\n',
    "dockerfile/Dockerfile": COMMAND_CASES[0]![1],
    "dockerfile-twin/Dockerfile": COMMAND_CASES[3]![1],
    "dockerfile-dev/Dockerfile.dev": COMMAND_CASES[0]![1],
    "dockerfile-multistage-safe/Dockerfile": COMMAND_CASES.find(([n]) => n.startsWith("multi-stage Dockerfile: dev stage"))![1],
    "dockerfile-multistage-final-dev/Dockerfile": COMMAND_CASES.find(([n]) => n === "multi-stage Dockerfile: final stage runs next dev")![1],
    "procfile/Procfile": COMMAND_CASES[5]![1],
    "package-json/package.json": COMMAND_CASES[7]![1],
    "package-json-dev-only/package.json": COMMAND_CASES[9]![1],
    "compose/docker-compose.yml": COMMAND_CASES[11]![1],
    "compose-override/docker-compose.override.yml": COMMAND_CASES[11]![1],
  };
  const REPORTED = [
    "pm2/string-args",
    "pm2/array-args",
    "pm2/npx",
    "pm2/script-string",
    "dockerfile/",
    "dockerfile-multistage-final-dev/",
    "procfile/",
    "package-json/",
    "compose/",
  ];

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
      for (const prefix of REPORTED) expect(reportedAt.filter((p) => p.startsWith(prefix)), prefix).not.toHaveLength(0);
      expect(reportedAt.filter((p) => !REPORTED.some((prefix) => p.startsWith(prefix)))).toEqual([]);
      expect(new Set(results.map((r) => r.extra.metadata.confidence))).toEqual(new Set(["MEDIUM"]));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

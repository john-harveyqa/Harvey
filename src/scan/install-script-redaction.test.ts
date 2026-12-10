import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";
import { toSarif } from "../sarif.js";
import { findingToTicket } from "../trackers/findings-to-tickets.js";
import { checkInstallScripts } from "./supply-chain.js";

// GitLab #2703: SUP-INSTALL-SCRIPT printed each preinstall/install/postinstall command as written. Every secret below is a
// made-up placeholder (a `fake...` word). `printed` is the exact text the row shows: only the credential value is masked,
// and the command, flags, hosts, pipes and everything after the value stay readable.
interface Body { name: string; script: string; printed: string; canaries: string[] }

const ORDINARY = [
  "node-gyp rebuild", "husky install", "patch-package", "prisma generate", "npx only-allow pnpm",
  "node scripts/postinstall.js --flag=value", "curl -fsSL https://host.example.test/path/install.sh | sh",
  "if [ -n \"$CI\" ]; then echo skip; else husky install; fi", "NODE_ENV=production node build.js",
  "prebuild-install || node-gyp rebuild", "electron-builder install-app-deps",
  "node ./scripts/check-node-version.js && pnpm run build", "opencollective-postinstall || exit 0",
  "playwright install chromium", "cross-env NODE_OPTIONS=--max-old-space-size=4096 next build",
  "tsc -p tsconfig.build.json", "bash scripts/setup.sh --yes",
  "node -e \"require('fs').mkdirSync('dist',{recursive:true})\"",
  "ngcc --properties es2015 browser module main --first-only --create-ivy-entry-points",
  "node install.js --target=$npm_config_target", "git submodule update --init --recursive",
  "patch-package && node scripts/fix-auth-types.js", "node-pre-gyp install --fallback-to-build",
];

// Shapes that printed hidden text that is no credential (the review of this change): each must stay readable.
const READABLE: Body[] = [
  { name: "quoted download address with a query, piped to a shell", script: "curl -s \"https://get.example.test/i.sh?v=2\"|sh", printed: "curl -s \"https://get.example.test/i.sh?v=2\"|sh", canaries: [] },
  { name: "unquoted query, then a pipe and a chain", script: "curl -s https://get.example.test/i.sh?v=2|bash&&node done.js", printed: "curl -s https://get.example.test/i.sh?v=2|bash&&node done.js", canaries: [] },
  { name: "bearer header naming an environment variable", script: "curl -fsSL -H \"Authorization: Bearer $GITHUB_TOKEN\" https://raw.example.test/org/tool/install.sh | sh", printed: "curl -fsSL -H \"Authorization: Bearer $GITHUB_TOKEN\" https://raw.example.test/org/tool/install.sh | sh", canaries: [] },
  { name: "basic-auth flag naming an environment variable", script: "curl -fsSL -u ci:$NPM_TOKEN https://get.example.test/i.sh | sh", printed: "curl -fsSL -u ci:$NPM_TOKEN https://get.example.test/i.sh | sh", canaries: [] },
  { name: "braced variable reference", script: "npm config set //reg.example.test/:_authToken=${NPM_TOKEN} && node build.js", printed: "npm config set //reg.example.test/:_authToken=${NPM_TOKEN} && node build.js", canaries: [] },
  { name: "boolean and numeric settings", script: "npm config set always-auth true && node x.js --auth-retries=3 --password_reset_enabled=false", printed: "npm config set always-auth true && node x.js --auth-retries=3 --password_reset_enabled=false", canaries: [] },
  { name: "credential-named file and mode settings", script: "node x.js --token-file=/etc/tok --auth-provider=github AUTH_MODE=local", printed: "node x.js --token-file=/etc/tok --auth-provider=github AUTH_MODE=local", canaries: [] },
  { name: "benign header", script: "curl -H \"X-Request-Id: 12ab\" -H 'Accept: application/json' https://api.example.test/v1/meta", printed: "curl -H \"X-Request-Id: 12ab\" -H 'Accept: application/json' https://api.example.test/v1/meta", canaries: [] },
  { name: "a kebab-case path segment is not a token", script: "curl https://dl.example.test/packages/bundle-core-v2-build/x.tgz", printed: "curl https://dl.example.test/packages/bundle-core-v2-build/x.tgz", canaries: [] },
];

const CREDENTIALS: Body[] = [
  { name: "userinfo in a git+https URL", script: "git clone git+https://bot:fakeGitPw1@git.example.test/org/r.git && node b.js", printed: "git clone git+https://[REDACTED]@git.example.test/org/r.git && node b.js", canaries: ["fakeGitPw1"] },
  { name: "userinfo in an ssh URL", script: "git clone git+ssh://fakeUserTok2@git.example.test/org/r.git", printed: "git clone git+ssh://[REDACTED]@git.example.test/org/r.git", canaries: ["fakeUserTok2"] },
  { name: "userinfo in an ftp URL", script: "curl ftp://u:fakeFtpPw3@ftp.example.test/f -o f", printed: "curl ftp://[REDACTED]@ftp.example.test/f -o f", canaries: ["fakeFtpPw3"] },
  { name: "query token, quoted, with a readable pair after it", script: "curl \"https://dl.example.test/p.tgz?sig=fakeQuery4zzzzzzzzzzzz&v=2\" -o p", printed: "curl \"https://dl.example.test/p.tgz?sig=[REDACTED]&v=2\" -o p", canaries: ["fakeQuery4zzzzzzzzzzzz"] },
  { name: "path token", script: "curl https://dl.example.test/t/fakePath5abcdefghijkl/p.tgz", printed: "curl https://dl.example.test/t/[REDACTED]/p.tgz", canaries: ["fakePath5abcdefghijkl"] },
  { name: "fragment token", script: "curl 'https://dl.example.test/p#access_token=fakeFrag6'", printed: "curl 'https://dl.example.test/p#access_token=[REDACTED]'", canaries: ["fakeFrag6"] },
  { name: "-H with a header name no list knows", script: "curl -H 'X-Anything: fakeHdr7' https://e.test", printed: "curl -H 'X-Anything: [REDACTED]' https://e.test", canaries: ["fakeHdr7"] },
  { name: "--header= with a header name no list knows", script: "curl --header=\"X-K: fakeHdr8\" https://e.test", printed: "curl --header=\"X-K: [REDACTED]\" https://e.test", canaries: ["fakeHdr8"] },
  { name: "Authorization token scheme", script: "curl -H \"Authorization: token fakeHdr9\" https://e.test/x.sh | sh", printed: "curl -H \"Authorization: token [REDACTED]\" https://e.test/x.sh | sh", canaries: ["fakeHdr9"] },
  { name: "VAR=value command", script: "TOKEN=fakeEnv10 node a.js", printed: "TOKEN=[REDACTED] node a.js", canaries: ["fakeEnv10"] },
  { name: "export", script: "export API_KEY=fakeEnv11 && node a.js", printed: "export API_KEY=[REDACTED] && node a.js", canaries: ["fakeEnv11"] },
  { name: "npm config set _authToken", script: "npm config set //reg.example.test/:_authToken=fakeNpm12 && node b.js", printed: "npm config set //reg.example.test/:_authToken=[REDACTED] && node b.js", canaries: ["fakeNpm12"] },
  { name: "_auth assignment", script: "echo _auth=ZmFrZUF1dGgxMw >> .npmrc", printed: "echo _auth=[REDACTED] >> .npmrc", canaries: ["ZmFrZUF1dGgxMw"] },
  { name: "--password=value", script: "node a.js --password=fakePw14 --verbose", printed: "node a.js --password=[REDACTED] --verbose", canaries: ["fakePw14"] },
  { name: "--password value", script: "node a.js --password fakePw15 --verbose", printed: "node a.js --password [REDACTED] --verbose", canaries: ["fakePw15"] },
  { name: "--token with a quoted value", script: "node a.js --token \"fakeTok16\" --verbose", printed: "node a.js --token \"[REDACTED]\" --verbose", canaries: ["fakeTok16"] },
  { name: "curl -u user:password", script: "curl -u deploy-bot:fakeBasic17 https://host.example.test/x -o x", printed: "curl -u deploy-bot:[REDACTED] https://host.example.test/x -o x", canaries: ["fakeBasic17"] },
  { name: "heredoc writing an rc file", script: "cat <<EOF > .npmrc\n//reg.example.test/:_authToken=fakeHere18\nregistry=https://reg.example.test/\nEOF\nnode b.js", printed: "cat <<EOF > .npmrc\n//reg.example.test/:_authToken=[REDACTED]\nregistry=https://reg.example.test/\nEOF\nnode b.js", canaries: ["fakeHere18"] },
  { name: "&& chain", script: "echo start && SECRET=fakeChain19 node a.js && echo done", printed: "echo start && SECRET=[REDACTED] node a.js && echo done", canaries: ["fakeChain19"] },
  { name: "backslash continuation", script: "node a.js \\\n  --secret fakeCont20 \\\n  --verbose", printed: "node a.js \\\n  --secret [REDACTED] \\\n  --verbose", canaries: ["fakeCont20"] },
  { name: "embedded newlines", script: "set -e\nexport API_KEY=fakeNl21\ncurl -s https://host.example.test/a | sh\ntouch .done", printed: "set -e\nexport API_KEY=[REDACTED]\ncurl -s https://host.example.test/a | sh\ntouch .done", canaries: ["fakeNl21"] },
  { name: "non-ASCII whitespace", script: "echo x --password fakeNbsp22 y", printed: "echo x --password [REDACTED] y", canaries: ["fakeNbsp22"] },
  { name: "quoted YAML-style line", script: "echo \"password: fakeQuoted23\" > f", printed: "echo \"password: [REDACTED]\" > f", canaries: ["fakeQuoted23"] },
  { name: "a known token shape", script: "export NPM_TOKEN=npm_abcdefghijklmnopqrstuvwxyz0123456789", printed: "export NPM_TOKEN=[REDACTED]", canaries: ["npm_abcdefghijklmnopqrstuvwxyz0123456789"] },
];

const META: ReportMeta = {
  client: "Acme", subtitle: "Supply chain", date: "2026-12-09", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};

const evidenceOf = (scripts: Record<string, string>[]): string =>
  checkInstallScripts(scripts.map((s, i) => ({ label: i === 0 ? "package.json" : `packages/p${i}/package.json`, scripts: s })))[0]!.evidence;
const printedFor = (script: string): string => evidenceOf([{ postinstall: script }]).replace(/^postinstall: /, "");

describe("SUP-INSTALL-SCRIPT hides only the credential value (GitLab #2703)", () => {
  it.each(ORDINARY.map((script) => ({ script })))("prints the ordinary script byte for byte: $script", ({ script }) => {
    expect(printedFor(script)).toBe(script);
  });

  it.each(READABLE)("keeps what is no credential readable: $name", ({ script, printed }) => {
    expect(printedFor(script)).toBe(printed);
  });

  it.each(CREDENTIALS)("masks the value and nothing else: $name", ({ script, printed, canaries }) => {
    const evidence = printedFor(script);
    expect(evidence).toBe(printed);
    for (const canary of canaries) expect(evidence).not.toContain(canary);
  });

  it("keeps every canary hidden when several manifests and hooks share one row, in more than one order", () => {
    const units = CREDENTIALS.slice(0, 12).map((body, i) => ({ [["preinstall", "install", "postinstall"][i % 3]!]: body.script }));
    const canaries = CREDENTIALS.slice(0, 12).flatMap((body) => body.canaries);
    for (const order of [units, [...units].reverse(), [...units.slice(6), ...units.slice(0, 6)]]) {
      const evidence = evidenceOf(order);
      for (const canary of canaries) expect(evidence).not.toContain(canary);
      expect(evidence).toContain("packages/p1/package.json");
      expect(evidence).toContain("git clone git+https://[REDACTED]@git.example.test/org/r.git && node b.js");
    }
  });

  it("does the work in one pass: very long scripts of the shapes that backtrack finish, and print a disclosed cut", () => {
    for (const script of ["auth".repeat(50_000), "a".repeat(200_000), "\"".repeat(200_000), "-H ".repeat(70_000), `https://x.example.test/?${"a=b&".repeat(50_000)}`, `${"token=".repeat(30_000)}x`]) {
      const evidence = printedFor(script);
      expect(evidence.length).toBeLessThan(4200);
      expect(evidence).toMatch(/\[script truncated: first \d+ of \d+ characters shown\]$/);
    }
    expect(printedFor("x".repeat(5000))).toBe("[REDACTED: 5000-character word]");
  });

  it("reaches no deliverable: document JSON, report HTML, SARIF and a ticket hold none of the canaries", () => {
    const canaries = CREDENTIALS.flatMap((body) => body.canaries);
    const findings = checkInstallScripts([{ label: "package.json", scripts: { preinstall: CREDENTIALS[0]!.script, install: CREDENTIALS[8]!.script, postinstall: [...CREDENTIALS.map((b) => b.script), "node-gyp rebuild"].join("\n") } }]);
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, META);
    const sarif = toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] });
    const rendered = { document: JSON.stringify(document), html: buildHtml(document), sarif: JSON.stringify(sarif), ticket: findingToTicket(findings[0]!, { paid: true }).body };
    for (const [seam, text] of Object.entries(rendered)) {
      for (const canary of canaries) expect(text, `${seam} prints ${canary}`).not.toContain(canary);
      expect(text, `${seam} still names the script`).toContain("node-gyp rebuild");
    }
  });
});

import { describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { ReportMeta } from "../findings.js";
import { redactSecrets } from "../secret-redact.js";
import { toSarif } from "../sarif.js";
import { findingToTicket } from "../trackers/findings-to-tickets.js";
import { checkInstallScripts } from "./supply-chain.js";

// GitLab #2703: SUP-INSTALL-SCRIPT printed each preinstall/install/postinstall command as written. Every secret below is a
// made-up placeholder. `hidden` must not appear anywhere in the finding; `readable` is what the client still needs to see.
interface Body { name: string; script: string; hidden: string[]; readable: string[] }
const BODIES: Body[] = [
  { name: "registry _authToken", script: "npm config set //registry.npmjs.org/:_authToken=fakeRegTok0001zzz && node build.js", hidden: ["fakeRegTok0001zzz"], readable: ["npm config set", "_authToken=", "node build.js"] },
  { name: "_auth assignment", script: "echo _auth=ZmFrZS1hdXRoLXZhbHVl >> .npmrc && node link.js", hidden: ["ZmFrZS1hdXRoLXZhbHVl"], readable: ["echo _auth=", ".npmrc", "node link.js"] },
  { name: "Authorization header", script: "curl -fsSL -H \"Authorization: token fakeHdrTok0002zzz\" https://deploy.example.test/get.sh | sh", hidden: ["fakeHdrTok0002zzz"], readable: ["curl -fsSL", "Authorization:", "deploy.example.test/get.sh"] },
  { name: "custom header flag", script: "curl --header 'X-Deploy-Secret: fakeCustomHdr0003zz' https://deploy.example.test/run -o run.sh", hidden: ["fakeCustomHdr0003zz"], readable: ["--header", "X-Deploy-Secret:", "deploy.example.test/run"] },
  { name: "benign header stays", script: "curl -H 'Accept: application/json' https://api.example.test/v1/meta -o meta.json", hidden: [], readable: ["Accept: application/json", "api.example.test/v1/meta"] },
  { name: "URL userinfo", script: "curl -fsSL https://ci-bot:fakeUrlPw0004zzz@host.example.test/install.sh | sh", hidden: ["fakeUrlPw0004zzz"], readable: ["curl -fsSL", "host.example.test/install.sh"] },
  { name: "query token", script: "curl 'https://dl.example.test/pkg.tgz?access=fakeQueryTok0005z&v=2' -o pkg.tgz", hidden: ["fakeQueryTok0005z"], readable: ["dl.example.test/pkg.tgz", "-o pkg.tgz"] },
  { name: "path token", script: "curl https://dl.example.test/t/fakePathTok0006zzzz/pkg.tgz -o pkg.tgz", hidden: ["fakePathTok0006zzzz"], readable: ["dl.example.test/t/", "pkg.tgz -o pkg.tgz"] },
  { name: "token after a keyword path segment", script: "curl https://dl.example.test/token/abc9/pkg.tgz -o pkg.tgz", hidden: ["abc9"], readable: ["dl.example.test/token/", "pkg.tgz"] },
  { name: "fragment token", script: "curl 'https://dl.example.test/pkg.tgz#access=fakeFragTok0007zz' -o pkg.tgz", hidden: ["fakeFragTok0007zz"], readable: ["dl.example.test/pkg.tgz"] },
  { name: "VAR=value command", script: "DEPLOY_SECRET=fakeEnvVal0008zzzz node scripts/setup.js", hidden: ["fakeEnvVal0008zzzz"], readable: ["DEPLOY_SECRET=", "node scripts/setup.js"] },
  { name: "$VAR reference after a secret-named key", script: "deploy.sh --secret-file=$HOME/.deploy && node build.js", hidden: [], readable: ["--secret-file=$HOME/.deploy", "node build.js"] },
  { name: "--token value", script: "node setup.js --token fakeFlagTok0009zzz --verbose", hidden: ["fakeFlagTok0009zzz"], readable: ["node setup.js --token", "--verbose"] },
  { name: "--password=value", script: "node setup.js --password=fakeFlagPw0010zzz --verbose", hidden: ["fakeFlagPw0010zzz"], readable: ["node setup.js --password=", "--verbose"] },
  { name: "curl -u user:password", script: "curl -u deploy-bot:fakeBasicPw0011zz https://host.example.test/x -o x", hidden: ["fakeBasicPw0011zz"], readable: ["curl -u deploy-bot:", "host.example.test/x"] },
  { name: "heredoc writing an rc file", script: "cat <<EOF > .npmrc\n//registry.example.test/:_authToken=fakeHeredocTok0012z\nregistry=https://registry.example.test/\nEOF\nnode build.js", hidden: ["fakeHeredocTok0012z"], readable: ["cat <<EOF > .npmrc", "registry=https://registry.example.test/", "node build.js"] },
  { name: "multi-line script", script: "set -e\nexport API_KEY=fakeMultiKey0013zz\ncurl -s https://host.example.test/a | sh\ntouch .done", hidden: ["fakeMultiKey0013zz"], readable: ["set -e", "export API_KEY=", "curl -s https://host.example.test/a | sh", "touch .done"] },
  { name: "plain build script", script: "node-gyp rebuild", hidden: [], readable: ["node-gyp rebuild"] },
];

const META: ReportMeta = {
  client: "Acme", subtitle: "Supply chain", date: "2026-12-09", commit: "abc1234", auditor: "Harvey", confidential: false,
  overallHealth: 7, tenantIsolation: "Not assessed", authModel: "Fixture", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
};

const evidenceOf = (scripts: Record<string, string>[], labels = scripts.map((_, i) => (i === 0 ? "package.json" : `packages/p${i}/package.json`))): string =>
  checkInstallScripts(scripts.map((s, i) => ({ label: labels[i]!, scripts: s })))[0]!.evidence;

describe("SUP-INSTALL-SCRIPT hides credentials in the script text (GitLab #2703)", () => {
  it.each(BODIES)("$name: hidden values do not print, the rest of the command stays readable", ({ script, hidden, readable }) => {
    const evidence = evidenceOf([{ postinstall: script }]);
    for (const secret of hidden) expect(evidence).not.toContain(secret);
    for (const text of readable) expect(evidence).toContain(text);
    expect(evidence.startsWith("postinstall: ")).toBe(true);
  });

  it("never prints anything the shared redactor hides on main", () => {
    for (const { script } of BODIES) {
      const evidence = evidenceOf([{ postinstall: script }]);
      const hiddenOnMain = [...script.matchAll(/\bfake[A-Za-z0-9]+/g)].map((m) => m[0]).filter((word) => !redactSecrets(script).includes(word));
      for (const word of hiddenOnMain) expect(evidence, `${word} is hidden on main`).not.toContain(word);
    }
  });

  it("keeps each secret hidden when several manifests and hooks share one row, in either order", () => {
    const a = { preinstall: BODIES[0]!.script, postinstall: BODIES[5]!.script };
    const b = { install: BODIES[10]!.script };
    const c = { postinstall: BODIES[14]!.script };
    for (const order of [[a, b, c], [c, b, a], [b, a, c]]) {
      const evidence = evidenceOf(order);
      for (const secret of ["fakeRegTok0001zzz", "fakeUrlPw0004zzz", "fakeEnvVal0008zzzz", "fakeBasicPw0011zz"]) expect(evidence).not.toContain(secret);
      for (const text of ["packages/p1/package.json", "node build.js", "node scripts/setup.js", "host.example.test/x"]) expect(evidence).toContain(text);
    }
  });

  it("is stable when the text already carries a mask", () => {
    const once = evidenceOf([{ postinstall: BODIES[2]!.script }]);
    expect(evidenceOf([{ postinstall: once.replace(/^postinstall: /, "") }])).toBe(once);
  });

  it("reaches no deliverable: document JSON, report HTML, SARIF and a ticket hold none of the secrets", () => {
    const secrets = BODIES.flatMap((body) => body.hidden);
    const findings = checkInstallScripts([{ label: "package.json", scripts: { preinstall: BODIES[0]!.script, install: BODIES[2]!.script, postinstall: BODIES.map((b) => b.script).join("\n") } }]);
    const document = assembleEngagementDocument([{ module: "M1", status: "partial", detail: "fixture", reason: "fixture" }], { connected: false, dynamic: false, llm: false }, findings, META);
    const sarif = toSarif(findings, { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] });
    const rendered = { document: JSON.stringify(document), html: buildHtml(document), sarif: JSON.stringify(sarif), ticket: findingToTicket(findings[0]!, { paid: true }).body };
    for (const [seam, text] of Object.entries(rendered)) {
      for (const secret of secrets) expect(text, `${seam} prints ${secret}`).not.toContain(secret);
      expect(text, `${seam} still names the script`).toContain("node-gyp rebuild");
    }
  });
});

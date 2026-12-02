import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { renderReport } from "../../report-template/render.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import type { Finding, ReportMeta } from "../findings.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredSecretsEngines } from "./mechanical-secrets-registry.js";
import { resolveScanScope } from "./scan-scope.js";

// The whole mechanical scan (src/scan/mechanical.ts) is too heavy for the light suite's budget; this
// follows the same scope -> secrets-phase hand-off it makes, then the delivered report.
// GitLab #1663: git refusing to read a repository (here, git's own dubious-ownership test hook) is
// not "not a repository". The scan must still complete, and the report must say the scope fell back
// to the working tree. Followed through to the rendered HTML: an internal finding is not delivery.
const META: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-11-08", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};

const dirs: string[] = [];
const hook = process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
afterEach(() => {
  if (hook === undefined) delete process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER;
  else process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = hook;
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function scanAndRender(refuse: boolean): Promise<{ ids: string[]; reason: string | undefined; html: string }> {
  const dir = mkdtempSync(join(tmpdir(), "harvey-git-refusal-"));
  dirs.push(dir);
  execFileSync("git", ["init", "-q", dir]);
  writeFileSync(join(dir, "app.js"), "export const answer = 42;\n");
  if (refuse) process.env.GIT_TEST_ASSUME_DIFFERENT_OWNER = "1";
  // The mechanical scan's own two steps: resolve the scope, then hand its refusal to the secrets phase.
  const scope = resolveScanScope(dir);
  const context = new MechanicalScanContext(scope.scanDir);
  let findings;
  try {
    findings = runRegisteredSecretsEngines({
      originalDir: dir, scopeGitRefusal: scope.gitRefusal, skipBundleScan: true,
      secretCandidateIdentity: "git-refusal-test", unitsExamined: context.paths.length, context,
    }).findings;
  } finally { scope.cleanup(); }
  const result = { findings };
  const row = result.findings.find((finding) => finding.id === "SEC-TH-GH-00");
  const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, result.findings, META);
  const htmlPath = join(dir, "report.html");
  await renderReport(document, { htmlPath });
  return { ids: result.findings.map((finding) => finding.id), reason: row?.evidence, html: readFileSync(htmlPath, "utf8") };
}

describe("a git refusal is a disclosed scope condition, not an abort (#1663)", () => {
  it("completes the scan and delivers the working-tree fallback in the rendered report", async () => {
    const refused = await scanAndRender(true);
    expect(refused.reason).toMatch(/git refused to read the repository \(.*dubious ownership.*\); the scan scope fell back from tracked files to the working tree, so untracked files may be included/);
    expect(refused.reason).not.toContain(tmpdir());
    expect(refused.html).toContain("fell back from tracked files to the working tree");
    expect(refused.html).toContain("dubious ownership");
  });

  it("says nothing of the kind when git answers normally", async () => {
    const normal = await scanAndRender(false);
    expect(normal.html).not.toContain("fell back from tracked files");
    expect(normal.reason ?? "").not.toContain("git refused");
  });
});

// GitLab #2421: TruffleHog's git pass clones the client's repository, and the clone's upload-pack runs in it. On a git
// whose upload-pack lazy-fetches (no CVE-2024-32465 fix), a partial clone's missing object is fetched through the
// client's own remote, here an ext:: command its own protocol.ext.allow permits. MEASURED 2026-12-01 with git 2.30.2 built
// from source and the real TruffleHog 3.97.0: the planted command ran three times. Here a stand-in git reports 2.39.3 and
// lets upload-pack lazy-fetch; a stand-in TruffleHog clones as the real one does. The scan runs in live-verification mode,
// the one that starts TruffleHog.
// 413-R1-1 / 413-S1-1: the 2.45.0 shape honours GIT_NO_LAZY_FETCH but its upload-pack does not default it (that is
// 2.45.1, builtin/upload-pack.c), so it lazy-fetches only when the caller left the variable unset, as TruffleHog's clone
// did. The stand-in models it on the real git by defaulting the variable to 0 when unset (the reviewers' r1/git245).
const LAZY_GITS: Readonly<Record<string, string>> = {
  "2.39.3": "GIT_NO_LAZY_FETCH=0; export GIT_NO_LAZY_FETCH",
  "2.45.0": 'if [ -z "${GIT_NO_LAZY_FETCH+x}" ]; then GIT_NO_LAZY_FETCH=0; export GIT_NO_LAZY_FETCH; fi',
};
describe("TruffleHog's git-history pass on a partial clone, with a git that would lazy-fetch (GitLab #2421)", () => {
  it.each(Object.entries(LAZY_GITS))("with git %s: is not started, and the rendered report names the reason with no machine-local path", async (version, lazyFetch) => {
    const root = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-lazy-fetch-")));
    dirs.push(root);
    const marker = join(root, "marker");
    const calls = join(root, "trufflehog-calls");
    writeFileSync(marker, "");
    writeFileSync(calls, "");
    const bin = join(root, "bin");
    mkdirSync(bin);
    const realGit = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
    const script = (name: string, body: string): void => {
      writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`);
      chmodSync(join(bin, name), 0o755);
    };
    script("git", `if [ "$1" = version ]; then echo "git version ${version}"; exit 0; fi\n${lazyFetch}\nexec '${realGit}' "$@"`);
    script("trufflehog", `echo "$2" >> '${calls}'\nif [ "$2" = git ]; then git clone -q --no-checkout "$5" "$(mktemp -d)/clone" > /dev/null 2>&1; fi\nexit 0`);
    script("client-ext", `echo ext >> '${marker}'\nexit 1`);
    const env = { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
    const git = (cwd: string, ...args: string[]): string => execFileSync(realGit, ["-c", "core.hooksPath=/dev/null", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "protocol.file.allow=always", ...args], { cwd, env, encoding: "utf8" });
    const origin = join(root, "origin");
    mkdirSync(origin);
    git(origin, "init", "-q");
    git(origin, "config", "uploadpack.allowFilter", "true");
    writeFileSync(join(origin, "app.js"), "export const answer = 42;\n");
    git(origin, "add", "-A");
    git(origin, "commit", "-qm", "one");
    const repo = join(root, "client");
    git(root, "clone", "-q", "--filter=blob:none", `file://${origin}`, repo);
    writeFileSync(join(root, "tag.txt"), `object ${"1".repeat(40)}\ntype tag\ntag evil\ntagger t <t@example.invalid> 0 +0000\n\nevil\n`);
    git(repo, "update-ref", "refs/tags/evil", git(repo, "hash-object", "-t", "tag", "--literally", "-w", join(root, "tag.txt")).trim());
    git(repo, "config", "protocol.ext.allow", "always");
    git(repo, "config", "remote.origin.url", `ext::${join(bin, "client-ext")}`);

    // Reachable without the refusal: the stand-in TruffleHog's git pass runs the client's ext command.
    execFileSync(join(bin, "trufflehog"), ["--no-update", "git", "--only-verified", "--json", `file://${repo}`], { env });
    expect(readFileSync(marker, "utf8")).toContain("ext");
    writeFileSync(marker, "");
    writeFileSync(calls, "");

    const saved = { PATH: process.env.PATH, GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM: process.env.GIT_CONFIG_NOSYSTEM };
    Object.assign(process.env, { PATH: env.PATH, GIT_CONFIG_GLOBAL: env.GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM: env.GIT_CONFIG_NOSYSTEM });
    let findings: Finding[] = [];
    try {
      const scope = resolveScanScope(repo);
      const context = new MechanicalScanContext(scope.scanDir);
      try {
        findings = runRegisteredSecretsEngines({
          originalDir: repo, scopeGitRefusal: scope.gitRefusal, skipBundleScan: true,
          unitsExamined: context.paths.length, context,
        }).findings;
      } finally { scope.cleanup(); }
    } finally {
      for (const [name, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
    expect(readFileSync(marker, "utf8")).toBe("");
    expect(readFileSync(calls, "utf8").split("\n").filter(Boolean)).not.toContain("git");
    const row = findings.find((finding) => finding.id === "SEC-TH-GH-00");
    expect(row?.evidence).toMatch(new RegExp(`partial clone \\(its configuration names a promisor remote\\), and this git \\(${version.replaceAll(".", "\\.")}\\) lacks the fix for CVE-2024-32465: .*TruffleHog's clone was not started, so git history was not scanned`));
    expect(row?.evidence).not.toContain(root);
    // Not "run trufflehog git directly": on the same git that would run the client's program.
    expect(row?.fix).toMatch(/^Re-run the scan on a machine whose git carries the CVE-2024-32465 fix/);
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, findings, META);
    const htmlPath = join(root, "report.html");
    await renderReport(document, { htmlPath });
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toContain("lacks the fix for CVE-2024-32465");
    expect(html).not.toContain(root);
  });
});

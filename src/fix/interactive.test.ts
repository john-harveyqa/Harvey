// End-to-end proof of the INTERACTIVE fix-implementer (#1056): emit a prompt from a verified finding,
// then ingest a hand-authored diff through the SAME rails an LLM's diff would have hit. Offline: the M5
// unused-parameter class resolves through the in-process AST engine, so this runs without semgrep and
// belongs in the light `pnpm verify` suite. It proves both outcomes the ruling cares about — a correct
// diff clears computeGreen and reaches the DRAFT-PR transport; a wrong diff is rejected before any PR.
//
// #1272 adds the half that was hardcoded `clientChecks: []`. The corpora below carry a real
// package.json whose `test` script is really executed by `npm run test` — in a baseline worktree cut at
// the pinned commit AND in the fixed worktree — so the four states the contract distinguishes are each
// proven against an actual exit code, not a stub: the client suite passes (green), the fix BREAKS the
// client suite (rejected, and green before this wiring), the suite was already red at baseline
// (skipped, green survives), and nothing was discoverable at all (rejected — never a vacuous pass).

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clientSandbox } from "../client-sandbox.js";
import { requireSandboxReports } from "../sandbox-reports-test-support.js";
import type { Finding } from "../findings.js";
import type { FixPlan } from "./plan.js";
import { attachAll } from "./attach.js";
import { emitFixPrompt, ingestFixDiff } from "./interactive.js";
import type { BaselineCache } from "./verify-harness.js";
import { capturePatch, disposeCorpus, materialize, readCalibration, type MaterializedCorpus } from "./materialize-calibration.js";
import { deliverFix, createClient, type CommandRunner } from "./transport.js";

const M5_FILE = "app/api/ar-cors-reflected-safe/route.ts";
const finding: Finding = {
  id: "CAL-UNUSED-PARAM", title: "Unused parameter", severity: "Low", confidence: "Confirmed",
  category: "Maintainability", taxonomy: "M5 — Unused parameter", location: `${M5_FILE}:8`,
  status: "Open", evidence: "GET(request: Request) never reads request", impact: "dead surface",
  fix: "drop the unused parameter", value: 3, ease: 5, safety: 5,
};
const plan: FixPlan = {
  findingId: finding.id, severity: "Low", category: "Maintainability", mode: "auto",
  detectorId: finding.taxonomy, approach: "Drop the unread `request` parameter from GET.",
  blastRadius: { files: [M5_FILE], createdFiles: [], symbols: [], callers: [], behaviorPreserving: true, estimatedChangedLines: 1 },
  verifyCommands: [], testPlan: "", tier: "cheap", risks: [],
};
const stubOperatorIdentity = (): void => {
  for (const [name, value] of Object.entries({ GIT_AUTHOR_NAME: "Operator", GIT_AUTHOR_EMAIL: "operator@example.invalid", GIT_COMMITTER_NAME: "Operator", GIT_COMMITTER_EMAIL: "operator@example.invalid" })) vi.stubEnv(name, value);
};
const dropParam = (src: string) => src.replace("export async function GET(request: Request) {", "export async function GET() {");

// A client check that is REALLY spawned (`npm run test`, no dependencies needed). Two flavours:
// `contract` asserts the unused parameter is still present, so the correct fix BREAKS it — the
// "satisfies the scanner, breaks the app" case §2 exists to catch; `ok`/`red` are unconditional.
const CLIENT_TESTS = {
  ok: "console.log('client suite ok');\n",
  red: "console.error('client suite was already failing');\nprocess.exit(1);\n",
  contract:
    `const src = require("node:fs").readFileSync(${JSON.stringify(M5_FILE)}, "utf8");\n` +
    `if (!src.includes("request: Request")) { console.error("client contract broken by the fix"); process.exit(1); }\n` +
    `console.log("client suite ok");\n`,
};
const clientRepo = (src: string, suite: keyof typeof CLIENT_TESTS) => ({
  [M5_FILE]: src,
  "package.json": `${JSON.stringify({ name: "client", private: true, scripts: { test: "node client-test.js" } }, null, 2)}\n`,
  "client-test.js": CLIENT_TESTS[suite],
});
// The client's own runner. npm is used rather than pnpm because a materialized corpus has no lockfile
// and pnpm's deps-status check would fail the command for a reason unrelated to any fix.
const NPM = "npm";

const created: MaterializedCorpus[] = [];
const partials: string[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  for (const c of created.splice(0)) disposeCorpus(c);
  for (const dir of partials.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function corpus(files: Record<string, string>): MaterializedCorpus {
  const c = materialize(files);
  created.push(c);
  return c;
}

// Recording git/gh runner (mirrors transport.test.ts): the transport never touches a real remote, and a
// draft PR can be proven to open without a network.
function recorder(responses: Record<string, string> = {}) {
  const calls: { file: string; args: string[]; input?: string }[] = [];
  const run: CommandRunner = (file, args, _cwd, input) => {
    calls.push({ file, args, input });
    const key = `${file} ${args.join(" ")}`;
    for (const [prefix, out] of Object.entries(responses)) if (key.startsWith(prefix)) return out;
    return "";
  };
  return { calls, run };
}

describe("interactive fix — prompt emit", () => {
  it("emits a self-contained spec: the finding, the in-scope source, the write rails, and the detector-stop acceptance criterion", () => {
    const src = readCalibration(M5_FILE);
    const prompt = emitFixPrompt({ finding, plan, baselineCommit: "abc123", allowlist: ["app/**"], sources: [{ path: M5_FILE, text: src }] });
    expect(prompt).toContain(finding.id);
    expect(prompt).toContain(finding.taxonomy); // the detector to silence
    expect(prompt).toContain(finding.location);
    expect(prompt).toContain(plan.approach); // the intended change
    expect(prompt).toContain("export async function GET(request: Request)"); // the actual source in scope
    expect(prompt).toContain("must STOP firing"); // the acceptance criterion
    expect(prompt).toContain("`app/**`"); // the allowlist rail
    expect(prompt).toContain("abc123"); // the baseline the diff must apply against
    expect(prompt).toContain("--apply-diff"); // how the operator hands the diff back
  });
});

// GitLab #3869: an id can be built from a client's object name, and the operator reads the prompt and pastes its command.
describe("interactive fix — a finding id holding what a terminal or a shell reads", () => {
  const emit = (id: string) => emitFixPrompt({ finding: { ...finding, id }, plan, baselineCommit: "abc123", allowlist: ["app/**"], sources: [] });
  const argumentOf = (prompt: string) => /--finding (.*) --apply-diff/.exec(prompt)![1]!;
  const shellReads = (argument: string) => execFileSync("sh", ["-c", `printf %s ${argument}`], { encoding: "utf8" });

  it("prints it on one line without its controls, and says the command cannot name it", () => {
    const prompt = emit("SB-a\nrm -rf x\x1b[2K\x9b");
    expect(prompt).toContain("— finding SB-a rm -rf x \n");
    expect(prompt).toContain("- **id**: SB-a rm -rf x \n");
    expect(argumentOf(prompt)).toBe("'SB-a rm -rf x '");
    expect(prompt).toContain("is not shown exactly as the findings file writes it");
    for (const control of ["\x1b", "\x9b"]) expect(prompt).not.toContain(control);
  });

  it.each(["SB-DEFINER-AUTHZ-public.handle_new_user()", "SB-x-$(echo y);'z' `w` | v", "#1", "~root"])("quotes %s so a shell reads the id itself", (id) => {
    const prompt = emit(id);
    expect(shellReads(argumentOf(prompt))).toBe(id);
    expect(prompt).not.toContain("is not shown exactly");
  });

  it("leaves an ordinary id as it is written", () => {
    expect(argumentOf(emit("CAL-UNUSED-PARAM"))).toBe("CAL-UNUSED-PARAM");
  });
});

describe("interactive fix — diff ingest through the existing rails", () => {
  it("a CORRECT diff clears computeGreen and reaches the draft-PR transport", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const diff = capturePatch(c, M5_FILE, dropParam(src));

    stubOperatorIdentity();
    const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    expect(ingest.execution.outcome).toBe("diff-verified");
    // GitLab #2442: the evidence names the fix commit beside the baseline: the verified diff, committed on it as the operator.
    expect(ingest.evidence.baselineCommit).toBe(c.commit);
    expect(ingest.evidence.worktreeCommit).toMatch(/^[0-9a-f]{40,64}$/);
    expect(ingest.evidence.worktreeCommit).not.toBe(c.commit);
    expect(ingest.evidence.fixCommitDate).toMatch(/^\d+ \+0000$/);
    expect(ingest.evidence.fixCommitNotMade).toBeUndefined();
    expect(ingest.execution.fixCommit).toEqual({ commit: ingest.evidence.worktreeCommit, date: ingest.evidence.fixCommitDate });
    expect(ingest.evidence.detectorAfter.notRun).toBeUndefined(); // the detector really re-ran
    expect(ingest.evidence.detectorAfter.fired).toBe(false); // and it stopped firing
    // The client half is EVIDENCE now, not an empty array: the discovered command really ran.
    expect(ingest.evidence.clientChecks.map((x) => x.command)).toEqual(["npm run test"]);
    expect(ingest.evidence.clientChecks[0]!.exitCode).toBe(0);
    expect(ingest.evidence.clientChecks[0]!.skipped).toBeUndefined();
    expect(ingest.evidence.clientChecks[0]!.outputTail).toContain("client suite ok");
    expect(ingest.green).toBe(true);
    expect(ingest.rejected).toBe(false);

    // Only a green ingest reaches the transport — and it opens a DRAFT PR, nothing more.
    const { calls, run } = recorder({ "gh api --method POST repos/{owner}/{repo}/pulls": JSON.stringify({ url: "https://github.com/acme/app/pull/1", draft: true }) });
    const client = createClient({ targetDir: c.dir, dryRun: false, run });
    const delivered = deliverFix(client, {
      finding, plan, evidence: ingest.evidence, operator: "op", baseBranch: "main", summary: finding.title, tiersUsed: ["cheap"], diff,
    });
    expect(delivered.outcome).toBe("pr-opened");
    expect(delivered.prUrl).toBe("https://github.com/acme/app/pull/1");
    const gh = calls.find((x) => x.file === "gh");
    expect(JSON.parse(gh!.input!).draft).toBe(true); // draft only — the operator flips it to ready
    expect(gh?.args.includes("merge")).toBe(false);
    // GitLab #2442: the branch is the fix commit, and the PR body names it beside the engagement commit.
    expect(calls.find((x) => x.args[0] === "push")?.args).toEqual(["push", "origin", `${ingest.evidence.worktreeCommit}:refs/heads/harvey/fix/${finding.id}`]);
    expect(JSON.parse(gh!.input!).body).toContain(`Engagement commit: ${c.commit}\nFix commit: ${ingest.evidence.worktreeCommit}\n`);
  });

  it("a WRONG diff (applies clean but leaves the detector firing) is REJECTED, and the transport is never reached", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const noop = src.replace("export async function GET(request: Request) {", "export async function GET(request: Request) { // touched");
    expect(noop).not.toEqual(src);
    const diff = capturePatch(c, M5_FILE, noop);

    const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    expect(ingest.execution.outcome).toBe("diff-verified"); // it DID apply
    expect(ingest.evidence.detectorAfter.fired).toBe(true); // but the bug is still there
    expect(ingest.green).toBe(false);
    expect(ingest.rejected).toBe(true);
    expect(ingest.rejectReason).toContain("still fires");

    // deliverFix on a non-green evidence never opens a PR — it downgrades to recommend-only.
    const { calls, run } = recorder();
    const client = createClient({ targetDir: c.dir, dryRun: false, run });
    const delivered = deliverFix(client, {
      finding, plan, evidence: ingest.evidence, operator: "op", baseBranch: "main", summary: finding.title, tiersUsed: ["cheap"], diff,
    });
    expect(delivered.outcome).toBe("recommend-only");
    expect(calls.some((x) => x.file === "gh")).toBe(false); // no PR command issued at all
  });

  // 424-S2-1: the reject reason reaches the client handoff, so it names no local path and goes through the shared
  // redaction: here a credential-shaped baseline name the operator mistyped, which the abort reason quotes.
  it("a reject reason names no checkout path and shows no credential-shaped text", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const credential = `ghp_${"A1b2C3d4E5f6".repeat(3)}`;
    const ingest = await ingestFixDiff({ finding, diff: capturePatch(c, M5_FILE, dropParam(src)), targetDir: c.dir, baselineCommit: credential, allowlist: ["app/**"], runner: NPM });
    expect(ingest.rejected).toBe(true);
    expect(ingest.rejectReason).toContain("not found in the target checkout");
    expect(ingest.rejectReason).not.toContain(credential);
    expect(ingest.rejectReason).not.toContain(c.dir);
  });

  // 2492: the same mistyped name reaches the evidence, which lands in the operator's fix-ingest and findings documents and the
  // draft PR body, so no part of the returned record may carry it; a real 40-hex sha is unchanged.
  it("a credential-shaped baseline name appears nowhere in the returned evidence, and a real sha survives", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const credential = `ghp_${"A1b2C3d4E5f6".repeat(3)}`;
    const bad = await ingestFixDiff({ finding, diff: capturePatch(c, M5_FILE, dropParam(src)), targetDir: c.dir, baselineCommit: credential, allowlist: ["app/**"], runner: NPM });
    expect(bad.rejected).toBe(true);
    const json = JSON.stringify(bad);
    expect(json).not.toContain(credential);
    expect(json).not.toContain("A1b2C3d4E5f6");
    expect(bad.evidence.baselineCommit).toBe("[REDACTED]");
    expect(bad.evidence.worktreeCommit).toBe("[REDACTED]");
    expect(bad.evidence.detectorAfter.notRun).toContain("not found in the target checkout");
    expect(bad.execution.baselineCommit).toBe("[REDACTED]");
    expect(c.commit).toMatch(/^[0-9a-f]{40}$/);
    const good = await ingestFixDiff({ finding, diff: capturePatch(c, M5_FILE, dropParam(src)), targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    expect(good.evidence.baselineCommit).toBe(c.commit);
    expect(good.execution.baselineCommit).toBe(c.commit);
  });

  // 445-S1-1: a name that RESOLVES (a tag named like a credential) used to survive in execution.evidence and in every copy a
  // batch makes of it. The name is resolved once to a commit id and only the id is carried on.
  it("a credential-shaped TAG that resolves leaves no trace of its name anywhere in the result, and the id is what is recorded", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const credential = `ghp_${"A1b2C3d4E5f6".repeat(3)}`;
    execFileSync("git", ["-C", c.dir, "tag", credential, c.commit]);
    const ingest = await ingestFixDiff({ finding, diff: capturePatch(c, M5_FILE, dropParam(src)), targetDir: c.dir, baselineCommit: credential, allowlist: ["app/**"], runner: NPM });
    expect(ingest.execution.outcome).toBe("diff-verified");
    expect(JSON.stringify(ingest)).not.toContain(credential);
    expect(JSON.stringify(ingest)).not.toContain("A1b2C3d4E5f6");
    expect(ingest.evidence.baselineCommit).toBe(c.commit);
    expect(ingest.execution.baselineCommit).toBe(c.commit);
    expect(ingest.execution.evidence?.baselineCommit).toBe(c.commit);
  });

  // 445-R1-1: in Harvey's clone `origin/x` is the checkout's LOCAL branch x, not the upstream commit the operator's
  // checkout resolves it to. The suite below passes only on a tree that holds marker.txt, which exists on the upstream commit only.
  it("a baseline name that means a different commit in a clone is verified, and recorded, as the commit the operator's checkout resolves", async () => {
    const src = readCalibration(M5_FILE);
    const suite = "if (!require('fs').existsSync('marker.txt')) { console.error('not built on the upstream commit'); process.exit(1); }\nconsole.log('client suite ok');\n";
    const c = corpus({ ...clientRepo(src, "ok"), "client-test.js": suite, "marker.txt": "upstream\n" });
    const upstream = c.commit;
    stubOperatorIdentity();
    execFileSync("git", ["-C", c.dir, "rm", "-q", "marker.txt"]);
    execFileSync("git", ["-C", c.dir, "commit", "-qm", "local x has no marker"]);
    const local = execFileSync("git", ["-C", c.dir, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    execFileSync("git", ["-C", c.dir, "branch", "x"]);
    execFileSync("git", ["-C", c.dir, "update-ref", "refs/remotes/origin/x", upstream]);
    execFileSync("git", ["-C", c.dir, "reset", "-q", "--hard", upstream]);
    expect(local).not.toBe(upstream);
    const ingest = await ingestFixDiff({ finding, diff: capturePatch(c, M5_FILE, dropParam(src)), targetDir: c.dir, baselineCommit: "origin/x", allowlist: ["app/**"], runner: NPM });
    expect(ingest.evidence.clientChecks[0]!.outputTail).not.toContain("not built on the upstream commit");
    expect(ingest.green, ingest.rejectReason).toBe(true);
    expect(ingest.evidence.baselineCommit).toBe(upstream);
    expect(ingest.evidence.fixCommitNotMade).toBeUndefined();
    expect(ingest.evidence.worktreeCommit).not.toBe(upstream);
  });

  it("a diff touching a denylisted path is rails-blocked, the detector is never re-run, and the result is rejected", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus({ [M5_FILE]: src, ".env": "SECRET=1\n" });
    const diff = ["--- a/.env", "+++ b/.env", "@@ -1 +1 @@", "-SECRET=1", "+SECRET=2", ""].join("\n");

    const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["**"], runner: NPM });
    expect(ingest.execution.outcome).toBe("rails-blocked");
    expect(ingest.evidence.detectorAfter.notRun).toBeDefined(); // fail loud: unrun ≠ clean
    expect(ingest.green).toBe(false);
    expect(ingest.rejected).toBe(true);
    expect(ingest.rejectReason).toContain("rails/apply gate");
  });

  // GitLab #2420: a partial clone that never fetched the baseline's files gave Harvey's clone an empty work tree, and the
  // fix was verified against it. The baseline checkout is now refused, the fix is not assessed, the reason reaches the
  // operator (rejectReason, and the attach ledger the CLI prints), and no client artifact lists the fix.
  it("a partial-clone target whose baseline files were never fetched is not assessed, and nothing lists the fix", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    execFileSync("git", ["-C", c.dir, "config", "uploadpack.allowFilter", "true"]);
    const partial = mkdtempSync(join(tmpdir(), "harvey-partial-"));
    partials.push(partial);
    execFileSync("git", ["-c", "protocol.file.allow=always", "clone", "-q", "--filter=blob:none", "--no-checkout", `file://${c.dir}`, join(partial, "client")], { stdio: "ignore" });
    const diff = capturePatch(c, M5_FILE, dropParam(src));

    const ingest = await ingestFixDiff({ finding, diff, targetDir: join(partial, "client"), baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    expect(ingest.execution.outcome).toBe("aborted");
    expect(ingest.green).toBe(false);
    expect(ingest.rejectReason).toMatch(/^diff did not clear the rails\/apply gate \(aborted\): not assessed: the baseline checkout did not complete, so the diff was never applied or verified \(\d+ object\(s\) of the commit's tree are not in the client's repository, which is a partial clone/);
    expect(ingest.rejectReason).not.toContain(partial);
    expect(ingest.evidence.clientChecks).toEqual([]);
    const ledger = attachAll([finding], new Map([[finding.id, { finding, diff, green: ingest.green, evidence: ingest.evidence, rejectReason: ingest.rejectReason }]]), { paid: true });
    expect(ledger.refused).toEqual([{ findingId: finding.id, reason: `the proposed diff did not verify, so it is NOT attached: ${ingest.rejectReason}` }]);
    expect(ledger.findings[0]!.suggestedFix).toBeUndefined();
  });
});

// #1272 — the client half of the §2 contract, each state proven against a real exit code. Before this
// wiring every one of these ingests returned green: `clientChecks` was hardcoded `[]` and
// `[].every(...)` is vacuously true, so "the detector stopped firing" was the whole decision.
describe("interactive fix — the §2.1 client-check half (#1272)", () => {
  it("REJECTS a fix that silences the detector but BREAKS the client's own suite", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "contract"));
    const diff = capturePatch(c, M5_FILE, dropParam(src));

    const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    expect(ingest.execution.outcome).toBe("diff-verified"); // it applies
    expect(ingest.evidence.detectorAfter.fired).toBe(false); // and the detector IS clean
    const check = ingest.evidence.clientChecks[0]!;
    expect(check.skipped).toBeUndefined(); // it ran on the baseline too, and passed there
    expect(check.exitCode).toBe(1);
    expect(check.outputTail).toContain("client contract broken by the fix");
    expect(ingest.green).toBe(false); // …so it is NOT a verified fix
    expect(ingest.rejectReason).toContain("the client's own checks FAIL");
  });

  it("does NOT go green when no client verify command can be discovered at all", async () => {
    // No package.json, no pull_request workflow: nothing to run. The old code called that green.
    const src = readCalibration(M5_FILE);
    const c = corpus({ [M5_FILE]: src });
    const diff = capturePatch(c, M5_FILE, dropParam(src));

    const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    expect(ingest.evidence.detectorAfter.fired).toBe(false);
    expect(ingest.evidence.clientChecks).toEqual([]);
    expect(ingest.green).toBe(false);
    expect(ingest.rejectReason).toContain("no client verify command could be discovered");
  });

  it("a check already RED at the pinned baseline is skipped, named, and does not cost the fix its green (needs sandbox reports)", async () => {
    await requireSandboxReports();
    // §2.1 step 3: the baseline run exists so a pre-existing failure is never charged to the fix.
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "red"));
    const diff = capturePatch(c, M5_FILE, dropParam(src));

    // GitLab #2454: inside Harvey's sandbox the check is red for a code reason (it exits 1 whatever it may read), and
    // the sandbox denied it nothing that control runs of the same runner with a no-op script were not denied, so it is
    // treated as main treats it. The contract below also holds wherever the checks run with no sandbox: a host without
    // one, or the operator's HARVEY_CLIENT_SANDBOX=unavailable.
    if (clientSandbox().kind === "seatbelt") {
      const sandboxed = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
      const check = sandboxed.evidence.clientChecks[0]!;
      expect(check.sandboxCause, check.outputTail).toMatchObject({ cause: "client-code" });
      expect(check.skipped).toBe("pre-existing-failure-on-baseline");
      expect(check.outputTail).toContain("client suite was already failing");
      expect(check.outputTail).toContain("the client's code already failed it, so it is not held against the fix");
      expect(sandboxed.green).toBe(true);
      // 424-R2-1: the same red suite under pnpm, with the client's pnpm-workspace.yaml turning on pnpm's shell emulator,
      // which runs the client's script instead of the control shell unless Harvey turns it off for the controls. Then
      // the controls ran Harvey's shell (its proof arrived), so the cause is a comparison, not "no control". This fixture
      // has no installed dependencies, so pnpm's first run (the check) also runs its own install, which the controls
      // after it skip; runBaseline runs a pnpm check once with the control shell first for that (GitLab #2489, its verdict is
      // asserted in verify-harness.test.ts), so the verdict itself is not asserted here.
      const p = corpus({ ...clientRepo(src, "red"), "pnpm-workspace.yaml": "shellEmulator: true\n" });
      const viaPnpm = await ingestFixDiff({ finding, diff: capturePatch(p, M5_FILE, dropParam(src)), targetDir: p.dir, baselineCommit: p.commit, allowlist: ["app/**"], runner: "pnpm" });
      const pnpmCheck = viaPnpm.evidence.clientChecks[0]!;
      expect(pnpmCheck.command).toBe("pnpm run test");
      expect(pnpmCheck.outputTail).toContain("client suite was already failing");
      expect(pnpmCheck.sandboxCause, pnpmCheck.outputTail).toBeDefined();
      expect(pnpmCheck.sandboxCause?.cause === "unknown" ? pnpmCheck.sandboxCause.reason : "").not.toContain("did not start the package script with Harvey's control shell");
      expect(pnpmCheck.sandboxCause).not.toHaveProperty("runnerFailed");
      expect(JSON.stringify(viaPnpm)).not.toMatch(/harvey-control-[0-9a-f]/);
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    }
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
      const check = ingest.evidence.clientChecks[0]!;
      expect(check.skipped).toBe("pre-existing-failure-on-baseline");
      expect(check.outputTail).toContain("client suite was already failing"); // visible, not swallowed
      expect(ingest.green).toBe(true);
    } finally {
      logged.mockRestore();
      vi.unstubAllEnvs();
    }
  });

  // GitLab #2454: the other cause. The suite passes wherever it may read a file outside the checkout, so its failure inside
  // the sandbox is the sandbox's: the check stays not-verified-in-sandbox, and the reason names the denied read.
  it("a check that fails on the baseline only because the sandbox denied it stays not-verified-in-sandbox, naming the denied operation (needs sandbox reports)", async () => {
    await requireSandboxReports();
    const outside = realpathSync(mkdtempSync(join(tmpdir(), "harvey-2454-outside-")));
    partials.push(outside);
    const shared = join(outside, "shared-fixture.txt");
    writeFileSync(shared, "fixture\n");
    const src = readCalibration(M5_FILE);
    const c = corpus({ ...clientRepo(src, "ok"), "client-test.js": `require("node:fs").readFileSync(${JSON.stringify(shared)}, "utf8");\nconsole.log("client suite ok");\n` });
    const diff = capturePatch(c, M5_FILE, dropParam(src));
    if (clientSandbox().kind === "seatbelt") {
      const sandboxed = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
      const check = sandboxed.evidence.clientChecks[0]!;
      expect(check.sandboxCause, check.outputTail).toMatchObject({ cause: "sandbox-denial" });
      expect(check.sandboxCause, check.outputTail).toHaveProperty("denied", expect.arrayContaining(["file-read-data (a path outside the checkout)"]));
      expect(check.skipped).toBe("not-verified-in-sandbox");
      expect(check.outputTail).toContain("the sandbox denied it what a control run of the same runner with a script that does nothing was not denied: ");
      expect(check.outputTail).toContain("file-read-data (a path outside the checkout)");
      expect(sandboxed.green).toBe(false);
      expect(sandboxed.rejectReason).toContain("npm run test (failed on the baseline inside Harvey's sandbox, which gives the client's commands no network and no file outside the checkout, and the sandbox denied it beyond a control run: ");
      expect(sandboxed.rejectReason).toContain("file-read-data (a path outside the checkout)");
      // 424-S1-2: Harvey's own evidence line and the reason do not name the denied path (the suite's own output still may).
      const harveyLines = check.outputTail.split("\n").filter((line) => line.startsWith("[harvey]")).join("\n");
      for (const text of [harveyLines, sandboxed.rejectReason ?? ""]) expect(text).not.toContain(outside);
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    }
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
      expect(ingest.evidence.clientChecks[0]!.exitCode).toBe(0);
      expect(ingest.green).toBe(true);
    } finally {
      logged.mockRestore();
    }
  });

  // 434-R1-1: the profile denies replacing a write root (GitLab #2506). A suite that removes its whole TMPDIR fails on that
  // rule, so the failure is the sandbox's: it must come out not-verified-in-sandbox, never pre-existing-failure-on-baseline,
  // which it would if that rule's reports carried no run tag. Sandboxed hosts only: the suite refuses to delete any folder
  // that is not a sandbox run's own, so it never removes an operator's temporary folder. It empties the folder by hand and
  // then removes it: fs.rmSync also reads the disk's free space, which the sandbox denies too (MEASURED 2026-12-03), and
  // that unrelated denial would hold the check back even with the write-root rule untagged, so the row would prove nothing.
  it.runIf(clientSandbox().kind === "seatbelt")("a check that removes its whole TMPDIR under the sandbox stays not-verified-in-sandbox (needs sandbox reports)", async () => {
    await requireSandboxReports();
    const src = readCalibration(M5_FILE);
    const suite = [
      "const fs = require(\"node:fs\");",
      "const t = process.env.TMPDIR ?? \"\";",
      "if (!t.includes(\"harvey-client-run-\")) { console.error(\"not a sandbox run folder\"); process.exit(3); }",
      "const wipe = (dir) => { for (const name of fs.readdirSync(dir)) { const p = `${dir}/${name}`; if (fs.lstatSync(p).isDirectory()) { wipe(p); fs.rmdirSync(p); } else fs.unlinkSync(p); } };",
      "try { wipe(t); fs.rmdirSync(t); } catch (error) { console.error(`client suite could not clean up: ${error.code}`); process.exit(1); }",
      "console.log(\"client suite ok\");",
      "",
    ].join("\n");
    const c = corpus({ ...clientRepo(src, "ok"), "client-test.js": suite });
    const sandboxed = await ingestFixDiff({ finding, diff: capturePatch(c, M5_FILE, dropParam(src)), targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    const check = sandboxed.evidence.clientChecks[0]!;
    expect(check.outputTail).not.toContain("not a sandbox run folder");
    expect(check.outputTail).toContain("client suite could not clean up: EPERM");
    expect(check.skipped, check.outputTail).toBe("not-verified-in-sandbox");
    expect(check.sandboxCause).not.toMatchObject({ cause: "client-code" });
    expect(check.sandboxCause, check.outputTail).toHaveProperty("denied", expect.arrayContaining(["file-write-unlink (a path outside the checkout)"]));
    expect(sandboxed.green).toBe(false);
  });

  // 2519: the row above also draws an unrelated system-info denial, so with the write-root rule untagged its check is still held
  // back and only the named-denial assertion goes red. A rename draws no other report: with the rule untagged it is
  // classified client-code, a false green. The suite refuses to touch any folder that is not a sandbox run's own TMPDIR, and
  // it renames that folder to a sibling name, so a sandbox that allowed it moves only the run's own folder.
  it.runIf(clientSandbox().kind === "seatbelt")("a check that renames its whole TMPDIR under the sandbox is a sandbox denial, never client code (needs sandbox reports)", async () => {
    await requireSandboxReports();
    const src = readCalibration(M5_FILE);
    const suite = [
      "const fs = require(\"node:fs\");",
      "const t = (process.env.TMPDIR ?? \"\").replace(/\\/+$/, \"\");",
      "if (!/\\/harvey-client-run-[^/]+\\/tmp$/.test(t)) { console.error(\"not a sandbox run folder\"); process.exit(3); }",
      "try { fs.renameSync(t, `${t}-moved`); } catch (error) { console.error(`client suite could not move its folder: ${error.code}`); process.exit(1); }",
      "console.log(\"client suite ok\");",
      "",
    ].join("\n");
    const c = corpus({ ...clientRepo(src, "ok"), "client-test.js": suite });
    const sandboxed = await ingestFixDiff({ finding, diff: capturePatch(c, M5_FILE, dropParam(src)), targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    const check = sandboxed.evidence.clientChecks[0]!;
    expect(check.outputTail).not.toContain("not a sandbox run folder");
    expect(check.outputTail).toContain("client suite could not move its folder: EPERM");
    expect(check.sandboxCause, check.outputTail).toMatchObject({ cause: "sandbox-denial" });
    expect(check.skipped, check.outputTail).toBe("not-verified-in-sandbox");
    expect(check.sandboxCause).not.toMatchObject({ cause: "client-code" });
    expect(sandboxed.green).toBe(false);
  });

  // 410-R3-1: an operator checkout whose node_modules is a link (a store inside the checkout here; a shared install
  // linked into a worktree is the same shape). On main it verifies green. Refusing the link is containment only where the
  // commands run sandboxed, so with no sandbox it is linked and run as on main; under the sandbox it is refused, and the
  // reason names the one lever that changes that, not the loopback lever, which does not.
  it("verifies a checkout whose node_modules is a link as main does with no sandbox, and refuses it under the sandbox with the lever that applies", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus({ ...clientRepo(src, "ok"), ".gitignore": "node_modules\n.store\n", "client-test.js": "require('./node_modules/installed.js');\n" });
    mkdirSync(join(c.dir, ".store", "nm"), { recursive: true });
    writeFileSync(join(c.dir, ".store", "nm", "installed.js"), "module.exports = 1;\n");
    symlinkSync(join(c.dir, ".store", "nm"), join(c.dir, "node_modules"), "dir");
    const diff = capturePatch(c, M5_FILE, dropParam(src));
    const input = { finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM };
    if (clientSandbox().kind === "seatbelt") {
      const refused = await ingestFixDiff(input);
      expect(refused.green).toBe(false);
      expect(refused.evidence.clientChecks[0]!.notRun).toContain("the client checkout's node_modules is a link, or leads outside the checkout");
      expect(refused.rejectReason).toContain("not run: the client checkout's node_modules is a link");
      expect(refused.rejectReason).toContain("HARVEY_CLIENT_SANDBOX=unavailable runs the checks with no sandbox");
      expect(refused.rejectReason).not.toContain("HARVEY_CLIENT_SANDBOX_LOOPBACK");
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    }
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const open = await ingestFixDiff(input);
      expect(open.evidence.clientChecks).toMatchObject([{ exitCode: 0 }]);
      expect(open.evidence.clientChecks[0]!.skipped).toBeUndefined();
      expect(open.green).toBe(true);
    } finally {
      logged.mockRestore();
      vi.unstubAllEnvs();
    }
  });

  // #1529. The baseline is a property of (targetDir, baselineCommit, workspace, command) — identical
  // for every finding in one batch — and running it per fix made an N-fix batch execute the client's
  // own suite 2N times. These two tests are the same workload with and without the shared map, so the
  // saving is a measured difference rather than an assertion about one run.
  it("runs a distinct baseline command ONCE across two ingests that share a cache", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const diff = capturePatch(c, M5_FILE, dropParam(src));
    const baselineCache: BaselineCache = new Map();
    const args = { finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM, baselineCache };

    const first = await ingestFixDiff(args);
    const second = await ingestFixDiff(args);
    expect(first.baseline).toMatchObject({ requested: 1, executed: 1 });
    expect(second.baseline).toMatchObject({ requested: 1, executed: 0 });
    // The saving is real time, not just a counter: the second ingest spends none of it on a baseline.
    // Stated as a RATIO, not as an exact 0 (#1674). `durationMs` is `Date.now() - started` around the
    // work, so a cache hit that does no work still reads 1 whenever the clock ticks between the two
    // reads — a real elapsed measurement, and the exact-zero form failed CI on that (run 30618536115,
    // `expected 1 to be +0`). The ratio keeps the failing direction the exact form had: with the cache
    // removed the second ingest re-runs the same worktree + client suite, so the two are comparable
    // and 10x apart is unreachable. It is also more robust on a slow runner, not less — load inflates
    // the executed run, while the cache hit spawns nothing.
    expect(first.baseline.durationMs).toBeGreaterThan(0);
    expect(second.baseline.durationMs * 10).toBeLessThan(first.baseline.durationMs);
    // And the second fix is still scored on the same evidence — a cheaper run, not a weaker one.
    expect(second.green).toBe(true);
    expect(second.evidence.clientChecks.map((x) => x.command)).toEqual(["npm run test"]);
  });

  // NEGATIVE CONTROL for the test above: without the shared map the SAME workload runs the baseline
  // twice. If this ever reported 1 the assertion above would be measuring nothing.
  it("NEGATIVE CONTROL: with no shared cache the same two ingests baseline the command twice", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const diff = capturePatch(c, M5_FILE, dropParam(src));
    const args = { finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM };

    const runs = [await ingestFixDiff(args), await ingestFixDiff(args)];
    expect(runs.map((r) => r.baseline.executed)).toEqual([1, 1]);
    expect(runs.reduce((n, r) => n + r.baseline.executed, 0)).toBe(2);
  });

  // #1464. #1529's saving was written for a SERIAL batch: a map of finished runs is only populated
  // once the first ingest returns, so the moment the ingest chain became async two overlapping
  // ingests would both find it empty and both run the client's own suite. The cache holds the
  // in-flight PROMISE, registered before the first await, which is what makes this hold. Reverting
  // `cache.set(..., fresh.then(...))` in src/fix/interactive.ts to a post-await value write turns
  // this red (executed reads [1, 1]) while the serial test above stays green.
  it("runs a distinct baseline command ONCE across two CONCURRENT ingests that share a cache", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const diff = capturePatch(c, M5_FILE, dropParam(src));
    const baselineCache: BaselineCache = new Map();
    const args = { finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM, baselineCache };

    const [first, second] = await Promise.all([ingestFixDiff(args), ingestFixDiff(args)]);
    expect(first!.baseline.requested + second!.baseline.requested).toBe(2); // both asked for it
    expect(first!.baseline.executed + second!.baseline.executed).toBe(1); // exactly one ran it
    expect(first!.green).toBe(true);
    expect(second!.green).toBe(true);
    expect(second!.evidence.clientChecks.map((x) => x.command)).toEqual(["npm run test"]);
  });

  // A cache keyed only on (workspace, command) would serve one engagement's baseline to another.
  it("keys the shared baseline on the checkout and the pinned commit, not on the command alone", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus(clientRepo(src, "ok"));
    const diff = capturePatch(c, M5_FILE, dropParam(src));
    const baselineCache: BaselineCache = new Map();
    await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM, baselineCache });
    const key = [...baselineCache.keys()][0] as string;
    expect(key).toContain(c.commit);
    expect(key).toContain(c.dir);
  });

  it("discovers a pull_request-triggered workflow's run: steps alongside the package.json scripts", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus({
      ...clientRepo(src, "ok"),
      ".github/workflows/ci.yml": "on:\n  pull_request:\njobs:\n  x:\n    steps:\n      - run: node client-test.js\n",
      ".github/workflows/deploy.yml": "on:\n  push:\njobs:\n  y:\n    steps:\n      - run: node -e \"process.exit(1)\"\n",
    });
    const diff = capturePatch(c, M5_FILE, dropParam(src));

    const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    // The PR-triggered step is in; the push-only workflow's failing step is NOT (it would have made
    // this red for a reason no pull request would ever have surfaced).
    expect(ingest.evidence.clientChecks.map((x) => x.command)).toEqual(["npm run test", "node client-test.js"]);
    expect(ingest.green).toBe(true);
  });

  it("runs a workflow check in its declared directory and rejects its baseline-0 to fixed-7 regression", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus({
      [M5_FILE]: src,
      "package.json": `${JSON.stringify({ name: "client", private: true, scripts: { test: "node root-check.cjs" } }, null, 2)}\n`,
      "root-check.cjs": "console.log(`root cwd=${process.cwd()}`);\n",
      "apps/web/check.cjs": [
        "const { readFileSync } = require('node:fs');",
        "const { resolve } = require('node:path');",
        "console.log(`workflow cwd=${process.cwd()}`);",
        `const source = readFileSync(resolve(process.cwd(), "../..", ${JSON.stringify(M5_FILE)}), "utf8");`,
        "process.exit(source.includes('request: Request') ? 0 : 7);",
        "",
      ].join("\n"),
      ".github/workflows/ci.yml": [
        "on: [pull_request]",
        "jobs:",
        "  test:",
        "    defaults:",
        "      run:",
        "        working-directory: apps/web",
        "    steps:",
        "      - run: node check.cjs",
      ].join("\n"),
    });
    const diff = capturePatch(c, M5_FILE, dropParam(src));

    const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    expect(ingest.execution.outcome).toBe("diff-verified");
    expect(ingest.evidence.detectorAfter.fired).toBe(false);
    const root = ingest.evidence.clientChecks.find((check) => check.command === "npm run test")!;
    const workflow = ingest.evidence.clientChecks.find((check) => check.command === "node check.cjs")!;
    expect(root).toMatchObject({ exitCode: 0, cwd: expect.stringMatching(/harvey-fix-[^/]+$/) });
    expect(root.skipped).toBeUndefined();
    expect(root.outputTail).toContain("root cwd=");
    expect(workflow).toMatchObject({ exitCode: 7, cwd: expect.stringMatching(/harvey-fix-[^/]+\/apps\/web$/) });
    expect(workflow.skipped).toBeUndefined();
    expect(workflow.outputTail).toContain("workflow cwd=");
    expect(ingest.baseline.checks).toContainEqual({ command: "node check.cjs", workspace: "apps/web", exitCode: 0 });
    expect(ingest.green).toBe(false);
    expect(ingest.rejectReason).toContain("node check.cjs (exit 7)");
  });

  it("rejects an admitted malformed workflow while retaining the valid root check", async () => {
    const src = readCalibration(M5_FILE);
    const c = corpus({
      ...clientRepo(src, "ok"),
      ".github/workflows/broken.yml": [
        "on: [pull_request]",
        "jobs:",
        "  test:",
        "    steps:",
        "      - run: [node missing-close.cjs",
      ].join("\n"),
    });
    const diff = capturePatch(c, M5_FILE, dropParam(src));

    const ingest = await ingestFixDiff({ finding, diff, targetDir: c.dir, baselineCommit: c.commit, allowlist: ["app/**"], runner: NPM });
    expect(ingest.execution.outcome).toBe("diff-verified");
    expect(ingest.evidence.detectorAfter.fired).toBe(false);
    expect(ingest.evidence.clientChecks).toContainEqual(expect.objectContaining({ command: "npm run test", exitCode: 0 }));
    expect(ingest.evidence.clientChecks).toContainEqual(expect.objectContaining({
      command: "workflow discovery failed: broken.yml",
      exitCode: 1,
      outputTail: "workflow YAML could not be parsed; CI commands were not discovered",
    }));
    expect(ingest.green).toBe(false);
    expect(ingest.rejectReason).toContain("workflow discovery failed: broken.yml (exit 1)");
  });
});

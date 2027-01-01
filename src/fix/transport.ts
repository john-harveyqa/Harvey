// Branch + push + draft-PR transport (design §1.4/§3.1/§6/§7). THIS IS THE FIRST PRIVILEGED,
// NETWORK-WRITING CODE PATH IN THE REPO. Every git push and every gh call goes through the one wrapped
// client below, where the push-ref and protected-branch rails are enforced at the WRAPPER, not left to
// a caller to remember (§3.1 rule 1). The only PR-affecting command the pipeline may issue is
// the fixed pull-request creation endpoint with draft=true; there is NO merge, ready-for-review,
// or repo-settings call anywhere in this
// module — absent, not merely unused (§6 Phase 1). Outbound operations run only when a caller invokes
// them explicitly; nothing here touches git or the network at import time. A draft PR is opened ONLY on
// a verified-green result, and `--dry-run` (the default) withholds every push.

import { execFileSync } from "node:child_process";
import { operatorGhEnv, pushClientCommit, runClientGit, type FixCommitRecipe } from "../client-git.js";
import { realpathSync } from "node:fs";
import { dirname, isAbsolute, join, parse } from "node:path";
import { fileURLToPath } from "node:url";
import type { Finding, MaskedName } from "../findings.js";
import type { FixPlan } from "./plan.js";
import { fixBranch, fixCommitMessage, prTitle, renderPrBody, type FixResult } from "./result.js";
import { checkPushRef, isDenied, isProtectedBranch } from "./rails.js";
import { deadlineOptions, killedByDeadline, killedWrite } from "../host-deadline.js";
import { HOST_ANSWER_TIMEOUT_SECONDS } from "../rate-limit-retry.js";
import type { VerificationEvidence } from "./verify.js";

// Injectable so tests never shell out to real git/gh, and so a refusal can be proven to happen BEFORE
// any command is issued (the fake records calls; the refusal tests assert it was never called).
export type CommandRunner = (file: "git" | "gh", args: string[], cwd: string, input?: string) => string;

const defaultRunner = (file: Parameters<CommandRunner>[0], args: string[], cwd: string, input?: string, timeoutSeconds = HOST_ANSWER_TIMEOUT_SECONDS): string => {
  if (file === "git") {
    // GitLab #2348: a git read in the client checkout runs none of the commands its configuration names. GitLab #2413:
    // the live push runs from a clone Harvey makes, with the operator's credentials and none of the client's configuration.
    // GitLab #3114: assertNotHarveyItself asks which repository holds a folder of whatever repository does; no history is read.
    if (args.join(" ") === "rev-parse --git-common-dir") return runClientGit(cwd, args, { repository: "work-tree-inventory" }).trim();
    if (args[0] !== "push") return runClientGit(cwd, args, input === undefined ? {} : { input }).trim();
    const refspec = args.length === 3 && args[1] === "origin" ? /^([^:]+):refs\/heads\/(.+)$/.exec(args[2]!) : null;
    // GitLab #2442: the push's input is the recipe the fix commit is rebuilt from (pushFixBranch).
    if (!refspec || input === undefined) throw new Error(`the transport pushes only \`push origin <fix commit>:refs/heads/<branch>\` with the fix commit's recipe, not \`git ${args.join(" ")}\``);
    pushClientCommit(cwd, refspec[1]!, JSON.parse(input) as FixCommitRecipe, refspec[2]!);
    return "";
  }
  // GitLab #2413: gh names the repository through GH_REPO and starts in the filesystem root, so it reads no repository
  // and runs nothing the client's checkout names; its environment carries no HARVEY_* or engagement variable.
  const env = operatorGhEnv(cwd);
  try {
    return execFileSync("gh", args, { cwd: parse(process.execPath).root, env, encoding: "utf8", input, stdio: ["pipe", "pipe", "pipe"], ...deadlineOptions(timeoutSeconds) }).trim();
  } catch (error) {
    // GitLab #3912: the draft may have been created before the kill. The arguments named hold no body; nothing retries.
    if (killedByDeadline(error)) throw killedWrite(error, `gh ${args.slice(0, 4).join(" ")}`, timeoutSeconds, "A draft pull request may exist for the pushed branch: verify the remote before retrying. Output withheld.");
    // The remote may echo the submitted body. Do not retain the original error or its streams.
    const status = error !== null && typeof error === "object" && "status" in error && typeof error.status === "number" ? `exit ${error.status}` : "spawn failure";
    throw new Error(`gh transport failed (${status}); output withheld (verify the remote before retrying)`);
  }
};

interface GitGhClient {
  targetDir: string;
  dryRun: boolean; // §3.1 rule 5 default — the first run of every engagement withholds all pushes
  protectedBranches: string[];
  run: CommandRunner;
}

export function createClient(opts: {
  targetDir: string;
  dryRun?: boolean;
  protectedBranches?: string[];
  run?: CommandRunner;
  ghTimeoutSeconds?: number;
}): GitGhClient {
  return {
    targetDir: opts.targetDir,
    dryRun: opts.dryRun ?? true, // default DRY-RUN — a live push is an explicit opt-in
    protectedBranches: opts.protectedBranches ?? [],
    run: opts.run ?? ((file, args, cwd, input) => defaultRunner(file, args, cwd, input, opts.ghTimeoutSeconds)),
  };
}

// A Harvey remote is a worse failure than a bad diff (§925 safety note): the push path gets the same
// self-protection as executeFixDiff. Worktrees share --git-common-dir with their primary checkout.
function gitCommonDir(client: GitGhClient, dir: string): string {
  const out = client.run("git", ["rev-parse", "--git-common-dir"], dir);
  return realpathSync.native(isAbsolute(out) ? out : join(dir, out));
}

function assertNotHarveyItself(client: GitGhClient): void {
  const self = gitCommonDir(client, dirname(fileURLToPath(import.meta.url)));
  if (gitCommonDir(client, client.targetDir) === self) {
    throw new Error(`refusing to push to Harvey's own repository (${client.targetDir})`);
  }
}

// The fix branch's name, ref-checked at the wrapper. GitLab #2348: nothing is created here. It used to be `checkout -b`
// in the client's own working copy, even in a dry run, which wrote into it (unfiltered bytes, a tree a client
// core.worktree could send anywhere) and fired its hooks; the branch is now made only by a live push, beside it.
function fixBranchRef(client: GitGhClient, findingId: string): string {
  const ref = fixBranch(findingId);
  assertRefPushable(client, ref);
  return ref;
}

// The wrapper-level rail (§3.1 rule 1): a non-harvey/fix ref or a protected-branch target is refused
// HERE, before any git command runs — a caller cannot bypass it by forgetting to ask.
function assertRefPushable(client: GitGhClient, ref: string): void {
  const refCheck = checkPushRef(ref);
  if (!refCheck.ok) throw new Error(refCheck.violation);
  const branch = ref.replace(/^refs\/heads\//, "");
  if (isProtectedBranch(branch, client.protectedBranches)) throw new Error(`refusing push to protected branch: ${branch}`);
}

/** The fix commit the evidence names, and the recipe it is rebuilt from where it is pushed (GitLab #2442). */
interface FixCommitToPush extends FixCommitRecipe {
  commit: string;
}

// A live push of the fix commit to the remote branch `ref`. GitLab #2442: it used to push the baseline, so the branch held
// none of the verified change. GitLab #2413: one refspec push writes nothing into the client's repository: no local
// branch (the former `git branch`), no upstream setting (`-u`) and no remote-tracking ref.
export function pushFixBranch(client: GitGhClient, ref: string, fix?: FixCommitToPush): { pushed: boolean; reason?: string } {
  assertRefPushable(client, ref);
  if (client.dryRun) return { pushed: false, reason: "--dry-run: push withheld" };
  assertNotHarveyItself(client);
  if (fix === undefined) throw new Error("refusing a push with no fix commit: the branch would hold none of the verified change");
  const branch = ref.replace(/^refs\/heads\//, "");
  const { commit, ...recipe } = fix;
  client.run("git", ["push", "origin", `${commit}:refs/heads/${branch}`], client.targetDir, JSON.stringify(recipe));
  return { pushed: true };
}

interface DraftPrInput {
  base: string; // the client's default branch — the PR targets it, never stacks
  head: string; // harvey/fix/<id>
  title: string;
  body: string;
}

// The ONLY PR-affecting command the pipeline issues. Draft always; the operator flips to ready (§1.5).
export function openDraftPr(client: GitGhClient, input: DraftPrInput): { url?: string; opened: boolean; reason?: string } {
  assertRefPushable(client, input.head);
  if (client.dryRun) return { opened: false, reason: "--dry-run: draft PR withheld" };
  assertNotHarveyItself(client);
  // The CLI's --title flag has no stdin form. The fixed draft-create API accepts the complete
  // title/body as JSON stdin without placing either value in argv or another process environment.
  let reply: string;
  try {
    reply = client.run(
      "gh",
      ["api", "--method", "POST", "repos/{owner}/{repo}/pulls", "--input", "-", "--jq", "{url: .html_url, draft: .draft}"],
      client.targetDir,
      JSON.stringify({ base: input.base, head: input.head, title: input.title, body: input.body, draft: true, maintainer_can_modify: true }),
    );
  } catch (error) {
    // 408-S1-2: the launcher's refusal to start gh (it names no path or payload) withholds the PR with its reason.
    if (error instanceof Error && error.message.startsWith("client-git: ")) return { opened: false, reason: `draft PR withheld: ${error.message.slice("client-git: ".length)}` };
    throw error;
  }
  try {
    const result: unknown = JSON.parse(reply);
    if (result !== null && typeof result === "object" && "draft" in result && result.draft === true && "url" in result && typeof result.url === "string") {
      const url = new URL(result.url);
      if (url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash && /^\/[^/]+\/[^/]+\/pull\/[1-9]\d*$/.test(url.pathname)) {
        return { url: result.url, opened: true };
      }
    }
  } catch { /* An invalid reply is not proof that creation succeeded; never echo its payload. */ }
  throw new Error("gh draft PR creation returned an invalid draft response; output withheld (verify the remote before retrying)");
}

// §7 rollback paragraph must be TRUE for every PR opened (enforcement mirror of §3.1 rule 6): no
// migrations, no dependency changes, no config changes. Returns the offending path, if any.
const ROLLBACK_UNSAFE: readonly RegExp[] = [
  /(^|\/)migrations?\//i,
  /\.sql$/i,
  /(^|\/)package(-lock)?\.json$/,
  /(^|\/)pnpm-lock\.yaml$/,
  /(^|\/)yarn\.lock$/,
  /(^|\/)(next|vite|vercel|tsconfig|astro|svelte)\.config\.[cm]?[jt]s(on)?$/i,
];

export function violatesRollback(files: string[]): string | undefined {
  return files.find((f) => isDenied(f) || ROLLBACK_UNSAFE.some((re) => re.test(f.replace(/^\.\//, ""))));
}

interface DeliverInput {
  finding: Finding;
  plan: FixPlan;
  evidence: VerificationEvidence;
  operator: string;
  baseBranch: string; // client's default branch
  summary: string; // imperative PR-title summary
  tiersUsed: FixPlan["tier"][];
  diff: string; // the verified diff: with the evidence's baseline and fix commit date, what the fix commit is rebuilt from
  maskedNames?: readonly MaskedName[]; // the findings document's, masked in the pull request's title and body
}

// Turn a verified fix into a draft PR (or an honest recommend-only). A PR is opened ONLY when the
// evidence computed green (§925 acceptance); a non-green fix is recommend-only with the failure
// evidence attached — the transport is never reached. A green fix whose diff would falsify the rollback
// paragraph aborts rather than opening a PR that lies.
export function deliverFix(client: GitGhClient, input: DeliverInput): FixResult {
  const { finding, plan, evidence } = input;
  const railEvents: string[] = [];
  const base: FixResult = { findingId: finding.id, outcome: "recommend-only", plan, evidence, tiersUsed: input.tiersUsed, railEvents };

  if (!evidence.green) {
    return { ...base, downgradeOrAbortReason: "verification not green — see attached evidence" };
  }

  const touched = [...plan.blastRadius.files, ...plan.blastRadius.createdFiles];
  const unsafe = violatesRollback(touched);
  if (unsafe) {
    railEvents.push(`rollback paragraph would be false (touches ${unsafe}) — aborting rather than opening a lying PR`);
    return { ...base, outcome: "aborted", downgradeOrAbortReason: `rollback-unsafe path in fix: ${unsafe}` };
  }

  // GitLab #2442: a branch without the fix commit would hold only the baseline, under a body that says it holds the fix.
  if (evidence.fixCommitDate === undefined) {
    const reason = `no fix commit was made (${evidence.fixCommitNotMade ?? "the evidence names none"}), so there is nothing to push`;
    railEvents.push(reason);
    return { ...base, downgradeOrAbortReason: `${reason} — draft PR withheld` };
  }

  const ref = fixBranchRef(client, finding.id);
  const body = renderPrBody({ ...base, outcome: "pr-opened", branch: ref }, finding, input.operator, input.maskedNames);
  const push = pushFixBranch(client, ref, { commit: evidence.worktreeCommit, baseline: evidence.baselineCommit, diff: input.diff, message: fixCommitMessage(finding.id), date: evidence.fixCommitDate });
  if (!push.pushed) {
    railEvents.push(push.reason ?? "push withheld");
    return { ...base, branch: ref, downgradeOrAbortReason: `${push.reason} — draft PR withheld pending a live run` };
  }
  const pr = openDraftPr(client, { base: input.baseBranch, head: ref, title: prTitle(finding, input.summary, input.maskedNames), body });
  if (!pr.opened) {
    railEvents.push(pr.reason ?? "draft PR withheld");
    return { ...base, branch: ref, downgradeOrAbortReason: `the branch was pushed; ${pr.reason ?? "draft PR withheld"}` };
  }
  return { ...base, outcome: "pr-opened", branch: ref, prUrl: pr.url, railEvents };
}

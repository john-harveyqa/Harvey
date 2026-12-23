import "./sync-stdio.js";
// Reviewer findings as merge-request threads (GitLab #1924), and as GitHub pull-request review threads
// (GitLab #2723). The supervisor runs this; reviewer agents stay read-only.
//
//   tools/harvey-tsx src/cli/review-threads.ts plan|post --pr N --verdict <file.json>   (plan posts nothing)
//   tools/harvey-tsx src/cli/review-threads.ts resolve --pr N --id <finding id> --reason fixed|wrong|intentional|not-material [--text "why"]
//   tools/harvey-tsx src/cli/review-threads.ts count   [--days N | --since ISO] [--until ISO] [--json]
//
// GitHub is the default forge since the cutover (GitLab #2730): name the pull request with `--pr N`
// (`--repo owner/name`, default john-harveyqa/Harvey). A GitLab merge request needs `--forge gitlab --mr N`;
// `--mr` alone is refused. `count` counts one forge only (GitHub unless `--forge gitlab`) and prints
// which, naming the command for the other. The GitHub repository is public: a home, scratch or temp path in a body is
// replaced by a placeholder and counted on a `rewritten:` line; a credential shape refuses the run (exit
// 1, nothing sent) and stderr names each finding, the rule and the text around the match with the match
// hidden, a security-pass finding included, and marker threads or Resolution replies from other authors are
// printed as `foreign:` and not used (src/review-threads-github.ts). `--allow-phrase "<exact words>"`
// (repeatable) with `--allowed-by <person>` releases a refusal that is only prose, and the thread or
// reply records both (GitLab #3355; rules in src/review-egress-prose.ts).
//
// `--api rest` is for a cloud session, which is refused GraphQL (GitLab #3269): the same commands run
// over REST and the session proxy's two thread routes (src/review-threads-cloud.ts). There a thread is
// public as soon as it is created; a run that fails part-way names the ones it left, and running post
// again skips them and posts the rest.
//
// post: one resolvable thread per blocking finding; a finding already carrying a thread (its id
// is in a hidden marker) is skipped, so re-posting a later round never duplicates.
// count: threads opened in the range, by how they were answered.
// Exit: 0 done; 2 bad flags or verdict; 1 the forge call failed.
import { readFileSync } from "node:fs";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";
import { RESOLUTIONS, collectRows, countAnswers, createGlabApi, formatCounts, mrsUpdatedSince, parseVerdict, postFindings, resolveFinding, type Resolution } from "../review-threads.js";
import { collectRowsGithub, createGhApi, parseRepo, postFindingsGithub, prsUpdatedSince, resolveFindingGithub } from "../review-threads-github.js";
import { createGhRestApi } from "../review-threads-cloud.js";
import { overrideFromArgv } from "../review-egress-prose.js";

const FLAGS = ["--mr", "--pr", "--forge", "--repo", "--api", "--verdict", "--id", "--reason", "--text", "--days", "--since", "--until", "--json", "--allow-phrase", "--allowed-by"] as const;
assertKnownFlags(FLAGS, process.argv.slice(2), { positionals: 1, repeatable: ["--allow-phrase"] });
const bad = (msg: string): never => { console.error(`review-threads: ${msg}`); process.exit(2); };
const [cmd] = positionalArgs(FLAGS);
const forge = arg("--forge") ?? "github";
if (forge !== "gitlab" && forge !== "github") bad("--forge must be gitlab or github");
const github = forge === "github";
if (github && arg("--mr") !== undefined) bad("--mr names a GitLab merge request; add --forge gitlab, or name the GitHub pull request with --pr");
if (!github && (arg("--pr") !== undefined || arg("--repo") !== undefined || arg("--api") !== undefined)) bad("--pr, --repo and --api name a GitHub pull request; drop --forge gitlab");
const override = ((): ReturnType<typeof overrideFromArgv> => { try { return overrideFromArgv(process.argv); } catch (e) { return bad(e instanceof Error ? e.message : String(e)); } })();
if (override && (!github || cmd === "count")) bad("--allow-phrase applies to plan, post and resolve on GitHub");
const via = arg("--api") ?? "graphql";
if (via !== "graphql" && via !== "rest") bad("--api must be graphql or rest");
const ghApi = (): ReturnType<typeof createGhApi> => (via === "rest" ? createGhRestApi() : createGhApi());
const positive = (flag: string, what: string): number => { const n = Number(arg(flag)); return Number.isInteger(n) && n > 0 ? n : bad(`${flag} must be a ${what}`); };
const mrNumber = (): number => positive("--mr", "merge request iid");
const prNumber = (): number => positive("--pr", "pull request number");
let repo = { owner: "", name: "" };
if (github) { try { repo = parseRepo(arg("--repo") ?? "john-harveyqa/Harvey"); } catch (e) { bad(e instanceof Error ? e.message : String(e)); } }

try {
  if (cmd === "post" || cmd === "plan") {
    const file = arg("--verdict") ?? bad("--verdict <file.json> is required");
    let findings: ReturnType<typeof parseVerdict> = [];
    try { findings = parseVerdict(JSON.parse(readFileSync(file, "utf8"))); } catch (e) { bad(`${file}: ${e instanceof Error ? e.message : String(e)}`); }
    const dry = cmd === "plan";
    const r = github ? postFindingsGithub(ghApi(), repo, prNumber(), findings, dry, undefined, override) : { ...postFindings(createGlabApi(), mrNumber(), findings, dry), foreign: [], rewritten: [] };
    console.log(`${dry ? "would post" : "posted"} ${r.posted.length}: ${r.posted.join(", ") || "-"}; already threaded ${r.skipped.length}: ${r.skipped.join(", ") || "-"}`);
    for (const line of r.foreign) console.log(`foreign: ${line}`);
    for (const line of r.rewritten) console.log(`rewritten: ${line}`);
  } else if (cmd === "resolve") {
    const reason = arg("--reason");
    if (!reason || !(RESOLUTIONS as readonly string[]).includes(reason)) bad(`--reason must be one of ${RESOLUTIONS.join("|")}`);
    const id = arg("--id") ?? bad("--id is required");
    if (github) for (const line of resolveFindingGithub(ghApi(), repo, prNumber(), id, reason as Resolution, arg("--text") ?? "", undefined, override).rewritten) console.log(`rewritten: ${line}`);
    else resolveFinding(createGlabApi(), mrNumber(), id, reason as Resolution, arg("--text") ?? "");
    console.log(`resolved ${id}: ${reason}`);
  } else if (cmd === "count") {
    const until = arg("--until") ? new Date(arg("--until")!) : new Date();
    const days = Number(arg("--days") ?? 30);
    const since = arg("--since") ? new Date(arg("--since")!) : new Date(until.getTime() - days * 86_400_000);
    if (Number.isNaN(since.getTime()) || Number.isNaN(until.getTime()) || !(days > 0)) bad("--days, --since and --until must be a positive number or valid dates");
    const { rows, foreign } = github ? collectRowsGithub(ghApi(), repo, prsUpdatedSince(ghApi(), repo, since)) : { rows: collectRows(createGlabApi(), mrsUpdatedSince(createGlabApi(), since)), foreign: [] };
    const c = countAnswers(rows, since, until);
    const scope = github
      ? `scope: GitHub pull requests of ${repo.owner}/${repo.name} only; GitLab merge-request threads are not included (run count --forge gitlab for those)`
      : "scope: GitLab merge requests only; GitHub pull-request threads are not included (run count, the default, for those)";
    if (process.argv.includes("--json")) console.log(JSON.stringify(github ? { forge, scope, foreign, ...c } : { forge, scope, ...c }, null, 2));
    else for (const line of [...formatCounts(c, since, until), scope, ...foreign.map((f) => `foreign: ${f}`)]) console.log(line);
  } else bad("expected a command: plan | post | resolve | count");
} catch (e) {
  console.error(`review-threads: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}

import "./sync-stdio.js";
// Issue claims on GitLab that end (GitLab #4353). The rules and reasons: src/claims.ts.
//
//   tools/harvey-tsx src/cli/claims.ts list
//   tools/harvey-tsx src/cli/claims.ts claim   --issue <iid> --person <name> --branch <branch> [--session <id>]
//   tools/harvey-tsx src/cli/claims.ts expire  --person <name> [--act]
//   tools/harvey-tsx src/cli/claims.ts release --issue <iid> --person <name> --reason <text>
//
// `--session` defaults to CLAUDE_CODE_SESSION_ID, which Claude Code sets in its shell; elsewhere pass it.
// `expire` without --act changes nothing. In a cloud session start it with GITLAB_TOKEN=proxy-injected;
// GitHub is read over `gh api` REST only.
// Exit: 0 done; 1 refused, a read failed (that issue, or on a failed list every issue, is left as it is) or a
// write failed; 2 bad flags.
import { arg, assertKnownFlags, positionalArgs } from "./args.js";
import { CLAIMS_PATHS, claimIssue, expireClaims, formatClaim, readClaims, releaseClaim, type Hosts } from "../claims.js";
import { GITHUB_REPO, githubApi } from "../github-read.js";
import { HOST_ANSWER_TIMEOUT_SECONDS } from "../rate-limit-retry.js";
import { createGlabApi } from "../review-threads.js";
import { parseRepo } from "../review-threads-github.js";
import { createCommentsApi } from "../review-verdicts.js";

const FLAGS = ["--issue", "--person", "--session", "--branch", "--reason"] as const;
// --act takes no value, so it is set aside before the value flags are checked.
const argv = process.argv.slice(2).filter((a) => a !== "--act");
const act = process.argv.includes("--act");
assertKnownFlags(FLAGS, argv, { positionals: 1 });
const bad = (msg: string): never => { console.error(`claims: ${msg}`); process.exit(2); };
const [cmd] = positionalArgs(FLAGS, argv);
const need = (flag: (typeof FLAGS)[number]): string => arg(flag) ?? bad(`${flag} is required`);
const issueNumber = (): number => {
  const text = need("--issue");
  return /^[1-9]\d*$/.test(text) ? Number(text) : bad(`--issue must be a GitLab issue number: ${text}`);
};
const allowed: Record<string, readonly string[]> = { list: [], claim: ["--issue", "--person", "--session", "--branch"], expire: ["--person"], release: ["--issue", "--person", "--reason"] };
if (cmd === undefined || !Object.hasOwn(allowed, cmd)) bad("expected a command: list | claim | expire | release");
const extra = FLAGS.filter((f) => process.argv.includes(f) && !allowed[cmd!]!.includes(f));
if (act && cmd !== "expire") extra.push("--act" as never);
if (extra.length) bad(`${cmd} takes no ${extra.join(", ")}`);

try {
  const hosts: Hosts = {
    gitlab: createGlabApi("glab", HOST_ANSWER_TIMEOUT_SECONDS, { allowed: CLAIMS_PATHS, tool: "claims", settle: "Read the issue's labels and notes before running the command again." }),
    github: githubApi,
    comments: createCommentsApi(),
    repo: parseRepo(GITHUB_REPO),
    now: Date.now,
  };
  if (cmd === "list") {
    const claims = readClaims(hosts);
    for (const c of claims) console.log(formatClaim(c, Date.now()));
    const count = (state: string): number => claims.filter((c) => c.state === state).length;
    console.log(`claims: ${claims.length} issues carry claimed: ${count("held")} held, ${count("expired")} expired, ${count("no claimant")} with no claimant, ${count("unread")} could not be read`);
    if (count("unread")) process.exitCode = 1;
  } else if (cmd === "claim") {
    const session = arg("--session") ?? process.env.CLAUDE_CODE_SESSION_ID ?? bad("--session is required: CLAUDE_CODE_SESSION_ID is not set here");
    console.log(`claimed: ${claimIssue(hosts, { issue: issueNumber(), person: need("--person"), session, branch: need("--branch") })}`);
  } else if (cmd === "release") {
    const issue = issueNumber();
    releaseClaim(hosts, { issue, person: need("--person"), reason: need("--reason") });
    console.log(`released: GitLab#${issue}`);
  } else {
    const r = expireClaims(hosts, need("--person"), act);
    for (const c of r.expired) console.log(formatClaim(c, Date.now()));
    for (const c of r.kept) console.log(`kept, claimed again since the listing: ${formatClaim(c, Date.now())}`);
    for (const line of r.failed) console.error(`claims: ${line}`);
    console.log(act ? `claims: released ${r.released.length} of ${r.expired.length}; ${r.failed.length} not released` : `claims: ${r.expired.length} would be released; nothing was changed (pass --act to release)`);
    if (r.failed.length) process.exitCode = 1;
  }
} catch (e) {
  console.error(`claims: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}

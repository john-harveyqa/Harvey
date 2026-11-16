import "./sync-stdio.js";
// Reviewer findings as merge-request threads (GitLab #1924). The supervisor runs this; reviewer
// agents stay read-only.
//
//   tools/harvey-tsx src/cli/review-threads.ts plan|post --mr N --verdict <file.json>   (plan posts nothing)
//   tools/harvey-tsx src/cli/review-threads.ts resolve --mr N --id <finding id> --reason fixed|wrong|intentional|not-material [--text "why"]
//   tools/harvey-tsx src/cli/review-threads.ts count   [--days N | --since ISO] [--until ISO] [--json]
//
// post: one resolvable discussion per blocking finding; a finding already carrying a thread (its id
// is in a hidden marker) is skipped, so re-posting a later round never duplicates.
// count: threads opened in the range, by how they were answered.
// Exit: 0 done; 2 bad flags or verdict; 1 GitLab unreachable.
import { readFileSync } from "node:fs";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";
import { RESOLUTIONS, collectRows, countAnswers, createGlabApi, formatCounts, mrsUpdatedSince, parseVerdict, postFindings, resolveFinding, type Resolution } from "../review-threads.js";

const FLAGS = ["--mr", "--verdict", "--id", "--reason", "--text", "--days", "--since", "--until", "--json"] as const;
assertKnownFlags(FLAGS, process.argv.slice(2), { positionals: 1 });
const bad = (msg: string): never => { console.error(`review-threads: ${msg}`); process.exit(2); };
const [cmd] = positionalArgs(FLAGS);
const mrNumber = (): number => { const n = Number(arg("--mr")); return Number.isInteger(n) && n > 0 ? n : bad("--mr must be a merge request iid"); };

try {
  const api = createGlabApi();
  if (cmd === "post" || cmd === "plan") {
    const file = arg("--verdict") ?? bad("--verdict <file.json> is required");
    let findings: ReturnType<typeof parseVerdict> = [];
    try { findings = parseVerdict(JSON.parse(readFileSync(file, "utf8"))); } catch (e) { bad(`${file}: ${e instanceof Error ? e.message : String(e)}`); }
    const dry = cmd === "plan";
    const r = postFindings(api, mrNumber(), findings, dry);
    console.log(`${dry ? "would post" : "posted"} ${r.posted.length}: ${r.posted.join(", ") || "-"}; already threaded ${r.skipped.length}: ${r.skipped.join(", ") || "-"}`);
  } else if (cmd === "resolve") {
    const reason = arg("--reason");
    if (!reason || !(RESOLUTIONS as readonly string[]).includes(reason)) bad(`--reason must be one of ${RESOLUTIONS.join("|")}`);
    resolveFinding(api, mrNumber(), arg("--id") ?? bad("--id is required"), reason as Resolution, arg("--text") ?? "");
    console.log(`resolved ${arg("--id")}: ${reason}`);
  } else if (cmd === "count") {
    const until = arg("--until") ? new Date(arg("--until")!) : new Date();
    const days = Number(arg("--days") ?? 30);
    const since = arg("--since") ? new Date(arg("--since")!) : new Date(until.getTime() - days * 86_400_000);
    if (Number.isNaN(since.getTime()) || Number.isNaN(until.getTime()) || !(days > 0)) bad("--days, --since and --until must be a positive number or valid dates");
    const c = countAnswers(collectRows(api, mrsUpdatedSince(api, since)), since, until);
    if (process.argv.includes("--json")) console.log(JSON.stringify(c, null, 2));
    else for (const line of formatCounts(c, since, until)) console.log(line);
  } else bad("expected a command: plan | post | resolve | count");
} catch (e) {
  console.error(`review-threads: GitLab call failed: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}

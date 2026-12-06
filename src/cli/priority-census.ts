import "./sync-stdio.js";
// Priority census (GitLab #2592), read at sweep start: open issues with no priority label (0
// expected), open issues with more than one, and the open P1s with their titles.
//
//   tools/harvey-tsx src/cli/priority-census.ts [--json]
//   tools/harvey-tsx src/cli/priority-census.ts --mr <iid>
//
// --mr reads the merge request description, takes every `follow-up: #N` line and exits 1 naming
// each that is missing, closed, or carries no or two of P1/P2/P3. Run it before merging.
//
// Exit: 0 reported (census) or every follow-up rated (--mr); 1 a follow-up failed, or GitLab
// unreachable (never a pass); 2 bad flags.
import { execFileSync } from "node:child_process";
import { arg, assertKnownFlags } from "./args.js";
import { checkMrFollowUps, collectPriorityCensus, formatPriorityCensus } from "../priority-census.js";

assertKnownFlags(["--json", "--mr"] as const);

const api = (path: string): unknown => JSON.parse(execFileSync("glab", ["api", path], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }));

const mr = arg("--mr");
if (mr !== undefined && !/^\d+$/.test(mr)) {
  console.error(`--mr: not a merge request number: ${mr}`);
  process.exit(2);
}

try {
  if (mr !== undefined) {
    const r = checkMrFollowUps(api, Number(mr));
    for (const line of r.lines) console.log(line);
    process.exitCode = r.ok ? 0 : 1;
  } else {
    const census = collectPriorityCensus(api);
    if (process.argv.includes("--json")) console.log(JSON.stringify(census, null, 2));
    else for (const line of formatPriorityCensus(census)) console.log(line);
  }
} catch (e) {
  console.error(`priority-census: could not read GitLab, so nothing is reported: ${e instanceof Error ? e.message : String(e)}`);
  process.exitCode = 1;
}

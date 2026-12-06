import "./sync-stdio.js";
// Priority census (GitLab #2592), read at sweep start: open issues with no priority label (0
// expected), open issues with more than one, and the open P1s with their titles.
//
//   tools/harvey-tsx src/cli/priority-census.ts [--json]
//
// Exit: 0 reported (whatever the counts: the sweep supervisor reads them); 1 GitLab unreachable.
import { execFileSync } from "node:child_process";
import { assertKnownFlags } from "./args.js";
import { collectPriorityCensus, formatPriorityCensus } from "../priority-census.js";

assertKnownFlags(["--json"] as const);

try {
  const census = collectPriorityCensus((path) => JSON.parse(execFileSync("glab", ["api", path], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })));
  if (process.argv.includes("--json")) console.log(JSON.stringify(census, null, 2));
  else for (const line of formatPriorityCensus(census)) console.log(line);
} catch (e) {
  console.error(`priority-census: could not read GitLab, so nothing is reported: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}

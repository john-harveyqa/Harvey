// Check the review-replay cases for private text (GitLab #3410), and keep the excused list.
//
//   tools/harvey-tsx src/cli/replay-case-privacy.ts                    # list every match by case and rule, never the text
//   tools/harvey-tsx src/cli/replay-case-privacy.ts --update-baseline   # lower the baseline after a case is cleaned
//
// --update-baseline creates a missing baseline from what is there, and otherwise only lowers it.
// --cases and --baseline name other files.
// Exit: 0 nothing differs from the baseline; 1 something does, or a write would have raised a row.
import "./sync-stdio.js";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { arg, assertKnownFlags } from "./args.js";
import { privacyCounts, privacyDrift, type PrivacyCounts } from "../review-replay-privacy.js";

assertKnownFlags(["--cases", "--baseline", "--update-baseline"], process.argv.slice(2));

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const casesPath = resolve(arg("--cases") ?? join(ROOT, "src", "review-replay-cases.json"));
const baselinePath = resolve(arg("--baseline") ?? join(ROOT, "review-replay-privacy.baseline.json"));
const write = process.argv.includes("--update-baseline");

const counts = privacyCounts(readFileSync(casesPath, "utf8"));
const creating = !existsSync(baselinePath);
const baseline = creating ? {} : (JSON.parse(readFileSync(baselinePath, "utf8")) as { excused: PrivacyCounts }).excused;
const { over, under } = privacyDrift(counts, baseline);

for (const [name, rules] of Object.entries(counts)) for (const [rule, n] of Object.entries(rules)) console.log(`${name}\t${rule}\t${n}`);

if (write && (creating || over.length === 0)) {
  const excused = Object.fromEntries(Object.entries(counts).sort(([a], [b]) => (a < b ? -1 : 1)));
  const about = "Matches already on main when the guard of GitLab #3410 landed, excused by case and rule. Operator ruling: those cases are not rewritten. Counts only go down; write it with tools/harvey-tsx src/cli/replay-case-privacy.ts --update-baseline.";
  writeFileSync(baselinePath, `${JSON.stringify({ about, excused }, null, 2)}\n`);
  console.log(`wrote ${baselinePath}`);
} else {
  for (const line of [...over, ...under]) console.error(line);
  if (over.length || under.length) process.exitCode = 1;
}

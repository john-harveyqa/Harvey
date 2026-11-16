import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import { policyPaths, securityGuardPaths, securityScope } from "../review-scope.js";
import { assertKnownFlags } from "./args.js";

// GitLab #1920. Usage:
//   git diff --unified=0 <base>...<head> | tools/harvey-tsx src/cli/review-scope.ts
//   tools/harvey-tsx src/cli/review-scope.ts --list
// Prints JSON `{ securityPass, matches: [{ path, reason }] }`. Exit 0 either way: the answer is the
// JSON, not the status. Exit 1 when stdin is empty, because an empty diff is a wrong invocation (a
// base equal to the head, or a pipe that failed) and must not read as "no security pass needed".
// Exit 2 on any other argument: a `--base <sha>` passed in place of the pipe would otherwise be ignored.
assertKnownFlags(["--list"]);
try {
  if (process.argv.includes("--list")) {
    console.log(JSON.stringify(Object.fromEntries(securityGuardPaths()), null, 2));
  } else {
    const diff = readFileSync(0, "utf8");
    if (!diff.trim()) throw new Error("review-scope: empty diff on stdin; pipe `git diff --unified=0 <base>...<head>` into it");
    const policy: unknown = JSON.parse(readFileSync(new URL("../secret-spawn-policy.json", import.meta.url), "utf8"));
    const matches = securityScope(diff, policyPaths(policy));
    console.log(JSON.stringify({ securityPass: matches.length > 0, matches }, null, 2));
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}

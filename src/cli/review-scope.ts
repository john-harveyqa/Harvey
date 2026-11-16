import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { blobId, parseUnifiedDiff, policyPaths, securityGuardPaths, securityScope, type FileDiff } from "../review-scope.js";
import { assertKnownFlags } from "./args.js";

// GitLab #1920. Run from a checkout of the MR's HEAD:
//   git diff --unified=0 <base>...<head> | tools/harvey-tsx src/cli/review-scope.ts
//   tools/harvey-tsx src/cli/review-scope.ts --list
// Prints JSON `{ securityPass, matches: [{ path, reason }] }`. Exit 0 either way: the answer is the
// JSON, not the status. Exit 1 when stdin is empty (a base equal to the head, or a pipe that failed),
// or when a changed file in this checkout is not the diff's head version: both must not read as "no
// security pass needed". The policy and every changed file are read from this checkout, so the
// blob-id check is what ties the answer to the head being reviewed.
// Exit 2 on any other argument: a `--base <sha>` passed in place of the pipe would otherwise be ignored.
assertKnownFlags(["--list"]);
try {
  if (process.argv.includes("--list")) {
    console.log(JSON.stringify(Object.fromEntries(securityGuardPaths()), null, 2));
  } else {
    const diff = readFileSync(0, "utf8");
    if (!diff.trim()) throw new Error("review-scope: empty diff on stdin; pipe `git diff --unified=0 <base>...<head>` into it");
    const root = fileURLToPath(new URL("../../", import.meta.url));
    const files = parseUnifiedDiff(diff);
    const sources = new Map<FileDiff, string>();
    const notHead: string[] = [];
    for (const file of files) {
      if (!file.postImage || file.symlink) continue;
      let bytes: Buffer;
      try {
        bytes = readFileSync(join(root, file.path));
      } catch {
        notHead.push(`${file.path} (missing)`);
        continue;
      }
      if (blobId(bytes).startsWith(file.postImage)) sources.set(file, bytes.toString("utf8"));
      else notHead.push(file.path);
    }
    if (notHead.length > 0) throw new Error(`review-scope: this checkout is not the diff's head; differing: ${notHead.join(", ")}. Run it from a checkout of the MR's head sha.`);
    const policy: unknown = JSON.parse(readFileSync(join(root, "src", "secret-spawn-policy.json"), "utf8"));
    const matches = securityScope(files, policyPaths(policy), (file) => sources.get(file));
    console.log(JSON.stringify({ securityPass: matches.length > 0, matches }, null, 2));
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}

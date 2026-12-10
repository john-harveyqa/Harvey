// One GitHub REST GET through `gh` (GitLab #2726). Main's checks and pull requests live in
// john-harveyqa/Harvey, and the sweep-start tools (escape-rate, review-replay --escapes) read them from there. The
// spawn is kept in this one place so the spawn policy holds one row for it; `gh` authenticates from its own
// store, and nothing here reads, passes or prints a token.
import { execFileSync } from "node:child_process";

/** The repository main's checks and pull requests live in. */
export const GITHUB_REPO = "john-harveyqa/Harvey";

/** `gh api <path>` parsed as JSON; throws with gh's own message (it names the HTTP status) on failure. */
export function githubApi(path: string): unknown {
  return JSON.parse(execFileSync("gh", ["api", path], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }));
}

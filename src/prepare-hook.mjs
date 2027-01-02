// GitLab#4334: package.json's `prepare`, which installs the git pre-push hook with the dependencies. It
// runs on every install of the workspace, including ones that hold only what .vercelignore uploads, or
// no dev dependencies, or no git checkout, and it must not fail any of them: so it imports only Node's own
// modules, sits under src/, and exits 0 whatever happens. `pnpm prepush:install` by hand still reports failure.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, URL } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));

function notInstalled(reason) {
  console.log(`pre-push hook NOT installed (${reason}), so a push from this clone runs no local check. In a full checkout, run: pnpm prepush:install`);
}

// A runner has nothing to push. CI_JOB_TOKEN covers a GitLab job that installs with its environment
// cleared down to that token (macos:sandbox-tests).
if (!process.env.GITHUB_ACTIONS && !process.env.GITLAB_CI && !process.env.CI_JOB_TOKEN) {
  const missing = [".git", "tools/harvey-tsx", "node_modules/.bin/tsx"].find((path) => !existsSync(join(root, path)));
  if (missing) notInstalled(`no ${missing} here`);
  else if (spawnSync(join(root, "tools/harvey-tsx"), ["src/cli/prepush.ts", "--install"], { cwd: root, stdio: "inherit" }).status !== 0) notInstalled("reason above");
}

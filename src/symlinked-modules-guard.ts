// GitLab #1815: `pnpm <script>` runs pnpm's deps-status check first, and in a worktree whose
// node_modules is a symlink to another checkout's install that check decides the install is stale
// and, under CI=true, recreates the TARGET checkout's node_modules (MEASURED 2026-11-22, pnpm 11.1.3).
// The root .pnpmfile.mjs loads before that check, so refusing here leaves the target untouched.
// Node runs this file unbuilt for .pnpmfile.mjs, so it must stay erasable TypeScript.
import { lstatSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";

export function symlinkedModulesRefusal(root: string): string | null {
  const modules = join(root, "node_modules");
  try {
    if (!lstatSync(modules).isSymbolicLink()) return null;
  } catch {
    return null; // no node_modules yet: an ordinary fresh checkout
  }
  let target = "(a path that no longer exists)";
  try {
    target = realpathSync(modules);
    const inside = relative(realpathSync(root), target);
    if (inside !== "" && !inside.startsWith("..") && !isAbsolute(inside)) return null; // points within this checkout
  } catch { /* dangling: refuse below */ }
  return `${modules} is a symlink to ${target}, and pnpm would recreate that checkout's node_modules (GitLab #1815). Give this worktree its own install: rm ${modules} && cd ${root} && CI=true pnpm install --offline`;
}

// GitLab #1815: `pnpm <script>` runs pnpm's deps-status check first, and in a worktree whose
// node_modules is a symlink to another checkout's install that check decides the install is stale
// and, under CI=true, recreates the TARGET checkout's node_modules (MEASURED 2026-11-22, pnpm 11.1.3).
// The root .pnpmfile.mjs loads before that check, so refusing here leaves the target untouched.
// Node runs this file unbuilt for .pnpmfile.mjs, so it must stay erasable TypeScript.
import { lstatSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";

// GitLab #2143: the remediation is meant to be pasted into a shell, so a path with a space, `;` or
// `$(...)` in it is single-quoted (inside POSIX single quotes nothing is special; a quote in the path
// is closed, escaped and reopened). A path of only ordinary characters prints as it is.
function shellQuote(path: string): string {
  return /^[\w./@%+:,=-]+$/.test(path) ? path : `'${path.replaceAll("'", "'\\''")}'`;
}

export function symlinkedModulesRefusal(root: string): string | null {
  const modules = join(root, "node_modules");
  try {
    if (!lstatSync(modules).isSymbolicLink()) return null;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null; // no node_modules yet: an ordinary fresh checkout
    // GitLab #2143: any other failure leaves the question open, so the guard refuses rather than guess.
    return `could not check whether ${modules} is a symlink into another checkout (${(error as Error).message}), and pnpm could recreate that checkout's node_modules (GitLab #1815). Resolve the error and retry.`;
  }
  let target = "(a path that no longer exists)";
  try {
    target = realpathSync.native(modules);
    const inside = relative(realpathSync.native(root), target);
    if (inside !== "" && !inside.startsWith("..") && !isAbsolute(inside)) return null; // points within this checkout
  } catch { /* dangling: refuse below */ }
  return `${modules} is a symlink to ${target}, and pnpm would recreate that checkout's node_modules (GitLab #1815). Give this worktree its own install: rm ${shellQuote(modules)} && cd ${shellQuote(root)} && CI=true pnpm install --offline`;
}

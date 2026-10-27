// GitLab #1359, second layer. tools/harvey-tsx refuses unsafe Node diagnostics before the first
// Node process exists, and the root .pnpmfile.mjs (GitLab #1459) imports this function to refuse
// inside pnpm before pnpm's first spawn; those are the layers that keep the INHERITED environment
// off stderr. Launches that bypass both (node_modules/.bin/tsx, node --import tsx, pnpm with its
// pnpmfile skipped) have already disclosed the inherited environment by the time any Harvey module
// runs, and nothing here can retract those bytes. What this layer still prevents is Harvey's OWN later disclosure: under
// NODE_DEBUG=child_process every Harvey spawn prints its options, including environment values
// built at runtime that were never inherited (pentest's minted NEXTAUTH secret, for one), and a
// diagnostic report writes the whole environment again. src/cli/sync-stdio.ts refuses on it first.
//
// The rules mirror tools/harvey-tsx exactly; src/launcher-diagnostics.test.ts holds the shell
// launcher, this function and .pnpmfile.mjs to the same verdict over one matrix. Node runs this
// file unbuilt for .pnpmfile.mjs, so it must stay erasable TypeScript (types only, no enums).
const SAFE_NODE_DEBUG = new Set(["module", "timer"]);
// Node accepts `_` for `-` in option names and strips `"` quoting and `\` escapes from NODE_OPTIONS,
// so `"--report-uncaught-exception"` and `--cpu_prof` are the same flags as their plain spellings.
const UNSAFE_NODE_OPTION = /^--(inspect|debug|trace|report|diagnostic-dir|cpu-prof|heap-prof|heapsnapshot|prof)/;

type UnsafeNodeDiagnostic = "NODE_DEBUG_NATIVE" | "NODE_DEBUG" | "NODE_OPTIONS";

export function unsafeNodeDiagnostic(env: NodeJS.ProcessEnv): UnsafeNodeDiagnostic | null {
  if (env.NODE_DEBUG_NATIVE) return "NODE_DEBUG_NATIVE";
  const channels = (env.NODE_DEBUG ?? "").split(/[,\s]+/).filter(Boolean);
  if (channels.some((channel) => !SAFE_NODE_DEBUG.has(channel.toLowerCase()))) return "NODE_DEBUG";
  const options = (env.NODE_OPTIONS ?? "").replace(/["\\]/g, "").split(/\s+/);
  if (options.some((option) => UNSAFE_NODE_OPTION.test(option.replace(/_/g, "-")))) return "NODE_OPTIONS";
  return null;
}

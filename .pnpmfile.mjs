// GitLab #1459 (remainder of #1359): the pnpm arm of the launch-diagnostics guard.
//
// pnpm is the first Node process of `pnpm exec …` and `pnpm <script>`. Under
// NODE_DEBUG=child_process its first spawn prints the whole options object, inherited environment
// included, to stderr, before tools/harvey-tsx or any Harvey module runs. pnpm loads this file
// before that first spawn (MEASURED with pnpm 11.1.3 for exec, run, the script shorthand, install
// and dlx, from the root, a subdirectory and the site/ workspace member), so refusing here stops
// the launch before any environment value is printed. This covers the root workspace only; see
// "Not covered" below for the separate epic-builder-web/ workspace.
//
// The rules are src/launch-diagnostics.ts itself, imported rather than copied (Node >= 24 strips
// its types natively), so this file, tools/harvey-tsx and the in-process layer give one verdict;
// src/launcher-diagnostics.test.ts holds all three to the same matrix.
//
// Not covered, each measured 2026-10-21. Use tools/harvey-tsx for these:
//   - Skipping this file: `pnpm install --ignore-pnpmfile`, `--config.ignore-pnpmfile=true`,
//     `pnpm_config_ignore_pnpmfile=true`, or `pnpm_config_pnpmfile=<other file>`. Each pinned in
//     src/launcher-diagnostics.test.ts as disclosing the canary.
//   - NODE_OPTIONS acts on pnpm's own process before any JavaScript runs. The refusal still comes
//     before pnpm's first spawn, but `--inspect` has already opened a debugger port on pnpm and
//     `--cpu-prof`/`--heap-prof` still write a profile of pnpm on exit (`--inspect` and
//     `--cpu-prof` pinned there). `--inspect-brk` halts pnpm before this file runs, so it never
//     refuses; that one is not pinned, because the test would wait out its timeout.
//   - epic-builder-web/ (its own pnpm workspace root): pnpm there never loads this file, so
//     `cd epic-builder-web && pnpm …` and `pnpm -C epic-builder-web …` disclose the environment.
//     Pinned as disclosing.
//   - A launcher in front of pnpm: `npm run`, `npx` and `npm exec -- pnpm` print the environment
//     through npm's own spawn before pnpm (and this file) ever runs.
//   - Corepack starting a native pnpm (pnpm 12+, e.g. where no packageManager pins 11.x): Corepack's
//     own spawn of the binary prints the environment before any pnpm code runs. This repo pins
//     pnpm@11.1.3, which Corepack loads in-process.
//
// pnpm's own nodeOptions setting (GitLab #1572). pnpm hands it to every child as that child's whole
// NODE_OPTIONS (replacing any inherited one), so `pnpm_config_node_options='--report-uncaught-exception
// --report-filename=stderr' pnpm exec node …` wrote the environment to stderr past the NODE_OPTIONS
// check below. MEASURED with pnpm 11.1.3: pnpm reads it from pnpm_config_node_options (either case),
// pnpm-workspace.yaml `nodeOptions`, the global config.yaml `nodeOptions` and
// `--config.node-options=`; it does NOT read `node-options` from a project or user .npmrc, and reads
// no global .npmrc at all (neither `$XDG_CONFIG_HOME/pnpm/rc` nor npm's).
// updateConfig receives the merged setting from whichever source, right after this file loads and
// before any spawn, and refuses with the same rules as NODE_OPTIONS (measured for exec and run).
// Unlike NODE_OPTIONS, pnpm's own process never runs under this setting, so nothing acts first.
import { unsafeNodeDiagnostic, unsafeNodeOption } from "./src/launch-diagnostics.ts";
import { symlinkedModulesRefusal } from "./src/symlinked-modules-guard.ts";

function refuse(name) {
  process.stderr.write(`pnpm (.pnpmfile.mjs): refusing to start: ${name} can disclose inherited environment or child I/O before Harvey runs (GitLab #1359). Unset it and retry.\n`);
  process.exit(78);
}

const unsafe = unsafeNodeDiagnostic(process.env);
if (unsafe !== null) refuse(unsafe);

// GitLab #1815: a worktree whose node_modules symlinks to another checkout must not reach pnpm's
// deps-status check, which recreates the TARGET's node_modules. This runs before any pnpm work, so
// `pnpm install` is refused too: remove the symlink first, as the message says.
const symlinked = symlinkedModulesRefusal(import.meta.dirname);
if (symlinked !== null) {
  process.stderr.write(`pnpm (.pnpmfile.mjs): refusing to start: ${symlinked}\n`);
  process.exit(78);
}

export const hooks = {
  updateConfig(config) {
    if (unsafeNodeOption(config.nodeOptions) !== null) refuse("pnpm nodeOptions");
    return config;
  },
};

// pnpm prepush — GitLab #3779: checks to run before a push. By default the fast set: the gate files of
// FAST_GATE_FILES, the environment census, knip and the replay-case text the unpushed commits write. Every check runs; exit 1 when any failed.
//
//   tools/harvey-tsx src/cli/prepush.ts            the fast set, what the pre-push hook runs
//   tools/harvey-tsx src/cli/prepush.ts --full     every push-time gate file and the effectiveness digest too
//   tools/harvey-tsx src/cli/prepush.ts --install  make git run the fast set before each push from this clone
import "./sync-stdio.js";
import { assertKnownFlags } from "./args.js";
import { installHook, prepush } from "../prepush.js";

assertKnownFlags(["--install", "--full"], process.argv.slice(2));
const argv = process.argv.slice(2);

// GitLab#4334: package.json's `prepare` runs the install with the dependencies, where a hosted runner
// has nothing to push and a refusal must not fail `pnpm install`.
function install(): number {
  const setup = process.env.HARVEY_HOOK_SETUP === "1";
  if (setup && (process.env.GITHUB_ACTIONS || process.env.GITLAB_CI)) return 0;
  const status = installHook(process.cwd(), process.env, console.log);
  if (!setup || status === 0) return status;
  console.log("pre-push hook NOT installed (reason above), so a push from this clone runs no local check. Fix it, then run: pnpm prepush:install");
  return 0;
}

process.exit(argv.includes("--install") ? install() : prepush(process.cwd(), process.env, console.log, { full: argv.includes("--full") }));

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
process.exit(argv.includes("--install") ? installHook(process.cwd(), process.env, console.log) : prepush(process.cwd(), process.env, console.log, { full: argv.includes("--full") }));

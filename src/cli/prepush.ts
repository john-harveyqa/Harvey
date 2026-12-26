// pnpm prepush — GitLab #3779: the push-time gate files, the effectiveness digest, the environment census and
// knip, run before a push. Every check runs; exit 1 when any failed.
//
//   tools/harvey-tsx src/cli/prepush.ts            run the checks
//   tools/harvey-tsx src/cli/prepush.ts --skip-heavy  leave out the registered heavy file (the hook never does)
//   tools/harvey-tsx src/cli/prepush.ts --install  make git run them before each push from this clone
import "./sync-stdio.js";
import { assertKnownFlags } from "./args.js";
import { installHook, prepush } from "../prepush.js";

assertKnownFlags(["--install", "--skip-heavy"], process.argv.slice(2));
const argv = process.argv.slice(2);
process.exit(argv.includes("--install") ? installHook(process.cwd(), process.env, console.log) : prepush(process.cwd(), process.env, console.log, { skipHeavy: argv.includes("--skip-heavy") }));

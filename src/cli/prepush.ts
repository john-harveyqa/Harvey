// pnpm prepush — GitLab #3779: the push-time gate files, the effectiveness digest, the environment census and
// knip, run before a push. Every check runs; exit 1 when any failed.
//
//   tools/harvey-tsx src/cli/prepush.ts            run the checks
//   tools/harvey-tsx src/cli/prepush.ts --install  make git run them before each push from this clone
import "./sync-stdio.js";
import { assertKnownFlags } from "./args.js";
import { installHook, prepush } from "../prepush.js";

assertKnownFlags(["--install"], process.argv.slice(2), { positionals: 0 });
const mode = process.argv.includes("--install") ? installHook : prepush;
process.exit(mode(process.cwd(), process.env, console.log));

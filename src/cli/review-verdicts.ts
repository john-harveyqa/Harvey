import "./sync-stdio.js";
// Review verdicts, the gate's result and handoffs as pull-request comments (GitLab #3267). The
// supervisor runs this; reviewer agents stay read-only. Rules and reasons: src/review-verdicts.ts.
//
//   tools/harvey-tsx src/cli/review-verdicts.ts post         --pr N --verdict <file.json>
//   tools/harvey-tsx src/cli/review-verdicts.ts post-gate    --pr N --gate <gate output.json>
//   tools/harvey-tsx src/cli/review-verdicts.ts fetch        --pr N --pass <name> --head <40-char sha> [--mode review|confirm] --out <file.json>
//   tools/harvey-tsx src/cli/review-verdicts.ts handoff      --pr N --file <handoff.md>
//   tools/harvey-tsx src/cli/review-verdicts.ts read-handoff --pr N
//
// `--repo owner/name` defaults to john-harveyqa/Harvey. Every posted body passes the public-egress
// check: a local path is replaced and reported on a `rewritten:` line, a credential shape refuses the
// post. `fetch` and `read-handoff` use only comments the repository's own account wrote (OWNER); `fetch`
// prints each untrusted look-alike on an `ignored:` line and refuses unless exactly one trusted
// comment matches.
//
// `post` and `handoff` take `--allow-phrase "<exact words>"` (repeatable) with `--allowed-by <person>`
// for a refusal that is only prose: the post then records the person and each phrase it released. No
// phrase lifts a key prefix, a JWT, a PEM block, a key-length run or a held value (GitLab #3355).
// Exit: 0 done; 2 bad flags or an unreadable input file; 1 refused or the GitHub call failed.
import { readFileSync, writeFileSync } from "node:fs";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";
import { overrideFromArgv } from "../review-egress-prose.js";
import { parseRepo } from "../review-threads-github.js";
import { createCommentsApi, fetchVerdict, postGate, postHandoff, postVerdict, readHandoff } from "../review-verdicts.js";

const FLAGS = ["--pr", "--repo", "--verdict", "--gate", "--pass", "--head", "--mode", "--out", "--file", "--allow-phrase", "--allowed-by"] as const;
assertKnownFlags(FLAGS, process.argv.slice(2), { positionals: 1, repeatable: ["--allow-phrase"] });
const bad = (msg: string): never => { console.error(`review-verdicts: ${msg}`); process.exit(2); };
const [cmd] = positionalArgs(FLAGS);
const need = (flag: (typeof FLAGS)[number]): string => arg(flag) ?? bad(`${flag} is required`);
const pr = Number(need("--pr"));
if (!Number.isInteger(pr) || pr <= 0) bad("--pr must be a pull request number");
let repo = { owner: "", name: "" };
try { repo = parseRepo(arg("--repo") ?? "john-harveyqa/Harvey"); } catch (e) { bad(e instanceof Error ? e.message : String(e)); }
const read = (file: string): string => { try { return readFileSync(file, "utf8"); } catch (e) { return bad(`${file}: ${e instanceof Error ? e.message : String(e)}`); } };
const json = (file: string): unknown => { const text = read(file); try { return JSON.parse(text) as unknown; } catch (e) { return bad(`${file}: ${e instanceof Error ? e.message : String(e)}`); } };
const override = ((): ReturnType<typeof overrideFromArgv> => { try { return overrideFromArgv(process.argv); } catch (e) { return bad(e instanceof Error ? e.message : String(e)); } })();
if (override && cmd !== "post" && cmd !== "handoff") bad("--allow-phrase applies to post and handoff");
const report = (rewritten: string[]): void => { for (const line of rewritten) console.log(`rewritten: ${line}`); };

try {
  const api = createCommentsApi();
  if (cmd === "post") {
    const r = postVerdict(api, repo, pr, json(need("--verdict")), undefined, override);
    console.log(`posted: ${r.header}`);
    report(r.rewritten);
  } else if (cmd === "post-gate") {
    const r = postGate(api, repo, pr, json(need("--gate")));
    console.log(r.alreadyPosted ? `already posted, nothing sent: ${r.header}` : `posted: ${r.header}`);
    report(r.rewritten);
  } else if (cmd === "fetch") {
    const out = need("--out");
    const r = fetchVerdict(api, repo, pr, { pass: need("--pass"), head: need("--head"), mode: arg("--mode") });
    for (const line of r.ignored) console.log(`ignored: ${line}`);
    writeFileSync(out, r.json);
    console.log(`wrote ${out}`);
  } else if (cmd === "handoff") {
    const r = postHandoff(api, repo, pr, read(need("--file")), undefined, override);
    report(r.rewritten);
    console.log(r.alreadyPosted ? "the newest handoff already says this; nothing sent" : "posted the handoff");
  } else if (cmd === "read-handoff") {
    const text = readHandoff(api, repo, pr);
    if (text === undefined) { console.error(`review-verdicts: no handoff from a trusted author on pull request #${pr}`); process.exit(1); }
    console.log(text);
  } else bad("expected a command: post | post-gate | fetch | handoff | read-handoff");
} catch (e) {
  console.error(`review-verdicts: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}

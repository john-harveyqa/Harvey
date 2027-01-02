// tools/harvey-tsx src/cli/mac-lane.ts [check | enroll | owe | owed | done]
//
// Run `check` at session start, before any Mac-only function (src/mac-lane.ts says why and what the
// two parts of the answer are).
//
//   check    exit 0 on the enrolled shared Mac; exit 1 anywhere else, with the reason: hand the
//            Mac-only work to the queue below instead of attempting it. On the Mac it also says how
//            many steps are owed and how old the oldest is.
//   enroll   once per macOS account on the shared Mac. Refuses (exit 1) on any other machine.
//
// The queue of steps owed from the shared Mac (GitLab #4355, src/mac-owed.ts):
//
//   owe    --issue <iid> --person <name> --step <command or runbook step> --why <why not here> [--pr <number>]
//   owed   [--fail-on-overdue]   every unanswered step, oldest first; with the flag, exit 1 when one is overdue.
//   done   --issue <iid> --person <name> --result <run id or exit status> [--step-id <id>] [--ran-elsewhere <reason>]
//          answers the oldest unanswered step; off the enrolled Mac it refuses without --ran-elsewhere.
//
// `owe` and `owed` run anywhere. Exit 1 also means the command did not do its work (GitLab not read or
// not written). Exit 2 is a command or a flag this file does not know, so a typo is never read as "not
// on the Mac".

import "./sync-stdio.js";
import { assessMacLane, enrollMacLane, MAC_ONLY_FUNCTIONS, readMacLaneHost } from "../mac-lane.js";
import { answerStep, formatQueue, noteField, oweStep, readQueue, summariseQueue } from "../mac-owed.js";
import { macOwedGitLab } from "../mac-owed-gitlab.js";
import { arg, assertKnownFlags, positionalArgs } from "./args.js";

const verdict = assessMacLane(readMacLaneHost());
const reason = (e: unknown): string => (e instanceof Error ? e.message : String(e));

function listFunctions(): void {
  for (const fn of MAC_ONLY_FUNCTIONS) console.log(`  - ${fn}`);
}

function number(flag: string): number {
  const text = arg(flag) ?? "";
  if (!/^[1-9]\d*$/.test(text)) throw new Error(`${flag} takes a positive whole number`);
  return Number(text);
}
const optionalNumber = (flag: string): number | undefined => (process.argv.includes(flag) ? number(flag) : undefined);

function check(): void {
  if (!verdict.onSharedMac) {
    console.log("MAC LANE: no. Hand these to a session on the shared Mac; do not attempt them here:");
    listFunctions();
    for (const why of verdict.reasons) console.log(`  why: ${why}`);
    console.log("  record each owed step with `tools/harvey-tsx src/cli/mac-lane.ts owe`");
    process.exitCode = 1;
    return;
  }
  console.log("MAC LANE: yes. This session is on the enrolled shared Mac and may run:");
  listFunctions();
  // The exit status stays the answer about this machine; a failed read is printed as NOT READ.
  try {
    console.log(summariseQueue(readQueue(macOwedGitLab().queue()), new Date()));
  } catch (e) {
    console.log(`MAC OWED: NOT READ, so steps may be owed: ${reason(e)}`);
  }
}

function enroll(): void {
  if (verdict.capable) {
    console.log(`MAC LANE: enrolled this account (${enrollMacLane()}).`);
    return;
  }
  console.error("MAC LANE: not enrolled. This machine cannot run the Mac-only functions:");
  for (const why of verdict.reasons) console.error(`  why: ${why}`);
  process.exitCode = 1;
}

function owe(): void {
  const request = {
    issue: number("--issue"),
    person: noteField("--person", arg("--person")),
    step: noteField("--step", arg("--step")),
    why: noteField("--why", arg("--why")),
    pr: optionalNumber("--pr"),
  };
  const { posted, id } = oweStep(macOwedGitLab(), request, new Date());
  console.log(posted ? `MAC OWED: recorded step ${id} on #${request.issue}.` : `MAC OWED: #${request.issue} already owes this as step ${id}; no second note, label added.`);
}

function owed(): void {
  const { lines, overdue } = formatQueue(readQueue(macOwedGitLab().queue()), new Date());
  for (const line of lines) console.log(line);
  if (overdue > 0 && process.argv.includes("--fail-on-overdue")) process.exitCode = 1;
}

function done(): void {
  const elsewhere = arg("--ran-elsewhere");
  const ranElsewhere = elsewhere === undefined ? undefined : noteField("--ran-elsewhere", elsewhere);
  if (!verdict.onSharedMac && ranElsewhere === undefined) {
    throw new Error(`refused: this session is not on the enrolled shared Mac (${verdict.reasons.join("; ")}). A step that ran somewhere else takes --ran-elsewhere "<why that counts>"`);
  }
  const request = {
    issue: number("--issue"),
    person: noteField("--person", arg("--person")),
    result: noteField("--result", arg("--result")),
    stepId: optionalNumber("--step-id"),
    ranElsewhere,
  };
  const { answered, left } = answerStep(macOwedGitLab(), request, new Date());
  console.log(`MAC OWED: step ${answered.id} on #${request.issue} is answered; ${left} still owed on that issue${left === 0 ? ", label removed" : ""}.`);
}

const COMMANDS: Readonly<Record<string, { flags: readonly string[]; run: () => void }>> = {
  check: { flags: [], run: check },
  enroll: { flags: [], run: enroll },
  owe: { flags: ["--issue", "--person", "--step", "--why", "--pr"], run: owe },
  owed: { flags: ["--fail-on-overdue"], run: owed },
  done: { flags: ["--issue", "--person", "--result", "--step-id", "--ran-elsewhere"], run: done },
};

// Every command's flags first, so a flag's value is never read as the command word; then the chosen command's own.
const ALL_FLAGS = Object.values(COMMANDS).flatMap((c) => c.flags);
assertKnownFlags([...new Set(ALL_FLAGS)], undefined, { positionals: 1 });
const [command = "check"] = positionalArgs(ALL_FLAGS);
// Own properties only: `constructor` is no command, and must not exit 1, which means "not on the Mac".
const chosen = Object.hasOwn(COMMANDS, command) ? COMMANDS[command] : undefined;
if (!chosen) {
  console.error(`mac-lane: unknown command "${command}" (check | enroll | owe | owed | done)`);
  process.exitCode = 2;
} else {
  assertKnownFlags(chosen.flags, undefined, { positionals: 1 });
  try {
    chosen.run();
  } catch (e) {
    console.error(`mac-lane ${command}: ${reason(e)}`);
    process.exitCode = 1;
  }
}

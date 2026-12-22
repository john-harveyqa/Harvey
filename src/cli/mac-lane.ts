// tools/harvey-tsx src/cli/mac-lane.ts [check | enroll]
//
// Run `check` at session start, before any Mac-only function (src/mac-lane.ts says why and what the
// two parts of the answer are).
//
//   check    exit 0 on the enrolled shared Mac; exit 1 anywhere else, with the reason: hand the
//            Mac-only work to a session on the Mac instead of attempting it.
//   enroll   once per macOS account on the shared Mac. Refuses (exit 1) on any other machine.
//
// Exit 2 is a command this file does not know, so a typo is never read as "not on the Mac".

import "./sync-stdio.js";
import { assessMacLane, enrollMacLane, MAC_ONLY_FUNCTIONS, readMacLaneHost } from "../mac-lane.js";

const command = process.argv[2] ?? "check";
const verdict = assessMacLane(readMacLaneHost());

function listFunctions(): void {
  for (const fn of MAC_ONLY_FUNCTIONS) console.log(`  - ${fn}`);
}

if (command === "check") {
  if (verdict.onSharedMac) {
    console.log("MAC LANE: yes. This session is on the enrolled shared Mac and may run:");
    listFunctions();
  } else {
    console.log("MAC LANE: no. Hand these to a session on the shared Mac; do not attempt them here:");
    listFunctions();
    for (const reason of verdict.reasons) console.log(`  why: ${reason}`);
    process.exitCode = 1;
  }
} else if (command === "enroll") {
  if (verdict.capable) {
    console.log(`MAC LANE: enrolled this account (${enrollMacLane()}).`);
  } else {
    console.error("MAC LANE: not enrolled. This machine cannot run the Mac-only functions:");
    for (const reason of verdict.reasons) console.error(`  why: ${reason}`);
    process.exitCode = 1;
  }
} else {
  console.error(`mac-lane: unknown command "${command}" (check | enroll)`);
  process.exitCode = 2;
}

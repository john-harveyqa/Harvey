// Is this session on the shared Mac, and so able to do the work only that machine can do?
//
// WHY. Several people now work at once, some in cloud sessions (Linux containers) and some on the
// shared Mac, which a different person may use each day. The work below needs that one machine: its
// GitLab runners, its launchd mirror, its Seatbelt sandbox. A session that guesses wrong either
// starts a step that needs the Mac or hands off one it was placed to do, so the answer is computed
// here on every run and follows the machine, never the person.
//
// TWO PARTS, BOTH REQUIRED.
//   1. What the machine is: macOS on ARM64 with /usr/bin/sandbox-exec, the same three facts
//      ci/gitlab/macos-arm64-preflight.sh requires of the runner.
//   2. An enrolment marker in the account's home. Any ARM64 Mac passes part 1, a contributor's own
//      laptop included, and nothing readable from an ordinary account says "the runners and the
//      mirror live here" (the runner runs under its own account). So the shared Mac is told once,
//      per macOS account, by `mac-lane.ts enroll`, which refuses on a machine that fails part 1.
//
// The marker routes work; it is not a security boundary. Anyone who can write the home directory can
// write it, and nothing that protects a client or a credential may depend on it.

import { accessSync, constants, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const MAC_ONLY_FUNCTIONS: readonly string[] = [
  "macOS sandbox tests (macos:sandbox-tests, the harvey-macos-arm64 runner)",
  "heavy jobs and third-party corpus campaigns (the local GitLab runners)",
  "the nightly GitHub-to-GitLab mirror of main (launchd harvieux-harvey-mirror)",
  "the sample re-capture and any other step a runbook marks as run on the Mac",
];

const MARKER_LANE = "harvey-shared-mac";
const SANDBOX_EXEC = "/usr/bin/sandbox-exec";

export interface MacLaneHost {
  platform: string;
  arch: string;
  sandboxExec: boolean;
  /** The marker file's text, or undefined when there is none. */
  marker: string | undefined;
}

interface MacLaneVerdict {
  /** The machine passes part 1, so `enroll` may write the marker. */
  capable: boolean;
  /** Capable and enrolled: Mac-only functions may run here. */
  onSharedMac: boolean;
  /** Why not, one line each; empty when onSharedMac. */
  reasons: string[];
}

function macLaneMarkerPath(home: string): string {
  return join(home, ".config", "harvey", "mac-lane.json");
}

function markerProblem(marker: string | undefined): string | undefined {
  if (marker === undefined) return "this account is not enrolled: on the shared Mac, run `tools/harvey-tsx src/cli/mac-lane.ts enroll` once";
  try {
    const parsed: unknown = JSON.parse(marker);
    if (typeof parsed === "object" && parsed !== null && (parsed as { lane?: unknown }).lane === MARKER_LANE) return undefined;
  } catch {
    // fall through: an unparseable marker and a marker for something else get the same answer
  }
  return "the enrolment marker is unreadable or not Harvey's: run `tools/harvey-tsx src/cli/mac-lane.ts enroll` again";
}

export function assessMacLane(host: MacLaneHost): MacLaneVerdict {
  const machine: string[] = [];
  if (host.platform !== "darwin") machine.push(`this host is ${host.platform}, not macOS`);
  else {
    if (host.arch !== "arm64") machine.push(`this Mac is ${host.arch}, not arm64`);
    if (!host.sandboxExec) machine.push(`${SANDBOX_EXEC} is missing or not executable`);
  }
  const capable = machine.length === 0;
  // On a machine that is not the Mac, enrolment is beside the point: report only the machine.
  const marker = capable ? markerProblem(host.marker) : undefined;
  const reasons = marker ? [marker] : machine;
  return { capable, onSharedMac: capable && marker === undefined, reasons };
}

export function readMacLaneHost(home: string = homedir()): MacLaneHost {
  let sandboxExec = true;
  try {
    accessSync(SANDBOX_EXEC, constants.X_OK);
  } catch {
    sandboxExec = false;
  }
  let marker: string | undefined;
  try {
    marker = readFileSync(macLaneMarkerPath(home), "utf8");
  } catch {
    marker = undefined;
  }
  return { platform: process.platform, arch: process.arch, sandboxExec, marker };
}

/** Writes the marker. The caller has already checked `capable`. */
export function enrollMacLane(home: string = homedir(), now: Date = new Date()): string {
  const path = macLaneMarkerPath(home);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify({ lane: MARKER_LANE, enrolledAt: now.toISOString() }, null, 2)}\n`);
  return path;
}

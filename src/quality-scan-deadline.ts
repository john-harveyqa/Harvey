// The outer deadline the M4 and M5 runners give `pnpm quality-scan` (GitLab#2604, remainder of GitLab#2470).
//
// quality-scan bounds each jscpd run and each knip invocation by its own `--timeout` (default 120 s), but
// a client tree can stall it outside those calls (GitLab#2611: link meshes, deep link chains), and then
// the audit waits for ever. The runner states the per-call limit itself (`--timeout`), and this module
// derives the whole-run deadline from that same number, so the two cannot drift apart.
//
// What one run can legitimately cost, read off src/cli/quality-scan.ts:
//   - one whole-repo jscpd run: at most one `--timeout`;
//   - per knip scope: the first invocation (a timeout is not retried), and, when it failed for another
//     reason, one source-only retry: at most two `--timeout` per scope;
//   - the repository root is a scope too, beside the workspaces.
// One more step is added as slack for the CLI's own work between those calls.
// What is NOT counted: scopes that an executable knip configuration adds beyond the manifests and the
// declared workspaces, which only the knip child can enumerate. Each of their steps is still bounded by
// `--timeout`; only a tree with more such scopes than listed ones can outlast the deadline.

import { discoverTargets } from "./pentest/targets.js";
import { discoverWorkspaceInventory } from "./workspaces.js";

/** The per-invocation limit the runners pass to quality-scan as `--timeout`, in seconds. */
export const QUALITY_SCAN_STEP_SECONDS = 120;

const KNIP_INVOCATIONS_PER_SCOPE = 2;
const SLACK_STEPS = 1;

/** The most scopes a knip pass covers that the manifests and workspace declarations name, root included. */
export function qualityScanScopeCount(targetDir: string): number {
  const apps = discoverTargets(targetDir).apps.length;
  const packages = discoverWorkspaceInventory(targetDir).packages.length;
  return Math.max(apps, packages) + 1;
}

/** The deadline, in milliseconds, for a run over `scopeCount` knip scopes. */
export function qualityScanDeadlineMs(scopeCount: number): number {
  if (!Number.isInteger(scopeCount) || scopeCount < 1) throw new RangeError("scopeCount must be a positive integer");
  return (1 + KNIP_INVOCATIONS_PER_SCOPE * scopeCount + SLACK_STEPS) * QUALITY_SCAN_STEP_SECONDS * 1000;
}

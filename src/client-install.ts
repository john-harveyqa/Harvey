// GitLab #2449 (operator rulings 2026-12-02 and 2026-12-03, option B): an install Harvey runs for the client's checkout
// (M8's Stryker install, the M2 stand-ups' npm install) runs, where this host has a sandbox, inside the client-code
// sandbox (src/client-sandbox.ts) with the registry network, and writes only into a throwaway copy of the checkout that
// Harvey made for that step: never the checkout's own node_modules, and never a store shared between runs (the package
// manager's cache is in the run's HOME, deleted with it). The steps after the install read the packages from that copy.
// Where the host has no sandbox, each caller installs as before, in the checkout, and says so. The corpus package
// manager installs into a clone Harvey made already; it is sandboxed at its own spawn (src/corpus-package-manager.ts).
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { clientChildEnv } from "./client-child-env.js";
import { type ClientSandbox, sandboxedClientRun } from "./client-sandbox.js";
import { findOnPath, makeRunFolder } from "./mutation-sandbox.js";
import { heldCredentials, redactConfiguredSecrets } from "./secret-redact.js";
import { copyFilteredSourceTree } from "./source-copy.js";
import { relativizeRunPaths } from "./terminal-text.js";

/** Said beside every result a sandboxed install's failure produced, client-facing. */
export const INSTALL_SANDBOX_NOTE = "The install ran inside Harvey's client-code sandbox, in a throwaway copy of the checkout: it could reach any host on port 443 and the name resolver and nothing else on the network, read only the copy and named toolchain folders, and write only the copy and a folder made for the run. It did not see the auditing machine's own npm configuration, so a private registry is reached only with a credential file the engagement supplies (HARVEY_CLIENT_INSTALL_NPMRC); HARVEY_CLIENT_SANDBOX=unavailable runs the install with no sandbox, in the checkout itself.";

const NOT_COPIED = new Set(["node_modules", ".git"]);

/**
 * A throwaway copy of `dir`, every file but its node_modules folders and .git, in a folder Harvey records when it makes it
 * (makeRunFolder, the folder-identity check of GitLab #2448), so the install and the steps that need its packages run there
 * and the checkout is never written. GitLab #2450 (the stand-ups' build and start under the sandbox) runs in this copy.
 */
export function stageInstallCopy(dir: string, prefix: string): string {
  const copy = makeRunFolder(join(tmpdir(), prefix));
  copyFilteredSourceTree(dir, copy, (relativePath) => !NOT_COPIED.has(relativePath.split("/").pop() ?? ""));
  return copy;
}

/**
 * `bin args` run in `copy`, a copy Harvey made for this step at its real path, under the client-code sandbox with the
 * registry network. A sandbox that did not start, a copy that is no longer the folder Harvey made, and an engagement
 * credential file that is refused throw ClientSandboxRefusal (sandboxedClientRun); the caller records the step as not
 * assessed with that reason. The install's output, every credential this process holds hidden in it, goes to the
 * operator's log, and its last lines come back for the reason.
 */
export function installInRunCopy(sandbox: ClientSandbox, copy: string, bin: string, args: readonly string[], grants: Record<string, string> = {}): { ok: boolean; output: string } {
  // Under the sandbox a program that is not found is sandbox-exec's own failure, not ENOENT, so it is looked up first.
  const program = findOnPath(bin, process.env.PATH);
  if (program === undefined) return { ok: false, output: `${bin} was not found on PATH` };
  const launch = sandboxedClientRun(sandbox, { checkout: copy, checkoutIsRunCopy: true, network: "registry" }, program, args);
  let child: ReturnType<typeof spawnSync>;
  try {
    child = spawnSync(launch.file, launch.args, { cwd: copy, env: clientChildEnv(process.env, { ...grants, ...launch.env }), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 32 * 1024 * 1024 });
  } finally {
    launch.cleanup();
  }
  const output = redactConfiguredSecrets(`${String(child.stdout ?? "")}${String(child.stderr ?? "")}`, heldCredentials());
  process.stderr.write(output);
  if (child.error) return { ok: false, output: `${bin} did not run to completion (${(child.error as NodeJS.ErrnoException).code ?? "error"})` };
  return { ok: child.status === 0, output: relativizeRunPaths(output.trim().slice(-400)) };
}

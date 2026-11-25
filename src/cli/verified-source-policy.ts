import "./sync-stdio.js";
import { execFileSync } from "node:child_process";
import { readSync, realpathSync } from "node:fs";
import { basename, isAbsolute, relative, sep } from "node:path";
import { observeFilteredSourceSelection, SourceCopyError, type VerifiedSourceCopyLimits } from "../source-copy.js";
import { productSourceInventoryForTarget } from "../source-inventory.js";

// Only this trusted entry point observes potentially blocking configuration. The parent owns
// its process group, CPU-progress bound and output bound; target scripts/configuration are never executed.
// The git calls carry no wall-clock timeout of their own: it would measure host load, not git (#1497, #1535).
function trackedFiles(root: string): string[] | undefined {
  const git = (args: string[]): string => execFileSync("git", [
    "--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "core.hooksPath=/dev/null", "-C", root, ...args,
  ], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 16 * 1024 * 1024,
    env: { PATH: process.env.PATH, GIT_OPTIONAL_LOCKS: "0", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" },
  });
  try {
    if (git(["rev-parse", "--is-inside-work-tree"]).trim() !== "true") throw new SourceCopyError("Git membership unavailable");
  } catch (error) {
    const failure = error as { status?: number; stderr?: string | Buffer };
    if (failure.status === 128 && String(failure.stderr ?? "").startsWith("fatal: not a git repository")) return undefined;
    throw new SourceCopyError("Git membership unavailable", { cause: error });
  }
  const scope = relative(realpathSync(git(["rev-parse", "--show-toplevel"]).trim()), root);
  if (scope === ".." || scope.startsWith(`..${sep}`) || isAbsolute(scope)) throw new SourceCopyError("Git membership redirected outside the source tree");
  return git(["ls-files", "-z"]).split("\0").filter(Boolean).sort();
}

function request(): { sourceRoot: string; limits: Partial<VerifiedSourceCopyLimits> } {
  if (process.argv.length !== 2) throw new Error("unexpected worker arguments");
  const buffer = Buffer.alloc(16 * 1024 + 1);
  let used = 0;
  try {
    for (;;) {
      const count = readSync(0, buffer, used, buffer.length - used, null);
      if (!count) break;
      used += count;
      if (used === buffer.length) throw new Error("worker request exceeds its byte limit");
    }
    const value: unknown = JSON.parse(buffer.subarray(0, used).toString("utf8"));
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("invalid worker request");
    const row = value as Record<string, unknown>;
    if (Object.keys(row).sort().join(",") !== "limits,schemaVersion,sourceRoot" || row.schemaVersion !== 1
      || typeof row.sourceRoot !== "string" || row.sourceRoot.length > 4096 || row.sourceRoot.includes("\0") || !isAbsolute(row.sourceRoot)
      || !row.limits || typeof row.limits !== "object" || Array.isArray(row.limits)) throw new Error("invalid worker request");
    const limits = row.limits as Record<string, unknown>;
    for (const [name, value] of Object.entries(limits)) {
      if (!["maxEntries", "maxDepth", "maxFileBytes", "maxTotalBytes", "maxDirectoryEntries"].includes(name) || !Number.isSafeInteger(value) || Number(value) <= 0) throw new Error("invalid worker limits");
    }
    return { sourceRoot: realpathSync(row.sourceRoot), limits: limits as Partial<VerifiedSourceCopyLimits> };
  } finally { buffer.fill(0); }
}

function main(): void {
  const { sourceRoot, limits } = request();
  process.stderr.write("verified-source-policy-ready\n");
  const tracked = trackedFiles(sourceRoot);
  const inventory = productSourceInventoryForTarget(sourceRoot);
  if (inventory.unresolvedConfigurations.some((gap) => gap.kind === "source-alias")) throw new SourceCopyError("source-alias-incomplete");
  // GitLab #2152: a receipt binds a complete population, so a directory the audit may not list refuses it.
  if (inventory.unresolvedConfigurations.some((gap) => gap.kind === "unreadable")) throw new SourceCopyError("source-unreadable");
  const selection = observeFilteredSourceSelection(sourceRoot, (path) => !inventory.excludedDirectoryFor(path)
    && (tracked !== undefined || (!/worktrees?$/i.test(basename(path)) && !/\.log$/.test(path))), tracked, limits);
  if (JSON.stringify(tracked) !== JSON.stringify(trackedFiles(sourceRoot))) throw new SourceCopyError("Git membership changed during observation");
  process.stdout.write(`${JSON.stringify({
    schemaVersion: 1, status: "observed", sourceRoot, selection,
    exclusions: inventory.excludedDirectories, unresolvedConfigurations: inventory.unresolvedConfigurations,
    compilerInputs: [...inventory.compilerInputs].sort(),
  })}\n`);
}

try { main(); }
catch (error) {
  const message = error instanceof Error ? error.message : "";
  const reason = /source-alias-incomplete/.test(message) ? "source-alias-incomplete"
    : /source-unreadable|EACCES|EPERM/.test(message) ? "source-unreadable"
    : /cyclic/.test(message) ? "source-alias-cycle"
      : /untracked|excluded.*not admitted/.test(message) ? "alias-target-not-admitted"
        : /special-file/.test(message) ? "source-special-file"
          : /ENOENT/.test(message) ? "selected-source-missing"
            : /limit/.test(message) ? "policy-resource-limit" : "policy-observation-unavailable";
  process.stdout.write(`${JSON.stringify({ schemaVersion: 1, status: "refused", reason })}\n`);
  process.exitCode = 1;
}

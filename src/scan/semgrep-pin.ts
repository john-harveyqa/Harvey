// GitLab #1475: the scored source gates must run the Semgrep engine CI runs. The authoring host's
// PATH carried 1.164.0 while CI pinned 1.173.0, so a local pass and a CI fail of the same commit
// could not be told apart from an engine difference. The pin's single source of truth is the CI
// installer; this reads it rather than restating the number.
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";

const INSTALLER = fileURLToPath(new URL("../../ci/gitlab/install-mechanical-binaries.sh", import.meta.url));

export function pinnedSemgrepVersion(installer = INSTALLER): string {
  const pinned = /^readonly semgrep_version=(\d+\.\d+\.\d+)$/m.exec(readFileSync(installer, "utf8"))?.[1];
  if (!pinned) throw new Error(`${installer} no longer declares \`readonly semgrep_version=<x.y.z>\`; the Semgrep pin has no source of truth`);
  return pinned;
}

/** Undefined when the `semgrep` on PATH is the pinned engine; otherwise the reason it is not. */
export function semgrepEngineMismatch(pinned = pinnedSemgrepVersion()): string | undefined {
  let actual: string;
  try {
    actual = execFileSync("semgrep", ["--version", "--disable-version-check"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 120_000 }).trim();
  } catch (error) {
    return `\`semgrep --version\` did not answer: ${error instanceof Error ? error.message : String(error)}`;
  }
  return actual === pinned ? undefined : `the semgrep on PATH is ${actual}, not the pinned ${pinned}`;
}

/** Exit 2 (could not measure) unless the pinned engine is first on PATH, before any scan starts. */
export function requirePinnedSemgrep(gate: string): void {
  const pinned = pinnedSemgrepVersion();
  const mismatch = semgrepEngineMismatch(pinned);
  if (!mismatch) {
    console.error(`${gate}: Semgrep engine ${pinned} (the CI pin, ci/gitlab/install-mechanical-binaries.sh)`);
    return;
  }
  console.error(
    `\n✗ ${gate} REFUSED: ${mismatch}. A recall number from another engine is not comparable with CI's (GitLab #1475).\n` +
      `  Install the pin and put its bin dir FIRST on PATH (a venv entry point behind another semgrep reports that one's version):\n` +
      `    python3 -m venv ~/.cache/harvey-tools/semgrep-${pinned} && ~/.cache/harvey-tools/semgrep-${pinned}/bin/pip install semgrep==${pinned}\n` +
      `    PATH=~/.cache/harvey-tools/semgrep-${pinned}/bin:$PATH semgrep --version --disable-version-check   # must print ${pinned}\n` +
      `  validate-reasons finds an installed pin in these places, in order (${PIN_DIR_ENV} wins):\n` +
      pinnedSemgrepBinDirs(pinned).map((dir) => `    ${dir}\n`).join("").trimEnd(),
  );
  process.exit(2);
}

const PIN_DIR_ENV = "HARVEY_SEMGREP_BIN_DIR";

/**
 * Where an installed pin's venv `bin/` may live, in priority order: an explicit override, the CI
 * installer's layout (`${HARVEY_TOOL_BIN%/bin}/semgrep-venv/bin`, ci/gitlab/install-mechanical-binaries.sh),
 * then the per-user cache convention. One list, so the resolver and the remediation text agree.
 */
export function pinnedSemgrepBinDirs(pinned = pinnedSemgrepVersion(), env: NodeJS.ProcessEnv = process.env, home = homedir()): string[] {
  const toolBin = env.HARVEY_TOOL_BIN;
  return [
    env[PIN_DIR_ENV],
    toolBin ? join(toolBin.replace(/\/bin\/?$/, ""), "semgrep-venv", "bin") : undefined,
    join(home, ".cache", "harvey-tools", `semgrep-${pinned}`, "bin"),
  ].filter((dir): dir is string => Boolean(dir));
}

// One shim directory per process. It holds ONLY `semgrep` and `pysemgrep`, so a falsifier that calls
// `python3`, `pip` or `httpx` still gets the host's: prepending the whole venv bin would shadow them.
let shimRoot: string | undefined;
function shimFor(venvBin: string): string {
  if (!shimRoot) {
    const root = (shimRoot = mkdtempSync(join(tmpdir(), "harvey-semgrep-shim-")));
    process.once("exit", () => rmSync(root, { recursive: true, force: true }));
  }
  const dir = mkdtempSync(join(shimRoot, "d-"));
  // The venv entry point finds `pysemgrep` on PATH, so the shim has to answer for it too; each target
  // keeps its own absolute-shebang venv python.
  for (const name of ["semgrep", "pysemgrep"]) {
    if (!existsSync(join(venvBin, name))) continue;
    writeFileSync(join(dir, name), `#!/bin/sh\nexec ${JSON.stringify(join(venvBin, name))} "$@"\n`, { mode: 0o755 });
  }
  return dir;
}

function versionUnder(path: string, env: NodeJS.ProcessEnv): string | undefined {
  try {
    return execFileSync("semgrep", ["--version", "--disable-version-check"], { encoding: "utf8", env: { ...env, PATH: path }, stdio: ["ignore", "pipe", "ignore"], timeout: 120_000 }).trim();
  } catch {
    return undefined;
  }
}

const accepted = new Map<string, string | null>();

/**
 * PATH for a child that must run the pinned engine (#1525). A recorded falsifier that shells out to
 * `semgrep` inherited the host's engine, so on a host carrying another version its guard threw and
 * the revalidation reported UNVERIFIABLE instead of testing the claim. A candidate is accepted only
 * if `semgrep --version` under the resulting PATH prints exactly the pin; when none does, PATH is
 * returned unchanged so a missing pin still fails visibly rather than silently.
 */
export function pathWithPinnedSemgrep(path: string | undefined, pinned = pinnedSemgrepVersion(), env: NodeJS.ProcessEnv = process.env, home = homedir()): string | undefined {
  for (const venvBin of pinnedSemgrepBinDirs(pinned, env, home)) {
    if (!existsSync(join(venvBin, "semgrep"))) continue;
    const key = `${venvBin}\0${pinned}\0${path ?? ""}`;
    let prefixed = accepted.get(key);
    if (prefixed === undefined) {
      const shim = shimFor(venvBin);
      const candidate = path ? `${shim}${delimiter}${path}` : shim;
      prefixed = versionUnder(candidate, env) === pinned ? candidate : null;
      accepted.set(key, prefixed);
    }
    if (prefixed) return prefixed;
  }
  return path;
}

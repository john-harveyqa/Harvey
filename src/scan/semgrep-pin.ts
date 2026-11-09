// GitLab #1475: the scored source gates must run the Semgrep engine CI runs. The authoring host's
// PATH carried 1.164.0 while CI pinned 1.173.0, so a local pass and a CI fail of the same commit
// could not be told apart from an engine difference. The pin's single source of truth is the CI
// installer; this reads it rather than restating the number.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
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
 * installer's layout (`${HARVEY_TOOL_BIN:-$CI_PROJECT_DIR/.harvey-tools/bin}` with `/bin` replaced by
 * `/semgrep-venv/bin`, ci/gitlab/install-mechanical-binaries.sh), then the per-user cache convention.
 * One list, so the resolver and the remediation text agree. Every entry is absolute: a relative
 * override would resolve against whichever directory a falsifier happens to run from (GitLab #1677).
 */
export function pinnedSemgrepBinDirs(pinned = pinnedSemgrepVersion(), env: NodeJS.ProcessEnv = process.env, home = homedir()): string[] {
  const toolBin = env.HARVEY_TOOL_BIN || (env.CI_PROJECT_DIR ? join(env.CI_PROJECT_DIR, ".harvey-tools", "bin") : undefined);
  return [
    env[PIN_DIR_ENV] ? resolve(env[PIN_DIR_ENV]) : undefined,
    toolBin ? join(resolve(toolBin.replace(/\/bin\/?$/, "")), "semgrep-venv", "bin") : undefined,
    join(home, ".cache", "harvey-tools", `semgrep-${pinned}`, "bin"),
  ].filter((dir): dir is string => Boolean(dir));
}

const shQuote = (text: string): string => `'${text.replaceAll("'", `'\\''`)}'`;

/**
 * The directory holding ONLY `semgrep` and `pysemgrep`, so a falsifier that calls `python3`, `pip` or
 * `httpx` still gets the host's: prepending the whole venv bin would shadow them. It is keyed on the
 * venv path and reused, and nothing removes it at exit (GitLab #1677): a per-process directory removed
 * on `exit` leaked on SIGTERM, SIGKILL and every vitest fork, one more each run. A reused directory is
 * bounded by the number of distinct venvs, and it is trusted only if it is a real directory this user
 * owns that nobody else can write.
 */
function shimFor(venvBin: string): string | undefined {
  const uid = process.getuid?.();
  const dir = join(tmpdir(), `harvey-semgrep-shim-${uid ?? "u"}-${createHash("sha256").update(venvBin).digest("hex").slice(0, 16)}`);
  try {
    mkdirSync(dir, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  const stat = lstatSync(dir);
  if (!stat.isDirectory() || (uid !== undefined && stat.uid !== uid) || (stat.mode & 0o022) !== 0) return undefined;
  // The venv entry point finds `pysemgrep` on PATH, so the shim has to answer for it too; each target
  // keeps its own absolute-shebang venv python. The target is single-quoted so a `$` or a backtick in
  // the venv path is not expanded, and each file is renamed into place so a concurrent reader never
  // sees a half-written shim.
  for (const name of ["semgrep", "pysemgrep"]) {
    const target = join(dir, name);
    if (!existsSync(join(venvBin, name))) {
      rmSync(target, { force: true });
      continue;
    }
    const staging = `${target}.${process.pid}.tmp`;
    writeFileSync(staging, `#!/bin/sh\nexec ${shQuote(join(venvBin, name))} "$@"\n`, { mode: 0o755 });
    renameSync(staging, target);
  }
  return dir;
}

// Enough for a cold Python start under load (MEASURED 2026-11-09: 1 to 2 s at load average ~10), short
// enough that three hung candidates cost under a minute and not the six they cost at 120 s each.
const VERSION_TIMEOUT_MS = 15_000;

/** What `semgrep` in this venv prints for `--version`, run from the venv's own entry point. */
function venvVersion(venvBin: string, path: string | undefined, env: NodeJS.ProcessEnv, timeout: number): string | undefined {
  try {
    return execFileSync(join(venvBin, "semgrep"), ["--version", "--disable-version-check"], {
      encoding: "utf8",
      env: { ...env, PATH: path ? `${venvBin}${delimiter}${path}` : venvBin },
      stdio: ["ignore", "pipe", "ignore"],
      timeout,
    }).trim();
  } catch {
    return undefined;
  }
}

// One answer per venv for the life of the process, so a hung or wrong candidate is asked once.
const venvIsPin = new Map<string, boolean>();

/**
 * PATH for a child that must run the pinned engine (#1525). A recorded falsifier that shells out to
 * `semgrep` inherited the host's engine, so on a host carrying another version its guard threw and
 * the revalidation reported UNVERIFIABLE instead of testing the claim. A candidate is accepted only
 * if its own `semgrep --version` prints exactly the pin, and that is checked BEFORE a shim directory
 * exists for it, so a rejected candidate leaves nothing behind. When none is accepted, PATH is
 * returned unchanged so a missing pin still fails visibly rather than silently.
 */
export function pathWithPinnedSemgrep(
  path: string | undefined,
  pinned = pinnedSemgrepVersion(),
  env: NodeJS.ProcessEnv = process.env,
  home = homedir(),
  versionTimeoutMs = VERSION_TIMEOUT_MS,
): string | undefined {
  for (const venvBin of pinnedSemgrepBinDirs(pinned, env, home)) {
    if (!existsSync(join(venvBin, "semgrep"))) continue;
    const key = `${venvBin}\0${pinned}`;
    let isPin = venvIsPin.get(key);
    if (isPin === undefined) {
      isPin = venvVersion(venvBin, path, env, versionTimeoutMs) === pinned;
      venvIsPin.set(key, isPin);
    }
    if (!isPin) continue;
    const shim = shimFor(venvBin);
    if (shim) return path ? `${shim}${delimiter}${path}` : shim;
  }
  return path;
}

// GitLab #1475: the scored source gates must run the Semgrep engine CI runs. The authoring host's
// PATH carried 1.164.0 while CI pinned 1.173.0, so a local pass and a CI fail of the same commit
// could not be told apart from an engine difference. The pin's single source of truth is the CI
// installer; this reads it rather than restating the number.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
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
      `    PATH=~/.cache/harvey-tools/semgrep-${pinned}/bin:$PATH semgrep --version --disable-version-check   # must print ${pinned}`,
  );
  process.exit(2);
}

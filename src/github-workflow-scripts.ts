// GitLab #2725: the shell a hosted GitHub workflow runs, read the way GitLab's `script` entries are.
//
// The shell ratchets (src/workflow-pipefail.test.ts, src/workflow-command-substitution.test.ts,
// src/knip-script-entries.test.ts) and the cadence reader in src/scored-gates.ts read this instead of
// each parsing workflow YAML. A `run:` is scored by the flags GitHub really starts its shell with,
// per its workflow-syntax documentation (read 2026-12-09):
//   no `shell:`   -> `bash -e {0}`                                  (no pipefail)
//   `shell: bash` -> `bash --noprofile --norc -eo pipefail {0}`     (pipefail)
//   `shell: sh`   -> `sh -e {0}`                                    (no pipefail)
//   a custom `shell: <command> {0}` runs that command line, so its own flags decide.
// A step's `shell:` beats its job's `defaults.run.shell`, which beats the workflow's. A composite
// action step must name `shell:` whenever it has `run:`.

import { join } from "node:path";
import { parse } from "yaml";
import { readNamesSafe, statSafe } from "./fs-walk.js";

interface GithubRunScript {
  /** Repo-relative path of the workflow or composite action file. */
  readonly file: string;
  /** `<job>.steps[<n>]` in a workflow, `runs.steps[<n>]` in a composite action. */
  readonly where: string;
  /** The `run:` text, after YAML has stripped the block's indentation. */
  readonly run: string;
  /** The `shell:` that applies to the step, or undefined when none is set anywhere. */
  readonly shell: string | undefined;
  /** True when the shell reads POSIX shell text (bash or sh), not python or pwsh. */
  readonly posix: boolean;
  /** True when GitHub's own invocation of that shell starts with pipefail on. */
  readonly pipefail: boolean;
}

type Mapping = Record<string, unknown>;
const isMapping = (value: unknown): value is Mapping => value !== null && typeof value === "object" && !Array.isArray(value);

/** True when the shell GitHub starts reads POSIX shell text (a bash/sh script), not python or pwsh. */
function isPosixShell(shell: string | undefined): boolean {
  return shell === undefined || /^(?:bash|sh)(?:\s|$)/.test(shell.trim());
}

/** Whether GitHub's own invocation of the step's shell sets pipefail, which is the shell state the script starts in. */
function startsWithPipefail(shell: string | undefined): boolean {
  if (shell === undefined) return false;
  const text = shell.trim();
  if (text === "bash") return true;
  if (text === "sh") return false;
  return /^bash\b.*\s-[A-Za-z]*o\s+pipefail\b/.test(text);
}

function defaultShell(holder: unknown): string | undefined {
  if (!isMapping(holder) || !isMapping(holder.defaults) || !isMapping(holder.defaults.run)) return undefined;
  const shell = holder.defaults.run.shell;
  return typeof shell === "string" ? shell : undefined;
}

function stepScripts(file: string, label: string, steps: unknown, inherited: string | undefined): GithubRunScript[] {
  if (!Array.isArray(steps)) return [];
  const out: GithubRunScript[] = [];
  steps.forEach((step, index) => {
    if (!isMapping(step) || typeof step.run !== "string") return;
    const own = typeof step.shell === "string" ? step.shell : undefined;
    const shell = own ?? inherited;
    out.push({ file, where: `${label}.steps[${index}]`, run: step.run, shell, posix: isPosixShell(shell), pipefail: startsWithPipefail(shell) });
  });
  return out;
}

/** Every `run:` of a workflow file or composite action file, in file order. A file that does not parse is an error, never an empty list. */
export function githubRunScripts(file: string, text: string): GithubRunScript[] {
  const doc: unknown = parse(text);
  if (!isMapping(doc)) throw new Error(`${file} is not a YAML mapping, so its run scripts cannot be read`);
  const out: GithubRunScript[] = [];
  if (isMapping(doc.runs)) out.push(...stepScripts(file, "runs", doc.runs.steps, undefined));
  if (isMapping(doc.jobs)) {
    for (const [name, job] of Object.entries(doc.jobs)) {
      if (!isMapping(job)) continue;
      out.push(...stepScripts(file, name, job.steps, defaultShell(job) ?? defaultShell(doc)));
    }
  }
  return out;
}

/** Repo-relative paths of every workflow and composite action file under `root`'s .github, sorted. */
export function githubWorkflowFiles(root: string): string[] {
  const files: string[] = [];
  const present = (dir: string): string[] => (statSafe(dir)?.isDirectory() ? readNamesSafe(dir) : []);
  for (const name of present(join(root, ".github", "workflows"))) {
    if (/\.ya?ml$/.test(name)) files.push(`.github/workflows/${name}`);
  }
  for (const dir of present(join(root, ".github", "actions"))) {
    for (const leaf of ["action.yml", "action.yaml"]) {
      if (statSafe(join(root, ".github", "actions", dir, leaf))?.isFile()) files.push(`.github/actions/${dir}/${leaf}`);
    }
  }
  return files.sort();
}

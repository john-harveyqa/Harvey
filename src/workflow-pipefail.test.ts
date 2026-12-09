// #1422 — A GATE STEP THAT PIPES THROWS ITS GATE'S EXIT CODE AWAY, and nothing in this repo said so
// until a green `reasons-drift` run was found printing three `✗ STALE` rows.
//
// A GitHub Actions `run:` with no `shell:` key is invoked as `bash -e {0}` — the run log prints
// exactly that. It is NOT `bash -eo pipefail {0}`, which is what an explicit `shell: bash` gets. So
// `cmd | tee log` exits with `tee`'s status and the step is green whatever `cmd` said. MEASURED on
// scheduled run 30534660455 (2026-07-30): the `reasons-drift` check step printed
// `✗ STALE src/alert-paths.ts:50`, `✗ STALE docs/design/acceptance-conservation.md:255` and
// `✗ STALE docs/design/m6-simplification-eval.md:79`, exited 0, and the job was green. Every
// scheduled run since 2026-07-28 was green the same way — a gate against decayed claims that had
// itself decayed into a check with no failing direction.
//
// This is the #1426 defect one level up: there, a falsifier's own pipeline lost the first stage's
// exit code; here, the JOB STEP loses the gate's. Same swallow, same silence.
//
// The pipeline discriminator is a SPACED `|`, which is not cosmetic. `case` alternation
// (`docs/*|src/*) relevant=true ;;`) is unspaced everywhere in this repo and is not a pipeline at
// all; measured over .github/workflows on 2026-07-31, the unspaced form matched 6 steps and every
// one was a `case` pattern, while the spaced form matched 14 and every one was a real pipeline. A
// rule that fires on the wrong 6 gets exempted into uselessness, so it reads the form the repo
// actually writes pipelines in.
//
// No exemption list, on the claim ratchet's precedent: `echo … | sha256sum -c -` keeps its exit code
// either way (its first stage is `echo`) and it still got `set -euo pipefail`, because a suppression
// entry is indistinguishable from the silence this exists to remove.
//
// #1480 PORTED THIS TO GITLAB. The population is now every `script`/`before_script`/`after_script`
// entry in .gitlab-ci.yml (a `bash … <<'TAG'` heredoc entry is read as the body it feeds, starting
// guarded when that bash is invoked with pipefail) and every ci/gitlab/*.sh helper, read as one
// script from its first line. A plain script entry is scored as unguarded until it sets pipefail
// itself: the runner's own shell flags are not something this file can see, so it over-reports.
// The GitHub-specific shapes it used to read (`shell: bash` steps, composite actions) went with that tree;
// the shell-state model is unchanged.
//
// GITLAB #2725 BROUGHT THE GITHUB SHAPES BACK for the hosted workflow (.github/workflows/*.yml and
// .github/actions/*/action.yml). Each `run:` is scored by the flags GitHub really starts its shell with
// (src/github-workflow-scripts.ts): no `shell:` is `bash -e {0}`, which has no pipefail, and `shell: bash`
// (a step's, its job's or the workflow's default) is `bash --noprofile --norc -eo pipefail {0}`. A
// `bash -euo pipefail <<'TAG'` heredoc run is scored by the heredoc's own flags, as on GitLab.
//
// THREE BOUNDS THIS FILE ORIGINALLY CLAIMED PAST, closed 2026-07-31 by an acceptance verifier before
// merge — the same "a bound stated more broadly than what is measured" defect the PR was fixing:
//   • it read only `.github/workflows/*.yml`, never `.github/actions/*/action.yml`, where two real
//     pipelines live;
//   • the pipeline discriminator needs whitespace BEFORE the `|`, so a LINE-CONTINUATION pipeline
//     (`curl … \` / newline / `| tar -xz …`) was invisible once each line was trimmed on its own —
//     which is the exact shape both of those two are written in;
//   • `guarded` was true if `pipefail|PIPESTATUS` appeared ANYWHERE in a multi-command `run:`, so one
//     guarded pipe excused every unguarded sibling in the same step.
// All three are now measured: continuations are joined before matching, both file shapes are read,
// and guarding is tracked as SHELL STATE — `set -o pipefail` covers the commands after it (it is a
// shell option, not a per-command flag), while `PIPESTATUS` only covers its own pipeline and the
// line that reads it. Widening found no live damage: `.github/actions/mechanical-binaries/action.yml`
// already carries `set -euo pipefail` above both pipelines.
//
// The model is line-level, not a shell parser, and it errs toward OVER-reporting so the bound it
// leaves never hides a swallowed exit code: a `|` inside a quoted string or a heredoc reads as a
// pipeline (MEASURED 2026-07-31 — a scratch copy of mechanical-binaries with its guards stripped
// flagged `echo "… $(semgrep --version) | osv-scanner …"` alongside its two real pipelines, and that
// copy is how the widened reach was exercised red-then-green before merge), and `set -o pipefail`
// is tracked as one flat flag rather than per-subshell scope, so a `set`
// inside a `( … )` is credited to the rest of the script. Both directions are visible as a failing
// assertion naming the line, never as silence.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";
import { readNamesSafe } from "./fs-walk.js";
import { githubRunScripts, githubWorkflowFiles, isPosixShell, startsWithPipefail } from "./github-workflow-scripts.js";

/** A real shell pipeline, as distinct from `case` alternation — see the header. `||` is not one. */
const PIPELINE = /(?<!\|)\s\|\s(?!\|)/;
/** `set -o pipefail` in any of its spellings. A shell OPTION: it holds for every later command. */
const SETS_PIPEFAIL = /\bset\s+-[^\s;]*\s*(?:-o\s+)?pipefail\b|\bset\s+-o\s+pipefail\b/;
/** A script entry that feeds a heredoc body to bash; group 1 is the bash flags, group 3 the body. */
const BASH_HEREDOC = /^[^\n]*\bbash\b([^\n<]*)<<-?'(\w+)'\n([\s\S]*?)\n\2\s*$/;

interface PipedLine {
  file: string;
  where: string;
  line: string;
}

/** A unit of shell the runner executes, and whether pipefail is already in effect when it starts. */
interface Script {
  file: string;
  where: string;
  text: string;
  pipefail: boolean;
}

/** Backslash-continued lines are ONE command; scoring them apart hides the pipe between them. */
function shellLines(run: string): string[] {
  const joined: string[] = [];
  for (const raw of run.split("\n")) {
    const line = raw.trim();
    const previous = joined.pop();
    if (previous === undefined) joined.push(line);
    else if (previous.endsWith("\\")) joined.push(`${previous.slice(0, -1).trimEnd()} ${line}`);
    else joined.push(previous, line);
  }
  return joined.map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith("#"));
}

/** Pipelines in one script whose first stage's exit code is thrown away, scored command by command. */
function unguardedLines(script: Script): string[] {
  const lines = shellLines(script.text);
  const unguarded: string[] = [];
  let pipefail = script.pipefail;
  lines.forEach((line, i) => {
    if (PIPELINE.test(line)) {
      const readsStatus = /PIPESTATUS/.test(line) || /PIPESTATUS/.test(lines[i + 1] ?? "");
      if (!pipefail && !SETS_PIPEFAIL.test(line) && !readsStatus) unguarded.push(line);
    }
    if (SETS_PIPEFAIL.test(line)) pipefail = true;
  });
  return unguarded;
}

/** Every script entry of every job and template in a .gitlab-ci.yml, heredoc bodies unwrapped. */
function pipelineScripts(file: string, text: string): Script[] {
  const doc = parse(text) as Record<string, unknown>;
  const out: Script[] = [];
  for (const [job, spec] of Object.entries(doc ?? {})) {
    if (spec === null || typeof spec !== "object" || Array.isArray(spec)) continue;
    for (const key of ["before_script", "script", "after_script"] as const) {
      const entries = (spec as Record<string, unknown>)[key];
      if (!Array.isArray(entries)) continue;
      entries.forEach((entry, index) => {
        if (typeof entry !== "string") return;
        const heredoc = BASH_HEREDOC.exec(entry);
        out.push(heredoc
          ? { file, where: `${job}.${key}[${index}]`, text: heredoc[3]!, pipefail: /pipefail/.test(heredoc[1]!) }
          : { file, where: `${job}.${key}[${index}]`, text: entry, pipefail: false });
      });
    }
  }
  return out;
}

/** Every `run:` of the hosted workflow files, scored by the shell GitHub starts for it. */
function githubScripts(files: string[], read: (file: string) => string): Script[] {
  return files.flatMap((file) =>
    githubRunScripts(file, read(file)).map((step) => {
      const heredoc = BASH_HEREDOC.exec(step.run);
      return heredoc
        ? { file, where: step.where, text: heredoc[3]!, pipefail: /pipefail/.test(heredoc[1]!) }
        : { file, where: step.where, text: step.run, pipefail: startsWithPipefail(step.shell) };
    }),
  );
}

/** The real population: .gitlab-ci.yml entries, every ci/gitlab/*.sh helper, and every hosted GitHub `run:`. */
function realScripts(): Script[] {
  const root = process.cwd();
  const helpers = join(root, "ci", "gitlab");
  return [
    ...githubScripts(githubWorkflowFiles(root), (file) => readFileSync(join(root, file), "utf8")),
    ...pipelineScripts(".gitlab-ci.yml", readFileSync(join(root, ".gitlab-ci.yml"), "utf8")),
    ...readNamesSafe(helpers)
      .filter((name) => name.endsWith(".sh"))
      .map((name) => ({ file: `ci/gitlab/${name}`, where: "(whole script)", text: readFileSync(join(helpers, name), "utf8"), pipefail: false })),
  ];
}

function unguardedPiped(scripts: Script[]): PipedLine[] {
  return scripts.flatMap((script) => unguardedLines(script).map((line) => ({ file: script.file, where: script.where, line })));
}

const helper = (text: string): Script => ({ file: "ci/gitlab/probe.sh", where: "(whole script)", text, pipefail: false });

describe("a piped CI command keeps its first stage's exit code (#1422)", () => {
  it("no .gitlab-ci.yml entry, ci/gitlab helper or hosted GitHub run script pipes a command without pipefail or PIPESTATUS", () => {
    expect(unguardedPiped(realScripts()).map((s) => `${s.file} / ${s.where}: ${s.line}`)).toEqual([]);
  });

  // A rule with a population of zero is a guess, not a rule (#1345). If every pipeline were deleted
  // the assertion above would pass while proving nothing, so the population is asserted too: the
  // GitLab scripts really do pipe gate output, and those pipelines really are guarded.
  it("the rule has a live population — piped commands exist in both venues and are guarded", () => {
    const piped = realScripts().filter((script) => shellLines(script.text).some((line) => PIPELINE.test(line)));
    expect(piped.map((s) => s.file)).toEqual(expect.arrayContaining([".gitlab-ci.yml", "ci/gitlab/install-supabase-cli.sh"]));
    expect(piped.find((s) => s.where.startsWith("manual:osv-staleness"))?.text).toContain("pnpm osv-staleness 2>&1 | tee osv-staleness.log");
    expect(piped.length).toBeGreaterThan(3);
  });

  // The reach the header claims, asserted rather than described: helpers are read, the mechanical-binaries
  // installer and its fetch helper among them. Until GitLab #1809 the installer streamed a `curl ... | tar -xz`
  // split across a line continuation, the shape this suite was first pointed at. It now downloads to a checked
  // file, so that shape is held by the synthetic case above ("sees a pipeline split across a line continuation")
  // and the real helpers are held to streaming no download through a pipe.
  it("reads the ci/gitlab helpers, installer and fetch helper included, and finds no streamed download in them", () => {
    const files = realScripts().map((s) => s.file);
    expect(files).toEqual(expect.arrayContaining(["ci/gitlab/install-mechanical-binaries.sh", "ci/gitlab/fetch-release-asset.sh"]));
    const downloaders = realScripts().filter((s) => s.file.startsWith("ci/gitlab/") && /^\s*curl\b/m.test(s.text));
    expect(downloaders.length).toBeGreaterThanOrEqual(2);
    expect(downloaders.flatMap((s) => shellLines(s.text)).filter((l) => l.startsWith("curl ") && PIPELINE.test(l))).toEqual([]);
  });

  it("scores a heredoc entry by the flags of the bash it feeds", () => {
    const entry = (flags: string): string =>
      `x:\n  script:\n    - |-\n      ci/gitlab/run-unprivileged.sh bash ${flags} <<'S'\n      pnpm gate 2>&1 | tee gate.log\n      S\n`;
    expect(unguardedPiped(pipelineScripts("p.yml", entry("-euo pipefail")))).toEqual([]);
    expect(unguardedPiped(pipelineScripts("p.yml", entry("-eu"))).map((s) => s.line)).toEqual(["pnpm gate 2>&1 | tee gate.log"]);
  });

  it("fires on an unguarded pipeline in a plain script entry, and in a helper", () => {
    expect(unguardedPiped(pipelineScripts("p.yml", "x:\n  script:\n    - curl -sSfL https://example.test/x.tgz | tar -xz\n"))).toEqual([
      { file: "p.yml", where: "x.script[0]", line: "curl -sSfL https://example.test/x.tgz | tar -xz" },
    ]);
    expect(unguardedLines(helper("#!/usr/bin/env bash\nset -eu\ncurl -sSfL https://example.test/x.tgz | tar -xz\n"))).toHaveLength(1);
  });

  it("sees a pipeline split across a line continuation", () => {
    expect(unguardedLines(helper('curl -sSfL https://example.test/x.tgz \\\n  | tar -xz -C "$HOME/bin"\n'))).toEqual([
      'curl -sSfL https://example.test/x.tgz | tar -xz -C "$HOME/bin"',
    ]);
  });

  // `PIPESTATUS` guards one pipeline; `set -o pipefail` is a shell option and guards what follows it.
  // Scoring the whole script as one unit conflated the two and let a guarded pipe excuse its siblings.
  it("a guarded pipe does not excuse an unguarded sibling in the same script", () => {
    expect(unguardedLines(helper('pnpm a 2>&1 | tee a.log\nexit "${PIPESTATUS[0]}"\npnpm b 2>&1 | tee b.log\n'))).toEqual(["pnpm b 2>&1 | tee b.log"]);
    expect(unguardedLines(helper("set -euo pipefail\npnpm a 2>&1 | tee a.log\npnpm b 2>&1 | tee b.log\n"))).toEqual([]);
    // …and only for what FOLLOWS it: a pipe above the `set` is still unguarded when it runs.
    expect(unguardedLines(helper("pnpm a 2>&1 | tee a.log\nset -euo pipefail\npnpm b 2>&1 | tee b.log\n"))).toEqual(["pnpm a 2>&1 | tee a.log"]);
  });

  it("fires on the exact command shape that shipped, and stops firing once it is guarded", () => {
    const broken = "x:\n  script:\n    - pnpm validate-reasons --revalidate 2>&1 | tee out.log\n";
    expect(unguardedPiped(pipelineScripts("p.yml", broken)).map((s) => s.line)).toEqual(["pnpm validate-reasons --revalidate 2>&1 | tee out.log"]);
    const fixed = "x:\n  script:\n    - set -o pipefail; pnpm validate-reasons --revalidate 2>&1 | tee out.log\n";
    expect(unguardedPiped(pipelineScripts("p.yml", fixed))).toEqual([]);
  });

  it("does not fire on `case` alternation, which is not a pipeline", () => {
    expect(unguardedLines(helper('case "$f" in\n  docs/*|src/*) relevant=true ;;\nesac\n'))).toEqual([]);
  });

  // GitLab #2725. The hosted population is read, is all POSIX shell (a pwsh or python step would be
  // scored as shell text, so one is a loud failure here), and the real shell flags decide the score.
  describe("the hosted GitHub workflow", () => {
    const workflow = (body: string, shellLines = ""): string =>
      `name: t\non: push\n${shellLines}jobs:\n  j:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: ${body}\n`;
    const score = (file: string, text: string): string[] => unguardedPiped(githubScripts([file], () => text)).map((s) => s.line);

    it("reads every run script of the workflow and the composite action, all of them POSIX shell", () => {
      const root = process.cwd();
      const files = githubWorkflowFiles(root);
      expect(files).toEqual(expect.arrayContaining([".github/workflows/ci.yml", ".github/actions/prepare/action.yml"]));
      const steps = files.flatMap((file) => githubRunScripts(file, readFileSync(join(root, file), "utf8")));
      expect(steps.length).toBeGreaterThan(8);
      expect(steps.filter((s) => !isPosixShell(s.shell)).map((s) => `${s.file} ${s.where}`)).toEqual([]);
      expect(realScripts().filter((s) => s.file.startsWith(".github/")).length).toBe(steps.length);
    });

    it("scores a step by the flags GitHub really uses: no shell is `bash -e`, `shell: bash` adds pipefail", () => {
      expect(score("a.yml", workflow("pnpm gate 2>&1 | tee gate.log"))).toEqual(["pnpm gate 2>&1 | tee gate.log"]);
      expect(score("a.yml", workflow("pnpm gate 2>&1 | tee gate.log", "defaults:\n  run:\n    shell: bash\n"))).toEqual([]);
      expect(score("a.yml", workflow("pnpm gate 2>&1 | tee gate.log", "defaults:\n  run:\n    shell: sh\n"))).toEqual(["pnpm gate 2>&1 | tee gate.log"]);
      expect(score("a.yml", workflow("pnpm gate 2>&1 | tee gate.log", "defaults:\n  run:\n    shell: bash -e {0}\n"))).toEqual(["pnpm gate 2>&1 | tee gate.log"]);
      expect(score("a.yml", workflow("pnpm gate 2>&1 | tee gate.log", "defaults:\n  run:\n    shell: bash --noprofile --norc -e -o pipefail {0}\n"))).toEqual([]);
    });

    it("lets a step's own shell beat the job default, and a job default beat the workflow default", () => {
      const text = "on: push\ndefaults:\n  run:\n    shell: bash\njobs:\n  j:\n    runs-on: x\n    defaults:\n      run:\n        shell: sh\n    steps:\n      - run: a | b\n      - shell: bash\n        run: a | b\n";
      expect(unguardedPiped(githubScripts(["a.yml"], () => text)).map((s) => s.where)).toEqual(["j.steps[0]"]);
    });

    it("scores a heredoc run by the bash it feeds, and a composite action step by its own shell", () => {
      const heredoc = (flags: string): string => workflow(`|\n          $AS_NODE bash ${flags} <<'S'\n          pnpm gate 2>&1 | tee gate.log\n          S`, "defaults:\n  run:\n    shell: bash\n");
      expect(score("a.yml", heredoc("-euo pipefail"))).toEqual([]);
      expect(score("a.yml", heredoc("-eu"))).toEqual(["pnpm gate 2>&1 | tee gate.log"]);
      const action = (shell: string, body: string): string => `runs:\n  using: composite\n  steps:\n    - shell: ${shell}\n      run: |\n        ${body}\n`;
      expect(score("action.yml", action("bash", "pnpm gate 2>&1 | tee gate.log"))).toEqual([]);
      expect(score("action.yml", action("sh", "pnpm gate 2>&1 | tee gate.log"))).toEqual(["pnpm gate 2>&1 | tee gate.log"]);
    });

    it("a pipeline planted in the real workflow is red once GitHub would not run it under pipefail, and the real file is clean", () => {
      const root = process.cwd();
      const real = readFileSync(join(root, ".github", "workflows", "ci.yml"), "utf8");
      const planted = real.replace("run: $AS_NODE pnpm verify </dev/null", "run: $AS_NODE pnpm verify 2>&1 </dev/null | tee verify.log");
      expect(planted).not.toBe(real);
      // The workflow sets `shell: bash`, so a plain run is guarded by GitHub; removing the default is what exposes it.
      const unshelled = planted.replace(/defaults:\n {2}run:\n {4}shell: bash\n/, "");
      expect(unshelled).not.toBe(planted);
      expect(score(".github/workflows/ci.yml", real)).toEqual([]);
      expect(score(".github/workflows/ci.yml", planted)).toEqual([]);
      expect(score(".github/workflows/ci.yml", unshelled).length).toBeGreaterThan(0);
    });
  });
});

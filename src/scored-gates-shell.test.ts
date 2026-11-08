// #1237 — the shell recogniser behind the scored-gate cadence check, scored against real Bash.
//
// src/scored-gates.ts decides "this CI job runs the gate" by tokenising its `script:` text itself. A
// wrong decision is a false green in the gate that exists to catch gates that stopped running, so its
// only trustworthy oracle is the shell. The guard census reported most of the tokenizer's mutants as
// surviving because the existing Bash cross-check covers sixteen shapes; each case below adds one the
// tokenizer has a branch for, with Bash's own verdict as the measurement.
//
// Two things are asserted per case. SOUNDNESS: the checker never accepts a script that Bash does not
// execute as the gate (that is the false green). COMPLETENESS, pinned rather than hoped for: whether
// the checker accepts each script is stated explicitly, because the checker is deliberately
// fail-closed — it refuses some scripts Bash does run (command substitution, subshells, compound
// commands, `&&`) and the day that changes should be a visible edit to this table.

import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkScoredGates, type GateInputs, type ScoredGate } from "./scored-gates.js";
import { topLevelCommands } from "./shell-top-level.js";

// A one-job pipeline `x` with no `rules` runs in every pipeline, so the row says "every pipeline".
const VENUE = ".gitlab-ci.yml";
const cadence = { kind: "workflow", file: VENUE, job: "x", when: "every pipeline" } as const;
const gate: ScoredGate[] = [{ id: "validate-x", script: "validate:x", measures: "x recall", cadence }];
const inputsFor = (workflow: string): GateInputs => ({
  discovered: ["validate-x"],
  scripts: { "validate:x": "tsx src/cli/validate-x.ts" },
  workflows: { [VENUE]: workflow },
  lightTests: [],
});
// A JSON string is a valid YAML double-quoted scalar and keeps the script byte-exact, including the
// leading whitespace a block scalar would strip. One `script` entry is one script, as in the pipeline.
const accepted = (script: string): boolean =>
  checkScoredGates(inputsFor(`x:\n  script:\n    - ${JSON.stringify(script)}\n`), gate, [], []).length === 0;

// [script, Bash executes the gate, the checker accepts it]
const CASES: [string, boolean, boolean][] = [
  // separators
  // GitLab #1569 re-scored: the line reader counted `done` at any word position and refused this. The
  // structure reader recognises a reserved word only where a command can start, as Bash does.
  ["pnpm validate:x; echo done", true, true],
  ["echo a; pnpm validate:x", true, true],
  ["echo a | pnpm validate:x", true, true],
  ["pnpm validate:x;", true, true],
  ["echo hi\npnpm validate:x", true, true],
  ["echo 'a; pnpm validate:x'", false, false],
  ['echo "a; pnpm validate:x"', false, false],
  ["echo a\\; pnpm validate:x", false, false],
  ["echo a'b' ; pnpm validate:x", true, true],
  // `&&` and `||` are refused outright, in both directions of what Bash would do
  ["false && pnpm validate:x", false, false],
  ["true && pnpm validate:x", true, false],
  ["true || pnpm validate:x", false, false],
  ["false || pnpm validate:x", true, false],
  // a single `&` ends the command; the redirection forms that contain one still read the gate
  ["pnpm validate:x 2>&1", true, true],
  ["pnpm validate:x >/dev/null 2>&1", true, true],
  ["pnpm validate:x >/dev/null", true, true],
  ["pnpm validate:x\t--json", true, true],
  ["pnpm\tvalidate:x", true, true],
  ["pnpm  validate:x", true, true],
  // comments start only at the start of a token
  ["pnpm validate:x # trailing comment", true, true],
  ["# pnpm validate:x", false, false],
  ["pnpm validate:x#notacomment", false, false],
  ["echo hi # pnpm validate:x", false, false],
  ["echo hi\n# pnpm validate:x\necho bye", false, false],
  // escapes and continuations outside quotes
  ["pnpm validate\\:x", true, true],
  ["pnpm \\validate:x", true, true],
  // GitLab #1569 re-scored: the line reader joined a backslash-newline with a SPACE and refused this; Bash
  // joins with nothing, and so does the structure reader, outside quotes and inside double quotes.
  ["pnpm valid\\\nate:x", true, true],
  ["pnpm validate:x \\\n  --json", true, true],
  // single and double quotes
  ["pnpm 'validate:x'", true, true],
  ["pnpm 'validate'':x'", true, true],
  ["pnpm 'validate:x", false, false],
  ["pnpm 'validate\\:x'", false, false],
  ['pnpm "validate:x"', true, true],
  ['pnpm "validate"":x"', true, true],
  ['pnpm "validate:x', false, false],
  ['pnpm "val\\idate:x"', false, false],
  ['pnpm "validate:x\\\n"', true, true],
  ['pnpm "validate\\$:x"', false, false],
  ['pnpm "validate:x\\""', false, false],
  ['pnpm "validate:x\\\\"', false, false],
  ["pnpm 'a\nb'", false, false],
  // substitution, subshells, braces, heredocs and compound commands are refused
  ['pnpm "validate:x$(echo)"', true, false],
  ['pnpm "validate:x`echo`"', true, false],
  ["pnpm validate:x$(echo)", true, false],
  ["pnpm validate:x`echo`", true, false],
  ["(pnpm validate:x)", true, false],
  ["{ pnpm validate:x; }", true, false],
  ["cat <<EOF\npnpm validate:x\nEOF", false, false],
  ["! pnpm validate:x", true, false],
  ["if true; then pnpm validate:x; fi", true, false],
  ["if false; then pnpm validate:x; fi", false, false],
  ["for i in 1; do pnpm validate:x; done", true, false],
  ["while false; do pnpm validate:x; done", false, false],
  ["until true; do pnpm validate:x; done", false, false],
  ["case x in x) pnpm validate:x;; esac", true, false],
  ["function f { pnpm validate:x; }; f", true, false],
  ["select i in 1; do pnpm validate:x; break; done < /dev/null", false, false],
  ["X=validate:x; pnpm $X", true, false],
  // assignments are recognised only when name and `=` are plain
  ["CI=1 pnpm validate:x", true, true],
  ["A=1 B=2 pnpm validate:x", true, true],
  ["A=b=c pnpm validate:x", true, true],
  ["A= pnpm validate:x", true, true],
  ["_X1=1 pnpm validate:x", true, true],
  ["A='x y' pnpm validate:x", true, true],
  ['A="x y" pnpm validate:x', true, true],
  ["1A=1 pnpm validate:x", false, false],
  ["A-B=1 pnpm validate:x", false, false],
  ["A\\=1 pnpm validate:x", false, false],
  ["'A'=1 pnpm validate:x", false, false],
  ['"A"=1 pnpm validate:x', false, false],
  ["=1 pnpm validate:x", false, false],
  // wrappers
  ["env pnpm validate:x", true, true],
  ["env -- pnpm validate:x", true, true],
  ["env A=1 B=2 pnpm validate:x", true, true],
  ["env -u HOME pnpm validate:x", true, false],
  ["command -- pnpm validate:x", true, true],
  ["command -v pnpm", false, false],
  ["exec -a name pnpm validate:x", true, false],
  // the invocation forms themselves
  ["pnpm run validate:x", true, true],
  ["pnpm exec tsx src/cli/validate-x.ts", true, true],
  ["pnpm exec tsx ./src/cli/validate-x.ts", false, false],
  ["pnpm exec node src/cli/validate-x.ts", false, false],
  ["pnpm exec tsx src/cli/validate-y.ts", false, false],
  ["pnpm validate:xy", false, false],
  ["pnpm validate", false, false],
  ["pnpm run", false, false],
  ["pnpm", false, false],
  ["npm run validate:x", false, false],
  ["pnpm run validate:y", false, false],
  ["echo pnpm validate:x", false, false],
  ["echo hi && echo bye", false, false],
  ["", false, false],
  // leading whitespace and blank lines are not tokens
  ["  pnpm validate:x", true, true],
  ["\n\npnpm validate:x", true, true],
  ["\tpnpm validate:x", true, true],
  // a quoted or escaped assignment name is not an assignment, in ANY command of the script
  ["echo hi; \x27A\x27=1 pnpm validate:x", false, false],
  ["echo hi\n\"A\"=1 pnpm validate:x", false, false],
  ["echo hi; A\\=1 pnpm validate:x", false, false],
  ["echo hi; A=1 pnpm validate:x", true, true],
  // substitution and heredoc markers each refuse on their own, in every quoting context
  ["pnpm validate:x `echo`", true, false],
  ["pnpm validate:x \"`echo`\"", true, false],
  ["pnpm validate:x \"$(echo x)\"", true, false],
  ["pnpm validate:x <<EOF\nx\nEOF", true, false],
  ["pnpm validate:x < /dev/null", true, true],
  ["pnpm validate:x $HOME", true, true],
  ["pnpm validate:x \"$HOME\"", true, true],
  // a comment runs to the end of ITS line only, and nothing inside it is syntax
  ["pnpm validate:x # && true", true, true],
  ["pnpm validate:x # (", true, true],
  ["pnpm validate:x # `x`", true, true],
  ["pnpm validate:x # \x27", true, true],
  ["# note\npnpm validate:x", true, true],
  ["pnpm validate:x #", true, true],
  // a single & ends a command: the gate behind it is still its own command
  ["echo hi & pnpm validate:x", true, true],
  ["pnpm validate:x & wait", true, true],
  // a separator followed directly by the next command, with no space to absorb a skipped character
  ["echo hi;pnpm validate:x", true, true],
  ["echo hi|pnpm validate:x", true, true],
  ["echo hi&pnpm validate:x", true, true],
  // wrappers with nothing after them, repeated builtins, and malformed pnpm forms
  ["env", false, false],
  ["command", false, false],
  ["command command pnpm validate:x", true, true],
  ["pnpm foo validate:x", false, false],
  ["pnpm foo tsx src/cli/validate-x.ts", false, false],
  ["pnpm exec", false, false],
  ["pnpm exec tsx", false, false],
  ["pnpm run run validate:x", false, false],
  // escapes inside double quotes: only four characters are escapable, and an escaped quote keeps the string open
  ['echo "a\\" ; pnpm validate:x', false, false],
  ['echo "a\\\\" ; pnpm validate:x', true, true],
  ['echo "\\$(x)"; pnpm validate:x', true, true],
  ['echo "\\`x\\`"; pnpm validate:x', true, true],
  ['pnpm validate:x "a(b)"', true, true],
  // an empty quoted word is still a word
  ["pnpm '' validate:x", false, false],
  ['pnpm "" validate:x', false, false],
  // an escape after a plain assignment equals sign keeps it an assignment
  ["FOO=ba\\r pnpm validate:x", true, true],
  // each bracket refuses on its own, balanced or not
  ["(pnpm validate:x", false, false],
  ["pnpm validate:x)", false, false],
  ["{ pnpm validate:x", false, false],
  ["pnpm validate:x }", true, false],
  ["pnpm validate:x {", true, false],
  ["pnpm validate:x (", false, false],
  ["pnpm validate:x )", false, false],
  // an escape inside the NAME of a would-be assignment makes it a command, not an assignment
  ["A\\B=1 pnpm validate:x", false, false],

  // GitLab #1569 — compound structure, read where Bash reads it. The first two are the fail-OPEN probes:
  // the line reader counted `done`/`fi` at any word position, closed the `if` early, and accepted the
  // gate under it, which Bash never runs with X unset.
  ['if [ "$X" = 1 ]; then\n  echo done\n  pnpm validate:x\nfi', false, false],
  ['if [ "$X" = 1 ]; then\n  echo fi\n  pnpm validate:x\nfi', false, false],
  ['if [ "$X" = 1 ]; then\n  echo esac "}" then\n  pnpm validate:x\nfi', false, false],
  // A reserved word that is quoted, an argument, or inside a heredoc body or a substitution is a word.
  ["echo done\npnpm validate:x", true, true],
  ["echo \"fi\"; echo 'done'\npnpm validate:x", true, true],
  ["cat <<EOF\nfi\ndone\nEOF\npnpm validate:x", true, true],
  ["x=$(if true; then echo fi; fi)\npnpm validate:x", true, true],
  // A compound that is opened AND closed by reserved words leaves the commands after it at the top level.
  ["for i in 1; do echo x; done\npnpm validate:x", true, true],
  ["case a in a) echo x;; esac; pnpm validate:x", true, true],
  ["if false; then echo x; fi; pnpm validate:x", true, true],
  ["f() {\n  echo x\n}\npnpm validate:x", true, true],
  ["function f() {\n  echo x\n}\npnpm validate:x", true, true],
  ["if false; then \\\n  pnpm validate:x; fi", false, false],
  // The line reader's two survivors (#1569 M9, M12). A continuation word at depth 0 after a line that
  // opened and closed (`echo done` closed it) was dropped only by the CONTINUES check; a stray closer
  // was absorbed only by the depth floor. The structure reader reads the first as the `else` branch of
  // the `if` and refuses it (a branch may never run), and the second as the syntax error Bash reports.
  ["if false; then echo done\nelse pnpm validate:x\nfi", true, false],
  ["fi\nif false; then\n  pnpm validate:x\nfi", false, false],
  // Syntax errors: Bash runs nothing in a `-c` script that does not parse, so neither does the checker.
  // The line reader accepted the `;` and `;;` shapes, a false green each.
  ["fi\npnpm validate:x", false, false],
  ["then\npnpm validate:x", false, false],
  ["if then echo x; fi\npnpm validate:x", false, false],
  ["; pnpm validate:x", false, false],
  ["pnpm validate:x;; echo hi", false, false],
  ["( )\npnpm validate:x", false, false],
  ["{ }\npnpm validate:x", false, false],
  // A connector keeps its whole chain one element, which the checker refuses, newline or not.
  ["echo a &&\n pnpm validate:x", true, false],
  // Outside the structure reader: a `(` after a command's second word. Refused although Bash runs it.
  ["[[ ( -n x ) ]] && true\npnpm validate:x", true, false],
  // #1569 fix round 1 (MR !183 verifier). With an unquoted delimiter Bash joins a backslash-newline in
  // the body before looking for the delimiter, so the first `EOF` here is `xEOF` and the gate is body
  // text. With a quoted delimiter nothing is joined and the gate runs. Bash 3.2 and 5.3 agree on both.
  ["cat <<EOF\nx\\\nEOF\npnpm validate:x\nEOF", false, false],
  ["cat <<'EOF'\nx\\\nEOF\npnpm validate:x", true, true],
  // Bash's blanks are space and tab only. Each of these characters makes one word with its neighbours,
  // so no command named `pnpm` runs; reading them as blanks read `pnpm validate:x` (a false green).
  ["pnpm validate:x\r", false, false],
  ["pnpm\vvalidate:x", false, false],
  ["pnpm\fvalidate:x", false, false],
  ["pnpm validate:x", false, false],
  // The same rule decides structure: `if\vfalse` is one word to Bash, so the `then` after it is a
  // syntax error and nothing runs. A reader that took `\v` for a blank balanced the `if` and accepted
  // the gate after it.
  ["if\vfalse; then echo x; fi\npnpm validate:x", false, false],
  ["if\ffalse; then echo x; fi\npnpm validate:x", false, false],
  ["echo a;\vif false; then echo x; fi\npnpm validate:x", false, false],
  // Bash 3.2 and 5.3 agree here: a backtick substitution ends at the first unescaped backtick, heredoc
  // or not, so the gate runs. The reader refuses any heredoc inside a substitution (fail-closed, pinned).
  ["x=`cat <<EOF\n`\npnpm validate:x\n`\nEOF\n`", true, false],
  // A here-string has no body, so one inside a substitution is read through (ci/gitlab/empty-store-install-falsifier.sh has one).
  ["x=$(cat <<<\")\")\npnpm validate:x", true, true],
];

// Scripts on which Bash versions disagree, so no oracle row is true on every runner: CASES must hold
// only rows on which Bash 3.2 (macOS /bin/bash) and Bash 5 (the CI image) agree. For these the
// reader refuses the whole script, which is the fail-closed answer under either version, and no
// Bash verdict is asserted. Audit, MEASURED 2026-11-08: every CASES row run under Homebrew Bash
// 5.3.15 and /bin/bash 3.2.57; these are the only disagreements found
// (~/.cache/claude-raw-logs/Harvey/2026-11-08-gates1420-bash5-audit.log).
const VERSION_DEPENDENT = [
  // A heredoc inside a command substitution whose body holds the substitution's own close: 3.2 runs
  // the gate, 5.3 does not (#1569 fix round 1).
  "x=$(cat <<EOF\n)\npnpm validate:x\n(\nEOF\n)",
  "x=\"$(cat <<EOF\n)\npnpm validate:x\nEOF\n)\"",
  // `!` alone before a newline: a syntax error to 3.2 (nothing runs), an empty negated pipeline to 5.x
  // (the gate runs). CI light:verify job 17837830950 failed on this row when it pinned 3.2's answer.
  "! \npnpm validate:x",
];

// A compound-command keyword anywhere in the script makes every command in it ambiguous. Each of these
// is a syntax error or a compound command to Bash, so the gate invocation beside it is refused; the
// keyword alone is enough, which is why each is tried on its own.
const COMPOUND_WORDS = ["!", "case", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if", "select", "then", "until", "while"];

describe("the cadence check's shell recogniser, scored against Bash itself (#1237)", () => {
  const root = mkdtempSync(join(tmpdir(), "scored-gate-shell-oracle-"));
  const bin = join(root, "bin");
  const marker = join(root, "target-executed");
  beforeAll(() => {
    mkdirSync(bin);
    writeFileSync(join(bin, "pnpm"), `#!/bin/sh
case "$1:$2:$3" in
  validate:x:*|run:validate:x:*|exec:tsx:src/cli/validate-x.ts) printf executed > "$HARVEY_GATE_MARKER" ;;
esac
exit 0
`);
    chmodSync(join(bin, "pnpm"), 0o755);
    symlinkSync("/usr/bin/env", join(bin, "env"));
    symlinkSync("/bin/cat", join(bin, "cat"));
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  const bashExecutesGate = (script: string): boolean => {
    rmSync(marker, { force: true });
    spawnSync("/bin/bash", ["--noprofile", "--norc", "-c", script], { encoding: "utf8", env: { HARVEY_GATE_MARKER: marker, PATH: bin } });
    return existsSync(marker);
  };

  it.each(CASES)("%j — Bash runs the gate: %s; the checker accepts: %s", (script, executes, accepts) => {
    const oracle = bashExecutesGate(script);
    expect(oracle, "the table's claim about Bash").toBe(executes);
    const verdict = accepted(script);
    expect(verdict, "the checker's verdict").toBe(accepts);
    // Soundness: accepting a script Bash does not run as the gate is the false green this guard exists to prevent.
    if (verdict) expect(oracle, "checker accepted a script Bash does not run as the gate").toBe(true);
  });

  it.each(COMPOUND_WORDS)("refuses the gate invocation sitting beside the compound keyword %j", (word) => {
    const script = `pnpm validate:x; ${word}`;
    expect(accepted(script)).toBe(false);
    // Never accept what Bash would not execute as the gate either.
    if (accepted(script)) expect(bashExecutesGate(script)).toBe(true);
  });

  it.each(VERSION_DEPENDENT)("refuses %j as unreadable rather than letting one Bash version decide", (script) => {
    expect(topLevelCommands(script)).toBeUndefined();
    expect(accepted(script)).toBe(false);
  });

  it("covers more than the sixteen shapes the earlier cross-check pinned, and every verdict exists in both directions", () => {
    const sixteen = 16;
    expect(CASES.length).toBeGreaterThan(sixteen);
    expect(CASES.some(([, , accepts]) => accepts)).toBe(true);
    expect(CASES.some(([, executes, accepts]) => executes && !accepts)).toBe(true);
    expect(CASES.some(([, executes, accepts]) => !executes && !accepts)).toBe(true);
  });
});

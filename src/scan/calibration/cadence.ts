// Substitute gates and their cadence (GitLab #1120): the shape of one gate that stands in for a
// module's missing fixtures, and the two claims it is held to — the paths it names exist in the
// checkout, and the venue it declares actually runs it. The exemption that carries the gate lives
// in parity.ts; this module knows nothing about modules, minima or the corpus.

import { jobExecutedLines, jobStartProblem, lineRunsPath, unresolvedJobText, type Cadence } from "../../scored-gates.js";

/**
 * #1483 — one gate standing in for a module's missing fixtures. Naming it is not enough: a path that
 * EXISTS and a gate that RUNS are different claims, and re-validating M2 for #1454 found the two
 * apart. `tools/harvey-tsx src/cli/pentest.ts --mode=coverage` works — it exits 1 naming a real
 * untested target and 0 when that target is listed — and appears in no workflow and no
 * package.json script, so nothing runs it unless a human remembers. That is the exact state #1288
 * found for the scored gates, one level over, and an exemption was free to cite it.
 *
 * So a substitute gate declares its `cadence` in the same checkable vocabulary #1288 built, and
 * `none` is a legitimate answer that must carry the issue tracking it — disclosed, never silent.
 */
export interface SubstituteGate {
  /** What it checks, in words a client can read (GitLab #3364). */
  plain?: string;
  /** What it covers, in a reader's words. Every path token must exist in the checkout. */
  what: string;
  /** The token a venue has to invoke for this gate to have run — normally the CLI's own path. */
  invokes: string;
  cadence: Cadence;
}

/**
 * The venues a substitute gate's cadence can be checked against: `package.json` scripts and the CI
 * venue texts (`.gitlab-ci.yml` and its ci/gitlab helpers). Same inputs #1288's gate takes, because
 * it is the same question one level over.
 */
export interface CadenceVenues {
  readonly scripts: Readonly<Record<string, string>>;
  readonly workflows: Readonly<Record<string, string>>;
}

// A path-shaped token, matching recorded-reasons.ts's own derivation: a `/`-bearing token is a path
// claim, and a claim that names a path which is not in the checkout is watching nothing.
// A trailing `.` is sentence punctuation, not part of the path — `handrolled.test.ts.` would be
// reported missing forever, which is the false-alarm half of the same disease.
const GATE_PATH_TOKEN = /[\w.@-]+\/[\w.@/-]*[\w@/-]/g;

// #1483 — "the gate exists" and "the gate runs" are different claims. This checks the second, and
// only ever against a venue the caller actually supplied: an absent `venues` is stated in the
// output by the caller (validate-calibration), never silently treated as a pass.
function cadenceErrors(gate: SubstituteGate, venues: CadenceVenues): string[] {
  const { cadence } = gate;
  if (cadence.kind === "verify") {
    const chain = venues.scripts["verify"] ?? "";
    const runs = venues.scripts["test"] ?? "";
    return chain.includes(gate.invokes) || runs.includes(gate.invokes) || chain.split("&&").some((p) => p.trim().endsWith(gate.invokes))
      ? []
      : [`substituteGates: "${gate.what.slice(0, 60)}…" declares the \`verify\` cadence, but the verify chain (\`${chain}\`) never reaches \`${gate.invokes}\``];
  }
  if (cadence.kind === "workflow") {
    // #1702: scored against the commands the job EXECUTES, not the file's raw text. Raw text was
    // satisfied by a bare `#` comment mention — deleting the command while leaving the comment kept
    // this green while the gate stopped running.
    const lines = jobExecutedLines(venues.workflows, cadence.file, cadence.job);
    if (lines === "absent") return [`substituteGates: declares a cadence in ${cadence.file}, which does not exist — the venue was renamed or deleted and this module now stands on nothing`];
    if (lines === "unparseable") return [`substituteGates: ${cadence.file} does not parse as YAML, so whether it invokes \`${gate.invokes}\` cannot be read — an unreadable venue is not a passing one`];
    if (lines === "no-job") return [`substituteGates: declares a cadence in ${cadence.file} job ${cadence.job}, which that file does not define — this module now stands on nothing`];
    if (typeof lines === "string") return [`substituteGates: ${unresolvedJobText(lines, cadence)}`];
    if (!lines.some((line) => lineRunsPath(line, gate.invokes))) {
      return [`substituteGates: declares a cadence in ${cadence.file} (${cadence.job}) but no top-level command that job executes runs \`${gate.invokes}\` — the cadence was removed, or never landed. A comment, a job name or a \`rules: changes:\` filter naming it does not count (#1702)`];
    }
    // #1420: the job still running the gate is not enough when its rules never start it, or start
    // it other than the row claims.
    const start = jobStartProblem(venues.workflows, cadence);
    return start ? [`substituteGates: "${gate.what.slice(0, 60)}…" — ${start}`] : [];
  }
  return cadence.issue > 0
    ? []
    : ["substituteGates: has no cadence and names no tracking issue. A substitute gate that runs only when someone remembers is a legitimate state; an undisclosed one never appears in a tally"];
}

/**
 * Everything one substitute gate is held to, in the order the parity gate has always printed it:
 * `what` must name at least one path, every path in `what` and `invokes` must exist (`exists`
 * answers that; a caller with no filesystem passes `() => true` and gets the structural half), and
 * when `venues` is supplied the declared cadence must actually run the gate.
 */
export function substituteGateErrors(gate: SubstituteGate, exists: (path: string) => boolean, venues?: CadenceVenues): string[] {
  const errors: string[] = [];
  const paths = [...new Set([...gate.what.matchAll(GATE_PATH_TOKEN)].map((m) => m[0] as string))];
  const missing = [...paths, gate.invokes].filter((p) => p.includes("/") && !exists(p));
  if (paths.length === 0) {
    errors.push(`substituteGates: "${gate.what.slice(0, 60)}…" names no path in this checkout — a gate nobody can open is a sentence, not a substitute`);
  }
  if (missing.length > 0) {
    errors.push(`substituteGates: names path(s) that do not exist here — ${[...new Set(missing)].join(", ")}. A renamed or deleted substitute gate reads exactly like a live one, so this module would stand on nothing while the census printed EXEMPT`);
  }
  if (venues) errors.push(...cadenceErrors(gate, venues));
  return errors;
}

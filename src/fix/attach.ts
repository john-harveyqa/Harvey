// The producer→deliverable seam for #825: a VERIFIED fix diff becomes `Finding.suggestedFix`, which
// is what `ticketBody` (src/trackers/findings-to-tickets.ts) renders under the prose `**Fix:**`.
//
// Why this module exists. #825's headline criterion is "a confirmed paid-tier finding yields a valid
// unified diff embedded in its ticket body". Every OTHER part of that sentence has been built for
// months: the schema field (#828), the verification gate (src/trackers/fix-diff.ts), the renderer
// (renderFixSection), the paid gate (findings-to-tickets.ts:153), and — since #885/#998/#1056/#1272 —
// a whole implementer pipeline that takes a diff, runs it through the rails, re-runs the detector,
// runs the client's own checks, and scores the result green.
//
// And yet `grep suggestedFix src/ --include='*.ts' | grep -v test` finds only the schema, the
// renderer and the CONSUMERS. Nothing ever wrote the field. A pipeline that verifies a diff to green
// and a ticket body that renders a verified diff have never been connected, so the paid gate could
// not fire on any real engagement. This is CLAUDE.md's "accounted for is not delivered" class exactly:
// the detector works, the finding is dropped at a producer→consumer seam, every status reads clean.
//
// The rule this module enforces is fail-closed in three independent ways, because a diff is a thing a
// client may `git apply` to their own codebase — a wrong diff is worse than vague prose, since prose
// invites judgment and a patch invites application:
//   1. NOT GREEN ⇒ NOT ATTACHED. `green` is decided by computeGreen upstream; this module never
//      re-decides it, never softens it, and never attaches on a partial pass.
//   2. NOT PAID ⇒ NOT ATTACHED. Free tier keeps the indicator only (#825's third criterion).
//   3. INFO/REVIEW ⇒ NOT ATTACHED. The same severity/confidence floor the ticket filer already
//      applies, so a diff can never ride into a ticket the filer would itself have excluded.
// Every refusal is a ROW WITH A REASON, never a silent drop — attachAll's arithmetic makes that
// checkable rather than merely intended.

import type { Confidence, Finding, Severity } from "../findings.js";
import { heldCredentials, redactConfiguredSecrets, redactSecrets, replacedSpans } from "../secret-redact.js";
import { heldRedactor, NOTHING_REMOVED, redactTerminalLine, redactTerminalText } from "../terminal-controls.js";
import { FIX_WITHHELD_NOTE } from "../trackers/fix-diff.js";
import { redactClientText } from "./result.js";
import type { VerificationEvidence } from "./verify.js";

// Mirrors findings-to-tickets.ts's filing floor. Kept as its own list rather than imported so a
// diff can never become MORE permissive than the ticket filer by accident; the pair is pinned by a
// test that fails if they diverge.
const NO_DIFF_SEVERITIES: readonly Severity[] = ["Info", "Watch"];
const NO_DIFF_CONFIDENCES: readonly Confidence[] = ["Review", "N/A"];

export interface AttachInput {
  finding: Finding;
  diff: string;
  green: boolean; // computeGreen's verdict, passed in verbatim — never recomputed here
  evidence: VerificationEvidence;
  rejectReason?: string; // the upstream's named reason when !green
}

interface AttachOptions {
  paid: boolean; // the engagement tier; default-false at every call site, same as the ticket filer
}

interface AttachOutcome {
  finding: Finding; // with suggestedFix set, or unchanged
  attached: boolean;
  reason: string; // why it was attached, or why it was not — always populated
}

// What was actually checked, in the client's own words, surfaced in the ticket under the diff. This
// is the "_Mechanically verified: …_" line, and it must describe the REAL checks — a generic
// "verified" would be a claim with no content behind it.
export function verificationSentence(evidence: VerificationEvidence): string {
  const ran = evidence.clientChecks.filter((c) => c.skipped === undefined);
  const skipped = evidence.clientChecks.filter((c) => c.skipped !== undefined);
  const parts = [
    "applies cleanly to the pinned baseline",
    `the detector that found it (${redactTerminalLine(evidence.detectorAfter.detectorId)}) no longer fires`,
    ran.length === 1 ? `your own check \`${redactClientText(ran[0]!.command)}\` passes` : `${ran.length} of your own checks pass (${ran.map((c) => `\`${redactClientText(c.command)}\``).join(", ")})`,
  ];
  const tail = skipped.length ? ` ${skipped.length} check(s) were skipped: ${skipped.map((c) => `\`${redactClientText(c.command)}\` (${c.skipped})`).join(", ")}.` : "";
  return `${parts.join("; ")}.${tail}`;
}

// GitLab #4051: the shared redaction also hides code beside a credential word. A hidden run is excused only when it lies
// inside the marked part of a line that is wholly one of these three shapes, none of which has room for a value: a fixed
// field name read from a request, a parameter typed with a primitive, a Bearer header built from a variable. Anything
// else on the line, or a statement that does not end on it, keeps the patch withheld.
const FIELD = "(?:password|currentPassword|newPassword|oldPassword|confirmPassword|secret|token|apiKey)";
const NAME = "[A-Za-z_]{1,40}";
const TYPED = `${NAME}\\??\\s*:\\s*(?:string|number|boolean|unknown)(?:\\[\\])?`;
const LINE_LIMIT = 200;
const NO_SECRET_LINES: RegExp[] = [
  new RegExp(`^\\s*(?:export )?(?:const|let|var) ${NAME} = (?:await )?(?<hidden>(?:${NAME}\\.){0,3}get\\()(["'])${FIELD}\\2\\)(?: as string)?;\\s*$`, "d"),
  new RegExp(`^\\s*(?:export )?(?:async )?function ${NAME}\\((?<hidden>${TYPED}(?:, ?${TYPED}){0,5}\\)(?:: ?(?:Promise<)?(?:string|number|boolean|void)>?)?) ?\\{\\s*$`, "d"),
  new RegExp(`^\\s*(?:headers: ?\\{ ?)?["']?Authorization["']?: ?\`Bearer (?<hidden>\\$\\{${NAME}(?:\\.${NAME}){0,3}\\}\`[}\\]),;]*)[ }\\]),;]*\\r?$`, "d"),
];

// The ranges of `text` a hidden run may lie in. `columns` is set for the patch as written, whose lines start with +, - or a space.
function noSecretRanges(text: string, columns: boolean): { from: number; to: number }[] {
  const ranges: { from: number; to: number }[] = [];
  let at = 0;
  for (const line of text.split("\n")) {
    const skip = columns && /^[ +-]/.test(line) ? 1 : 0;
    if (line.length <= LINE_LIMIT) {
      for (const shape of NO_SECRET_LINES) {
        const hidden = shape.exec(line.slice(skip))?.indices?.groups?.hidden;
        if (hidden) ranges.push({ from: at + skip + hidden[0], to: at + skip + hidden[1] });
      }
    }
    at += line.length + 1;
  }
  return ranges;
}

// GitLab #3846: nothing is removed from the text first, so any difference is a character the redaction hid. Each side of the hunks is read without its +/-/space column too, where a value on the line after its label
// is hidden. A held value is never excused. Six reads whatever the number of hunks.
function redactionWouldChange(diff: string): boolean {
  const side = (column: "-" | "+"): string =>
    diff
      .split("\n")
      .filter((line) => !line.startsWith("\\"))
      .map((line) => (line.startsWith(" ") || line.startsWith(column) ? line.slice(1) : line.startsWith("-") || line.startsWith("+") ? undefined : ""))
      .filter((line) => line !== undefined)
      .join("\n");
  const held = heldCredentials();
  const holds = heldRedactor(held, redactConfiguredSecrets);
  const redactor = heldRedactor(held, redactSecrets);
  const read = (text: string, reading: typeof redactor): string => redactTerminalText(text, reading, { removes: NOTHING_REMOVED });
  return [diff, side("-"), side("+")].some((text, i) => {
    if (read(text, holds) !== text) return true;
    const spans = replacedSpans(text, read(text, redactor));
    if (spans?.length === 0) return false;
    const excused = noSecretRanges(text, i === 0);
    return !spans || !spans.every((span) => excused.some((range) => span.from >= range.from && span.to <= range.to));
  });
}

export function attachSuggestedFix(input: AttachInput, opts: AttachOptions): AttachOutcome {
  const { finding, diff } = input;

  if (!opts.paid) {
    return { finding, attached: false, reason: "free-tier engagement — an applicable diff is a paid-tier deliverable; the finding keeps its prose fix only" };
  }
  if (NO_DIFF_SEVERITIES.includes(finding.severity)) {
    return { finding, attached: false, reason: `${finding.severity}-severity indicator — below the floor at which a diff is offered` };
  }
  if (NO_DIFF_CONFIDENCES.includes(finding.confidence)) {
    return { finding, attached: false, reason: `${finding.confidence}-confidence indicator — a diff is only offered for a confirmed finding` };
  }
  if (!input.green) {
    return {
      finding,
      attached: false,
      reason: `the proposed diff did not verify, so it is NOT attached: ${input.rejectReason ?? "no reason was recorded by the verification pass"}`,
    };
  }
  if (diff.trim() === "") {
    // Reachable only if an upstream scored an empty diff green. It would render an empty ```diff
    // fence in a client's ticket, which reads as "we produced a fix" — the exact false-clean shape.
    return { finding, attached: false, reason: "the verification pass reported green but the diff is empty — refusing to file an empty patch" };
  }

  if (redactionWouldChange(diff)) {
    const rest = { ...finding };
    delete rest.suggestedFix;
    return {
      finding: { ...rest, note: rest.note?.includes(FIX_WITHHELD_NOTE) ? rest.note : [rest.note, FIX_WITHHELD_NOTE].filter(Boolean).join(" ") },
      attached: false,
      reason: FIX_WITHHELD_NOTE,
    };
  }

  const verification = verificationSentence(input.evidence);
  const patched: Finding = { ...finding, suggestedFix: { diff, verified: true, verification } };
  // An earlier run's withheld sentence is false beside a printed patch.
  if (patched.note?.includes(FIX_WITHHELD_NOTE)) {
    patched.note = patched.note.replace(` ${FIX_WITHHELD_NOTE}`, "").replace(`${FIX_WITHHELD_NOTE} `, "").replace(FIX_WITHHELD_NOTE, "");
    if (patched.note === "") delete patched.note;
  }
  return {
    finding: patched,
    attached: true,
    reason: `verified and attached — ${verification}`,
  };
}

interface AttachLedger {
  findings: Finding[]; // every input finding, in order; the attached ones carry suggestedFix
  attached: { findingId: string; reason: string }[];
  refused: { findingId: string; reason: string }[];
}

// Batch form with the conservation property stated as an assertion, not a comment: every proposal is
// either attached or refused with a reason, and the two lists must account for all of them. A silent
// drop here would put a fix nobody can see back into the gap this module exists to close.
export function attachAll(findings: Finding[], proposals: Map<string, AttachInput>, opts: AttachOptions): AttachLedger {
  const attached: AttachLedger["attached"] = [];
  const refused: AttachLedger["refused"] = [];
  const out = findings.map((f) => {
    const proposal = proposals.get(f.id);
    if (!proposal) return f;
    const outcome = attachSuggestedFix(proposal, opts);
    (outcome.attached ? attached : refused).push({ findingId: f.id, reason: outcome.reason });
    return outcome.finding;
  });

  const seen = attached.length + refused.length;
  const known = [...proposals.keys()].filter((id) => findings.some((f) => f.id === id));
  if (seen !== known.length) {
    throw new Error(`attachAll dropped a proposal: ${known.length} proposal(s) matched a finding but only ${seen} were accounted for (attached ${attached.length}, refused ${refused.length})`);
  }
  const orphans = [...proposals.keys()].filter((id) => !findings.some((f) => f.id === id));
  if (orphans.length) {
    throw new Error(`attachAll was given diff(s) for finding id(s) not in the document: ${orphans.join(", ")}. A diff written against an unknown finding is never silently ignored.`);
  }
  return { findings: out, attached, refused };
}

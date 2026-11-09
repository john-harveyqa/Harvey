import type { AffectedRange, Finding } from "./findings.js";

// GitLab #1576: the one notation an advisory's affected range is shown in, wherever a Finding is rendered
// (the paid report, SARIF help text, filed tickets). It matches the evidence text's `>= 13.0.0 < 14.2.30`.
export function describeAffectedRange(range: AffectedRange): string {
  const terms = [
    ...range.intervals.map((interval) => [
      interval.from ? `>= ${interval.from}` : "",
      interval.to ? `${interval.inclusive ? "<=" : "<"} ${interval.to}` : "",
    ].filter(Boolean).join(" ") || "every version"),
    ...range.versions.map((version) => `exactly ${version}`),
  ];
  return terms.join(" or ");
}

/** The sentence a renderer appends after a finding's fix; empty when the finding carries no range. */
export function affectedRangeSentence(f: Pick<Finding, "affectedRange">): string {
  return f.affectedRange ? `Affected range for ${f.affectedRange.package}: ${describeAffectedRange(f.affectedRange)}.` : "";
}

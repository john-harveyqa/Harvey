// The two claim markers the public pages use, and the footnotes that explain them (operator rulings
// on GitLab #2896). A claim only a paid report delivers carries the asterisk; the "PII protection
// verified in production" headline carries the dagger, whose footnote says what the check covers.
// claim-marks.test.ts holds every page to the pairing: a marker on a page means its footnote is at
// the bottom of that page, and a footnote means the page carries its marker.

import { Fragment } from "react";

export const PAID_FOOTNOTE = "* Paid report only";
export const PII_HEADLINE = "PII protection verified in production";
export const PII_FOOTNOTE =
  "† PII protection verified in production: Harvey checks who can read your personal-data columns directly, against your live database's grants and row policies. Encryption and masking are not assessed.";

export function Paid() {
  return (
    <sup className="claim-mark" data-claim="paid">
      *
    </sup>
  );
}

export function PiiMark() {
  return (
    <sup className="claim-mark" data-claim="pii">
      †
    </sup>
  );
}

/**
 * `text` cut after each of `clauses`, so the paid mark can follow each cut: copy kept as data (the supported-stacks
 * registry, a page's module list) names its paid-only clauses instead of carrying a hand-typed asterisk. A clause
 * that is not in `text` exactly once throws, so a reworded sentence cannot silently drop its mark.
 */
export function paidCuts(text: string, clauses: readonly string[] = []): string[] {
  const ends = clauses
    .map((clause) => {
      const at = text.indexOf(clause);
      if (!clause || at < 0 || text.indexOf(clause, at + 1) >= 0) throw new Error(`paid clause not in the text exactly once: "${clause}"`);
      return at + clause.length;
    })
    .sort((a, b) => a - b);
  return [...ends, text.length].map((end, index) => text.slice(index === 0 ? 0 : ends[index - 1], end));
}

export function PaidText({ text, paid }: { text: string; paid?: readonly string[] }) {
  const parts = paidCuts(text, paid);
  return (
    <>
      {parts.map((part, index) => (
        <Fragment key={index}>
          {part}
          {index < parts.length - 1 && <Paid />}
        </Fragment>
      ))}
    </>
  );
}

export function ClaimFootnotes({ paid = false, pii = false }: { paid?: boolean; pii?: boolean }) {
  return (
    <div className="wrap claim-notes">
      {paid && <p data-footnote="paid">{PAID_FOOTNOTE}</p>}
      {pii && <p data-footnote="pii">{PII_FOOTNOTE}</p>}
    </div>
  );
}

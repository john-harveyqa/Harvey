// The two claim markers the public pages use, and the footnotes that explain them (operator rulings
// on GitLab #2896). A claim only a paid report delivers carries the asterisk; the "PII protection
// verified in production" headline carries the dagger, whose footnote says what the check covers.
// claim-marks.test.ts holds every page to the pairing: a marker on a page means its footnote is at
// the bottom of that page, and a footnote means the page carries its marker.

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

export function ClaimFootnotes({ paid = false, pii = false }: { paid?: boolean; pii?: boolean }) {
  return (
    <div className="wrap claim-notes">
      {paid && <p data-footnote="paid">{PAID_FOOTNOTE}</p>}
      {pii && <p data-footnote="pii">{PII_FOOTNOTE}</p>}
    </div>
  );
}

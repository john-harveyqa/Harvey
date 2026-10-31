// TRUE POSITIVES (GitLab #1518) — the adversarial controls for the local-const sanitizer exclusion
// in harvey-dangerously-set-inner-html-prop. Each holds the value in a local named like a
// sanitized one before it reaches __html, and none of them is sanitized: the local holds the raw
// value, a fake sanitizer's output, or a sanitizer's output that a `let` then re-points.

import DOMPurify from "dompurify";

const fakePurify = { sanitize: (html: string) => html };

export function BioRawLocal({ rawHTML }: { rawHTML: string }) {
  const clean = rawHTML;
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

export function BioFakeLocal({ rawHTML }: { rawHTML: string }) {
  const clean = fakePurify.sanitize(rawHTML);
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

export function BioRepointedLet({ rawHTML }: { rawHTML: string }) {
  let clean = DOMPurify.sanitize(rawHTML);
  clean = `${clean}${rawHTML}`;
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

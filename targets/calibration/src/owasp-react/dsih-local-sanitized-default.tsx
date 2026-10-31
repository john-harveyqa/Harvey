// TRUE NEGATIVE (GitLab #1518) — dsih-named-props-sanitized.tsx with DOMPurify's DEFAULT
// configuration. The sanitized value is held in a const before it reaches dangerouslySetInnerHTML,
// written once with the documented `DOMPurify` and once with a bound jsdom instance under another
// name. A const cannot be re-pointed, so what reaches __html is the sanitizer's output.

import createDOMPurify from "dompurify";
import DOMPurify from "dompurify";
import { JSDOM } from "jsdom";

const purify = createDOMPurify(new JSDOM("").window);

export function BioDefault({ rawHTML }: { rawHTML: string }) {
  const clean = DOMPurify.sanitize(rawHTML);
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

export function BioServerInstance({ rawHTML }: { rawHTML: string }) {
  const safeHtml = purify.sanitize(rawHTML);
  return <div dangerouslySetInnerHTML={{ __html: safeHtml }} />;
}

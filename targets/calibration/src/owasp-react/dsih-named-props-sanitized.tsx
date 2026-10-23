// TRUE NEGATIVE — the merged sheet's own first example, reproduced as written: DOMPurify with
// `SANITIZE_NAMED_PROPS: true`, whose result is held in a local before it reaches
// dangerouslySetInnerHTML. The merged sheet added the option to defend against DOM Clobbering of
// custom variables; the call is still a sanitized value reaching the sink. Its own file so no
// other row's finding can stand in for this one.

import DOMPurify from "dompurify";

// rawHTML is untrusted input, e.g. from a CMS or rich text editor
export function Bio({ rawHTML }: { rawHTML: string }) {
  const clean = DOMPurify.sanitize(rawHTML, { SANITIZE_NAMED_PROPS: true });
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

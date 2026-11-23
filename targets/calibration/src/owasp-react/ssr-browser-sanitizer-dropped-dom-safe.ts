// TRUE NEGATIVE (N-SSR-SANITIZER-DROPPED-DOM-TWIN, GitLab #2038): the twin of
// ssr-browser-sanitizer-dropped-dom.ts. The same `server-only` module and the same DOMPurify.sanitize
// call, but global-jsdom is imported for its side effect with no binding, which no build drops, so the
// DOM is registered on the globals before DOMPurify runs.

import "server-only";
import "global-jsdom/register";
import DOMPurify from "dompurify";

export function cleanArticleHtmlSafe(html: string): string {
  return DOMPurify.sanitize(html);
}

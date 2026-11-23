// TRUE POSITIVE (P-OWASP-REACT-SSR-SANITIZER-DROPPED-DOM, GitLab #2038): the browser-only sanitizer
// defect in a `server-only` module that appears to register a server DOM but does not. The registrar is
// imported with a binding (`registerDom`) that nothing uses, and the build drops an import whose
// bindings are never used as a value: Next.js's SWC and TypeScript's default emit both remove it, so
// global-jsdom never runs and DOMPurify sanitizes with no DOM behind it. The bare side-effect import in
// ssr-browser-sanitizer-dropped-dom-safe.ts is the twin.

import "server-only";
import registerDom from "global-jsdom/register";
import DOMPurify from "dompurify";

export function cleanArticleHtml(html: string): string {
  return DOMPurify.sanitize(html);
}

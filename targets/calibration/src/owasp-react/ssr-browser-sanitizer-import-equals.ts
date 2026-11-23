// TRUE POSITIVE (P-OWASP-REACT-SSR-SANITIZER-IMPORT-EQUALS, GitLab #2040): the browser-only sanitizer
// defect with DOMPurify loaded through TypeScript's import-equals form. dompurify's CommonJS export is
// the default instance, so `DOMPurify.sanitize` here is the same inert call as through the default
// import, in a `server-only` module with no server DOM. The twin is
// ssr-browser-sanitizer-import-equals-safe.ts.

import "server-only";
import DOMPurify = require("dompurify");

export function cleanCommentHtml(html: string): string {
  return DOMPurify.sanitize(html);
}

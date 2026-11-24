// TRUE NEGATIVE (N-SSR-SANITIZER-IMPORT-EQUALS-TWIN, GitLab #2040): the twin of
// ssr-browser-sanitizer-import-equals.ts. The same import-equals DOMPurify and the same sanitize call,
// but the module also loads jsdom through import-equals and installs its window on the globals before
// DOMPurify is used, so DOMPurify has the DOM it needs.

import "server-only";
import DOMPurify = require("dompurify");
import jsdom = require("jsdom");

const { window } = new jsdom.JSDOM("");
Object.assign(globalThis, { window, document: window.document });

export function cleanCommentHtmlSafe(html: string): string {
  return DOMPurify.sanitize(html);
}

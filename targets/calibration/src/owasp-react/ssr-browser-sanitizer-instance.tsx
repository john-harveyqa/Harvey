// TRUE POSITIVE (P-OWASP-REACT-SSR-SANITIZER-INSTANCE, GitLab #1766): the browser-only sanitizer
// defect of ssr-browser-sanitizer.tsx written through DOMPurify's INSTANCE form. Calling the
// `dompurify` default export builds an instance, and DOMPurify's own setup and the detector's fix
// text both use that form; with no server DOM behind it (no jsdom, happy-dom or linkedom here) the
// instance is the same inert sanitizer, so the CMS HTML renders raw during SSR. The Semgrep XSS rules
// clear `purify.sanitize(...)` as a declared sanitizer (GitLab #1518), which is the reason the AST
// detector has to follow the instance.

import createDOMPurify from "dompurify";

import { cms } from "../db/client";

const purify = createDOMPurify(globalThis.window);

export async function ArticleBodyInstance({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(article.body) }} />;
}

// TRUE NEGATIVE for the browser-only-sanitizer rule — and the merged sheet's own recommendation.
// The pinned revision said DOMPurify cannot run in Node and to use sanitize-html; the merged sheet
// reverses that: "To use DOMPurify in Node.js, follow its server-side setup with a current,
// supported DOM implementation such as jsdom". This module supplies its own DOM, so the DOMPurify
// call is not the no-DOM defect the positive plants. The instance is named `DOMPurify`, which is
// how DOMPurify's own server-side documentation writes it.

import createDOMPurify from "dompurify";
import { JSDOM } from "jsdom";

import { cms } from "../db/client";

const DOMPurify = createDOMPurify(new JSDOM("").window);

export async function ArticleBodyWithJsdom({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(article.body) }} />;
}

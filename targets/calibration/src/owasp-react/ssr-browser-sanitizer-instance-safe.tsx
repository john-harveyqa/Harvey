// TRUE NEGATIVE (N-SSR-SANITIZER-INSTANCE-JSDOM-TWIN, GitLab #1766): the benign twin of
// ssr-browser-sanitizer-instance.tsx. The same async Server Component and the same instance form,
// built over `new JSDOM("").window`, the server recipe the detector's fix text recommends. DOMPurify
// then has the DOM it needs. The detector (src/scan/ssr-sanitizer.ts) follows the instance and clears
// it on the jsdom import; drop that import and it fires.

import createDOMPurify from "dompurify";
import { JSDOM } from "jsdom";

import { cms } from "../db/client";

const purify = createDOMPurify(new JSDOM("").window);

export async function ArticleBodyInstanceSafe({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(article.body) }} />;
}

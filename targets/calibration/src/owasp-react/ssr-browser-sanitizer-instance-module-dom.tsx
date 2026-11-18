// TRUE NEGATIVE (N-SSR-SANITIZER-INSTANCE-MODULE-DOM-TWIN, GitLab !260 260-R1-5): the server recipe
// of ssr-browser-sanitizer-instance-safe.tsx with the jsdom window built in a helper module
// (ssr-server-dom.ts) and imported here. DOMPurify has a DOM, so this is not the browser-only
// sanitizer defect. The detector (src/scan/ssr-sanitizer.ts) follows an instance only when it is built
// over no argument or over the global window, so an instance over an imported window is not reported.

import createDOMPurify from "dompurify";

import { cms } from "../db/client";
import { serverWindow } from "./ssr-server-dom";

const purify = createDOMPurify(serverWindow);

export async function ArticleBodyInstanceModuleDom({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(article.body) }} />;
}

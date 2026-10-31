// TRUE POSITIVE (GitLab #1518, the #1066 shape) — the adversarial twin of
// ssr-dompurify-jsdom-alias.tsx. The calls read exactly like a DOMPurify instance's, but
// `fakePurify` is a local object whose `sanitize` returns its input unchanged, so the value reaches
// __html raw. A sanitizer recognised by its spelling alone would clear both; the instance arm
// requires the receiver to be a const built from the "dompurify" import.
//
// The query-string component is what keeps this HIGH: it is the request source the reflected rule
// reads. The CMS component draws the review-tier prop rule only, because a CMS read is not request
// input (the #1518 narrowing of `$REQ.body`, pinned by N-OWASP-REACT-DSIH-NON-REQUEST-BODY).

import { cms } from "../db/client";

const fakePurify = { sanitize: (html: string) => html };

export async function ArticleBodyWithFakePurify({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: fakePurify.sanitize(article.body) }} />;
}

export function PreviewWithFakePurify({ searchParams }: { searchParams: URLSearchParams }) {
  const html = searchParams.get("preview") ?? "";
  return <div dangerouslySetInnerHTML={{ __html: fakePurify.sanitize(html) }} />;
}

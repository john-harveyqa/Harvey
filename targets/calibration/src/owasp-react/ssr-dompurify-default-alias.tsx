// TRUE NEGATIVE (GitLab #1639) — the browser default export of "dompurify" under a name other than
// `DOMPurify`. The default export of the package IS a DOMPurify instance, so `DP.sanitize(...)` is as
// sanitized as `DOMPurify.sanitize(...)`; what the import is called carries no meaning. The XSS rules clear
// it because the name is BOUND to the "dompurify" import, not because of its spelling:
// ssr-dompurify-fake-instance.tsx and -sinks.tsx are the same renders through a local object with a
// `sanitize` method, and they stay reported (the #1066 rule).
//
// One component per rule that lists DOMPurify.sanitize: the query-string render (the request source the
// high-tier reflected rule reads), a CMS body (the -prop rule), a DOM innerHTML assignment, a
// Supabase-read body, and an Express res.send of an HTML template literal.
//
// A client module ("use client"), because the browser default export belongs in the browser: the same import in
// an async Server Component is P-OWASP-REACT-SSR-SANITIZER's defect, and that detector is right to report it.

"use client";

import DP from "dompurify";

import { cms } from "../db/client";

export function PreviewWithDefaultAlias({ searchParams }: { searchParams: URLSearchParams }) {
  const html = searchParams.get("preview") ?? "";
  return <div dangerouslySetInnerHTML={{ __html: DP.sanitize(html) }} />;
}

export function ArticleBodyWithDefaultAlias({ slug }: { slug: string }) {
  const article = cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: DP.sanitize(article.body) }} />;
}

export function renderHashPreviewWithDefaultAlias(el: HTMLElement) {
  el.innerHTML = DP.sanitize(location.hash);
}

export function StoredPostWithDefaultAlias({ supabase }: { supabase: any }) {
  const { data } = supabase.from("posts").select("body");
  return <div dangerouslySetInnerHTML={{ __html: DP.sanitize(data) }} />;
}

export function sendPreviewWithDefaultAlias(req: any, res: any) {
  res.send(`<p>${DP.sanitize(req.query.q)}</p>`);
}

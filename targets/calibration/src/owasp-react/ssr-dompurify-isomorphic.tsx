// TRUE NEGATIVE (GitLab #1639) — the default export of "isomorphic-dompurify", the package that bundles its
// own server DOM, under a name other than `DOMPurify`. Its default export is a DOMPurify instance (MEASURED
// 2026-11-09, npm pack isomorphic-dompurify 4.7.0: `default` is the instance and the package has no
// `createDOMPurify` export), so `purify.sanitize(...)` is as sanitized as `DOMPurify.sanitize(...)`. The XSS
// rules clear it because the name is BOUND to that import, not because of its spelling:
// ssr-dompurify-fake-instance.tsx and -sinks.tsx are the same renders through a local object, and they stay
// reported.
//
// One component per rule that lists DOMPurify.sanitize, as in ssr-dompurify-jsdom-alias.tsx.

import purify from "isomorphic-dompurify";

import { cms } from "../db/client";

export function PreviewWithIsomorphicDefault({ searchParams }: { searchParams: URLSearchParams }) {
  const html = searchParams.get("preview") ?? "";
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(html) }} />;
}

export async function ArticleBodyWithIsomorphicDefault({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(article.body) }} />;
}

export function renderHashPreviewWithIsomorphicDefault(el: HTMLElement) {
  el.innerHTML = purify.sanitize(location.hash);
}

export async function StoredPostWithIsomorphicDefault({ supabase }: { supabase: any }) {
  const { data } = await supabase.from("posts").select("body");
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(data) }} />;
}

export function sendPreviewWithIsomorphicDefault(req: any, res: any) {
  res.send(`<p>${purify.sanitize(req.query.q)}</p>`);
}

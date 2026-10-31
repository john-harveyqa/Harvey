// TRUE NEGATIVE (GitLab #1518) — the merged sheet's server-side DOMPurify recipe with the instance
// under a name other than `DOMPurify`. `createDOMPurify(new JSDOM("").window)` is the documented
// setup; what the instance is called carries no meaning, so `purify.sanitize(...)` is as sanitized
// as `DOMPurify.sanitize(...)`. The XSS rules clear it because the instance is BOUND to the
// "dompurify" import, not because of its name: ssr-dompurify-fake-instance.tsx is the same render
// through a local object with a `sanitize` method, and it stays reported.
//
// Two components: the CMS body the issue measured, and the same render from the query string, which
// is the request source the high-tier reflected rule reads. Then one sink per remaining rule that lists
// DOMPurify.sanitize (a DOM innerHTML assignment, a Supabase-read body, an Express res.send of an HTML
// template literal); ssr-dompurify-fake-instance-sinks.tsx is the same three through a fake.

import createDOMPurify from "dompurify";
import { JSDOM } from "jsdom";

import { cms } from "../db/client";

const purify = createDOMPurify(new JSDOM("").window);

export async function ArticleBodyWithPurifyAlias({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(article.body) }} />;
}

export function PreviewWithPurifyAlias({ searchParams }: { searchParams: URLSearchParams }) {
  const html = searchParams.get("preview") ?? "";
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(html) }} />;
}

export function renderHashPreview(el: HTMLElement) {
  el.innerHTML = purify.sanitize(location.hash);
}

export async function StoredPostWithPurifyAlias({ supabase }: { supabase: any }) {
  const { data } = await supabase.from("posts").select("body");
  return <div dangerouslySetInnerHTML={{ __html: purify.sanitize(data) }} />;
}

export function sendPreviewWithPurifyAlias(req: any, res: any) {
  res.send(`<p>${purify.sanitize(req.query.q)}</p>`);
}

// TRUE POSITIVE (GitLab #1518, the #1066 shape) — ssr-dompurify-fake-instance.tsx's local object with
// a `sanitize` method that returns its input, on the three other rules that list DOMPurify.sanitize:
// a DOM innerHTML assignment (harvey-dom-innerhtml), a Supabase-read body
// (harvey-dangerously-set-inner-html-stored) and an Express res.send of an HTML template literal
// (harvey-html-template-literal). Each rule clears a DOMPurify instance only when it is a const built
// from the "dompurify" import (the alias twin is ssr-dompurify-jsdom-alias.tsx), so all three stay
// reported here.

const fakePurify = { sanitize: (html: string) => html };

export function renderHashPreviewWithFake(el: HTMLElement) {
  el.innerHTML = fakePurify.sanitize(location.hash);
}

export async function StoredPostWithFakePurify({ supabase }: { supabase: any }) {
  const { data } = await supabase.from("posts").select("body");
  return <div dangerouslySetInnerHTML={{ __html: fakePurify.sanitize(data) }} />;
}

export function sendPreviewWithFakePurify(req: any, res: any) {
  res.send(`<p>${fakePurify.sanitize(req.query.q)}</p>`);
}

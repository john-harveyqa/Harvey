// TRUE NEGATIVE (N-SSR-SANITIZER-JSDOM-TWIN, GitLab #1090): the benign twin of
// src/owasp-react/ssr-browser-sanitizer.tsx for "Browser-only sanitizer in a server-rendered
// component". The same async Server Component, the same default `dompurify` import and the same
// DOMPurify.sanitize call — the exact shape the detector tracks — but the module also imports a
// server DOM package and installs its window before DOMPurify is used, so DOMPurify has the DOM it
// needs. The detector (src/scan/ssr-sanitizer.ts) carves out a module that imports jsdom,
// happy-dom or linkedom; drop that import and it fires. The semgrep XSS rules clear
// DOMPurify.sanitize(...) as a declared sanitizer.

import DOMPurify from "dompurify";
import { JSDOM } from "jsdom";

import { cms } from "../db/client";

const { window } = new JSDOM("");
Object.assign(globalThis, { window, document: window.document });

export async function ArticleBodySafe({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(article.body) }} />;
}

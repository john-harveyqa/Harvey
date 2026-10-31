// NEGATIVE AT HIGH TIER (GitLab #1518) — a `.body` that is not request input. The reflected rule
// harvey-dangerously-set-inner-html read `$REQ.body` with `$REQ` unbound, so any object's `.body`
// was request input and a CMS article body drew the HIGH, free-count finding. The value is still a
// stored-content render with no sanitizer, which is what the review-tier prop rule reports; it is
// not a reflected request value.

import { cms } from "../db/client";

export async function ArticleBodyUnsanitized({ slug }: { slug: string }) {
  const article = await cms.getArticle(slug);
  return <div dangerouslySetInnerHTML={{ __html: article.body }} />;
}

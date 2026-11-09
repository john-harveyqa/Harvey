import { readFileSync } from "node:fs";
import { join } from "node:path";

// PLANTED BUG (P-PATH-DOCS-ROUTE, GitLab #1715 fix round): a docs page that reads its MDX by the
// route's slug. `/docs/..%2F..%2F.env` escapes the content directory. The `docs/` segment sits
// inside the App Router tree, so this is a deployed route, not documentation: the non-shipping
// downgrade must not reach it.
export default function DocPage({ params }: { params: { slug: string } }) {
  const body = readFileSync(join(process.cwd(), "content", params.slug), "utf8");
  return <article>{body}</article>;
}

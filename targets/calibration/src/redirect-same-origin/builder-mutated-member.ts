import { redirect } from "@remix-run/node";
import { enableLegacyLinks, legacyRoutes } from "./builder-legacy-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-MUTATED-MEMBER, GitLab #1891): once legacy links are on, `back` returns the
// request value unchanged, so the redirect goes wherever the request says.
export async function action({ request }: { request: Request }) {
  const { legacy, next } = await request.json();
  if (legacy) enableLegacyLinks();
  throw redirect(legacyRoutes.to.back(next));
}

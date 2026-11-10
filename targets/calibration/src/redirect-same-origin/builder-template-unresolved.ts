import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-TEMPLATE-UNRESOLVED, GitLab #1746): a template headed by a builder whose
// own head is `/` plus its argument (rootJoin), so the template is not same-origin.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(`${routes.to.rootJoin(next)}?from=checkout`);
}

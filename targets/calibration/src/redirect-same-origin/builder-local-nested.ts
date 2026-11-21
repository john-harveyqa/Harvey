import { redirect } from "@remix-run/node";
import { localRoutes } from "./builder-local-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-LOCAL-NESTED, GitLab #1875): the builder's local `url` is reassigned inside
// a nested function to the request value, a write the reader does not follow, so the row stays reported.
export async function action({ request }: { request: Request }) {
  const { id, next } = await request.json();
  throw redirect(localRoutes.to.deferred(id, next));
}

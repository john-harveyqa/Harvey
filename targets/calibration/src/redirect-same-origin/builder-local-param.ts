import { redirect } from "@remix-run/node";
import { localRoutes } from "./builder-local-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-LOCAL-PARAM, GitLab #1875): the builder's local `url` is reassigned to its
// `target` parameter, which here is the request value, so the redirect goes wherever the request says.
export async function action({ request }: { request: Request }) {
  const { id, next } = await request.json();
  throw redirect(localRoutes.to.returnTo(id, next));
}

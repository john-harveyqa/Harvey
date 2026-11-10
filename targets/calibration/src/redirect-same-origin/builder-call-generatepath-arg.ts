import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-GENERATEPATH-ARG, GitLab #1746): generatePath over a template whose head
// is the argument. generatePath keeps the head it is given, so it is not a sanitizer by name.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(routes.to.returnTo(next));
}

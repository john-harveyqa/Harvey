import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-VALUE-ABSOLUTE, GitLab #1746): a builder value that is an absolute URL with
// no trailing slash; `@evil.example` appended makes evil.example the host. Constant, but not a path head.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(routes.to.partner + next);
}

import { redirect } from "@remix-run/node";
import * as paths from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-NAMESPACE-TAINTED-HEAD, GitLab #1746): the root-join builder reached
// through a namespace import still fires.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(paths.routes.to.rootJoin(next));
}

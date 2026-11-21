import { redirect } from "@remix-run/node";
import { localRoutes } from "./builder-local-routes";

// BENIGN (N-REDIRECT-BUILDER-LOCAL-BINDING, GitLab #1875): the request value is handed to a builder whose
// every return is headed by a local `let` that begins with the module const `/file`. Cleared by the
// cross-file pass, as carbon's six `path.to.file.*Labels*` redirects are.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(localRoutes.to.labels(next, { size: "4x6" }));
}

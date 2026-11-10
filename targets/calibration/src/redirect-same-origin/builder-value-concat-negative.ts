import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// BENIGN (N-REDIRECT-BUILDER-VALUE-CONCAT, GitLab #1746): a request value concatenated after a builder
// VALUE another module defines as `${x}/listing` with `const x = "/x"` (carbon's
// `path.to.demandProjections + `?location=...``). The fixed head is first, so the origin is fixed.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(routes.to.listing + "?q=" + next);
}

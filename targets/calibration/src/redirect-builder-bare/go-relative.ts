import { redirect } from "@remix-run/node";
import { links } from "./vendor/redirect-links";

// BENIGN (N-REDIRECT-BUILDER-RELATIVE-TWIN, GitLab #1891): the same builder as go.ts, imported by a relative
// path that names the scan's own file, whose output begins with a literal `/orders/`. Cleared.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(links.to.order(next));
}

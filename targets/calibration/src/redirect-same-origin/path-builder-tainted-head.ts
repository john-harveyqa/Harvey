import { redirect } from "@remix-run/node";
import { path } from "./route-paths";

// PLANTED BUG (P-REDIRECT-PATH-BUILDER-TAINTED-HEAD, GitLab #1588): a `path.to.*` builder imported from
// another module whose output BEGINS with its argument (route-paths.ts). Clearing builders by name, as
// carbon's same-origin `path.to.stockTransfer(id)` rows tempted, would clear this open redirect too.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(path.to.returnTo(next));
}

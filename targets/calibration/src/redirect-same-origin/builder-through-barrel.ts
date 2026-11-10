import { redirect } from "@remix-run/node";
import { routes } from "./builder-barrel";

// PLANTED BUG (P-REDIRECT-BUILDER-BARREL, GitLab #1746): a same-origin builder imported through a barrel
// re-export, which the pass does not follow. It stays reported, the disclosed limit, not a defect claim
// about the builder: the open-redirect message names re-exports as not read.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(routes.to.shipment(next));
}

import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-SHADOWED, GitLab #1746): the file imports the same-origin `routes` but
// rebinds the name in this scope to an object whose builder returns its argument. A chain is read
// through the import only when the file never rebinds the name.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  const routes = { to: { shipment: (target: string) => target } };
  throw redirect(routes.to.shipment(next));
}
export const imported = routes;

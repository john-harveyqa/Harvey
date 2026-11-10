import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-TEMPLATE-OVERMATCH, GitLab #1746): the template's first interpolation
// STARTS with a same-origin builder call but evaluates to the request's `next` (`a && next`).
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(`${routes.to.shipment("a") && next}`);
}

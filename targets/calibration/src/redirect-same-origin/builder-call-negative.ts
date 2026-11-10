import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// BENIGN (N-REDIRECT-BUILDER-CALL, GitLab #1746): a request value handed to builders another module defines,
// each of which begins with a literal `/x/` (through generatePath over a module const, a template, and an
// object method concatenating onto a literal). A path-absolute reference cannot leave the origin.
export async function action({ request }: { request: Request }) {
  const { next, kind } = await request.json();
  if (kind === "transfer") throw redirect(routes.to.stockTransfer(next));
  if (kind === "shipment") throw redirect(routes.to.shipment(next));
  throw redirect(routes.to.nested.detail(next));
}

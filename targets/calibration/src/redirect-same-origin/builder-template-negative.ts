import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// BENIGN (N-REDIRECT-BUILDER-TEMPLATE, GitLab #1746): a template whose first piece is a same-origin builder
// call from another module, the request value after it (carbon's `${path.to.assemblyInstruction(id)}${autogen}`).
export async function action({ request }: { request: Request }) {
  const { id, next } = await request.json();
  throw redirect(`${routes.to.shipment(id)}?from=${next}`);
}

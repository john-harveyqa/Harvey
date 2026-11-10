import { redirect } from "@remix-run/node";
import * as paths from "./builder-routes";

// BENIGN (N-REDIRECT-BUILDER-NAMESPACE, GitLab #1746): the same same-origin builder, reached through a
// namespace import.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(paths.routes.to.shipment(next));
}

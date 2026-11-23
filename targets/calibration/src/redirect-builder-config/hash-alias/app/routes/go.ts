import { redirect } from "@remix-run/node";
import { orderLinks } from "#links/order";

// BENIGN (N-REDIRECT-BUILDER-HASH-ALIAS, GitLab #2086): `#links/order` is placed by this project's tsconfig
// `paths` alias at app/links/order.ts, whose builder begins with a literal `/orders/`. Cleared by the cross-file pass.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(orderLinks.to.order(next));
}

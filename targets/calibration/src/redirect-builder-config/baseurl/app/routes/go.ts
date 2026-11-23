import { redirect } from "@remix-run/node";
import { links } from "utils/links";

// BENIGN (N-REDIRECT-BUILDER-BASEURL, GitLab #2086): `utils/links` is placed by this project's tsconfig
// `baseUrl` at app/utils/links.ts, whose builder begins with a literal `/orders/`. Cleared by the cross-file pass.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(links.to.order(next));
}

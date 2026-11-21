import { redirect } from "@remix-run/node";
import { links } from "redirect-links";

// PLANTED BUG (P-REDIRECT-BUILDER-BARE-PACKAGE, GitLab #1891): `redirect-links` is a package name, so the
// builder comes from outside the scan and what it returns is unknown. The scan's vendor/redirect-links.ts
// ends the same way and is same-origin; a bare name must not be resolved to it.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(links.to.order(next));
}

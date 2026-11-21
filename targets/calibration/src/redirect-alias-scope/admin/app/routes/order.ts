import { redirect } from "@remix-run/node";
import { path } from "~/utils/path";

// PLANTED BUG (P-REDIRECT-BUILDER-ALIAS-OUT-OF-SCAN, GitLab #1891): the admin project's `~/utils/path` is
// not in the scan, so what `path.to.order` returns here is unknown. Another project's file (the shop's
// utils/path.ts) ends the same way and holds a same-origin builder of the same name; it is not the module
// this alias reaches, so it must not clear the redirect.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(path.to.order(next));
}

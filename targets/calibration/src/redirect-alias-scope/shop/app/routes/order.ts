import { redirect } from "@remix-run/node";
import { path } from "~/utils/path";

// BENIGN (N-REDIRECT-BUILDER-ALIAS-IN-PROJECT, GitLab #1891): the alias names this project's own
// shop/app/utils/path.ts, whose builder begins with a literal `/orders/`. Cleared by the cross-file pass.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(path.to.order(next));
}

import { redirect } from "@remix-run/node";
import { backTo } from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-FUNCTION-TAINTED-HEAD, GitLab #1746): a function builder with one fixed
// return (`/x`) and one that begins with its argument. Every return must be same-origin.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(backTo(next));
}

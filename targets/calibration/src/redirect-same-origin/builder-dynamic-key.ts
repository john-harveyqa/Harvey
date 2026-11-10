import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-DYNAMIC-KEY, GitLab #1746): a builder picked by a computed key. The pass
// does not resolve a computed key, and the request also picks it (`rootJoin` is one of the keys).
export async function action({ request }: { request: Request }) {
  const { next, kind } = await request.json();
  throw redirect((routes.to as Record<string, (v: string) => string>)[kind](next));
}

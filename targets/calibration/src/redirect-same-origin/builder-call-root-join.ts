import { redirect } from "@remix-run/node";
import { routes } from "./builder-routes";

// PLANTED BUG (P-REDIRECT-BUILDER-ROOT-JOIN, GitLab #1746): the builder's head is a module const `"/"`
// followed by its argument, so `//evil.example` leaves the origin. The literal head is one character.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(routes.to.rootJoin(next));
}

import { redirect } from "@remix-run/node";

// PLANTED BUG (P-REDIRECT-TPL-PREFIX-OVERMATCH, GitLab #1588 repair): the destination is the request's
// `next`, chosen by a conditional whose TEST happens to start with a fixed-head template. Only a bare
// template literal is a same-origin destination; an expression that merely begins with one is not. The
// first cut of the #1588 sanitizer read the expression's source text as a prefix and cleared this.
export async function action({ request }: { request: Request }) {
  const { next, plan } = await request.json();
  throw redirect(`/pricing` === plan ? next : "/dashboard");
}

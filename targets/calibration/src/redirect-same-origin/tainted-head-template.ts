import { redirect } from "@remix-run/node";

// PLANTED BUG (P-REDIRECT-TPL-TAINTED-HEAD, GitLab #1588): the template's only literal is the leading
// `/`; the request value IS the first path segment. `next = "/evil.example"` makes `//evil.example`,
// a protocol-relative URL to another site. The #1588 fixed-segment sanitizer must not clear it.
export async function action({ request }: { request: Request }) {
  const { next } = await request.json();
  throw redirect(`/${next}`);
}

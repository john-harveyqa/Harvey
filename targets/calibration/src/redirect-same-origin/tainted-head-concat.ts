import { redirect } from "@remix-run/node";

// PLANTED BUG (P-REDIRECT-CONCAT-TAINTED-HEAD, GitLab #1588): the concatenation spelling of a tainted
// first segment. `"/" + next` with `next = "/evil.example"` is `//evil.example`. The literal head is a
// bare `/`, so the #1588 fixed-segment sanitizer must not clear it.
export async function action({ request }: { request: Request }) {
  const formData = await request.formData();
  const next = String(formData.get("next") ?? "");
  throw redirect("/" + next);
}

import { redirect } from "@remix-run/node";

// PLANTED BUG (P-REDIRECT-LOCAL-SAFE-REDIRECT, GitLab #1588): a locally defined `safeRedirect` that
// returns its input. A sanitizer chosen by NAME would clear it (the #1066 rule); the request value
// reaches the redirect untouched.
function safeRedirect(to: string | null, fallback = "/") {
  return to ?? fallback;
}

export async function loader({ request }: { request: Request }) {
  const redirectTo = new URL(request.url).searchParams.get("redirectTo");
  throw redirect(safeRedirect(redirectTo));
}

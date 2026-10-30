import { redirect } from "@remix-run/node";

declare function flash(request: Request, message: string): Promise<ResponseInit>;

// PLANTED BUG (P-REDIRECT-REMIX-URL-ARG, GitLab #1093): Remix / React Router `redirect(url, init)`
// with the request-controlled value in the URL position. Before #1093 harvey-open-redirect read the
// two-argument call as Express's `res.redirect(status, url)` and watched the INIT, so this was silent.
export async function action({ request }: { request: Request }) {
  const { returnTo } = await request.json();
  throw redirect(returnTo, await flash(request, "Saved"));
}

import { redirect } from "@remix-run/node";

declare function flash(request: Request, message: string): Promise<ResponseInit>;

// BENIGN (N-REDIRECT-REMIX-INIT-ARG, GitLab #1093): the destination is a fixed path; the request value
// reaches only the flash-cookie INIT argument. Before #1093 harvey-open-redirect reported this, because
// it bound the second argument of every two-argument `redirect(...)` as the URL, which is how the
// first FormData source cut appeared to add dozens of unrelated open redirects on carbon.
export async function action({ request }: { request: Request }) {
  const { label } = await request.json();
  throw redirect("/settings", await flash(request, `Saved ${String(label)}`));
}

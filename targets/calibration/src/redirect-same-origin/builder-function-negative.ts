import { redirect } from "@remix-run/node";
import { detailsPath } from "./builder-routes";

// BENIGN (N-REDIRECT-BUILDER-FUNCTION, GitLab #1746): an exported FUNCTION builder (carbon's getPathToMakeMethod)
// whose every return is a template headed by another same-origin builder, or `#`.
export async function action({ request }: { request: Request }) {
  const { kind, next } = await request.json();
  throw redirect(detailsPath(kind, next));
}

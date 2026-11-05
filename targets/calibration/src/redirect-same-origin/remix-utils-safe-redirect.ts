import { redirect } from "@remix-run/node";
import { safeRedirect } from "remix-utils/safe-redirect";

// PLANTED BUG (P-REDIRECT-REMIX-UTILS-SAFE-REDIRECT, GitLab #1588): remix-utils' safeRedirect rejects
// `//`, `/\` and `..` after trim(), but not an INTERIOR tab. `redirectTo = "/\t/evil.example"` passes
// unchanged, and the browser's URL parser strips the tab, leaving `//evil.example`. MEASURED against
// remix-utils 10.0.1's own body through Fetch Headers and the WHATWG URL parser (2026-11-05).
export async function action({ request }: { request: Request }) {
  const formData = await request.formData();
  const redirectTo = formData.get("redirectTo");
  throw redirect(safeRedirect(typeof redirectTo === "string" ? redirectTo : null, "/dashboard"));
}

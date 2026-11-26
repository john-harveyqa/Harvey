// Imports sign.ts in a tree with no SvelteKit evidence (P-SECRET-ROUTE-CONFIG-SVELTEKIT-ROUTES-NOCONFIG-LOW, GitLab #1993).
import { SIGNING_DATABASE_URL } from "./sign";

export async function GET(): Promise<Response> {
  return Response.json({ configured: SIGNING_DATABASE_URL.length > 0 });
}

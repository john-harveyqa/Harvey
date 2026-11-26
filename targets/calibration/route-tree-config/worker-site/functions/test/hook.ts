// BENIGN TWIN (P-SECRET-ROUTE-CONFIG-PAGES-FUNCTIONS-NOCONFIG-LOW, GitLab #1993): a functions/test/
// file in a folder with no Cloudflare Pages configuration, the shape of a repository whose
// functions/ holds shell or test helpers. The credential keeps the non-shipping Low, and the row says
// the framework could not be established. FAKE value.

const HOOK_DATABASE_URL = "postgresql://hook_writer:Td4gLw9pBz3kMx7@hooks-db.internal:5432/hooks";

export async function onRequest(): Promise<Response> {
  return Response.json({ configured: HOOK_DATABASE_URL.length > 0 });
}

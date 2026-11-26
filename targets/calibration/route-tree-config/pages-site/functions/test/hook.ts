// TRUE POSITIVE (P-SECRET-ROUTE-CONFIG-PAGES-FUNCTIONS, GitLab #1993): wrangler.toml declares
// pages_build_output_dir, so this folder is a Cloudflare Pages project, and Pages routes every file
// under functions/: this one is served at /test/hook although `test/` reads as test code. FAKE value.

const HOOK_DATABASE_URL = "postgresql://hook_writer:Jf7mYc2vNs8qRe5@hooks-db.internal:5432/hooks";

export async function onRequest(): Promise<Response> {
  return Response.json({ configured: HOOK_DATABASE_URL.length > 0 });
}

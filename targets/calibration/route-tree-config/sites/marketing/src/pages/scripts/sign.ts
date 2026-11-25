// TRUE POSITIVE (P-SECRET-ROUTE-CONFIG-NESTED-PAGES, GitLab #1993): a pages/ folder below the project
// root that IS a router: astro.config.mjs makes route-tree-config/sites/marketing an Astro project,
// whose src/pages/ serves every page and endpoint, so this endpoint answers /scripts/sign although
// `scripts/` reads as dev tooling. FAKE value.

const SIGNING_DATABASE_URL = "postgresql://site_signer:Kd6rTq2wLm9vBs4@site-db.internal:5432/site";

export async function GET(): Promise<Response> {
  return new Response(JSON.stringify({ configured: SIGNING_DATABASE_URL.length > 0 }));
}

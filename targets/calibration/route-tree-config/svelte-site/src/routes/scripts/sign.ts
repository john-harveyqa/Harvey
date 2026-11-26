// TRUE POSITIVE (P-SECRET-ROUTE-CONFIG-SVELTEKIT-ROUTES, GitLab #1993): svelte.config.js makes this
// folder a SvelteKit project, and the +server.ts beside this module imports it, so SvelteKit bundles
// it with the /scripts endpoint although `scripts/` reads as dev tooling. FAKE value.

export const SIGNING_DATABASE_URL = "postgresql://signer:Hw5tKq1zVr7nGc3@signing-db.internal:5432/sign";

// BENIGN TWIN (P-SECRET-ROUTE-CONFIG-SVELTEKIT-ROUTES-NOCONFIG-LOW, GitLab #1993): the same module and
// +server.ts with no svelte.config file and no @sveltejs/kit dependency, so nothing shows SvelteKit
// routes this folder. The credential keeps the non-shipping Low, and the row says the framework could
// not be established. FAKE value.

export const SIGNING_DATABASE_URL = "postgresql://signer:Nb8xFs4mWq2yLd6@signing-db.internal:5432/sign";

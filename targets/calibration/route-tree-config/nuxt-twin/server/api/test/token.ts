// BENIGN TWIN (P-SECRET-ROUTE-CONFIG-NUXT-SERVER-NOCONFIG-LOW, GitLab #1993): the same server/api/test/
// file with no nuxt.config file and no Nuxt or server framework dependency, so nothing shows the
// folder is served. The credential keeps the non-shipping Low, and the row says the framework could
// not be established. FAKE value.

const TOKEN_DATABASE_URL = "postgresql://token_issuer:Qm7sXd3hRv5bKy8@tokens-db.internal:5432/tokens";

export default function handler(): { configured: boolean } {
  return { configured: TOKEN_DATABASE_URL.length > 0 };
}

// TRUE POSITIVE (P-SECRET-ROUTE-CONFIG-NUXT-SERVER, GitLab #1993): nuxt.config.ts makes this folder a
// Nuxt project, and Nitro serves every file under server/api/: this one answers /api/test/token
// although `test/` reads as test code. FAKE value.

const TOKEN_DATABASE_URL = "postgresql://token_issuer:Zr2pVn6kTc9wMh1@tokens-db.internal:5432/tokens";

export default function handler(): { configured: boolean } {
  return { configured: TOKEN_DATABASE_URL.length > 0 };
}

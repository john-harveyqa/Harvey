// #1400 positive — M4-P-DIV-STATEMENT-ADDED.
// A small revocation guard, copied for the admin console, after which the user-facing copy gained
// an ownership check that the admin copy never received. The copies are each ~60 normalized tokens
// and share a try/catch-to-403 shell — the same size and shell as credential-login.controller.ts —
// so this pair is what the #1400 narrowing must NOT spare: the difference is an added statement,
// not a different call target, and it fires through the structural-edit (>= 0.9 similarity)
// branch. It also pins the boundary against the rejected "raise MIN_FN_TOKENS" narrowing, which
// would have dropped a pair this small.
import type { TokenStore } from "./token-store-shim";
import { AuthError, assertTokenOwner } from "./token-store-shim";

export async function revokeOwnToken(store: TokenStore, userId: string, tokenId: string): Promise<void> {
  try {
    await assertTokenOwner(store, userId, tokenId);
    await store.revoke(tokenId, { revokedBy: userId });
  } catch {
    throw new AuthError("token not revocable by this user", 403);
  }
}

export async function revokeTokenFromConsole(store: TokenStore, userId: string, tokenId: string): Promise<void> {
  try {
    await store.revoke(tokenId, { revokedBy: userId });
  } catch {
    throw new AuthError("token not revocable by this user", 403);
  }
}

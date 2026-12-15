export class AuthError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

export interface TokenStore {
  owner(tokenId: string): Promise<string | undefined>;
  revoke(tokenId: string, options: { revokedBy: string }): Promise<void>;
}

async function assertTokenOwner(store: TokenStore, userId: string, tokenId: string): Promise<void> {
  if ((await store.owner(tokenId)) !== userId) throw new AuthError("not the owner", 403);
}

// The user-facing revocation checks that the token belongs to the caller.
export async function revokeOwnToken(store: TokenStore, userId: string, tokenId: string): Promise<void> {
  try {
    await assertTokenOwner(store, userId, tokenId);
    await store.revoke(tokenId, { revokedBy: userId });
  } catch {
    throw new AuthError("token not revocable by this user", 403);
  }
}

// Copied for the admin console, and the ownership check never made it across.
export async function revokeTokenFromConsole(store: TokenStore, userId: string, tokenId: string): Promise<void> {
  try {
    await store.revoke(tokenId, { revokedBy: userId });
  } catch {
    throw new AuthError("token not revocable by this user", 403);
  }
}

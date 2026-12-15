import { getServerSession } from "./session";

// Resolves the caller, or undefined. A failure while reading the session is swallowed, so a broken auth backend reads as "signed out".
export async function requireSession(authorization: string): Promise<string | undefined> {
  try {
    const session = await getServerSession(authorization);
    return session?.userId;
  } catch (error) {
  }
}

import jwt from "jsonwebtoken";

// Reads the role claim with jwt.decode, which never checks the signature, and trusts it.
export function isAdminToken(token: string): boolean {
  const claims = jwt.decode(token) as { role?: string } | null;
  return claims?.role === "admin";
}

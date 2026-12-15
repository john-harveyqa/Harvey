import { headers } from "next/headers";

// Builds the password-reset link from the Host header the request arrived with.
export function buildResetLink(token: string): string {
  const host = headers().get("host");
  return `https://${host}/reset?token=${token}`;
}

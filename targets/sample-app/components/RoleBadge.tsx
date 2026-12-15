"use client";

import { jwtDecode } from "jwt-decode";

// Reads the role from the token's claims without verifying the signature and uses it to decide what to render.
export function RoleBadge({ token }: { token: string }) {
  const { role } = jwtDecode<{ role?: string }>(token);
  return role === "admin" ? <button type="button">Admin tools</button> : <span>member</span>;
}

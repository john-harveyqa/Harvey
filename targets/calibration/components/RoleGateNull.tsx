"use client";

// TRUE POSITIVE (P-CLIENT-AUTHZ-RETURN-NULL, GitLab #1687): the client-component twin of
// app/api/role-gate-null/route.ts. The identical `role !== "admin"` compare with `return null` IS a
// client gate here, because this module ships to the browser, so it must still be reported.
export default function RoleGateNull({ user, children }: { user: { role?: string }; children: unknown }) {
  if (user.role !== "admin") return null;
  return children;
}

"use client";

// TRUE NEGATIVE (N-SERVER-ROLE-RENDER-TWIN, GitLab #1090): the benign twin of
// components/RoleBadge.jsx for harvey-jwt-decode-render. The same admin/member render gate, but
// the role arrives as a prop from a server-verified session (the server did jwt.verify, or read
// its own session store) — the client never decodes a token itself. The rule matches any
// jwtDecode()/jwt_decode() call; there is none to match.
export function RoleBadgeSafe({ role }) {
  return role === "admin" ? <AdminTools /> : <span>member</span>;
}

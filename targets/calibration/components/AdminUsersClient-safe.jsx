"use client";

// TRUE NEGATIVE (N-ADMIN-VIA-SERVER-ROUTE-TWIN, GitLab #1090): the benign twin of
// components/AdminUsersClient.jsx for harvey-auth-admin-in-client. The same 'use client' loader,
// but it asks a server route for the user list; the GoTrue admin API (auth.admin.*) and the
// service-role client that backs it stay server-side. The rule matches an `$C.auth.admin.$M()`
// call inside a 'use client' module; there is none here.
export default function AdminUsersClientSafe() {
  async function load() {
    const res = await fetch("/api/admin/users");
    if (!res.ok) throw new Error("not allowed");
    return res.json();
  }
  return load;
}

"use server";

// TRUE NEGATIVE (N-CLIENT-AUTHZ-USE-SERVER, GitLab #1687): a "use server" module only ever runs on
// the server. The same role compare plus `return null` that fires in a client component is a
// server-side denial here.
export async function readSettings(session: { role?: string } | null) {
  if (session?.role !== "admin") return null;
  return { theme: "dark" };
}

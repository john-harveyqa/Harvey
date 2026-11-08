// TRUE NEGATIVE (N-CLIENT-AUTHZ-SERVER-ROUTE, GitLab #1687): a route handler is server code, so a
// role compare here is the server-side check the finding's own fix asks for. Its token-verify
// helper's `return null` on a missing header is a failed parse, not a client gate, and
// leftover-auth's client-side-authz check must not read it as one. (No catch block on purpose: a
// `catch { return null }` here would also draw an M5 M1EXC row and shift the dry-run's positional
// M1EXC ids for an unrelated detector.)
function verifyHeader(token: string | null): { role?: string } | null {
  if (!token) return null;
  return JSON.parse(Buffer.from(token, "base64").toString());
}

export async function GET(req: Request) {
  const session = verifyHeader(req.headers.get("x-session"));
  if (session?.role !== "admin") return new Response("Forbidden", { status: 403 });
  return Response.json({ ok: true });
}

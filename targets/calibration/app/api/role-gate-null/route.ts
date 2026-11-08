// TRUE NEGATIVE (N-CLIENT-AUTHZ-SERVER-ROUTE, GitLab #1687): a route handler is server code, so a
// role compare here is the server-side check the finding's own fix asks for. Its token-verify
// helper's `catch { return null }` is a failed parse, not a client gate, and leftover-auth's
// client-side-authz check must not read it as one.
function verifyHeader(token: string): { role?: string } | null {
  try {
    return JSON.parse(Buffer.from(token, "base64").toString());
  } catch {
    return null;
  }
}

export async function GET(req: Request) {
  const session = verifyHeader(req.headers.get("x-session") ?? "");
  if (session?.role !== "admin") return new Response("Forbidden", { status: 403 });
  return Response.json({ ok: true });
}
